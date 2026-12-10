package dev.warpscout.core.tunnel

import dev.warpscout.core.crypto.Crypto
import dev.warpscout.core.model.Endpoint
import dev.warpscout.core.model.JunkProfile
import dev.warpscout.core.model.WarpConfig
import dev.warpscout.core.net.NetSettings
import dev.warpscout.core.wg.Wg
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.util.LinkedHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/** Куда отправлять собранные пакеты и откуда брать входящие (сокет, туннель, пара сокетов в тестах). */
interface UdpChannel {
    fun send(packet: ByteArray)
    /** Отправка первых [length] байт без копии, если канал это поддерживает. */
    fun send(packet: ByteArray, length: Int) {
        send(if (length == packet.size) packet else packet.copyOf(length))
    }
    fun receive(): ByteArray?
    /**
     * Приём прямо в буфер вызывающего [buf] без выделения массива на каждый пакет.
     * Возвращает длину пакета или -1 при таймауте/отсутствии пакета.
     */
    fun receiveInto(buf: ByteArray): Int {
        val pkt = receive() ?: return -1
        val n = minOf(pkt.size, buf.size)
        System.arraycopy(pkt, 0, buf, 0, n)
        return n
    }
    fun close()
}

/** Обычный connected-datagram-сокет (используется CLI и тестами). */
class SocketUdpChannel(
    private val socket: DatagramSocket,
    private val endpoint: Endpoint,
    private val timeoutMs: Int = 1500
) : UdpChannel {

    /**
     * Буфер и пакет приёма — одни на канал, а не на пакет.
     *
     * Раньше `receive()` создавал массив на 64 КБ **на каждый входящий пакет** и ещё один пакет
     * поверх него. На скорости в сотни пакетов в секунду это десятки мегабайт мусора в секунду:
     * сборщик мусора работает без остановки, процессор занят им, и скорость загрузки проседает —
     * именно это и видно на медиа в мессенджерах. wireguard-пакет не бывает больше MTU + 32 байта,
     * поэтому 4 КБ хватает с запасом на любой шум.
     */
    private val rxBuf = ByteArray(4096)
    private val rxPacket = java.net.DatagramPacket(rxBuf, rxBuf.size)
    private val txLock = Any()
    private val txPacket = java.net.DatagramPacket(ByteArray(1), 0)

    init {
        // Буферы сокета побольше (с 1.10.49-beta1, как в версии для компьютера): при одновременной
        // загрузке медиа пакеты приходят пачками, и маленький буфер их терял. Система ограничит
        // своим максимумом.
        runCatching { socket.receiveBufferSize = 4 * 1024 * 1024 }
        runCatching { socket.sendBufferSize = 4 * 1024 * 1024 }
        if (!socket.isConnected) socket.connect(InetSocketAddress(endpoint.host, endpoint.port))
        socket.soTimeout = timeoutMs
    }

    override fun send(packet: ByteArray) = send(packet, packet.size)

    override fun send(packet: ByteArray, length: Int) {
        // Пакет отправки переиспользуется: send() копирует данные в ядро сразу и не держит ссылку.
        // Замок только на txPacket — чтобы keepalive/probe и основной поток не перетирали его.
        synchronized(txLock) {
            txPacket.setData(packet, 0, length)
            socket.send(txPacket)
        }
    }

    override fun receive(): ByteArray? = try {
        rxPacket.setData(rxBuf, 0, rxBuf.size)
        socket.receive(rxPacket)
        // Копия нужна: буфер приёма переиспользуется, а расшифровка идёт уже после возврата.
        // Но это одна копия размера пакета вместо 64 КБ мусора на каждый пакет.
        rxPacket.data.copyOfRange(0, rxPacket.length)
    } catch (e: java.net.SocketTimeoutException) {
        null
    }

    override fun receiveInto(buf: ByteArray): Int = try {
        rxPacket.setData(buf, 0, buf.size)
        socket.receive(rxPacket)
        rxPacket.length
    } catch (e: java.net.SocketTimeoutException) {
        -1
    }

    override fun close() {
        runCatching { socket.close() }
    }
}

/**
 * Двусторонний поток между tun-устройством (InputStream/OutputStream) и UDP-сокетом:
 * WireGuard transport-пакеты в обе стороны, **пересогласование сессии**, keepalive, счётчики,
 * защита от повторов.
 *
 * Про rekey — это была главная причина «работает 3–5 минут, потом Telegram пишет Соединение…».
 * WireGuard-сессия не вечная: ядро само пересогласовывает её через `REKEY_AFTER_TIME` (120 с),
 * а через `REJECT_AFTER_TIME` (180 с) отбрасывает. Раньше handshake делался один раз при старте,
 * дальше сессия умирала молча: keepalive уходил в никуда, ответный handshake-пакет (тип 2) в
 * транспортном цикле отбрасывался как «не наш», и туннель «оставался поднятым» без данных.
 *
 * Теперь: один читатель сокета на всё, handshake-ответы уходят в очередь ожидающего
 * пересогласования, таймер в 120 с инициирует rekey и повторяет его каждые 5 с, пока не получится.
 * Старая сессия живёт до подтверждения новой, поэтому TCP-соединения не рвутся.
 *
 * Это тот самый «собственный туннель»: никакого чужого бэкенда не нужно — AWG отличается от
 * WireGuard только handshake-мусором перед инициацией, а он обрабатывается здесь же.
 */
class DataPlane(
    private val udp: UdpChannel,
    private val tunInput: InputStream,
    private val tunOutput: OutputStream,
    private val config: WarpConfig,
    private val settings: NetSettings = NetSettings(),
    /**
     * Зовётся, когда handshake действительно прошёл и туннель поднят.
     *
     * Зачем отдельный сигнал, если в журнал пишется «туннель поднят»: сервис раньше определял
     * подъём поиском этой подстроки в строке журнала. Одна правка формулировки в ядре — и
     * состояние «работает» перестало бы устанавливаться вовсе, молча и без ошибки. Логика должна
     * опираться на событие, а текст журнала остаётся текстом для человека.
     *
     * Параметр стоит ДО `log`/`onFatal` намеренно: хвостовая лямбда в вызовах привязывается к
     * последнему параметру, и её смысл не должен меняться от добавления нового события.
     */
    private val onTunnelUp: (() -> Unit)? = null,
    /**
     * Горит ли экран. От этого зависит частота keepalive: с погашенным экраном и без трафика
     * телефон должен спать, а не будить радио каждые 25 секунд. Ядро не знает про Android, поэтому
     * состояние приходит снаружи.
     */
    private val screenOn: () -> Boolean = { true },
    /**
     * Дополнительные цифры для строки статистики (расход процессора, число переподключений).
     * Считает вызывающий: ядро не знает ни Android, ни сервиса, а гадать о расходе батареи без
     * цифр — ровно то, чем мы занимались до сих пор.
     */
    private val vitals: (() -> String)? = null,
    /**
     * «Похоже, сессия молчит» — мягкий сигнал (см. [StallDetector.isSuspect]): ушло несколько
     * пакетов, а в ответ за 15 с ничего. Сам туннель не рвём: сверху по нему проверяют связь
     * настоящим запросом и переподключаются, только если и он не прошёл.
     */
    private val onSuspect: ((String) -> Unit)? = null,
    /**
     * Ждать, пока в tun появятся данные (до N мс): true — есть что читать. null — прежняя пауза
     * 20 мс между пустыми чтениями.
     *
     * Зачем. Дескриптор tun неблокирующий, и пустое чтение раньше означало «поспать 20 мс и
     * попробовать снова» — 50 пробуждений в секунду даже в полной тишине: ночью это 110 с
     * процессора (Диагностика-8). Сервис передаёт сюда `poll()` по дескриптору tun: поток спит,
     * пока не придёт пакет, и просыпается сразу, когда он пришёл.
     */
    private val tunReady: ((Long) -> Boolean)? = null,
    /**
     * Свежую сессию без данных признавать мёртвой быстрее (с 1.10.44-beta3, см.
     * [StallDetector.isFreshDead]): сервис включает это для второго выхода — там следующий сервер
     * ждёт в списке, а TikTok без второго выхода стоит без интернета.
     */
    private val freshStall: Boolean = false,
    private val log: (String) -> Unit = {},
    /**
     * Зовётся, когда сокет перестал отправлять пакеты (ENETUNREACH/EPERM после смены сети или
     * потери маршрута). Сверху это означает «туннель мёртв, надо переподнять»: без такого сигнала
     * туннель висит «поднятым», а трафик молча не ходит.
     */
    private val onFatal: ((String) -> Unit)? = null
) {

    @Volatile
    private var stopped = false

    /** Итог handshake: false — туннель не поднялся (эндпоинт молчит или ключи не подошли). */
    @Volatile
    var handshakeOk: Boolean = false
        private set

    /** Сколько попыток инициации реально ушло в сеть — без этого «тихий» отказ не объяснить. */
    @Volatile
    var attemptCount: Int = 0
        private set

    /** Почему handshake не состоялся (null — причина не задокументирована, например пользователь остановил). */
    @Volatile
    var failureReason: String? = null
        private set

    /** Сессию остановило правило «свежая, а данных нет» ([freshStall]): сервер их не пропускает. */
    @Volatile
    var freshDead: Boolean = false
        private set

    /** Сколько раз сессия успешно пересогласовывалась после старта. */
    @Volatile
    var rekeyCount: Int = 0
        private set

    /** Последняя неудача rekey — для журнала туннеля («сессия не восстанавливается»). */
    @Volatile
    var lastRekeyFailure: String? = null
        private set

    /** Сколько байт прошло в каждую сторону (для статистики в уведомлении). */
    @Volatile
    var bytesUp: Long = 0L
        private set

    @Volatile
    var bytesDown: Long = 0L
        private set

    /**
     * Сколько ответов пришло на пробу данных ([sendDataProbe]). По ним сервис решает, работает ли
     * точка: рукопожатие само по себе этого не доказывает (журнал 22.11: «вверх 5542, вниз 0»).
     */
    @Volatile
    var probeReplies: Int = 0
        private set

    /** За сколько пришёл первый ответ на пробу данных, мс (-1 — ещё не пришёл). */
    @Volatile
    var probeReplyMs: Long = -1L
        private set

    /** Порт и номер запроса последней пробы: по ним её ответ отличается от трафика приложений. */
    @Volatile
    private var probePort: Int = 0
    @Volatile
    private var probeTxId: Int = -1
    @Volatile
    private var probeSentAt: Long = 0L

    @Volatile
    private var sessionStartedAt: Long = 0L

    @Volatile
    private var lastOutboundAt: Long = 0L

    /**
     * Когда последний раз был настоящий пользовательский трафик (в любую сторону).
     *
     * Отдельно от `lastOutboundAt`: тот обновляется и самим keepalive, поэтому «сколько уже тихо»
     * по нему не измерить — интервал никогда не вырастал, и телефон будили с прежней частотой.
     */
    @Volatile
    private var lastUserTrafficAt: Long = 0L

    /**
     * Сколько прошло с последнего пакета приложений (с beta4-10.44).
     *
     * `Long.MAX_VALUE` — трафика ещё не было. Нужно сервису: перед тем как гасить туннель ради
     * поиска выхода за рубежом, он ждёт тишины, а не рвёт соединение посреди разговора
     * (журнал 07.12, 18:23 — 28 секунд без туннеля при живом Telegram).
     */
    fun idleForMs(): Long =
        if (lastUserTrafficAt == 0L) Long.MAX_VALUE else System.currentTimeMillis() - lastUserTrafficAt

    /** Счётчики сеанса — для строки «сколько чего было» в журнале. */
    @Volatile
    private var keepalivesSent: Int = 0
    @Volatile
    private var handshakesDone: Int = 0
    @Volatile
    private var nextStatsAt: Long = 0L

    /** Момент запуска: по нему считается тишина, если трафика не было вовсе. */
    private val startedAt: Long = System.currentTimeMillis()

    /** Когда последний раз с сервера пришёл хоть один пакет: любое «да» — признак живой сети. */
    @Volatile
    private var lastRxAt: Long = 0L

    /** Когда начался текущий поток исходящих пакетов, на который ответа ещё не было. */
    @Volatile
    private var burstStartAt: Long = 0L

    /** Сколько пользовательских пакетов ушло с начала этого потока. */
    @Volatile
    private var burstPackets: Int = 0

    /** О мёртвой сессии сообщаем один раз, иначе каждая следующая отправка дёргала бы сервис. */
    @Volatile
    private var stallReported: Boolean = false

    /** О подозрении — тоже один раз на поток пакетов без ответа (сбрасывается любым ответом). */
    @Volatile
    private var suspectReported: Boolean = false

    /** Сколько раз подряд не удалось пересогласовать сессию (rekey). */
    @Volatile
    private var rekeyFailures = 0

    /** Про «rekey не проходит, а данные идут» уже написали — до следующего удачного rekey молчим. */
    @Volatile
    private var slowRekeySaid = false

    /** Про просроченную сессию (> rejectAfterMs) уже предупредили. */
    @Volatile
    private var warnedExpiry = false

    /**
     * Будильник таймера (с 1.10.40). Таймер спит до ближайшего события, в тишине — до минуты. Если
     * трафик пошёл после простоя, а сессия уже старше [NetSettings.rekeyAfterMs], отправитель будит
     * его: rekey идёт в фоне по старой, ещё действующей сессии, а не на отправителе (раньше
     * отправитель сам ждал рукопожатия, и все пакеты стояли — на H/H+ по 2,6 с каждые 5 с).
     */
    private val timerWake = Object()
    private var timerKicked = false

    /** Сколько раз ПОДРЯД не удалось отправить пакет: несколько подряд = сеть ушла. */
    private val sendFailures = java.util.concurrent.atomic.AtomicInteger(0)


    private class SessionSnap(
        val session: Wg.Session,
        val peerIndex: Int,
        val localIndex: Int,
        val prevSession: Wg.Session?,
        val prevLocalIndex: Int,
        val sendCounter: java.util.concurrent.atomic.AtomicLong,
    )

    private val lock = Any()
    @Volatile
    private var snap: SessionSnap? = null
    private var session: Wg.Session? = null
    private var peerIndex: Int = 0
    private var localIndex: Int = 0

    /**
     * Прежняя сессия — для приёма после rekey (с 1.10.49-beta1, как в версии для компьютера): сервер
     * ещё одно RTT шлёт пакеты в старую сессию, пока до него не дойдёт наш первый пакет новой. Раньше
     * они терялись — каждые две минуты короткий провал, на котором и спотыкался Telegram.
     */
    private var prevSession: Wg.Session? = null
    private var prevLocalIndex: Int = 0

    /** Ответы на наши инициации (тип 2/3): один читатель — сюда, ожидающий — оттуда. */
    private val handshakeInbox = LinkedBlockingQueue<ByteArray>(16)

    private val localPriv: ByteArray? by lazy {
        runCatching { Crypto.unBase64(config.account.privateB64) }.getOrNull()
            ?.takeIf { it.size == Wg.KEY_LEN }
    }
    private val localPub: ByteArray? by lazy { localPriv?.let { Crypto.publicOf(it) } }
    private val peerPub: ByteArray? by lazy {
        runCatching { Crypto.unBase64(config.account.peerPublicB64) }.getOrNull()
            ?.takeIf { it.size == Wg.KEY_LEN }
    }

    fun stop() {
        stopped = true
        runCatching { udp.close() }
        runCatching { tunInput.close() }
        runCatching { tunOutput.close() }
    }

    /** Возраст текущей сессии: по нему видно, жива ли она вообще. */
    fun sessionAgeMs(): Long = if (sessionStartedAt == 0L) 0 else System.currentTimeMillis() - sessionStartedAt

    /**
     * Пустой keepalive вне расписания — для дозора сервиса.
     *
     * Дозор проверяет соседние точки нашим же ключом, но со своего сокета. Сервер WireGuard вправе
     * принять такую инициацию за «роуминг» и слать данные туда, откуда она пришла (сокет пробы уже
     * закрыт). Один транспортный пакет текущей сессии сразу после пробы возвращает адрес на место.
     * Нет сессии или туннель остановлен — ничего не делаем. Следующий плановый keepalive от этого
     * только сдвигается, лишних пробуждений радио нет.
     */
    fun keepaliveNow() {
        if (stopped || !handshakeOk) return
        runCatching { sendKeepalive() }
    }

    /**
     * Проба данных: DNS-запрос к 1.1.1.1 прямо в сессию, мимо tun и маршрутов телефона (см.
     * [DataProbe]). Ответ не уходит в tun, а считается в [probeReplies].
     *
     * Зачем мимо tun: в раздельном режиме и с «только выбранными приложениями» запрос из сокета мог
     * пойти мимо туннеля и «доказать» связь, которой нет. Здесь пакет шифруется текущей сессией —
     * ответ на него приходит, только если данные через эту точку действительно идут.
     *
     * @return false — сессии нет (туннель не поднят или остановлен), проба не ушла.
     */
    fun sendDataProbe(): Boolean {
        if (stopped || !handshakeOk) return false
        val src = DataProbe.ipv4Of(config.account.ipv4) ?: DataProbe.ipv4Of("172.16.0.2") ?: return false
        val port = DataProbe.randomPort(Crypto.random)
        val txId = Crypto.random.nextInt(0x10000)
        val query = DataProbe.dnsQuery(src, port, txId)
        val cur = snap ?: return false
        val counter = cur.sendCounter.getAndIncrement()
        val pkt = ByteArray(32 + query.size)
        val pktLen = Wg.encryptTransportInto(cur.peerIndex, cur.session.sendKey, counter, query, query.size, pkt)
        // Порт и номер — до отправки: ответ может прийти раньше, чем вернётся send().
        probeTxId = txId
        probePort = port
        probeSentAt = System.currentTimeMillis()
        sendTracked(pkt, pktLen)
        return true
    }

    /**
     * Пересогласование по требованию: «сессия старая, но трафика не было — не буди радио зря».
     *
     * Раньше rekey шёл строго по таймеру — каждые 150 секунд даже в полной тишине. За час это 24
     * рукопожатия, и каждое поднимает модем: сеть отвечает, радио переходит в активное состояние и
     * висит в нём ещё несколько секунд после ответа. В списке «расход батареи» этого не видно —
     * там показываются приложения, которые гоняют данные, — а заряд уходит.
     *
     * WireGuard в ядре делает так же: пересогласование запускается тогда, когда есть что отправлять.
     * Поэтому теперь rekey идёт либо по таймеру при живом трафике, либо перед первым пакетом после
     * простоя.
     */

    /** Отметки счётчиков на прошлую строку статистики: показываем расход за интервал. */
    private var keepaliveMark = 0L
    private var handshakeMark = 0L
    private var bytesUpMark = 0L
    private var bytesDownMark = 0L

    /** Один пересогласователь на туннель: таймер и отправитель не должны войти в handshake вдвоём. */
    private val rekeyLock = Any()

    /** Когда последний раз пытались пересогласовать — чтобы неудача не блокировала отправителя. */
    @Volatile
    private var lastRekeyAttemptAt = 0L

    /** Когда написана прошлая строка статистики: по ней считается настоящая длина интервала. */
    private var statsMarkAt = 0L

    /** @return true, если handshake удался и передача шла (поток завершается при stop()). */
    fun run(): Boolean {
        val jcaProvider = dev.warpscout.core.crypto.jcaChaChaProvider()
        log(
            if (jcaProvider == null) "ChaCha20-Poly1305: BouncyCastle (JCA недоступен)"
            else "ChaCha20-Poly1305: JCA/$jcaProvider, BouncyCastle fallback"
        )
        if (localPriv == null || localPub == null) return fail("PrivateKey не разбирается как base64 или короче ${Wg.KEY_LEN} байт")
        if (peerPub == null) return fail("PublicKey пира не разбирается как base64 или короче ${Wg.KEY_LEN} байт")

        // Читатель стартует ДО handshake: теперь он один на всё — и транспорт, и ответы на rekey.
        val reader = Thread({
            try {
                readerLoop()
            } catch (e: InterruptedException) {
                stopped = true   // штатная остановка
            }
        }, "ws-tun-in").apply { isDaemon = true; priority = Thread.NORM_PRIORITY + 2; start() }

        if (!negotiate(initial = true)) {
            log("handshake не прошёл — туннель не поднят")
            stop()
            reader.join(1000)
            return false
        }
        handshakeOk = true
        log("handshake OK, туннель поднят")
        runCatching { onTunnelUp?.invoke() }

        val timers = Thread({
            try {
                timerLoop()
            } catch (e: InterruptedException) {
                stopped = true   // штатная остановка, а не сбой
            }
        }, "ws-tun-timer").apply { isDaemon = true; start() }
        val sender = Thread({ tunToUdp() }, "ws-tun-out").apply { isDaemon = true; priority = Thread.NORM_PRIORITY + 2; start() }

        reader.join()
        sender.join(1000)
        timers.interrupt()
        return true
    }

    // --------------------------------------------------------------- читатель

    private fun readerLoop() {
        val rxBuf = ByteArray(4096)
        val plainBuf = ByteArray(4096)
        while (!stopped) {
            // Закрытие сокета при stop() — штатный выход, а не ошибка: ловим и уходим.
            val n = try {
                udp.receiveInto(rxBuf)
            } catch (e: java.net.PortUnreachableException) {
                // ICMP port unreachable — сервер явно сказал «на этом порту WARP нет». Это не
                // потеря пакета и не «сеть пропала»: точка мертва прямо сейчас, и ждать остальные
                // инициации (ещё две секунды и пять датаграмм) незачем — переходим к следующей.
                if (!stopped) {
                    failureReason = "порт закрыт: ICMP port unreachable"
                    log("точка мертва: порт закрыт (ICMP port unreachable)")
                }
                stopped = true
                return
            } catch (e: Exception) {
                if (!stopped) log("чтение сокета: ${e.javaClass.simpleName}: ${e.message}")
                return
            }
            if (n <= 0) continue
            // Любой пришедший пакет (даже чужой/мусорный) значит, что путь до сервера жив.
            lastRxAt = System.currentTimeMillis()
            burstPackets = 0
            burstStartAt = 0L
            stallReported = false
            suspectReported = false
            val type = if (n >= 4) Crypto.readLe32(rxBuf, 0) else -1
            when (type) {
                // Ответ на инициацию (в том числе на rekey) или cookie reply — отдаём ожидающему.
                Wg.TYPE_RESPONSE, Wg.TYPE_COOKIE -> handshakeInbox.offer(rxBuf.copyOf(n))
                Wg.TYPE_TRANSPORT -> deliver(rxBuf, n, plainBuf)
                else -> Unit // junk/чужое: молча игнорируем, иначе журнал забьётся мусором
            }
        }
    }

    /**
     * Отправка с распознаванием «сеть ушла». Одиночный сбой — норма (UDP теряется постоянно);
     * пять подряд с ошибкой маршрута/доступа — это уже мёртвый сокет, о котором надо сказать наверх.
     */
    private fun sendTracked(pkt: ByteArray, length: Int = pkt.size) {
        val error = try {
            udp.send(pkt, length)
            null
        } catch (e: Exception) {
            e
        }
        if (error == null) {
            sendFailures.set(0)
            lastOutboundAt = System.currentTimeMillis()
            return
        }
        val n = sendFailures.incrementAndGet()
        val name = error.javaClass.simpleName
        val isUnreach = error.message?.contains("ENETUNREACH", ignoreCase = true) == true ||
            error.message?.contains("Network is unreachable", ignoreCase = true) == true
        if (n == 1) log("отправка не удалась: $name: ${error.message}")
        if (isUnreach || n >= 5) {
            sendFailures.set(0)
            val reason = "сокет не отправляет пакеты ($name) — похоже, сменилась сеть"
            log(reason)
            onFatal?.invoke(reason)
        }
    }

    private fun deliver(pkt: ByteArray, pktLen: Int, plainBuf: ByteArray) {
        if (pktLen < 32) return
        val recvIndex = Crypto.readLe32(pkt, 4)
        val counter = Crypto.readLe64(pkt, 8)
        // Полностью без замка: читаем неизменяемый снимок сессии (volatile read).
        val cur = snap ?: return
        val target = when (recvIndex) {
            cur.localIndex -> cur.session
            cur.prevLocalIndex -> cur.prevSession
            else -> null
        } ?: return
        val acceptable = synchronized(target.replayWindow) {
            target.replayWindow.isAcceptable(counter)
        }
        if (!acceptable) return
        val plainLen = Wg.decryptTransportInto(pkt, pktLen, target.receiveKey, counter, plainBuf)
        if (plainLen < 0) return
        val accepted = synchronized(target.replayWindow) {
            if (target.replayWindow.isAcceptable(counter)) {
                target.replayWindow.mark(counter)
                true
            } else {
                false
            }
        }
        if (!accepted || plainLen == 0) return
        // Ответ на нашу пробу данных — не для приложений: считаем его и в tun не пишем. Иначе
        // система ответила бы на него «порт закрыт», и этот ответ ушёл бы обратно в туннель.
        val port = probePort
        if (port != 0 && DataProbe.isReply(plainBuf, port, probeTxId, plainLen)) {
            if (probeReplyMs < 0L) probeReplyMs = (System.currentTimeMillis() - probeSentAt).coerceAtLeast(0L)
            probeReplies += 1
            return
        }
        try {
            // Одна запись = один IP-пакет для Android TUN; склеивать пакеты в один write нельзя.
            // В приложении это FileOutputStream без буфера: flush() был бы no-op, не syscall, поэтому не вызываем.
            tunOutput.write(plainBuf, 0, plainLen)
            bytesDown += plainLen
            lastUserTrafficAt = System.currentTimeMillis()
        } catch (e: java.io.IOException) {
            // EIO/EBADF на запись в tun — это закрытый файловый дескриптор, а не сбой данных:
            // так выглядит смена сессии (старый tun закрыли, новый уже поднимают) и обычная
            // остановка. Пишем в журнал нейтрально, чтобы это не читалось как падение.
            if (!stopped) log("туннель закрыт (${e.message ?: e.javaClass.simpleName})")
            stop()
        } catch (e: Exception) {
            if (!stopped) log("в tun: ${e.javaClass.simpleName}: ${e.message}")
            stop()
        }
    }

    // ------------------------------------------------------------- handshake

    /**
     * Одна итерация пересогласования: инициация → (cookie) → ответ, с дедлайном.
     * Вызывается и при старте, и таймером для rekey — код один, поэтому rekey не может «отстать»
     * от основного пути по обработке cookie или мусора.
     */
    private fun negotiate(initial: Boolean): Boolean {
        val priv = localPriv ?: return fail("нет приватного ключа")
        val pub = localPub ?: return fail("нет публичного ключа")
        val peer = peerPub ?: return fail("нет ключа пира")
        val junk: JunkProfile? = config.junk.takeIf { !it.isEmpty }
        val attempts = maxOf(1, settings.attempts)
        val spacing = settings.retryEveryMs.coerceIn(120L, 3_000L)
        val startedAt = System.currentTimeMillis()

        // Инициации уходят пачкой: ответ принимаем на любую. Это главное ускорение — на мобильной
        // сети первый датаграмм регулярно теряется, и «ждать 1.5 с одну попытку» было дорого.
        val outstanding = LinkedHashMap<Int, Wg.Initiation>()
        var sent = 0
        var nextSendAt = startedAt

        fun sendOne(cookie: ByteArray? = null) {
            val idx = Crypto.random.nextInt()
            val init = Wg.buildInitiation(priv, pub, peer, idx, lastCookie = cookie)
            outstanding[idx] = init
            if (junk != null) sendJunk(junk)
            runCatching { udp.send(init.packet) }
            sent++
            attemptCount = sent
        }

        sendOne()
        nextSendAt = startedAt + spacing
        // Пересогласование ждёт дольше подъёма (с 1.10.40, см. NetSettings.rekeyWaitMs): старая сессия
        // ещё действует, а ответ, пришедший после конца окна, пропал бы — новое окно ждёт уже свои
        // инициации. При подъёме окно прежнее: молчащую точку надо менять быстро.
        val waitMs = if (initial) settings.timeoutMs.toLong() else maxOf(settings.timeoutMs.toLong(), settings.rekeyWaitMs)
        var deadline = startedAt + spacing * (attempts - 1) + waitMs
        while (!stopped && System.currentTimeMillis() < deadline) {
            val now = System.currentTimeMillis()
            if (sent < attempts && now >= nextSendAt) {
                sendOne()
                nextSendAt = now + spacing
                log("повтор инициации №${sent} — ответа не было ${spacing} мс")
                if (sent >= attempts) {
                    // Все инициации уже ушли. Ждать полный timeout нечего: пять датаграмм подряд
                    // без единого ответа — это молчащая точка, а не «медленная сеть». В ночном
                    // журнале здесь стояло «5 инициаций за 17946 мс без ответа» — 15 секунд
                    // тишины на ровном месте, и всё это время сессия не годилась для трафика.
                    // Три секунды сверх последней отправки — запас на самый медленный RTT.
                    // С 1.10.51-beta4-10.10 то же и для rekey: журнал 06.12 — «rekey ждал 59 410 мс»
                    // (окно rekey вдвое длиннее, а инициации уже ушли все), почти минута без
                    // интернета при авто-переподключении. Теперь и здесь хвост короткий.
                    // Для rekey сверх этого даём 15 секунд: окно у него вдвое длиннее, и ответ
                    // на уже отправленные инициации может прийти с задержкой сети — но не минуту.
                    // С 1.10.52.10: полная тишина за весь цикл (ни ответа на инициации, ни данных
                    // от сервера) — путь мёртв, и ждать «запоздалый ответ» 15 с нечего: хвост
                    // короткий, как при подъёме. Журнал 10.12: обрыв по этому окну занял ~90 с.
                    val silent = lastRxAt < startedAt
                    val tail = System.currentTimeMillis() +
                        maxOf(3_000L, spacing * 2) + if (initial || silent) 0L else 15_000L
                    if (tail < deadline) deadline = tail
                }
            }
            val waitMs = minOf(deadline - now, (nextSendAt - now).coerceAtLeast(20))
            // Прерывание — это штатная остановка (closeAll() будит ожидающие потоки), а не сбой.
            // Раньше оно вылетало из negotiate, убивало поток и попадало в «падения» журнала.
            val reply = try {
                handshakeInbox.poll(waitMs.coerceAtLeast(1), TimeUnit.MILLISECONDS)
            } catch (e: InterruptedException) {
                failureReason = "остановлено"
                return false
            } ?: continue

            // Чей это ответ? В response receiver_index на смещении 8, в cookie reply — на 4.
            val type = if (reply.size >= 4) Crypto.readLe32(reply, 0) else -1
            val ourIndex = when (type) {
                Wg.TYPE_RESPONSE -> if (reply.size >= 12) Crypto.readLe32(reply, 8) else -1
                Wg.TYPE_COOKIE -> if (reply.size >= 8) Crypto.readLe32(reply, 4) else -1
                else -> -1
            }
            val initiation = outstanding[ourIndex] ?: continue

            // Один разбор на пакет: внутри DH-умножение, второй вызов — впустую потраченное время.
            val res = Wg.consumeResponse(reply, initiation, peer)
            when (res.kind) {
                Wg.ResponseKind.HANDSHAKE_RESPONSE -> {
                    val s = res.session ?: continue
                    val idx = res.peerSenderIndex ?: continue
                    log("handshake за ${System.currentTimeMillis() - startedAt} мс, инициаций: $sent")
                    install(s, idx, initiation.state.senderIndex, initial)
                    handshakesDone += 1
                    return true
                }

                Wg.ResponseKind.COOKIE_REPLY -> {
                    val cookie = res.cookie
                    if (cookie == null) {
                        log("cookie reply, но cookie не расшифровался — пробую ещё раз")
                        continue
                    }
                    log("сервер требует cookie — повторяю инициацию с cookie")
                    outstanding.clear()
                    sendOne(cookie)
                    nextSendAt = System.currentTimeMillis() + spacing
                }

                // Ответ на чужую/просроченную инициацию — просто ждём дальше.
                else -> continue
            }
        }

        // Причина могла быть названа точнее прямо по ходу (ICMP port unreachable). Общее «сервер
        // молчит» на этом месте её перекрывало, и в журнале вместо «порт закрыт» появлялось
        // «сервер молчит» — то есть подсказка вела не туда.
        val known = failureReason
        if (known == null) {
            failureReason = "сервер молчит: $sent ${if (sent == 1) "инициация" else "инициаций"} за " +
                "${System.currentTimeMillis() - startedAt} мс без ответа"
            log("ответа нет: $failureReason")
        } else {
            log("ответа нет: $known")
        }
        return false
    }

    private fun sendJunk(junk: JunkProfile) {
        val chunks = junk.i1 + junk.i2
        if (chunks.isEmpty()) return
        for (i in 0 until settings.junkPacketsBeforeHandshake) {
            val bytes = chunks[i % chunks.size].materialize(Crypto.random)
            if (bytes.isNotEmpty()) runCatching { udp.send(bytes) }
        }
    }

    private fun install(s: Wg.Session, peer: Int, local: Int, initial: Boolean) {
        synchronized(lock) {
            if (!initial && session != null) {
                prevSession = session
                prevLocalIndex = localIndex
            } else {
                prevSession = null
                prevLocalIndex = 0
            }
            session = s
            peerIndex = peer
            localIndex = local
            sessionStartedAt = System.currentTimeMillis()
            snap = SessionSnap(
                session = s,
                peerIndex = peer,
                localIndex = local,
                prevSession = prevSession,
                prevLocalIndex = prevLocalIndex,
                sendCounter = java.util.concurrent.atomic.AtomicLong(s.sendCounter),
            )
        }
        handshakeInbox.clear() // чужие/старые ответы больше не нужны
        // WireGuard подтверждает новую сессию первым transport-пакетом; пустой keepalive делает это
        // сразу, не дожидаясь, пока пользователь что-нибудь отправит (иначе сервер может продолжать
        // считать активной старую сессию, а мы уже шифруем новой — и данные «теряются»).
        sendKeepalive()
        if (!initial) {
            rekeyCount++
            lastRekeyFailure = null
            log("rekey OK: сессия обновлена (${rekeyCount}-й раз)")
        }
    }

    // ---------------------------------------------------------------- таймеры

    /**
     * Пересогласовать сессию. Возвращает true, если новая сессия установлена.
     *
     * Вызывается из двух мест: таймера (плановый rekey) и отправителя (первый пакет после простоя).
     * Замок нужен потому, что handshake — это обмен по общему `handshakeInbox`: два одновременных
     * вызывающих съели бы ответы друг друга. Повтор чаще, чем раз в `rekeyRetryMs`, не начинаем —
     * иначе при молчащем сервере отправитель и таймер запускали бы по 5–6 циклов подряд вместо двух.
     */
    private fun rekey(force: Boolean = false): Boolean {
        val now = System.currentTimeMillis()
        if (!force && lastRekeyAttemptAt > 0L && now - lastRekeyAttemptAt < settings.rekeyRetryMs) return false
        // Какая сессия была, когда решили пересогласовать. Таймер и отправитель могут решить это
        // одновременно: один делает handshake, второй ждёт замка — и раньше, дождавшись, делал
        // второй handshake подряд (Диагностика-8: 03:28:27 и 07:18:22, два rekey с разницей
        // 0,12 с). Если сессию за это время уже сменили, она свежая, и второй handshake не нужен.
        val sessionAtCall = sessionStartedAt
        var fatalReason: String? = null
        val ok = synchronized(rekeyLock) {
            if (stopped) return@synchronized false
            if (sessionStartedAt != sessionAtCall) return@synchronized true
            val again = System.currentTimeMillis()
            if (!force && lastRekeyAttemptAt > 0L && again - lastRekeyAttemptAt < settings.rekeyRetryMs) {
                return@synchronized false
            }
            val age = if (sessionStartedAt == 0L) 0L else again - sessionStartedAt
            if (age >= settings.rejectAfterMs && !warnedExpiry) {
                warnedExpiry = true
                log("сессия старше ${settings.rejectAfterMs / 1000} с — сервер её уже мог выбросить, пересогласовываю")
            }
            lastRekeyAttemptAt = again
            val succeeded = negotiate(initial = false)
            // Отмечаем конец попытки: на медленной связи сам handshake длится дольше rekeyRetryMs,
            // и иначе следующий цикл стартовал бы без паузы.
            val after = System.currentTimeMillis()
            lastRekeyAttemptAt = after
            if (succeeded) {
                warnedExpiry = false
                rekeyFailures = 0
                slowRekeySaid = false
            } else if (!stopped) {
                lastRekeyFailure = failureReason ?: "rekey не удался"
                rekeyFailures += 1
                log("rekey не удался: ${lastRekeyFailure}")
                // Полная тишина за весь цикл (ни ответа на инициации, ни транспортных данных) —
                // это не «медленная сеть», а мёртвый путь (журнал 10.12, ~90 с без интернета).
                // Сразу просим сервис проверить связь по-настоящему: её провал переведёт туннель
                // на запасную точку, не дожидаясь второго цикла rekey (ещё ~20 с).
                if (!suspectReported && lastRxAt < again) {
                    suspectReported = true
                    runCatching { onSuspect?.invoke("rekey не проходит, и данных нет") }
                }
                // Два провала пересогласования подряд (независимо от того, кто его вызвал — таймер
                // или отправитель) — сессия мертва, хотя туннель числится поднятым.
                // Но не тогда, когда сервер, пока мы ждали ответа на rekey, слал данные по нынешней
                // сессии, а она ещё не просрочена (с 1.10.40): путь жив, просто ответ идёт дольше окна.
                if (rekeyFailures >= 2) {
                    val alive = lastRxAt >= again
                    val sessionAge = if (sessionStartedAt == 0L) 0L else after - sessionStartedAt
                    if (alive && sessionAge < settings.rejectAfterMs) {
                        if (!slowRekeySaid) {
                            slowRekeySaid = true
                            log(
                                "rekey не проходит ($rekeyFailures раза подряд), но данные по нынешней сессии идут — " +
                                    "сеть медленная, туннель не рву: пробую ещё, пока сессии нет ${settings.rejectAfterMs / 1000} с"
                            )
                        }
                    } else {
                        rekeyFailures = 0
                        val reason = "сессия не пересогласовывается: $lastRekeyFailure"
                        log(reason)
                        fatalReason = reason
                    }
                }
            }
            succeeded
        }
        fatalReason?.let { onFatal?.invoke(it) }
        return ok
    }

    /**
     * Rekey и keepalive. Отдельный поток, потому что пересогласование занимает до нескольких
     * секунд и не должно останавливать пересылку.
     */
    private fun timerLoop() {
        while (!stopped) {
            // Раньше здесь было Thread.sleep(200): поток просыпался пять раз в секунду всё время,
            // пока поднят туннель, — только чтобы посмотреть на часы. Теперь спим ровно до
            // ближайшего события (keepalive или rekey), то есть просыпаемся раз в 25–60 секунд.
            // Для батареи это разница между «процесс постоянно на процессоре» и «спит».
            val now = System.currentTimeMillis()
            // Статистика — в начале каждого пробуждения. Раньше она стояла в конце цикла, куда
            // ветки rekey и простоя не доходят (`continue`): при живом трафике первая строка
            // появилась только через 1 ч 43 мин и была подписана «за 5 мин» (Диагностика-8).
            logStatsIfDue(now)
            val age = if (sessionStartedAt == 0L) 0 else now - sessionStartedAt
            val keepaliveSeconds = config.persistentKeepalive ?: 0
            val nextKeepaliveAt = if (keepaliveSeconds > 0) {
                lastOutboundAt + keepaliveIntervalMs(now)
            } else {
                Long.MAX_VALUE
            }
            // Трафик «живой», если пользователь что-то отправлял недавно. В полной тишине сессию не
            // пересогласовываем: радио за это время успевает уснуть, а модем — не просыпается.
            val idleFor = if (lastUserTrafficAt == 0L) Long.MAX_VALUE else now - lastUserTrafficAt
            val idleAndQuiet = idleFor >= settings.rekeyAfterMs
            val lastAttemptAt = lastRekeyAttemptAt
            val nextRekeyAt = if (age >= settings.rekeyAfterMs) {
                if (lastAttemptAt == 0L || now - lastAttemptAt >= settings.rekeyRetryMs) now
                else lastAttemptAt + settings.rekeyRetryMs
            } else {
                val wait = settings.rekeyAfterMs - age
                if (lastAttemptAt == 0L || now - lastAttemptAt >= settings.rekeyRetryMs) now + wait
                else maxOf(now + wait, lastAttemptAt + settings.rekeyRetryMs)
            }
            // Спим до ближайшего события. Верхняя граница — минута, чтобы смена настроек и
            // остановка туннеля замечались быстро, нижняя — чтобы не крутиться вхолостую.
            val nextEvent = minOf(nextKeepaliveAt, nextRekeyAt)
            if (now < nextEvent) {
                val sleep = (nextEvent - now).coerceIn(250L, 60_000L)
                try {
                    sleepTimer(sleep)
                } catch (e: InterruptedException) {
                    return
                }
                continue
            }

            if (age >= settings.rekeyAfterMs && idleAndQuiet) {
                // Планового rekey нет — но и будить радио незачем. Ждём первого пакета: отправитель
                // попросит пересогласование сам (см. tunToUdp).
                warnedExpiry = false
                val sleep = (nextKeepaliveAt - now).coerceIn(250L, 60_000L)
                try {
                    sleepTimer(sleep)
                } catch (e: InterruptedException) {
                    return
                }
                continue
            }

            if (age >= settings.rekeyAfterMs && (lastAttemptAt == 0L || now - lastAttemptAt >= settings.rekeyRetryMs)) {
                rekey(force = false)
                continue
            }

            // Keepalive по PersistentKeepalive: пустой transport-пакет держит NAT и сессию живой.
            if (keepaliveSeconds > 0 && now - lastOutboundAt >= keepaliveIntervalMs(now)) {
                sendKeepalive()
            }

            // Сюда попадаем, когда ближайшее событие уже наступило, но выполнять его нельзя:
            // например, rekey только что провалился и до повтора ещё несколько секунд. Без этой
            // паузы цикл крутится без сна и держит процессор занятым всё окно повтора — а это
            // ровно те моменты, когда сессия восстанавливается после сбоя.
            val untilRetry = (lastRekeyAttemptAt + settings.rekeyRetryMs) - System.currentTimeMillis()
            if (untilRetry > 0) runCatching { Thread.sleep(untilRetry.coerceAtMost(1_000L)) }
        }
    }

    /**
     * Раз в пять минут — честные цифры в журнал: сколько было пробуждений радио и рукопожатий.
     * Без этого «батарея садится» обсуждается догадками, а не фактами.
     */
    private fun logStatsIfDue(now: Long) {
        if (nextStatsAt == 0L) {
            // Первое пробуждение — точка отсчёта, а не строка с нулями.
            nextStatsAt = now + STATS_EVERY_MS
            statsMarkAt = startedAt
            return
        }
        if (now < nextStatsAt) return
        nextStatsAt = now + STATS_EVERY_MS
        // «за 5 мин» было неправдой: в глубоком сне система не даёт потоку проснуться вовремя, и
        // между строками проходило по 19 минут — а подпись оставалась прежней. Длину интервала
        // считаем от прошлой строки, а для первой — от старта туннеля.
        val spanMin = ((now - (if (statsMarkAt == 0L) startedAt else statsMarkAt)) / 60_000).toInt().coerceAtLeast(1)
        statsMarkAt = now
        val idle = if (lastUserTrafficAt == 0L) now - startedAt else now - lastUserTrafficAt
        val extra = vitals?.invoke().orEmpty()
        // Цифры за интервал, а не накопленные: «keepalive 30» за час ничего не говорит о
        // том, что было в эти пять минут.
        val ka = keepalivesSent - keepaliveMark
        val hs = handshakesDone - handshakeMark
        val upKb = (bytesUp - bytesUpMark) / 1024
        val downKb = (bytesDown - bytesDownMark) / 1024
        keepaliveMark = keepalivesSent.toLong()
        handshakeMark = handshakesDone.toLong()
        bytesUpMark = bytesUp
        bytesDownMark = bytesDown
        log(
            "$STATS_PREFIX за $spanMin мин: keepalive $ka, " +
                "рукопожатий $hs, вверх $upKb КБ, вниз $downKb КБ, " +
                "трафика нет ${idle / 1000} с, " +
                Keepalive.describe(keepaliveIntervalMs(now), screenOn(), idle) +
                (if (extra.isNotBlank()) ", $extra" else "")
        )
    }

    /**
     * Как часто шлём keepalive. Раньше здесь было «интервал из конфига, а после двух минут тишины —
     * вдвое реже», и это не работало: тишину мерили по `lastOutboundAt`, который обновляет сам же
     * keepalive, поэтому удвоение не наступало никогда. Теперь решение принимает [Keepalive] по
     * настоящему простою и состоянию экрана.
     */
    private fun keepaliveIntervalMs(now: Long): Long {
        val idleMs = if (lastUserTrafficAt == 0L) Long.MAX_VALUE else now - lastUserTrafficAt
        return Keepalive.intervalMs(config.persistentKeepalive ?: 0, idleMs, screenOn())
    }

    private fun sendKeepalive() {
        val cur = snap ?: return
        val counter = cur.sendCounter.getAndIncrement()
        val pkt = ByteArray(32)
        val pktLen = Wg.encryptTransportInto(cur.peerIndex, cur.session.sendKey, counter, Crypto.EMPTY_AAD, 0, pkt)
        sendTracked(pkt, pktLen)
        keepalivesSent += 1
        // Отметку времени ставим даже при ошибке: иначе таймер будет пытаться слать keepalive
        // вплотную, пока сеть не вернётся.
        lastOutboundAt = System.currentTimeMillis()
    }

    // --------------------------------------------------------------- пересылка

    private fun fail(reason: String): Boolean {
        failureReason = reason
        log("handshake невозможен: $reason")
        return false
    }

    /** Сон таймера до [ms] мс; [kickTimer] будит раньше. Прерывание — штатная остановка, как у sleep. */
    private fun sleepTimer(ms: Long) {
        synchronized(timerWake) {
            if (!timerKicked) timerWake.wait(ms)
            timerKicked = false
        }
    }

    private fun kickTimer() {
        synchronized(timerWake) {
            timerKicked = true
            timerWake.notifyAll()
        }
    }

    private fun tunToUdp() {
        val mtu = config.mtu.coerceIn(576, 1420)
        val buf = ByteArray(mtu)
        val txBuf = ByteArray(mtu + 64)
        while (!stopped) {
            val n = try {
                tunInput.read(buf)
            } catch (e: Exception) {
                -1
            }
            if (n < 0) break
            if (n == 0) {
                // Пустое чтение на неблокирующем дескрипторе — не повод крутить цикл. Если сервис
                // дал способ дождаться данных (poll по tun), спим до пакета; иначе — прежние 20 мс.
                // Ожидание ограничено секундами: остановка закрывает tun, и поток должен выйти сам,
                // даже если система не разбудила его закрытием.
                val waitTun = tunReady
                if (waitTun == null) {
                    runCatching { Thread.sleep(20) }
                } else if (!runCatching { waitTun(TUN_WAIT_MS) }.getOrDefault(false)) {
                    // poll не сработал (дескриптор закрыт или прерван) — не крутимся впустую.
                    if (!stopped) runCatching { Thread.sleep(20) }
                }
                continue
            }
            // Первый пакет после долгой тишины: сессия, скорее всего, уже выброшена сервером
            // (REJECT_AFTER_TIME), и отправлять им бессмысленно. Пересогласовываем здесь, на
            // отправителе: таймер в это время спит и радио не будит, а ожидание ответа (0,2–0,4 с)
            // случается ровно тогда, когда пользователь и так ждёт загрузки.
            //
            // С 1.10.40 — только для просроченной сессии. Раньше отправитель ждал rekey уже со 150 с,
            // пока сессия ещё действовала: на медленной сети пакеты стояли на всё окно рукопожатия
            // при каждой попытке. Действующая сессия везёт пакеты дальше, а rekey делает таймер —
            // если он спал, пока было тихо, будим его.
            val now = System.currentTimeMillis()
            val started = sessionStartedAt
            val age = if (started == 0L) 0L else now - started
            if (age >= settings.rejectAfterMs) {
                rekey()
            } else if (age > settings.rekeyAfterMs) {
                if (lastUserTrafficAt == 0L || now - lastUserTrafficAt >= settings.rekeyAfterMs) {
                    // Сначала отметка «трафик идёт», потом будильник: проснувшись, таймер должен
                    // увидеть трафик, а не тишину, — иначе он снова уснул бы до keepalive.
                    lastUserTrafficAt = now
                    kickTimer()
                }
            }
            // Полностью без замка: читаем volatile-снимок сессии и атомарно берём счётчик.
            val cur = snap
            if (cur == null) {
                // Сессии нет (только что стартовали или идёт rekey) — пакет теряем, но туннель живой.
                runCatching { Thread.sleep(20) }
                continue
            }
            val counter = cur.sendCounter.getAndIncrement()
            val txLen = Wg.encryptTransportInto(cur.peerIndex, cur.session.sendKey, counter, buf, n, txBuf)
            try {
                sendTracked(txBuf, txLen)
                bytesUp += n
                noteUserPacketSent(now)
            } catch (e: Exception) {
                if (!stopped) log("отправка: ${e.javaClass.simpleName}: ${e.message}")
                break
            }
        }
        // tun закрылся — значит, сервис останавливают: гасим и читателя с таймерами.
        stopped = true
    }

    /**
     * Учёт пользовательских пакетов и проверка «а отвечает ли сервер».
     *
     * Раньше мёртвая сессия обнаруживалась только по провалу пересогласования — это две-три
     * минуты, в течение которых интернет «есть», но ничего не открывается. Здесь видно раньше:
     * если ушло [StallDetector.MIN_PACKETS] пакетов и за [StallDetector.WINDOW_MS] не пришло ни
     * одного ответа, соединение мертво. Проверка стоит одно сравнение времени на пакет, никаких
     * таймеров и пробуждений.
     */
    private fun noteUserPacketSent(now: Long = System.currentTimeMillis()) {
        lastUserTrafficAt = now
        if (stallReported) return
        val sent = burstPackets + 1
        burstPackets = sent
        if (sent == 1) burstStartAt = now
        // Мягкий порог раньше жёсткого: мало пакетов без ответа — повод проверить связь, а не рвать.
        if (!suspectReported && onSuspect != null && StallDetector.isSuspect(now, lastRxAt, burstStartAt, sent)) {
            suspectReported = true
            val anchor = maxOf(lastRxAt, burstStartAt)
            val quiet = if (anchor > 0L) (now - anchor) / 1000 else 0L
            runCatching { onSuspect?.invoke("ушло $sent пакетов, ответа нет $quiet с") }
        }
        // По сессии ещё не пришло ни байта данных — ждём меньше (с 1.10.44-beta3, только где включено).
        if (freshStall && bytesDown == 0L && StallDetector.isFreshDead(now, lastRxAt, burstStartAt, sent)) {
            stallReported = true
            freshDead = true
            val reason = StallDetector.explainFresh(now, lastRxAt, burstStartAt, sent)
            log(reason)
            onFatal?.invoke(reason)
            return
        }
        if (!StallDetector.isStalled(now, lastRxAt, burstStartAt, sent)) return
        stallReported = true
        val reason = StallDetector.explain(now, lastRxAt, burstStartAt, sent)
        log(reason)
        onFatal?.invoke(reason)
    }

    companion object {
        /**
         * Строки с этим префиксом — статистика, а не состояние: сервис пишет их в журнал, но не
         * выставляет в уведомление, иначе вместо «туннель поднят» там мелькали бы цифры.
         */
        const val STATS_PREFIX = "статистика:"

        /** Раз в полчаса — достаточно, чтобы увидеть расход, и мало, чтобы не засорять журнал. */
        /**
         * Как часто писать строку статистики.
         *
         * Было 30 минут — и по такой строке нельзя было понять, что происходит: за полчаса
         * смешиваются и простой, и работа, и переподключения. Пять минут дают цифры, по которым
         * видно, что именно жгло процессор и модем.
         */
        private const val STATS_EVERY_MS = 5 * 60_000L

        /**
         * Сколько ждать данных в tun за один заход. Пакет будит поток сразу; это лишь верхняя
         * граница сна, чтобы остановленный plane гарантированно вышел из цикла.
         */
        private const val TUN_WAIT_MS = 5_000L
    }
}
