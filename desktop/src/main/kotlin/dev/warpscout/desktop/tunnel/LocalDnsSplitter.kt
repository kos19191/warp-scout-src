package dev.warpscout.desktop.tunnel

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Локальный DNS-разделитель зон (1.10.79, для пресета «Обход РФ»).
 *
 * Зачем: в туннеле DNS-серверы — зарубежные (Cloudflare/Google). Через них `yandex.ru` и другие
 * российские зоны разрешаются в **зарубежный** узел CDN, и Яндекс показывает «чужой» регион: другой
 * город в погоде, другая выдача, иногда капча. С российским сервером (Яндекс 77.88.8.8) тот же домен
 * отдаёт узел вашего региона.
 *
 * Почему не «просто поставить 77.88.8.8 в настройки»: тогда через него пойдут и зарубежные домены, а
 * это и медленно, и обратно же «не тот» ответ, зато с риском подмены со стороны провайдера. Поэтому
 * разделяем по зонам:
 *  • домены из [RU_ZONES] и их поддомены → `77.88.8.8`, минуя туннель (в пресете «Обход РФ» этот
 *    адрес и так идёт через физическую карту);
 *  • всё остальное → обычные DNS из настроек (через туннель).
 *
 * Windows спрашивает наш 127.0.0.1 первым, а если мы не ответили за [UPSTREAM_TIMEOUT_MS] — уходит к
 * следующему серверу из списка. Поэтому «разделитель не поднялся» или «российский сервер молчит» не
 * ломает интернет: просто ответит обычный путь, как раньше.
 *
 * UDP и только UDP: этого достаточно системному резолверу Windows, а TCP-фолбэк (большие ответы)
 * уйдёт напрямую к следующему серверу из списка.
 */
class LocalDnsSplitter(
    private val settings: List<String>,
    private val ruZones: List<String> = RU_ZONES,
    private val ruUpstream: List<String> = listOf("77.88.8.8", "77.88.8.1"),
    private val log: (String) -> Unit = {}
) {

    private val stopped = AtomicBoolean(false)
    private var socket: DatagramSocket? = null
    private var thread: Thread? = null
    private val ready = CountDownLatch(1)

    /** Сколько запросов ушло к российскому серверу и сколько — к обычному. */
    val ruQueries = AtomicLong(0)
    val normalQueries = AtomicLong(0)
    val failures = AtomicLong(0)

    /** Порт, на котором реально слушаем (после [start]); 0 — не поднялись. */
    @Volatile
    var port: Int = 0
        private set

    /**
     * Поднять разделитель. Возвращает true, если он слушает и его можно ставить первым DNS
     * для Wintun-адаптера. Ошибка не фатальна: вызывающий просто не добавляет 127.0.0.1.
     */
    fun start(waitMs: Long = 1500L): Boolean {
        val s = runCatching { DatagramSocket(0, InetAddress.getByName("127.0.0.1")) }.getOrNull() ?: run {
            log("[DNS] Не удалось занять локальный порт для разделителя зон — работаю без него")
            return false
        }
        socket = s
        port = s.localPort
        thread = Thread({ loop(s) }, "ws-dns-splitter").apply { isDaemon = true; start() }
        ready.await(waitMs, TimeUnit.MILLISECONDS)
        return port > 0
    }

    fun stop() {
        if (!stopped.compareAndSet(false, true)) return
        runCatching { socket?.close() }
        runCatching { thread?.join(300L) }
        port = 0
    }

    private fun loop(s: DatagramSocket) {
        val buf = ByteArray(1500)
        ready.countDown()
        while (!stopped.get()) {
            try {
                val req = DatagramPacket(buf, buf.size)
                s.receive(req)
                val query = req.data.copyOfRange(req.offset, req.offset + req.length)
                // Отвечаем в отдельном потоке: медленный российский сервер не должен блокировать
                // остальные запросы (браузер шлёт их десятками).
                Thread({ answer(s, req.address, req.port, query) }, "ws-dns-answer").apply {
                    isDaemon = true
                    start()
                }
            } catch (_: Exception) {
                if (stopped.get()) break
            }
        }
    }

    private fun answer(s: DatagramSocket, clientIp: InetAddress, clientPort: Int, query: ByteArray) {
        val name = questionName(query)
        val toRu = name != null && isRussianZone(name)
        val zone = if (toRu) ruUpstream else settings
        if (toRu) ruQueries.incrementAndGet() else normalQueries.incrementAndGet()
        val reply = forward(query, zone)
        if (reply == null) {
            // Молчим: Windows спросит следующий сервер из списка. Так «наш» сбой не превращается в
            // «интернета нет».
            failures.incrementAndGet()
            return
        }
        runCatching {
            s.send(DatagramPacket(reply, reply.size, clientIp, clientPort))
        }
    }

    private fun forward(query: ByteArray, servers: List<String>): ByteArray? {
        for (server in servers) {
            val ip = InetAddress.getByName(server)
            runCatching {
                DatagramSocket().use { up ->
                    up.soTimeout = UPSTREAM_TIMEOUT_MS
                    up.send(DatagramPacket(query, query.size, ip, 53))
                    val buf = ByteArray(4096)
                    val dp = DatagramPacket(buf, buf.size)
                    up.receive(dp)
                    return dp.data.copyOfRange(0, dp.length)
                }
            }
        }
        return null
    }

    /** Имя из первого вопроса запроса (в нижнем регистре, без завершающей точки). */
    fun questionName(query: ByteArray): String? {
        if (query.size < 13) return null
        val sb = StringBuilder()
        var off = 12
        while (off < query.size) {
            val len = query[off].toInt() and 0xFF
            if (len == 0) break
            if (len > 63 || off + 1 + len > query.size) return null
            if (sb.isNotEmpty()) sb.append('.')
            sb.append(String(query, off + 1, len, Charsets.US_ASCII))
            off += 1 + len
        }
        return sb.toString().lowercase().ifBlank { null }
    }

    /** Российская зона или её поддомен. */
    fun isRussianZone(name: String): Boolean {
        val n = name.lowercase().trimEnd('.')
        return ruZones.any { zone -> n == zone || n.endsWith(".$zone") }
    }

    companion object {
        /** Сколько ждём ответа от вышестоящего сервера, прежде чем промолчать. */
        const val UPSTREAM_TIMEOUT_MS = 1200

        /**
         * Зоны, которые должны разрешаться российским сервером: домены крупных российских сервисов
         * и их CDN. Список намеренно короткий и стабильный — он нужен только для «правильного
         * региона», а не для полноты интернета.
         */
        val RU_ZONES = listOf(
            "yandex.ru", "yandex.net", "yandex.com", "ya.ru", "yastatic.net", "yandexcloud.net",
            "mail.ru", "vk.com", "vk.ru", "userapi.com", "vk-cdn.net",
            "ozon.ru", "wildberries.ru", "avito.ru", "rutube.ru", "kinopoisk.ru", "dzen.ru",
            "sber.ru", "sberbank.ru", "tinkoff.ru", "tbank.ru", "alfabank.ru", "vtb.ru", "gazprombank.ru",
            "gosuslugi.ru", "mos.ru", "nalog.gov.ru", "nalog.ru", "rt.ru", "2gis.ru", "2gis.com",
            "rambler.ru", "livejournal.com", "habr.com", "ria.ru", "lenta.ru", "rbc.ru",
            "mts.ru", "megafon.ru", "beeline.ru", "t2.ru", "tele2.ru",
            "yandex-team.ru", "turbopages.org", "auto.ru", "realty.yandex.ru"
        )
    }
}
