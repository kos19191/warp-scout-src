package dev.warpscout.core.masque

import dev.warpscout.core.tunnel.DataProbe
import java.io.InputStream
import java.io.OutputStream
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Data plane MASQUE: тот же контракт, что у WARP-плоскости, но снаружи обычный TLS/443.
 *
 * Зачем отдельный класс: у WireGuard-плоскости есть handshake, rekey и таймеры, а здесь канала
 * два — tun→CONNECT-IP и CONNECT-IP→tun, и вся «криптография» делегирована TLS. Поэтому проще
 * написать маленькую плоскость, чем обрастать флагами внутри [DataPlane].
 *
 * Поток: два цикла. Первый отправляет пакеты из TUN, периодически посылая ICMP-пробу, чтобы
 * сервис мог понять, живёт ли канал. Второй читает капсулы и отдаёт пакеты в TUN.
 */
class MasqueDataPlane(
    private val profile: MasqueEnrollment.Profile,
    private val endpointIp: String,
    private val tunInput: InputStream,
    private val tunOutput: OutputStream,
    private val onTunnelUp: () -> Unit = {},
    private val log: (String) -> Unit = {},
    private val onFatal: (String) -> Unit = {},
    private val connectTimeoutMs: Int = 10_000,
    private val readTimeoutMs: Int = 90_000
) {

    val channel = MasqueChannel(profile, endpointIp, log = log, connectTimeoutMs, readTimeoutMs)

    @Volatile
    var handshakeOk: Boolean = false
        private set

    @Volatile
    var failureReason: String? = null
        private set

    @Volatile
    var stopped: Boolean = false
        private set

    val bytesUp: Long get() = channel.bytesUp.get()
    val bytesDown: Long get() = channel.bytesDown.get()

    private val stopRequested = AtomicBoolean(false)
    private val fatalSent = AtomicBoolean(false)
    private val up = CountDownLatch(1)
    private val probeReplies = AtomicLong(0)

    /** Получен хотя бы один пакет из туннеля — значит канал реально двусторонний. */
    private val gotDownlink = AtomicBoolean(false)
    /** Порт и номер DNS-пробы, чтобы узнать её ответ среди обычного трафика. */
    @Volatile
    private var probePort: Int = 0
    @Volatile
    private var probeTxId: Int = 0

    fun stop() {
        stopped = true
        stopRequested.set(true)
        runCatching { channel.close() }
    }

    fun awaitTunnelUp(timeoutMs: Long): Boolean =
        runCatching { up.await(timeoutMs, TimeUnit.MILLISECONDS) }.getOrDefault(false)

    /** Основной цикл: поднимает канал и держит оба направления до остановки. */
    fun run() {
        try {
            channel.open()
        } catch (e: Exception) {
            failureReason = e.message ?: e.javaClass.simpleName
            log("MASQUE: не удалось поднять канал: $failureReason")
            up.countDown()
            return
        }
        handshakeOk = true
        up.countDown()
        onTunnelUp()

        // Активная проба сразу после CONNECT-IP: без неё канал «подключён», но молчит, пока
        // какое-нибудь приложение не отправит пакет. На пустом рабочем столе это выглядит как
        // «туннель есть, интернета нет», а проверка связи в интерфейсе показывает ложный обрыв.
        startDnsProbe()

        val uploader = Thread({
            val buf = ByteArray(65_535)
            while (!stopped) {
                val n = try {
                    tunInput.read(buf)
                } catch (_: Exception) {
                    -1
                }
                if (n <= 0) break
                runCatching { channel.sendPacket(buf.copyOf(n)) }
                    .onFailure { if (!stopRequested.get()) log("MASQUE: отправка не удалась: ${it.message}") }
            }
            // tun закрылся — значит, туннель останавливают.
            if (!stopped) fatal("поток из TUN завершился")
        }, "ws-masque-up").apply { isDaemon = true; start() }

        try {
            while (!stopped) {
                val packet = channel.receive() ?: break
                val port = probePort
                if (port != 0 && DataProbe.isReply(packet, port, probeTxId)) {
                    // Ответ на нашу пробу — доказательство, что данные идут в обе стороны.
                    probeReplies.incrementAndGet()
                    gotDownlink.set(true)
                    log("MASQUE: канал двусторонний (ответ на DNS-пробу ${packet.size} Б)")
                    continue
                }
                gotDownlink.set(true)
                runCatching { tunOutput.write(packet) }
                    .onFailure { log("MASQUE: запись в TUN не удалась: ${it.message}") }
            }
        } catch (e: Exception) {
            if (!stopRequested.get()) log("MASQUE: канал прервался: ${e.message}")
        } finally {
            stop()
            runCatching { uploader.interrupt() }
        }
        if (!stopRequested.get() && fatalSent.compareAndSet(false, true)) {
            onFatal(failureReason ?: "канал MASQUE закрыт")
        }
    }

    /**
     * Три DNS-запроса к 1.1.1.1 внутри туннеля (0 / 1,5 / 3,5 с).
     *
     * Зачем: сразу после CONNECT-IP канал не отправляет ничего, пока не появится трафик от
     * приложений. На пустом экране провайдер не видит активности, сервис считает, что трафика
     * нет, и переключает точку. Проба заставляет канал «ожить» и подтверждает, что пакеты
     * действительно доходят в обе стороны.
     */
    private fun startDnsProbe() {
        val src = DataProbe.ipv4Of(profile.clientIpv4) ?: return
        val port = DataProbe.randomPort(java.security.SecureRandom())
        val txId = java.security.SecureRandom().nextInt(0x10000)
        probePort = port
        probeTxId = txId
        Thread({
            val delaysMs = longArrayOf(0L, 1_500L, 3_500L)
            for (delay in delaysMs) {
                if (delay > 0L) {
                    try {
                        Thread.sleep(delay)
                    } catch (e: InterruptedException) {
                        return@Thread
                    }
                }
                if (stopped || gotDownlink.get()) return@Thread
                val query = runCatching { DataProbe.dnsQuery(src, port, txId) }.getOrNull() ?: return@Thread
                runCatching { channel.sendPacket(query) }
                    .onFailure { log("MASQUE: проба не отправилась: ${it.message}") }
            }
        }, "ws-masque-probe").apply { isDaemon = true; start() }
    }

    private fun fatal(reason: String) {
        if (stopped) return
        failureReason = reason
        stop()
        if (fatalSent.compareAndSet(false, true)) onFatal(reason)
    }

    companion object {
        /**
         * Проверяет профиль: ключи, адреса и endpoint на месте. UI вызывает это до включения,
         * чтобы не показывать «подключено», когда регистрация не проходила.
         */
        fun validate(profileJson: String): String? {
            if (profileJson.isBlank()) return "профиль MASQUE не создан — нажмите «Зарегистрировать устройство»"
            val parsed = runCatching { MasqueEnrollment.Profile.parse(profileJson) }.getOrNull()
                ?: return "профиль MASQUE повреждён — зарегистрируйте устройство заново"
            if (!parsed.looksValid()) return "профиль MASQUE неполон — зарегистрируйте устройство заново"
            return null
        }
    }
}
