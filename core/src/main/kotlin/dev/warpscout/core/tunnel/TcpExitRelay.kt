package dev.warpscout.core.tunnel

import dev.warpscout.core.dpi.ByteRing
import dev.warpscout.core.dpi.TcpPacket
import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ThreadLocalRandom
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * TCP-рукав своего выхода (1.10.52.13, этап 2): приложения, назначенные прокси-профилю
 * (vless:// / trojan://), ходят через него целиком, даже когда UDP в сети мёртв.
 *
 * Пакеты приложения приходят из своей очереди диспетчера ([PacketQueueIn]) — голые IP. Здесь их
 * встречает свой конец TCP (как в [dev.warpscout.core.dpi.DpiRelay], но без обхода DPI: он
 * разбирает только порт 443 и решает «напрямую или в туннель», а этот рукав отвечает на ЛЮБОМ
 * порту и всё отдаёт в прокси): соединение принимается от имени сервера (SYN-ACK), байты
 * приложения перекладываются в поток прокси ([Connector.open] — там TLS + заголовок VLESS/Trojan
 * и подключение к адресу назначения через сервер), ответы уходят обратно в tun.
 *
 * UDP прокси этого этапа не несут (VLESS/Trojan — TCP-протоколы), поэтому:
 *  • DNS (UDP 53) переводится в DNS-по-TCP к тому же серверу через прокси и обратно — телефон
 *    ничего не замечает, а без DNS не открылось бы вообще ничего;
 *  • остальной UDP (QUIC и прочий) закрывается ответом «порт закрыт» — приложение сразу
 *    переходит на TCP, а не ждёт таймаута. Под белым списком QUIC всё равно мёртв.
 *
 * Свой конец TCP — минимальный, как у DpiRelay: окно без масштабирования, без SACK и меток
 * времени, повтор неподтверждённого «назад на N», тишина закрывает соединение.
 */
class TcpExitRelay(
    /** Пакеты обратно в tun (разделяемый выход диспетчера). */
    private val tunOut: (ByteArray) -> Unit,
    /** Открывает поток к адресу через прокси. */
    private val connector: Connector,
    mtu: Int = 1280,
    /** Имя выхода — для строк журнала. */
    private val name: String = "tcp-выход",
    private val log: (String) -> Unit = {},
    private val clock: () -> Long = System::currentTimeMillis,
    private val timing: Timing = Timing(),
) : PacketTap {

    /** Поток через прокси: уже подключён к адресу назначения (заголовки протокола сняты). */
    interface Duplex {
        /** Сколько прочитано; −1 — сервер закрыл. */
        fun read(b: ByteArray, off: Int, len: Int): Int
        fun write(b: ByteArray, off: Int, len: Int)
        fun close()

        /**
         * Таймаут одного чтения (мс,0 — без таймаута). Реализация может проигнорировать, но
         * потоки без него (DNS-по-TCP при молчащем сервере) виснут вечно — см. dnsOverTcp.
         */
        fun readTimeout(ms: Int) {}
    }

    interface Connector {
        /**
         * Поток к [dst] (4 или 16 байт адреса):[port] через прокси за [timeoutMs].
         * Бросает исключение — соединение приложения получит сброс.
         */
        fun open(dst: ByteArray, port: Int, timeoutMs: Int): Duplex
    }

    /** Лямбда-адаптер: `ConnectorFn { dst, port, ms -> … }` (SAM у Kotlin-интерфейса нет). */
    class ConnectorFn(private val f: (ByteArray, Int, Int) -> Duplex) : Connector {
        override fun open(dst: ByteArray, port: Int, timeoutMs: Int): Duplex = f(dst, port, timeoutMs)
    }

    class Timing(
        /** Подключение к адресу через прокси (TLS к серверу + его выход к адресу). */
        val connectMs: Int = 12_000,
        /** DNS-по-TCP: ответ сервера имён. */
        val dnsMs: Int = 8_000,
        val idleMs: Long = 10 * 60_000L,
        val rtoMinMs: Long = 250,
        val rtoMaxMs: Long = 4000,
        val tickMs: Long = 100,
    )

    private enum class St { SYN_RCVD, OPEN, CLOSED }

    private inner class Flow(
        val key: FlowKey,
        val v6: Boolean,
        val appIp: ByteArray,
        val appPort: Int,
        val srvIp: ByteArray,
        val srvPort: Int,
        val irs: Int,
        val iss: Int,
        val mss: Int,
    ) {
        val lock = ReentrantLock()
        val upData = lock.newCondition()
        val downSpace = lock.newCondition()
        var state = St.SYN_RCVD

        // От приложения к серверу.
        var rcvNxt = irs + 1
        val up = ByteRing(UP_CAP)
        var appFin = false
        var upShut = false
        var advWnd = 0

        // От сервера к приложению: в [down] лежит всё с sndUna, отправленное — до sndNxt.
        var sndUna = iss + 1
        var sndNxt = iss + 1
        var sndMax = iss + 1
        val down = ByteRing(DOWN_CAP)
        var appWnd = 0
        var srvEof = false
        var finSent = false
        var finEver = false
        var finSeq = 0
        var finAcked = false

        var lastSendAt = 0L
        var rto = timing.rtoMinMs
        var retries = 0
        var lastSeen = clock()
        var synAckAt = 0L
        var synAckTries = 0
        var probeAt = 0L

        @Volatile
        var stream: Duplex? = null
        var bytesUp = 0L
        var bytesDown = 0L
    }

    @Volatile
    private var stopped = false

    private val mss4 = (mtu - 40).coerceIn(536, 1460)
    private val mss6 = (mtu - 60).coerceIn(536, 1440)
    private val ipId = AtomicInteger(ThreadLocalRandom.current().nextInt(0x10000))

    private val flows = ConcurrentHashMap<FlowKey, Flow>()

    /** Недавно закрытые соединения → когда: запоздавшие пакеты по ним выбрасываем молча. */
    private val recentClosed = ConcurrentHashMap<FlowKey, Long>()

    private val pool: ExecutorService = Executors.newCachedThreadPool { r ->
        Thread(r, "warpscout-tcp-exit").apply { isDaemon = true }
    }
    private val timer = Thread({ timerLoop() }, "warpscout-tcp-exit-timer").apply { isDaemon = true }

    /** Разбудить таймер: появилось соединение (без соединений он спит, не будя телефон). */
    private val wake = LinkedBlockingQueue<Boolean>()

    // ------------------------------------------------------------------------------- счётчики

    val opened = AtomicLong()
    val failed = AtomicLong()
    val dnsAnswered = AtomicLong()
    val udpClosed = AtomicLong()
    val retransmits = AtomicLong()
    private val bytesUpAll = AtomicLong()
    private val bytesDownAll = AtomicLong()

    /** Сколько соединений разбирается сейчас. */
    val active: Int get() = flows.size

    init {
        timer.start()
    }

    // --------------------------------------------------------------------------- пакеты из tun

    override fun take(packet: ByteArray, len: Int): Boolean {
        if (stopped || len < 1 || len > packet.size) return false
        val v6 = when ((packet[0].toInt() ushr 4) and 0x0F) {
            4 -> false
            6 -> true
            else -> return false
        }
        val proto = if (v6) {
            if (len < 40) return false
            packet[6].toInt() and 0xFF
        } else {
            if (len < 20) return false
            // Фрагменты без портов не разобрать — такие выбрасываем (редкость внутри tun).
            if ((((packet[6].toInt() and 0x3F) shl 8) or (packet[7].toInt() and 0xFF)) != 0) return true
            packet[9].toInt() and 0xFF
        }
        return when (proto) {
            6 -> takeTcp(packet, len)
            17 -> takeUdp(packet, len, v6)
            else -> false
        }
    }

    private fun takeTcp(packet: ByteArray, len: Int): Boolean {
        val key = FlowKey.of(packet, len) ?: return false
        val f = flows[key]
        if (f != null) {
            // Наше соединение: битый пакет выбрасываем, дальше его отдавать некуда.
            TcpPacket.parse(packet, len)?.let { onSegment(f, it) }
            return true
        }
        if (!isNewSyn(packet, len)) {
            val closedAt = recentClosed[key]
            if (closedAt != null && clock() - closedAt < LINGER_MS) return true
            // Сирота: соединение это мы не открывали — поток пошёл на этот выход уже после
            // установки (правило приложения сменилось) или после закрытия рукава. Молча
            // выбрасывать нельзя: приложение ждёт ответа до своего таймаута, а в журнале такое
            // выглядит как «пакетов много, соединений ноль». Как и Opera-рукав, сбрасываем
            // сразу — приложение переподключится новым SYN и заработает.
            TcpPacket.parse(packet, len)?.let { seg -> if (!seg.has(TcpPacket.RST)) emitRst(seg) }
            return true
        }
        if (flows.size >= MAX_FLOWS) return true // переполнены: молча роняем, приложение повторит
        val s = TcpPacket.parse(packet, len) ?: return false
        val mss = if (s.mss > 0) minOf(s.mss, if (s.v6) mss6 else mss4) else 536
        val flow = Flow(
            key, s.v6, s.src, s.sport, s.dst, s.dport,
            irs = s.seq, iss = ThreadLocalRandom.current().nextInt(), mss = mss,
        )
        flows[key] = flow
        opened.incrementAndGet()
        flow.lock.withLock { sendSynAck(flow) }
        if (wake.isEmpty()) wake.offer(true)
        return true
    }

    /** SYN без ACK — новое соединение (любой порт назначения). */
    private fun isNewSyn(packet: ByteArray, len: Int): Boolean {
        val v6 = ((packet[0].toInt() ushr 4) and 0x0F) == 6
        val off = if (v6) 40 else (packet[0].toInt() and 0x0F) * 4
        if (off < 20 || len < off + 14) return false
        val flags = packet[off + 13].toInt() and 0xFF
        return (flags and TcpPacket.SYN) != 0 && (flags and TcpPacket.ACK) == 0
    }

    // ------------------------------------------------------------------------------ UDP и DNS

    private fun takeUdp(packet: ByteArray, len: Int, v6: Boolean): Boolean {
        val off = if (v6) 40 else (packet[0].toInt() and 0x0F) * 4
        if (off < 20 || len < off + 8) return false
        val sport = ((packet[off].toInt() and 0xFF) shl 8) or (packet[off + 1].toInt() and 0xFF)
        val dport = ((packet[off + 2].toInt() and 0xFF) shl 8) or (packet[off + 3].toInt() and 0xFF)
        if (dport != 53) {
            // Не DNS: UDP через этот выход не идёт — закрываем честно, приложение уйдёт на TCP.
            udpClosed.incrementAndGet()
            TcpPacket.portUnreachable(packet, len)?.let { emit(it) }
            return true
        }
        val udpLen = ((packet[off + 4].toInt() and 0xFF) shl 8) or (packet[off + 5].toInt() and 0xFF)
        if (udpLen < 8 || off + udpLen > len) return false
        val ipLen = if (v6) 16 else 4
        val appIp = packet.copyOfRange(if (v6) 8 else 12, (if (v6) 8 else 12) + ipLen)
        val dnsIp = packet.copyOfRange(if (v6) 24 else 16, (if (v6) 24 else 16) + ipLen)
        val payload = packet.copyOfRange(off + 8, off + udpLen)
        if (payload.isEmpty()) return true
        pool.execute {
            runCatching { dnsOverTcp(v6, appIp, sport, dnsIp, payload) }
                .onFailure {
                    // Прокси/сервер имён не ответил — честный «порт закрыт» вместо тишины.
                    TcpPacket.portUnreachable(packet, len)?.let { emit(it) }
                }
        }
        return true
    }

    /** Запрос DNS из tun → DNS-по-TCP к тому же серверу имён через прокси → ответ обратно в tun. */
    private fun dnsOverTcp(v6: Boolean, appIp: ByteArray, appPort: Int, dnsIp: ByteArray, query: ByteArray) {
        val stream = connector.open(dnsIp, 53, timing.dnsMs)
        try {
            // Таймаут чтения обязателен: сервер, принявший соединение, но не отвечающий на
            // запрос, иначе держит поток вечно — в журнале зафиксирован рост числа потоков
            // при молчащем выходе (один вечный поток на каждый запрос приложения).
            stream.readTimeout(timing.dnsMs)
            val head = ByteArray(2)
            head[0] = (query.size ushr 8).toByte()
            head[1] = query.size.toByte()
            stream.write(head, 0, 2)
            stream.write(query, 0, query.size)
            if (!readFull(stream, head)) return
            val n = ((head[0].toInt() and 0xFF) shl 8) or (head[1].toInt() and 0xFF)
            if (n <= 0 || n > 8192) return
            val answer = ByteArray(n)
            if (!readFull(stream, answer)) return
            emit(udpResponse(v6, dnsIp, appIp, 53, appPort, answer))
            dnsAnswered.incrementAndGet()
        } finally {
            runCatching { stream.close() }
        }
    }

    private fun readFull(stream: Duplex, b: ByteArray): Boolean {
        var got = 0
        while (got < b.size) {
            val n = stream.read(b, got, b.size - got)
            if (n < 0) return false
            got += n
        }
        return true
    }

    /** UDP-ответ от [srcIp]:[sport] к [dstIp]:[dport] — с контрольными суммами (IPv6 — обязательной). */
    internal fun udpResponse(v6: Boolean, srcIp: ByteArray, dstIp: ByteArray, sport: Int, dport: Int, payload: ByteArray): ByteArray {
        val udpLen = 8 + payload.size
        val out: ByteArray
        if (v6) {
            out = ByteArray(40 + udpLen)
            out[0] = 0x60
            TcpPacket.put16(out, 4, udpLen)
            out[6] = 17
            out[7] = 64
            System.arraycopy(srcIp, 0, out, 8, 16)
            System.arraycopy(dstIp, 0, out, 24, 16)
        } else {
            out = ByteArray(20 + udpLen)
            out[0] = 0x45
            TcpPacket.put16(out, 2, 20 + udpLen)
            TcpPacket.put16(out, 4, ipId.incrementAndGet() and 0xFFFF)
            out[6] = 0x40 // DF
            out[8] = 64
            out[9] = 17
            System.arraycopy(srcIp, 0, out, 12, 4)
            System.arraycopy(dstIp, 0, out, 16, 4)
            TcpPacket.put16(out, 10, TcpPacket.fold(TcpPacket.sum16(out, 0, 20)))
        }
        val t = if (v6) 40 else 20
        TcpPacket.put16(out, t, sport)
        TcpPacket.put16(out, t + 2, dport)
        TcpPacket.put16(out, t + 4, udpLen)
        System.arraycopy(payload, 0, out, t + 8, payload.size)
        val pseudo = if (v6) {
            TcpPacket.sum16(out, 8, 32) + udpLen.toLong() + 17L
        } else {
            TcpPacket.sum16(out, 12, 8) + 17L + udpLen
        }
        var sum = TcpPacket.fold(pseudo + TcpPacket.sum16(out, t, udpLen))
        if (!v6 && sum == 0) sum = 0xFFFF
        TcpPacket.put16(out, t + 6, sum)
        return out
    }

    // ------------------------------------------------------------------------------ свой TCP

    private fun upWindow(f: Flow): Int = minOf(0xFFFF, f.up.free())

    /** Номер нашего следующего байта для подтверждений: после FIN — за ним. */
    private fun ackSeq(f: Flow): Int = if (f.finSent) f.finSeq + 1 else f.sndNxt

    private fun segment(f: Flow, seq: Int, flags: Int, mss: Int = 0, dataLen: Int = 0, fill: ((ByteArray, Int) -> Unit)? = null): ByteArray {
        val w = upWindow(f)
        f.advWnd = w
        return TcpPacket.build(
            f.v6, f.srvIp, f.appIp, f.srvPort, f.appPort, seq, f.rcvNxt, flags, w,
            mss = mss, ipId = ipId.incrementAndGet(), dataLen = dataLen, fill = fill
        )
    }

    private fun emit(pkt: ByteArray) {
        try {
            tunOut(pkt)
        } catch (e: Exception) {
            // tun закрыт (остановка) — пакет теряется, TCP повторит или соединение закроется само.
        }
    }

    private fun sendSynAck(f: Flow) {
        f.synAckAt = clock()
        emit(segment(f, f.iss, TcpPacket.SYN or TcpPacket.ACK, mss = f.mss))
    }

    /** Сброс сироты (см. takeTcp): мы — тот сервер, к которому шёл пакет; номера — зеркально. */
    private fun emitRst(seg: TcpPacket.Seg) {
        val rstAck = seg.seq + seg.dataLen + (if (seg.has(TcpPacket.FIN)) 1 else 0)
        emit(
            TcpPacket.build(
                seg.v6,
                seg.dst, seg.src,
                seg.dport, seg.sport,
                if (seg.has(TcpPacket.ACK)) seg.ack else 0,
                if (seg.has(TcpPacket.ACK)) 0 else rstAck,
                if (seg.has(TcpPacket.ACK)) TcpPacket.RST else (TcpPacket.RST or TcpPacket.ACK),
                0,
                ipId = ipId.incrementAndGet(),
            )
        )
    }

    private fun sendAck(f: Flow) = emit(segment(f, ackSeq(f), TcpPacket.ACK))

    private fun onSegment(f: Flow, s: TcpPacket.Seg) {
        var startUp = false
        f.lock.withLock {
            if (f.state == St.CLOSED) return
            f.lastSeen = clock()
            if (s.has(TcpPacket.RST)) {
                closeLocked(f, rst = false)
                return
            }
            if (f.state == St.SYN_RCVD) {
                if (s.has(TcpPacket.SYN)) {
                    if (s.seq == f.irs) sendSynAck(f)
                    return
                }
                if (!s.has(TcpPacket.ACK) || s.ack != f.iss + 1) return
                f.state = St.OPEN
                f.appWnd = s.window
                startUp = true
            } else if (s.has(TcpPacket.SYN)) {
                sendAck(f)
                return
            }
            if (s.has(TcpPacket.ACK)) onAck(f, s.ack, s.window)
            if (s.dataLen > 0 || s.has(TcpPacket.FIN)) onData(f, s)
            maybeDone(f)
        }
        if (startUp) {
            try {
                pool.execute { upstream(f) }
            } catch (e: Exception) {
                closeFlow(f, rst = true)
            }
        }
    }

    private fun onAck(f: Flow, ack: Int, wnd: Int) {
        val top = if (f.finEver) f.finSeq + 1 else f.sndMax
        val acked = ack - f.sndUna
        if (acked > 0 && ack - top <= 0) {
            val data = minOf(acked, f.down.size)
            f.down.drop(data)
            f.sndUna += data
            if (f.sndNxt - f.sndUna < 0) f.sndNxt = f.sndUna
            if (f.finEver && ack == f.finSeq + 1) {
                f.finAcked = true
                f.finSent = true
            }
            f.retries = 0
            f.rto = timing.rtoMinMs
            f.lastSendAt = clock()
            f.downSpace.signalAll()
        }
        f.appWnd = wnd
        pump(f)
    }

    private fun onData(f: Flow, s: TcpPacket.Seg) {
        if (f.appFin) {
            sendAck(f)
            return
        }
        var off = s.dataOff
        var len = s.dataLen
        val behind = f.rcvNxt - s.seq
        if (behind > 0) {
            if (behind >= len) {
                // Повтор уже принятого (или прежнего FIN) — только подтвердить.
                sendAck(f)
                return
            }
            off += behind
            len -= behind
        } else if (behind < 0) {
            // Не по порядку: выбрасываем, подтверждение повтором скажет, что ждём.
            sendAck(f)
            return
        }
        val n = if (len > 0) f.up.write(s.data, off, len) else 0
        f.rcvNxt += n
        if (n > 0) f.upData.signalAll()
        if (s.has(TcpPacket.FIN) && n == len) {
            f.appFin = true
            f.rcvNxt += 1
            f.upData.signalAll()
        }
        sendAck(f)
    }

    /** Отправить приложению, сколько позволяет его окно. */
    private fun pump(f: Flow) {
        if (f.state != St.OPEN) return
        var sent = false
        while (true) {
            val inFlight = f.sndNxt - f.sndUna
            val unsent = f.down.size - inFlight
            val usable = f.appWnd - inFlight
            if (unsent <= 0 || usable <= 0) break
            val n = minOf(unsent, usable, f.mss)
            val off = inFlight
            emit(segment(f, f.sndNxt, TcpPacket.ACK or TcpPacket.PSH, dataLen = n) { b, at -> f.down.peek(b, at, off, n) })
            f.sndNxt += n
            if (f.sndNxt - f.sndMax > 0) f.sndMax = f.sndNxt
            sent = true
        }
        if (f.srvEof && !f.finSent && f.down.size == f.sndNxt - f.sndUna) {
            f.finSeq = f.sndNxt
            f.finSent = true
            f.finEver = true
            emit(segment(f, f.finSeq, TcpPacket.FIN or TcpPacket.ACK))
            sent = true
        }
        if (sent) f.lastSendAt = clock()
    }

    /** Окно освободилось заметно — сказать приложению, иначе оно ждёт своего таймера. */
    private fun windowUpdate(f: Flow) {
        val w = upWindow(f)
        if (w - f.advWnd >= minOf(UP_CAP / 4, 8 * f.mss)) sendAck(f)
    }

    private fun maybeDone(f: Flow) {
        if (f.state == St.OPEN && f.appFin && f.upShut && f.srvEof && f.finAcked) closeLocked(f, rst = false)
    }

    private fun closeFlow(f: Flow, rst: Boolean) = f.lock.withLock { closeLocked(f, rst) }

    private fun closeLocked(f: Flow, rst: Boolean) {
        if (f.state == St.CLOSED) return
        if (rst) emit(segment(f, ackSeq(f), TcpPacket.RST or TcpPacket.ACK))
        f.state = St.CLOSED
        f.upData.signalAll()
        f.downSpace.signalAll()
        flows.remove(f.key, f)
        recentClosed[f.key] = clock()
        val s = f.stream
        f.stream = null
        runCatching { s?.close() }
        bytesUpAll.addAndGet(f.bytesUp)
        bytesDownAll.addAndGet(f.bytesDown)
    }

    // ------------------------------------------------------------------- путь через прокси

    private fun upstream(f: Flow) {
        try {
            val stream = connector.open(f.srvIp, f.srvPort, timing.connectMs)
            val owned = f.lock.withLock {
                if (f.state == St.CLOSED) {
                    false
                } else {
                    f.stream = stream
                    true
                }
            }
            if (!owned) {
                runCatching { stream.close() }
                return
            }
            pool.execute { downstream(f, stream) }
            writerLoop(f, stream)
        } catch (e: InterruptedException) {
            closeFlow(f, rst = true)
        } catch (e: Exception) {
            val open = f.lock.withLock { f.state != St.CLOSED }
            if (open) {
                failed.incrementAndGet()
                say(
                    "$name: до ${ipText(f.srvIp)}:${f.srvPort} через прокси не подключился " +
                        "(${e.message?.take(80) ?: e.javaClass.simpleName})"
                )
                closeFlow(f, rst = true)
            }
        }
    }

    /** Следующий кусок для сервера: байт сколько взято, −1 — приложение закончило, −2 — соединение закрыто. */
    private fun nextUp(f: Flow, buf: ByteArray): Int = f.lock.withLock {
        while (f.up.size == 0 && !f.appFin && f.state != St.CLOSED) f.upData.await(1, TimeUnit.SECONDS)
        when {
            f.state == St.CLOSED -> -2
            f.up.size == 0 -> -1
            else -> f.up.read(buf, 0, buf.size).also { n ->
                f.bytesUp += n
                windowUpdate(f)
            }
        }
    }

    private fun writerLoop(f: Flow, s: Duplex) {
        val buf = ByteArray(16 * 1024)
        while (true) {
            val n = nextUp(f, buf)
            if (n == -2) return
            if (n < 0) {
                f.lock.withLock {
                    f.upShut = true
                    maybeDone(f)
                }
                return
            }
            s.write(buf, 0, n)
        }
    }

    private fun downstream(f: Flow, s: Duplex) {
        try {
            val buf = ByteArray(16 * 1024)
            while (true) {
                val room = f.lock.withLock {
                    while (f.down.free() == 0 && f.state != St.CLOSED) f.downSpace.await(1, TimeUnit.SECONDS)
                    if (f.state == St.CLOSED) -1 else f.down.free()
                }
                if (room < 0) return
                val n = s.read(buf, 0, minOf(buf.size, room))
                if (n < 0) {
                    f.lock.withLock {
                        f.srvEof = true
                        pump(f)
                        maybeDone(f)
                    }
                    return
                }
                push(f, buf, n)
            }
        } catch (e: Exception) {
            closeFlow(f, rst = true)
        }
    }

    private fun push(f: Flow, b: ByteArray, n: Int) {
        f.lock.withLock {
            if (f.state == St.CLOSED) return
            val k = f.down.write(b, 0, n)
            f.bytesDown += k
            pump(f)
        }
    }

    // ------------------------------------------------------------------------------- таймер

    /**
     * Таймер: повторы, проба окна, тишина. Часто (раз в [Timing.tickMs]) — только пока есть что
     * повторять; соединения молчат — раз в секунду; соединений нет — спит до первого (батарея:
     * туннель живёт сутками).
     */
    private fun timerLoop() {
        var fast = true
        while (!stopped) {
            try {
                when {
                    flows.isEmpty() -> wake.poll(60, TimeUnit.SECONDS)
                    fast -> Thread.sleep(timing.tickMs)
                    else -> wake.poll(IDLE_TICK_MS, TimeUnit.MILLISECONDS)
                }
            } catch (e: InterruptedException) {
                return
            }
            wake.clear()
            fast = runCatching { tick() }.getOrDefault(true)
        }
    }

    /** Один проход таймера; true — есть что повторять (следующий проход — скоро). */
    private fun tick(): Boolean {
        val now = clock()
        var busy = false
        for (f in flows.values) {
            f.lock.withLock {
                if (f.state == St.CLOSED) return@withLock
                if (f.state == St.SYN_RCVD || f.sndNxt != f.sndUna || (f.finSent && !f.finAcked) || (f.appWnd == 0 && f.down.size > 0)) {
                    busy = true
                }
                if (now - f.lastSeen > timing.idleMs) {
                    closeLocked(f, rst = true)
                    return@withLock
                }
                when (f.state) {
                    St.SYN_RCVD -> if (now - f.synAckAt >= 1000L * (f.synAckTries + 1)) {
                        if (++f.synAckTries > 4) closeLocked(f, rst = false) else sendSynAck(f)
                    }

                    St.OPEN -> {
                        val inFlight = f.sndNxt != f.sndUna
                        val finPending = f.finSent && !f.finAcked
                        if ((inFlight || finPending) && now - f.lastSendAt >= f.rto) {
                            f.sndNxt = f.sndUna
                            if (finPending) f.finSent = false
                            if (f.appWnd == 0) {
                                // Окно приложения закрыто — это не потеря: пробуем окно, не считая повторов.
                                emit(segment(f, f.sndUna - 1, TcpPacket.ACK))
                                f.lastSendAt = now
                            } else {
                                if (++f.retries > MAX_RETRIES) {
                                    closeLocked(f, rst = true)
                                    return@withLock
                                }
                                retransmits.incrementAndGet()
                                f.rto = minOf(f.rto * 2, timing.rtoMaxMs)
                                pump(f)
                                f.lastSendAt = now
                            }
                        } else if (!inFlight && f.appWnd == 0 && f.down.size > 0 && now - f.probeAt >= 1000) {
                            f.probeAt = now
                            emit(segment(f, f.sndUna - 1, TcpPacket.ACK))
                        }
                    }

                    St.CLOSED -> {}
                }
            }
        }
        if (recentClosed.size > 256) recentClosed.entries.removeIf { now - it.value >= LINGER_MS }
        return busy
    }

    // ---------------------------------------------------------------------------- журнал

    private fun say(line: String) = runCatching { log(line) }

    /** Строка для журнала: что прошло через этот выход. */
    fun summary(): String =
        "$name за сессию: соединений ${opened.get()}" +
            (if (failed.get() > 0) ", не подключились через прокси: ${failed.get()}" else "") +
            "; принято ${mb(bytesDownAll.get())}, отправлено ${mb(bytesUpAll.get())}" +
            (if (dnsAnswered.get() > 0) "; ответов DNS по TCP: ${dnsAnswered.get()}" else "") +
            (if (udpClosed.get() > 0) "; UDP закрыт (нужен TCP): ${udpClosed.get()} пакетов" else "") +
            (if (retransmits.get() > 0) "; повторов ${retransmits.get()}" else "")

    override fun close() = stop()

    /** Остановить: все разбираемые соединения закрываются (приложениям — сброс). */
    fun stop() {
        if (stopped) return
        stopped = true
        wake.offer(true)
        flows.values.forEach { closeFlow(it, rst = true) }
        pool.shutdown()
        runCatching { pool.awaitTermination(2, TimeUnit.SECONDS) }
    }

    companion object {
        const val UP_CAP = 32 * 1024
        const val DOWN_CAP = 128 * 1024
        const val MAX_FLOWS = 256
        const val MAX_RETRIES = 8

        /** Проход таймера, когда повторять нечего: только тишину проверить. */
        const val IDLE_TICK_MS = 1000L

        /** Сколько после закрытия выбрасывать запоздавшие пакеты соединения. */
        const val LINGER_MS = 30_000L

        fun ipText(ip: ByteArray): String =
            runCatching { InetAddress.getByAddress(ip).hostAddress }.getOrNull() ?: "?"

        fun mb(bytes: Long): String = when {
            bytes >= 1024L * 1024 -> String.format(java.util.Locale.US, "%.1f МБ", bytes / 1048576.0)
            bytes >= 1024 -> "${bytes / 1024} КБ"
            else -> "$bytes Б"
        }
    }
}
