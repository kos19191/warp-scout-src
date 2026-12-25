package dev.warpscout.core.net.turn

import dev.warpscout.core.model.Endpoint
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.ConcurrentLinkedQueue
import javax.net.ssl.SSLSocketFactory

/**
 * Минимальный TURN-клиент: Allocate → CreatePermission → ChannelBind → ChannelData.
 *
 * Смысл в белых списках: релей стоит на «белом» российском IP, принимает ChannelData по TCP 443
 * и сам отправляет UDP пиру. Так WireGuard-датаграммы доходят до WARP, хотя UDP у абонента режут.
 *
 * Что поддерживается осознанно: TCP (главный путь), TLS (turns:), UDP (если сеть пропускает),
 * long-term credentials с 401-челленджем и повтором с MESSAGE-INTEGRITY.
 * Чего нет: TCP-аллокаций (RFC 6062), IPv6-пиров, квот и приоритетов — для нашей задачи не нужны.
 */
class TurnClient(
    url: String,
    private val user: String = "",
    private val password: String = "",
    private val timeoutMs: Int = 4000,
    private val log: (String) -> Unit = {}
) : AutoCloseable {

    class TurnException(message: String) : RuntimeException(message)

    private val scheme: String
    private val host: String
    private val port: Int

    private var socket: Socket? = null
    private var udp: DatagramSocket? = null
    private var input: InputStream? = null
    private var output: OutputStream? = null

    private var realm: String = ""
    private var nonce: String = ""

    /** Адрес, который выдал релей: снаружи нас видят именно так. */
    var relayed: Endpoint? = null
        private set

    /** Номер связанного канала (0x4000 по умолчанию). */
    var channel: Int = -1
        private set

    private val early = ConcurrentLinkedQueue<ByteArray>()
    private val writeLock = Any()
    private val closed = java.util.concurrent.atomic.AtomicBoolean(false)

    init {
        // Принимаем и наши имена (tcp/tls/udp), и RFC-имена схем (turn/turns).
        val raw = url.substringBefore("://", "tcp").lowercase()
        val rest = if (url.contains("://")) url.substringAfter("://") else url
        scheme = when (raw) {
            "", "turn" -> "tcp"
            "turns" -> "tls"
            else -> raw
        }
        val defaultPort = when (scheme) {
            "udp", "tcp" -> 3478
            "tls" -> 5349
            else -> 3478
        }
        val idx = rest.lastIndexOf(':')
        if (idx > 0 && rest.substring(idx + 1).toIntOrNull() != null) {
            host = rest.substring(0, idx).trim('[', ']')
            port = rest.substring(idx + 1).toInt()
        } else {
            host = rest.trim('[', ']')
            port = defaultPort
        }
    }

    // ------------------------------------------------------------------ соединение

    fun connect() {
        val t0 = System.nanoTime()
        if (scheme == "udp") {
            val s = DatagramSocket()
            s.connect(InetSocketAddress(host, port))
            s.soTimeout = timeoutMs
            udp = s
        } else {
            val raw = Socket()
            raw.tcpNoDelay = true
            raw.connect(InetSocketAddress(host, port), timeoutMs)
            raw.soTimeout = timeoutMs
            val s: Socket = if (scheme == "tls") {
                (SSLSocketFactory.getDefault() as SSLSocketFactory)
                    .createSocket(raw, host, port, true)
            } else raw
            socket = s
            input = s.getInputStream()
            output = s.getOutputStream()
        }
        val ms = (System.nanoTime() - t0) / 1e6
        log("%s://%s:%d подключён за %.0f мс".format(scheme, host, port, ms))
    }

    override fun close() {
        closed.set(true)
        runCatching { socket?.close() }
        runCatching { udp?.close() }
    }

    // ------------------------------------------------------------------ кадры

    private class Frame(val isChannel: Boolean, val channel: Int, val payload: ByteArray, val msg: Stun.Msg?)

    private fun readFrame(timeout: Int): Frame {
        val d = udp
        if (d != null) {
            val buf = ByteArray(4096)
            val packet = DatagramPacket(buf, buf.size)
            d.soTimeout = timeout
            d.receive(packet)
            val data = packet.data.copyOfRange(0, packet.length)
            return decodeDatagram(data)
        }
        val inp = input ?: throw TurnException("нет соединения")
        socket?.soTimeout = timeout
        val first = inp.read()
        if (first < 0) throw TurnException("TURN закрыл соединение")
        // после первого байта ждём остаток кадра дольше: рвать поток на середине нельзя
        socket?.soTimeout = maxOf(timeout, 5000)
        if (Stun.isChannelFrame(first)) {
            val rest = readFully(inp, 3)
            val len = ((rest[1].toInt() and 0xff) shl 8) or (rest[2].toInt() and 0xff)
            val payload = readFully(inp, len)
            val pad = (4 - len % 4) % 4
            if (pad > 0) readFully(inp, pad)
            return Frame(true, ((first and 0x7f) shl 8) or (rest[0].toInt() and 0xff), payload, null)
        }
        val rest = readFully(inp, 19)
        val head = byteArrayOf(first.toByte()) + rest
        val length = ((head[2].toInt() and 0xff) shl 8) or (head[3].toInt() and 0xff)
        val body = readFully(inp, length)
        val msg = Stun.parse(head + body) ?: throw TurnException("битое STUN-сообщение")
        return Frame(false, 0, ByteArray(0), msg)
    }

    private fun decodeDatagram(data: ByteArray): Frame {
        if (data.isEmpty()) throw TurnException("пустая датаграмма")
        val first = data[0].toInt() and 0xff
        if (Stun.isChannelFrame(first)) {
            if (data.size < 4) throw TurnException("короткий ChannelData")
            val ch = ((data[0].toInt() and 0x7f) shl 8) or (data[1].toInt() and 0xff)
            val len = ((data[2].toInt() and 0xff) shl 8) or (data[3].toInt() and 0xff)
            return Frame(true, ch, data.copyOfRange(4, minOf(4 + len, data.size)), null)
        }
        val msg = Stun.parse(data) ?: throw TurnException("битое STUN-сообщение")
        return Frame(false, 0, ByteArray(0), msg)
    }

    private fun readFully(inp: InputStream, n: Int): ByteArray {
        val out = ByteArray(n)
        var off = 0
        while (off < n) {
            val r = inp.read(out, off, n - off)
            if (r < 0) throw TurnException("TURN закрыл соединение на середине кадра")
            off += r
        }
        return out
    }

    private fun write(data: ByteArray) {
        synchronized(writeLock) {
            val d = udp
            if (d != null) {
                d.send(DatagramPacket(data, data.size))
                return
            }
            val out = output ?: throw TurnException("нет соединения")
            out.write(data)
            out.flush()
        }
    }

    // ------------------------------------------------------------------ запросы

    /**
     * Запрос с ожиданием ответа. Indication'ы и данные пира, пришедшие раньше ответа,
     * не выбрасываются: ChannelData складывается в очередь, чтобы потом отдать в [receive].
     */
    private fun request(method: Int, attrs: ByteArray, authRetry: Boolean = true): Stun.Msg {
        val key = if (realm.isNotEmpty()) Stun.longTermKey(user, realm, password) else null
        val txid = Stun.randomTxid()
        // Настоящий TURN требует USERNAME/REALM/NONCE в КАЖДОМ запросе после челленджа,
        // а не только в первом: без них сервер ответит 400 (или снова 401).
        val auth = if (realm.isNotEmpty() && user.isNotEmpty()) {
            Stun.attr(Stun.A_USERNAME, user.toByteArray()) +
                Stun.attr(Stun.A_REALM, realm.toByteArray()) +
                Stun.attr(Stun.A_NONCE, nonce.toByteArray())
        } else ByteArray(0)
        write(Stun.build(method, Stun.C_REQUEST, txid, auth + attrs, key))
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            val left = (deadline - System.currentTimeMillis()).toInt().coerceAtLeast(200)
            val frame = try {
                readFrame(left)
            } catch (e: SocketTimeoutException) {
                continue
            }
            if (frame.isChannel) {
                early.offer(frame.payload)
                continue
            }
            val msg = frame.msg ?: continue
            if (msg.method != method || !msg.txid.contentEquals(txid)) continue
            if (msg.cls == Stun.C_ERROR) {
                val (code, reason) = Stun.errorOf(msg)
                if (code == 401 && authRetry && user.isNotEmpty()) {
                    realm = msg.attr(Stun.A_REALM)?.toString(Charsets.UTF_8) ?: ""
                    nonce = msg.attr(Stun.A_NONCE)?.toString(Charsets.UTF_8) ?: ""
                    log("401 → realm=$realm, повтор с MESSAGE-INTEGRITY")
                    return request(method, attrs, authRetry = false)
                }
                throw TurnException("$method: $code $reason")
            }
            return msg
        }
        throw TurnException("нет ответа на запрос method=0x${method.toString(16)} за $timeoutMs мс")
    }

    // ------------------------------------------------------------------ операции

    /** Allocate: просим релей выдать нам адрес. Возвращает relayed-адрес. */
    fun allocate(lifetimeSec: Int = 600): Endpoint {
        val attrs = Stun.attr(Stun.A_REQUESTED_TRANSPORT, byteArrayOf(0, 0, 0, Stun.TRANSPORT_UDP.toByte())) +
            Stun.attr(Stun.A_LIFETIME, int32(lifetimeSec))
        val msg = request(Stun.M_ALLOCATE, attrs)
        val raw = msg.attr(Stun.A_XOR_RELAYED_ADDRESS)
            ?: throw TurnException("Allocate: нет XOR-RELAYED-ADDRESS")
        val (ip, p) = Stun.parseXorAddress(raw) ?: throw TurnException("Allocate: не разобрал relayed-адрес")
        relayed = Endpoint(ip, p)
        val life = msg.attr(Stun.A_LIFETIME)?.let { readU32(it) } ?: lifetimeSec
        log("allocate ok: relayed=$ip:$p, lifetime=$life с")
        return Endpoint(ip, p)
    }

    fun refresh(lifetimeSec: Int = 600) {
        request(Stun.M_REFRESH, Stun.attr(Stun.A_LIFETIME, int32(lifetimeSec)))
    }

    fun createPermission(ip: String) {
        request(Stun.M_CREATE_PERMISSION, Stun.attr(Stun.A_XOR_PEER_ADDRESS, Stun.xorAddress(ip, 0)))
    }

    fun channelBind(ip: String, peerPort: Int, ch: Int = Stun.CHANNEL_MIN) {
        val attrs = Stun.attr(Stun.A_CHANNEL_NUMBER, byteArrayOf((ch ushr 8).toByte(), ch.toByte(), 0, 0)) +
            Stun.attr(Stun.A_XOR_PEER_ADDRESS, Stun.xorAddress(ip, peerPort))
        request(Stun.M_CHANNEL_BIND, attrs)
        channel = ch
        log("ChannelBind 0x${ch.toString(16)} → $ip:$peerPort")
    }

    /** Отправить датаграмму пиру (WireGuard-пакет) через связанный канал. */
    fun send(payload: ByteArray) {
        val ch = channel
        if (ch < 0) throw TurnException("канал не связан: сначала channelBind()")
        synchronized(writeLock) { write(Stun.channelData(ch, payload)) }
    }

    /**
     * Принять датаграмму от пира. null — за [timeout] ничего не пришло.
     * Данные, пришедшие во время запросов, отдаются из очереди [early].
     */
    fun receive(timeout: Int): ByteArray? {
        early.poll()?.let { return it }
        val deadline = System.currentTimeMillis() + timeout
        while (System.currentTimeMillis() < deadline) {
            if (closed.get()) return null
            val left = (deadline - System.currentTimeMillis()).toInt().coerceAtLeast(100)
            val frame = try {
                readFrame(left)
            } catch (e: SocketTimeoutException) {
                return null
            }
            if (frame.isChannel) return frame.payload
            val msg = frame.msg ?: continue
            if (msg.method == Stun.M_DATA && msg.cls == Stun.C_INDICATION) {
                return msg.attr(Stun.A_DATA)
            }
        }
        return null
    }

    private fun int32(v: Int): ByteArray =
        byteArrayOf((v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())

    private fun readU32(b: ByteArray): Int =
        if (b.size < 4) 0 else
            ((b[0].toInt() and 0xff) shl 24) or ((b[1].toInt() and 0xff) shl 16) or
                ((b[2].toInt() and 0xff) shl 8) or (b[3].toInt() and 0xff)
}
