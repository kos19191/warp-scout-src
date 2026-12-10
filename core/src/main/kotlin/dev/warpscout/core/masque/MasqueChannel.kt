package dev.warpscout.core.masque

import java.io.EOFException
import java.io.IOException
import java.io.InputStream

/**
 * Канал MASQUE CONNECT-IP: HTTP/2-поток, в теле которого едут IP-пакеты.
 *
 * Формат тела (RFC 9297 capsules поверх RFC 9484 CONNECT-IP):
 *   varint(type=0 DATAGRAM) · varint(length) · IP-пакет
 * То есть это не WireGuard и не UDP: внутри TLS+HTTP/2 просто передаются готовые
 * IP-пакеты, а шифрование и аутентификацию делает TLS.
 *
 * Почему это важно для РФ: WARP по WireGuard — это UDP на 2408/500/1701, и провайдер
 * с «белым списком» его не пропускает. Здесь снаружи обычный HTTPS/443.
 */
class MasqueChannel(
    private val profile: MasqueEnrollment.Profile,
    private val endpointIp: String,
    private val log: (String) -> Unit = {},
    private val connectTimeoutMs: Int = 10_000,
    private val readTimeoutMs: Int = 60_000
) : IpPacketChannel {

    @Volatile
    private var h2: Http2Stream? = null

    @Volatile
    private var closed = false

    val bytesUp = java.util.concurrent.atomic.AtomicLong(0)
    val bytesDown = java.util.concurrent.atomic.AtomicLong(0)

    /** Поднимает TLS + HTTP/2 и подтверждает CONNECT-IP. Бросает исключение, если сервер отказал. */
    fun open() {
        val ssl = MasqueTls.connect(
            endpointHost = profile.endpointHost,
            endpointIp = endpointIp,
            profile = profile,
            connectTimeoutMs = connectTimeoutMs,
            readTimeoutMs = readTimeoutMs,
            log = log
        )
        val stream = Http2Stream(ssl, log = log)
        val accepted = stream.connect(
            authority = MasqueTls.CONNECT_AUTHORITY,
            path = "/",
            extraHeaders = listOf("cf-connect-proto" to "cf-connect-ip", "pq-enabled" to "false")
        )
        if (!accepted) {
            runCatching { stream.close() }
            throw IOException("Cloudflare не принял CONNECT-IP (нет :status 200)")
        }
        h2 = stream
        log("MASQUE: CONNECT-IP установлен через $endpointIp:443 (TLS+HTTP/2, без WireGuard)")
    }

    override fun sendPacket(packet: ByteArray) {
        val stream = h2 ?: throw IOException("MASQUE-канал не открыт")
        val ip = packet.copyOf()
        prepareIpPacket(ip)
        val out = java.io.ByteArrayOutputStream(ip.size + 8)
        writeVarint(out, CAPSULE_DATAGRAM)
        writeVarint(out, ip.size.toLong())
        out.write(ip)
        stream.send(out.toByteArray())
        bytesUp.addAndGet(ip.size.toLong())
    }

    /** Блокирующее чтение следующего IP-пакета; null — канал закрыт. */
    fun receive(): ByteArray? {
        val stream = h2 ?: return null
        while (!closed) {
            val chunk = stream.readData() ?: return null
            var offset = 0
            while (offset < chunk.size) {
                val typeRes = readVarint(chunk, offset) ?: return null
                offset = typeRes.second
                val lenRes = readVarint(chunk, offset) ?: throw IOException("оборванная длина капсулы MASQUE")
                offset = lenRes.second
                val length = lenRes.first
                if (length > MAX_CAPSULE) throw IOException("капсула MASQUE слишком велика: $length")
                if (typeRes.first != CAPSULE_DATAGRAM) {
                    offset += length.toInt()
                    continue
                }
                if (offset + length > chunk.size) throw IOException("капсула MASQUE короче заявленного")
                val packet = chunk.copyOfRange(offset, offset + length.toInt())
                offset += length.toInt()
                if (isIpPacket(packet)) {
                    bytesDown.addAndGet(packet.size.toLong())
                    return packet
                }
                log("MASQUE: пропущен некорректный IP-пакет")
            }
        }
        return null
    }

    override fun close() {
        if (closed) return
        closed = true
        runCatching { h2?.close() }
        h2 = null
    }

    /** TTL/hop-limit уменьшаем и пересчитываем контрольную сумму IPv4 — как требует CONNECT-IP. */
    private fun prepareIpPacket(packet: ByteArray) {
        if (!isIpPacket(packet)) throw IOException("не IP-пакет для CONNECT-IP")
        when ((packet[0].toInt() ushr 4) and 0x0F) {
            4 -> {
                val ttl = packet[8].toInt() and 0xFF
                if (ttl <= 1) throw IOException("IPv4 TTL исчерпан")
                packet[8] = (ttl - 1).toByte()
                val headerLength = (packet[0].toInt() and 0x0F) * 4
                packet[10] = 0
                packet[11] = 0
                var sum = 0L
                var i = 0
                while (i < headerLength) {
                    sum += ((packet[i].toInt() and 0xFF) shl 8) + (packet[i + 1].toInt() and 0xFF)
                    i += 2
                }
                while (sum ushr 16 != 0L) sum = (sum and 0xFFFF) + (sum ushr 16)
                val checksum = sum.toInt().inv() and 0xFFFF
                packet[10] = (checksum ushr 8).toByte()
                packet[11] = checksum.toByte()
            }
            6 -> {
                val hop = packet[7].toInt() and 0xFF
                if (hop <= 1) throw IOException("IPv6 hop limit исчерпан")
                packet[7] = (hop - 1).toByte()
            }
        }
    }

    private fun isIpPacket(packet: ByteArray): Boolean {
        if (packet.isEmpty()) return false
        return when ((packet[0].toInt() ushr 4) and 0x0F) {
            4 -> if (packet.size < 20) false else {
                val ihl = (packet[0].toInt() and 0x0F) * 4
                val total = ((packet[2].toInt() and 0xFF) shl 8) or (packet[3].toInt() and 0xFF)
                ihl >= 20 && total >= ihl && total <= packet.size
            }
            6 -> if (packet.size < 40) false else {
                val payload = ((packet[4].toInt() and 0xFF) shl 8) or (packet[5].toInt() and 0xFF)
                40 + payload <= packet.size
            }
            else -> false
        }
    }

    private fun writeVarint(out: java.io.ByteArrayOutputStream, value: Long) {
        when {
            value < 64 -> out.write(value.toInt())
            value < 16384 -> out.write(((value.toInt() or 0x4000) ushr 8) and 0xFF).also { out.write((value.toInt() or 0x4000) and 0xFF) }
            value < (1L shl 30) -> {
                val v = (value.toInt() or 0x80000000.toInt())
                out.write((v ushr 24) and 0xFF)
                out.write((v ushr 16) and 0xFF)
                out.write((v ushr 8) and 0xFF)
                out.write(v and 0xFF)
            }
            else -> {
                val v = value or Long.MIN_VALUE
                out.write(((v ushr 56) and 0xFF).toInt())
                out.write(((v ushr 48) and 0xFF).toInt())
                out.write(((v ushr 40) and 0xFF).toInt())
                out.write(((v ushr 32) and 0xFF).toInt())
                out.write(((v ushr 24) and 0xFF).toInt())
                out.write(((v ushr 16) and 0xFF).toInt())
                out.write(((v ushr 8) and 0xFF).toInt())
                out.write((v and 0xFF).toInt())
            }
        }
    }

    /** Возвращает значение и следующий offset; null — данных не хватает. */
    private fun readVarint(buf: ByteArray, offset: Int): Pair<Long, Int>? {
        if (offset >= buf.size) return null
        val first = buf[offset].toInt() and 0xFF
        val width = 1 shl (first ushr 6)
        if (offset + width > buf.size) return null
        var value = (first and 0x3F).toLong()
        for (i in 1 until width) {
            value = (value shl 8) or (buf[offset + i].toLong() and 0xFF)
        }
        return value to (offset + width)
    }

    companion object {
        private const val CAPSULE_DATAGRAM = 0L
        private const val MAX_CAPSULE = 65_535L
    }
}
