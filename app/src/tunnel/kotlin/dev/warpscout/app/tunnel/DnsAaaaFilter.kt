package dev.warpscout.app.tunnel

import java.io.InputStream
import java.io.OutputStream
import java.util.Locale

/**
 * Фильтр DNS AAAA-запросов для доменов второго выхода, когда у второго выхода нет IPv6.
 * На такие запросы сразу возвращает пустой DNS-ответ (NOERROR, 0 записей), чтобы браузер
 * шёл по IPv4 через второй выход и не проваливался в IPv6 основного WARP.
 */
internal class DnsAaaaFilterIn(
    private val upstream: InputStream,
    private val tunOut: OutputStream,
    private val shouldFilterHost: (String) -> Boolean
) : InputStream() {

    override fun read(): Int {
        val one = ByteArray(1)
        val n = read(one, 0, 1)
        return if (n <= 0) -1 else one[0].toInt() and 0xFF
    }

    override fun read(b: ByteArray, off: Int, len: Int): Int {
        while (true) {
            val n = upstream.read(b, off, len)
            if (n <= 0) return n
            if (tryFilterAaaa(b, off, n)) continue
            return n
        }
    }

    override fun close() = upstream.close()

    private fun tryFilterAaaa(buf: ByteArray, off: Int, len: Int): Boolean {
        if (len < 28) return false
        val ver = (buf[off].toInt() ushr 4) and 0x0F
        val ipHdrLen: Int
        val proto: Int
        if (ver == 4) {
            ipHdrLen = (buf[off].toInt() and 0x0F) * 4
            if (ipHdrLen < 20 || len < ipHdrLen + 8) return false
            proto = buf[off + 9].toInt() and 0xFF
        } else if (ver == 6) {
            ipHdrLen = 40
            if (len < ipHdrLen + 8) return false
            proto = buf[off + 6].toInt() and 0xFF
        } else {
            return false
        }
        if (proto != 17) return false // UDP
        val udpOff = off + ipHdrLen
        val dstPort = ((buf[udpOff + 2].toInt() and 0xFF) shl 8) or (buf[udpOff + 3].toInt() and 0xFF)
        if (dstPort != 53) return false

        val dnsOff = udpOff + 8
        val dnsLen = len - ipHdrLen - 8
        if (dnsLen < 17) return false
        // QR == 0 (запрос), QDCOUNT >= 1
        if ((buf[dnsOff + 2].toInt() and 0x80) != 0) return false
        val qdCount = ((buf[dnsOff + 4].toInt() and 0xFF) shl 8) or (buf[dnsOff + 5].toInt() and 0xFF)
        if (qdCount != 1) return false

        val parsed = parseQname(buf, dnsOff + 12, dnsOff + dnsLen) ?: return false
        val host = parsed.first
        val qtypeOff = parsed.second
        if (qtypeOff + 4 > dnsOff + dnsLen) return false
        val qtype = ((buf[qtypeOff].toInt() and 0xFF) shl 8) or (buf[qtypeOff + 1].toInt() and 0xFF)
        if (qtype != 28) return false // 28 = AAAA

        if (!shouldFilterHost(host)) return false

        val qEnd = qtypeOff + 4
        val respDnsLen = qEnd - dnsOff
        val respLen = ipHdrLen + 8 + respDnsLen
        val out = ByteArray(respLen)
        System.arraycopy(buf, off, out, 0, respLen)

        if (ver == 4) {
            // Меняем src и dst IPv4
            System.arraycopy(buf, off + 12, out, 16, 4)
            System.arraycopy(buf, off + 16, out, 12, 4)
            // IPv4 checksum = 0, пересчёт
            out[10] = 0
            out[11] = 0
            val csum = ipv4Checksum(out, 0, ipHdrLen)
            out[10] = (csum ushr 8).toByte()
            out[11] = (csum and 0xFF).toByte()
        } else {
            // Меняем src и dst IPv6
            System.arraycopy(buf, off + 8, out, 24, 16)
            System.arraycopy(buf, off + 24, out, 8, 16)
        }

        // Меняем src и dst UDP-порты
        out[ipHdrLen] = buf[udpOff + 2]
        out[ipHdrLen + 1] = buf[udpOff + 3]
        out[ipHdrLen + 2] = buf[udpOff]
        out[ipHdrLen + 3] = buf[udpOff + 1]
        // UDP checksum = 0 (для IPv4 допустимо; для IPv6 посчитаем)
        out[ipHdrLen + 6] = 0
        out[ipHdrLen + 7] = 0
        if (ver == 6) {
            val ucsum = ipv6UdpChecksum(out, ipHdrLen, 8 + respDnsLen)
            out[ipHdrLen + 6] = (ucsum ushr 8).toByte()
            out[ipHdrLen + 7] = (ucsum and 0xFF).toByte()
        }

        // DNS-ответ: QR=1, AA=0, TC=0, RD=copy, RA=1, RCODE=0; AN/NS/AR = 0
        val outDns = ipHdrLen + 8
        val rd = buf[dnsOff + 2].toInt() and 0x01
        out[outDns + 2] = (0x80 or rd).toByte()
        out[outDns + 3] = 0x80.toByte()
        out[outDns + 6] = 0
        out[outDns + 7] = 0
        out[outDns + 8] = 0
        out[outDns + 9] = 0
        out[outDns + 10] = 0
        out[outDns + 11] = 0

        runCatching { synchronized(tunOut) { tunOut.write(out, 0, out.size) } }
        return true
    }

    private fun parseQname(buf: ByteArray, start: Int, limit: Int): Pair<String, Int>? {
        var pos = start
        val sb = StringBuilder()
        while (pos < limit) {
            val l = buf[pos].toInt() and 0xFF
            pos++
            if (l == 0) return sb.toString().lowercase(Locale.ROOT) to pos
            if ((l and 0xC0) != 0 || pos + l > limit) return null
            if (sb.isNotEmpty()) sb.append('.')
            for (i in 0 until l) sb.append((buf[pos + i].toInt() and 0xFF).toChar())
            pos += l
        }
        return null
    }

    private fun ipv4Checksum(buf: ByteArray, off: Int, len: Int): Int {
        var sum = 0
        var i = off
        while (i < off + len) {
            sum += ((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)
            i += 2
        }
        while ((sum ushr 16) != 0) sum = (sum and 0xFFFF) + (sum ushr 16)
        return sum.inv() and 0xFFFF
    }

    private fun ipv6UdpChecksum(pkt: ByteArray, udpOff: Int, udpLen: Int): Int {
        var sum = 0
        // src + dst (32 байта с offset 8)
        var i = 8
        while (i < 40) {
            sum += ((pkt[i].toInt() and 0xFF) shl 8) or (pkt[i + 1].toInt() and 0xFF)
            i += 2
        }
        sum += udpLen
        sum += 17 // UDP
        i = udpOff
        val end = udpOff + udpLen
        while (i + 1 < end) {
            sum += ((pkt[i].toInt() and 0xFF) shl 8) or (pkt[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < end) sum += (pkt[i].toInt() and 0xFF) shl 8
        while ((sum ushr 16) != 0) sum = (sum and 0xFFFF) + (sum ushr 16)
        val res = sum.inv() and 0xFFFF
        return if (res == 0) 0xFFFF else res
    }
}
