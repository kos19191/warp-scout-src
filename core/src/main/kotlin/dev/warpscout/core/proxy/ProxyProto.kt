package dev.warpscout.core.proxy

/**
 * Протоколы TCP-выходов (этап 2): кадрирование VLESS и Trojan поверх уже установленного
 * (TLS-)сокета. Только то, что нужно клиенту: записать заголовок запроса и снять заголовок
 * ответа VLESS. Дальше по сокету идут чистые байты приложения.
 *
 * VLESS (TCP): ver(0) | uuid(16) | addonLen(0) | cmd(1=TCP) | порт(BE) | atyp | адрес.
 *   Ответ: ver(0) | addonLen(N) | N байт дополнений | дальше полезная нагрузка.
 *   atyp: 1 = IPv4 (4 байта), 2 = домен (1 байт длины + байты), 3 = IPv6 (16 байт).
 *
 * Trojan: hex56(SHA-224(пароль)) | CRLF | cmd(1=CONNECT) | atyp | адрес | порт(BE) | CRLF.
 *   Ответа-заголовка нет: сразу полезная нагрузка. ATYP как у SOCKS5: 1 = IPv4, 3 = домен,
 *   4 = IPv6. SHA-224 — это SHA-256 с другим начальным вектором и усечением до 28 байт;
 *   в стандартной библиотеке Android его нет, поэтому он посчитан здесь сам.
 */
object ProxyProto {

    const val CMD_TCP = 1

    /** Заголовок запроса VLESS для TCP-соединения к [ip]:[port] ([ip] — 4 или 16 байт). */
    fun vlessRequest(uuid: String, ip: ByteArray, port: Int): ByteArray {
        val uid = uuidBytes(uuid)
        val atyp: Byte
        val addr: ByteArray
        when (ip.size) {
            4 -> { atyp = 1; addr = ip }
            16 -> { atyp = 3; addr = ip }
            else -> throw IllegalArgumentException("адрес не IPv4/IPv6")
        }
        val out = ByteArray(1 + 16 + 1 + 1 + 2 + 1 + addr.size)
        var i = 0
        out[i++] = 0 // версия
        System.arraycopy(uid, 0, out, i, 16); i += 16
        out[i++] = 0 // дополнений нет
        out[i++] = CMD_TCP.toByte()
        out[i++] = (port ushr 8).toByte()
        out[i++] = port.toByte()
        out[i++] = atyp
        System.arraycopy(addr, 0, out, i, addr.size)
        return out
    }

    /** Заголовок запроса Trojan (CONNECT) для TCP-соединения к [ip]:[port]. */
    fun trojanRequest(password: String, ip: ByteArray, port: Int): ByteArray {
        val hex = sha224Hex(password.toByteArray(Charsets.UTF_8))
        val atyp: Byte
        val addr: ByteArray
        when (ip.size) {
            4 -> { atyp = 1; addr = ip }
            16 -> { atyp = 4; addr = ip }
            else -> throw IllegalArgumentException("адрес не IPv4/IPv6")
        }
        val head = hex.toByteArray(Charsets.US_ASCII)
        val out = ByteArray(head.size + 2 + 1 + 1 + addr.size + 2 + 2)
        var i = 0
        System.arraycopy(head, 0, out, i, head.size); i += head.size
        out[i++] = '\r'.code.toByte(); out[i++] = '\n'.code.toByte()
        out[i++] = CMD_TCP.toByte()
        out[i++] = atyp
        System.arraycopy(addr, 0, out, i, addr.size); i += addr.size
        out[i++] = (port ushr 8).toByte()
        out[i++] = port.toByte()
        out[i++] = '\r'.code.toByte(); out[i++] = '\n'.code.toByte()
        return out
    }

    /**
     * Снять заголовок ответа VLESS из начала потока: [read] читает ровно b.size байт (блокируясь),
     * false — поток кончился раньше. Возвращает true, когда заголовок снят (версия не проверяется
     * строго: единственная существующая — 0).
     */
    fun skipVlessResponse(read: (ByteArray) -> Boolean): Boolean {
        val head = ByteArray(2)
        if (!read(head)) return false
        val addons = head[1].toInt() and 0xFF
        if (addons > 0) {
            val skip = ByteArray(addons)
            if (!read(skip)) return false
        }
        return true
    }

    /** uuid «xxxxxxxx-xxxx-…» → 16 байт. */
    fun uuidBytes(uuid: String): ByteArray {
        val hex = uuid.replace("-", "")
        require(hex.length == 32) { "uuid должен быть 32 hex-знака" }
        return ByteArray(16) { i ->
            ((Character.digit(hex[i * 2], 16) shl 4) or Character.digit(hex[i * 2 + 1], 16)).toByte()
        }
    }

    // ---------------------------------------------------------------------------- SHA-224

    // Таблица раундов SHA-2 (десятичная запись: hex-литералы 0x8… у Kotlin Long, а не Int).
    private val K = intArrayOf(
        1116352408, 1899447441, -1245643825, -373957723, 961987163, 1508970993, -1841331548, -1424204075,
        -670586216, 310598401, 607225278, 1426881987, 1925078388, -2132889090, -1680079193, -1046744716,
        -459576895, -272742522, 264347078, 604807628, 770255983, 1249150122, 1555081692, 1996064986,
        -1740746414, -1473132947, -1341970488, -1084653625, -958395405, -710438585, 113926993, 338241895,
        666307205, 773529912, 1294757372, 1396182291, 1695183700, 1986661051, -2117940946, -1838011259,
        -1564481375, -1474664885, -1035236496, -949202525, -778901479, -694614492, -200395387, 275423344,
        430227734, 506948616, 659060556, 883997877, 958139571, 1322822218, 1537002063, 1747873779,
        1955562222, 2024104815, -2067236844, -1933114872, -1866530822, -1538233109, -1090935817, -965641998
    )

    private val H224 = intArrayOf(
        -0x3efa6128, 0x367cd507, 0x3070dd17, -0x8f74e7ab,
        0x1d00bc0d, 0x4ff9533b, 0x35a1a5c6, -1140777415
    )

    /** SHA-224 («abc» → 23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7). */
    fun sha224(data: ByteArray): ByteArray {
        val h = H224.copyOf()
        val bitLen = data.size.toLong() * 8
        val padded = data.size + 1 + 8
        val total = (padded + 63) / 64 * 64
        val msg = ByteArray(total)
        System.arraycopy(data, 0, msg, 0, data.size)
        msg[data.size] = 0x80.toByte()
        for (i in 0 until 8) msg[total - 1 - i] = (bitLen ushr (8 * i)).toByte()
        val w = IntArray(64)
        var off = 0
        while (off < total) {
            for (i in 0 until 16) {
                w[i] = ((msg[off + i * 4].toInt() and 0xFF) shl 24) or
                    ((msg[off + i * 4 + 1].toInt() and 0xFF) shl 16) or
                    ((msg[off + i * 4 + 2].toInt() and 0xFF) shl 8) or
                    (msg[off + i * 4 + 3].toInt() and 0xFF)
            }
            for (i in 16 until 64) {
                val s0 = Integer.rotateRight(w[i - 15], 7) xor Integer.rotateRight(w[i - 15], 18) xor (w[i - 15] ushr 3)
                val s1 = Integer.rotateRight(w[i - 2], 17) xor Integer.rotateRight(w[i - 2], 19) xor (w[i - 2] ushr 10)
                w[i] = w[i - 16] + s0 + w[i - 7] + s1
            }
            var a = h[0]; var b = h[1]; var c = h[2]; var d = h[3]
            var e = h[4]; var f = h[5]; var g = h[6]; var hh = h[7]
            for (i in 0 until 64) {
                val s1 = Integer.rotateRight(e, 6) xor Integer.rotateRight(e, 11) xor Integer.rotateRight(e, 25)
                val ch = (e and f) xor (e.inv() and g)
                val t1 = hh + s1 + ch + K[i] + w[i]
                val s0 = Integer.rotateRight(a, 2) xor Integer.rotateRight(a, 13) xor Integer.rotateRight(a, 22)
                val maj = (a and b) xor (a and c) xor (b and c)
                val t2 = s0 + maj
                hh = g; g = f; f = e; e = d + t1
                d = c; c = b; b = a; a = t1 + t2
            }
            h[0] += a; h[1] += b; h[2] += c; h[3] += d
            h[4] += e; h[5] += f; h[6] += g; h[7] += hh
            off += 64
        }
        val out = ByteArray(28)
        for (i in 0 until 7) {
            out[i * 4] = (h[i] ushr 24).toByte()
            out[i * 4 + 1] = (h[i] ushr 16).toByte()
            out[i * 4 + 2] = (h[i] ushr 8).toByte()
            out[i * 4 + 3] = h[i].toByte()
        }
        return out
    }

    fun sha224Hex(data: ByteArray): String {
        val raw = sha224(data)
        val digits = "0123456789abcdef"
        val sb = StringBuilder(56)
        for (b in raw) {
            sb.append(digits[(b.toInt() ushr 4) and 0xF])
            sb.append(digits[b.toInt() and 0xF])
        }
        return sb.toString()
    }
}
