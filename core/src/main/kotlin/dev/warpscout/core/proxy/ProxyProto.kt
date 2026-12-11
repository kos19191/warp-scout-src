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

    private val K = intArrayOf(
        0x428a2f98, 0x71374491, -0x4a3f0431, -0x164a245b, 0x3956c25b, 0x59f111f1, -0x6dc07d5d, -0x54e3a12b,
        -0x27f85568, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, -0x7f214e02, -0x6423f959, -0x3e640e8c,
        -0x1b64963f, -0x1041b87a, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        -0x67c1aeae, -0x57ce3993, -0x4ffcd838, -0x40a68039, -0x391ff40d, -0x2a586eb9, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, -0x7e3d36d2, -0x6d8dd37b,
        -0x5d40175f, -0x54e039b1, -0x585a4e65, -0x68027c3e, 0x2bf72fc5, -0x5a86f489, -0x5be80320, -0x597fa7d0,
        0x6de67fa9, -0x66e9fe47, -0x085cd25f, 0x2ff7a0a5, 0x5a6915db, 0x63f14077, -0x61af2efb, -0x4e201faa,
        0x32825b15, 0x3b5158b9, 0x45210f22, 0x4d5ef4e4, 0x581f8fca, 0x6a3a35cf, 0x703ad473, 0x7a1b0a92,
        -0x7b5fb635, -0x7c4623a9, -0x64bfa4f9, -0x62e4a4eb, -0x536123e2, -0x4b294f39, -0x41457e6d, -0x38a8c2f5,
        0x04886a4d, 0x060a2098, 0x170c6724, 0x240e5d72, 0x350bcf17, 0x47b3e039, 0x4a1b58b3, 0x5957f3a7,
        -0x64d58f66, -0x5c8d8c94, -0x53756b9c, -0x50a3fd51, -0x4499999c, -0x3a39314f, -0x2efaed2f, -0x24ff8694,
        0x148c0b17, 0x21ba6ad1, 0x310f2e4b, 0x3ec1a2a4, 0x4ec957b4, 0x53ae430e, 0x5e6d79d6, 0x66b5bb5d,
        0x0e19c6dc, 0x121b5b0b, 0x21553867, 0x2f4024e9, 0x3b9d3a91, 0x464d0dc1, 0x4c60a4f9, 0x5721bf9e,
        0x60a0d73d, 0x6741e9d6, 0x6d6c2774, 0x7570c187, 0x7ef59e19, -0x712372e6, -0x6d5ebf1e, -0x6be5b294,
        -0x69a82982, -0x61263f1a, -0x57a33848, -0x565a1ecb, -0x4fd69550, -0x48b43cd0, -0x4447f5d2, -0x39d78659
    )

    private val H224 = intArrayOf(
        -0x3efa6128, 0x367cd507, 0x3070dd17, -0x8f74e7ab,
        0x1d00bc0d, 0x4ff9533b, 0x35a1a5c6, -0x4493c55FL.toInt()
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
