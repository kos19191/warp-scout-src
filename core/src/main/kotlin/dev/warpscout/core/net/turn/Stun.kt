package dev.warpscout.core.net.turn

import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * STUN/TURN (RFC 5389 + RFC 8656) — ровно та часть, которая нужна, чтобы протащить
 * WireGuard-датаграммы через TURN-релей разрешённого российского сервиса.
 *
 * Зачем: в режиме «белых списков» мобильный оператор режет UDP целиком, а TCP 443 к
 * разрешённым адресам пропускает. TURN стоит на «белом» IP, принимает у нас ChannelData
 * по TCP и сам отправляет UDP пиру — то есть WARP-эндпоинту.
 *
 * Здесь только кодирование/декодирование; сеть и состояние — в [TurnClient].
 */
object Stun {

    const val MAGIC = 0x2112A442

    // методы
    const val M_BINDING = 0x001
    const val M_ALLOCATE = 0x003
    const val M_REFRESH = 0x004
    const val M_SEND = 0x006
    const val M_DATA = 0x007
    const val M_CREATE_PERMISSION = 0x008
    const val M_CHANNEL_BIND = 0x009

    // классы сообщений
    const val C_REQUEST = 0
    const val C_INDICATION = 1
    const val C_SUCCESS = 2
    const val C_ERROR = 3

    // атрибуты
    const val A_MAPPED_ADDRESS = 0x0001
    const val A_USERNAME = 0x0006
    const val A_MESSAGE_INTEGRITY = 0x0008
    const val A_ERROR_CODE = 0x0009
    const val A_CHANNEL_NUMBER = 0x000C
    const val A_LIFETIME = 0x000D
    const val A_XOR_PEER_ADDRESS = 0x0012
    const val A_DATA = 0x0013
    const val A_REALM = 0x0014
    const val A_NONCE = 0x0015
    const val A_XOR_RELAYED_ADDRESS = 0x0016
    const val A_REQUESTED_TRANSPORT = 0x0019
    const val A_XOR_MAPPED_ADDRESS = 0x0020

    /** Первый допустимый номер канала (0x4000..0x7FFF). */
    const val CHANNEL_MIN = 0x4000

    /** REQUESTED-TRANSPORT для UDP. */
    const val TRANSPORT_UDP = 17

    /** Значение MESSAGE-INTEGRITY: 20 байт HMAC-SHA1 + 4 байта заголовка атрибута. */
    const val MESSAGE_INTEGRITY_SIZE = 24

    data class Attr(val type: Int, val value: ByteArray) {
        // data class с ByteArray: равенство по содержимому, иначе массивы сравниваются по ссылке
        override fun equals(other: Any?): Boolean =
            other is Attr && type == other.type && value.contentEquals(other.value)

        override fun hashCode(): Int = 31 * type + value.contentHashCode()
    }

    data class Msg(val method: Int, val cls: Int, val txid: ByteArray, val attrs: List<Attr>) {
        fun attr(type: Int): ByteArray? = attrs.firstOrNull { it.type == type }?.value
        fun has(type: Int) = attrs.any { it.type == type }
    }

    /**
     * Тип сообщения: метод раскладывается по двум «зубцам» битов, класс — в два бита.
     * Проверяется в SelfCheck на всех парах, которые мы используем.
     */
    fun type(method: Int, cls: Int): Int =
        ((method and 0x0F80) shl 2) or ((method and 0x0070) shl 1) or (method and 0x000F) or
            ((cls and 0x2) shl 7) or ((cls and 0x1) shl 4)

    fun methodOf(type: Int): Int =
        (type and 0x000F) or ((type and 0x00E0) ushr 1) or ((type and 0x3E00) ushr 2)

    fun classOf(type: Int): Int = ((type ushr 7) and 0x2) or ((type ushr 4) and 0x1)

    /** RFC 5389 §15.4: key = MD5(username ":" realm ":" password) для long-term credentials. */
    fun longTermKey(user: String, realm: String, password: String): ByteArray =
        MessageDigest.getInstance("MD5").digest("$user:$realm:$password".toByteArray())

    fun hmacSha1(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA1")
        mac.init(SecretKeySpec(key, "HmacSHA1"))
        return mac.doFinal(data)
    }

    fun pad4(b: ByteArray): ByteArray {
        val pad = (4 - b.size % 4) % 4
        return if (pad == 0) b else b + ByteArray(pad)
    }

    fun attr(type: Int, value: ByteArray): ByteArray {
        val out = ByteArrayOutputStream(4 + value.size + 3)
        out.write(type ushr 8); out.write(type and 0xff)
        out.write(value.size ushr 8); out.write(value.size and 0xff)
        out.write(pad4(value))
        return out.toByteArray()
    }

    /** MESSAGE-INTEGRITY считается по длине, включающей сам атрибут (он всегда последний у нас). */
    fun build(method: Int, cls: Int, txid: ByteArray = randomTxid(), attrs: ByteArray = ByteArray(0),
              key: ByteArray? = null): ByteArray {
        var body = attrs
        if (key != null) {
            val hdr = header(type(method, cls), body.size + MESSAGE_INTEGRITY_SIZE, txid)
            val mac = hmacSha1(key, hdr + body)
            body = body + attr(A_MESSAGE_INTEGRITY, mac)
        }
        return header(type(method, cls), body.size, txid) + body
    }

    fun parse(data: ByteArray): Msg? {
        if (data.size < 20) return null
        val t = u16(data, 0)
        val length = u16(data, 2)
        if (u32(data, 4) != MAGIC) return null
        val txid = data.copyOfRange(8, 20)
        val attrs = ArrayList<Attr>()
        var off = 20
        val end = minOf(data.size, 20 + length)
        while (off + 4 <= end) {
            val type = u16(data, off)
            val len = u16(data, off + 2)
            off += 4
            if (off + len > data.size) break
            attrs.add(Attr(type, data.copyOfRange(off, off + len)))
            off += len + ((4 - len % 4) % 4)
        }
        return Msg(methodOf(t), classOf(t), txid, attrs)
    }

    /** Код и причина ошибки из ERROR-CODE. */
    fun errorOf(msg: Msg): Pair<Int, String> {
        val v = msg.attr(A_ERROR_CODE) ?: return 0 to ""
        if (v.size < 4) return 0 to ""
        val code = (v[2].toInt() and 0x07) * 100 + (v[3].toInt() and 0xff)
        val reason = String(v, 4, v.size - 4, Charsets.UTF_8)
        return code to reason
    }

    /** XOR-PEER-ADDRESS / XOR-RELAYED-ADDRESS для IPv4. */
    fun xorAddress(ip: String, port: Int): ByteArray {
        val addr = InetAddress.getByName(ip).address
        require(addr.size == 4) { "только IPv4: $ip" }
        val out = ByteArray(8)
        out[1] = 0x01                                     // family = IPv4
        val xport = port xor (MAGIC ushr 16)
        out[2] = (xport ushr 8).toByte(); out[3] = xport.toByte()
        val magic = byteArrayOf(
            (MAGIC ushr 24).toByte(), (MAGIC ushr 16).toByte(),
            (MAGIC ushr 8).toByte(), MAGIC.toByte()
        )
        for (i in 0 until 4) out[4 + i] = (addr[i].toInt() xor magic[i].toInt()).toByte()
        return out
    }

    fun parseXorAddress(v: ByteArray): Pair<String, Int>? {
        if (v.size < 8) return null
        val family = v[1].toInt() and 0xff
        val port = u16(v, 2) xor (MAGIC ushr 16)
        if (family != 0x01) return null
        val magic = byteArrayOf(
            (MAGIC ushr 24).toByte(), (MAGIC ushr 16).toByte(),
            (MAGIC ushr 8).toByte(), MAGIC.toByte()
        )
        val addr = ByteArray(4) { (v[4 + it].toInt() xor magic[it].toInt()).toByte() }
        return InetAddress.getByAddress(addr).hostAddress to port
    }

    /** ChannelData: 2 байта номер канала, 2 байта длина, данные, padding до 4 байт. */
    fun channelData(channel: Int, payload: ByteArray): ByteArray {
        val out = ByteArrayOutputStream(4 + payload.size + 3)
        out.write(channel ushr 8); out.write(channel and 0xff)
        out.write(payload.size ushr 8); out.write(payload.size and 0xff)
        out.write(pad4(payload))
        return out.toByteArray()
    }

    fun isChannelFrame(firstByte: Int): Boolean = firstByte in 0x40..0x7F

    fun randomTxid(): ByteArray = ByteArray(12).also { dev.warpscout.core.crypto.Crypto.random.nextBytes(it) }

    private fun header(type: Int, length: Int, txid: ByteArray): ByteArray {
        val out = ByteArray(20)
        out[0] = (type ushr 8).toByte(); out[1] = type.toByte()
        out[2] = (length ushr 8).toByte(); out[3] = length.toByte()
        out[4] = (MAGIC ushr 24).toByte(); out[5] = (MAGIC ushr 16).toByte()
        out[6] = (MAGIC ushr 8).toByte(); out[7] = MAGIC.toByte()
        System.arraycopy(txid, 0, out, 8, 12)
        return out
    }

    private fun u16(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xff) shl 8) or (b[off + 1].toInt() and 0xff)

    private fun u32(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xff) shl 24) or ((b[off + 1].toInt() and 0xff) shl 16) or
            ((b[off + 2].toInt() and 0xff) shl 8) or (b[off + 3].toInt() and 0xff)
}
