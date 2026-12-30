package dev.warpscout.core.net

import dev.warpscout.core.crypto.Crypto
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketTimeoutException
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Минимальный QUIC-хэндшейк (beta21, этап E MASQUE-пробника): настоящий Initial
 * с настоящим TLS 1.3 ClientHello, ответ на Retry, расшифровка серверных
 * Initial/Handshake пакетов, разбор ServerHello и серверного полёта
 * (EncryptedExtensions, CertificateRequest, Certificate, CertificateVerify,
 * Finished), проверка серверного Finished и — если сервер попросил клиентский
 * серт и устройство зарегистрировано — отправка клиентских Certificate /
 * CertificateVerify / Finished. HTTP/3-слоя здесь НЕТ: это только рукопожатие
 * внутри QUIC Initial/Handshake пакетов.
 *
 * Зачем: полевые журналы beta7–beta20 показали, что MASQUE по TCP/H2 сервер
 * ресетит на CONNECT во всех формах, а по UDP/443 QUIC отвечает (этап D).
 * Следующий вопрос разведки: пропускает ли сеть QUIC Initial с белым SNI
 * (SNI в Initial зашифрован, но DPI умеет его вскрывать — ключи выводятся
 * из открытого DCID), принимает ли QUIC-шлюз такой SNI, и доходит ли дело
 * до клиентского серта. Ответ на это решает, имеет ли смысл дальнейший
 * QUIC-стек (gomobile/usque или свой) и на каком SNI его строить.
 * Уровни исхода — [Outcome.level]: тишина / только Retry / Initial
 * расшифровался / ServerHello разобран / полёт сервера расшифрован /
 * сервер попросил серт / клиентские серт+Finished ушли / сервер подтвердил.
 *
 * Чистые помощники (varint, ACK, ClientHello, seal/open пакетов, подписант)
 * помечены internal и покрыты SelfCheck — как и остальной пробник, этот код
 * сеть для проверок не требует.
 */
object QuicHandshakeProbe {

    /** Salt Initial-ключей QUIC v1 (RFC 9001 §5.2) — тот же, что в QuicMask. */
    private val INITIAL_SALT_V1 = byteArrayOf(
        0x38, 0x76, 0x2c, 0xf7.toByte(), 0xf5.toByte(), 0x59, 0x34, 0xb3.toByte(), 0x4d, 0x17,
        0x9a.toByte(), 0xe6.toByte(), 0xa4.toByte(), 0xc8.toByte(), 0x0c, 0xad.toByte(),
        0xcc.toByte(), 0xbb.toByte(), 0x7f, 0x0a
    )

    private const val QUIC_VERSION_1 = 1
    private const val GROUP_SECP256R1 = 0x0017

    /** Исход одной QUIC-HS попытки: достигнутый уровень + факты одной строкой. */
    internal class Outcome(val level: String, val detail: String) {
        override fun toString(): String = "$level: $detail"
    }

    /** Ключи одного пространства пакетов (Initial / Handshake / 1-RTT). */
    internal class TrafficKeys(val key: ByteArray, val iv: ByteArray, val hp: ByteArray)

    internal fun hkdfExtract(salt: ByteArray, ikm: ByteArray): ByteArray = Crypto.hmacSha256(salt, ikm)

    /** Derive-Secret (TLS 1.3): Expand-Label с контекстом = хэш транскрипта. */
    internal fun deriveSecret(secret: ByteArray, label: String, transcriptHash: ByteArray): ByteArray =
        Crypto.tlsDeriveSecret(secret, 32, label, transcriptHash)

    /** Derive-Secret(secret, "derived", "") — обязательный шаг между поколениями секретов
     *  (RFC 8446 §7.1): контекст пуст, т.е. Hash("") — SHA-256 от пустой строки (e3b0c442…).
     *  Без него Handshake Secret не сходится с серверным: beta21–beta36 handshake-пакеты
     *  не расшифровывались при верных shared/th/парсере заголовка (pnOffset 37/sample 41). */
    internal fun derivedSecret(secret: ByteArray): ByteArray =
        deriveSecret(secret, "derived", sha256Of(listOf(ByteArray(0))))

    internal fun finishedKey(trafficSecret: ByteArray): ByteArray =
        Crypto.tlsDeriveSecret(trafficSecret, 32, "finished")

    internal fun trafficKeys(trafficSecret: ByteArray): TrafficKeys = TrafficKeys(
        Crypto.tlsDeriveSecret(trafficSecret, 16, "quic key"),
        Crypto.tlsDeriveSecret(trafficSecret, 12, "quic iv"),
        Crypto.tlsDeriveSecret(trafficSecret, 16, "quic hp")
    )

    /** Initial-ключи QUIC v1 из DCID пакета (RFC 9001 §5.2). */
    internal fun initialKeys(dcid: ByteArray, client: Boolean): TrafficKeys {
        val secret = Crypto.tlsDeriveSecret(
            hkdfExtract(INITIAL_SALT_V1, dcid), 32, if (client) "client in" else "server in"
        )
        return trafficKeys(secret)
    }

    internal fun sha256Of(parts: List<ByteArray>): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        parts.forEach { md.update(it) }
        return md.digest()
    }

    private fun aesGcmDecrypt(key: ByteArray, iv: ByteArray, ct: ByteArray, aad: ByteArray): ByteArray? {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
        c.updateAAD(aad)
        return runCatching { c.doFinal(ct) }.getOrNull()
    }

    /** nonce пакета: базовый iv, XOR-нутый с номером пакета (12 байт, big-endian справа). */
    internal fun packetNonce(iv: ByteArray, pn: Long): ByteArray {
        val out = iv.copyOf()
        var idx = out.size - 1
        var p = pn
        while (idx >= 0 && p != 0L) {
            out[idx] = (out[idx].toInt() xor (p and 0xFF).toInt()).toByte()
            p = p ushr 8
            idx--
        }
        return out
    }

    /** Varint наоборот: значение + позиция после него; null на обрезанном входе. */
    internal fun readVarint(data: ByteArray, off: Int): Pair<Long, Int>? {
        if (off < 0 || off >= data.size) return null
        val len = 1 shl ((data[off].toInt() and 0xFF) ushr 6)
        if (off + len > data.size) return null
        var value = (data[off].toInt() and 0x3F).toLong()
        for (i in 1 until len) {
            value = (value shl 8) or (data[off + i].toInt() and 0xFF).toLong()
        }
        return value to (off + len)
    }

    internal fun varintLen(value: Long): Int = when {
        value < 64L -> 1
        value < 16384L -> 2
        value < 1073741824L -> 4
        else -> 8
    }

    /** Декодирование номера пакета по largest принятого (RFC 9000 §17.1). */
    internal fun decodePacketNumber(largest: Long, masked: Long, pnLen: Int): Long {
        val pnBits = pnLen * 8
        val pnMask = -1L ushr (64 - pnBits)
        val window = 1L shl (pnBits - 1)
        val expected = largest + 1
        var candidate = (expected and pnMask.inv()) or masked
        if (candidate <= expected - window) {
            candidate += 1L shl pnBits
        } else if (candidate > expected + window) {
            candidate -= 1L shl pnBits
        }
        return candidate
    }

    private fun pnBytes(pn: Long, pnLen: Int): ByteArray =
        ByteArray(pnLen) { i -> ((pn shr (8 * (pnLen - 1 - i))) and 0xFF).toByte() }

    // ------------------------------------------------------------------- кадры

    /** CRYPTO-кадр: type 0x06 + offset + длина + данные (как у настоящего клиента). */
    internal fun cryptoFrame(data: ByteArray, offset: Long): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(0x06)
        out.write(MasqueProbe.quicVarint(offset))
        out.write(MasqueProbe.quicVarint(data.size.toLong()))
        out.write(data)
        return out.toByteArray()
    }

    /**
     * ACK-кадр по набору полученных номеров: диапазоны от большего к меньшему
     * (Largest, delay=0, FirstRange, затем Gap/Range пары). Gap по RFC 9000 §19.3.1.
     */
    internal fun buildAckFrame(acked: Collection<Long>): ByteArray {
        if (acked.isEmpty()) return ByteArray(0)
        val sorted = acked.sorted()
        val ranges = mutableListOf<Pair<Long, Long>>()
        var start = sorted[0]
        var prev = sorted[0]
        for (v in sorted.drop(1)) {
            if (v == prev + 1) {
                prev = v
            } else {
                ranges += start to prev
                start = v
                prev = v
            }
        }
        ranges += start to prev
        val desc = ranges.asReversed()
        val out = ByteArrayOutputStream()
        out.write(MasqueProbe.quicVarint(0x02))
        out.write(MasqueProbe.quicVarint(desc[0].second))
        out.write(MasqueProbe.quicVarint(0)) // ack_delay
        out.write(MasqueProbe.quicVarint((desc.size - 1).toLong()))
        out.write(MasqueProbe.quicVarint(desc[0].second - desc[0].first))
        for (i in 1 until desc.size) {
            val gap = desc[i - 1].first - desc[i].second - 2
            out.write(MasqueProbe.quicVarint(gap))
            out.write(MasqueProbe.quicVarint(desc[i].second - desc[i].first))
        }
        return out.toByteArray()
    }

    /**
     * Разбор кадров payload одного пакета. Неизвестный тип кадра — стоп разбора
     * этого пакета (пробник не обязан понимать кан-даты/стримы 1-RTT). ACK
     * разбирается полностью и отдаётся набором подтверждённых номеров.
     */
    internal fun parseFrames(
        payload: ByteArray,
        onCrypto: (offset: Long, data: ByteArray) -> Unit = { _, _ -> },
        onAck: (acked: Set<Long>) -> Unit = {},
        onHandshakeDone: () -> Unit = {},
        onStream: (streamId: Long, offset: Long, data: ByteArray, fin: Boolean) -> Unit = { _, _, _, _ -> },
        onDatagram: (payload: ByteArray) -> Unit = {},
        onConnectionClose: (code: Long, frameType: Long, reason: String) -> Unit = { _, _, _ -> },
        onUnknownFrame: (type: Long) -> Unit = {}
    ) {
        var i = 0
        while (i < payload.size) {
            val first = payload[i].toInt() and 0xFF
            if (first == 0x00) { // PADDING — по одному байту
                i += 1
                continue
            }
            val (type, afterType) = readVarint(payload, i) ?: return
            i = afterType
            when (type) {
                0x01L -> Unit // PING — без полей
                0x02L, 0x03L -> { // ACK (0x03 — с полями ECN)
                    val largest = readVarint(payload, i) ?: return
                    i = largest.second
                    val delay = readVarint(payload, i) ?: return
                    i = delay.second
                    val countRv = readVarint(payload, i) ?: return
                    i = countRv.second
                    val firstRv = readVarint(payload, i) ?: return
                    i = firstRv.second
                    if (countRv.first > 1_000_000L) return
                    val acked = mutableSetOf<Long>()
                    // Каждый диапазон: [start..end]; следующий end = prevStart - 2 - gap
                    // (prevStart — СТАРТ предыдущего, более старшего диапазона).
                    var rangeEnd = largest.first
                    var rangeStart = maxOf(0L, rangeEnd - firstRv.first)
                    var prevStart = rangeStart
                    var guard = 0L
                    var cur = rangeStart
                    while (cur <= rangeEnd && guard < 1_000_000L) {
                        acked += cur
                        cur += 1
                        guard += 1
                    }
                    var r = 0L
                    while (r < countRv.first) {
                        val gapRv = readVarint(payload, i) ?: return
                        i = gapRv.second
                        val lenRv = readVarint(payload, i) ?: return
                        i = lenRv.second
                        rangeEnd = prevStart - 2 - gapRv.first
                        rangeStart = maxOf(0L, rangeEnd - lenRv.first)
                        prevStart = rangeStart
                        guard = 0
                        cur = rangeStart
                        while (cur <= rangeEnd && guard < 1_000_000L) {
                            acked += cur
                            cur += 1
                            guard += 1
                        }
                        r += 1
                    }
                    if (type == 0x03L) { // ECN counts — это ТРИ VARINT, а не три байта
                        val ect0 = readVarint(payload, i) ?: return
                        i = ect0.second
                        val ect1 = readVarint(payload, i) ?: return
                        i = ect1.second
                        val ce = readVarint(payload, i) ?: return
                        i = ce.second
                    }
                    if (i > payload.size) return
                    onAck(acked)
                }
                0x06L -> { // CRYPTO
                    val offRv = readVarint(payload, i) ?: return
                    i = offRv.second
                    val lenRv = readVarint(payload, i) ?: return
                    i = lenRv.second
                    val len = lenRv.first
                    if (len < 0 || i + len > payload.size) return
                    onCrypto(offRv.first, payload.copyOfRange(i, i + len.toInt()))
                    i += len.toInt()
                }
                in 0x08L..0x0fL -> { // STREAM: OFF/LEN/FIN — младшие биты типа кадра
                    val fin = type and 0x01L != 0L
                    val hasLen = type and 0x02L != 0L
                    val hasOff = type and 0x04L != 0L
                    val sidRv = readVarint(payload, i) ?: return
                    i = sidRv.second
                    var off = 0L
                    if (hasOff) {
                        val oRv = readVarint(payload, i) ?: return
                        i = oRv.second; off = oRv.first
                    }
                    var dataLen = payload.size - i
                    if (hasLen) {
                        val lRv = readVarint(payload, i) ?: return
                        i = lRv.second; dataLen = lRv.first.toInt()
                    }
                    if (dataLen < 0 || i + dataLen > payload.size) return
                    onStream(sidRv.first, off, payload.copyOfRange(i, i + dataLen), fin)
                    i += dataLen
                }
                0x30L -> { // DATAGRAM без поля длины (RFC 9297): payload до конца пакета
                    onDatagram(payload.copyOfRange(i, payload.size))
                    i = payload.size
                }
                0x31L -> { // DATAGRAM с полем длины (так кодирует quiche)
                    val lRv = readVarint(payload, i) ?: return
                    i = lRv.second
                    val dlen = lRv.first
                    if (dlen < 0 || i + dlen > payload.size) return
                    onDatagram(payload.copyOfRange(i, (i + dlen).toInt()))
                    i += dlen.toInt()
                }
                0x1eL -> onHandshakeDone() // HANDSHAKE_DONE
                // beta50: служебные кадры только пропускаем по форматам RFC 9000 §19 —
                // раньше первый же незнакомый тип (NEW_CONNECTION_ID и т.п.) обрывал разбор:
                // терялись HANDSHAKE_DONE и STREAM-данные дальше по тому же пакету
                0x04L -> { // RESET_STREAM: stream_id, error_code, final_size
                    val a = readVarint(payload, i) ?: return; i = a.second
                    val b = readVarint(payload, i) ?: return; i = b.second
                    val c = readVarint(payload, i) ?: return; i = c.second
                }
                0x05L -> { // STOP_SENDING: stream_id, error_code
                    val a = readVarint(payload, i) ?: return; i = a.second
                    val b = readVarint(payload, i) ?: return; i = b.second
                }
                0x07L -> { // NEW_TOKEN: длина + токен
                    val lRv = readVarint(payload, i) ?: return; i = lRv.second
                    if (lRv.first < 0 || i + lRv.first > payload.size) return
                    i += lRv.first.toInt()
                }
                0x10L, 0x12L, 0x13L, 0x14L, 0x16L, 0x17L, 0x19L -> { // одно varint-поле
                    val a = readVarint(payload, i) ?: return; i = a.second
                }
                0x11L -> { // MAX_STREAM_DATA: stream_id, max_data
                    val a = readVarint(payload, i) ?: return; i = a.second
                    val b = readVarint(payload, i) ?: return; i = b.second
                }
                0x15L -> { // STREAM_DATA_BLOCKED: stream_id, limit, offset
                    val a = readVarint(payload, i) ?: return; i = a.second
                    val b = readVarint(payload, i) ?: return; i = b.second
                    val c = readVarint(payload, i) ?: return; i = c.second
                }
                0x18L -> { // NEW_CONNECTION_ID: seq, retire_prior, len(u8), cid, reset-token(16)
                    val a = readVarint(payload, i) ?: return; i = a.second
                    val b = readVarint(payload, i) ?: return; i = b.second
                    if (i >= payload.size) return
                    val cidLen = payload[i].toInt() and 0xFF; i += 1
                    if (i + cidLen + 16 > payload.size) return
                    i += cidLen + 16
                }
                0x1aL, 0x1bL -> { // PATH_CHALLENGE / PATH_RESPONSE: 8 байт
                    if (i + 8 > payload.size) return
                    i += 8
                }
                0x1dL -> { // APPLICATION_CLOSE: error_code, reason_len, reason (БЕЗ frame_type!)
                    val codeRv = readVarint(payload, i) ?: return
                    i = codeRv.second
                    val lenRv = readVarint(payload, i) ?: return
                    i = lenRv.second
                    val rlen = lenRv.first
                    if (rlen < 0 || i + rlen > payload.size) return
                    val reason = String(payload.copyOfRange(i, i + rlen.toInt()), Charsets.UTF_8)
                    onConnectionClose(codeRv.first, -1L, reason)
                    i += rlen.toInt()
                }
                0x1cL -> { // CONNECTION_CLOSE (transport): error_code, frame_type, reason_len, reason
                    val codeRv = readVarint(payload, i) ?: return
                    i = codeRv.second
                    val ftRv = readVarint(payload, i) ?: return
                    i = ftRv.second
                    val lenRv = readVarint(payload, i) ?: return
                    i = lenRv.second
                    val rlen = lenRv.first
                    if (rlen < 0 || i + rlen > payload.size) return
                    val reason = String(payload.copyOfRange(i, i + rlen.toInt()), Charsets.UTF_8)
                    onConnectionClose(codeRv.first, ftRv.first, reason)
                    i += rlen.toInt()
                }
                else -> { // незнакомый тип — стоп разбора этого пакета (beta50: с логом типа)
                    onUnknownFrame(type)
                    return
                }
            }
        }
    }

    // ------------------------------------------------------------------ QPACK / HTTP/3 (beta38)

    /** Статическая таблица QPACK (RFC 9204 Appx A): индекс = позиция, (имя, значение). */
    private val qpackStaticTable: List<Pair<String, String>> = listOf(":authority" to "", ":path" to "/", "age" to "0", "content-disposition" to "", "content-length" to "0", "cookie" to "", "date" to "", "etag" to "", "if-modified-since" to "", "if-none-match" to "", "last-modified" to "", "link" to "", "location" to "", "referer" to "", "set-cookie" to "", ":method" to "CONNECT", ":method" to "DELETE", ":method" to "GET", ":method" to "HEAD", ":method" to "OPTIONS", ":method" to "POST", ":method" to "PUT", ":scheme" to "http", ":scheme" to "https", ":status" to "103", ":status" to "200", ":status" to "304", ":status" to "404", ":status" to "503", "accept" to "*/*", "accept" to "application/dns-message", "accept-encoding" to "gzip, deflate, br", "accept-ranges" to "bytes", "access-control-allow-headers" to "cache-control", "access-control-allow-headers" to "content-type", "access-control-allow-origin" to "*", "cache-control" to "max-age=0", "cache-control" to "max-age=2592000", "cache-control" to "max-age=604800", "cache-control" to "no-cache", "cache-control" to "no-store", "cache-control" to "public, max-age=31536000", "content-encoding" to "br", "content-encoding" to "gzip", "content-type" to "application/dns-message", "content-type" to "application/javascript", "content-type" to "application/json", "content-type" to "application/x-www-form-urlencoded", "content-type" to "image/gif", "content-type" to "image/jpeg", "content-type" to "image/png", "content-type" to "text/css", "content-type" to "text/html; charset=utf-8", "content-type" to "text/plain", "content-type" to "text/plain;charset=utf-8", "range" to "bytes=0-", "strict-transport-security" to "max-age=31536000", "strict-transport-security" to "max-age=31536000; includesubdomains", "strict-transport-security" to "max-age=31536000; includesubdomains; preload", "vary" to "accept-encoding", "vary" to "origin", "x-content-type-options" to "nosniff", "x-xss-protection" to "1; mode=block", ":status" to "100", ":status" to "204", ":status" to "206", ":status" to "302", ":status" to "400", ":status" to "403", ":status" to "421", ":status" to "425", ":status" to "500", "accept-language" to "", "access-control-allow-credentials" to "FALSE", "access-control-allow-credentials" to "TRUE", "access-control-allow-headers" to "*", "access-control-allow-methods" to "get", "access-control-allow-methods" to "get, post, options", "access-control-allow-methods" to "options", "access-control-expose-headers" to "content-length", "access-control-request-headers" to "content-type", "access-control-request-method" to "get", "access-control-request-method" to "post", "alt-svc" to "clear", "authorization" to "", "content-security-policy" to "script-src 'none'; object-src 'none'; base-uri 'none'", "early-data" to "1", "expect-ct" to "", "forwarded" to "", "if-range" to "", "origin" to "", "purpose" to "prefetch", "server" to "", "timing-allow-origin" to "*", "upgrade-insecure-requests" to "1", "user-agent" to "", "x-forwarded-for" to "", "x-frame-options" to "deny", "x-frame-options" to "sameorigin")

    /** Длины кодов Хаффмана QPACK (RFC 9204 Appx C = HPACK): 256 символов, EOS отдельно не нужен. */
    private val huffmanCodeLens = intArrayOf(13,23,28,28,28,28,28,28,28,24,30,28,28,30,28,28,28,28,28,28,28,28,30,28,28,28,28,28,28,28,28,28,6,10,10,12,13,6,8,11,10,10,8,11,8,6,6,6,5,5,5,6,6,6,6,6,6,6,7,8,15,6,12,10,13,6,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,8,7,8,13,19,13,14,6,15,5,6,5,6,5,6,6,6,5,7,7,6,6,6,5,6,7,6,5,5,6,7,7,7,7,7,15,11,14,13,28,20,22,20,20,22,22,22,23,22,23,23,23,23,23,24,23,24,24,22,23,24,23,23,23,23,21,22,23,22,23,23,24,22,21,20,22,22,23,23,21,23,22,22,24,21,22,23,23,21,21,22,21,23,22,23,23,20,22,22,22,23,22,22,23,26,26,20,19,22,23,22,25,26,26,26,27,27,26,24,25,19,21,26,27,27,26,27,24,21,21,26,26,28,27,27,27,20,24,20,21,22,21,21,23,22,22,25,25,24,24,26,23,26,27,26,26,27,27,27,27,27,28,27,27,27,27,27,26)

    private val huffmanDecodeMap: Map<Int, Int> by lazy {
        val m = HashMap<Int, Int>()
        var code = 0
        for (len in 1..30) {
            for (sym in 0..255) {
                if (huffmanCodeLens[sym] == len) { m[(code shl 6) or len] = sym; code++ }
            }
            code = code shl 1
        }
        m
    }

    internal fun huffmanDecode(data: ByteArray): ByteArray? {
        val out = ByteArrayOutputStream()
        var cur = 0
        var curLen = 0
        for (b in data) {
            for (bit in 7 downTo 0) {
                cur = (cur shl 1) or ((b.toInt() shr bit) and 1)
                curLen++
                val sym = huffmanDecodeMap[(cur shl 6) or curLen]
                if (sym != null) { out.write(sym); cur = 0; curLen = 0 }
                else if (curLen > 30) return null
            }
        }
        return out.toByteArray()
    }

    /** Целое с префиксом (RFC 9204 §4.1.1): младшие prefixBits бит — значение или маркер продолжения. */
    internal fun readQpackInt(data: ByteArray, off: Int, prefixBits: Int): Pair<Long, Int>? {
        if (off < 0 || off >= data.size) return null
        val mask = (1L shl prefixBits) - 1
        var value = data[off].toLong() and mask
        if (value < mask) return value to (off + 1)
        var pos = off + 1
        var shift = 0
        while (pos < data.size) {
            val b = data[pos].toInt() and 0xFF
            pos++
            value += (b and 0x7F).toLong() shl shift
            shift += 7
            if (b and 0x80 == 0) return value to pos
            if (shift > 56) return null
        }
        return null
    }

    /** Строковый литерал: H-бит (hMask) + длина префиксом prefixBits + байты (H=1 — Хаффман). */
    internal fun readQpackString(data: ByteArray, off: Int, prefixBits: Int, hMask: Int): Pair<ByteArray, Int>? {
        if (off < 0 || off >= data.size) return null
        val huff = data[off].toInt() and hMask != 0
        val (len, after) = readQpackInt(data, off, prefixBits) ?: return null
        if (len < 0 || after + len > data.size) return null
        val raw = data.copyOfRange(after, (after + len).toInt())
        return (if (huff) huffmanDecode(raw) ?: return null else raw) to (after + len.toInt())
    }

    /** Декод секции полей QPACK. Динамическая таблица не поддерживается (рекламируем capacity=0):
     *  ссылка на неё — текст ошибки, успевшие поля возвращаются для лога. */
    internal fun qpackDecodeFieldSection(block: ByteArray): Pair<List<Pair<String, String>>, String?> {
        val fields = mutableListOf<Pair<String, String>>()
        val (ric, p1) = readQpackInt(block, 0, 8) ?: return fields to "bad RIC"
        val (_, p2) = readQpackInt(block, p1, 7) ?: return fields to "bad Base"
        if (ric != 0L) return fields to "RequiredInsertCount=$ric (dynamic)"
        var pos = p2
        while (pos < block.size) {
            val b0 = block[pos].toInt() and 0xFF
            when {
                b0 and 0x80 != 0 -> { // Indexed Field Line: T=1 — static (RFC 9204 §4.5.2)
                    if (b0 and 0x40 == 0) return fields to "dynamic indexed"
                    val (idx, after) = readQpackInt(block, pos, 6) ?: return fields to "bad indexed int"
                    val e = qpackStaticTable.getOrNull(idx.toInt()) ?: return fields to "static idx $idx OOB"
                    fields += e; pos = after
                }
                b0 and 0xC0 == 0x40 -> { // Literal with Name Reference: T=1 — static (§4.5.4)
                    if (b0 and 0x10 == 0) return fields to "dynamic name-ref"
                    val (idx, afterIdx) = readQpackInt(block, pos, 4) ?: return fields to "bad nameref int"
                    val e = qpackStaticTable.getOrNull(idx.toInt()) ?: return fields to "static idx $idx OOB"
                    val (value, after) = readQpackString(block, afterIdx, 7, 0x80) ?: return fields to "bad value string"
                    fields += e.first to String(value, Charsets.UTF_8); pos = after
                }
                b0 and 0xE0 == 0x20 -> { // Literal with Literal Name (§4.5.6)
                    val (name, afterName) = readQpackString(block, pos, 3, 0x08) ?: return fields to "bad name string"
                    val (value, after) = readQpackString(block, afterName, 7, 0x80) ?: return fields to "bad value string"
                    fields += String(name, Charsets.UTF_8) to String(value, Charsets.UTF_8); pos = after
                }
                else -> return fields to "unsupported field line 0x${"%02x".format(b0)}"
            }
        }
        return fields to null
    }

    /** Запрос CONNECT-IP (форма usque → cloudflareaccess.com): cf-connect-ip, без динамической таблицы. */
    internal fun buildConnectIpHeaderBlock(): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(0) // Required Insert Count = 0
        out.write(0) // Base: S=0, Delta=0
        out.write(0xCF) // Indexed static 15: :method CONNECT
        out.write(0xD7) // Indexed static 23: :scheme https
        out.write(0xC1) // Indexed static 1: :path /
        out.write(0x50) // Literal, имя — static 0 (:authority)
        val auth = "cloudflareaccess.com".toByteArray(Charsets.US_ASCII)
        out.write(auth.size); out.write(auth)
        out.write(0x27); out.write(2) // Literal без ссылки: имя длиной 9 (3-битный префикс: 7+2)
        out.write(":protocol".toByteArray(Charsets.US_ASCII))
        val proto = "cf-connect-ip".toByteArray(Charsets.US_ASCII)
        out.write(proto.size); out.write(proto)
        return out.toByteArray()
    }

    /** beta45: контрольный GET-блок (обычный H3-запрос без CONNECT — проверка «код vs DPI») */
    internal fun buildGetHeaderBlock(authority: String): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(0) // Required Insert Count = 0
        out.write(0) // Base: S=0, Delta=0
        out.write(0xD1) // Indexed static 17: :method GET
        out.write(0xD7) // Indexed static 23: :scheme https
        out.write(0xC1) // Indexed static 1: :path /
        out.write(0x50) // Literal, имя — static 0 (:authority)
        val auth = authority.toByteArray(Charsets.US_ASCII)
        out.write(auth.size); out.write(auth)
        return out.toByteArray()
    }

    /** Кадр HTTP/3: тип varint + длина varint + тело. */
    internal fun h3Frame(type: Long, body: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(MasqueProbe.quicVarint(type))
        out.write(MasqueProbe.quicVarint(body.size.toLong()))
        out.write(body)
        return out.toByteArray()
    }

    /** Кадр STREAM без офсета и FIN (0x0A + id + len + данные) для одноразовых отправок H3. */
    internal fun streamFrame(streamId: Long, data: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(0x0A)
        out.write(MasqueProbe.quicVarint(streamId))
        out.write(MasqueProbe.quicVarint(data.size.toLong()))
        out.write(data)
        return out.toByteArray()
    }

    /** Короткий (1-RTT) пакет клиент→сервер: минимальная длина PN, HP-маска по сэмплу pnStart+4. */
    internal fun sealShortPacket(payload: ByteArray, dcid: ByteArray, keys: TrafficKeys, pn: Long): ByteArray {
        // beta43: минимальная pnLen под номер (quic-go так шлёт); b0 и буфер/AAD согласованы по построению
        val pnLen = when {
            pn < 0x100L -> 1
            pn < 0x10000L -> 2
            pn < 0x1000000L -> 3
            else -> 4
        }
        val pnStart = 1 + dcid.size
        val head = ByteArrayOutputStream()
        head.write(0x40 or (pnLen - 1))
        head.write(dcid)
        head.write(pnBytes(pn, pnLen))
        val aad = head.toByteArray()
        // beta44: HP-sample берётся с pnStart+4 (16 байт) — короткий payload добиваем PADDING (0x00),
        // иначе copyOfRange(pnStart+4, pnStart+20) выходит за границу (beta43 падал на PING из 1 байта)
        val padLen = ((pnStart + 20) - (aad.size + payload.size + 16)).coerceAtLeast(0)
        val body = if (padLen > 0) payload + ByteArray(padLen) else payload
        val ct = Crypto.aesGcm(keys.key, packetNonce(keys.iv, pn), body, aad)
        val packet = aad + ct
        val mask = Crypto.aesEcbBlock(keys.hp, packet.copyOfRange(pnStart + 4, pnStart + 20))
        packet[0] = (packet[0].toInt() xor (mask[0].toInt() and 0x1F)).toByte()
        for (j in 0 until pnLen) {
            packet[pnStart + j] = (packet[pnStart + j].toInt() xor mask[1 + j].toInt()).toByte()
        }
        return packet
    }

    /** Сборка CRYPTO-потока из кадров с офсетами (куски могут идти не по порядку). */
    internal class CryptoReassembler {
        private var buf = ByteArray(0)
        private var filled = BooleanArray(0)

        fun add(offset: Int, data: ByteArray) {
            if (offset < 0 || data.isEmpty()) return
            val need = offset + data.size
            if (need > buf.size) {
                val nb = ByteArray(maxOf(need, buf.size * 2 + 64))
                buf.copyInto(nb)
                val nf = BooleanArray(nb.size)
                filled.copyInto(nf)
                buf = nb
                filled = nf
            }
            data.copyInto(buf, offset)
            for (j in data.indices) filled[offset + j] = true
        }

        /** Непрерывный префикс потока с нуля (то, что можно отдавать в TLS-парсер). */
        fun contiguous(): ByteArray {
            var i = 0
            while (i < filled.size && filled[i]) i += 1
            return buf.copyOf(i)
        }
    }

    // ------------------------------------------------------------------- пакеты

    internal class LongHeader(
        val typeBits: Int, // 0=Initial, 1=0-RTT, 2=Handshake, 3=Retry
        val version: Int,
        val dcid: ByteArray,
        val scid: ByteArray,
        val token: ByteArray?,
        val pnStart: Int,
        /** Абсолютный конец пакета в датаграмме (для Initial/Handshake из поля Length). */
        val packetEnd: Int
    )

    /** Разбор заголовка long-header пакета, начинающегося в [start]. Null — обрезан/не он. */
    internal fun parseLongHeader(data: ByteArray, start: Int = 0): LongHeader? {
        if (start < 0 || start + 6 > data.size) return null
        val b0 = data[start].toInt() and 0xFF
        if (b0 and 0x80 == 0) return null
        val version = u32(data, start + 1)
        var off = start + 5
        val dcidLen = data[off].toInt() and 0xFF
        off += 1
        if (off + dcidLen > data.size) return null
        val dcid = data.copyOfRange(off, off + dcidLen)
        off += dcidLen
        if (off >= data.size) return null
        val scidLen = data[off].toInt() and 0xFF
        off += 1
        if (off + scidLen > data.size) return null
        val scid = data.copyOfRange(off, off + scidLen)
        off += scidLen
        val typeBits = (b0 shr 4) and 0x3
        var token: ByteArray? = null
        if (typeBits == 3) { // Retry: остаток датаграммы — токен + integrity tag (16)
            val end = data.size - 16
            if (end < off) return null
            token = data.copyOfRange(off, end)
            return LongHeader(typeBits, version, dcid, scid, token, off, data.size)
        }
        if (typeBits == 0) { // Initial: token length varint + token
            val (tokLen, afterLen) = readVarint(data, off) ?: return null
            off = afterLen
            if (tokLen < 0 || off + tokLen > data.size) return null
            token = data.copyOfRange(off, off + tokLen.toInt())
            off += tokLen.toInt()
        }
        val (length, afterLength) = readVarint(data, off) ?: return null
        val packetEnd = afterLength + length.toInt()
        return LongHeader(typeBits, version, dcid, scid, token, afterLength, minOf(packetEnd, data.size))
    }

    /** Retry-ответ: пара (SCID сервера, токен) — его и кладём в следующий Initial. */
    internal fun parseRetry(packet: ByteArray): Pair<ByteArray, ByteArray>? {
        val hdr = parseLongHeader(packet) ?: return null
        if (hdr.typeBits != 3) return null
        val token = hdr.token ?: return null
        return hdr.scid to token
    }

    /** Режем датаграмму на пакеты: Initial/Handshake по полю Length, Retry/VN/1-RTT — остаток. */
    internal fun splitDatagram(data: ByteArray): List<ByteArray> {
        val out = mutableListOf<ByteArray>()
        var off = 0
        while (off < data.size) {
            val b0 = data[off].toInt() and 0xFF
            if (b0 and 0x80 == 0) { // короткий заголовок (1-RTT): длина из заголовка не видна
                out += data.copyOfRange(off, data.size)
                break
            }
            if (off + 5 > data.size) {
                out += data.copyOfRange(off, data.size)
                break
            }
            val version = u32(data, off + 1)
            val typeBits = (b0 shr 4) and 0x3
            if (version == 0 || typeBits == 3) { // VN / Retry занимают остаток датаграммы
                out += data.copyOfRange(off, data.size)
                break
            }
            val hdr = parseLongHeader(data, off)
            if (hdr == null || hdr.packetEnd <= off) {
                out += data.copyOfRange(off, data.size)
                break
            }
            out += data.copyOfRange(off, hdr.packetEnd)
            off = hdr.packetEnd
        }
        return out
    }

    /**
     * Сборка long-header пакета с AEAD и header protection (клиентская сторона).
     * [typeBits] 0=Initial (с полем токена), 2=Handshake. [padTo] — минимальная
     * длина датаграммы (Initial клиент обязан паддить до 1200).
     */
    internal fun sealLongPacket(
        typeBits: Int,
        dcid: ByteArray,
        scid: ByteArray,
        token: ByteArray,
        pn: Long,
        pnLen: Int,
        frames: ByteArray,
        padTo: Int,
        keys: TrafficKeys
    ): ByteArray {
        val head = ByteArrayOutputStream()
        head.write(0xC0 or (typeBits shl 4) or (pnLen - 1))
        head.write((QUIC_VERSION_1 ushr 24) and 0xFF)
        head.write((QUIC_VERSION_1 ushr 16) and 0xFF)
        head.write((QUIC_VERSION_1 ushr 8) and 0xFF)
        head.write(QUIC_VERSION_1 and 0xFF)
        head.write(dcid.size)
        head.write(dcid)
        head.write(scid.size)
        head.write(scid)
        if (typeBits == 0) {
            head.write(MasqueProbe.quicVarint(token.size.toLong()))
            head.write(token)
        }
        val headBytes = head.toByteArray()
        val pnB = pnBytes(pn, pnLen)
        // Подбор паддинга так, чтобы итог был >= padTo при любой длине поля Length.
        var padding = 0
        while (true) {
            val lengthVal = pnLen + frames.size + padding + 16
            val total = headBytes.size + varintLen(lengthVal.toLong()) + pnLen + frames.size + padding + 16
            if (total >= padTo) break
            padding++
        }
        val lengthVal = pnLen + frames.size + padding + 16
        val aad = headBytes + MasqueProbe.quicVarint(lengthVal.toLong()) + pnB
        val plainPayload = frames + ByteArray(padding)
        val ct = Crypto.aesGcm(keys.key, packetNonce(keys.iv, pn), plainPayload, aad)
        val packet = (aad + ct).copyOf()
        val pnStart = aad.size - pnLen
        val sampleStart = pnStart + 4
        require(packet.size >= sampleStart + 16) { "packet too short for hp sample" }
        val mask = Crypto.aesEcbBlock(keys.hp, packet.copyOfRange(sampleStart, sampleStart + 16))
        packet[0] = (packet[0].toInt() xor (mask[0].toInt() and 0x0F)).toByte()
        for (j in 0 until pnLen) {
            packet[pnStart + j] = (packet[pnStart + j].toInt() xor mask[1 + j].toInt()).toByte()
        }
        return packet
    }

    internal class Opened(val pn: Long, val payload: ByteArray)

    /** Снятие header protection + AEAD-раскрытие long-header пакета. Null — не расшифровался. */
    internal fun openLongPacket(packet: ByteArray, keys: TrafficKeys, largestSeen: Long): Opened? {
        val hdr = parseLongHeader(packet) ?: return null
        val pnStart = hdr.pnStart
        val sampleStart = pnStart + 4
        if (packet.size < sampleStart + 16) return null
        val mask = Crypto.aesEcbBlock(keys.hp, packet.copyOfRange(sampleStart, sampleStart + 16))
        val firstByte = (packet[0].toInt() xor (mask[0].toInt() and 0x0F)) and 0xFF
        val pnLen = (firstByte and 0x03) + 1
        if (pnStart + pnLen > packet.size) return null
        var masked = 0L
        for (j in 0 until pnLen) {
            masked = (masked shl 8) or ((packet[pnStart + j].toInt() xor mask[1 + j].toInt()).toLong() and 0xFF)
        }
        val pn = decodePacketNumber(largestSeen, masked, pnLen)
        val aad = packet.copyOfRange(0, pnStart + pnLen)
        aad[0] = firstByte.toByte()
        pnBytes(pn, pnLen).copyInto(aad, pnStart)
        val ct = packet.copyOfRange(pnStart + pnLen, packet.size)
        val payload = aesGcmDecrypt(keys.key, packetNonce(keys.iv, pn), ct, aad) ?: return null
        return Opened(pn, payload)
    }

    // ------------------------------------------------------------------- TLS 1.3

    private fun u16(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)

    private fun u32(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xFF) shl 24) or ((b[off + 1].toInt() and 0xFF) shl 16) or
            ((b[off + 2].toInt() and 0xFF) shl 8) or (b[off + 3].toInt() and 0xFF)

    private fun writeU16(out: ByteArrayOutputStream, v: Int) {
        out.write((v ushr 8) and 0xFF)
        out.write(v and 0xFF)
    }

    private fun len24(v: Int): ByteArray = byteArrayOf(
        ((v ushr 16) and 0xFF).toByte(), ((v ushr 8) and 0xFF).toByte(), (v and 0xFF).toByte()
    )

    internal fun tlsMessage(type: Int, body: ByteArray): ByteArray =
        byteArrayOf(type.toByte()) + len24(body.size) + body

    /** QUIC transport parameters для ClientHello (RFC 9000 §18 / RFC 9001 §8.2). */
    internal fun buildTransportParameters(scid: ByteArray, minimal: Boolean = false): ByteArray {
        val out = ByteArrayOutputStream()
        fun intParam(id: Long, value: Long) {
            val v = MasqueProbe.quicVarint(value)
            out.write(MasqueProbe.quicVarint(id))
            out.write(MasqueProbe.quicVarint(v.size.toLong()))
            out.write(v)
        }
        fun bytesParam(id: Long, value: ByteArray) {
            out.write(MasqueProbe.quicVarint(id))
            out.write(MasqueProbe.quicVarint(value.size.toLong()))
            out.write(value)
        }
        // ID — финальный RFC 9000 §18.2 / реестр IANA, НЕ драфт-нумерация. До beta24 здесь стояли
        // до-RFC коды (0x00=initial_max_data и т.п.): conforming-сервер читал 0x00 как обязательный
        // original_destination_connection_id, получал мусор, валидация TP падала — сервер ACKал пакет
        // и молчал без ServerHello (полевой лог beta23: ACK-only Initial ×6 прогонов).
        // beta36: 0x00 original_destination_connection_id КЛИЕНТ НЕ ШЛЁТ — это серверный параметр:
        // quiche transport_params.rs decode() при is_server (декодируем клиентские TP) возвращает
        // InvalidTransportParam на любом 0x00 → recv Err → серверное приложение бросает соединение
        // МОЛЧА (без CONNECTION_CLOSE) — ровно наш RETRY_ONLY на всех валидных CH с beta21. Тот же
        // запрет в quic-go (marshal 0x00 только для PerspectiveServer) и в encode quiche (is_server).
        // Значения у нас были верными (beta34-парсинг лога) — фатально само присутствие параметра.
        if (!minimal) { // beta29 V8: только обязательный 0x0f, без лимитов потоков/майграции
        intParam(0x04, 0x1000000)   // initial_max_data
        intParam(0x05, 0x1000000)   // initial_max_stream_data_bidi_local
        intParam(0x06, 0x1000000)   // initial_max_stream_data_bidi_remote
        intParam(0x07, 0x1000000)   // initial_max_stream_data_uni
        intParam(0x08, 100)         // initial_max_streams_bidi
        intParam(0x09, 100)         // initial_max_streams_uni
        out.write(MasqueProbe.quicVarint(0x0c)) // disable_active_migration = пусто
        out.write(MasqueProbe.quicVarint(0))
        intParam(0x0e, 4)           // active_connection_id_limit
        // beta51/52: max_datagram_frame_size — ID 0x0020 по финальному RFC 9221
        // (quiche transport_params.rs decode/encode: 0x0020; бета51 слала драфтное 0x29 —
        // сервер уводил в unknown_params, peer TP оставался без значения и quiche H3
        // закрывал соединение H3_SETTINGS_ERROR на нашем SETTINGS H3_DATAGRAM=1)
        intParam(0x20, 16384)
        }
        bytesParam(0x0f, scid)      // initial_source_connection_id
        return out.toByteArray()
    }

    /** Имя bisection-варианта ClientHello (beta29) для журнала; 0 — базовый (с фиксом SNI beta28). */
    internal fun chVariantName(variant: Int): String = when (variant) {
        0 -> "BASE"
        1 -> "NO_TP"
        2 -> "NO_ALPN"
        3 -> "NO_PSKMODES"
        4 -> "GROUPS_X25519"
        5 -> "NO_SIGALGS"
        6 -> "NO_SNI"
        7 -> "CIPHER_1301"
        8 -> "TP_MINIMAL"
        9 -> "GOCH"
        10 -> "X25519"
        12 -> "XONLY"
        else -> "V$variant"
    }

    /**
     * Настоящий TLS 1.3 ClientHello под QUIC: SNI заданный, ALPN h3,
     * key_share только secp256r1 (сервер не сможет уйти в HelloRetryRequest
     * на неподелённую группу), transport_parameters. [point] — 65-байтная
     * несжатая точка P-256 клиентского ключа.
     * [variant] (beta29-бисекция decode_error 0x132): 1 — без TP-ext, 2 — без ALPN, 3 — без
     * psk_key_exchange_modes, 4 — supported_groups [x25519, secp256r1, secp384r1] при доле P-256,
     * 5 — без signature_algorithms, 6 — без SNI, 7 — только шифр 0x1301, 8 — TP только id 0/15,
     * 9 — GOCH: профиль crypto/tls (группы x25519/p256/p384/p521, полный список сигнатур,
     * версии [1.3, 1.2], compress_certificate) при той же доле P-256 (beta34: фингерпринт-гейт?).
     * Базовый (0) строго валиден по полям (beta28), но BoringSSL всё равно режет 0x132.
     */
    internal fun buildClientHello(sni: String, scid: ByteArray, origDcid: ByteArray, point: ByteArray, variant: Int = 0, xPoint: ByteArray? = null, echExtData: ByteArray? = null): ByteArray {
        val rnd = SecureRandom()
        fun extension(type: Int, data: ByteArray): ByteArray {
            val out = ByteArrayOutputStream()
            writeU16(out, type)
            writeU16(out, data.size)
            out.write(data)
            return out.toByteArray()
        }
        val exts = ByteArrayOutputStream()
        // server_name
        if (variant != 6) run {
            val name = sni.toByteArray(Charsets.US_ASCII)
            val list = ByteArrayOutputStream()
            // name_type — ОДИН байт (u8). Раньше писался writeU16: лишний ноль сдвигает длину
            // имени, BoringSSL читает host_name длиной 0 и остаток списка — decode_error (0x132)
            // на каждой попытке с beta21 (beta27: SNI ext в журнале, данные …000a 00 0000 06…).
            list.write(0)
            writeU16(list, name.size)
            list.write(name)
            val listBytes = list.toByteArray()
            val data = ByteArrayOutputStream()
            writeU16(data, listBytes.size)
            data.write(listBytes)
            exts.write(extension(0, data.toByteArray()))
        }
        // supported_groups: только secp256r1 (см. выше про HelloRetryRequest)
        run {
            val groups = ByteArrayOutputStream()
            // V4: группы x25519+secp256r1+secp384r1 при доле только P-256 — сервер либо примет
            // долю, либо уйдёт в HelloRetryRequest (и то и другое = CH принят, прогресс виден).
            val groupList = when (variant) {
                4 -> intArrayOf(0x001d, GROUP_SECP256R1, 0x0018)
                9 -> intArrayOf(0x001d, GROUP_SECP256R1, 0x0018, 0x0019) // GOCH: как crypto/tls
                10 -> intArrayOf(0x001d, GROUP_SECP256R1) // X25519: две доли в key_share ниже
                12 -> intArrayOf(0x001d, GROUP_SECP256R1) // XONLY: доля только X25519 ниже
                else -> intArrayOf(GROUP_SECP256R1)
            }
            groupList.forEach { writeU16(groups, it) }
            val gb = groups.toByteArray()
            val data = ByteArrayOutputStream()
            writeU16(data, gb.size)
            data.write(gb)
            exts.write(extension(10, data.toByteArray()))
        }
        // signature_algorithms
        if (variant != 5) run {
            val algs = if (variant == 9)
                intArrayOf(0x0403, 0x0804, 0x0503, 0x0805, 0x0806, 0x0603, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201, 0x0807)
                else intArrayOf(0x0403, 0x0807, 0x0804, 0x0401, 0x0503, 0x0501)
            val list = ByteArrayOutputStream()
            algs.forEach { writeU16(list, it) }
            val lb = list.toByteArray()
            val data = ByteArrayOutputStream()
            writeU16(data, lb.size)
            data.write(lb)
            exts.write(extension(13, data.toByteArray()))
        }
        // GOCH: compress_certificate НЕ шлём — в QUIC он запрещён (beta34-поле: ext27 → 0x132)
        // supported_versions: только TLS 1.3 (GOCH — как crypto/tls: [1.3, 1.2])
        exts.write(extension(43, if (variant == 9) byteArrayOf(4, 0x03, 0x04, 0x03, 0x03) else byteArrayOf(2, 0x03, 0x04)))
        // psk_key_exchange_modes: 1 (psk_dhe_ke)
        // psk_key_exchange_modes — НЕ голый байт, а length-prefixed список (RFC 8446 §4.2.9):
        // длина=1, режим=1 (psk_dhe_ke). До beta30 слали только [1]: BoringSSL читал длину 1,
        // режима за ней не было → decode_error 0x132 (beta29-бисекция: с таким ext45 — close 0x132,
        // без ext45 — тишина сервера: в QUIC расширение обязательно). Корректно: [1, 1].
        if (variant != 3) exts.write(extension(45, byteArrayOf(1, 1)))
        // key_share
        run {
            val share = ByteArrayOutputStream()
            if ((variant == 10 || variant == 12) && xPoint != null) { // доля X25519 первой, как у клиентов
                writeU16(share, 0x001d)
                writeU16(share, xPoint.size)
                share.write(xPoint)
            }
            if (variant != 12) { // XONLY (beta36): P-256 доли нет вообще
                writeU16(share, GROUP_SECP256R1)
                writeU16(share, point.size)
                share.write(point)
            }
            val sb = share.toByteArray()
            val data = ByteArrayOutputStream()
            writeU16(data, sb.size)
            data.write(sb)
            exts.write(extension(51, data.toByteArray()))
        }
        // ALPN: h3
        if (variant != 2) run {
            val list = ByteArrayOutputStream()
            list.write(2)
            list.write('h'.code)
            list.write('3'.code)
            val lb = list.toByteArray()
            val data = ByteArrayOutputStream()
            writeU16(data, lb.size)
            data.write(lb)
            exts.write(extension(16, data.toByteArray()))
        }
        // QUIC transport parameters (beta29-бисекция: V1 — без ext 57, V8 — только id 0/15)
        when (variant) {
            1 -> Unit
            8 -> exts.write(extension(57, buildTransportParameters(scid, minimal = true)))
            else -> exts.write(extension(57, buildTransportParameters(scid)))
        }
        // ECH (beta35): inner — плейсхолдер [0x01], outer — настоящее значение (buildEchHellos)
        if (echExtData != null) exts.write(extension(0xffce, echExtData))

        val extBytes = exts.toByteArray()
        val body = ByteArrayOutputStream()
        body.write(0x03)
        body.write(0x03) // legacy_version TLS 1.2
        body.write(ByteArray(32).also { rnd.nextBytes(it) }) // random
        // legacy_session_id: в QUIC middlebox-compat запрещён (RFC 9001 §8.4) — непустой сервер
        // обязан счесть нарушением: BoringSSL отвечает CONNECTION_CLOSE crypto decode_error
        // (полевой лог beta25: код 0x132 в Initial на каждый наш пакет, с beta21).
        body.write(0)
        if (variant == 7) { // V7: только TLS_AES_128_GCM_SHA256
            writeU16(body, 2)
            writeU16(body, 0x1301)
        } else {
            writeU16(body, 6)
            writeU16(body, 0x1301)
            writeU16(body, 0x1302)
            writeU16(body, 0x1303)
        }
        body.write(1)
        body.write(0) // compression_methods: null
        writeU16(body, extBytes.size)
        body.write(extBytes)
        return tlsMessage(1, body.toByteArray())
    }

    internal class ServerHelloInfo(
        val cipher: Int,
        val group: Int,
        val point: ByteArray,
        val helloRetry: Boolean
    )

    /** Разбор ServerHello (сообщение целиком, с 4-байтным заголовком). Null — не SH. */
    internal fun parseServerHello(msg: ByteArray): ServerHelloInfo? {
        if (msg.size < 4 || msg[0].toInt() != 2) return null
        val bodyLen = ((msg[1].toInt() and 0xFF) shl 16) or ((msg[2].toInt() and 0xFF) shl 8) or
            (msg[3].toInt() and 0xFF)
        if (4 + bodyLen > msg.size || bodyLen < 2 + 32 + 1 + 2 + 1 + 2) return null
        var off = 4 + 2 // legacy_version
        val random = msg.copyOfRange(off, off + 32)
        off += 32
        val sidLen = msg[off].toInt() and 0xFF
        off += 1 + sidLen
        if (off + 2 + 1 + 2 > msg.size) return null
        val cipher = u16(msg, off)
        off += 2 + 1 // compression
        val extLen = u16(msg, off)
        off += 2
        val extEnd = minOf(off + extLen, msg.size)
        var group = 0
        var point = ByteArray(0)
        while (off + 4 <= extEnd) {
            val etype = u16(msg, off)
            val elen = u16(msg, off + 2)
            off += 4
            if (off + elen > extEnd) break
            if (etype == 51 && elen >= 4) { // key_share: группа + точка сервера
                group = u16(msg, off)
                val plen = u16(msg, off + 2)
                if (plen == elen - 4) point = msg.copyOfRange(off + 4, off + 4 + plen)
            }
            off += elen
        }
        val hrrRandom = sha256Of(listOf("HelloRetryRequest".toByteArray(Charsets.US_ASCII)))
        return ServerHelloInfo(cipher, group, point, random.contentEquals(hrrRandom))
    }

    /** Режет непрерывный CRYPTO-поток на целые TLS-сообщения (type+len24+body). */
    internal fun parseTlsMessages(stream: ByteArray): List<ByteArray> {
        val out = mutableListOf<ByteArray>()
        var off = 0
        while (off + 4 <= stream.size) {
            val len = ((stream[off + 1].toInt() and 0xFF) shl 16) or
                ((stream[off + 2].toInt() and 0xFF) shl 8) or (stream[off + 3].toInt() and 0xFF)
            if (len < 0 || off + 4 + len > stream.size) break
            out += stream.copyOfRange(off, off + 4 + len)
            off += 4 + len
        }
        return out
    }

    /** Тело Finished-сообщения (verify_data) или null, если это не Finished. */
    internal fun finishedVerifyData(msg: ByteArray): ByteArray? {
        if (msg.size < 4 || msg[0].toInt() != 20) return null
        val len = ((msg[1].toInt() and 0xFF) shl 16) or ((msg[2].toInt() and 0xFF) shl 8) or
            (msg[3].toInt() and 0xFF)
        if (4 + len > msg.size) return null
        return msg.copyOfRange(4, 4 + len)
    }

    /** Клиентское Certificate (TLS 1.3): пустой контекст, один серт устройства, без расширений. */
    internal fun buildCertificateMessage(certDer: ByteArray): ByteArray {
        val entry = ByteArrayOutputStream()
        entry.write(len24(certDer.size))
        entry.write(certDer)
        writeU16(entry, 0) // extensions листа — пусто
        val entryBytes = entry.toByteArray()
        val body = ByteArrayOutputStream()
        body.write(0) // certificate_request_context — пусто
        body.write(len24(entryBytes.size))
        body.write(entryBytes)
        return tlsMessage(11, body.toByteArray())
    }

    /** beta53: пробный IPv4 ICMP echo (1.1.1.1) для DATAGRAM-инкапсуляции CONNECT-IP. */
    internal fun buildProbeIpPacket(srcIp: ByteArray = byteArrayOf(172.toByte(), 16, 0, 2), icmpId: Int = 0xBEEF, seq: Int = 1): ByteArray {
        fun checksum(data: ByteArray, offset: Int, len: Int): Int {
            var sum = 0
            var i = offset
            val end = offset + len
            while (i + 1 < end) {
                sum += ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
                i += 2
            }
            if (i < end) sum += (data[i].toInt() and 0xFF) shl 8
            while (sum ushr 16 != 0) sum = (sum and 0xFFFF) + (sum ushr 16)
            return sum.inv() and 0xFFFF
        }
        val payload = "WARP-SCOUT-PROBE".toByteArray(Charsets.US_ASCII)
        val icmpLen = 8 + payload.size
        val totalLen = 20 + icmpLen
        val out = ByteArray(totalLen)
        out[0] = 0x45
        out[2] = (totalLen ushr 8).toByte(); out[3] = totalLen.toByte()
        out[4] = 0x1B; out[5] = 0x53 // identification
        out[8] = 64 // TTL
        out[9] = 1 // ICMP
        srcIp.copyInto(out, 12)
        byteArrayOf(1, 1, 1, 1).copyInto(out, 16)
        val ipCsum = checksum(out, 0, 20)
        out[10] = (ipCsum ushr 8).toByte(); out[11] = ipCsum.toByte()
        out[20] = 8 // echo request
        out[24] = (icmpId ushr 8).toByte(); out[25] = icmpId.toByte() // id
        out[26] = (seq ushr 8).toByte(); out[27] = seq.toByte() // seq
        payload.copyInto(out, 28)
        val icmpCsum = checksum(out, 20, icmpLen)
        out[22] = (icmpCsum ushr 8).toByte(); out[23] = icmpCsum.toByte()
        return out
    }

    /** beta54: контрольная сумма ones-complement для IP/ICMP/TCP/UDP. */
    internal fun packetChecksum(data: ByteArray, offset: Int, len: Int): Int {
        var sum = 0
        var i = offset
        val end = offset + len
        while (i + 1 < end) {
            sum += ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < end) sum += (data[i].toInt() and 0xFF) shl 8
        while (sum ushr 16 != 0) sum = (sum and 0xFFFF) + (sum ushr 16)
        return sum.inv() and 0xFFFF
    }

    internal fun transportChecksum(srcIp: ByteArray, dstIp: ByteArray, proto: Int, segment: ByteArray): Int {
        val pseudo = ByteArray(12)
        srcIp.copyInto(pseudo, 0)
        dstIp.copyInto(pseudo, 4)
        pseudo[9] = proto.toByte()
        pseudo[10] = (segment.size ushr 8).toByte(); pseudo[11] = segment.size.toByte()
        var sum = 0
        fun addPart(data: ByteArray, off: Int, len: Int) {
            var i = off
            val end = off + len
            while (i + 1 < end) {
                sum += ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
                i += 2
            }
            if (i < end) sum += (data[i].toInt() and 0xFF) shl 8
        }
        addPart(pseudo, 0, 12)
        addPart(segment, 0, segment.size)
        while (sum ushr 16 != 0) sum = (sum and 0xFFFF) + (sum ushr 16)
        return sum.inv() and 0xFFFF
    }

    internal fun buildIpPacket(srcIp: ByteArray, dstIp: ByteArray, proto: Int, payload: ByteArray, ident: Int): ByteArray {
        val totalLen = 20 + payload.size
        val out = ByteArray(totalLen)
        out[0] = 0x45
        out[2] = (totalLen ushr 8).toByte(); out[3] = totalLen.toByte()
        out[4] = (ident ushr 8).toByte(); out[5] = ident.toByte()
        out[8] = 64 // TTL
        out[9] = proto.toByte()
        srcIp.copyInto(out, 12)
        dstIp.copyInto(out, 16)
        payload.copyInto(out, 20)
        val c = packetChecksum(out, 0, 20)
        out[10] = (c ushr 8).toByte(); out[11] = c.toByte()
        return out
    }

    /** beta54: UDP DNS-запрос example.com → 1.1.1.1:53 (src-порт 53453). */
    internal fun buildUdpDnsPacket(): ByteArray {
        val srcIp = byteArrayOf(172.toByte(), 16, 0, 2)
        val dstIp = byteArrayOf(1, 1, 1, 1)
        val qname = byteArrayOf(7) + "example".toByteArray(Charsets.US_ASCII) +
            byteArrayOf(3) + "com".toByteArray(Charsets.US_ASCII) + byteArrayOf(0)
        val dns = ByteArrayOutputStream()
        dns.write(0x12); dns.write(0x34) // id
        dns.write(0x01); dns.write(0x00) // RD
        dns.write(0x00); dns.write(0x01) // qdcount
        dns.write(0x00); dns.write(0x00); dns.write(0x00); dns.write(0x00); dns.write(0x00); dns.write(0x00)
        dns.write(qname)
        dns.write(0x00); dns.write(0x01) // A
        dns.write(0x00); dns.write(0x01) // IN
        val dnsBytes = dns.toByteArray()
        val udp = ByteArray(8 + dnsBytes.size)
        udp[0] = (53453 ushr 8).toByte(); udp[1] = 53453.toByte()
        udp[2] = 0; udp[3] = 53
        udp[4] = (udp.size ushr 8).toByte(); udp[5] = udp.size.toByte()
        dnsBytes.copyInto(udp, 8)
        val c = transportChecksum(srcIp, dstIp, 17, udp)
        udp[6] = (c ushr 8).toByte(); udp[7] = c.toByte()
        return buildIpPacket(srcIp, dstIp, 17, udp, 0x1B55)
    }

    internal const val TCP_PROBE_SEQ = 0x13572468

    /** beta54: TCP SYN 172.16.0.2:44123 → 1.1.1.1:443. */
    internal fun buildTcpSynPacket(): ByteArray {
        val srcIp = byteArrayOf(172.toByte(), 16, 0, 2)
        val dstIp = byteArrayOf(1, 1, 1, 1)
        val tcp = ByteArray(20)
        tcp[0] = (44123 ushr 8).toByte(); tcp[1] = 44123.toByte()
        tcp[2] = (443 ushr 8).toByte(); tcp[3] = 443.toByte()
        tcp[4] = (TCP_PROBE_SEQ ushr 24).toByte()
        tcp[5] = (TCP_PROBE_SEQ ushr 16).toByte()
        tcp[6] = (TCP_PROBE_SEQ ushr 8).toByte()
        tcp[7] = TCP_PROBE_SEQ.toByte()
        tcp[12] = 0x50 // data offset 5
        tcp[13] = 0x02 // SYN
        tcp[14] = (64240 ushr 8).toByte(); tcp[15] = 64240.toByte()
        val c = transportChecksum(srcIp, dstIp, 6, tcp)
        tcp[16] = (c ushr 8).toByte(); tcp[17] = c.toByte()
        return buildIpPacket(srcIp, dstIp, 6, tcp, 0x1B56)
    }

    /** beta54: ICMP echo с заданной длиной payload (проверка MTU/фрагментации). */
    internal fun buildSizedIcmpPacket(payloadLen: Int, icmpId: Int = 0xBEEF, seq: Int = 7): ByteArray {
        val icmp = ByteArray(8 + payloadLen)
        icmp[0] = 8
        icmp[4] = (icmpId ushr 8).toByte(); icmp[5] = icmpId.toByte()
        icmp[6] = (seq ushr 8).toByte(); icmp[7] = seq.toByte()
        for (i in 8 until icmp.size) icmp[i] = 0x41
        val c = packetChecksum(icmp, 0, icmp.size)
        icmp[2] = (c ushr 8).toByte(); icmp[3] = c.toByte()
        return buildIpPacket(byteArrayOf(172.toByte(), 16, 0, 2), byteArrayOf(1, 1, 1, 1), 1, icmp, 0x1B54)
    }

    internal fun buildFinishedMessage(trafficSecret: ByteArray, transcriptHash: ByteArray): ByteArray =
        tlsMessage(20, Crypto.hmacSha256(finishedKey(trafficSecret), transcriptHash))

    // ------------------------------------------------------------------- EC

    internal fun newEcKeyPair(): KeyPair =
        KeyPairGenerator.getInstance("EC")
            .apply { initialize(ECGenParameterSpec("secp256r1")) }
            .generateKeyPair()

    private fun be32(v: BigInteger): ByteArray {
        val b = v.toByteArray()
        return when {
            b.size == 32 -> b
            b.size == 33 -> b.copyOfRange(1, 33) // ведущий ноль знака
            b.size < 32 -> ByteArray(32).also { b.copyInto(it, 32 - b.size) }
            else -> b.copyOfRange(b.size - 32, b.size)
        }
    }

    /** Несжатая точка P-256 публичного ключа (0x04 || X || Y). */
    internal fun ecPointBytes(public: PublicKey): ByteArray {
        val w = (public as ECPublicKey).w
        return byteArrayOf(4) + be32(w.affineX) + be32(w.affineY)
    }

    internal fun ecPublicFromPoint(point: ByteArray): PublicKey? {
        if (point.size != 65 || point[0] != 4.toByte()) return null
        return runCatching {
            val params = java.security.AlgorithmParameters.getInstance("EC")
            params.init(ECGenParameterSpec("secp256r1"))
            val spec = params.getParameterSpec(java.security.spec.ECParameterSpec::class.java)
            val x = BigInteger(1, point.copyOfRange(1, 33))
            val y = BigInteger(1, point.copyOfRange(33, 65))
            KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(ECPoint(x, y), spec))
        }.getOrNull()
    }

    // ---- X25519 (RFC 7748) на BigInteger: доля key_share (вариант 10) и HPKE в ECH ----
    internal fun x25519Curve(scalarIn: ByteArray, uIn: ByteArray): ByteArray {
        val p = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))
        val a24 = BigInteger.valueOf(121665)
        val k = scalarIn.copyOf()
        k[0] = (k[0].toInt() and 248).toByte()
        k[31] = ((k[31].toInt() and 127) or 64).toByte()
        fun decodeU(b: ByteArray): BigInteger {
            val le = b.copyOf()
            le[31] = (le[31].toInt() and 127).toByte()
            var v = BigInteger.ZERO
            for (i in 31 downTo 0) v = v.shiftLeft(8).add(BigInteger.valueOf((le[i].toInt() and 0xFF).toLong()))
            return v
        }
        fun encodeU(v: BigInteger): ByteArray {
            val out = ByteArray(32)
            var x = v.mod(p)
            for (i in 0..31) {
                out[i] = x.and(BigInteger.valueOf(0xFF)).toInt().toByte()
                x = x.shiftRight(8)
            }
            return out
        }
        val x1 = decodeU(uIn)
        var x2 = BigInteger.ONE
        var z2 = BigInteger.ZERO
        var x3 = x1
        var z3 = BigInteger.ONE
        var swap = 0
        for (t in 254 downTo 0) {
            val bit = (k[t / 8].toInt() shr (t % 8)) and 1
            swap = swap xor bit
            if (swap == 1) {
                var tmp = x2; x2 = x3; x3 = tmp
                tmp = z2; z2 = z3; z3 = tmp
            }
            swap = bit
            val a = x2.add(z2).mod(p)
            val aa = a.multiply(a).mod(p)
            val b = x2.subtract(z2).mod(p)
            val bb = b.multiply(b).mod(p)
            val e = aa.subtract(bb).mod(p)
            val c = x3.add(z3).mod(p)
            val d = x3.subtract(z3).mod(p)
            val da = d.multiply(a).mod(p)
            val cb = c.multiply(b).mod(p)
            val daCb = da.add(cb).mod(p)
            val daMc = da.subtract(cb).mod(p)
            x3 = daCb.multiply(daCb).mod(p)
            z3 = x1.multiply(daMc.multiply(daMc).mod(p)).mod(p)
            x2 = aa.multiply(bb).mod(p)
            z2 = e.multiply(aa.add(a24.multiply(e).mod(p))).mod(p)
        }
        if (swap == 1) {
            var tmp = x2; x2 = x3; x3 = tmp
            tmp = z2; z2 = z3; z3 = tmp
        }
        if (z2 == BigInteger.ZERO) return ByteArray(32)
        return encodeU(x2.multiply(z2.modInverse(p)))
    }

    private fun hpkeExpandSha256(prk: ByteArray, info: ByteArray, len: Int): ByteArray {
        val out = ByteArrayOutputStream()
        var t = ByteArray(0)
        var counter = 1
        while (out.size() < len) {
            val data = ByteArrayOutputStream()
            data.write(t)
            data.write(info)
            data.write(counter)
            t = Crypto.hmacSha256(prk, data.toByteArray())
            out.write(t)
            counter++
        }
        return out.toByteArray().copyOf(len)
    }

    private fun hpkeLabeledExtract(suiteId: ByteArray, label: String, ikm: ByteArray): ByteArray {
        val labeled = ByteArrayOutputStream()
        labeled.write("HPKE-v1".toByteArray(Charsets.US_ASCII))
        labeled.write(suiteId)
        labeled.write(label.toByteArray(Charsets.US_ASCII))
        labeled.write(ikm)
        return hkdfExtract(ByteArray(32), labeled.toByteArray())
    }

    private fun hpkeLabeledExpand(prk: ByteArray, suiteId: ByteArray, label: String, info: ByteArray, len: Int): ByteArray {
        val labeled = ByteArrayOutputStream()
        labeled.write((len shr 8) and 0xFF)
        labeled.write(len and 0xFF)
        labeled.write("HPKE-v1".toByteArray(Charsets.US_ASCII))
        labeled.write(suiteId)
        labeled.write(label.toByteArray(Charsets.US_ASCII))
        labeled.write(info)
        return hpkeExpandSha256(prk, labeled.toByteArray(), len)
    }

    /** ECH-сборка beta35: внешний CH на провод, внутренний — в транскрипт (RFC 9849, как BoringSSL). */
    internal class EchBuilt(val wireOuter: ByteArray, val innerTranscript: ByteArray)

    // ECHConfig для cloudflare-ech.com (фикстура Aether от 2026-10-01): config_id=0xaf,
    // DHKEM X25519 (0x0020), AES-128-GCM (0x0001), maximum_name_length=0, public_name как в конфиге.
    // raw (69 байт) — элемент ECHConfigList без его 2-байтной длины; идёт в HPKE info.
    private val echConfigRaw: ByteArray = byteArrayOf(0xfe.toByte(), 0x0d, 0x00, 0x41, 0xaf.toByte(), 0x00, 0x20, 0x00, 0x20, 0x9b.toByte(), 0x2b, 0x59, 0x98.toByte(), 0x0d, 0x81.toByte(), 0x73, 0xfc.toByte(), 0x10, 0x27, 0xe9.toByte(), 0x2e, 0x6d, 0xf9.toByte(), 0x0f, 0xef.toByte(), 0xf8.toByte(), 0xe7.toByte(), 0xa3.toByte(), 0xdd.toByte(), 0xe1.toByte(), 0x4d, 0xc6.toByte(), 0xd3.toByte(), 0xd6.toByte(), 0x83.toByte(), 0x3e, 0x74, 0x7c, 0xd9.toByte(), 0xc5.toByte(), 0x3c, 0x00, 0x04, 0x00, 0x01, 0x00, 0x01, 0x00, 0x12, 0x63, 0x6c, 0x6f, 0x75, 0x64, 0x66, 0x6c, 0x61, 0x72, 0x65, 0x2d, 0x65, 0x63, 0x68, 0x2e, 0x63, 0x6f, 0x6d, 0x00, 0x00)
    private val echConfigPubKey: ByteArray get() = echConfigRaw.copyOfRange(9, 41)

    internal fun buildEchHellos(scid: ByteArray, origDcid: ByteArray, point: ByteArray, outerVariant: Int = 1): EchBuilt {
        val rnd = SecureRandom()
        // Внутренний CH: настоящий SNI + плейсхолдер ECH [0x01] (ECH_CLIENT_INNER).
        val innerMsg = buildClientHello(MasqueProbe.CONSUMER_SNI, scid, origDcid, point, 0, echExtData = byteArrayOf(1))
        // EncodedClientHelloInner: расширения 10/13/45/51 «сжаты» в ech_outer_extensions.
        val encoded = echEncodedPlaintext(innerMsg)
        // HPKE sender: DHKEM X25519 + HKDF-SHA256 + AES-128-GCM, info = "tls ech\0" || raw.
        val ephPriv = ByteArray(32).also { rnd.nextBytes(it) }
        val base9 = ByteArray(32).also { it[0] = 9 }
        val enc = x25519Curve(ephPriv, base9)
        val dh = x25519Curve(ephPriv, echConfigPubKey)
        val kemSuite = byteArrayOf(0x4B, 0x45, 0x4D, 0x00, 0x20) // "KEM" || kem_id (RFC 9180)
        val kemContext = enc + echConfigPubKey
        val eaePrk = hpkeLabeledExtract(kemSuite, "eae_prk", dh)
        val sharedSecret = hpkeLabeledExpand(eaePrk, kemSuite, "shared_secret", kemContext, 32)
        val suiteId = byteArrayOf(0x00, 0x20, 0x00, 0x01, 0x00, 0x01) // kem || kdf || aead
        val info = byteArrayOf(0x74, 0x6c, 0x73, 0x20, 0x65, 0x63, 0x68, 0x00) + echConfigRaw // "tls ech\0" || raw
        val key = hpkeLabeledExpand(sharedSecret, suiteId, "key", info, 16)
        val nonce = hpkeLabeledExpand(sharedSecret, suiteId, "nonce", info, 12)
        // Внешний CH (без TP — вариант 1) с нулевым пейлоадом ECH = AAD; шифртекст — в хвост.
        val payloadLen = encoded.size + 16
        val echData = ByteArrayOutputStream()
        echData.write(0) // ECH_CLIENT_OUTER
        echData.write(byteArrayOf(0, 1)) // kdf_id = HKDF-SHA256
        echData.write(byteArrayOf(0, 1)) // aead_id = AES-128-GCM
        echData.write(echConfigRaw[4].toInt()) // config_id
        echData.write(0); echData.write(enc.size); echData.write(enc)
        echData.write((payloadLen shr 8) and 0xFF); echData.write(payloadLen and 0xFF)
        echData.write(ByteArray(payloadLen))
        val outerMsg = buildClientHello("cloudflare-ech.com", scid, origDcid, point, outerVariant, echExtData = echData.toByteArray())
        val ct = Crypto.aesGcm(key, nonce, encoded, outerMsg)
        val wire = outerMsg.copyOf()
        ct.copyInto(wire, wire.size - payloadLen)
        return EchBuilt(wire, innerMsg)
    }

    /** EncodedClientHelloInner (RFC 9849 §6.1): тело inner CH + сжатые внешние расширения + паддинг. */
    private fun echEncodedPlaintext(innerMsg: ByteArray): ByteArray {
        fun u16(b: ByteArray, off: Int): Int = ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)
        var off = 4 + 2 + 32
        off += 1 + (innerMsg[off].toInt() and 0xFF) // session_id (пуст)
        val csLen = u16(innerMsg, off); off += 2 + csLen
        off += 1 + (innerMsg[off].toInt() and 0xFF) // compression_methods
        val extLenOff = off
        val extLen = u16(innerMsg, off); off += 2
        val end = off + extLen
        val compressed = intArrayOf(10, 13, 45, 51) // supported_groups, sigalgs, psk_modes, key_share
        val exts = ByteArrayOutputStream()
        val seen = mutableListOf<Int>()
        var p = off
        while (p + 4 <= end) {
            val t = u16(innerMsg, p); val l = u16(innerMsg, p + 2)
            if (t in compressed) seen += t else exts.write(innerMsg, p, 4 + l)
            p += 4 + l
        }
        if (seen.isNotEmpty()) {
            val list = ByteArrayOutputStream()
            seen.forEach { writeU16(list, it) }
            val data = ByteArrayOutputStream()
            data.write(seen.size * 2)
            data.write(list.toByteArray())
            writeU16(exts, 0xfd00) // ech_outer_extensions
            writeU16(exts, data.size())
            exts.write(data.toByteArray())
        }
        val body = ByteArrayOutputStream()
        body.write(innerMsg, 4, extLenOff - 4)
        val extBytes = exts.toByteArray()
        writeU16(body, extBytes.size)
        body.write(extBytes)
        var plain = body.toByteArray()
        val padLen = 31 - ((plain.size - 1) % 32) // до кратного 32 (maximum_name_length=0)
        if (padLen > 0) plain += ByteArray(padLen)
        return plain
    }

    /** ECDH P-256; секрет паддим слева до 32 байт (ведущие нули). */
    internal fun ecdhShared(private: PrivateKey, public: PublicKey): ByteArray {
        val agreement = KeyAgreement.getInstance("ECDH")
        agreement.init(private)
        agreement.doPhase(public, true)
        val secret = agreement.generateSecret()
        if (secret.size >= 32) return secret.copyOfRange(secret.size - 32, secret.size)
        return ByteArray(32).also { secret.copyInto(it, 32 - secret.size) }
    }

    /** ASN.1 DER сигнатуры ECDSA → сырая r||s по 32 байта (формат TLS). */
    internal fun ecdsaDerToRaw(der: ByteArray): ByteArray {
        require(der.size >= 8 && der[0] == 0x30.toByte()) { "bad DER signature" }
        var off = 2
        if (der[1].toInt() and 0x80 != 0) off += (der[1].toInt() and 0x7F) // длинная форма длины
        require(der[off] == 0x02.toByte()) { "DER: ожидал INTEGER r" }
        val rLen = der[off + 1].toInt() and 0xFF
        val r = der.copyOfRange(off + 2, off + 2 + rLen)
        off += 2 + rLen
        require(der[off] == 0x02.toByte()) { "DER: ожидал INTEGER s" }
        val sLen = der[off + 1].toInt() and 0xFF
        val s = der.copyOfRange(off + 2, off + 2 + sLen)
        return be32(BigInteger(1, r)) + be32(BigInteger(1, s))
    }

    /** Подпись CertificateVerify клиентом (ECDSA-SHA256, сырые r||s). */
    internal fun signCertificateVerify(key: PrivateKey, signingInput: ByteArray): ByteArray {
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(key)
        signer.update(signingInput)
        // beta48: TLS ждёт DER (ASN.1 ECDSA-Sig-Value, ~70 байт — как серверная подпись
        // в его CV-сообщении type=15 из логов). Сырые r||s BoringSSL не парсит.
        return signer.sign()
    }

    // ------------------------------------------------------------------- прогон

    /**
     * Одна QUIC-HS попытка на [ip]:[port] с SNI [sni]. [device] — одноразовое
     * устройство MASQUE-пробника (для клиентского серта на этапе «сервер
     * попросил серт»); null — останавливаемся до mTLS.
     */
    internal fun run(
        ip: String,
        port: Int,
        sni: String,
        device: MasqueProbe.EnrolledDevice?,
        log: (String) -> Unit,
        isCancelled: () -> Boolean = { false },
        timeoutMs: Int = 9000,
        variant: Int = 0,
        rfcInitialKeys: Boolean = false,
        resetPnAfterRetry: Boolean = false,
        cidLen: Int = 20, // beta44: 20 байт как в usque (без этого бэкенд «occasionally throws PROTOCOL_VIOLATION»)
        ech: Boolean = false,
        h3: Boolean = false,
        plainGet: Boolean = false,
        liveTunnel: Boolean = false,
        onSocketReady: ((DatagramSocket) -> Unit)? = null,
        onTunnelReady: () -> Unit = {},
        tunIn: () -> ByteArray? = { null },
        tunOut: (ByteArray) -> Unit = {}
    ): Outcome {
        val tag0 = if (variant == 0) "QUIC-HS $ip SNI=$sni" else "QUIC-HS $ip SNI=$sni V$variant(${chVariantName(variant)})"
        val tag = tag0 + (if (rfcInitialKeys) " RFCKEYS" else "") + (if (resetPnAfterRetry) " REF20" else "") + (if (ech) " ECH" else "") + (if (plainGet) " GET" else "")
        val rnd = SecureRandom()
        val clientDcid0 = ByteArray(cidLen).also { rnd.nextBytes(it) }
        val scid = ByteArray(cidLen).also { rnd.nextBytes(it) }
        val keyPair = newEcKeyPair()
        val point = ecPointBytes(keyPair.public)
        // beta35: вариант 10 — вторая доля X25519 (сервер выберет её — shared secret лестницей ниже).
        val x25519Priv: ByteArray? = if (variant == 10 || variant == 12) ByteArray(32).also { rnd.nextBytes(it) } else null
        val xPoint = x25519Priv?.let { x25519Curve(it, ByteArray(32).also { b -> b[0] = 9 }) }
        // beta35 ECH: на проводе внешний CH, в транскрипте секретов — внутренний (как BoringSSL).
        val echBuilt = if (ech) buildEchHellos(scid, clientDcid0, point, variant) else null
        val chMsg = echBuilt?.wireOuter ?: buildClientHello(sni, scid, clientDcid0, point, variant, xPoint = xPoint)
        val transcriptCh = echBuilt?.innerTranscript ?: chMsg

        var level = "NO_RESPONSE"
        var sawRetry = false
        var retryToken: ByteArray? = null
        var sawVn = false
        var sawDatagram = false
        var initialDecrypted = false
        var shInfo: ServerHelloInfo? = null
        var shMsg: ByteArray? = null
        var eeSeen = false
        var certRequested = false
        var certInfo = ""
        var serverFinishedVerified = false
        var finishedMismatch = false
        // beta75: аутентификация сервера — цепочка сертификатов, имя (SNI) и подпись
        // CertificateVerify (см. ServerAuth). Finished-HMAC один сервер не аутентифицирует.
        val serverCertChain = mutableListOf<java.security.cert.X509Certificate>()
        var serverCvVerified = false
        var serverChainOk = false
        var serverHostOk = false
        var serverAuthChecked = false
        var serverAuthOk = false
        var handshakeDoneSeen = false
        var ackedAppMax = -1L // beta50: макс. pn наших 1-RTT, подтверждённых серверным ACK
        var appCloseInfo = "" // beta51: CONNECTION_CLOSE в 1-RTT (код+причина)
        var appTrafficOk = false

        val socket = DatagramSocket()
        // beta62: большие буферы сокета — режем потери на всплесках трафика (спидтест beta61: 9% потерь)
        runCatching { socket.receiveBufferSize = 4_194_304; socket.sendBufferSize = 4_194_304 }
        // beta56: Android защищает сокет от собственного TUN (VpnService.protect) до любых отправок.
        // beta75: отказ protect() (false/исключение) фатален — по незащищённому сокету не
        // работаем (трафик закольцевался бы в собственный TUN). Сокет закрыт, попытка мертва.
        val sockErr = runCatching { onSocketReady?.invoke(socket) }.exceptionOrNull()
        if (sockErr != null) {
            log("MASQUE: защита сокета не удалась (${sockErr.javaClass.simpleName}: ${sockErr.message}) — соединение прекращено, незащищённый сокет не используется")
            runCatching { socket.close() }
            return Outcome("SOCKET_NOT_PROTECTED", "protect() сокета не сработал (${sockErr.message}) — попытка остановлена во избежание петли через TUN")
        }
        try {
            socket.connect(InetSocketAddress(InetAddress.getByName(ip), port))
        } catch (e: Exception) {
            log("→ [$tag] не подняли UDP-сокет: ${e.javaClass.simpleName}: ${e.message}")
            runCatching { socket.close() }
            return Outcome("NO_RESPONSE", "сокет не поднялся: ${e.message}")
        }

        // Состояние соединения (локальные var мутируются обработчиками ниже).
        var currentDcid: ByteArray = clientDcid0
        var currentToken = ByteArray(0)
        var clientInitialKeys = initialKeys(clientDcid0, true)
        var serverInitialKeys: TrafficKeys? = null
        var nextInitialPn = 0L
        var largestInitialPn = -1L
        var largestHandshakePn = -1L
        var largestApPn = -1L
        var serverScidFromPacket: ByteArray? = null
        var serverInitialScid: ByteArray? = null
        val receivedInitialPns = mutableSetOf<Long>()
        val receivedHandshakePns = mutableSetOf<Long>()
        val initialCrypto = CryptoReassembler()
        val handshakeCrypto = CryptoReassembler()
        val bufferedInitialPackets = mutableListOf<ByteArray>()
        val bufferedHandshakePackets = mutableListOf<ByteArray>()
        val bufferedShortPackets = mutableListOf<ByteArray>()
        var clientHsKeys: TrafficKeys? = null
        var serverHsKeys: TrafficKeys? = null
        var hsSecretHolder: ByteArray? = null
        var serverHsTrafficSecret: ByteArray? = null
        var clientHsTrafficSecret: ByteArray? = null
        var apKeysCache: TrafficKeys? = null
        var clientApKeysCache: TrafficKeys? = null
        var nextApPn = 0L
        val receivedApPns = mutableSetOf<Long>()
        var receivedApMax = -1L // beta72: максимум pn держим инкрементом — maxOrNull() по растущему сету на каждый пакет дорога
        var h3Level = ""
        var connectStatus: String? = null
        val h3SettingsSeen = mutableListOf<String>()
        val capsuleLog = mutableListOf<String>()
        var datagramCount = 0
        var firstDatagramInfo = ""
        val receivedIpPackets = ArrayDeque<ByteArray>() // beta72: очередь FIFO без O(n^2) removeAt(0)
        var dataplaneInfo = ""
        var h3InitSent = false
        val streamBins = mutableMapOf<Int, CryptoReassembler>()
        val h3Pos = mutableMapOf<Int, Int>()
        val h3StreamType = mutableMapOf<Int, Long>()
        var controlStreamId = -1
        var apFailLogged = false
        val serverFlightMsgs = mutableListOf<ByteArray>()
        var serverFlightParsed = 0
        val ackedByServer = mutableSetOf<Long>()
        var undecryptableLogged = false
        var initialPktLogCount = 0
        var handshakePktLogCount = 0
        var lastAckedInitialMax = -1L
        var lastContigLogged = -1
        val ackedByServerInitial = mutableSetOf<Long>()
        var serverAckLogged = false
        var ackSendFailLogged = false
        var firstShortInfo: String? = null
        var probeCount = 0
        var datagramLogCount = 0
        var initPayloadHexLogged = false
        var altServerInitialKeys: TrafficKeys? = null
        var altKeysLogged = false
        var totalDatagrams = 0
        var serverClose: String? = null

        fun sendInitialPacket(headerNote: String) {
            val frames = cryptoFrame(chMsg, 0)
            val packet = sealLongPacket(
                0, currentDcid, scid, currentToken, nextInitialPn, 4, frames, 1200, clientInitialKeys
            )
            val pnUsed = nextInitialPn
            nextInitialPn += 1
            socket.send(DatagramPacket(packet, packet.size))
            log("→ [$tag] Initial ушёл ($headerNote, ${packet.size} байт, pn=$pnUsed)")
        }

        fun sendInitialAckOnly() {
            val frames = buildAckFrame(receivedInitialPns)
            if (frames.isEmpty()) return
            val packet = sealLongPacket(
                0, currentDcid, scid, currentToken, nextInitialPn, 4, frames, 1200, clientInitialKeys
            )
            nextInitialPn += 1
            try {
                socket.send(DatagramPacket(packet, packet.size))
            } catch (e: Exception) {
                if (!ackSendFailLogged) {
                    ackSendFailLogged = true
                    log("→ [$tag] ACK Initial не ушёл: ${e.javaClass.simpleName}: ${e.message}")
                }
            }
        }

        /** PTO-проба: ACK + PING + повторный CRYPTO всего ClientHello с offset 0 (срывает дедлок «сервер ACKнул, но молчит»). */
        fun sendInitialProbe() {
            val frames = ByteArrayOutputStream()
            frames.write(buildAckFrame(receivedInitialPns))
            frames.write(0x01) // PING
            frames.write(cryptoFrame(chMsg, 0))
            val packet = sealLongPacket(
                0, currentDcid, scid, currentToken, nextInitialPn, 4, frames.toByteArray(), 1200, clientInitialKeys
            )
            val pnUsed = nextInitialPn
            nextInitialPn += 1
            socket.send(DatagramPacket(packet, packet.size))
            probeCount += 1
            log("→ [$tag] PTO-проба #$probeCount ушла (ACK+PING+CRYPTO повторно, pn=$pnUsed)")
        }

        /**
         * Попытка расшифровать короткий (1-RTT) пакет application-ключами сервера.
         * DCID в коротком заголовке — наш SCID (8 байт); pn_len защищён HP, поэтому
         * перебираем pnStart {1, 1+8}, а AEAD-тег — судья. Успех = ключи приложения
         * работают (сервер принял наш Finished).
         */
        /** Ключи 1-RTT обеих сторон — один раз после проверенного серверного Finished. */
        fun ensureApKeys(): Boolean {
            if (apKeysCache != null && clientApKeysCache != null) return true
            val hs = hsSecretHolder ?: return false
            if (!serverFinishedVerified || !serverAuthOk || shMsg == null) return false
            val master = hkdfExtract(derivedSecret(hs), ByteArray(32))
            val thAp = sha256Of(listOf(transcriptCh, shMsg!!) + serverFlightMsgs)
            val sApSecret = deriveSecret(master, "s ap traffic", thAp)
            val cApSecret = deriveSecret(master, "c ap traffic", thAp)
            apKeysCache = trafficKeys(sApSecret)
            clientApKeysCache = trafficKeys(cApSecret)
            // beta39: полная отладочная картина деривации 1-RTT для оффлайн-пересчёта
            log("→ [$tag] ap-derive debug: master=${master.size}Б thAp=${thAp.size}Б")
            log("→ [$tag] ap-derive debug: parts ch=${transcriptCh.size} sh=${shMsg!!.size} flight=${serverFlightMsgs.map { it.size }}")
            log("→ [$tag] ap-derive debug: cAp=${cApSecret.size}Б sAp=${sApSecret.size}Б")
            log("→ [$tag] ap-derive debug: cKey=${clientApKeysCache!!.key.size}Б cIv=${clientApKeysCache!!.iv.size}Б cHp=${clientApKeysCache!!.hp.size}Б")
            log("→ [$tag] ap-derive debug: sKey=${apKeysCache!!.key.size}Б sIv=${apKeysCache!!.iv.size}Б sHp=${apKeysCache!!.hp.size}Б")
            return true
        }

        fun h3LevelRank(l: String): Int = when (l) {
            "CONNECT_CAPSULE" -> 6; "CONNECT_200" -> 5; "H3_SETTINGS_OK" -> 4; "H3_SENT" -> 3
            "APP_KEYS_OK" -> 2; "MTLS_ACKED" -> 1; else -> 0
        }

        /** Разбор накопленных байтов потока: тип uni-потока сервера, затем кадры H3 по мере полноты. */
        fun drainH3(id: Int) {
            val bin = streamBins[id] ?: return
            val text = bin.contiguous()
            var pos = h3Pos[id] ?: 0
            if (id !in h3StreamType) {
                if (id % 2 == 1) { // серверный однонаправленный: первый varint — тип потока
                    val (t, after) = readVarint(text, pos) ?: return
                    h3StreamType[id] = t; pos = after
                    if (t == 0L) controlStreamId = id
                    log("← [$tag] H3 stream $id: тип потока сервера $t")
                } else {
                    h3StreamType[id] = -1L // двунаправленный — префикса типа нет
                }
            }
            while (true) {
                val (ftype, a1) = readVarint(text, pos) ?: break
                val (flen, a2) = readVarint(text, a1) ?: break
                if (flen < 0 || a2 + flen > text.size) break
                val body = text.copyOfRange(a2, (a2 + flen).toInt())
                pos = (a2 + flen).toInt()
                when {
                    id == controlStreamId -> when (ftype) {
                        0x04L -> { // SETTINGS
                            var p = 0; val parts = mutableListOf<String>()
                            while (p < body.size) {
                                val (sid, q1) = readVarint(body, p) ?: break
                                val (sval, q2) = readVarint(body, q1) ?: break
                                parts += "0x${sid.toString(16)}=$sval"; p = q2
                            }
                            h3SettingsSeen += parts
                            log("← [$tag] H3 SETTINGS сервера (stream $id): ${parts.joinToString(" ")}")
                            if (h3LevelRank(h3Level) < 4) h3Level = "H3_SETTINGS_OK"
                        }
                        0x07L -> log("← [$tag] H3 GOAWAY (stream $id, ${body.size} байт)")
                        else -> log("← [$tag] H3 control frame type=0x${ftype.toString(16)} len=${body.size} (stream $id)")
                    }
                    id == 0 -> when (ftype) {
                        0x01L -> { // HEADERS ответа
                            val (fields, err) = qpackDecodeFieldSection(body)
                            connectStatus = fields.firstOrNull { it.first == ":status" }?.second
                            log("← [$tag] H3 HEADERS ответа (stream 0): status=$connectStatus fields=$fields" + (err?.let { " (decode: $it)" } ?: ""))
                            if (err != null && fields.isEmpty()) log("← [$tag] H3 HEADERS не декодировались (${body.size} байт)")
                            if (connectStatus == "200" && h3LevelRank(h3Level) < 5) h3Level = "CONNECT_200"
                        }
                        0x00L -> { // DATA — капсулы CONNECT-IP
                            var p = 0
                            while (p < body.size) {
                                val (ctype, c1) = readVarint(body, p) ?: break
                                val (clen, c2) = readVarint(body, c1) ?: break
                                if (clen < 0 || c2 + clen > body.size) break
                                val cbody = body.copyOfRange(c2, (c2 + clen).toInt())
                                capsuleLog += "type=$ctype len=$clen"
                                log("← [$tag] H3 DATA капсула (stream 0): type=$ctype len=$clen")
                                if (h3LevelRank(h3Level) < 6) h3Level = "CONNECT_CAPSULE"
                                p = (c2 + clen).toInt()
                            }
                        }
                        else -> log("← [$tag] H3 frame type=0x${ftype.toString(16)} len=${body.size} (stream 0)")
                    }
                    else -> Unit
                }
            }
            h3Pos[id] = pos
        }

        fun processAppStream(streamId: Long, offset: Long, data: ByteArray, fin: Boolean) {
            val id = streamId.toInt()
            val bin = streamBins.getOrPut(id) { CryptoReassembler() }
            bin.add(offset.toInt(), data)
            drainH3(id)
        }

        fun processAppDatagram(payload: ByteArray) {
            datagramCount++
            val q = readVarint(payload, 0)
            val ctx = q?.let { readVarint(payload, it.second) }
            val ipOff = ctx?.second ?: 0
            var logged54 = false
            // beta54/55: складываем IP-датаграммы и логируем каждую полностью
            if (ipOff > 0 && ipOff < payload.size && receivedIpPackets.size < 256) {
                val ipPkt = payload.copyOfRange(ipOff, payload.size)
                receivedIpPackets.addLast(ipPkt) // beta72: ArrayDeque
                if (ipPkt.size >= 20 && (!liveTunnel || datagramCount <= 5)) {
                    fun u16at(off: Int): Int = ((ipPkt[off].toInt() and 0xFF) shl 8) or (ipPkt[off + 1].toInt() and 0xFF)
                    val proto54 = ipPkt[9].toInt() and 0xFF
                    // beta75: без адресов/портов/первых байт пакета — только тип ICMP для диагностики пробы.
                    val extra54 = when (proto54) {
                        1 -> if (ipPkt.size >= 28) " icmpType=${ipPkt[20].toInt() and 0xFF} icmpCode=${ipPkt[21].toInt() and 0xFF} id=${"%04x".format(u16at(24))}" else ""
                        else -> ""
                    }
                    log("← [$tag] IP-датаграмма #$datagramCount: ${ipPkt.size}Б proto=$proto54$extra54")
                    logged54 = true
                }
            }
            if (firstDatagramInfo.isEmpty()) {
                val ipByte = if (ipOff < payload.size) payload[ipOff].toInt() and 0xFF else -1
                firstDatagramInfo = "quarter=${q?.first} ctx=${ctx?.first} ipByte=0x${"%02x".format(ipByte)} size=${payload.size}"
            }
            if (!logged54 && datagramCount <= 3) {
                log("← [$tag] H3 DATAGRAM от сервера #$datagramCount: ${payload.size} байт: $firstDatagramInfo")
            }
        }

        /** H3-инициализация поверх mTLS (beta38): SETTINGS + QPACK-стримы + CONNECT-IP на stream 0. */
        fun sendH3Init(prefix: ByteArray? = null) {
            if (h3InitSent || !ensureApKeys()) return
            val keys = clientApKeysCache ?: return
            val dcid = serverInitialScid ?: serverScidFromPacket ?: currentDcid
            var pendingPrefix = prefix
            fun sendApp(payload: ByteArray, debugLabel: String = ""): ByteArray {
                val pkt = sealShortPacket(payload, dcid, keys, nextApPn++)
                // beta45: первый 1-RTT пакет — одной датаграммой после Long Header префикса (обход DPI на Short)
                val wire = if (pendingPrefix != null) {
                    val w = pendingPrefix!! + pkt
                    pendingPrefix = null
                    w
                } else pkt
                socket.send(DatagramPacket(wire, wire.size))
                if (debugLabel.isNotEmpty()) log("→ [$tag] $debugLabel (${pkt.size}Б)")
                return pkt
            }
            log("→ [$tag] H3 debug: dcid=${dcid.size}Б initialScid=${serverInitialScid?.size ?: -1}Б retryScid=${serverScidFromPacket?.size ?: -1}Б")
            // beta39: сначала PING-only пакет — изолирует DCID/HP/PN/ключи от содержимого H3
            sendApp(byteArrayOf(0x01), "debug PING-пакет pn=${nextApPn}")
            val ack = if (receivedApPns.isNotEmpty()) buildAckFrame(receivedApPns) else ByteArray(0)
            // SETTINGS: QPACK_MAX_TABLE_CAPACITY=0x01=0, QPACK_BLOCKED_STREAMS=0x07=0,
            // ENABLE_CONNECT_PROTOCOL=0x08=1, H3_DATAGRAM=0x33=1, 0x276=1 (draft-00, как официальный клиент)
            val settingsBody = ByteArrayOutputStream()
            for ((sid, sval) in listOf(0x01L to 0L, 0x07L to 0L, 0x08L to 1L, 0x33L to 1L, 0x276L to 1L)) {
                settingsBody.write(MasqueProbe.quicVarint(sid))
                settingsBody.write(MasqueProbe.quicVarint(sval))
            }
            val ctrlStream = byteArrayOf(0) + h3Frame(0x04, settingsBody.toByteArray())
            val p1 = ByteArrayOutputStream()
            p1.write(ack)
            p1.write(streamFrame(2, ctrlStream))
            p1.write(streamFrame(6, byteArrayOf(2)))
            p1.write(streamFrame(10, byteArrayOf(3)))
            sendApp(p1.toByteArray())
            val p2 = ByteArrayOutputStream()
            p2.write(ack)
            p2.write(streamFrame(0, h3Frame(0x01, if (plainGet) buildGetHeaderBlock(sni) else buildConnectIpHeaderBlock())))
            sendApp(p2.toByteArray())
            h3InitSent = true
            if (h3LevelRank(h3Level) < 3) h3Level = "H3_SENT"
            log("→ [$tag] H3 init ушёл 1-RTT пакетами: SETTINGS на control(2), qpack-enc(6), qpack-dec(10), HEADERS CONNECT-IP на stream 0")
        }

        fun tryShortPacket(pkt: ByteArray): Boolean {
            if (!ensureApKeys()) return false
            val keys = apKeysCache!!
            for (pnStart in intArrayOf(1, 1 + scid.size)) {
                if (pkt.size < pnStart + 4 + 16) continue
                val mask = Crypto.aesEcbBlock(keys.hp, pkt.copyOfRange(pnStart + 4, pnStart + 20))
                // beta43: Short Header — маска 0x1F (5 бит incl. Key Phase), не 0x0F как в Long
                val firstByte = ((pkt[0].toInt() and 0xFF) xor (mask[0].toInt() and 0x1F)) and 0xFF
                val pnLen = (firstByte and 0x03) + 1
                if (pnStart + pnLen > pkt.size) continue
                var masked = 0L
                for (j in 0 until pnLen) {
                    masked = (masked shl 8) or
                        (((pkt[pnStart + j].toInt() and 0xFF) xor (mask[1 + j].toInt() and 0xFF)).toLong())
                }
                val pn = decodePacketNumber(largestApPn, masked, pnLen)
                val aad = pkt.copyOfRange(0, pnStart + pnLen)
                aad[0] = firstByte.toByte()
                pnBytes(pn, pnLen).copyInto(aad, pnStart)
                val ct = pkt.copyOfRange(pnStart + pnLen, pkt.size)
                val payload = aesGcmDecrypt(keys.key, packetNonce(keys.iv, pn), ct, aad) ?: continue
                largestApPn = maxOf(largestApPn, pn)
                receivedApPns += pn
                if (pn > receivedApMax) receivedApMax = pn // beta72
                if (receivedApPns.size <= 12) {
                    log("← [$tag] app pn=$pn payload ${payload.size}B")
                }
                parseFrames(
                    payload,
                    onAck = { acked ->
                        ackedByServer += acked
                        val mx = acked.maxOrNull() ?: -1L
                        if (mx > ackedAppMax) {
                            ackedAppMax = mx
                            log("← [$tag] сервер ACKнул наши 1-RTT пакеты до pn=$mx")
                        }
                    },
                    onUnknownFrame = { t ->
                        log("← [$tag] app pn=$pn: неизвестный QUIC frame type=0x${t.toString(16)} — стоп разбора пакета")
                    },
                    onConnectionClose = { code, ft, reason ->
                        appCloseInfo = "code=0x${code.toString(16)} frameType=0x${ft.toString(16)} reason=\"$reason\""
                        log("← [$tag] сервер прислал CONNECTION_CLOSE в 1-RTT: $appCloseInfo")
                    },
                    onHandshakeDone = { handshakeDoneSeen = true },
                    onStream = { sid, off, data, fin -> processAppStream(sid, off, data, fin) },
                    onDatagram = { dg -> processAppDatagram(dg) }
                )
                return true
            }
            if (h3InitSent && !apFailLogged) {
                apFailLogged = true
                log("← [$tag] debug: 1-RTT пакет после H3 init не расшифровался (${pkt.size}Б)")
            }
            return false
        }

        // beta75: проверка подписи серверного CertificateVerify (RFC 8446 §4.4.3): вход
        // подписи = 64 пробела + "TLS 1.3, server CertificateVerify" + 0x00 +
        // SHA256(транскрипт до Certificate включительно). [msgIndex] — позиция CV в
        // serverFlightMsgs на момент разбора (serverFlightParsed уже увеличен).
        fun verifyServerCertificateVerify(msg: ByteArray, msgIndex: Int) {
            val alg = runCatching { u16(msg, 4) }.getOrDefault(-1)
            val sigLen = runCatching { u16(msg, 6) }.getOrDefault(-1)
            val leaf = serverCertChain.firstOrNull()
            val ok = runCatching {
                require(alg in 0x0403..0x0807 && sigLen > 0 && 8 + sigLen <= msg.size) { "CV: битые длины" }
                require(leaf != null) { "CV: нет сертификата сервера" }
                require(shMsg != null) { "CV: нет ServerHello" }
                val th = sha256Of(listOf(transcriptCh, shMsg!!) + serverFlightMsgs.subList(0, msgIndex))
                ServerAuth.verifyCertificateVerify(leaf!!.publicKey, alg, msg.copyOfRange(8, 8 + sigLen), th)
            }.getOrDefault(false)
            serverCvVerified = ok
            log("← [$tag] CertificateVerify сервера: alg=0x${"%04x".format(alg)}, подпись $sigLen байт — ${if (ok) "ВЕРНА" else "НЕ ВЕРНА"}")
        }

        fun tryParseServerFlight() {
            val msgs = parseTlsMessages(handshakeCrypto.contiguous())
            while (serverFlightParsed < msgs.size) {
                val msg = msgs[serverFlightParsed]
                serverFlightMsgs += msg
                serverFlightParsed += 1
                log("← [$tag] flight msg type=${msg[0].toInt() and 0xFF} (${msg.size}B)")
                when (msg[0].toInt()) {
                    8 -> {
                        eeSeen = true
                        log("← [$tag] EncryptedExtensions (${msg.size - 4} байт тела)")
                    }
                    13 -> {
                        certRequested = true
                        val algs = runCatching {
                            var off = 4
                            val ctxLen = msg[off].toInt() and 0xFF
                            off += 1 + ctxLen
                            val listLen = u16(msg, off)
                            off += 2
                            val out = mutableListOf<String>()
                            var p = off
                            while (p + 2 <= off + listLen && p + 2 <= msg.size) {
                                out += "0x%04x".format(u16(msg, p))
                                p += 2
                            }
                            out
                        }.getOrDefault(emptyList())
                        log("← [$tag] CertificateRequest ЕСТЬ: сиг-алгоритмы сервера: ${algs.joinToString(", ")}")
                    }
                    11 -> {
                        val certLen = runCatching {
                            var off = 4
                            val ctxLen = msg[off].toInt() and 0xFF
                            off += 1 + ctxLen
                            off += 3 // длина списка сертов (3 байта) — запись одна, ниже её длина
                            val e0 = msg[off].toInt() and 0xFF
                            val e1 = msg[off + 1].toInt() and 0xFF
                            val e2 = msg[off + 2].toInt() and 0xFF
                            off += 3
                            val certLenOctets = (e0 shl 16) or (e1 shl 8) or e2
                            val der = msg.copyOfRange(off, off + certLenOctets)
                            val cert = CertificateFactory.getInstance("X.509")
                                .generateCertificate(der.inputStream()) as java.security.cert.X509Certificate
                            certInfo = "серверный серт ${der.size} байт, subject=${cert.subjectX500Principal.name.take(80)}"
                            der.size
                        }.getOrDefault(-1)
                        log("← [$tag] Certificate сервера (${if (certLen < 0) "размер?" else "$certLen байт"}; $certInfo)")
                        // beta75: полная цепочка для проверки ServerAuth (разбор выше — первый серт для лога).
                        runCatching {
                            var off = 4
                            val ctxLen = msg[off].toInt() and 0xFF
                            off += 1 + ctxLen
                            require(msg.size >= off + 3) { "Certificate: нет длины списка" }
                            val listLen = ((msg[off].toInt() and 0xFF) shl 16) or
                                ((msg[off + 1].toInt() and 0xFF) shl 8) or (msg[off + 2].toInt() and 0xFF)
                            off += 3
                            val listEnd = minOf(msg.size, off + listLen)
                            while (off + 3 <= listEnd) {
                                val entryLen = ((msg[off].toInt() and 0xFF) shl 16) or
                                    ((msg[off + 1].toInt() and 0xFF) shl 8) or (msg[off + 2].toInt() and 0xFF)
                                off += 3
                                if (entryLen <= 0 || off + entryLen > listEnd) break
                                val der = msg.copyOfRange(off, off + entryLen)
                                off += entryLen
                                if (off + 2 <= listEnd) { // extensions записи (пусты у CF)
                                    val extLen = ((msg[off].toInt() and 0xFF) shl 8) or (msg[off + 1].toInt() and 0xFF)
                                    off += 2 + extLen
                                }
                                val parsed = CertificateFactory.getInstance("X.509")
                                    .generateCertificate(der.inputStream())
                                if (parsed is java.security.cert.X509Certificate) serverCertChain.add(parsed)
                            }
                        }
                    }
                    15 -> {
                        // beta75: CertificateVerify нормального типа 15 — подпись должна сойтись.
                        verifyServerCertificateVerify(msg, serverFlightParsed - 1)
                    }
                    20 -> {
                        // type=20 — и CertificateVerify, и Finished. Различаем по ТИПИЧНОЙ длине:
                        // verify_data Finished = 32 байта; CV несёт алгоритм+подпись (длиннее).
                        val bodyLen = msg.size - 4
                        if (bodyLen > 34) {
                            // beta75: так раньше метился CV; подпись проверяем в любом случае.
                            verifyServerCertificateVerify(msg, serverFlightParsed - 1)
                        } else if (bodyLen == 32) {
                            val beforeFinished = serverFlightMsgs.dropLast(1)
                            val th = sha256Of(listOf(transcriptCh, shMsg!!) + beforeFinished)
                            val expected = Crypto.hmacSha256(finishedKey(serverHsTrafficSecret!!), th)
                            val actual = finishedVerifyData(msg)
                            if (actual != null && expected.contentEquals(actual)) {
                                serverFinishedVerified = true
                                level = if (certRequested) "CERT_REQUESTED" else "SERVER_FINISHED_OK"
                                log("← [$tag] серверный Finished ПРОВЕРЕН (HMAC транскрипта совпал)")
                                // beta75: Finished доказывает лишь DH-сессию. Сервер аутентифицирован,
                                // только если верны ВСЕ три: цепочка до системного якоря, имя == SNI
                                // и подпись CertificateVerify. Иначе — отказ ниже, до клиентского серта.
                                serverChainOk = serverCertChain.isNotEmpty() &&
                                    ServerAuth.verifyChain(serverCertChain, ServerAuth.systemAnchors())
                                serverHostOk = serverCertChain.firstOrNull()
                                    ?.let { ServerAuth.hostnameMatches(it, sni) } == true
                                serverAuthChecked = true
                                serverAuthOk = serverChainOk && serverHostOk && serverCvVerified
                                log("← [$tag] аутентификация сервера: chainOk=$serverChainOk hostOk=$serverHostOk cvOk=$serverCvVerified -> ${if (serverAuthOk) "OK" else "ОТКАЗ"}")
                                if (!serverAuthOk) level = "SERVER_AUTH_FAILED"
                            } else {
                                finishedMismatch = true
                                log("← [$tag] серверный Finished НЕ совпал с нашим HMAC — " +
                                    "наша крипта где-то врёт; клиентский серт не шлю")
                            }
                        } else {
                            log("← [$tag] type=20 длиной $bodyLen — ни CV, ни Finished; пропускаю")
                        }
                    }
                    else -> log("← [$tag] серверное сообщение type=${msg[0].toInt()} (${msg.size} байт) — не разбираю")
                }
            }
            if (!serverFinishedVerified && !finishedMismatch && shInfo != null) {
                level = when {
                    certRequested -> "CERT_REQUESTED"
                    eeSeen && level == "SERVER_HELLO" -> "SERVER_FLIGHT"
                    else -> level
                }
            }
        }

        fun onServerClose(code: Long, frameType: Long, reason: String) {
            if (serverClose == null) {
                serverClose = "code=0x${code.toString(16)} ($code) frameType=$frameType reason=\"$reason\""
                log("← [$tag] сервер прислал CONNECTION_CLOSE: $serverClose")
            }
        }

        fun processHandshakePacket(packet: ByteArray) {
            val keys = serverHsKeys ?: run {
                bufferedHandshakePackets += packet
                return
            }
            val opened = openLongPacket(packet, keys, largestHandshakePn)
            if (opened == null) {
                if (!undecryptableLogged) {
                    undecryptableLogged = true
                    log("← [$tag] Handshake-пакет сервера не расшифровался нашими ключами " +
                        "(hp/AEAD) — дальше по этой попытке не идём")
                }
                return
            }
            largestHandshakePn = maxOf(largestHandshakePn, opened.pn)
            receivedHandshakePns += opened.pn
            if (handshakePktLogCount < 12) {
                handshakePktLogCount += 1
                log("← [$tag] Handshake pn=${opened.pn} расшифрован, payload ${opened.payload.size} байт")
            }
            parseFrames(
                opened.payload,
                onCrypto = { off, data -> handshakeCrypto.add(off.toInt(), data); tryParseServerFlight() },
                onAck = { acked -> ackedByServer += acked },
                onConnectionClose = { code, ft, reason -> onServerClose(code, ft, reason) }
            )
            tryParseServerFlight()
        }

        fun tryParseServerHello() {
            if (shInfo != null) return
            val contigNow = initialCrypto.contiguous()
            if (contigNow.size > lastContigLogged) {
                lastContigLogged = contigNow.size
                log("← [$tag] Initial CRYPTO-поток: ${contigNow.size} байт непрерывно")
            }
            val msgs = parseTlsMessages(contigNow)
            val sh = msgs.firstOrNull { it[0].toInt() == 2 } ?: return
            val info = parseServerHello(sh) ?: run {
                log("← [$tag] ServerHello не разобрался (битая длина?) — сырьё в Crypto-потоке есть")
                return
            }
            shMsg = sh
            shInfo = info
            log("← [$tag] SH (${sh.size}B)")
            initialDecrypted = true
            if (info.helloRetry) {
                level = "HELLO_RETRY"
                log("← [$tag] сервер ответил HelloRetryRequest (группа 0x${"%04x".format(info.group)}) — " +
                    "предложенная группа не устроила, второй ClientHello не шлём (диагностика достаточна)")
                return
            }
            level = "SERVER_HELLO"
            log("← [$tag] ServerHello OK: cipher=0x${"%04x".format(info.cipher)}, " +
                "группа=0x${"%04x".format(info.group)}, точка сервера ${info.point.size} байт")
            val shared: ByteArray? = if (info.group == 0x001d && x25519Priv != null) {
                // beta35: сервер выбрал нашу X25519-долю — лестница по его точке (32 байта)
                runCatching { x25519Curve(x25519Priv, info.point) }.getOrNull()
            } else {
                val serverPub = ecPublicFromPoint(info.point)
                if (serverPub == null) {
                    log("← [$tag] точку сервера не понял (не P-256?) — handshake-ключи не вывожу")
                    null
                } else {
                    ecdhShared(keyPair.private, serverPub)
                }
            }
            if (shared == null) return
            val earlySecret = hkdfExtract(ByteArray(32), ByteArray(32))
            val hsSecret = hkdfExtract(derivedSecret(earlySecret), shared)
            hsSecretHolder = hsSecret
            val th = sha256Of(listOf(transcriptCh, sh))
            clientHsTrafficSecret = deriveSecret(hsSecret, "c hs traffic", th)
            serverHsTrafficSecret = deriveSecret(hsSecret, "s hs traffic", th)
            clientHsKeys = trafficKeys(clientHsTrafficSecret!!)
            serverHsKeys = trafficKeys(serverHsTrafficSecret!!)
            log("→ [$tag] handshake-ключи выведены (ECDH P-256 + derived-шаг, RFC 8446 §7.1; th=${th.size}Б hsSecret=${hsSecret.size}Б)")
            val pending = bufferedHandshakePackets.toList()
            bufferedHandshakePackets.clear()
            pending.forEach { processHandshakePacket(it) }
        }

        fun processInitialPacket(packet: ByteArray) {
            val keys = serverInitialKeys ?: run {
                bufferedInitialPackets += packet
                return
            }
            var opened = openLongPacket(packet, keys, largestInitialPn)
            val altKeys = altServerInitialKeys
            if (opened == null && altKeys != null) {
                opened = openLongPacket(packet, altKeys, largestInitialPn)
                if (opened != null && !altKeysLogged) {
                    altKeysLogged = true
                    log("← [$tag] Initial сервера расшифровался АЛЬТЕРНАТИВНЫМИ ключами " +
                        "(от ${if (rfcInitialKeys) "SCID сервера" else "исходного DCID"}) — ветка ключей уточнена полем")
                }
            }
            if (opened == null) {
                if (!undecryptableLogged) {
                    undecryptableLogged = true
                    log("← [$tag] Initial-пакет сервера не расшифровался (hp/AEAD ключами от нашего DCID)")
                }
                return
            }
            largestInitialPn = maxOf(largestInitialPn, opened.pn)
            receivedInitialPns += opened.pn
            if (initialPktLogCount < 12) {
                initialPktLogCount += 1
                log("← [$tag] Initial pn=${opened.pn} расшифрован, payload ${opened.payload.size} байт")
            }
            if (!initPayloadHexLogged) {
                initPayloadHexLogged = true
                log("← [$tag] Initial payload ${opened.payload.size}Б")
            }
            initialDecrypted = true
            if (level == "NO_RESPONSE" || level == "RETRY_ONLY") level = "INITIAL_DECRYPTED"
            parseFrames(
                opened.payload,
                onCrypto = { off, data ->
                    initialCrypto.add(off.toInt(), data)
                    tryParseServerHello()
                },
                onAck = { acked ->
                    ackedByServerInitial += acked
                    if (!serverAckLogged) {
                        serverAckLogged = true
                        log("← [$tag] ACK Initial от сервера: pn=$acked (наши принятые от него Initial: $receivedInitialPns)")
                    }
                },
                onConnectionClose = { code, ft, reason -> onServerClose(code, ft, reason) }
            )
            // ACK шлём сразу по получении Initial-пакетов, не дожидаясь ServerHello:
            // иначе сервер может держать полёт и повторные передачи (beta22: SH не добывался).
            if (largestInitialPn != lastAckedInitialMax) {
                lastAckedInitialMax = largestInitialPn
                runCatching { sendInitialAckOnly() }
            }
        }

        fun processDatagram(data: ByteArray) {
            sawDatagram = true
            totalDatagrams += 1
            val logThis = datagramLogCount < 16
            if (logThis) {
                datagramLogCount += 1
                log("← [$tag] датаграмма #$datagramLogCount: ${data.size}Б")
            }
            var sliceOff = 0
            for (packet in splitDatagram(data)) {
                if (logThis) {
                    log("← [$tag] пакет@${sliceOff}: ${packet.size}Б b0=0x${"%02x".format(packet[0].toInt() and 0xFF)}")
                }
                sliceOff += packet.size
                val b0 = packet[0].toInt() and 0xFF
                if (b0 and 0x80 == 0) {
                    if (packet.all { it == 0.toByte() }) continue // zero-padding датаграммы до 1200, не пакет
                    bufferedShortPackets += packet
                    if (firstShortInfo == null) {
                        firstShortInfo = "${packet.size}Б"
                        log("← [$tag] короткий пакет: $firstShortInfo — до ключей 1-RTT взяться неоткуда (Stateless Reset от сервера?)")
                    }
                    if (tryShortPacket(packet)) appTrafficOk = true
                    continue
                }
                val hdr = parseLongHeader(packet) ?: continue
                if (hdr.version == 0) {
                    sawVn = true
                    continue
                }
                if (hdr.scid.isNotEmpty() && serverScidFromPacket == null) {
                    serverScidFromPacket = hdr.scid
                }
                // beta40: SCID из серверного Initial — настоящий DCID для Handshake/1-RTT после Retry
                // (Retry SCID 01e5... сервер принимает только на handshake-этапе, 1-RTT с ним дропает молча)
                if (hdr.typeBits == 0 && hdr.scid.isNotEmpty() && serverInitialScid == null) {
                    serverInitialScid = hdr.scid
                }
                when (hdr.typeBits) {
                    0 -> processInitialPacket(packet)
                    2 -> processHandshakePacket(packet)
                    3 -> {
                        val retry = parseRetry(packet)
                        if (retry != null && !sawRetry) {
                            sawRetry = true
                            retryToken = retry.second
                            level = "RETRY_ONLY"
                            log("← [$tag] Retry получен: SCID сервера ${retry.first.size} байт, " +
                                "токен ${retry.second.size} байт — повторю Initial с ним")
                        }
                    }
                    else -> Unit // 0-RTT не ожидаем
                }
            }
        }

        // beta72: recv-буфер один на весь прогон (раньше 16 КБ аллокация на КАЖДЫЙ сбор — в живом
        // насосе это сотни аллокаций в секунду под нагрузкой). Безопасно: collectUntil зовётся только
        // из потока run() последовательно, а processDatagram получает копию данных.
        val collectBuf = ByteArray(16384)

        /** Сбор датаграмм до дедлайна; [stopWhen] — ранний выход, когда цель достигнута. */
        fun collectUntil(deadlineMs: Long, recvTimeoutMs: Int = 400, stopWhen: () -> Boolean) {
            var timeoutSetL = -1 // beta72: soTimeout ставим один раз на вызов, а не на каждый receive
            while (System.currentTimeMillis() < deadlineMs && !isCancelled()) {
                if (stopWhen()) return
                if (timeoutSetL != recvTimeoutMs) {
                    socket.soTimeout = recvTimeoutMs
                    timeoutSetL = recvTimeoutMs
                }
                try {
                    val dp = DatagramPacket(collectBuf, collectBuf.size)
                    socket.receive(dp)
                    processDatagram(dp.data.copyOf(dp.length))
                } catch (e: SocketTimeoutException) {
                    // просто следующий круг
                } catch (e: Exception) {
                    if (!isCancelled()) {
                        log("→ [$tag] приём: ${e.javaClass.simpleName}: ${e.message}")
                    }
                    return
                }
            }
        }

        try {
            log("→ [$tag] QUIC-HS старт: ClientHello ${chMsg.size} байт (SNI=$sni, ALPN=h3, secp256r1 key_share)")
            if (echBuilt != null) log("→ [$tag] ECH inner ClientHello ${echBuilt.innerTranscript.size} байт (транскрипт)")
            sendInitialPacket("первый Initial, DCID случайный")
            collectUntil(System.currentTimeMillis() + 2500) { sawRetry || sawVn || shInfo != null }

            if (sawVn) {
                return Outcome("VN_ONLY", "сервер ответил только VersionNegotiation на наш Initial — пакеты не приняты")
            }

            if (sawRetry) {
                val retryDcid = serverScidFromPacket
                val token = retryToken
                if (retryDcid != null && token != null) {
                    currentDcid = retryDcid
                    currentToken = token
                    if (rfcInitialKeys) {
                        // RFC 9001 §5.2: ключи Initial выводятся из DCID ПЕРВОГО Initial и после
                        // Retry НЕ пересчитываются (beta30: с пересчётом от SCID сервера валидный CH
                        // получал тишину, а битые варианты — точные алерты: похоже, сервер ждёт
                        // ключи от исходного DCID, а close'ы битых CH шли из пакетов до Retry/этим путём).
                        altServerInitialKeys = initialKeys(currentDcid, false)
                        serverInitialKeys = initialKeys(clientDcid0, false)
                    } else {
                        clientInitialKeys = initialKeys(currentDcid, true)
                        serverInitialKeys = initialKeys(currentDcid, false)
                        altServerInitialKeys = initialKeys(clientDcid0, false)
                    }
                    bufferedInitialPackets.clear() // ключи от старого DCID больше не годятся
                    if (resetPnAfterRetry) nextInitialPn = 0 // quic-go: PN-пространство после Retry начинается заново
                    sendInitialPacket("второй Initial после Retry, DCID=SCID сервера")
                } else {
                    log("→ [$tag] Retry распознан, но SCID/токен не извлеклись — второй Initial не шлю")
                }
            } else if (serverInitialKeys == null) {
                serverInitialKeys = initialKeys(clientDcid0, false)
                val pending = bufferedInitialPackets.toList()
                bufferedInitialPackets.clear()
                pending.forEach { processInitialPacket(it) }
            }

            // Сбор срезами по 1.5 c: сервер ACKнул Initial, но полёт не рождается (beta23) —
            // повторяем пробу как настоящий клиент по PTO: ACK+PING+повторный CRYPTO.
            val collectDeadline = System.currentTimeMillis() + timeoutMs
            while (System.currentTimeMillis() < collectDeadline && !isCancelled() &&
                !serverFinishedVerified && !finishedMismatch && level != "HELLO_RETRY" && shInfo == null && serverClose == null
            ) {
                collectUntil(minOf(collectDeadline, System.currentTimeMillis() + 1500)) {
                    serverFinishedVerified || finishedMismatch || level == "HELLO_RETRY" || shInfo != null || serverClose != null
                }
                if (shInfo == null && serverClose == null && !serverFinishedVerified && !finishedMismatch &&
                    level != "HELLO_RETRY" && System.currentTimeMillis() < collectDeadline
                ) {
                    try {
                        sendInitialProbe()
                    } catch (e: Exception) {
                        log("→ [$tag] PTO-проба не ушла: ${e.javaClass.simpleName}: ${e.message}")
                        break
                    }
                }
            }
            // Подтверждаем получение Initial ACK-ом — сервер может иначе держать полёт.
            if (shInfo != null && !serverFinishedVerified) {
                runCatching { sendInitialAckOnly() }
                collectUntil(System.currentTimeMillis() + 3000) { serverFinishedVerified || finishedMismatch }
            }

            if (level == "HELLO_RETRY") {
                return Outcome(level, "сервер ответил HelloRetryRequest — группу/параметры ClientHello надо менять")
            }
            if (finishedMismatch) {
                return Outcome(
                    "FINISHED_MISMATCH",
                    "ServerHello/полёт получены ($certInfo), но проверка серверного Finished не сошлась — mTLS не проверялся"
                )
            }
            if (!sawDatagram) {
                return Outcome(level, "тишина: ни Retry, ни Initial за ${timeoutMs} мс — UDP/443 не проходит или пакет отброшен молча")
            }
            if (sawRetry && shInfo == null && !initialDecrypted) {
                return Outcome(level, "был только Retry; всего датаграмм получено: $totalDatagrams (1 — сам Retry)")
            }
            if (serverClose != null && shInfo == null) {
                return Outcome(
                    "SERVER_CLOSE",
                    "сервер закрыл рукопожатие CONNECTION_CLOSE в Initial: $serverClose"
                )
            }
            if (shInfo == null) {
                return Outcome(
                    level,
                    "датаграммы были (Retry=$sawRetry), но ServerHello не добыли; " +
                        "InitialCRYPTO=${initialCrypto.contiguous().size}Б, " +
                        "HandshakeCRYPTO=${handshakeCrypto.contiguous().size}Б, " +
                        "в буфере Handshake-пакетов=${bufferedHandshakePackets.size}, " +
                        "коротких(1-RTT)=${bufferedShortPackets.size}, " +
                        "ACK Initial от сервера max=${ackedByServerInitial.maxOrNull() ?: -1}, " +
                        "PTO-проб=$probeCount, первый короткий=${firstShortInfo ?: "нет"}"
                )
            }

            // beta75: сервер не аутентифицирован (цепочка/имя/подпись CV) — соединение
            // отклоняем: клиентский серт не отправляем, туннель не строим.
            if (serverFinishedVerified && serverAuthChecked && !serverAuthOk) {
                log("← [$tag] ОТКАЗ: серверная аутентификация не пройдена (chainOk=$serverChainOk hostOk=$serverHostOk cvOk=$serverCvVerified) — соединение отклонено")
                return Outcome("SERVER_AUTH_FAILED", "серверная аутентификация не пройдена: chainOk=$serverChainOk hostOk=$serverHostOk cvOk=$serverCvVerified — клиентский серт не отправлен; $certInfo")
            }

            // mTLS: только если сервер попросил серт, Finished верен и устройство есть.
            if (serverFinishedVerified && device != null) {
                if (!certRequested && !plainGet) {
                    log("← [$tag] сервер Finished прислал без CertificateRequest — клиентский серт ему здесь не нужен")
                    return Outcome(level, "handshake дошёл до серверного Finished без запроса серта; $certInfo")
                }
                val certDer = device.cert.chain.firstOrNull()?.encoded
                if (certDer == null && !plainGet) {
                    return Outcome(level, "сервер просит серт, но устройство без цепочки — mTLS не проверялся; $certInfo")
                }
                // beta48: серт+CV — только если сервер прислал CertificateRequest; без него только Finished
                // (plain www-контроль beta46/47 слал девайсный серт без запроса — лишний повод молчать)
                val certMsg = if (certRequested && certDer != null) buildCertificateMessage(certDer) else ByteArray(0)
                // beta49: подписываемый транскрипт CV включает клиентский Certificate
                // (RFC 8446 §4.2.11; BoringSSL сервер хеширует Certificate до верификации CV).
                // Без него подпись не сходится — сервер отвечает CONNECTION_CLOSE decrypt_error (0x133 в beta48-логе)
                val thClean = sha256Of(listOf(transcriptCh, shMsg!!) + serverFlightMsgs + listOf(certMsg))
                val cvContext = "TLS 1.3, client CertificateVerify".toByteArray(Charsets.US_ASCII)
                val signingInput = ByteArray(64) { 0x20 } + cvContext + byteArrayOf(0) + thClean
                val cvSig = if (certRequested && certDer != null) signCertificateVerify(device.cert.key, signingInput) else ByteArray(0)
                val cvBody = ByteArrayOutputStream()
                cvBody.write((0x0403 ushr 8) and 0xFF)
                cvBody.write(0x0403 and 0xFF)
                cvBody.write((cvSig.size ushr 8) and 0xFF)
                cvBody.write(cvSig.size and 0xFF)
                cvBody.write(cvSig)
                // beta48: CertificateVerify — тип 15 (было 20=Finished: сервер читал CV-тело как Finished)
                val cvMsg = if (certRequested && certDer != null) tlsMessage(15, cvBody.toByteArray()) else ByteArray(0)
                val thClient = sha256Of(listOf(transcriptCh, shMsg!!) + serverFlightMsgs + listOf(certMsg, cvMsg))
                val finMsg = buildFinishedMessage(clientHsTrafficSecret!!, thClient)
                val payload = ByteArrayOutputStream()
                // beta46: ACK только Handshake-эпохи — Initial уже ACKнут в Initial-пакетах (sendInitialAckOnly);
                // ACK-frames чужой эпохи в пакете = PROTOCOL_VIOLATION у части стеков (молчаливый дроп соединения)
                payload.write(buildAckFrame(receivedHandshakePns))
                // beta48: Handshake-эпоха — отдельный CRYPTO-поток с offset 0 (RFC 9001 §4: поток
                // на каждое пространство пакетов; серверный EE с offset 0 у нас парсится из contiguous()).
                // Прежний базис transcriptCh.size оставлял дыру 0..N — сервер вечно ждал префикс потока.
                if (certMsg.isNotEmpty()) payload.write(cryptoFrame(certMsg, 0))
                if (cvMsg.isNotEmpty()) payload.write(cryptoFrame(cvMsg, certMsg.size.toLong()))
                payload.write(cryptoFrame(finMsg, (certMsg.size + cvMsg.size).toLong()))
                // beta42: DCID полёта = Initial SCID сервера (как 1-RTT) — CF маршрутизирует по DCID,
                // разнобой RetryCID(полёт)/InitialSCID(1-RTT) мог разводить пакеты по разным инстансам
                val dcidHs = serverInitialScid ?: serverScidFromPacket ?: currentDcid
                val packet = sealLongPacket(
                    2, dcidHs, scid, ByteArray(0), 0, 4, payload.toByteArray(), 0, clientHsKeys!!
                )
                // beta45: ранний PING — в ОДНОЙ датаграмме с полётом (Long Header первым байтом):
                // stateless DPI может резать датаграммы, начинающиеся с Short Header
                var flightWire = packet
                try {
                    if (ensureApKeys()) {
                        val earlyKeys = clientApKeysCache!!
                        val earlyDcid = serverInitialScid ?: serverScidFromPacket ?: currentDcid
                        val pingPkt = sealShortPacket(byteArrayOf(0x01), earlyDcid, earlyKeys, nextApPn++)
                        flightWire = packet + pingPkt
                        log("→ [$tag] ранний PING (pn=${nextApPn - 1}) коалесцирован с полётом: датаграмма ${flightWire.size}Б")
                    }
                } catch (e: Exception) {
                    log("→ [$tag] ранний PING не подготовлен: ${e.javaClass.simpleName}: ${e.message}")
                }
                socket.send(DatagramPacket(flightWire, flightWire.size))
                level = "MTLS_SENT"
                log("→ [$tag] flight mTLS ушёл (${packet.size}B)")
                log("→ [$tag] клиентские серт+CV+Finished ушли Handshake-пакетом (${packet.size} байт): " +
                    "сертификат устройства ${certDer?.size ?: 0} байт, подпись ${cvSig.size} байт, thCV=${thClean.size}Б — жду подтверждения сервера")
                collectUntil(System.currentTimeMillis() + 4000) {
                    (0L in ackedByServer) || handshakeDoneSeen || appTrafficOk
                }
                if (handshakeDoneSeen || appTrafficOk) {
                    level = "APP_KEYS_OK"
                    log("← [$tag] сервер прислал расшифровываемый 1-RTT (HANDSHAKE_DONE=${handshakeDoneSeen}) — " +
                        "handshake принят целиком, ключи приложения работают")
                } else if (0L in ackedByServer) {
                    level = "MTLS_ACKED"
                    log("← [$tag] сервер подтвердил ACK-ом наш Handshake-пакет (pn=0): клиентский серт принят")
                }
                if (h3) {
                    // beta47: HS-PING проба — жива ли Handshake-эпоха у сервера:
                    // ACK в Handshake-пространстве = сервер НЕ завершил handshake (разрыв потока?);
                    // тишина = эпоха дропнута (завершён) — тогда 1-RTT/путь/сеть
                    val hsPnBefore = largestHandshakePn
                    try {
                        val probePkt = sealLongPacket(
                            2, serverInitialScid ?: serverScidFromPacket ?: currentDcid, scid, ByteArray(0), 1, 4,
                            byteArrayOf(0x01), 0, clientHsKeys!!
                        )
                        socket.send(DatagramPacket(probePkt, probePkt.size))
                        log("→ [$tag] HS-PING проба (Handshake pn=1) ушла: ${probePkt.size}Б")
                    } catch (e: Exception) {
                        log("→ [$tag] HS-PING проба не ушла: ${e.javaClass.simpleName}: ${e.message}")
                    }
                    collectUntil(System.currentTimeMillis() + 1500) {
                        largestHandshakePn > hsPnBefore || receivedApPns.isNotEmpty()
                    }
                    log("← [$tag] HS-PING проба: largestHandshakePn $hsPnBefore → $largestHandshakePn (ответ=${largestHandshakePn > hsPnBefore})")
                    // beta45: Handshake ACK — префиксом к первому 1-RTT пакету (датаграмма начинается с Long)
                    var ackPrefix: ByteArray? = null
                    try {
                        ackPrefix = sealLongPacket(
                            2, serverInitialScid ?: serverScidFromPacket ?: currentDcid, scid, ByteArray(0), 2, 4,
                            buildAckFrame(receivedHandshakePns), 0, clientHsKeys!!
                        )
                        log("→ [$tag] Handshake ACK (pn=2, ack $receivedHandshakePns) — префикс коалесцирования: ${ackPrefix!!.size}Б")
                    } catch (e: Exception) {
                        log("→ [$tag] Handshake ACK не подготовлен: ${e.javaClass.simpleName}: ${e.message}")
                    }
                    sendH3Init(ackPrefix)
                    // beta50: длинное окно (7 с) с периодическими PING — ответ stream 0 может
                    // прийти позже серверных SETTINGS; PING провоцируют ACK наших pn
                    val initDeadline = System.currentTimeMillis() + 7000
                    var rep50 = 0
                    while (System.currentTimeMillis() < initDeadline && !isCancelled()) {
                        collectUntil(minOf(initDeadline, System.currentTimeMillis() + 1200)) {
                            connectStatus != null || capsuleLog.isNotEmpty() || datagramCount > 0
                        }
                        if (connectStatus != null || capsuleLog.isNotEmpty() || datagramCount > 0) break
                        rep50++
                        try {
                            val keys50 = clientApKeysCache
                            if (keys50 != null) {
                                val dcid50 = serverInitialScid ?: serverScidFromPacket ?: currentDcid
                                val rp = sealShortPacket(byteArrayOf(0x01), dcid50, keys50, nextApPn++)
                                socket.send(DatagramPacket(rp, rp.size))
                                log("→ [$tag] PING #$rep50 (pn=${nextApPn - 1}) ушёл")
                            }
                        } catch (e: Exception) {
                            log("→ [$tag] PING #$rep50 не ушёл: ${e.javaClass.simpleName}: ${e.message}")
                        }
                    }
                    // beta56: живой туннель (MasqueVpnService): насос TUN <-> DATAGRAM до отмены.
                    if (liveTunnel && connectStatus == "200") {
                        val keysL = clientApKeysCache
                        if (keysL != null) {
                            val dcidL = serverInitialScid ?: serverScidFromPacket ?: currentDcid
                            var ackSentUpToL = -1L
                            fun ackDirtyL(): ByteArray {
                                if (receivedApMax <= ackSentUpToL) return ByteArray(0)
                                ackSentUpToL = receivedApMax
                                // beta72: ACK несёт только последние ~1024 pn. Весь сет строил ACK на сотни килобайт и сортировал его на КАЖДЫЙ TX-пакет.
                                val floorL = receivedApMax - 1024
                                val frameL = buildAckFrame(receivedApPns.filter { it > floorL })
                                // beta72: уже подтверждённые pn из сета убираем — он перестал расти бесконечно и сортировать нечего.
                                receivedApPns.removeAll { it <= ackSentUpToL - 1024 }
                                return frameL
                            }
                            fun sendSealedL(payload: ByteArray) {
                                if (payload.isEmpty()) return
                                val pkt = sealShortPacket(payload, dcidL, keysL, nextApPn++)
                                socket.send(DatagramPacket(pkt, pkt.size))
                            }
                            var txHeadLoggedL = 0
                            fun sendIpLiveL(ipPkt: ByteArray) {
                                // beta59: первые TX-пакеты крупно (диагностика «TUN->сервер»)
                                if (txHeadLoggedL < 3) {
                                    txHeadLoggedL++
                                    log("→ [$tag] MASQUE-TUN: TX#$txHeadLoggedL ${ipPkt.size}Б proto=${if (ipPkt.size >= 10) ipPkt[9].toInt() and 0xFF else -1}")
                                }
                                val dgBody = MasqueProbe.quicVarint(0) + MasqueProbe.quicVarint(0) + ipPkt
                                val dgFrame = MasqueProbe.quicVarint(0x31) + MasqueProbe.quicVarint(dgBody.size.toLong()) + dgBody
                                sendSealedL(ackDirtyL() + dgFrame)
                            }
                            log("← [$tag] MASQUE-TUN: туннель принят (200), живой насос запущен")
                            onTunnelReady()
                            var txL = 0
                            var rxL = 0
                            var dropL = 0
                            var lastSendMsL = System.currentTimeMillis()
                            var nextMilestoneL = 100
                            // beta60: heartbeat по времени + синтетическая проба через живой насос
                            var lastBeatL = System.currentTimeMillis()
                            var rxHeadLoggedL = 0
                            var probeSentL = false
                            var probeAnsweredL = false // beta61: вердикт пробы в каждом heartbeat (экспорт срезает голову лога)
                            val pumpStartL = System.currentTimeMillis()
                            var idleRoundsL = 0 // beta72: круги без трафика подряд (окно сбора растёт)
                            var rxLastRoundL = 0 // beta72: RX прошлого круга
                            pumpLoop@ while (!isCancelled() && appCloseInfo.isEmpty() && !socket.isClosed) {
                                // beta62: пачка TX за итерацию ограничена (не морим голодом приём), сбор адаптивный
                                var sentL = 0
                                while (sentL < 300) {
                                    val ipPkt = tunIn() ?: break
                                    if (ipPkt.isEmpty()) continue
                                    if (ipPkt.size > 1400) { dropL++; continue }
                                    try {
                                        sendIpLiveL(ipPkt)
                                        txL++
                                        sentL++
                                        lastSendMsL = System.currentTimeMillis()
                                    } catch (e: Exception) {
                                        log("→ [$tag] MASQUE-TUN: отправка оборвалась (${e.javaClass.simpleName}: ${e.message}) — выхожу из насоса для переподключения")
                                        break@pumpLoop
                                    }
                                }
                                // beta60: синтетическая ICMP-проба через живой насос — доказывает путь TX->сервер->RX без пользовательского трафика
                                if (!probeSentL && System.currentTimeMillis() - pumpStartL > 2000) {
                                    probeSentL = true
                                    try {
                                        sendIpLiveL(buildProbeIpPacket())
                                        txL++
                                        lastSendMsL = System.currentTimeMillis()
                                        log("→ [$tag] MASQUE-TUN: синтетическая ICMP-проба ушла через насос (172.16.0.2 -> 1.1.1.1)")
                                    } catch (e: Exception) {
                                        log("→ [$tag] MASQUE-TUN: синтетическая проба не ушла (${e.javaClass.simpleName}: ${e.message})")
                                    }
                                }
                                // beta62: адаптивное окно сбора (было фиксированные 150 мс — добавляло задержку и очереди; спидтест beta61: latency 479 мс под нагрузкой)
                                // beta72: простой круг растёт 30→100 мс (beta75: потолок снижен со 200 мс beta72 — первый исходящий после простоя ждёт ≤100 мс; на устройстве не замерялось). Фиксированные 30 мс будили CPU ~33 раза/с даже без трафика и не давали устройству уйти в сон при погашенном экране (главный расход батареи MASQUE против «почти ноль» у ядерного AWG). Входящий пакет receive() будит мгновенно при любом окне; платится только первый исходящий после долгого простоя (≤100 мс один раз — дальше насос снова быстрый).
                                val collectWindowL = when {
                                    sentL > 0 -> { idleRoundsL = 0; 5 }
                                    rxLastRoundL > 0 -> { idleRoundsL = 0; 30 }
                                    else -> {
                                        idleRoundsL++
                                        when (idleRoundsL) {
                                            1, 2 -> 30
                                            3 -> 50
                                            4 -> 75
                                            else -> 100
                                        }
                                    }
                                }
                                collectUntil(System.currentTimeMillis() + collectWindowL, collectWindowL) { false }
                                rxLastRoundL = 0
                                while (receivedIpPackets.isNotEmpty()) {
                                    // beta72: ArrayDeque — removeAt(0) у MutableList копировал хвост очереди на каждый пакет (O(n^2) под нагрузкой)
                                    val pL = receivedIpPackets.removeFirst()
                                    // beta60: первые RX-пакеты крупно; ICMP echo reply = ответ на синтетическую пробу
                                    if (rxHeadLoggedL < 3) {
                                        rxHeadLoggedL++
                                        log("← [$tag] MASQUE-TUN: RX#$rxHeadLoggedL ${pL.size}Б proto=${if (pL.size >= 10) pL[9].toInt() and 0xFF else -1}")
                                    }
                                    if (pL.size >= 28 && pL[9] == 1.toByte() && pL[20] == 0.toByte()) {
                                        probeAnsweredL = true
                                        log("← [$tag] MASQUE-TUN: СИНТЕТИЧЕСКАЯ ПРОБА ОТВЕЧЕНА сервером (${pL.size}Б) — путь насос<->сервер жив")
                                    }
                                    try {
                                        tunOut(pL)
                                        rxL++
                                        rxLastRoundL++ // beta72
                                    } catch (e: Exception) {
                                        log("→ [$tag] MASQUE-TUN: запись в TUN не удалась: ${e.javaClass.simpleName}: ${e.message}")
                                    }
                                }
                                // beta58 вехи + beta60: heartbeat каждые 10 с даже при нуле трафика
                                val beatNowL = System.currentTimeMillis()
                                if (txL + rxL >= nextMilestoneL || beatNowL - lastBeatL >= 10_000) {
                                    log("← [$tag] MASQUE-TUN: жив (tx=$txL rx=$rxL dropOversize=$dropL, проба=${if (probeAnsweredL) "ОТВЕЧЕНА" else if (probeSentL) "ждём" else "-"})")
                                    lastBeatL = beatNowL
                                    nextMilestoneL = txL + rxL + 100
                                }
                                val nowL = System.currentTimeMillis()
                                val needPingL = nowL - lastSendMsL > 10_000
                                val ctrlL = ackDirtyL() + if (needPingL) byteArrayOf(0x01) else ByteArray(0)
                                if (ctrlL.isNotEmpty()) {
                                    try {
                                        sendSealedL(ctrlL)
                                        if (needPingL) lastSendMsL = nowL
                                    } catch (e: Exception) {
                                        log("→ [$tag] MASQUE-TUN: служебный пакет не ушёл: ${e.javaClass.simpleName}: ${e.message}")
                                    }
                                }
                            }
                            log("← [$tag] MASQUE-TUN: насос остановлен (tx=$txL rx=$rxL dropOversize=$dropL)")
                            dataplaneInfo = "live tx=$txL rx=$rxL drop=$dropL"
                        }
                    }
                    // beta55: дата-плейн после CONNECT_200 — ICMP / UDP-DNS / TCP-SYN /
                    // большой ICMP / бёрст. Ответы ищутся в receivedIpPackets.
                    if (connectStatus == "200" && !plainGet && !liveTunnel) {
                        try {
                            val keys54 = clientApKeysCache
                            if (keys54 != null) {
                                val dcid54 = serverInitialScid ?: serverScidFromPacket ?: currentDcid
                                fun u16(b: ByteArray, off: Int): Int =
                                    ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)
                                fun u32(b: ByteArray, off: Int): Long =
                                    ((b[off].toLong() and 0xFF) shl 24) or ((b[off + 1].toLong() and 0xFF) shl 16) or
                                        ((b[off + 2].toLong() and 0xFF) shl 8) or (b[off + 3].toLong() and 0xFF)
                                fun sendIp54(ipPkt: ByteArray, label: String) {
                                    val dgBody = MasqueProbe.quicVarint(0) + MasqueProbe.quicVarint(0) + ipPkt
                                    val frame = MasqueProbe.quicVarint(0x31) + MasqueProbe.quicVarint(dgBody.size.toLong()) + dgBody
                                    val pkt = sealShortPacket(frame, dcid54, keys54, nextApPn++)
                                    socket.send(DatagramPacket(pkt, pkt.size))
                                    log("→ [$tag] DATAGRAM $label ушёл (pn=${nextApPn - 1}, IP ${ipPkt.size}Б)")
                                }
                                fun icmpReply(id54: Int): Boolean = receivedIpPackets.any {
                                    it.size >= 28 && it[9] == 1.toByte() && it[20] == 0.toByte() && u16(it, 24) == id54
                                }
                                fun dnsAnswer54(): String? {
                                    for (p in receivedIpPackets) {
                                        if (p.size < 28 + 12 || p[9] != 17.toByte()) continue
                                        if (u16(p, 20) != 53 || u16(p, 22) != 53453) continue
                                        val dnsOff = 28
                                        if (u16(p, dnsOff) != 0x1234) continue
                                        val anCount = u16(p, dnsOff + 6)
                                        if (anCount < 1) continue
                                        var pos = dnsOff + 12
                                        var ok = true
                                        while (true) {
                                            if (pos >= p.size) { ok = false; break }
                                            val l = p[pos].toInt() and 0xFF
                                            pos++
                                            if (l == 0) break
                                            if ((l and 0xC0) != 0) { ok = false; break }
                                            pos += l
                                        }
                                        if (!ok) continue
                                        pos += 4 // qtype+qclass
                                        if (pos + 2 > p.size || (p[pos].toInt() and 0xC0) != 0xC0) return null
                                        pos += 2
                                        if (pos + 10 > p.size) continue
                                        val rtype = u16(p, pos)
                                        val rdlen = u16(p, pos + 8)
                                        val rdata = pos + 10
                                        if (rtype == 1 && rdlen == 4 && rdata + 4 <= p.size) {
                                            return (0..3).joinToString(".") { (p[rdata + it].toInt() and 0xFF).toString() }
                                        }
                                        return null
                                    }
                                    return null
                                }
                                fun tcpSynAck54(): Boolean? {
                                    for (p in receivedIpPackets) {
                                        if (p.size < 40 || p[9] != 6.toByte()) continue
                                        if (u16(p, 20) != 443 || u16(p, 22) != 44123) continue
                                        val flags = p[33].toInt() and 0xFF
                                        if ((flags and 0x12) != 0x12) continue
                                        return u32(p, 28) == TCP_PROBE_SEQ.toLong() + 1
                                    }
                                    return null
                                }
                                // 1) ICMP (регрессия beta53; окно шире — холодный старт сети)
                                sendIp54(buildProbeIpPacket(), "ICMP")
                                collectUntil(System.currentTimeMillis() + 4000) { icmpReply(0xBEEF) }
                                log("← [$tag] ICMP echo через туннель (шаг 1): ${if (icmpReply(0xBEEF)) "ОТВЕТ" else "пока нет"}")
                                // 2) UDP DNS (до 3 попыток)
                                var dns54: String? = dnsAnswer54()
                                var tries54 = 0
                                while (dns54 == null && tries54 < 3) {
                                    sendIp54(buildUdpDnsPacket(), "DNS#${tries54 + 1}")
                                    collectUntil(System.currentTimeMillis() + 2500) { dnsAnswer54() != null }
                                    dns54 = dnsAnswer54()
                                    tries54++
                                }
                                log("← [$tag] DNS через туннель: ${dns54?.let { "ОТВЕТ $it" } ?: "нет ответа"}")
                                // 3) TCP SYN (до 3 попыток)
                                var syn54 = tcpSynAck54()
                                tries54 = 0
                                while (syn54 == null && tries54 < 3) {
                                    sendIp54(buildTcpSynPacket(), "TCP-SYN#${tries54 + 1}")
                                    collectUntil(System.currentTimeMillis() + 2500) { tcpSynAck54() != null }
                                    syn54 = tcpSynAck54()
                                    tries54++
                                }
                                log("← [$tag] TCP SYN через туннель: ${when (syn54) { true -> "SYN+ACK, ack верен"; false -> "SYN+ACK, ack НЕ верен"; null -> "нет ответа" }}")
                                // 4) большой ICMP (MTU, до 2 попыток)
                                val largeSize = 20 + 8 + 1400
                                fun largeReply54(): Boolean = receivedIpPackets.any { it.size == largeSize && it[9] == 1.toByte() && it[20] == 0.toByte() }
                                var large54 = largeReply54()
                                tries54 = 0
                                while (!large54 && tries54 < 2) {
                                    sendIp54(buildSizedIcmpPacket(1400), "ICMP-1400#${tries54 + 1}")
                                    collectUntil(System.currentTimeMillis() + 2500) { largeReply54() }
                                    large54 = largeReply54()
                                    tries54++
                                }
                                log("← [$tag] ICMP 1400Б через туннель: ${if (large54) "ОТВЕТ ${largeSize}Б" else "нет ответа"}")
                                // 5) бёрст из 10 ICMP с пейсингом; неотвеченные повторяем
                                for (i54 in 0 until 10) {
                                    sendIp54(buildProbeIpPacket(icmpId = 0x9000 + i54, seq = i54 + 1), "burst#$i54")
                                    Thread.sleep(120)
                                }
                                collectUntil(System.currentTimeMillis() + 4000) { false }
                                var burst54 = (0 until 10).count { icmpReply(0x9000 + it) }
                                if (burst54 < 10) {
                                    log("← [$tag] бёрст: ответов $burst54/10 — повторяю неотвеченные")
                                    for (i54 in 0 until 10) {
                                        if (!icmpReply(0x9000 + i54)) {
                                            sendIp54(buildProbeIpPacket(icmpId = 0x9000 + i54, seq = i54 + 1), "burst-retry#$i54")
                                            Thread.sleep(120)
                                        }
                                    }
                                    collectUntil(System.currentTimeMillis() + 3000) { false }
                                    burst54 = (0 until 10).count { icmpReply(0x9000 + it) }
                                }
                                log("← [$tag] бёрст ICMP: ответов $burst54/10")
                                // финальные вердикты по всему сташу (ответы могли прийти позже своего шага)
                                val icmpFin = icmpReply(0xBEEF)
                                val dnsFin = dns54 ?: dnsAnswer54()
                                val synFin = syn54 ?: tcpSynAck54()
                                val largeFin = large54 || largeReply54()
                                dataplaneInfo = "icmp=${if (icmpFin) 1 else 0} dns=${dnsFin ?: "-"} tcp=$synFin large=${if (largeFin) 1 else 0} burst=$burst54/10"
                                log("← [$tag] ДАТАПЛЕЙН beta55: $dataplaneInfo")
                            }
                        } catch (e: Exception) {
                            log("→ [$tag] ДАТАПЛЕЙН beta55 не выполнен: ${e.javaClass.simpleName}: ${e.message}")
                        }
                    }
                    log("← [$tag] после H3 init: receivedApPns=$receivedApPns totalDatagrams=$totalDatagrams appTrafficOk=$appTrafficOk handshakeDone=$handshakeDoneSeen bufferedShort=${bufferedShortPackets.size}")
                }
                val finalLevel = if (h3LevelRank(h3Level) > h3LevelRank(level)) h3Level else level
                val h3Detail = if (h3InitSent) {
                    " H3: level=$h3Level settings=[${h3SettingsSeen.joinToString(",")}] status=$connectStatus capsules=${capsuleLog.size} [${capsuleLog.joinToString(",")}] datagrams=$datagramCount $firstDatagramInfo controlStream=$controlStreamId dataplane=[$dataplaneInfo] close=[$appCloseInfo]"
                } else ""
                log("→ [$tag] итог попытки: $finalLevel;$h3Detail")
                return Outcome(finalLevel, "SNI=$sni; $certInfo; итог mTLS-пробы: $finalLevel;$h3Detail")
            }

            if (serverFinishedVerified) {
                return Outcome(
                    level,
                    "handshake верен до серверного Finished" +
                        (if (certRequested) " (сервер просил серт)" else "") +
                        "; устройства для mTLS нет — $certInfo"
                )
            }

            return Outcome(
                level,
                "ServerHello${if (eeSeen) " + EncryptedExtensions" else ""} получены" +
                    (if (certRequested) ", сервер просил серт" else "") +
                    ", но серверный Finished не собран/не проверен за отведённое время; $certInfo"
            )
        } catch (e: Exception) {
            log("→ [$tag] ошибка прогона: ${e.javaClass.simpleName}: ${e.message}")
            return Outcome(level, "обрыв прогона: ${e.javaClass.simpleName}: ${e.message}")
        } finally {
            runCatching { socket.close() }
        }
    }
}
