package dev.warpscout.core.masque

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.net.InetSocketAddress
import java.net.Socket
import java.security.KeyFactory
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import java.util.Date
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509TrustManager

/**
 * TLS для MASQUE: самоподписанный клиентский сертификат на нашем ECDSA-ключе и проверка
 * сервера по **пину ключа**, а не по системным корневым сертификатам.
 *
 * Почему пин, а не обычная проверка цепочки: Cloudflare в MASQUE предъявляет сертификат,
 * выпущенный на `consumer-masque.cloudflareclient.com`, а CONNECT-запрос идёт на
 * `cloudflareaccess.com`. Обычная проверка имени хоста такой сертификат отвергнет, поэтому
 * правильный признак «это точно Cloudflare» — совпадение публичного ключа сервера с тем,
 * что выдал API при регистрации устройства.
 *
 * Сертификат клиента приходится собирать вручную (DER): в JDK нет API «сделай X.509 из ключа»,
 * а BouncyCastle в десктопной сборке нет. Нам достаточно v3-сертификата с подписью
 * ecdsa-with-SHA256 — именно этого требует Cloudflare.
 */
object MasqueTls {

    /** Собирает SSL-сокет с клиентским сертификатом и пином сервера. */
    fun connect(
        endpointHost: String,
        endpointIp: String,
        profile: MasqueEnrollment.Profile,
        connectTimeoutMs: Int = 10_000,
        readTimeoutMs: Int = 30_000,
        log: (String) -> Unit = {}
    ): SSLSocket {
        val privateKey = decodePrivateKey(profile.privateKeyPkcs8B64)
        val pinnedKey = decodePeerKey(profile.peerPublicSpkiB64)
        val clientCert = selfSignedCertificate(privateKey)
        log("MASQUE: клиентский сертификат собран (ECDSA P-256, самоподписанный)")

        val keyStore = KeyStore.getInstance("PKCS12").apply { load(null, null) }
        keyStore.setKeyEntry("masque-client", privateKey, CharArray(0), arrayOf(clientCert))
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
            init(keyStore, CharArray(0))
        }
        val pinning = object : X509TrustManager {
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                val leaf = chain?.firstOrNull()
                    ?: throw java.security.cert.CertificateException("пустая цепочка сертификатов Cloudflare")
                if (!leaf.publicKey.encoded.contentEquals(pinnedKey.encoded)) {
                    throw java.security.cert.CertificateException("ключ сервера MASQUE не совпал с пином")
                }
            }
        }
        val sslContext = SSLContext.getInstance("TLS").apply {
            init(kmf.keyManagers, arrayOf(pinning), SecureRandom())
        }

        val raw = Socket()
        raw.soTimeout = readTimeoutMs
        raw.tcpNoDelay = true
        raw.connect(InetSocketAddress(endpointIp, 443), connectTimeoutMs)

        val factory = sslContext.socketFactory
        val ssl = factory.createSocket(
            raw, endpointHost, 443, true
        ) as SSLSocket
        ssl.soTimeout = readTimeoutMs
        // SNI обязан быть consumer-masque..., а :authority в запросе — cloudflareaccess.com.
        ssl.sslParameters = ssl.sslParameters.apply {
            serverNames = listOf(SNIHostName(SNI_HOST))
            // Проверку имени хоста делаем сами — пином ключа (см. комментарий класса).
            endpointIdentificationAlgorithm = null
        }
        ssl.startHandshake()
        log("MASQUE: TLS установлен с $endpointHost, ключ сервера совпал с пином")
        return ssl
    }

    const val SNI_HOST = "consumer-masque.cloudflareclient.com"
    const val CONNECT_AUTHORITY = "cloudflareaccess.com"

    private fun decodePrivateKey(b64: String): PrivateKey {
        val der = Base64.getDecoder().decode(b64)
        return KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(der))
    }

    private fun decodePeerKey(b64: String): ECPublicKey =
        KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(Base64.getDecoder().decode(b64))) as ECPublicKey

    /**
     * Самоподписанный v3-сертификат ECDSA P-256 на 30 дней.
     * Поля минимальные: CN=WilyScout MASQUE, срок, ключ, подпись ecdsa-with-SHA256.
     */
    fun selfSignedCertificate(privateKey: PrivateKey, validDays: Long = 30): X509Certificate {
        val ecPriv = privateKey as? ECPrivateKey
            ?: throw IllegalArgumentException("нужен ECDSA-ключ")
        val publicKey = publicFromPrivate(ecPriv)
        val tbs = tbsCertificate(publicKey, validDays)
        val signature = sign(tbs, privateKey)
        val der = derSequence(tbs, algIdEcdsaSha256, derBitString(signature))
        return CertificateFactory.getInstance("X.509")
            .generateCertificate(ByteArrayInputStream(der)) as X509Certificate
    }

    // ------------------------------------------------------------------ DER

    private fun publicFromPrivate(priv: ECPrivateKey): ECPublicKey {
        // Восстанавливаем публичный ключ из приватного умножением базовой точки P-256.
        val params = priv.params
        val curve = params.curve
        val field = curve.field as java.security.spec.ECFieldFp
        val p = field.p
        val a = curve.a
        val b = curve.b
        val g = params.generator
        val n = params.order
        val d = priv.s
        var q = pointMultiply(g, d, a, p, n)
        if (q == null) throw IllegalStateException("не удалось восстановить публичный ключ")

        val x = fixed32(q.affineX)
        val y = fixed32(q.affineY)
        val point = byteArrayOf(0x04) + x + y
        // SubjectPublicKeyInfo для id-ecPublicKey + prime256v1
        val algorithm = derSequence(oidEcPublicKey, oidPrime256v1)
        val spki = derSequence(algorithm, derBitString(point))
        return KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki)) as ECPublicKey
    }

    private fun pointMultiply(
        point: java.security.spec.ECPoint,
        k: BigInteger,
        a: BigInteger,
        p: BigInteger,
        n: BigInteger
    ): java.security.spec.ECPoint? {
        var result: java.security.spec.ECPoint? = null
        var addend = point
        var scalar = k.mod(n)
        while (scalar.signum() > 0) {
            if (scalar.testBit(0)) result = pointAdd(result, addend, a, p)
            addend = pointAdd(addend, addend, a, p) ?: break
            scalar = scalar.shiftRight(1)
        }
        return result
    }

    private fun pointAdd(
        p1: java.security.spec.ECPoint?,
        p2: java.security.spec.ECPoint,
        a: BigInteger,
        p: BigInteger
    ): java.security.spec.ECPoint? {
        if (p1 == null) return p2
        if (p1.affineX == p2.affineX) {
            if (p1.affineY != p2.affineY) return null
            val two = BigInteger.TWO
            val num = p1.affineX.pow(2).multiply(BigInteger.valueOf(3)).add(a)
            val den = p1.affineY.multiply(two).mod(p)
            val slope = num.multiply(den.modInverse(p)).mod(p)
            val x = slope.pow(2).subtract(p1.affineX.shiftLeft(1)).mod(p)
            val y = slope.multiply(p1.affineX.subtract(x)).subtract(p1.affineY).mod(p)
            return java.security.spec.ECPoint(x, y)
        }
        val num = p2.affineY.subtract(p1.affineY)
        val den = p2.affineX.subtract(p1.affineX).mod(p)
        val slope = num.multiply(den.modInverse(p)).mod(p)
        val x = slope.pow(2).subtract(p1.affineX).subtract(p2.affineX).mod(p)
        val y = slope.multiply(p1.affineX.subtract(x)).subtract(p1.affineY).mod(p)
        return java.security.spec.ECPoint(x, y)
    }

    private fun tbsCertificate(publicKey: ECPublicKey, validDays: Long): ByteArray {
        val now = System.currentTimeMillis()
        val notBefore = utcTime(Date(now - 60_000))
        val notAfter = utcTime(Date(now + validDays * 86_400_000L))
        val version = derExplicit(0, derInteger(BigInteger.valueOf(2)))
        val serial = derInteger(BigInteger.valueOf(now / 1000).abs())
        val name = derSequence(derSet(derSequence(oidCommonName, derUtf8String("WilyScout MASQUE"))))
        val validity = derSequence(notBefore, notAfter)
        // Точку кривой берём из публичного ключа и собираем SubjectPublicKeyInfo заново —
        // вырезать поля из готового DER ненадёжно (разные провайдеры кодируют по-разному).
        val w = publicKey.w
        val point = byteArrayOf(0x04) + fixed32(w.affineX) + fixed32(w.affineY)
        val subjectPublicKeyInfo = derSequence(
            derSequence(oidEcPublicKey, oidPrime256v1),
            derBitString(point)
        )
        return derSequence(version, serial, algIdEcdsaSha256, name, validity, name, subjectPublicKeyInfo)
    }

    private fun sign(data: ByteArray, key: PrivateKey): ByteArray =
        Signature.getInstance("SHA256withECDSA").run {
            initSign(key)
            update(data)
            sign()
        }

    private fun utcTime(d: Date): ByteArray {
        val fmt = java.text.SimpleDateFormat("yyMMddHHmmss'Z'", java.util.Locale.US)
        fmt.timeZone = java.util.TimeZone.getTimeZone("UTC")
        val s = fmt.format(d).toByteArray(Charsets.US_ASCII)
        return byteArrayOf(0x17, s.size.toByte()) + s
    }

    private fun derLength(len: Int): ByteArray = when {
        len < 0x80 -> byteArrayOf(len.toByte())
        len < 0x100 -> byteArrayOf(0x81.toByte(), len.toByte())
        len < 0x10000 -> byteArrayOf(0x82.toByte(), (len ushr 8).toByte(), len.toByte())
        else -> byteArrayOf(0x83.toByte(), (len ushr 16).toByte(), (len ushr 8).toByte(), len.toByte())
    }

    private fun der(tag: Int, vararg parts: ByteArray): ByteArray {
        val body = concat(*parts)
        return byteArrayOf(tag.toByte()) + derLength(body.size) + body
    }

    private fun derSequence(vararg parts: ByteArray): ByteArray = der(0x30, *parts)
    private fun derSet(vararg parts: ByteArray): ByteArray = der(0x31, *parts)
    private fun derUtf8String(s: String): ByteArray = der(0x0C, s.toByteArray(Charsets.UTF_8))

    private fun derBitString(bytes: ByteArray): ByteArray = der(0x03, byteArrayOf(0x00), bytes)

    private fun derExplicit(n: Int, inner: ByteArray): ByteArray = der(0xA0 + n, inner)

    private fun derInteger(v: BigInteger): ByteArray = der(0x02, v.toByteArray())

    private fun derOid(dotted: String): ByteArray {
        val parts = dotted.split('.').map { it.toInt() }
        val out = ByteArrayOutputStream()
        out.write(parts[0] * 40 + parts[1])
        for (i in 2 until parts.size) {
            var v = parts[i]
            val stack = ArrayDeque<Int>()
            stack.addFirst(v and 0x7F)
            v = v ushr 7
            while (v > 0) {
                stack.addFirst((v and 0x7F) or 0x80)
                v = v ushr 7
            }
            for (b in stack) out.write(b)
        }
        return der(0x06, out.toByteArray())
    }

    private fun fixed32(v: BigInteger): ByteArray {
        val raw = v.toByteArray()
        return when {
            raw.size == 32 -> raw
            raw.size > 32 -> raw.copyOfRange(raw.size - 32, raw.size)
            else -> ByteArray(32 - raw.size) + raw
        }
    }

    private fun concat(vararg parts: ByteArray): ByteArray {
        val total = parts.sumOf { it.size }
        val out = ByteArray(total)
        var off = 0
        for (p in parts) {
            System.arraycopy(p, 0, out, off, p.size)
            off += p.size
        }
        return out
    }

    private val oidEcPublicKey = derOid("1.2.840.10045.2.1")
    private val oidPrime256v1 = derOid("1.2.840.10045.3.1.7")
    private val oidCommonName = derOid("2.5.4.3")
    private val oidEcdsaWithSha256 = derOid("1.2.840.10045.4.3.2")
    private val algIdEcdsaSha256 = derSequence(oidEcdsaWithSha256)
}
