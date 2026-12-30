package dev.warpscout.core.net

import java.net.InetAddress
import java.security.PublicKey
import java.security.Signature
import java.security.cert.CertPathValidator
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PSSParameterSpec
import java.util.Date
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * beta75: аутентификация MASQUE-сервера.
 *
 * До этого рукопожатие проверяло только серверный Finished (HMAC по транскрипту от
 * эфемерного DH-секрета) — но Finished доказывает лишь владение DH-приватом именно
 * этой сессии: посредник со своим DH и любым (в т.ч. самоподписанным) сертификатом
 * проходил бы проверку так же. Настоящая аутентификация сервера по TLS 1.3 —
 * три вещи сразу, и здесь они все обязательны, отказать нельзя ни одной:
 *
 *  1. цепочка сертификатов валидна до доверенного якоря системного хранилища
 *     (PKIX: подписи, сроки, базовые ограничения) — [verifyChain];
 *  2. имя сервера (SNI из ClientHello) покрывается SAN сертификата — [hostnameMatches];
 *  3. подпись CertificateVerify сходится по транскрипту рукопожатия ключом из
 *     сертификата сервера — [verifyCertificateVerify].
 *
 * Режимов отключения проверки нет и не будет: любая ошибка = false = соединение
 * отклоняется вызывающим кодом (QuicHandshakeProbe).
 */
internal object ServerAuth {

    /** Системные доверенные якоря (AndroidCAStore на Android, cacerts на JVM). */
    fun systemAnchors(): Set<TrustAnchor> = runCatching {
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        tmf.init(null as java.security.KeyStore?)
        tmf.trustManagers.filterIsInstance<X509TrustManager>()
            .flatMap { (it.acceptedIssuers ?: emptyArray<X509Certificate>()).asIterable() }
            .map { TrustAnchor(it, null) }
            .toSet()
    }.getOrDefault(emptySet())

    /** Полная проверка цепочки leaf→…→anchor: подписи, сроки действия на [atMillis], CA-ограничения. */
    fun verifyChain(
        chain: List<X509Certificate>,
        anchors: Set<TrustAnchor>,
        atMillis: Long = System.currentTimeMillis()
    ): Boolean = runCatching {
        if (chain.isEmpty() || anchors.isEmpty()) return false
        // Сервер иногда присылает и корень в цепочке: якорь из пути убираем, validate его не ждёт.
        val anchorCerts = anchors.mapNotNull { it.trustedCert }
        val path = chain.dropLastWhile { cert ->
            anchorCerts.any {
                it.subjectX500Principal == cert.subjectX500Principal && it.encoded.contentEquals(cert.encoded)
            }
        }
        if (path.isEmpty()) return false
        val params = PKIXParameters(anchors)
        params.isRevocationEnabled = false // OCSP/CRL в поле недоступны и не требуются для отказа по цепочке
        params.date = Date(atMillis)
        val certPath = java.security.cert.CertificateFactory.getInstance("X.509").generateCertPath(path)
        CertPathValidator.getInstance("PKIX").validate(certPath, params)
        true
    }.getOrDefault(false)

    /**
     * Покрывает ли SAN сертификата [host] (имя из SNI). Совпадение точное, либо wildcard
     * `*.домен` — ровно на одну левую метку (RFC 6125). Для IP-хоста сверяем iPAddress SAN
     * по байтам адреса. Нет SAN — не совпало (CN больше не используется).
     */
    fun hostnameMatches(cert: X509Certificate, host: String): Boolean = runCatching {
        val sans = cert.subjectAlternativeNames ?: return false
        val h = host.trim().lowercase().trimEnd('.')
        if (h.isEmpty()) return false
        val isIp = h.contains(':') || h.all { it.isDigit() || it == '.' }
        if (isIp) {
            val target = InetAddress.getByName(h).address
            sans.filter { it[0] == 7 }.any { entry ->
                val text = entry.getOrNull(1) as? String
                text != null && runCatching {
                    InetAddress.getByName(text).address.contentEquals(target)
                }.getOrDefault(false)
            }
        } else {
            sans.filter { it[0] == 2 }.any { entry ->
                val name = (entry.getOrNull(1) as? String)?.lowercase()?.trimEnd('.')
                name != null && nameMatches(name, h)
            }
        }
    }.getOrDefault(false)

    private fun nameMatches(pattern: String, host: String): Boolean {
        if (pattern == host) return true
        if (!pattern.startsWith("*.")) return false
        val suffix = pattern.substring(1) // ".cloudflare.com"
        if (suffix.isEmpty() || !host.endsWith(suffix)) return false
        val leftmost = host.removeSuffix(suffix)
        return leftmost.isNotEmpty() && !leftmost.contains('.')
    }

    /**
     * Подпись TLS 1.3 CertificateVerify сервера: по RFC 8446 §4.4.3 вход подписи —
     * 64 пробела + "TLS 1.3, server CertificateVerify" + 0x00 + Hash(транскрипт до
     * Certificate включительно). [transcriptHash] — уже посчитанный SHA-256 транскрипта.
     * Поддерживаются схемы из CertificateRequest обычных зеркал: ECDSA (P-256/384/521),
     * RSA-PSS (SHA-256/384/512) и Ed25519. Неизвестная схема — отказ.
     */
    fun verifyCertificateVerify(
        publicKey: PublicKey,
        alg: Int,
        signature: ByteArray,
        transcriptHash: ByteArray
    ): Boolean = runCatching {
        if (signature.isEmpty() || transcriptHash.isEmpty()) return false
        val input = ByteArray(64) { 0x20 } +
            "TLS 1.3, server CertificateVerify".toByteArray(Charsets.US_ASCII) +
            byteArrayOf(0) + transcriptHash
        val sig = Signature.getInstance(
            when (alg) {
                0x0403 -> "SHA256withECDSA"
                0x0503 -> "SHA384withECDSA"
                0x0603 -> "SHA512withECDSA"
                0x0804, 0x0805, 0x0806 -> "RSASSA-PSS"
                0x0807 -> "Ed25519"
                else -> return false
            }
        )
        if (alg in 0x0804..0x0806) {
            val hashName = when (alg) {
                0x0804 -> "SHA-256"
                0x0805 -> "SHA-384"
                else -> "SHA-512"
            }
            val digestLen = when (alg) {
                0x0804 -> 32
                0x0805 -> 48
                else -> 64
            }
            sig.setParameter(PSSParameterSpec(hashName, "MGF1", MGF1ParameterSpec(hashName), digestLen, 1))
        }
        sig.initVerify(publicKey)
        sig.update(input)
        if (alg in 0x0403..0x0603) {
            // Сервер может прислать DER (BoringSSL) или raw r||s; первый байт raw бывает
            // 0x30 случайно — поэтому пробуем обе формы (ВЕРНА — любая сошедшаяся).
            if (runCatching { sig.verify(signature) }.getOrDefault(false)) return true
            val der = ecdsaToDer(publicKey, signature) ?: return false
            val sig2 = Signature.getInstance(
                when (alg) {
                    0x0403 -> "SHA256withECDSA"
                    0x0503 -> "SHA384withECDSA"
                    else -> "SHA512withECDSA"
                }
            )
            sig2.initVerify(publicKey)
            sig2.update(input)
            return sig2.verify(der)
        }
        sig.verify(signature)
    }.getOrDefault(false)

    /** Сырая ECDSA-подпись r||s (TLS-форма) → DER для Java Signature. Без проверки префикса:
     *  вызывающий сначала пробует подпись как есть (DER от BoringSSL), эта функция — вторая попытка. */
    private fun ecdsaToDer(publicKey: PublicKey, sig: ByteArray): ByteArray? {
        val ec = publicKey as? ECPublicKey ?: return null
        val fieldSize = (ec.params.curve.field as? java.security.spec.ECFieldFp)?.fieldSize ?: return null
        val coord = (fieldSize + 7) / 8
        if (coord <= 0 || sig.size != coord * 2) return null
        fun integer(raw: ByteArray): ByteArray {
            var v = raw.dropWhile { it == 0.toByte() }.toByteArray()
            if (v.isEmpty()) v = byteArrayOf(0)
            val body = if (v[0].toInt() and 0x80 != 0) byteArrayOf(0) + v else v
            return byteArrayOf(0x02, body.size.toByte()) + body
        }
        val body = integer(sig.copyOfRange(0, coord)) + integer(sig.copyOfRange(coord, sig.size))
        return byteArrayOf(0x30, body.size.toByte()) + body
    }
}
