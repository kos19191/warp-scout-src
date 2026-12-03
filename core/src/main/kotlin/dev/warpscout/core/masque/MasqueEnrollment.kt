package dev.warpscout.core.masque

import dev.warpscout.core.json.JsonVal
import dev.warpscout.core.json.parseJson
import dev.warpscout.core.net.JsonHttp
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

/**
 * Регистрация устройства Cloudflare по официальному API и перевод его на MASQUE
 * (CONNECT-IP поверх HTTP/2), как это делает официальное приложение WARP.
 *
 * Зачем: WARP по WireGuard/AmneziaWG идёт UDP-датаграммами, и провайдер с «белым списком»
 * (МТС default-deny) их не пропускает. MASQUE выглядит как обычный HTTPS на 443,
 * поэтому проходит там, где UDP закрыт.
 *
 * Порядок (один раз, по кнопке, только по явному согласию человека):
 *  1. POST /reg — создаётся запись устройства. Временный Curve25519-ключ одноразовый.
 *  2. PATCH /reg/{id} с key_type=secp256r1, tunnel_type=masque — привязываем ECDSA-P256 публичный
 *     ключ. Приватный ключ генерируется здесь и никогда не покидает машину.
 *  3. Из ответа берём адрес интерфейса (v4) и публичный ключ пира — он же TLS-SPKI-pin, которым
 *     потом проверяется сервер MASQUE.
 */
class MasqueEnrollment(
    private val http: JsonHttp = JsonHttp(
        timeoutMs = 25_000,
        userAgent = "WARP for Windows",
        extraHeaders = mapOf("CF-Client-Version" to "a-6.35-4471")
    ),
    private val apiRoot: String = DEFAULT_API_ROOT,
    private val apiVersion: String = DEFAULT_API_VERSION
) {

    /** Всё, что нужно для подключения. Секретов Cloudflare (token/id) тут нет. */
    data class Profile(
        val privateKeyPkcs8B64: String,
        val peerPublicSpkiB64: String,
        val clientIpv4: String,
        val clientIpv6: String?,
        val endpointHost: String,
        val source: String = "Cloudflare official registration"
    ) {
        /** Компактный вид для хранения в настройках (тот же формат, что у Android-беты). */
        fun toJson(): String = (
            JsonVal.obj(
                "privKey" to JsonVal.str(privateKeyPkcs8B64),
                "peer_pub" to JsonVal.str(peerPublicSpkiB64),
                "client_ipv4" to JsonVal.str(clientIpv4),
                "client_ipv6" to (clientIpv6?.let { JsonVal.str(it) } ?: JsonVal.Null),
                "masque_endpoint" to JsonVal.str(endpointHost),
                "source" to JsonVal.str(source)
            )
        ).render()

        companion object {
            /** Разбор сохранённого профиля; null — если формат или ключи не подходят. */
            fun parse(text: String): Profile? {
                val obj = runCatching { parseJson(text) as? JsonVal.Obj }.getOrNull() ?: return null
                val priv = obj.str("privKey").orEmpty()
                val peer = obj.str("peer_pub").orEmpty()
                val v4 = obj.str("client_ipv4").orEmpty()
                val v6 = obj.str("client_ipv6")?.takeIf { it.isNotBlank() }
                val host = obj.str("masque_endpoint").orEmpty()
                if (priv.isBlank() || peer.isBlank() || v4.isBlank()) return null
                val profile = Profile(priv, peer, v4, v6, host.ifBlank { DEFAULT_ENDPOINT_HOST }, obj.str("source") ?: "")
                return profile.takeIf { it.looksValid() }
            }
        }

        /**
         * Проверка пригодности профиля. Не только длина: ключи действительно разбираются
         * криптопровайдером. Иначе профиль с обрезанным/подменённым ключом выглядел бы «готовым»
         * и падал уже на подключении — с непонятной ошибкой TLS.
         */
        fun looksValid(): Boolean = runCatching {
            val priv = Base64.getDecoder().decode(privateKeyPkcs8B64)
            val peer = Base64.getDecoder().decode(peerPublicSpkiB64)
            val factory = KeyFactory.getInstance("EC")
            val privKey = factory.generatePrivate(PKCS8EncodedKeySpec(priv)) as? ECPrivateKey
                ?: return@runCatching false
            val peerKey = factory.generatePublic(X509EncodedKeySpec(peer)) as? ECPublicKey
                ?: return@runCatching false
            priv.size >= 48 &&
                privKey.params.curve.field.fieldSize == 256 &&
                peerKey.params.curve.field.fieldSize == 256 &&
                clientIpv4.split('.').let { it.size == 4 && it.all { p -> p.toIntOrNull() in 0..255 } }
        }.getOrDefault(false)
    }

    /** Полный цикл: регистрация → перевод на MASQUE → профиль. */
    fun enroll(progress: (String) -> Unit = {}): Profile {
        val api = "$apiRoot/$apiVersion"
        val random = SecureRandom()

        val throwawayWgKey = ByteArray(32).also(random::nextBytes)
        val serial = ByteArray(8).also(random::nextBytes)
            .joinToString("") { "%02x".format(it.toInt() and 0xFF) }
        val keyGen = KeyPairGenerator.getInstance("EC")
        keyGen.initialize(ECGenParameterSpec("secp256r1"), random)
        val clientKeys = keyGen.generateKeyPair()

        val registration = JsonVal.obj(
            "key" to JsonVal.str(b64(throwawayWgKey)),
            "install_id" to JsonVal.str(""),
            "fcm_token" to JsonVal.str(""),
            "tos" to JsonVal.str(cloudflareTimestamp()),
            "model" to JsonVal.str("PC"),
            "serial_number" to JsonVal.str(serial),
            "os_version" to JsonVal.str(osVersion()),
            "key_type" to JsonVal.str("curve25519"),
            "tunnel_type" to JsonVal.str("wireguard"),
            "locale" to JsonVal.str("ru-RU")
        ).render()

        progress("Cloudflare: регистрирую устройство…")
        val created = http.post("$api/reg", registration)
        val createdObj = parseBody(created.status, created.body, "registration")
        val deviceId = createdObj.str("id")?.takeIf { it.isNotBlank() }
            ?: throw IllegalStateException("Cloudflare не вернул идентификатор устройства")
        val token = createdObj.str("token")?.takeIf { it.isNotBlank() }
            ?: throw IllegalStateException("Cloudflare не вернул токен устройства")

        val enrollment = JsonVal.obj(
                "key" to JsonVal.str(b64(clientKeys.public.encoded)),
                "key_type" to JsonVal.str("secp256r1"),
                "tunnel_type" to JsonVal.str("masque"),
                "name" to JsonVal.str("WilyScout MASQUE")
        ).render()
        progress("Cloudflare: включаю MASQUE (CONNECT-IP)…")
        val enrolled = http.patch("$api/reg/$deviceId", enrollment, bearer = token)
        val enrolledObj = parseBody(enrolled.status, enrolled.body, "MASQUE enrollment")

        val config = enrolledObj.obj("config")
            ?: throw IllegalStateException("Ответ MASQUE без config")
        val peer = config.arr("peers")?.items?.firstOrNull() as? JsonVal.Obj
            ?: throw IllegalStateException("Ответ MASQUE без peer")
        val addresses = config.obj("interface")?.obj("addresses")
            ?: throw IllegalStateException("Ответ MASQUE без адресов интерфейса")

        val peerSpki = peer.str("public_key").orEmpty()
            .let { runCatching { Base64.getDecoder().decode(it) }.getOrNull() }
            ?: throw IllegalStateException("Cloudflare не вернул ключ пира")
        // Ключ пира — это TLS-pin: отказываемся сохранять что-либо, кроме ECDSA P-256.
        val peerKey = KeyFactory.getInstance("EC")
            .generatePublic(X509EncodedKeySpec(peerSpki)) as? ECPublicKey
            ?: throw IllegalStateException("Ключ пира MASQUE — не EC-ключ")
        require(peerKey.params.curve.field.fieldSize == 256) {
            "Ключ пира MASQUE — не ECDSA P-256"
        }

        val ipv4 = addresses.str("v4").orEmpty().substringBefore('/').trim()
        val ipv6 = addresses.str("v6").orEmpty().substringBefore('/').trim().ifBlank { null }
        require(ipv4.split('.').let { it.size == 4 && it.all { p -> p.toIntOrNull() in 0..255 } }) {
            "Cloudflare вернул некорректный адрес MASQUE IPv4: $ipv4"
        }

        val endpointHost = peer.obj("endpoint")?.str("v4").orEmpty()
            .substringBefore(':').trim()
            .ifBlank { DEFAULT_ENDPOINT_HOST }

        progress("Cloudflare: MASQUE готов (адрес $ipv4, сервер $endpointHost)")
        return Profile(
            privateKeyPkcs8B64 = b64(clientKeys.private.encoded),
            peerPublicSpkiB64 = b64(peerSpki),
            clientIpv4 = ipv4,
            clientIpv6 = ipv6,
            endpointHost = endpointHost
        )
    }

    private fun parseBody(status: Int, body: String, operation: String): JsonVal.Obj {
        if (status !in 200..299) {
            val brief = body.replace(Regex("[\\r\\n]+"), " ").take(200)
            throw IllegalStateException("Cloudflare $operation: HTTP $status $brief")
        }
        return parseJson(body) as? JsonVal.Obj
            ?: throw IllegalStateException("Cloudflare $operation: ответ не JSON-объект")
    }

    private fun b64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

    private fun osVersion(): String =
        System.getProperty("os.version").orEmpty().ifBlank { "Windows 10/11" }

    companion object {
        const val DEFAULT_API_ROOT = "https://api.cloudflareclient.com"
        const val DEFAULT_API_VERSION = "v0a4471"
        const val DEFAULT_ENDPOINT_HOST = "consumer-masque.cloudflareclient.com"

        /** Cloudflare ждёт время в формате RFC 3339 UTC. */
        fun cloudflareTimestamp(nowMs: Long = System.currentTimeMillis()): String {
            val fmt = java.text.SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", java.util.Locale.US)
            fmt.timeZone = java.util.TimeZone.getTimeZone("UTC")
            return fmt.format(java.util.Date(nowMs))
        }
    }
}
