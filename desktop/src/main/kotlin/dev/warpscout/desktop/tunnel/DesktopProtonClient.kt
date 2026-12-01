package dev.warpscout.desktop.tunnel

import dev.warpscout.core.crypto.Crypto
import dev.warpscout.core.lists.ProtonFree
import dev.warpscout.core.proton.HttpReply
import dev.warpscout.core.proton.ProtonApi
import dev.warpscout.core.proton.ProtonDevice
import dev.warpscout.core.proton.ProtonException
import dev.warpscout.core.proton.ProtonHttp
import dev.warpscout.core.proton.ProtonKeys
import dev.warpscout.core.proton.ProtonService
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URI
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.Base64
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.X509TrustManager

sealed class ProtonKeyFetchResult {
    data class Success(
        val confText: String,
        val serverName: String,
        val country: String,
        val expiresAtEpochSec: Long? = null,
        val source: String
    ) : ProtonKeyFetchResult()

    data class NeedsTwoFactor(
        val pendingSession: ProtonApi.Session,
        val message: String = "Введите 6-значный код двухфакторной аутентификации (2FA) Proton."
    ) : ProtonKeyFetchResult()

    data class Failure(val reason: String, val needTunnelHint: Boolean = false) : ProtonKeyFetchResult()
}

/**
 * Десктопный HTTP-транспорт для `:core` [ProtonApi] и [ProtonService] с поддержкой
 * обходной маршрутизации Proton (`ProtonAlt` DoH TXT + SPKI pinning сертификатов посредников).
 */
class DesktopProtonHttp(
    private val connectTimeoutMs: Int = 12_000,
    private val readTimeoutMs: Int = 18_000
) : ProtonHttp {

    override fun send(method: String, url: String, headers: Map<String, String>, body: String?): HttpReply =
        execute(method, url, headers, body, pins = null)

    override fun getBytes(url: String, headers: Map<String, String>): ByteArray? = runCatching {
        val conn = URI.create(url).toURL().openConnection() as HttpURLConnection
        conn.requestMethod = "GET"
        conn.connectTimeout = connectTimeoutMs
        conn.readTimeout = readTimeoutMs
        headers.forEach { (k, v) -> conn.setRequestProperty(k, v) }
        try {
            if (conn.responseCode in 200..299) conn.inputStream.readBytes() else null
        } finally {
            conn.disconnect()
        }
    }.getOrNull()

    override fun sendPinned(
        method: String,
        url: String,
        headers: Map<String, String>,
        body: String?,
        pins: List<String>
    ): HttpReply = execute(method, url, headers, body, pins = pins)

    private fun execute(
        method: String,
        url: String,
        headers: Map<String, String>,
        body: String?,
        pins: List<String>?
    ): HttpReply {
        val conn = URI.create(url).toURL().openConnection() as HttpURLConnection
        conn.requestMethod = method
        conn.connectTimeout = connectTimeoutMs
        conn.readTimeout = readTimeoutMs
        conn.instanceFollowRedirects = true
        if (pins != null && conn is HttpsURLConnection) {
            val pinSet = pins.toSet()
            val tm = object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
                override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                    if (chain.isNullOrEmpty()) throw CertificateException("пустая цепочка сертификатов")
                    val digest = MessageDigest.getInstance("SHA-256")
                    val matched = chain.any { cert ->
                        val spki = cert.publicKey.encoded
                        val b64 = Base64.getEncoder().encodeToString(digest.digest(spki))
                        b64 in pinSet
                    }
                    if (!matched) throw CertificateException("отпечаток SPKI сертификата не совпал с закреплёнными Proton")
                }
                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            }
            val ctx = SSLContext.getInstance("TLS")
            ctx.init(null, arrayOf(tm), SecureRandom())
            conn.sslSocketFactory = ctx.socketFactory
            conn.setHostnameVerifier { _, _ -> true }
        }
        headers.forEach { (k, v) -> conn.setRequestProperty(k, v) }
        if (body != null) {
            conn.doOutput = true
            conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
        }
        return try {
            val code = conn.responseCode
            val stream = if (code in 200..399) conn.inputStream else (conn.errorStream ?: conn.inputStream)
            val text = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
            HttpReply(code, text)
        } catch (e: IOException) {
            throw e
        } finally {
            conn.disconnect()
        }
    }
}

/**
 * Высокоуровневый генератор бесплатного WireGuard-ключа ProtonVPN для WilyScout Desktop:
 *  • Без аккаунта (через `ProtonApi.withoutAccount()` + резервный `ProtonService`).
 *  • Через личный аккаунт ProtonVPN (SRP + 2FA).
 */
object DesktopProtonClient {

    private fun newApi(log: (String) -> Unit): ProtonApi {
        val http = DesktopProtonHttp()
        val device = ProtonDevice(
            model = "Desktop",
            brand = "WilyScout",
            device = "pc",
            androidRelease = "14",
            language = "ru",
            region = "RU",
            timezone = java.util.TimeZone.getDefault().id,
            timezoneOffset = java.util.TimeZone.getDefault().rawOffset / 60_000,
            fontScale = "1.0",
            storageGb = 128.0,
            darkMode = true,
            keyboards = listOf("en", "ru"),
            nameHash = System.getProperty("user.name").orEmpty().hashCode().toLong()
        )
        return ProtonApi(http = http, device = device, log = log)
    }

    private fun pickBestServer(
        servers: List<ProtonApi.FreeServer>,
        preferCountry: String
    ): ProtonFree.Server {
        val list = servers.map { it.server }
        if (list.isEmpty()) {
            return ProtonFree.ordered(ProtonFree.BUILTIN, preferCountry, "", null, System.nanoTime()).first()
        }
        val pref = preferCountry.trim().uppercase()
        val filtered = if (pref.isNotEmpty() && pref != "AUTO") {
            servers.filter { it.server.code.equals(pref, ignoreCase = true) || it.server.country.equals(pref, ignoreCase = true) }
        } else emptyList()
        val pool = filtered.ifEmpty { servers }
        return pool.minByOrNull { it.load }?.server ?: list.first()
    }

    /** Получить бесплатный WireGuard-конфиг ProtonVPN без ввода логина/пароля. */
    fun fetchWithoutAccount(
        preferCountry: String = "NL",
        log: (String) -> Unit = {}
    ): ProtonKeyFetchResult {
        val api = newApi(log)
        val keys = ProtonKeys.generate()

        // 1. Сначала пробуем официальный безлогинный сценарий Proton API (включая DoH TXT обход).
        val directErr: String? = try {
            log("ProtonVPN: запрашиваю бесплатную сессию без аккаунта…")
            val session = api.withoutAccount()
            val servers = runCatching { api.freeServers(session) }.getOrDefault(emptyList())
            val cert = api.registerKey(session, keys, "WilyScout-PC")
            runCatching { api.logout(session) }
            val srv = pickBestServer(servers, preferCountry)
            val conf = ProtonFree.confFor(
                privateKey = Crypto.base64(keys.wgPrivate),
                server = srv,
                note = "Получено автоматически в WilyScout Desktop (без аккаунта)"
            )
            return ProtonKeyFetchResult.Success(
                confText = conf,
                serverName = srv.name,
                country = srv.country,
                expiresAtEpochSec = cert.expiresAt.takeIf { it > 0L },
                source = "Proton API (без аккаунта)"
            )
        } catch (e: ProtonException) {
            log("Proton API без аккаунта: ${e.message}")
            e.message ?: "ошибка Proton API"
        } catch (e: Exception) {
            log("Proton API без аккаунта: ${e.javaClass.simpleName}: ${e.message}")
            e.message ?: e.javaClass.simpleName
        }

        // 2. Резервный путь через сторонний генератор ProtonService (как в 1.10.51-beta2).
        return try {
            log("ProtonVPN: пробую резервный сервис выдачи ключа…")
            val svc = ProtonService(DesktopProtonHttp())
            val session = svc.session()
            val servers = runCatching { svc.servers(session) }.getOrDefault(emptyList())
            val exp = svc.register(session, keys)
            val srv = pickBestServer(servers, preferCountry)
            val conf = ProtonFree.confFor(
                privateKey = Crypto.base64(keys.wgPrivate),
                server = srv,
                note = "Получено автоматически в WilyScout Desktop (резервный сервис)"
            )
            ProtonKeyFetchResult.Success(
                confText = conf,
                serverName = srv.name,
                country = srv.country,
                expiresAtEpochSec = exp,
                source = "Резервный сервис Proton"
            )
        } catch (e: Exception) {
            val needTunnel = directErr.orEmpty().contains("сеть", ignoreCase = true) ||
                directErr.orEmpty().contains("timeout", ignoreCase = true) ||
                e.message.orEmpty().contains("timed out", ignoreCase = true)
            ProtonKeyFetchResult.Failure(
                reason = buildString {
                    append("Не удалось получить ключ Proton без аккаунта")
                    if (!directErr.isNullOrBlank()) append(" ($directErr)")
                    if (!e.message.isNullOrBlank()) append(" · резерв: ${e.message}")
                    if (needTunnel) append(". Сначала включите WARP-туннель и повторите.")
                },
                needTunnelHint = needTunnel
            )
        }
    }

    /** Вход в личный аккаунт ProtonVPN (SRP) и автоматический выпуск WireGuard-конфига. */
    fun loginAndFetch(
        username: String,
        password: String,
        pendingTwoFactorSession: ProtonApi.Session? = null,
        twoFactorCode: String? = null,
        preferCountry: String = "NL",
        log: (String) -> Unit = {}
    ): ProtonKeyFetchResult {
        val api = newApi(log)
        val keys = ProtonKeys.generate()
        return try {
            val session = if (pendingTwoFactorSession != null && !twoFactorCode.isNullOrBlank()) {
                log("ProtonVPN: отправляю код 2FA…")
                api.submitTwoFactor(pendingTwoFactorSession, twoFactorCode.trim())
            } else {
                log("ProtonVPN: вход в аккаунт ${username.trim()} (SRP)…")
                val s = api.login(username.trim(), password.toByteArray(Charsets.UTF_8))
                if (s.needsTwoFactor) {
                    return ProtonKeyFetchResult.NeedsTwoFactor(s)
                }
                s
            }
            val servers = runCatching { api.freeServers(session) }.getOrDefault(emptyList())
            val cert = api.registerKey(session, keys, "WilyScout-PC")
            runCatching { api.logout(session) }
            val srv = pickBestServer(servers, preferCountry)
            val conf = ProtonFree.confFor(
                privateKey = Crypto.base64(keys.wgPrivate),
                server = srv,
                note = "Выдано через аккаунт ProtonVPN в WilyScout Desktop"
            )
            ProtonKeyFetchResult.Success(
                confText = conf,
                serverName = srv.name,
                country = srv.country,
                expiresAtEpochSec = cert.expiresAt.takeIf { it > 0L },
                source = "Аккаунт ProtonVPN"
            )
        } catch (e: ProtonException) {
            ProtonKeyFetchResult.Failure(
                reason = e.message ?: "Ошибка ProtonVPN (${e.reason})",
                needTunnelHint = e.reason == ProtonException.Reason.NETWORK
            )
        } catch (e: Exception) {
            ProtonKeyFetchResult.Failure(
                reason = "Ошибка связи с ProtonVPN: ${e.message ?: e.javaClass.simpleName}",
                needTunnelHint = true
            )
        }
    }
}
