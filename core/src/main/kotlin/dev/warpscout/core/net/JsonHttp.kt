package dev.warpscout.core.net

/**
 * Небольшой HTTP-клиент для JSON-API (POST/PATCH) на `java.net.HttpURLConnection`.
 *
 * Зачем отдельно от [HttpClient]: тот умеет только GET с телом в память и не отправляет
 * JSON — а регистрация устройства Cloudflare (WARP/MASQUE) требует POST/PATCH с телом и
 * Bearer-токеном. Своих зависимостей нет: OkHttp в десктопной сборке не используется,
 * тянуть его ради двух запросов нельзя.
 */
class JsonHttp(
    private val timeoutMs: Int = 20_000,
    private val userAgent: String = "WARP for Windows",
    private val extraHeaders: Map<String, String> = emptyMap()
) {

    data class Reply(val status: Int, val body: String) {
        val ok: Boolean get() = status in 200..299
    }

    fun request(method: String, url: String, jsonBody: String?, bearer: String? = null): Reply {
        val conn = (java.net.URI(url).toURL().openConnection() as java.net.HttpURLConnection).apply {
            requestMethod = method
            connectTimeout = timeoutMs
            readTimeout = timeoutMs
            instanceFollowRedirects = false
            setRequestProperty("User-Agent", userAgent)
            setRequestProperty("Accept", "application/json")
            for ((k, v) in extraHeaders) setRequestProperty(k, v)
            if (!bearer.isNullOrBlank()) setRequestProperty("Authorization", "Bearer $bearer")
            if (jsonBody != null) {
                doOutput = true
                setRequestProperty("Content-Type", "application/json; charset=utf-8")
                val bytes = jsonBody.toByteArray(Charsets.UTF_8)
                setFixedLengthStreamingMode(bytes.size)
                outputStream.use { it.write(bytes) }
            }
        }
        try {
            val status = conn.responseCode
            val stream = runCatching { conn.inputStream }.getOrElse { conn.errorStream }
            val body = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
            return Reply(status, body)
        } finally {
            runCatching { conn.disconnect() }
        }
    }

    fun post(url: String, jsonBody: String, bearer: String? = null): Reply = request("POST", url, jsonBody, bearer)

    fun patch(url: String, jsonBody: String, bearer: String? = null): Reply = request("PATCH", url, jsonBody, bearer)
}
