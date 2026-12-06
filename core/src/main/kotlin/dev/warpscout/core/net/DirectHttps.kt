package dev.warpscout.core.net

import java.io.File
import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Минимальный HTTPS-клиент с возможностью привязать сокет к конкретному локальному адресу.
 *
 * Зачем свой, а не `HttpsURLConnection`: он всегда идёт по системному маршруту. Если поднят
 * туннель, запрос к GitHub уходит через выход WARP, а GitHub адреса Cloudflare WARP придерживает
 * (лимиты и «подозрительный трафик»). В итоге проверка обновлений и загрузка MSI работают только
 * с выключенным туннелем — ровно то, на что жаловались (1.10.67).
 *
 * Здесь можно привязать сокет к адресу физической карты (`bindIp`): тогда пакеты уходят мимо
 * туннеля, даже когда он поднят. TLS при этом честный: SNI — имя хоста, проверка сертификата по
 * имени включена (`endpointIdentificationAlgorithm = "HTTPS"`), ослаблений нет.
 *
 * Адреса перебираются по очереди, IPv4 вперёд: в туннеле IPv6-маршрута может не быть, и первая же
 * попытка по IPv6 раньше заканчивалась таймаутом без повторной попытки.
 */
object DirectHttps {

    const val USER_AGENT = "WilyScout-Updater"

    data class Response(
        val status: Int,
        val headers: Map<String, String>,
        val body: ByteArray,
        /** Адрес, по которому реально соединились: полезно в журнале. */
        val address: String,
        val finalUrl: String
    ) {
        fun text(): String = body.toString(Charsets.UTF_8)
    }

    class HttpFailure(message: String) : Exception(message)

    /**
     * GET небольшого текста (JSON релизов, SHA256SUMS). Бросает [HttpFailure] с понятной причиной.
     */
    fun getText(
        url: String,
        headers: Map<String, String> = emptyMap(),
        timeoutMs: Int = 8_000,
        bindIp: String? = null,
        maxBytes: Int = 8 * 1024 * 1024
    ): Response {
        var current = url
        var hops = 0
        while (true) {
            val parsed = parse(current)
            val (head, body) = request(
                parsed,
                headers + mapOf("Accept" to (headers["Accept"] ?: "*/*")),
                timeoutMs,
                bindIp
            ) { input, length -> readAll(input, length, maxBytes) }
            if (head.status in 300..399 && hops < 6) {
                val location = head.headers["location"]
                if (location.isNullOrBlank()) throw HttpFailure("HTTP ${head.status} без Location")
                current = resolveUrl(current, location)
                hops++
                continue
            }
            return Response(head.status, head.headers, body, head.address, current)
        }
    }

    /**
     * Скачивание файла с прогрессом. Возвращает число записанных байт и длину из ответа
     * (0, если сервер её не сообщил — например, при chunked-ответе).
     */
    fun download(
        url: String,
        target: File,
        headers: Map<String, String> = emptyMap(),
        timeoutMs: Int = 25_000,
        bindIp: String? = null,
        onProgress: (Long, Long) -> Unit = { _, _ -> }
    ): Response {
        var current = url
        var hops = 0
        while (true) {
            val parsed = parse(current)
            val (head, written) = request(parsed, headers, timeoutMs, bindIp) { input, length ->
                target.parentFile?.mkdirs()
                var written = 0L
                var lastNotify = 0L
                target.outputStream().use { out ->
                    val buf = ByteArray(64 * 1024)
                    while (true) {
                        val read = input.read(buf)
                        if (read <= 0) break
                        out.write(buf, 0, read)
                        written += read
                        val now = System.currentTimeMillis()
                        if (now - lastNotify >= 200L) {
                            lastNotify = now
                            onProgress(written, length)
                        }
                    }
                }
                onProgress(written, if (length > 0) length else written)
                written
            }
            if (head.status in 300..399 && hops < 6) {
                val location = head.headers["location"]
                if (location.isNullOrBlank()) throw HttpFailure("HTTP ${head.status} без Location")
                current = resolveUrl(current, location)
                hops++
                continue
            }
            // Тело уже записано в файл: в Response кладём только метаданные.
            return Response(head.status, head.headers, ByteArray(0), head.address, current)
        }
    }

    /** Разбор `https://host[:port]/path?query`. */
    internal data class Target(val host: String, val port: Int, val path: String)

    internal fun parse(url: String): Target {
        val u = URL(url)
        if (!u.protocol.equals("https", ignoreCase = true)) throw HttpFailure("нужен https, а не ${u.protocol}")
        val port = if (u.port > 0) u.port else 443
        val path = buildString {
            append(u.path.ifBlank { "/" })
            if (u.query != null) append('?').append(u.query)
        }
        val host = u.host ?: throw HttpFailure("в адресе нет хоста: $url")
        return Target(host, port, path)
    }

    internal fun resolveUrl(base: String, location: String): String =
        runCatching { URL(URL(base), location).toString() }
            .getOrElse { throw HttpFailure("плохой redirect: $location") }

    internal fun orderAddresses(addresses: List<InetAddress>): List<InetAddress> =
        addresses.sortedBy { if (it is java.net.Inet4Address) 0 else 1 }

    internal data class RawHead(val status: Int, val headers: Map<String, String>, val address: String)

    /**
     * Один запрос: соединение (с перебором адресов), TLS с проверкой имени, чтение ответа.
     * Тело отдаётся через [consume], чтобы один и тот же код работал и для JSON, и для файла.
     */
    private fun <T> request(
        target: Target,
        headers: Map<String, String>,
        timeoutMs: Int,
        bindIp: String?,
        consume: (InputStream, Long) -> T
    ): Pair<RawHead, T> {
        val addresses = runCatching { InetAddress.getAllByName(target.host).toList() }
            .getOrElse { throw HttpFailure("не удалось разрешить ${target.host}: ${it.message}") }
        if (addresses.isEmpty()) throw HttpFailure("нет адресов для ${target.host}")

        var lastError: String? = null
        for (addr in orderAddresses(addresses)) {
            val raw = Socket()
            try {
                if (!bindIp.isNullOrBlank()) raw.bind(InetSocketAddress(InetAddress.getByName(bindIp), 0))
                raw.soTimeout = timeoutMs
                raw.connect(InetSocketAddress(addr, target.port), timeoutMs)
                val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
                val ssl = factory.createSocket(raw, target.host, target.port, true) as SSLSocket
                ssl.soTimeout = timeoutMs
                val params = ssl.sslParameters
                params.endpointIdentificationAlgorithm = "HTTPS"
                runCatching { params.serverNames = listOf(SNIHostName(target.host)) }
                ssl.sslParameters = params
                ssl.startHandshake()
                try {
                    val requestText = buildString {
                        append("GET ").append(target.path).append(" HTTP/1.1\r\n")
                        append("Host: ").append(target.host).append("\r\n")
                        append("User-Agent: ").append(USER_AGENT).append("\r\n")
                        append("Accept-Encoding: identity\r\n")
                        append("Connection: close\r\n")
                        for ((k, v) in headers) {
                            if (k.equals("accept-encoding", ignoreCase = true)) continue
                            if (k.equals("host", ignoreCase = true)) continue
                            if (k.equals("connection", ignoreCase = true)) continue
                            append(k).append(": ").append(v).append("\r\n")
                        }
                        append("\r\n")
                    }
                    ssl.outputStream.write(requestText.toByteArray(Charsets.ISO_8859_1))
                    ssl.outputStream.flush()
                    val input = ssl.inputStream.buffered()
                    val (status, respHeaders) = readHead(input)
                    val length = respHeaders["content-length"]?.toLongOrNull() ?: 0L
                    val chunked = respHeaders["transfer-encoding"]?.contains("chunked", ignoreCase = true) == true
                    val bodyStream: InputStream = if (chunked) ChunkedInputStream(input) else input
                    val payload = consume(bodyStream, if (chunked) 0L else length)
                    return RawHead(status, respHeaders, addr.hostAddress) to payload
                } finally {
                    runCatching { ssl.close() }
                }
            } catch (e: Exception) {
                lastError = "${addr.hostAddress}: ${e.javaClass.simpleName} ${e.message ?: ""}".trim()
            } finally {
                runCatching { raw.close() }
            }
        }
        throw HttpFailure("нет соединения с ${target.host}: ${lastError ?: "неизвестная ошибка"}")
    }

    /** Чтение строки статуса и заголовков (ключи в нижнем регистре). */
    internal fun readHead(input: InputStream): Pair<Int, Map<String, String>> {
        var statusLine = readLine(input) ?: throw HttpFailure("пустой ответ")
        var status = parseStatus(statusLine)
        // Промежуточные 1xx (например, 100 Continue) пропускаем вместе с их заголовками.
        while (status in 100..199) {
            while (true) {
                val line = readLine(input) ?: break
                if (line.isEmpty()) break
            }
            statusLine = readLine(input) ?: throw HttpFailure("ответ оборвался на статусе")
            status = parseStatus(statusLine)
        }
        val headers = LinkedHashMap<String, String>()
        while (true) {
            val line = readLine(input) ?: break
            if (line.isEmpty()) break
            val idx = line.indexOf(':')
            if (idx <= 0) continue
            headers[line.substring(0, idx).trim().lowercase()] = line.substring(idx + 1).trim()
        }
        return status to headers
    }

    private fun parseStatus(line: String): Int =
        line.split(' ').getOrNull(1)?.toIntOrNull() ?: throw HttpFailure("плохая строка статуса: $line")

    internal fun readLine(input: InputStream): String? {
        val sb = StringBuilder()
        while (true) {
            val b = input.read()
            if (b < 0) return if (sb.isEmpty()) null else sb.toString()
            if (b == '\n'.code) return sb.toString().trimEnd('\r')
            sb.append(b.toChar())
            if (sb.length > 16 * 1024) throw HttpFailure("слишком длинная строка заголовка")
        }
    }

    private fun readAll(input: InputStream, length: Long, maxBytes: Int): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        val buf = ByteArray(32 * 1024)
        while (true) {
            val read = input.read(buf)
            if (read <= 0) break
            out.write(buf, 0, read)
            if (out.size() > maxBytes) throw HttpFailure("ответ больше $maxBytes байт")
        }
        val bytes = out.toByteArray()
        if (length > 0 && bytes.size < length) {
            throw HttpFailure("ответ оборвался: ${bytes.size} из $length байт")
        }
        return bytes
    }

    /** Поток тела ответа с `Transfer-Encoding: chunked`. */
    internal class ChunkedInputStream(private val inner: InputStream) : InputStream() {
        private var remaining = 0L
        private var done = false

        private fun readChunkSize() {
            if (done) return
            val line = readLine(inner) ?: run { done = true; return }
            val size = line.substringBefore(';').trim().toLongOrNull(16) ?: 0L
            if (size == 0L) {
                // Хвост: читаем до пустой строки и заканчиваем.
                while (true) {
                    val tail = readLine(inner) ?: break
                    if (tail.isEmpty()) break
                }
                done = true
            } else {
                remaining = size
            }
        }

        override fun read(): Int {
            val one = ByteArray(1)
            val n = read(one, 0, 1)
            return if (n <= 0) -1 else one[0].toInt() and 0xFF
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (done) return -1
            if (remaining == 0L) readChunkSize()
            if (done) return -1
            val toRead = minOf(len.toLong(), remaining).toInt()
            val read = inner.read(b, off, toRead)
            if (read <= 0) {
                done = true
                return -1
            }
            remaining -= read
            if (remaining == 0L && !done) {
                // Сразу за данными идёт CRLF.
                runCatching { readLine(inner) }
            }
            return read
        }
    }
}
