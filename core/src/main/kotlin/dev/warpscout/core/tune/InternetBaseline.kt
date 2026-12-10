package dev.warpscout.core.tune

import dev.warpscout.core.model.Endpoint
import dev.warpscout.core.net.NetSettings
import java.net.InetSocketAddress
import java.net.SocketTimeoutException
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Независимая HTTPS-проверка обычного доступа в интернет до анализа доступности VPN.
 * Каждый этап фиксируется отдельно: DNS, TCP, TLS с системной проверкой сертификата и HTTP-статус.
 * Успех/отказ отдельного сайта не считается диагнозом сети или блокировки.
 */
object InternetBaseline {
    private const val TIMEOUT_MS = 2500
    private val targets = listOf(
        Target("cloudflare.com", "/cdn-cgi/trace"),
        Target("www.google.com", "/generate_204"),
        Target("www.microsoft.com", "/"),
    )

    data class Result(
        val host: String,
        val stage: String,
        val dnsMs: Long? = null,
        val tcpMs: Long? = null,
        val tlsMs: Long? = null,
        val httpStatus: Int? = null,
        val detail: String = "",
    ) {
        fun line(): String = buildString {
            append("HTTPS baseline $host: ")
            append("DNS ").append(dnsMs?.let { "${it}ms" } ?: "ошибка")
            append(" · TCP ").append(tcpMs?.let { "${it}ms" } ?: if (stage == "TCP") "ошибка" else "—")
            append(" · TLS ").append(tlsMs?.let { "${it}ms" } ?: if (stage == "TLS") "ошибка" else "—")
            append(" · HTTP ").append(httpStatus?.toString() ?: if (stage == "HTTP") "ошибка" else "—")
            if (detail.isNotBlank()) append(" · ").append(detail)
        }
    }

    private data class Target(val host: String, val path: String)

    /** Последовательные пробы с проверкой отмены между endpoints; результаты только диагностические. */
    fun run(settings: NetSettings, isCancelled: () -> Boolean = { false }): List<Result> =
        targets.mapNotNull { target -> if (isCancelled()) null else probe(target, settings) }

    private fun probe(target: Target, settings: NetSettings): Result {
        val started = System.nanoTime()
        val addresses = try {
            java.net.InetAddress.getAllByName(target.host)
        } catch (t: Exception) {
            return Result(target.host, "DNS", detail = safeError(t))
        }
        val dnsMs = elapsedMs(started)
        if (addresses.isEmpty()) return Result(target.host, "DNS", dnsMs, detail = "нет адресов")

        val socket = try {
            settings.tcpFactory.create(Endpoint(target.host, 443)).apply {
                soTimeout = TIMEOUT_MS
                tcpNoDelay = true
            }
        } catch (t: Exception) {
            return Result(target.host, "TCP", dnsMs, detail = safeError(t))
        }

        var tcpMs: Long? = null
        var tlsMs: Long? = null
        var httpStatus: Int? = null
        var stage = "TCP"
        try {
            val tcpStarted = System.nanoTime()
            // Предпочитаем IPv4, чтобы некорректный IPv6-маршрут телефона не маскировал
            // доступность того же endpoint по IPv4.
            val address = addresses.firstOrNull { it.address.size == 4 } ?: addresses.first()
            socket.connect(InetSocketAddress(address, 443), TIMEOUT_MS)
            tcpMs = elapsedMs(tcpStarted)

            stage = "TLS"
            val tlsStarted = System.nanoTime()
            val ssl = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                .createSocket(socket, target.host, 443, true) as SSLSocket
            ssl.soTimeout = TIMEOUT_MS
            ssl.sslParameters = ssl.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
            ssl.startHandshake()
            tlsMs = elapsedMs(tlsStarted)

            stage = "HTTP"
            val writer = ssl.outputStream.bufferedWriter(Charsets.US_ASCII)
            writer.write("GET ${target.path} HTTP/1.1\r\nHost: ${target.host}\r\nUser-Agent: WilyScout-Diagnostic\r\nConnection: close\r\n\r\n")
            writer.flush()
            val firstLine = ssl.inputStream.bufferedReader(Charsets.US_ASCII).readLine()
                ?: throw java.io.EOFException("пустой HTTP-ответ")
            val match = Regex("^HTTP/\\d(?:\\.\\d)?\\s+(\\d{3})(?:\\s|$)").find(firstLine)
                ?: throw java.io.IOException("не распознан статус HTTP")
            httpStatus = match.groupValues[1].toInt()
            return Result(target.host, "OK", dnsMs, tcpMs, tlsMs, httpStatus,
                if (httpStatus in 200..399) "ответ получен" else "сервер вернул HTTP $httpStatus")
        } catch (t: Exception) {
            return Result(target.host, stage, dnsMs, tcpMs, tlsMs, httpStatus, safeError(t))
        } finally {
            runCatching { socket.close() }
        }
    }

    private fun elapsedMs(started: Long): Long = ((System.nanoTime() - started) / 1_000_000).coerceAtLeast(0)

    private fun safeError(t: Throwable): String = when (t) {
        is SocketTimeoutException -> "таймаут"
        else -> (t.message ?: t.javaClass.simpleName).replace(Regex("[\\r\\n]+"), " ").take(100)
    }
}
