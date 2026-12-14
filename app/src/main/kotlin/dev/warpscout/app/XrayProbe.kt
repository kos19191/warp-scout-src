package dev.warpscout.app

import dev.warpscout.core.proxy.LocalSocks
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/** Probe only: raw Xray diagnostics remain private and are reduced to fixed, non-secret messages. */
object XrayProbe {
    data class Result(val ok: Boolean, val message: String)
    private data class Target(val host: String, val address: ByteArray, val path: String)
    private val targets = listOf(
        Target("one.one.one.one", byteArrayOf(1, 1, 1, 1), "/cdn-cgi/trace"),
        Target("dns.google", byteArrayOf(8, 8, 8, 8), "/resolve?name=example.com&type=A"),
    )

    /** Caller must ensure there is no active VPN. Automatic search uses the short mode. */
    fun run(link: String, cacheDir: File, detailed: Boolean = true): Result {
        var session: XrayRuntime.Session? = null
        var diagnostic: File? = null
        var outcome = Result(false, "Не удалось подготовить проверку")
        var reachability = ""
        try {
            val outbound = XrayLinks.outbound(link)
            if (detailed) {
                // A TCP handshake proves only that the port answers; it is not a proxy test.
                val settings = outbound.optJSONObject("settings")
                val host = settings?.optString("address").orEmpty()
                val port = settings?.optInt("port") ?: 0
                reachability = if (host.isBlank() || port !in 1..65535) {
                    "Сервер: адрес недоступен для отдельной проверки. "
                } else try {
                    Socket().use { it.connect(InetSocketAddress(host, port), 4000) }
                    "Сервер: TCP-порт ответил (REALITY этим не проверяется). "
                } catch (_: Exception) {
                    "Сервер: прямое TCP-соединение не установлено; это не определяет причину. "
                }
                // Xray can include server addresses in its own log. Keep it app-private, never
                // export it, delete on completion, and clean up leftovers from interrupted probes.
                val staleBefore = System.currentTimeMillis() - 24 * 60 * 60 * 1000L
                cacheDir.listFiles()?.filter {
                    it.name.startsWith("xray-probe-") && it.name.endsWith(".log") && it.lastModified() < staleBefore
                }?.forEach { runCatching { it.delete() } }
                diagnostic = File.createTempFile("xray-probe-", ".log", cacheDir)
            }
            session = XrayRuntime.start(mapOf("probe" to link), diagnostic?.absolutePath) { true }
            val endpoint = session.endpoints.getValue("probe")
            val reports = ArrayList<String>()
            var success = false
            val chosen = if (detailed) targets else targets.take(1)
            for (target in chosen) {
                val result = request(endpoint, target)
                reports += "${target.host}: ${result.message}"
                if (result.ok) success = true
            }
            outcome = Result(success, reachability + reports.joinToString("; "))
        } catch (error: Exception) {
            outcome = Result(false, reachability + "Подготовка Xray: ${errorKind(error)}")
        } finally {
            session?.let { runCatching { XrayRuntime.stop(it) } }
        }
        val nativeHint = diagnostic?.let { file ->
            try { classifyNative(file) } finally { runCatching { file.delete() } }
        }.orEmpty()
        return if (nativeHint.isBlank()) outcome else outcome.copy(message = outcome.message + " " + nativeHint)
    }

    private fun request(endpoint: XrayRuntime.Endpoint, target: Target): Result {
        var stage = "локальный SOCKS"
        try {
            val socket = LocalSocks.connect(endpoint.port, endpoint.username, endpoint.password,
                target.address, 443, 8000)
            socket.use { raw ->
                raw.soTimeout = 8000
                stage = "TLS сайта через Xray"
                val tls = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                    .createSocket(raw, target.host, 443, true) as SSLSocket
                tls.use { ssl ->
                    ssl.soTimeout = 8000
                    val parameters = ssl.sslParameters
                    parameters.endpointIdentificationAlgorithm = "HTTPS"
                    ssl.sslParameters = parameters
                    ssl.startHandshake()
                    stage = "HTTP-ответ сайта"
                    ssl.outputStream.write("GET ${target.path} HTTP/1.1\r\nHost: ${target.host}\r\nConnection: close\r\n\r\n".toByteArray(Charsets.US_ASCII))
                    ssl.outputStream.flush()
                    val status = ssl.inputStream.bufferedReader(Charsets.US_ASCII).readLine()
                        ?: return Result(false, "$stage — соединение закрыто")
                    if (!status.startsWith("HTTP/1.1 200 ") && !status.startsWith("HTTP/1.0 200 "))
                        return Result(false, "$stage — неуспешный HTTP-ответ")
                    return Result(true, "получен HTTPS-ответ через Xray")
                }
            }
        } catch (error: Exception) {
            // SOCKS may report success before the proxy has connected; TLS failure alone cannot
            // distinguish REALITY handshake failure from target reachability or TLS failure.
            return Result(false, "$stage — ${errorKind(error)}")
        }
    }

    private fun classifyNative(file: File): String {
        val text = runCatching {
            java.io.RandomAccessFile(file, "r").use { input ->
                val size = input.length()
                input.seek((size - 64 * 1024).coerceAtLeast(0))
                val bytes = ByteArray((size - input.filePointer).toInt())
                input.readFully(bytes)
                String(bytes, Charsets.UTF_8)
            }
        }.getOrDefault("").lowercase()
        // Xray logs detailed outbound errors at INFO. Only inspect the error lines and return
        // fixed categories: raw text may contain private endpoints, identifiers or passwords.
        val failures = text.lineSequence().filter {
            "failed to process outbound traffic" in it || "failed to find an available destination" in it ||
                "connection ends" in it || "reality:" in it
        }.joinToString("\n")
        return when {
            "reality: received real certificate" in failures || "reality: processed invalid connection" in failures ->
                "Xray: REALITY не подтвердил подлинность сервера; причина может быть в параметрах, сервере или сети."
            "reality: failed to get fingerprint" in failures || "reality handshake cannot establish" in failures ->
                "Xray: отпечаток TLS несовместим с REALITY."
            "certificate" in failures || "x509:" in failures ->
                "Xray: ошибка проверки сертификата при исходящем соединении."
            "connection refused" in failures -> "Xray: исходящее соединение отклонено."
            "network is unreachable" in failures || "no route to host" in failures ->
                "Xray: нет маршрута до исходящего сервера."
            "i/o timeout" in failures || "deadline exceeded" in failures ->
                "Xray: исходящее соединение не ответило вовремя."
            "connection reset by peer" in failures -> "Xray: исходящее соединение сброшено удалённой стороной."
            "remote error: tls" in failures || "tls: handshake" in failures ->
                "Xray: ошибка TLS при исходящем соединении."
            "failed to find an available destination" in failures || "failed to process outbound traffic" in failures ->
                "Xray: ошибка исходящего соединения; точная причина не определена."
            text.isBlank() -> "Xray: технический журнал пуст, причина не определена."
            else -> "Xray: точный результат рукопожатия REALITY не определён."
        }
    }

    private fun errorKind(error: Exception): String = when (error) {
        is java.net.SocketTimeoutException -> "превышено время ожидания"
        is javax.net.ssl.SSLPeerUnverifiedException -> "не удалось подтвердить сертификат"
        is javax.net.ssl.SSLHandshakeException -> "ошибка TLS или соединение закрыто"
        is java.net.ConnectException -> "соединение не установлено"
        is java.net.SocketException -> "ошибка или сброс соединения"
        is java.io.EOFException -> "соединение закрыто до ответа"
        is javax.net.ssl.SSLException -> "ошибка TLS"
        is java.io.IOException -> "ошибка ввода-вывода"
        else -> "ошибка приложения"
    }
}
