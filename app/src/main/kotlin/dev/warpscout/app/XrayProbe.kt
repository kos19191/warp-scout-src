package dev.warpscout.app

import dev.warpscout.core.proxy.LocalSocks
import java.net.Socket
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/** A single HTTPS request through an isolated Xray session. Never logs credentials or raw errors. */
object XrayProbe {
    data class Result(val ok: Boolean, val message: String)

    fun run(link: String): Result {
        var stage = "подготовка ссылки"
        var session: XrayRuntime.Session? = null
        try {
            XrayLinks.outbound(link)
            stage = "запуск Xray"
            // Only call this probe with all VPNs disconnected. No Android VPN is available here
            // to protect sockets; the activity checks the network before starting and on completion.
            session = XrayRuntime.start(mapOf("probe" to link)) { true }
            val endpoint = session.endpoints.getValue("probe")
            stage = "подключение к локальному входу Xray"
            val socket: Socket = LocalSocks.connect(endpoint.port, endpoint.username, endpoint.password,
                byteArrayOf(1, 1, 1, 1), 443, 8000)
            socket.use { raw ->
                raw.soTimeout = 8000
                stage = "TLS и передача через сервер"
                val tls = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                    .createSocket(raw, "one.one.one.one", 443, true) as SSLSocket
                tls.use { ssl ->
                    ssl.soTimeout = 8000
                    val parameters = ssl.sslParameters
                    parameters.endpointIdentificationAlgorithm = "HTTPS"
                    ssl.sslParameters = parameters
                    ssl.startHandshake()
                    stage = "ответ проверочного сайта"
                    ssl.outputStream.write("GET /cdn-cgi/trace HTTP/1.1\r\nHost: one.one.one.one\r\nConnection: close\r\n\r\n".toByteArray(Charsets.US_ASCII))
                    ssl.outputStream.flush()
                    val reader = ssl.inputStream.bufferedReader(Charsets.US_ASCII)
                    val status = reader.readLine() ?: return Result(false, "Сайт не прислал HTTP-ответ")
                    if (!status.startsWith("HTTP/1.1 200 ") && !status.startsWith("HTTP/1.0 200 "))
                        return Result(false, "Проверочный сайт вернул неуспешный HTTP-ответ")
                    return Result(true, "Получен HTTPS-ответ проверочного сайта через выбранную точку")
                }
            }
        } catch (error: Exception) {
            // Do not expose exception messages: they may contain addresses or credentials.
            val kind = when (error) {
                is java.net.SocketTimeoutException -> "превышено время ожидания"
                is javax.net.ssl.SSLPeerUnverifiedException -> "не удалось подтвердить сертификат проверочного сайта"
                is javax.net.ssl.SSLHandshakeException -> "ошибка TLS-рукопожатия или соединение закрыто"
                is java.net.ConnectException -> "не удалось установить соединение"
                is java.net.SocketException -> "ошибка или сброс соединения"
                is java.io.EOFException -> "соединение закрылось до ответа"
                is javax.net.ssl.SSLException -> "ошибка TLS"
                is java.io.IOException -> "ошибка ввода-вывода"
                else -> "ошибка приложения"
            }
            return Result(false, "Этап: $stage — $kind. Причина может быть в сети, сервере или приложении")
        } finally {
            session?.let { runCatching { XrayRuntime.stop(it) } }
        }
    }
}
