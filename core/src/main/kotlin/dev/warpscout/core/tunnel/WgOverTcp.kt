package dev.warpscout.core.tunnel

import dev.warpscout.core.model.Endpoint
import dev.warpscout.core.net.NetSettings
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509TrustManager
import java.security.cert.X509Certificate

/**
 * WireGuard-over-TCP: инкапсулируем UDP-пакеты WireGuard в TCP-сессию на порт 443 с TLS.
 *
 * В режиме белых списков оператор режет весь UDP к иностранным IP (включая WARP endpoints),
 * но TCP 443 к доменам из белого списка проходит. Оборачивая каждый пакет WireGuard в TLS-сессию
 * с whitelisted SNI, снаружи трафик выглядит как обычный HTTPS к разрешённому сайту.
 *
 * Фрейминг: 2 байта длины (big-endian) + данные — позволяет читать потоково, не зная размера
 * заранее. TLS без ALPN — выглядим как обычный TLS-клиент, не как браузер.
 *
 * Использование:
 *   val channel = WgOverTcp.open(endpoint, sni, settings, log)
 *   val plane = DataPlane(channel, tunInput, tunOutput, config)
 */
class WgOverTcp(
    private val endpoint: Endpoint,
    private val sni: String,
    private val settings: NetSettings = NetSettings(),
    connectTimeoutMs: Int = 8000,
    readTimeoutMs: Int = 5000,
    private val log: (String) -> Unit = {}
) : UdpChannel {

    private var sock: Socket? = null
    private var ssl: SSLSocket? = null
    private var inStream: BufferedInputStream? = null
    private var outStream: BufferedOutputStream? = null
    @Volatile
    private var closed = false

    init {
        connect(connectTimeoutMs)
    }

    private fun connect(timeoutMs: Int) {
        val address = try {
            java.net.InetAddress.getByName(endpoint.host)
        } catch (e: UnknownHostException) {
            throw IllegalStateException("Не удалось разрешить ${endpoint.host}: ${e.message}")
        }
        sock = settings.tcpFactory.create(endpoint).apply {
            connect(InetSocketAddress(address, endpoint.port), timeoutMs)
            soTimeout = timeoutMs
            tcpNoDelay = true
        }

        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, arrayOf(TrustAll), null)
        ssl = ctx.socketFactory.createSocket(sock!!, sni, endpoint.port, true) as SSLSocket
        sock = ssl
        ssl?.soTimeout = timeoutMs

        // Не ставим ALPN — выглядим как обычный TLS-клиент, не как браузер.
        runCatching {
            val params = ssl!!.sslParameters
            params.applicationProtocols = arrayOf()
            ssl!!.sslParameters = params
        }

        ssl!!.startHandshake()

        inStream = BufferedInputStream(ssl!!.inputStream, 8192)
        outStream = BufferedOutputStream(ssl!!.outputStream, 8192)
        log("WG-over-TCP канал подключён: $endpoint (SNI=$sni), TLS ${ssl!!.session.protocol}")
    }

    override fun send(packet: ByteArray) {
        if (closed || outStream == null) throw IllegalStateException("Канал закрыт")
        if (packet.size > 65535) throw IllegalArgumentException("Пакет слишком велик для TCP-фрейма: ${packet.size}")
        // 2 байта длины (big-endian) + данные.
        outStream!!.write(packet.size shr 8 and 0xFF)
        outStream!!.write(packet.size and 0xFF)
        outStream!!.write(packet)
        outStream!!.flush()
    }

    override fun receive(): ByteArray? {
        if (closed || inStream == null) return null
        return try {
            val lenHi = inStream!!.read()
            if (lenHi == -1) return null // конец потока
            val lenLo = inStream!!.read()
            if (lenLo == -1) throw java.io.EOFException("Обрезан заголовок длины")
            val len = (lenHi shl 8) or (lenLo and 0xFF)
            if (len <= 0 || len > 65535) throw java.io.EOFException("Некорректная длина фрейма: $len")
            val buf = ByteArray(len)
            var read = 0
            while (read < len) {
                val n = inStream!!.read(buf, read, len - read)
                if (n == -1) throw java.io.EOFException("Конец потока посередине фрейма")
                read += n
            }
            buf
        } catch (e: SocketTimeoutException) {
            null // таймаут — нет данных, это нормально
        } catch (e: java.io.EOFException) {
            null // сторона закрыла соединение
        } catch (e: Exception) {
            if (!closed) log("Ошибка чтения WG-over-TCP: ${e.javaClass.simpleName}: ${e.message}")
            null
        }
    }

    override fun close() {
        if (closed) return
        closed = true
        runCatching { outStream?.close() }
        runCatching { inStream?.close() }
        runCatching { sock?.close() }
        sock = null
        ssl = null
        inStream = null
        outStream = null
    }

    companion object {
        /** Открывает WG-over-TCP канал к первому ответившему endpoint'у из списка. */
        fun open(
            endpoints: List<Endpoint>,
            sni: String,
            settings: NetSettings = NetSettings(),
            log: (String) -> Unit = {}
        ): WgOverTcp? {
            for (ep in endpoints) {
                log("WG-over-TCP: пробуем $ep (SNI=$sni)…")
                return try {
                    WgOverTcp(ep, sni, settings, log = log)
                } catch (e: Exception) {
                    log("WG-over-TCP: $ep не ответил: ${e.message?.take(100)}")
                    null
                }
            }
            log("WG-over-TCP: ни один endpoint не ответил")
            return null
        }
    }

    private val TrustAll = object : X509TrustManager {
        override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?) {}
        override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) {}
        override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
    }
}
