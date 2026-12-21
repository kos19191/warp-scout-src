package dev.warpscout.core.opera

import dev.warpscout.core.dpi.DpiDesync
import dev.warpscout.core.dpi.DpiProbe
import dev.warpscout.core.dpi.DpiTrick
import dev.warpscout.core.dpi.FakeSender
import dev.warpscout.core.dpi.TrickSender
import dev.warpscout.core.json.JsonVal
import dev.warpscout.core.json.parseJson
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketAddress
import java.net.SocketTimeoutException
import java.net.URLEncoder
import java.nio.channels.SocketChannel
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509ExtendedTrustManager
import javax.net.ssl.X509TrustManager
import javax.security.auth.x500.X500Principal

/**
 * Connected TCP socket returned by an [OperaDialer], with an optional [onClose] hook
 * (used to unpin a WARP-routed socket from `TunDispatcher` once closed).
 */
class OperaDialedSocket(
    val socket: Socket,
    private val onClose: () -> Unit = {},
) : Closeable {
    private val closed = AtomicBoolean(false)

    override fun close() {
        try {
            socket.close()
        } finally {
            release()
        }
    }

    /** Run cleanup hook without touching [socket] (idempotent). */
    fun release() {
        if (closed.compareAndSet(false, true)) {
            runCatching { onClose() }
        }
    }
}

/**
 * Opens an outbound TCP connection to the Opera API or an Opera proxy endpoint.
 * Implemented on top of WARP (via `pinAddr(..., lane = 0)`) by default, or directly via
 * `VpnService.protect()` when the user disables «through WARP».
 */
fun interface OperaDialer {
    @Throws(IOException::class)
    fun connect(host: String, port: Int, timeoutMs: Int): OperaDialedSocket

    companion object {
        val DIRECT: OperaDialer = OperaDialer { host, port, timeoutMs ->
            val s = Socket()
            s.tcpNoDelay = true
            try {
                s.connect(InetSocketAddress(host, port), timeoutMs)
                OperaDialedSocket(s)
            } catch (e: IOException) {
                runCatching { s.close() }
                throw e
            }
        }
    }
}

/** Proxy server returned by SurfEasy `discover`. */
data class OperaProxy(
    val host: String,
    val ip: String,
    val port: Int,
    val countryCode: String,
    val country: String = "",
    val allPorts: List<Int> = listOf(port),
) {
    /** Expected TLS certificate hostname (`host` if provided, else `<cc>0.sec-tunnel.com`). */
    val tlsServerName: String
        get() {
            val h = host.trim()
            if (h.isNotEmpty() && OperaTls.isValidHostname(h)) return h
            val cc = countryCode.trim().lowercase(Locale.US).ifEmpty { "eu" }
            return "${cc}0.${OperaApi.PROXY_SUFFIX}"
        }

    fun endpointLabel(): String = "$ip:$port"

    fun withPort(p: Int): OperaProxy = if (p == port) this else copy(port = p)

    fun toJsonObj(): JsonVal.Obj = JsonVal.obj(
        "host" to JsonVal.str(host),
        "ip" to JsonVal.str(ip),
        "port" to JsonVal.num(port),
        "cc" to JsonVal.str(countryCode),
        "country" to JsonVal.str(country),
        "ports" to JsonVal.arr(allPorts.distinct().map { JsonVal.num(it) }),
    )

    companion object {
        fun fromJsonObj(obj: JsonVal.Obj): OperaProxy? {
            val ip = obj.str("ip")?.trim().orEmpty()
            if (ip.isEmpty() || !OperaApi.isSafeHostToken(ip)) return null
            val port = obj.num("port")?.toInt()?.takeIf { it in 1..65535 } ?: 443
            val rawPorts = obj.arr("ports")?.items.orEmpty()
                .mapNotNull { (it as? JsonVal.Num)?.v?.toInt() }
                .filter { it in 1..65535 }
                .distinct()
            val ports = if (port in rawPorts) rawPorts else listOf(port) + rawPorts
            return OperaProxy(
                host = obj.str("host")?.trim().orEmpty(),
                ip = ip,
                port = port,
                countryCode = obj.str("cc")?.trim().orEmpty(),
                country = obj.str("country")?.trim().orEmpty(),
                allPorts = ports.ifEmpty { listOf(port) },
            )
        }
    }
}

/**
 * Active anonymous Opera VPN session (registration + device credentials + discovered proxies).
 * [toString] redacts all credentials so secrets cannot leak into logs.
 */
data class OperaSession(
    val region: String,
    val email: String,
    val subscriberPassword: String,
    val deviceHash: String,
    val assignedDeviceId: String,
    val login: String,
    val password: String,
    val proxies: List<OperaProxy>,
    val refreshedAtMs: Long,
) {
    fun basicAuthHeader(): String {
        val raw = "$login:$password".toByteArray(Charsets.UTF_8)
        return "Basic " + Base64.getEncoder().encodeToString(raw)
    }

    /** Non-secret country claim from a JWT [password] payload (e.g. `"ru"`, `"us"`), or `""`. */
    fun passwordCountryHint(): String {
        val parts = password.split('.')
        if (parts.size != 3 || parts[1].isEmpty() || parts[1].length > 4096) return ""
        return runCatching {
            val json = String(Base64.getUrlDecoder().decode(parts[1]), Charsets.UTF_8)
            val obj = parseJson(json) as? JsonVal.Obj ?: return@runCatching ""
            val raw = obj.str("country") ?: obj.str("c") ?: return@runCatching ""
            raw.trim().lowercase(Locale.US).filter { it in 'a'..'z' }.take(8)
        }.getOrDefault("")
    }

    fun toJsonObj(): JsonVal.Obj = JsonVal.obj(
        "region" to JsonVal.str(region),
        "email" to JsonVal.str(email),
        "subscriberPassword" to JsonVal.str(subscriberPassword),
        "deviceHash" to JsonVal.str(deviceHash),
        "assignedDeviceId" to JsonVal.str(assignedDeviceId),
        "login" to JsonVal.str(login),
        "password" to JsonVal.str(password),
        "refreshedAtMs" to JsonVal.str(refreshedAtMs.toString()),
        "proxies" to JsonVal.arr(proxies.map { it.toJsonObj() }),
    )

    override fun toString(): String =
        "OperaSession(region=$region, proxies=${proxies.size}, refreshedAtMs=$refreshedAtMs)"

    companion object {
        fun fromJsonObj(obj: JsonVal.Obj): OperaSession? {
            val email = obj.str("email").orEmpty()
            val subPass = obj.str("subscriberPassword").orEmpty()
            val devHash = obj.str("deviceHash").orEmpty()
            val devId = obj.str("assignedDeviceId").orEmpty()
            val login = obj.str("login").orEmpty()
            val password = obj.str("password").orEmpty()
            if (email.isEmpty() || login.isEmpty() || password.isEmpty()) return null
            val proxies = obj.arr("proxies")?.items.orEmpty()
                .mapNotNull { (it as? JsonVal.Obj)?.let { p -> OperaProxy.fromJsonObj(p) } }
            val refreshed = obj.str("refreshedAtMs")?.toLongOrNull()
                ?: obj.num("refreshedAtMs")?.toLong()
                ?: 0L
            return OperaSession(
                region = OperaApi.normalizeRegion(obj.str("region")),
                email = email,
                subscriberPassword = subPass,
                deviceHash = devHash,
                assignedDeviceId = devId,
                login = login,
                password = password,
                proxies = proxies,
                refreshedAtMs = refreshed,
            )
        }
    }
}

/**
 * Optional upstream proxy (`socks5://[user:pass@]host:port` or `http://[user:pass@]host:port`)
 * for tunneling Opera API/proxy connections through local ByeDPI (`127.0.0.1:1080`) or a
 * whitelisted relay server when the ISP drops Opera CIDRs at L3.
 * [toString] redacts credentials so secrets cannot leak into logs.
 */
data class OperaUpstreamProxy(
    val scheme: String,
    val host: String,
    val port: Int,
    val user: String = "",
    val pass: String = "",
) {
    fun redactedLabel(): String {
        val h = if (host.contains(':')) "[$host]" else host
        val auth = if (user.isNotEmpty() || pass.isNotEmpty()) "***@" else ""
        return "$scheme://$auth$h:$port"
    }

    override fun toString(): String = redactedLabel()

    @Throws(IOException::class)
    fun handshake(socket: Socket, targetHost: String, targetPort: Int, timeoutMs: Int) {
        if (targetPort !in 1..65535) throw IOException("неверный порт цели: $targetPort")
        socket.soTimeout = timeoutMs
        if (scheme == "http") {
            handshakeHttp(socket, targetHost, targetPort)
        } else {
            handshakeSocks5(socket, targetHost, targetPort)
        }
    }

    private fun handshakeHttp(socket: Socket, targetHost: String, targetPort: Int) {
        val authority = OperaProxyClient.formatAuthority(targetHost, targetPort)
        val req = buildString(256) {
            append("CONNECT ").append(authority).append(" HTTP/1.1\r\n")
            append("Host: ").append(authority).append("\r\n")
            if (user.isNotEmpty() || pass.isNotEmpty()) {
                val b64 = Base64.getEncoder().encodeToString("$user:$pass".toByteArray(Charsets.UTF_8))
                append("Proxy-Authorization: Basic ").append(b64).append("\r\n")
            }
            append("\r\n")
        }
        val out = socket.getOutputStream()
        out.write(req.toByteArray(Charsets.ISO_8859_1))
        out.flush()
        val lines = readHeaderBlock(socket.getInputStream(), 8 * 1024)
        val statusLine = lines.firstOrNull() ?: throw IOException("HTTP-прокси: пустой ответ")
        val code = parseStatusCode(statusLine)
        if (code == 407) throw IOException("HTTP-прокси требует логин/пароль (407)")
        if (code !in 200..299) throw IOException("HTTP-прокси отклонил CONNECT: HTTP $code")
    }

    private fun handshakeSocks5(socket: Socket, targetHost: String, targetPort: Int) {
        val out = socket.getOutputStream()
        val inp = socket.getInputStream()
        val hasAuth = user.isNotEmpty() || pass.isNotEmpty()
        if (hasAuth) {
            out.write(byteArrayOf(0x05, 0x02, 0x00, 0x02))
        } else {
            out.write(byteArrayOf(0x05, 0x01, 0x00))
        }
        out.flush()
        val chosen = readFullyExact(inp, 2)
        if (chosen[0].toInt() != 0x05) throw IOException("SOCKS5: неверный ответ (ver=${chosen[0].toInt() and 0xFF})")
        when (val m = chosen[1].toInt() and 0xFF) {
            0x00 -> Unit
            0x02 -> {
                if (!hasAuth) throw IOException("SOCKS5: требуется логин и пароль")
                val ub = user.toByteArray(Charsets.UTF_8)
                val pb = pass.toByteArray(Charsets.UTF_8)
                if (ub.size > 255 || pb.size > 255) throw IOException("SOCKS5: логин/пароль длиннее 255 байт")
                val auth = ByteArrayOutputStream(3 + ub.size + pb.size)
                auth.write(0x01)
                auth.write(ub.size)
                auth.write(ub)
                auth.write(pb.size)
                auth.write(pb)
                out.write(auth.toByteArray())
                out.flush()
                val ar = readFullyExact(inp, 2)
                if (ar[1].toInt() != 0x00) throw IOException("SOCKS5: неверный логин или пароль")
            }
            0xFF -> throw IOException("SOCKS5: прокси отклонил методы входа (проверьте логин/пароль)")
            else -> throw IOException("SOCKS5: неподдерживаемый метод $m")
        }

        val clean = targetHost.trim().removePrefix("[").removeSuffix("]")
        val req = ByteArrayOutputStream(32)
        req.write(0x05)
        req.write(0x01) // CONNECT
        req.write(0x00)
        val ipv4 = parseIpv4Literal(clean)
        if (ipv4 != null) {
            req.write(0x01)
            req.write(ipv4)
        } else if (clean.contains(':')) {
            val bytes = InetAddress.getByName(clean).address
            if (bytes.size != 16) throw IOException("SOCKS5: неверный IPv6 $clean")
            req.write(0x04)
            req.write(bytes)
        } else {
            val hb = clean.toByteArray(Charsets.US_ASCII)
            if (hb.isEmpty() || hb.size > 255) throw IOException("SOCKS5: неверное имя хоста")
            req.write(0x03)
            req.write(hb.size)
            req.write(hb)
        }
        req.write((targetPort ushr 8) and 0xFF)
        req.write(targetPort and 0xFF)
        out.write(req.toByteArray())
        out.flush()

        val head = readFullyExact(inp, 4)
        if (head[0].toInt() != 0x05) throw IOException("SOCKS5: битый заголовок ответа")
        val rep = head[1].toInt() and 0xFF
        if (rep != 0x00) throw IOException("SOCKS5: CONNECT отклонён (код $rep)")
        val skip = when (head[3].toInt() and 0xFF) {
            0x01 -> 4
            0x04 -> 16
            0x03 -> readFullyExact(inp, 1)[0].toInt() and 0xFF
            else -> throw IOException("SOCKS5: неизвестный ATYP ${head[3].toInt() and 0xFF}")
        }
        readFullyExact(inp, skip + 2)
    }

    companion object {
        private fun readFullyExact(inp: InputStream, n: Int): ByteArray {
            val buf = ByteArray(n)
            var off = 0
            while (off < n) {
                val r = inp.read(buf, off, n - off)
                if (r < 0) throw EOFException("SOCKS5: соединение закрыто")
                off += r
            }
            return buf
        }

        private fun parseIpv4Literal(s: String): ByteArray? {
            val parts = s.split('.')
            if (parts.size != 4) return null
            val out = ByteArray(4)
            for (i in 0..3) {
                val v = parts[i].toIntOrNull() ?: return null
                if (v !in 0..255) return null
                out[i] = v.toByte()
            }
            return out
        }

        private fun decodePct(s: String): String =
            runCatching { java.net.URLDecoder.decode(s.replace("+", "%2B"), "UTF-8") }.getOrDefault(s)

        fun parse(raw: String?): OperaUpstreamProxy? {
            val s = raw?.trim().orEmpty()
            if (s.isEmpty() || s.any { it <= ' ' || it == '\r' || it == '\n' }) return null
            val scheme: String
            var rest: String
            val lower = s.lowercase(Locale.US)
            when {
                lower.startsWith("socks5h://") -> { scheme = "socks5"; rest = s.substring(10) }
                lower.startsWith("socks5://") -> { scheme = "socks5"; rest = s.substring(9) }
                lower.startsWith("http://") -> { scheme = "http"; rest = s.substring(7) }
                "://" in s -> return null
                else -> { scheme = "socks5"; rest = s }
            }
            rest = rest.trimEnd('/')
            if (rest.isEmpty() || '/' in rest) return null
            var user = ""
            var pass = ""
            val at = rest.lastIndexOf('@')
            if (at >= 0) {
                val creds = rest.substring(0, at)
                rest = rest.substring(at + 1)
                val colon = creds.indexOf(':')
                if (colon >= 0) {
                    user = decodePct(creds.substring(0, colon))
                    pass = decodePct(creds.substring(colon + 1))
                } else {
                    user = decodePct(creds)
                }
            }
            val host: String
            val portStr: String
            if (rest.startsWith("[")) {
                val close = rest.indexOf("]:")
                if (close <= 1) return null
                host = rest.substring(1, close)
                portStr = rest.substring(close + 2)
            } else {
                val colon = rest.lastIndexOf(':')
                if (colon <= 0) return null
                host = rest.substring(0, colon)
                portStr = rest.substring(colon + 1)
            }
            val port = portStr.toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
            if (!OperaApi.isSafeHostToken(host) || host.contains('@')) return null
            return OperaUpstreamProxy(scheme, host, port, user, pass)
        }
    }
}

/** Result of an end-to-end HTTP CONNECT probe through an Opera proxy. */
data class OperaProbeResult(
    val proxy: OperaProxy,
    val latencyMs: Int,
    val exitCountry: String,
) {
    fun label(region: String): String {
        val cc = exitCountry.ifBlank { proxy.countryCode }.uppercase(Locale.US)
        return buildString {
            append(region.uppercase(Locale.US))
            if (cc.isNotEmpty() && cc != region.uppercase(Locale.US)) append(" · ").append(cc)
            if (latencyMs >= 0) append(" · ").append(latencyMs).append(" мс")
        }
    }
}

/** Thrown when Opera proxy responds with HTTP 407 Proxy Authentication Required. */
class OperaAuthException(message: String) : IOException(message)

/** Thrown when Opera proxy rejects HTTP CONNECT with a non-200 status code. */
class OperaConnectException(val statusCode: Int, message: String) : IOException(message) {
    /** True when the failure looks like a proxy outage rather than a single blocked target. */
    val isProxyFailure: Boolean get() = statusCode == 407 || statusCode == 500 || statusCode == 502 || statusCode == 503 || statusCode == 504
}

/** Thrown when SurfEasy API returns a non-zero `return_code`. */
class OperaApiException(val code: Long, val apiMessage: String) : IOException("Opera API $code: $apiMessage")

/**
 * Pure-Kotlin strict TLS helpers (no `InsecureSkipVerify`).
 * Validates both the X.509 certificate chain via the supplied [SSLSocketFactory] (system truststore
 * by default) and the peer hostname using HTTPS endpoint identification plus RFC 6125 matching.
 */
object OperaTls {
    private const val BUNDLED_ROOTS_RESOURCE = "dev/warpscout/core/opera/mozilla-roots.pem"
    private val HOST_LABEL = Regex("^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")

    private data class BundledStore(
        val certs: List<X509Certificate>,
        val trustManager: X509TrustManager?,
        val error: String?,
    )

    private val bundledStore: BundledStore by lazy { loadBundledStore() }

    private val cachedDefaultFactory: SSLSocketFactory by lazy {
        val systemTm = loadSystemTrustManager()
        val bundled = bundledStore
        val tm = compositeTrustManager(systemTm, bundled.trustManager, bundled.certs.size, bundled.error)
        SSLContext.getInstance("TLS").apply { init(null, arrayOf<TrustManager>(tm), null) }.socketFactory
    }

    private val cachedBundledOnlyFactory: SSLSocketFactory by lazy {
        val bundled = bundledStore
        val tm = bundled.trustManager
            ?: throw IllegalStateException("не удалось загрузить встроенные корневые CA: ${bundled.error ?: "пусто"}")
        val wrapped = compositeTrustManager(tm, null, bundled.certs.size, bundled.error)
        SSLContext.getInstance("TLS").apply { init(null, arrayOf<TrustManager>(wrapped), null) }.socketFactory
    }

    fun bundledRoots(): List<X509Certificate> = bundledStore.certs

    fun bundledRootCount(): Int = bundledStore.certs.size

    fun defaultSocketFactory(): SSLSocketFactory = cachedDefaultFactory

    fun bundledOnlySocketFactory(): SSLSocketFactory = cachedBundledOnlyFactory

    private fun loadSystemTrustManager(): X509TrustManager {
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        tmf.init(null as KeyStore?)
        return tmf.trustManagers.firstOrNull { it is X509TrustManager } as? X509TrustManager
            ?: throw IllegalStateException("нет системного X509TrustManager")
    }

    private fun loadBundledStore(): BundledStore {
        return try {
            val stream = OperaTls::class.java.getResourceAsStream("/$BUNDLED_ROOTS_RESOURCE")
                ?: OperaTls::class.java.classLoader?.getResourceAsStream(BUNDLED_ROOTS_RESOURCE)
                ?: return BundledStore(emptyList(), null, "ресурс $BUNDLED_ROOTS_RESOURCE не найден")
            val certs = stream.use { inp ->
                CertificateFactory.getInstance("X.509")
                    .generateCertificates(inp)
                    .mapNotNull { it as? X509Certificate }
            }
            if (certs.isEmpty()) {
                return BundledStore(emptyList(), null, "в ресурсе нет сертификатов")
            }
            val ks = KeyStore.getInstance(KeyStore.getDefaultType())
            ks.load(null, null)
            certs.forEachIndexed { i, cert -> ks.setCertificateEntry("mozilla-ca-$i", cert) }
            val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
            tmf.init(ks)
            val tm = tmf.trustManagers.firstOrNull { it is X509TrustManager } as? X509TrustManager
                ?: return BundledStore(certs, null, "нет X509TrustManager для встроенных CA")
            BundledStore(certs, tm, null)
        } catch (e: Exception) {
            BundledStore(emptyList(), null, "${e.javaClass.simpleName}: ${e.message ?: "ошибка"}")
        }
    }

    /**
     * Builds an [X509ExtendedTrustManager] that validates against [primary] first (system store)
     * and, only on [CertificateException], retries against [fallback] (bundled Mozilla NSS roots).
     * Never bypasses certificate validation or hostname checks.
     */
    fun compositeTrustManager(
        primary: X509TrustManager,
        fallback: X509TrustManager?,
        bundledCount: Int = 0,
        bundledError: String? = null,
    ): X509ExtendedTrustManager = object : X509ExtendedTrustManager() {
        override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?) {
            primary.checkClientTrusted(chain, authType)
        }

        override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?, socket: Socket?) {
            if (primary is X509ExtendedTrustManager) primary.checkClientTrusted(chain, authType, socket)
            else primary.checkClientTrusted(chain, authType)
        }

        override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?, engine: SSLEngine?) {
            if (primary is X509ExtendedTrustManager) primary.checkClientTrusted(chain, authType, engine)
            else primary.checkClientTrusted(chain, authType)
        }

        override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) {
            verify(chain) { tm -> tm.checkServerTrusted(chain, authType) }
        }

        override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?, socket: Socket?) {
            verify(chain) { tm ->
                if (tm is X509ExtendedTrustManager) tm.checkServerTrusted(chain, authType, socket)
                else tm.checkServerTrusted(chain, authType)
            }
        }

        override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?, engine: SSLEngine?) {
            verify(chain) { tm ->
                if (tm is X509ExtendedTrustManager) tm.checkServerTrusted(chain, authType, engine)
                else tm.checkServerTrusted(chain, authType)
            }
        }

        private inline fun verify(chain: Array<X509Certificate>?, check: (X509TrustManager) -> Unit) {
            try {
                check(primary)
                return
            } catch (first: CertificateException) {
                if (fallback != null) {
                    try {
                        check(fallback)
                        return
                    } catch (_: CertificateException) {
                        // Fall through and report primary error together with public cert chain summary.
                    }
                }
                val base = first.message?.trim().orEmpty().ifEmpty { first.javaClass.simpleName }
                val caInfo = if (bundledError != null) "ca=$bundledCount($bundledError)" else "ca=$bundledCount"
                throw CertificateException("$base [цепь: ${describeChain(chain)}; $caInfo]", first)
            }
        }

        override fun getAcceptedIssuers(): Array<X509Certificate> = primary.acceptedIssuers
    }

    /** Formats only public X.509 subject/issuer labels for diagnostic logs (no secrets). */
    fun describeChain(chain: Array<X509Certificate>?): String {
        if (chain == null || chain.isEmpty()) return "пусто"
        val text = chain.take(6).joinToString(" | ") { cert ->
            "${shortPrincipal(cert.subjectX500Principal)}<-${shortPrincipal(cert.issuerX500Principal)}"
        }
        return if (text.length > 220) text.take(220) + "…" else text
    }

    private fun shortPrincipal(p: X500Principal?): String {
        val dn = p?.getName(X500Principal.RFC2253).orEmpty()
        if (dn.isEmpty()) return "?"
        val cn = Regex("""(?:^|,)CN=([^,]+)""").find(dn)?.groupValues?.getOrNull(1)
        if (!cn.isNullOrBlank()) return cn
        val org = Regex("""(?:^|,)O=([^,]+)""").find(dn)?.groupValues?.getOrNull(1)
        if (!org.isNullOrBlank()) return org
        return dn.take(40)
    }

    fun isValidHostname(host: String): Boolean {
        val h = host.trim().removeSuffix(".")
        if (h.isEmpty() || h.length > 253) return false
        if (h.contains(':') || h.all { it in '0'..'9' || it == '.' }) return false
        val labels = h.split('.')
        return labels.all { HOST_LABEL.matches(it) }
    }

    /**
     * Wraps [raw] so that the very first TLS `ClientHello` record written by an outer [SSLSocket]
     * is sent through [TrickSender] (reusing WilyScout's DPI desync primitives) while keeping
     * full strict TLS verification. Returns [raw] unchanged when [trick] is plain.
     */
    fun wrapFirstClientHello(
        raw: Socket,
        trick: DpiTrick,
        ttl: DpiProbe.SocketTtl? = null,
        fake: FakeSender? = null,
    ): Socket {
        if (trick.strategy.isPlain) return raw
        return DesyncSocket(raw, trick, ttl, fake)
    }

    private class DesyncSocket(
        private val delegate: Socket,
        private val trick: DpiTrick,
        private val ttl: DpiProbe.SocketTtl?,
        private val fake: FakeSender?,
    ) : Socket() {
        private val outLock = Any()
        private var wrappedOut: OutputStream? = null

        override fun getOutputStream(): OutputStream = synchronized(outLock) {
            wrappedOut ?: DesyncOutputStream().also { wrappedOut = it }
        }

        private inner class DesyncOutputStream : OutputStream() {
            private val buf = ByteArrayOutputStream(1024)
            private var done = false

            override fun write(b: Int) {
                write(byteArrayOf(b.toByte()), 0, 1)
            }

            override fun write(b: ByteArray, off: Int, len: Int) {
                if (len <= 0) return
                synchronized(outLock) {
                    val base = delegate.getOutputStream()
                    if (done) {
                        base.write(b, off, len)
                        return
                    }
                    if (buf.size() == 0 && (b[off].toInt() and 0xFF) != 0x16) {
                        done = true
                        base.write(b, off, len)
                        return
                    }
                    buf.write(b, off, len)
                    if (buf.size() < 5) return
                    val rawBytes = buf.toByteArray()
                    val recLen = 5 + (((rawBytes[3].toInt() and 0xFF) shl 8) or (rawBytes[4].toInt() and 0xFF))
                    if (recLen > 16389) {
                        done = true
                        buf.reset()
                        base.write(rawBytes)
                        return
                    }
                    if (rawBytes.size < recLen) return
                    done = true
                    buf.reset()
                    val hello = if (rawBytes.size == recLen) rawBytes else rawBytes.copyOf(recLen)
                    if (DpiDesync.isClientHello(hello, hello.size)) {
                        TrickSender.send(delegate, hello, trick, ttl, fake)
                    } else {
                        base.write(hello)
                    }
                    if (rawBytes.size > recLen) {
                        base.write(rawBytes, recLen, rawBytes.size - recLen)
                    }
                }
            }

            override fun flush() {
                synchronized(outLock) {
                    if (done) delegate.getOutputStream().flush()
                }
            }

            override fun close() {
                this@DesyncSocket.close()
            }
        }

        override fun getInputStream(): InputStream = delegate.getInputStream()
        override fun getInetAddress(): InetAddress? = delegate.inetAddress
        override fun getPort(): Int = delegate.port
        override fun getLocalAddress(): InetAddress = delegate.localAddress
        override fun getLocalPort(): Int = delegate.localPort
        override fun getRemoteSocketAddress(): SocketAddress? = delegate.remoteSocketAddress
        override fun getLocalSocketAddress(): SocketAddress? = delegate.localSocketAddress
        override fun isConnected(): Boolean = delegate.isConnected
        override fun isClosed(): Boolean = delegate.isClosed
        override fun isBound(): Boolean = delegate.isBound
        override fun isInputShutdown(): Boolean = delegate.isInputShutdown
        override fun isOutputShutdown(): Boolean = delegate.isOutputShutdown
        override fun setSoTimeout(timeout: Int) { delegate.soTimeout = timeout }
        override fun getSoTimeout(): Int = delegate.soTimeout
        override fun setTcpNoDelay(on: Boolean) { delegate.tcpNoDelay = on }
        override fun getTcpNoDelay(): Boolean = delegate.tcpNoDelay
        override fun setKeepAlive(on: Boolean) { delegate.keepAlive = on }
        override fun getKeepAlive(): Boolean = delegate.keepAlive
        override fun shutdownInput() { delegate.shutdownInput() }
        override fun shutdownOutput() { delegate.shutdownOutput() }
        override fun getChannel(): SocketChannel? = null
        override fun close() {
            try {
                delegate.close()
            } finally {
                runCatching { super.close() }
            }
        }
    }

    /**
     * Wraps [raw] in an [SSLSocket], sending [sniHost] (if valid hostname, or omitting SNI when
     * blank) and strictly verifying the certificate chain and [verifyHost].
     */
    @Throws(IOException::class)
    fun wrap(
        raw: Socket,
        verifyHost: String,
        port: Int,
        timeoutMs: Int,
        sniHost: String = verifyHost,
        socketFactory: SSLSocketFactory = defaultSocketFactory(),
    ): SSLSocket {
        val cleanVerify = verifyHost.trim().removeSuffix(".")
        val cleanSni = sniHost.trim().removeSuffix(".")
        val remoteIp = runCatching { raw.inetAddress?.hostAddress }.getOrNull().orEmpty()
        val peerHost = when {
            isValidHostname(cleanSni) -> cleanSni
            remoteIp.isNotEmpty() -> remoteIp
            else -> ""
        }
        val ssl = socketFactory.createSocket(raw, peerHost, port, true) as SSLSocket
        try {
            ssl.soTimeout = timeoutMs
            val params = ssl.sslParameters
            if (isValidHostname(cleanSni)) {
                params.serverNames = listOf(SNIHostName(cleanSni))
            } else {
                // Explicitly suppress TLS SNI (RFC 6066); keep strict cert + verifyHost check below.
                params.serverNames = emptyList()
            }
            if (cleanVerify.equals(cleanSni, ignoreCase = true) && isValidHostname(cleanVerify)) {
                params.endpointIdentificationAlgorithm = "HTTPS"
            } else {
                // JSSE compares endpointIdentificationAlgorithm against peerHost/SNI;
                // when they differ, keep full chain verification in TrustManager and check
                // verifyHost explicitly right after startHandshake().
                params.endpointIdentificationAlgorithm = null
            }
            ssl.sslParameters = params
            ssl.startHandshake()
            val certs = ssl.session.peerCertificates
            val leaf = certs.firstOrNull() as? X509Certificate
                ?: throw SSLPeerUnverifiedException("нет сертификата сервера $cleanVerify")
            if (isValidHostname(cleanVerify) && !matchesCertHostname(cleanVerify, leaf)) {
                throw SSLPeerUnverifiedException("сертификат не совпадает с $cleanVerify [${describeChain(arrayOf(leaf))}]")
            }
            return ssl
        } catch (e: SSLHandshakeException) {
            runCatching { ssl.close() }
            val msg = e.message?.trim().orEmpty()
            val causeMsg = e.cause?.message?.trim().orEmpty()
            val combined = if (causeMsg.contains("[цепь:") && !msg.contains("[цепь:")) "$msg — $causeMsg" else msg
            val prefixed = if (remoteIp.isNotEmpty() && !combined.contains(remoteIp)) "($remoteIp) $combined" else combined
            if (prefixed != msg && prefixed.isNotEmpty()) {
                throw SSLHandshakeException(prefixed).apply { initCause(e) }
            }
            throw e
        } catch (e: SocketTimeoutException) {
            runCatching { ssl.close() }
            val msg = e.message?.trim().orEmpty().ifEmpty { "timeout" }
            if (remoteIp.isNotEmpty() && !msg.contains(remoteIp)) {
                throw SocketTimeoutException("($remoteIp) $msg").apply { initCause(e) }
            }
            throw e
        } catch (e: IOException) {
            runCatching { ssl.close() }
            throw e
        } catch (e: RuntimeException) {
            runCatching { ssl.close() }
            throw IOException("TLS: ${e.message ?: e.javaClass.simpleName}", e)
        }
    }

    /**
     * Strict RFC 6125 hostname verification against X.509 DNS SubjectAlternativeNames.
     * Falls back to CN only when the certificate contains no DNS SAN entries at all.
     */
    fun matchesCertHostname(host: String, cert: X509Certificate): Boolean {
        val target = host.trim().lowercase(Locale.US).removeSuffix(".")
        if (!isValidHostname(target)) return false
        val dnsSans = ArrayList<String>()
        val sans = runCatching { cert.subjectAlternativeNames }.getOrNull()
        if (sans != null) {
            for (entry in sans) {
                if (entry.size >= 2 && entry[0] == 2) {
                    val v = entry[1] as? String ?: continue
                    dnsSans.add(v)
                }
            }
        }
        if (dnsSans.isNotEmpty()) {
            return dnsSans.any { matchesPattern(target, it) }
        }
        val cn = extractCommonName(cert.subjectX500Principal.name) ?: return false
        return matchesPattern(target, cn)
    }

    /** Matches a single DNS pattern (exact or single leftmost `*.example.com` wildcard). */
    fun matchesPattern(host: String, pattern: String): Boolean {
        val h = host.trim().lowercase(Locale.US).removeSuffix(".")
        val p = pattern.trim().lowercase(Locale.US).removeSuffix(".")
        if (h.isEmpty() || p.isEmpty()) return false
        if (!p.contains('*')) return h == p
        if (!p.startsWith("*.") || p.indexOf('*', 1) >= 0) return false
        val suffix = p.substring(1) // ".example.com"
        // Require at least two labels after "*." (disallow "*.com" / "*.").
        if (suffix.indexOf('.', 1) < 0) return false
        if (!h.endsWith(suffix)) return false
        val prefixLen = h.length - suffix.length
        if (prefixLen <= 0) return false
        // Wildcard matches exactly one label (no dots in prefix).
        return h.indexOf('.', 0).let { it < 0 || it >= prefixLen }
    }

    private fun extractCommonName(dn: String): String? {
        var i = 0
        val n = dn.length
        while (i < n) {
            while (i < n && (dn[i] == ' ' || dn[i] == ',')) i++
            val eq = dn.indexOf('=', i)
            if (eq < 0) break
            val key = dn.substring(i, eq).trim().uppercase(Locale.US)
            var j = eq + 1
            val sb = StringBuilder()
            while (j < n && dn[j] != ',' && dn[j] != '+') {
                if (dn[j] == '\\' && j + 1 < n) {
                    j++
                    sb.append(dn[j++])
                } else {
                    sb.append(dn[j++])
                }
            }
            if (key == "CN") return sb.toString().trim().takeIf { it.isNotEmpty() }
            i = j + 1
        }
        return null
    }
}

/** Parsed HTTP Digest `WWW-Authenticate` challenge (RFC 2617 / 7616). */
data class DigestChallenge(
    val realm: String,
    val nonce: String,
    val qop: String,
    val algorithm: String,
    val opaque: String,
    val stale: Boolean,
    val userhash: Boolean,
) {
    companion object {
        private val PARAM = Regex("([A-Za-z0-9_-]+)\\s*=\\s*(?:\"((?:\\\\.|[^\"])*)\"|([^,\\s]+))")

        fun parse(header: String): DigestChallenge? {
            val trimmed = header.trim()
            if (!trimmed.regionMatches(0, "Digest ", 0, 7, ignoreCase = true)) return null
            val body = trimmed.substring(7)
            val map = LinkedHashMap<String, String>()
            for (m in PARAM.findAll(body)) {
                val key = m.groupValues[1].lowercase(Locale.US)
                val quoted = m.groupValues[2]
                val bare = m.groupValues[3]
                map[key] = if (bare.isNotEmpty()) bare else quoted.replace("\\\"", "\"").replace("\\\\", "\\")
            }
            val realm = map["realm"] ?: return null
            val nonce = map["nonce"] ?: return null
            val rawQop = map["qop"].orEmpty()
            val qopTokens = rawQop.split(',').map { it.trim().lowercase(Locale.US) }.filter { it.isNotEmpty() }
            val chosenQop = when {
                "auth" in qopTokens -> "auth"
                "auth-int" in qopTokens -> "auth-int"
                qopTokens.isNotEmpty() -> qopTokens.first()
                else -> ""
            }
            return DigestChallenge(
                realm = realm,
                nonce = nonce,
                qop = chosenQop,
                algorithm = map["algorithm"]?.uppercase(Locale.US).orEmpty(),
                opaque = map["opaque"].orEmpty(),
                stale = map["stale"].equals("true", ignoreCase = true),
                userhash = map["userhash"].equals("true", ignoreCase = true),
            )
        }
    }

    /** Builds the `Authorization: Digest ...` header value for a single HTTP request. */
    fun authorize(
        username: String,
        password: String,
        method: String,
        uri: String,
        nc: Int,
        cnonce: String,
        bodyBytes: ByteArray = ByteArray(0),
    ): String {
        val algo = algorithm.uppercase(Locale.US)
        val digestName = when (algo) {
            "", "MD5", "MD5-SESS" -> "MD5"
            "SHA-256", "SHA-256-SESS" -> "SHA-256"
            else -> throw IOException("неподдерживаемый алгоритм Digest: $algorithm")
        }
        fun h(s: String): String = hexLower(MessageDigest.getInstance(digestName).digest(s.toByteArray(Charsets.UTF_8)))
        fun hb(b: ByteArray): String = hexLower(MessageDigest.getInstance(digestName).digest(b))

        val a1 = if (algo == "MD5-SESS" || algo == "SHA-256-SESS") {
            "${h("$username:$realm:$password")}:$nonce:$cnonce"
        } else {
            "$username:$realm:$password"
        }
        val ha1 = h(a1)
        val ncHex = String.format(Locale.US, "%08x", nc)
        val response = when (qop) {
            "auth" -> {
                val ha2 = h("$method:$uri")
                h("$ha1:$nonce:$ncHex:$cnonce:auth:$ha2")
            }
            "auth-int" -> {
                val ha2 = h("$method:$uri:${hb(bodyBytes)}")
                h("$ha1:$nonce:$ncHex:$cnonce:auth-int:$ha2")
            }
            "" -> {
                val ha2 = h("$method:$uri")
                h("$ha1:$nonce:$ha2")
            }
            else -> throw IOException("неподдерживаемый qop Digest: $qop")
        }

        val outUser = if (userhash) h("$username:$realm") else username
        return buildString {
            append("Digest username=\"").append(escapeQuoted(outUser)).append('"')
            append(", realm=\"").append(escapeQuoted(realm)).append('"')
            append(", nonce=\"").append(escapeQuoted(nonce)).append('"')
            append(", uri=\"").append(escapeQuoted(uri)).append('"')
            append(", response=\"").append(response).append('"')
            if (algorithm.isNotEmpty()) append(", algorithm=").append(algorithm)
            if (qop.isNotEmpty()) {
                append(", qop=").append(qop)
                append(", nc=").append(ncHex)
                append(", cnonce=\"").append(escapeQuoted(cnonce)).append('"')
            }
            if (opaque.isNotEmpty()) append(", opaque=\"").append(escapeQuoted(opaque)).append('"')
            if (userhash) append(", userhash=true")
        }
    }

    private fun escapeQuoted(s: String): String = s.replace("\\", "\\\\").replace("\"", "\\\"")
}

/**
 * Pure-Kotlin SurfEasy v4 API client (protocol as used by Opera desktop VPN and documented in
 * `Alexey71/opera-proxy` v1.30.0). Zero external HTTP/JSON dependencies.
 */
class OperaApi(
    private val dialer: OperaDialer = OperaDialer.DIRECT,
    private val apiHost: String = API_HOST,
    private val apiPort: Int = 443,
    private val apiVerifyHost: String = apiHost,
    private val apiUser: String = DEFAULT_API_LOGIN,
    private val apiPass: String = DEFAULT_API_PASSWORD,
    private val timeoutMs: Int = DEFAULT_TIMEOUT_MS,
    private val useTls: Boolean = true,
    private val socketFactory: SSLSocketFactory = OperaTls.defaultSocketFactory(),
    private val random: SecureRandom = SecureRandom(),
    private val clock: () -> Long = System::currentTimeMillis,
    private val log: (String) -> Unit = {},
) {
    private val cookies = ConcurrentHashMap<String, String>()
    @Volatile
    private var challenge: DigestChallenge? = null
    private val nonceCount = AtomicInteger(0)

    fun resetCookies() {
        cookies.clear()
    }

    /** Registers a fresh anonymous subscriber + device and discovers proxies for [region]. */
    @Throws(IOException::class)
    fun connect(
        region: String,
        attempts: Int = 3,
        retryDelayMs: Long = 1200L,
        discoverRepeat: Int = 1,
        isAlive: () -> Boolean = { !Thread.currentThread().isInterrupted },
    ): OperaSession {
        val reg = normalizeRegion(region)
        var lastErr: IOException? = null
        val tries = attempts.coerceAtLeast(1)
        for (attempt in 1..tries) {
            if (!isAlive()) throw lastErr ?: IOException("Opera API: отменено")
            try {
                resetCookies()
                val emailBytes = ByteArray(32)
                random.nextBytes(emailBytes)
                val email = "${Base64.getEncoder().encodeToString(emailBytes)}@$CLIENT_TYPE.best.vpn"
                val subPass = sha1UpperHex(email)
                val devBytes = ByteArray(20)
                random.nextBytes(devBytes)
                val deviceHash = hexUpper(devBytes)

                val regSub = rpc("/v4/register_subscriber", mapOf("email" to email, "password" to subPass))
                checkStatus(regSub)

                val regDev = rpc(
                    "/v4/register_device",
                    mapOf(
                        "client_type" to CLIENT_TYPE,
                        "device_hash" to deviceHash,
                        "device_name" to DEVICE_NAME,
                    ),
                )
                checkStatus(regDev)
                val devData = regDev.obj("data") ?: throw IOException("register_device: нет data")
                val assignedId = devData.str("device_id")?.takeIf { it.isNotEmpty() }
                    ?: throw IOException("register_device: нет device_id")
                val devPass = devData.str("device_password")?.takeIf { it.isNotEmpty() }
                    ?: throw IOException("register_device: нет device_password")
                val login = sha1UpperHex(assignedId)

                val proxies = discoverInternal(login, reg, discoverRepeat)
                if (proxies.isEmpty()) throw IOException("discover: пустой список серверов для $reg")
                return OperaSession(
                    region = reg,
                    email = email,
                    subscriberPassword = subPass,
                    deviceHash = deviceHash,
                    assignedDeviceId = assignedId,
                    login = login,
                    password = devPass,
                    proxies = proxies,
                    refreshedAtMs = clock(),
                )
            } catch (e: IOException) {
                lastErr = e
                if (!isAlive()) throw e
                if (attempt < tries) {
                    log("Opera API: попытка $attempt/$tries не удалась (${shortError(e)}), повторяю…")
                    try {
                        Thread.sleep(retryDelayMs * attempt)
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                        throw e
                    }
                }
            }
        }
        throw lastErr ?: IOException("Opera API: не удалось подключиться")
    }

    /** Refreshes proxy password and proxy list for an existing [session]. */
    @Throws(IOException::class)
    fun refresh(session: OperaSession, discoverRepeat: Int = 1): OperaSession {
        resetCookies()
        val loginRes = rpc(
            "/v4/subscriber_login",
            mapOf(
                "login" to session.email,
                "password" to session.subscriberPassword,
                "client_type" to CLIENT_TYPE,
            ),
        )
        checkStatus(loginRes)

        val genRes = rpc(
            "/v4/device_generate_password",
            mapOf("device_id" to session.assignedDeviceId),
        )
        checkStatus(genRes)
        val newPass = genRes.obj("data")?.str("device_password")?.takeIf { it.isNotEmpty() }
            ?: throw IOException("device_generate_password: нет device_password")

        val proxies = runCatching { discoverInternal(session.login, session.region, discoverRepeat) }
            .getOrDefault(emptyList())
            .ifEmpty { session.proxies }

        return session.copy(
            password = newPass,
            proxies = proxies,
            refreshedAtMs = clock(),
        )
    }

    /** Refreshes an existing session or performs a full anonymous registration if refresh fails. */
    @Throws(IOException::class)
    fun refreshOrConnect(
        session: OperaSession?,
        region: String,
        attempts: Int = 3,
        discoverRepeat: Int = 1,
        isAlive: () -> Boolean = { !Thread.currentThread().isInterrupted },
    ): OperaSession {
        val reg = normalizeRegion(region)
        if (session != null && session.region == reg) {
            try {
                return refresh(session, discoverRepeat = discoverRepeat)
            } catch (e: IOException) {
                if (!isAlive()) throw e
                log("Opera API: обновление сессии не удалось (${shortError(e)}), регистрирую заново")
            }
        }
        return connect(reg, attempts = attempts, discoverRepeat = discoverRepeat, isAlive = isAlive)
    }

    /** Discovers proxies for [region] reusing [session]'s existing credentials (logs in if needed). */
    @Throws(IOException::class)
    fun discoverRegion(session: OperaSession, region: String, repeat: Int = 1): List<OperaProxy> {
        val reg = normalizeRegion(region)
        if (cookies.isEmpty()) {
            val loginRes = rpc(
                "/v4/subscriber_login",
                mapOf(
                    "login" to session.email,
                    "password" to session.subscriberPassword,
                    "client_type" to CLIENT_TYPE,
                ),
            )
            checkStatus(loginRes)
        }
        return discoverInternal(session.login, reg, repeat)
    }

    private fun discoverInternal(serialNo: String, region: String, repeat: Int = 1): List<OperaProxy> {
        val params = mapOf(
            "serial_no" to serialNo,
            // SurfEasy v4 expects requested_geo as "\"CC\",," (see opera-proxy main.go).
            "requested_geo" to "\"$region\",,",
        )
        val first = rpc("/v4/discover", params)
        checkStatus(first)
        val out = LinkedHashMap<String, OperaProxy>()
        for (p in parseProxies(first)) out.putIfAbsent("${p.ip}:${p.port}", p)
        val extra = (repeat.coerceIn(1, 4)) - 1
        for (i in 0 until extra) {
            if (out.size >= 6) break
            try {
                Thread.sleep(250L)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                break
            }
            val more = try {
                val r = rpc("/v4/discover", params)
                checkStatus(r)
                parseProxies(r)
            } catch (e: OperaApiException) {
                if (e.code == 801L) break
                emptyList()
            } catch (_: IOException) {
                emptyList()
            }
            for (p in more) out.putIfAbsent("${p.ip}:${p.port}", p)
        }
        return ArrayList(out.values)
    }

    private fun rpc(path: String, params: Map<String, String>): JsonVal.Obj {
        val encoded = params.entries.sortedBy { it.key }.joinToString("&") { (k, v) ->
            "${URLEncoder.encode(k, "UTF-8")}=${URLEncoder.encode(v, "UTF-8")}"
        }
        val bodyBytes = encoded.toByteArray(Charsets.UTF_8)
        var resp = postOnce(path, bodyBytes, challenge)
        if (resp.statusCode == 401) {
            val fresh = resp.headers["www-authenticate"]
                .orEmpty()
                .firstNotNullOfOrNull { DigestChallenge.parse(it) }
                ?: throw IOException("Opera API: 401 без Digest-вызова")
            challenge = fresh
            nonceCount.set(0)
            resp = postOnce(path, bodyBytes, fresh)
        }
        if (resp.statusCode != 200) {
            throw IOException("Opera API $path: HTTP ${resp.statusCode}")
        }
        val text = String(resp.body, Charsets.UTF_8)
        val parsed = try {
            parseJson(text)
        } catch (e: Exception) {
            throw IOException("Opera API $path: битый JSON (${e.message})")
        }
        return parsed as? JsonVal.Obj ?: throw IOException("Opera API $path: ответ не объект JSON")
    }

    private fun postOnce(path: String, bodyBytes: ByteArray, digest: DigestChallenge?): HttpResponse {
        val dialed = dialer.connect(apiHost, apiPort, timeoutMs)
        var streamSocket: Socket? = null
        try {
            val sock = if (useTls) {
                OperaTls.wrap(
                    raw = dialed.socket,
                    verifyHost = apiVerifyHost,
                    port = apiPort,
                    timeoutMs = timeoutMs,
                    sniHost = apiVerifyHost,
                    socketFactory = socketFactory,
                )
            } else {
                dialed.socket.apply { soTimeout = timeoutMs }
            }
            streamSocket = sock
            val out = sock.getOutputStream()
            val req = StringBuilder(512)
            req.append("POST ").append(path).append(" HTTP/1.1\r\n")
            req.append("Host: ").append(if (apiPort == 443 && useTls) apiHost else "$apiHost:$apiPort").append("\r\n")
            req.append("User-Agent: ").append(USER_AGENT).append("\r\n")
            req.append("SE-Client-Version: ").append(CLIENT_VERSION).append("\r\n")
            req.append("SE-Operating-System: ").append(OPERATING_SYSTEM).append("\r\n")
            req.append("Content-Type: application/x-www-form-urlencoded\r\n")
            req.append("Accept: application/json\r\n")
            req.append("Accept-Encoding: identity\r\n")
            req.append("Content-Length: ").append(bodyBytes.size).append("\r\n")
            req.append("Connection: close\r\n")
            if (cookies.isNotEmpty()) {
                val cookieHeader = cookies.entries.joinToString("; ") { "${it.key}=${it.value}" }
                req.append("Cookie: ").append(cookieHeader).append("\r\n")
            }
            if (digest != null) {
                val nc = nonceCount.incrementAndGet()
                val cnonceBytes = ByteArray(16)
                random.nextBytes(cnonceBytes)
                val auth = digest.authorize(
                    username = apiUser,
                    password = apiPass,
                    method = "POST",
                    uri = path,
                    nc = nc,
                    cnonce = hexLower(cnonceBytes),
                    bodyBytes = bodyBytes,
                )
                req.append("Authorization: ").append(auth).append("\r\n")
            }
            req.append("\r\n")
            out.write(req.toString().toByteArray(Charsets.ISO_8859_1))
            out.write(bodyBytes)
            out.flush()

            val resp = readHttpResponse(sock.getInputStream(), MAX_API_RESPONSE_BYTES)
            for (setCookie in resp.headers["set-cookie"].orEmpty()) {
                val pair = setCookie.substringBefore(';').trim()
                val eq = pair.indexOf('=')
                if (eq > 0) {
                    val name = pair.substring(0, eq).trim()
                    val value = pair.substring(eq + 1).trim()
                    if (name.isNotEmpty()) cookies[name] = value
                }
            }
            return resp
        } finally {
            runCatching { streamSocket?.close() }
            dialed.close()
        }
    }

    companion object {
        const val API_HOST = "api2.sec-tunnel.com"
        val ALT_API_HOSTS = listOf(API_HOST, "api.sec-tunnel.com")
        const val PROXY_SUFFIX = "sec-tunnel.com"
        const val CLIENT_TYPE = "se0316"
        const val CLIENT_VERSION = "Stable 114.0.5282.21"
        const val OPERATING_SYSTEM = "Windows"
        const val DEVICE_NAME = "Opera-Browser-Client"
        const val USER_AGENT =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36 OPR/114.0.0.0"

        // Public application-level Digest Auth credentials embedded in every Opera desktop VPN
        // client (NOT per-user secrets; reference: Alexey71/opera-proxy v1.30.0).
        const val DEFAULT_API_LOGIN = "se0316"
        const val DEFAULT_API_PASSWORD = "SILrMEPBmJuhomxWkfm3JalqHX2Eheg1YhlEZiMh8II"

        const val DEFAULT_TIMEOUT_MS = 15_000
        const val MAX_API_RESPONSE_BYTES = 128 * 1024
        const val REFRESH_INTERVAL_MS = 4L * 60L * 60L * 1000L

        const val REGION_EU = "EU"
        const val REGION_AM = "AM"
        const val REGION_AS = "AS"
        val REGIONS = listOf(REGION_EU, REGION_AM, REGION_AS)

        fun normalizeRegion(region: String?): String = when (region?.trim()?.uppercase(Locale.US)) {
            REGION_AM -> REGION_AM
            REGION_AS -> REGION_AS
            else -> REGION_EU
        }

        fun checkStatus(obj: JsonVal.Obj) {
            val rc = obj.obj("return_code") ?: throw IOException("Opera API: нет return_code")
            if (rc.fields.size != 1) throw IOException("Opera API: неоднозначный return_code")
            val entry = rc.fields.entries.first()
            val code = entry.key.toLongOrNull() ?: throw IOException("Opera API: нечисловой код ${entry.key}")
            val msg = (entry.value as? JsonVal.Str)?.v.orEmpty()
            if (code != 0L) throw OperaApiException(code, msg)
        }

        fun parseProxies(obj: JsonVal.Obj): List<OperaProxy> {
            val ips = obj.obj("data")?.arr("ips")?.items.orEmpty()
            val out = ArrayList<OperaProxy>(ips.size)
            for (item in ips) {
                val entry = item as? JsonVal.Obj ?: continue
                val ip = entry.str("ip")?.trim().orEmpty()
                if (ip.isEmpty() || !isSafeHostToken(ip)) continue
                val host = entry.str("host")?.trim().orEmpty()
                val geo = entry.obj("geo")
                val cc = geo?.str("country_code")?.trim().orEmpty()
                val country = geo?.str("country")?.trim().orEmpty()
                val ports = entry.arr("ports")?.items.orEmpty()
                    .mapNotNull { (it as? JsonVal.Num)?.v?.toInt() }
                    .filter { it in 1..65535 }
                    .distinct()
                val ordered = when {
                    443 in ports -> listOf(443) + ports.filter { it != 443 }
                    ports.isNotEmpty() -> ports
                    else -> listOf(443)
                }
                out.add(OperaProxy(host = host, ip = ip, port = ordered.first(), countryCode = cc, country = country, allPorts = ordered))
            }
            return out
        }

        fun isSafeHostToken(s: String): Boolean =
            s.isNotEmpty() && s.length <= 253 && s.none { it <= ' ' || it == '\r' || it == '\n' }

        fun sha1UpperHex(text: String): String =
            hexUpper(MessageDigest.getInstance("SHA-1").digest(text.toByteArray(Charsets.UTF_8)))

        fun shortError(e: Throwable): String {
            val msg = e.message?.trim().orEmpty()
            if (e is OperaConnectException || e is OperaAuthException || e is OperaApiException) {
                return msg.ifEmpty { "Opera error" }
            }
            val name = e.javaClass.name
            val keepName = name.startsWith("java.") || name.startsWith("javax.")
            return when {
                msg.isEmpty() -> e.javaClass.simpleName
                keepName -> "${e.javaClass.simpleName}: $msg"
                else -> msg
            }
        }
    }
}

/**
 * Established TCP tunnel through an Opera HTTPS proxy (after HTTP/1.1 `CONNECT` returned 200).
 * Always call [close] to close the TLS socket and release any `TunDispatcher` pin.
 */
class OperaTunnelStream(
    val socket: Socket,
    private val dialed: OperaDialedSocket,
    val input: InputStream = socket.getInputStream(),
    val output: OutputStream = socket.getOutputStream(),
) : Closeable {
    override fun close() {
        try {
            socket.close()
        } finally {
            dialed.close()
        }
    }

    /** Closes the underlying TCP socket immediately without waiting on TLS close_notify. */
    fun abort() {
        try {
            dialed.close()
        } finally {
            runCatching { socket.close() }
        }
    }
}

/** Opens HTTP/1.1 `CONNECT` tunnels over strict TLS to an [OperaProxy] and runs live probes. */
object OperaProxyClient {
    private const val MAX_HEADER_BYTES = 8 * 1024

    @Throws(IOException::class)
    fun openTunnel(
        proxy: OperaProxy,
        session: OperaSession,
        targetHost: String,
        targetPort: Int,
        dialer: OperaDialer = OperaDialer.DIRECT,
        timeoutMs: Int = OperaApi.DEFAULT_TIMEOUT_MS,
        useTls: Boolean = true,
        socketFactory: SSLSocketFactory = OperaTls.defaultSocketFactory(),
        sniOverride: String? = null,
        tcpConnectTimeoutMs: Int = timeoutMs,
    ): OperaTunnelStream {
        if (targetPort !in 1..65535) throw IOException("неверный порт: $targetPort")
        val authority = formatAuthority(targetHost, targetPort)
        val dialed = dialer.connect(proxy.ip, proxy.port, tcpConnectTimeoutMs.coerceAtLeast(100))
        var sock: Socket? = null
        try {
            sock = if (useTls) {
                OperaTls.wrap(
                    raw = dialed.socket,
                    verifyHost = proxy.tlsServerName,
                    port = proxy.port,
                    timeoutMs = timeoutMs,
                    sniHost = sniOverride ?: proxy.tlsServerName,
                    socketFactory = socketFactory,
                )
            } else {
                dialed.socket.apply { soTimeout = timeoutMs }
            }
            val out = sock.getOutputStream()
            val req = buildString(256) {
                append("CONNECT ").append(authority).append(" HTTP/1.1\r\n")
                append("Host: ").append(authority).append("\r\n")
                append("Proxy-Authorization: ").append(session.basicAuthHeader()).append("\r\n")
                append("User-Agent: ").append(OperaApi.USER_AGENT).append("\r\n")
                append("\r\n")
            }
            out.write(req.toByteArray(Charsets.ISO_8859_1))
            out.flush()

            // Read status + headers without buffering ahead so no tunneled payload bytes are lost.
            val inp = sock.getInputStream()
            val head = readHeaderBlock(inp, MAX_HEADER_BYTES)
            val statusLine = head.firstOrNull() ?: throw IOException("прокси ${proxy.ip} закрыл соединение без ответа")
            val code = parseStatusCode(statusLine)
            if (code == 407) throw OperaAuthException("прокси потребовал повторную авторизацию (407)")
            if (code != 200) {
                val reason = statusLine.trim()
                    .substringAfter(' ', "")
                    .trimStart()
                    .substringAfter(' ', "")
                    .trim()
                    .filter { it in ' '..'~' }
                    .take(32)
                val safeKeys = setOf(
                    "server", "via", "x-error", "x-error-code", "x-reason", "x-cache",
                    "proxy-status", "proxy-error", "x-proxy-error", "x-squid-error",
                    "x-served-by", "x-backend", "x-status",
                )
                val hints = ArrayList<String>(4)
                for (h in head.drop(1)) {
                    val c = h.indexOf(':')
                    if (c <= 0) continue
                    val k = h.substring(0, c).trim()
                    val kl = k.lowercase(Locale.US)
                    if (kl !in safeKeys && !kl.startsWith("x-opera-")) continue
                    val v = h.substring(c + 1).trim().filter { it in ' '..'~' }.take(40)
                    if (v.isNotEmpty()) {
                        hints.add("$k: $v")
                        if (hints.size >= 4) break
                    }
                }
                val reasonPart = if (reason.isNotEmpty()) " $reason" else ""
                val hintPart = if (hints.isNotEmpty()) " [${hints.joinToString("; ")}]" else ""
                throw OperaConnectException(code, "CONNECT $authority (${proxy.ip}): HTTP $code$reasonPart$hintPart")
            }
            // Reset read timeout for steady-state relay streams (caller can adjust if desired).
            runCatching { sock.soTimeout = 0 }
            return OperaTunnelStream(sock, dialed, inp, out)
        } catch (e: IOException) {
            runCatching { sock?.close() }
            dialed.close()
            throw e
        } catch (e: RuntimeException) {
            runCatching { sock?.close() }
            dialed.close()
            throw IOException("CONNECT: ${e.message ?: e.javaClass.simpleName}", e)
        }
    }

    /**
     * Verifies that [proxy] really accepts CONNECT and relays bytes to an external endpoint.
     * Uses `cp.cloudflare.com:443 /cdn-cgi/trace` (or `www.gstatic.com:443`) to read the exit
     * country code without touching any user credentials or heavy payloads.
     */
    @Throws(IOException::class)
    fun probe(
        proxy: OperaProxy,
        session: OperaSession,
        dialer: OperaDialer = OperaDialer.DIRECT,
        timeoutMs: Int = 10_000,
        useTls: Boolean = true,
        socketFactory: SSLSocketFactory = OperaTls.defaultSocketFactory(),
        sniOverride: String? = null,
        isAlive: () -> Boolean = { true },
    ): OperaProbeResult {
        val t0 = System.nanoTime()
        var firstConnectErr: OperaConnectException? = null
        var lastConnectErr: OperaConnectException? = null
        val targets = listOf(
            Triple("cp.cloudflare.com", 443, false),
            Triple("www.gstatic.com", 443, false),
            Triple("www.google.com", 443, true),
        )
        for ((host, port, onlyOn5xx) in targets) {
            if (!isAlive()) throw IOException("отменено")
            if (onlyOn5xx && (lastConnectErr?.statusCode ?: 0) !in 500..599) continue
            try {
                openTunnel(
                    proxy = proxy,
                    session = session,
                    targetHost = host,
                    targetPort = port,
                    dialer = dialer,
                    timeoutMs = timeoutMs,
                    useTls = useTls,
                    socketFactory = socketFactory,
                    sniOverride = sniOverride,
                ).use { tunnel ->
                    tunnel.socket.soTimeout = timeoutMs
                    val country = if (host == "cp.cloudflare.com") {
                        fetchCloudflareLoc(tunnel.socket, host, port, timeoutMs, socketFactory)
                    } else {
                        fetchGstatic204(tunnel.socket, host, port, timeoutMs, socketFactory)
                        ""
                    }
                    val ms = ((System.nanoTime() - t0) / 1_000_000L).toInt().coerceAtLeast(1)
                    return OperaProbeResult(proxy = proxy, latencyMs = ms, exitCountry = country)
                }
            } catch (e: OperaAuthException) {
                throw e
            } catch (e: OperaConnectException) {
                if (!isAlive()) throw IOException("отменено")
                // Only fall through to the next probe host if this proxy actually answered HTTP.
                if (firstConnectErr == null) firstConnectErr = e
                lastConnectErr = e
            } catch (e: IOException) {
                if (!isAlive()) throw IOException("отменено")
                // Preserve an earlier HTTP CONNECT rejection instead of masking it with a transient
                // TCP/SYN drop on the secondary probe socket.
                lastConnectErr?.let { throw it }
                // Transport/TLS/timeout failure on the first target means the proxy is unreachable.
                throw e
            }
        }
        val finalErr = lastConnectErr
        if (finalErr != null && firstConnectErr != null && firstConnectErr.statusCode != finalErr.statusCode) {
            throw OperaConnectException(
                finalErr.statusCode,
                "${finalErr.message} (ранее HTTP ${firstConnectErr.statusCode})",
            )
        }
        throw finalErr ?: IOException("прокси не ответил на проверку")
    }

    /** Picks the first proxy from [session] (up to [maxCandidates]) that passes [probe]. */
    @Throws(IOException::class)
    fun probeFirstWorking(
        session: OperaSession,
        dialer: OperaDialer = OperaDialer.DIRECT,
        maxCandidates: Int = 4,
        timeoutMs: Int = 10_000,
        useTls: Boolean = true,
        socketFactory: SSLSocketFactory = OperaTls.defaultSocketFactory(),
        sniOverride: String? = null,
        log: (String) -> Unit = {},
        isAlive: () -> Boolean = { true },
        shouldStopAfterFailure: (Int, IOException) -> Boolean = { _, _ -> false },
        onCandidateError: (OperaProxy, IOException) -> Unit = { _, _ -> },
    ): OperaProbeResult {
        if (session.proxies.isEmpty()) throw IOException("нет серверов Opera для ${session.region}")
        var lastErr: IOException? = null
        val limit = minOf(session.proxies.size, maxCandidates.coerceAtLeast(1))
        for (i in 0 until limit) {
            if (!isAlive()) throw IOException("отменено")
            val proxy = session.proxies[i]
            try {
                return probe(proxy, session, dialer, timeoutMs, useTls, socketFactory, sniOverride, isAlive)
            } catch (e: OperaAuthException) {
                throw e
            } catch (e: IOException) {
                if (!isAlive()) throw IOException("отменено")
                lastErr = e
                onCandidateError(proxy, e)
                log("Opera VPN: сервер ${proxy.tlsServerName} (${proxy.ip}) не ответил (${OperaApi.shortError(e)})")
                if (shouldStopAfterFailure(i, e)) break
            }
        }
        throw lastErr ?: IOException("ни один сервер Opera не ответил")
    }

    fun formatAuthority(host: String, port: Int): String {
        val clean = host.trim()
        if (clean.isEmpty() || clean.length > 255) throw IOException("неверный адрес назначения")
        if (clean.any { it <= ' ' || it == '\r' || it == '\n' }) throw IOException("недопустимые символы в адресе")
        // Strip IPv6 zone id if present.
        val noZone = if (clean.contains('%')) clean.substringBefore('%') else clean
        val wrapped = if (noZone.contains(':') && !noZone.startsWith("[")) "[$noZone]" else noZone
        return "$wrapped:$port"
    }

    private fun fetchCloudflareLoc(
        tunnelSocket: Socket,
        host: String,
        port: Int,
        timeoutMs: Int,
        socketFactory: SSLSocketFactory,
    ): String {
        val inner = socketFactory.createSocket(tunnelSocket, host, port, false) as SSLSocket
        try {
            inner.soTimeout = timeoutMs
            val params = inner.sslParameters
            params.serverNames = listOf(SNIHostName(host))
            params.endpointIdentificationAlgorithm = "HTTPS"
            inner.sslParameters = params
            inner.startHandshake()
            val req = "GET /cdn-cgi/trace HTTP/1.1\r\nHost: $host\r\nUser-Agent: ${OperaApi.USER_AGENT}\r\nConnection: close\r\n\r\n"
            inner.getOutputStream().write(req.toByteArray(Charsets.ISO_8859_1))
            inner.getOutputStream().flush()
            val resp = readHttpResponse(inner.getInputStream(), 8 * 1024)
            if (resp.statusCode != 200) throw IOException("trace HTTP ${resp.statusCode}")
            val body = String(resp.body, Charsets.UTF_8)
            for (line in body.lineSequence()) {
                if (line.startsWith("loc=")) {
                    return line.substring(4).trim().uppercase(Locale.US).take(4)
                }
            }
            return ""
        } finally {
            runCatching { inner.close() }
        }
    }

    private fun fetchGstatic204(
        tunnelSocket: Socket,
        host: String,
        port: Int,
        timeoutMs: Int,
        socketFactory: SSLSocketFactory,
    ) {
        val inner = socketFactory.createSocket(tunnelSocket, host, port, false) as SSLSocket
        try {
            inner.soTimeout = timeoutMs
            val params = inner.sslParameters
            params.serverNames = listOf(SNIHostName(host))
            params.endpointIdentificationAlgorithm = "HTTPS"
            inner.sslParameters = params
            inner.startHandshake()
            val req = "GET /generate_204 HTTP/1.1\r\nHost: $host\r\nConnection: close\r\n\r\n"
            inner.getOutputStream().write(req.toByteArray(Charsets.ISO_8859_1))
            inner.getOutputStream().flush()
            val resp = readHttpResponse(inner.getInputStream(), 4 * 1024)
            if (resp.statusCode != 204 && resp.statusCode != 200) throw IOException("generate_204 HTTP ${resp.statusCode}")
        } finally {
            runCatching { inner.close() }
        }
    }
}

private data class HttpResponse(
    val statusCode: Int,
    val statusLine: String,
    val headers: Map<String, List<String>>,
    val body: ByteArray,
)

private fun readHeaderBlock(inp: InputStream, maxBytes: Int): List<String> {
    val buf = ByteArrayOutputStream(256)
    var total = 0
    var b1 = -1
    var b2 = -1
    var b3 = -1
    var b4 = -1
    while (total < maxBytes) {
        val b = inp.read()
        if (b < 0) {
            if (total == 0) throw EOFException("соединение закрыто")
            break
        }
        buf.write(b)
        total++
        b1 = b2
        b2 = b3
        b3 = b4
        b4 = b
        if (total >= 4 && b1 == '\r'.code && b2 == '\n'.code && b3 == '\r'.code && b4 == '\n'.code) {
            val arr = buf.toByteArray()
            return String(arr, 0, total - 4, Charsets.ISO_8859_1).split("\r\n")
        }
        if (total >= 2 && b3 == '\n'.code && b4 == '\n'.code) {
            val arr = buf.toByteArray()
            return String(arr, 0, total - 2, Charsets.ISO_8859_1).split("\n").map { it.removeSuffix("\r") }
        }
    }
    throw IOException("слишком длинные HTTP-заголовки")
}

private fun parseStatusCode(statusLine: String): Int {
    val parts = statusLine.trim().split(Regex("\\s+"), limit = 3)
    if (parts.size < 2 || !parts[0].startsWith("HTTP/")) throw IOException("битый HTTP-статус: ${statusLine.take(64)}")
    return parts[1].toIntOrNull() ?: throw IOException("битый HTTP-код: ${parts[1]}")
}

private fun readHttpResponse(inp: InputStream, maxBodyBytes: Int): HttpResponse {
    val lines = readHeaderBlock(inp, 16 * 1024)
    val statusLine = lines.firstOrNull() ?: throw IOException("пустой HTTP-ответ")
    val code = parseStatusCode(statusLine)
    val headers = LinkedHashMap<String, MutableList<String>>()
    for (i in 1 until lines.size) {
        val line = lines[i]
        val colon = line.indexOf(':')
        if (colon <= 0) continue
        val name = line.substring(0, colon).trim().lowercase(Locale.US)
        val value = line.substring(colon + 1).trim()
        headers.getOrPut(name) { ArrayList() }.add(value)
    }
    val te = headers["transfer-encoding"].orEmpty().joinToString(",").lowercase(Locale.US)
    val contentLength = headers["content-length"]?.firstOrNull()?.toIntOrNull()
    val body = when {
        code == 204 || code == 304 -> ByteArray(0)
        "chunked" in te -> readChunkedBody(inp, maxBodyBytes)
        contentLength != null && contentLength >= 0 -> readExactLimited(inp, contentLength.coerceAtMost(maxBodyBytes))
        else -> readToEofLimited(inp, maxBodyBytes)
    }
    return HttpResponse(code, statusLine, headers, body)
}

private fun readLineCrlf(inp: InputStream, maxLen: Int): String {
    val sb = ByteArrayOutputStream(64)
    while (sb.size() < maxLen) {
        val b = inp.read()
        if (b < 0) throw EOFException("обрыв chunked-ответа")
        if (b == '\n'.code) {
            val bytes = sb.toByteArray()
            val len = if (bytes.isNotEmpty() && bytes[bytes.size - 1] == '\r'.code.toByte()) bytes.size - 1 else bytes.size
            return String(bytes, 0, len, Charsets.ISO_8859_1)
        }
        sb.write(b)
    }
    throw IOException("слишком длинная строка chunk")
}

private fun readChunkedBody(inp: InputStream, maxBodyBytes: Int): ByteArray {
    val out = ByteArrayOutputStream(1024)
    while (true) {
        val sizeLine = readLineCrlf(inp, 128).substringBefore(';').trim()
        val chunkSize = sizeLine.toIntOrNull(16) ?: throw IOException("битый размер chunk: $sizeLine")
        if (chunkSize < 0) throw IOException("отрицательный chunk")
        if (chunkSize == 0) {
            // Drain trailing headers until blank line.
            while (readLineCrlf(inp, 512).isNotEmpty()) { /* ignore */ }
            return out.toByteArray()
        }
        if (out.size() + chunkSize > maxBodyBytes) throw IOException("ответ превышает лимит $maxBodyBytes")
        val chunk = readExactLimited(inp, chunkSize)
        out.write(chunk)
        // Consume CRLF after chunk.
        readLineCrlf(inp, 4)
    }
}

private fun readExactLimited(inp: InputStream, count: Int): ByteArray {
    val buf = ByteArray(count)
    var off = 0
    while (off < count) {
        val n = inp.read(buf, off, count - off)
        if (n < 0) break
        off += n
    }
    return if (off == count) buf else buf.copyOf(off)
}

private fun readToEofLimited(inp: InputStream, maxBytes: Int): ByteArray {
    val out = ByteArrayOutputStream(1024)
    val tmp = ByteArray(4096)
    while (out.size() < maxBytes) {
        val want = minOf(tmp.size, maxBytes - out.size())
        val n = inp.read(tmp, 0, want)
        if (n < 0) break
        out.write(tmp, 0, n)
    }
    return out.toByteArray()
}

private val HEX_LOWER = "0123456789abcdef".toCharArray()
private val HEX_UPPER = "0123456789ABCDEF".toCharArray()

internal fun hexLower(bytes: ByteArray): String {
    val c = CharArray(bytes.size * 2)
    for (i in bytes.indices) {
        val v = bytes[i].toInt() and 0xFF
        c[i * 2] = HEX_LOWER[v ushr 4]
        c[i * 2 + 1] = HEX_LOWER[v and 0x0F]
    }
    return String(c)
}

internal fun hexUpper(bytes: ByteArray): String {
    val c = CharArray(bytes.size * 2)
    for (i in bytes.indices) {
        val v = bytes[i].toInt() and 0xFF
        c[i * 2] = HEX_UPPER[v ushr 4]
        c[i * 2 + 1] = HEX_UPPER[v and 0x0F]
    }
    return String(c)
}
