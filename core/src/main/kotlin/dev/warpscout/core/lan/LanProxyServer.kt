package dev.warpscout.core.lan

import java.io.Closeable
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.ConnectException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.NoRouteToHostException
import java.net.ServerSocket
import java.net.Socket
import java.net.UnknownHostException
import java.security.MessageDigest
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Semaphore
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * Локальный TCP-прокси на чистом Kotlin:
 * - **SOCKS5** (RFC 1928 `CONNECT`, без пароля или RFC 1929 логин/пароль; UDP не поддерживается);
 * - **HTTP** (`CONNECT`, обычный HTTP `GET`/`POST`/… с `Proxy-Authorization: Basic`);
 * - Служебные локальные маршруты на HTTP-порту (без авторизации и **без** раскрытия пароля):
 *   `/` (памятка подключения) и `/proxy.pac` (автонастройка прокси).
 *
 * Все счётчики клиентов хранятся только в оперативной памяти.
 */
class LanProxyServer(
    initialConfig: LanProxyConfig,
    initialRouter: LanDomainRouter,
    private val dialer: Dialer,
    private val env: () -> EnvSnapshot = { EnvSnapshot() },
    private val onStatus: (LanProxyStatus) -> Unit = {},
    private val log: (String) -> Unit = {},
    private val protectClient: (Socket) -> Boolean = { true },
    private val maxConnections: Int = DEFAULT_MAX_CONNECTIONS,
    private val dialTimeoutMs: Int = DEFAULT_DIAL_TIMEOUT_MS,
    private val headTimeoutMs: Int = DEFAULT_HEAD_TIMEOUT_MS,
) {
    interface Upstream : Closeable {
        val input: InputStream
        val output: OutputStream
        fun shutdownOutput() {}
    }

    fun interface Dialer {
        fun open(
            host: String,
            port: Int,
            decision: LanDomainRouter.Decision,
            config: LanProxyConfig,
            timeoutMs: Int,
            isAlive: () -> Boolean,
        ): Upstream
    }

    data class EnvSnapshot(
        val fullTunnel: Boolean = true,
        val operaReady: Boolean = false,
        val secondReady: Boolean = false,
    )

    private val configRef = AtomicReference(initialConfig)
    private val routerRef = AtomicReference(initialRouter)
    private val running = AtomicBoolean(false)
    private val startingOrStoppedLock = Any()

    private val activeHandles = ConcurrentHashMap.newKeySet<Closeable>()
    private val permits = Semaphore(maxConnections.coerceIn(4, 256))
    private val activeConns = AtomicInteger(0)
    private val totalConns = AtomicLong(0L)
    private val totalUp = AtomicLong(0L)
    private val totalDown = AtomicLong(0L)
    private val lastEmitMs = AtomicLong(0L)
    private val clients = ConcurrentHashMap<String, ClientCounter>()

    private var socksServer: ServerSocket? = null
    private var httpServer: ServerSocket? = null
    private var pool: ExecutorService? = null
    private var ownIps: Set<String> = emptySet()

    @Volatile
    var boundSocksPort: Int = 0
        private set

    @Volatile
    var boundHttpPort: Int = 0
        private set

    @Volatile
    var lastError: String = ""
        private set

    val isRunning: Boolean get() = running.get()

    val currentConfig: LanProxyConfig get() = configRef.get()

    fun start(ephemeralSocksForTest: Boolean = false, ephemeralHttpForTest: Boolean = false): Boolean {
        synchronized(startingOrStoppedLock) {
            if (running.get()) return true
            val cfg = configRef.get()
            val wantSocks = ephemeralSocksForTest || cfg.socksPort in LanProxyConfig.MIN_PORT..LanProxyConfig.MAX_PORT
            val wantHttp = ephemeralHttpForTest || cfg.httpPort in LanProxyConfig.MIN_PORT..LanProxyConfig.MAX_PORT
            if (!wantSocks && !wantHttp) {
                lastError = "Не задан ни один порт"
                emitStatus(force = true)
                return false
            }
            var sSock: ServerSocket? = null
            var hSock: ServerSocket? = null
            try {
                if (wantSocks) {
                    val p = if (ephemeralSocksForTest) 0 else cfg.socksPort
                    sSock = ServerSocket().apply {
                        reuseAddress = true
                        bind(InetSocketAddress(p), 64)
                    }
                }
                if (wantHttp) {
                    val p = if (ephemeralHttpForTest) 0 else cfg.httpPort
                    hSock = ServerSocket().apply {
                        reuseAddress = true
                        bind(InetSocketAddress(p), 64)
                    }
                }
            } catch (t: Throwable) {
                runCatching { sSock?.close() }
                runCatching { hSock?.close() }
                lastError = "Не удалось открыть порт: ${t.message ?: t.javaClass.simpleName}"
                log("LAN-прокси: $lastError")
                emitStatus(force = true)
                return false
            }

            ownIps = collectOwnIps()
            socksServer = sSock
            httpServer = hSock
            boundSocksPort = sSock?.localPort ?: 0
            boundHttpPort = hSock?.localPort ?: 0
            lastError = ""
            val seq = AtomicInteger(0)
            val exec = ThreadPoolExecutor(
                0,
                maxConnections.coerceIn(4, 256) * 2 + 8,
                30L,
                TimeUnit.SECONDS,
                SynchronousQueue(),
                { r ->
                    Thread(r, "warpscout-lan-${seq.incrementAndGet()}").apply { isDaemon = true }
                },
            )
            pool = exec
            running.set(true)

            if (sSock != null) {
                Thread({ acceptLoop(sSock, isHttp = false) }, "warpscout-lan-socks").apply {
                    isDaemon = true
                    start()
                }
            }
            if (hSock != null) {
                Thread({ acceptLoop(hSock, isHttp = true) }, "warpscout-lan-http").apply {
                    isDaemon = true
                    start()
                }
            }
            log(
                "LAN-прокси: запущен (" +
                    listOfNotNull(
                        if (boundSocksPort > 0) "SOCKS5 :$boundSocksPort" else null,
                        if (boundHttpPort > 0) "HTTP/PAC :$boundHttpPort" else null,
                    ).joinToString(", ") +
                    (if (cfg.noAuth) ", без пароля" else ", с паролем") +
                    ")"
            )
            emitStatus(force = true)
            return true
        }
    }

    /** Обновляет настройки и таблицу доменов на лету (без переоткрытия портов и разрыва активных сессий). */
    fun updateConfig(newConfig: LanProxyConfig, newRouter: LanDomainRouter? = null) {
        configRef.set(newConfig)
        if (newRouter != null) routerRef.set(newRouter)
        ownIps = collectOwnIps()
        emitStatus(force = true)
    }

    fun resetStats() {
        clients.clear()
        totalConns.set(0L)
        totalUp.set(0L)
        totalDown.set(0L)
        emitStatus(force = true)
    }

    fun stop() {
        val hadRunning: Boolean
        val sSock: ServerSocket?
        val hSock: ServerSocket?
        val exec: ExecutorService?
        val handles: List<Closeable>
        synchronized(startingOrStoppedLock) {
            hadRunning = running.getAndSet(false)
            sSock = socksServer
            socksServer = null
            hSock = httpServer
            httpServer = null
            boundSocksPort = 0
            boundHttpPort = 0
            exec = pool
            pool = null
            handles = activeHandles.toList()
            activeHandles.clear()
        }
        runCatching { sSock?.close() }
        runCatching { hSock?.close() }
        for (h in handles) runCatching { h.close() }
        runCatching { exec?.shutdownNow() }
        activeConns.set(0)
        for (c in clients.values) c.active.set(0)
        if (hadRunning) {
            log("LAN-прокси: остановлен")
            emitStatus(force = true)
        }
    }

    fun snapshot(): LanProxyStatus {
        val router = routerRef.get()
        val e = env()
        val list = clients.entries
            .map { (ip, c) ->
                LanClientStat(
                    ip = ip,
                    active = c.active.get().coerceAtLeast(0),
                    total = c.total.get(),
                    bytesUp = c.up.get(),
                    bytesDown = c.down.get(),
                    lastSeenMs = c.lastSeenMs.get(),
                    lastProto = c.lastProto.get(),
                )
            }
            .sortedWith(compareByDescending<LanClientStat> { it.active > 0 }.thenByDescending { it.lastSeenMs })
            .take(MAX_REPORTED_CLIENTS)
        return LanProxyStatus(
            running = running.get(),
            socksPort = boundSocksPort,
            httpPort = boundHttpPort,
            error = lastError,
            activeConnections = activeConns.get().coerceAtLeast(0),
            totalConnections = totalConns.get(),
            bytesUp = totalUp.get(),
            bytesDown = totalDown.get(),
            proxyDomains = router.proxyDomains.size,
            directDomains = router.directDomains.size,
            secondDomains = router.secondDomains.size,
            fullTunnel = e.fullTunnel,
            operaReady = e.operaReady,
            secondReady = e.secondReady,
            updatedAtMs = System.currentTimeMillis(),
            clients = list,
        )
    }

    fun emitStatus(force: Boolean = false) {
        val now = System.currentTimeMillis()
        if (!force) {
            val prev = lastEmitMs.get()
            if (now - prev < STATUS_THROTTLE_MS) return
            if (!lastEmitMs.compareAndSet(prev, now)) return
        } else {
            lastEmitMs.set(now)
        }
        runCatching { onStatus(snapshot()) }
    }

    private fun acceptLoop(server: ServerSocket, isHttp: Boolean) {
        while (running.get() && !server.isClosed) {
            val client = try {
                server.accept()
            } catch (_: Throwable) {
                if (!running.get() || server.isClosed) break
                continue
            }
            val cfg = configRef.get()
            if (cfg.lanOnly && !LanProxyConfig.isLanAddress(client.inetAddress)) {
                runCatching { client.close() }
                continue
            }
            if (!permits.tryAcquire()) {
                runCatching { client.close() }
                continue
            }
            runCatching { protectClient(client) }
            val exec = pool
            if (exec == null || !running.get()) {
                permits.release()
                runCatching { client.close() }
                continue
            }
            try {
                exec.execute {
                    handleClient(client, isHttp)
                }
            } catch (_: Throwable) {
                permits.release()
                runCatching { client.close() }
            }
        }
    }

    private fun handleClient(client: Socket, isHttp: Boolean) {
        val ip = LanProxyConfig.normalizeClientIp(client.inetAddress)
        val proto = if (isHttp) "HTTP" else "SOCKS5"
        val counter = clients.computeIfAbsent(ip) {
            // Ограничиваем размер таблицы клиентов при большом количестве уникальных IP.
            if (clients.size >= MAX_TRACKED_CLIENTS) evictOldestClient()
            ClientCounter()
        }
        val isNewClient = counter.total.get() == 0L
        counter.active.incrementAndGet()
        counter.total.incrementAndGet()
        counter.lastSeenMs.set(System.currentTimeMillis())
        counter.lastProto.set(proto)
        activeConns.incrementAndGet()
        totalConns.incrementAndGet()
        activeHandles.add(client)
        emitStatus(force = isNewClient)

        try {
            runCatching {
                client.tcpNoDelay = true
                client.soTimeout = headTimeoutMs
            }
            if (isHttp) {
                handleHttp(client, counter)
            } else {
                handleSocks5(client, counter)
            }
        } catch (_: Throwable) {
            // Тихо закрываем: разрыв со стороны клиента или тайм-аут рукопожатия — штатная ситуация.
        } finally {
            activeHandles.remove(client)
            runCatching { client.close() }
            counter.active.decrementAndGet()
            counter.lastSeenMs.set(System.currentTimeMillis())
            activeConns.decrementAndGet()
            permits.release()
            emitStatus(force = false)
        }
    }

    private fun evictOldestClient() {
        var oldestKey: String? = null
        var oldestMs = Long.MAX_VALUE
        for ((k, v) in clients) {
            if (v.active.get() > 0) continue
            val ts = v.lastSeenMs.get()
            if (ts < oldestMs) {
                oldestMs = ts
                oldestKey = k
            }
        }
        if (oldestKey != null) clients.remove(oldestKey)
    }

    // ------------------------------------------------------------------ SOCKS5

    private fun handleSocks5(client: Socket, counter: ClientCounter) {
        val input = client.getInputStream()
        val output = client.getOutputStream()
        val ver = input.read()
        if (ver != 0x05) return
        val nMethods = input.read()
        if (nMethods !in 1..255) return
        val methods = ByteArray(nMethods)
        readFully(input, methods, 0, nMethods)

        val cfg = configRef.get()
        val needAuth = cfg.authRequired
        var offersNone = false
        var offersUserPass = false
        for (m in methods) {
            when (m.toInt() and 0xFF) {
                0x00 -> offersNone = true
                0x02 -> offersUserPass = true
            }
        }
        if (needAuth) {
            if (!offersUserPass) {
                output.write(byteArrayOf(0x05, 0xFF.toByte()))
                output.flush()
                return
            }
            output.write(byteArrayOf(0x05, 0x02))
            output.flush()
            if (!verifySocks5Auth(input, output, cfg)) return
        } else if (offersNone) {
            output.write(byteArrayOf(0x05, 0x00))
            output.flush()
        } else {
            output.write(byteArrayOf(0x05, 0xFF.toByte()))
            output.flush()
            return
        }

        val req = ByteArray(4)
        readFully(input, req, 0, 4)
        if (req[0].toInt() != 0x05) return
        val cmd = req[1].toInt() and 0xFF
        val atyp = req[3].toInt() and 0xFF
        val host = when (atyp) {
            0x01 -> {
                val b = ByteArray(4)
                readFully(input, b, 0, 4)
                "${b[0].toInt() and 0xFF}.${b[1].toInt() and 0xFF}.${b[2].toInt() and 0xFF}.${b[3].toInt() and 0xFF}"
            }
            0x03 -> {
                val len = input.read()
                if (len !in 1..255) return
                val b = ByteArray(len)
                readFully(input, b, 0, len)
                String(b, Charsets.UTF_8)
            }
            0x04 -> {
                val b = ByteArray(16)
                readFully(input, b, 0, 16)
                InetAddress.getByAddress(b).hostAddress ?: return
            }
            else -> {
                sendSocks5Reply(output, 0x08) // Address type not supported
                return
            }
        }
        val portBytes = ByteArray(2)
        readFully(input, portBytes, 0, 2)
        val port = ((portBytes[0].toInt() and 0xFF) shl 8) or (portBytes[1].toInt() and 0xFF)

        if (cmd != 0x01) {
            sendSocks5Reply(output, 0x07) // Command not supported (BIND / UDP ASSOCIATE)
            return
        }
        if (port !in 1..65535 || isForbiddenTarget(host, port)) {
            sendSocks5Reply(output, 0x02) // Connection not allowed by ruleset
            return
        }

        val upstream = try {
            openUpstream(host, port, cfg)
        } catch (t: Throwable) {
            sendSocks5Reply(output, mapSocks5Error(t))
            return
        }
        activeHandles.add(upstream)
        try {
            sendSocks5Reply(output, 0x00)
            runCatching { client.soTimeout = 0 }
            relay(client, input, output, upstream, null, 0, counter)
        } finally {
            activeHandles.remove(upstream)
            runCatching { upstream.close() }
        }
    }

    private fun verifySocks5Auth(input: InputStream, output: OutputStream, cfg: LanProxyConfig): Boolean {
        val subVer = input.read()
        if (subVer != 0x01) {
            output.write(byteArrayOf(0x01, 0x01))
            output.flush()
            return false
        }
        val uLen = input.read()
        if (uLen !in 0..255) return false
        val uBytes = ByteArray(uLen)
        if (uLen > 0) readFully(input, uBytes, 0, uLen)
        val pLen = input.read()
        if (pLen !in 0..255) return false
        val pBytes = ByteArray(pLen)
        if (pLen > 0) readFully(input, pBytes, 0, pLen)
        val ok = constantTimeEquals(uBytes, cfg.username.toByteArray(Charsets.UTF_8)) &&
            constantTimeEquals(pBytes, cfg.password.toByteArray(Charsets.UTF_8))
        output.write(byteArrayOf(0x01, if (ok) 0x00 else 0x01))
        output.flush()
        return ok
    }

    private fun sendSocks5Reply(output: OutputStream, code: Int) {
        output.write(byteArrayOf(0x05, code.toByte(), 0x00, 0x01, 0, 0, 0, 0, 0, 0))
        output.flush()
    }

    private fun mapSocks5Error(t: Throwable): Int = when (t) {
        is ConnectException -> 0x05
        is UnknownHostException -> 0x04
        is NoRouteToHostException -> 0x03
        else -> 0x01
    }

    // -------------------------------------------------------------------- HTTP

    private class HttpHead(
        val method: String,
        val target: String,
        val version: String,
        val headers: List<Pair<String, String>>,
        val leftover: ByteArray,
        val leftoverLen: Int,
    ) {
        fun header(name: String): String? =
            headers.firstOrNull { it.first.equals(name, ignoreCase = true) }?.second
    }

    private fun handleHttp(client: Socket, counter: ClientCounter) {
        val input = client.getInputStream()
        val output = client.getOutputStream()
        val head = readHttpHead(input) ?: return
        val cfg = configRef.get()

        // Прямой браузерный запрос к нашему HTTP-порту: отдаём `/` и `/proxy.pac` без авторизации (и без пароля).
        if (head.target.startsWith("/") && (head.method == "GET" || head.method == "HEAD")) {
            serveLocalPage(client, output, head, cfg)
            return
        }

        if (cfg.authRequired && !verifyHttpBasicAuth(head.header("Proxy-Authorization"), cfg)) {
            writeHttpSimple(
                output,
                "407 Proxy Authentication Required",
                "text/plain; charset=utf-8",
                "Proxy authentication required\n",
                extraHeaders = listOf("Proxy-Authenticate: Basic realm=\"WilyScout LAN\""),
            )
            return
        }

        if (head.method.equals("CONNECT", ignoreCase = true)) {
            val (host, port) = parseHostPort(head.target, defaultPort = 443) ?: run {
                writeHttpSimple(output, "400 Bad Request", "text/plain; charset=utf-8", "Bad CONNECT target\n")
                return
            }
            if (isForbiddenTarget(host, port)) {
                writeHttpSimple(output, "403 Forbidden", "text/plain; charset=utf-8", "Target not allowed\n")
                return
            }
            val upstream = try {
                openUpstream(host, port, cfg)
            } catch (t: Throwable) {
                writeHttpSimple(output, "502 Bad Gateway", "text/plain; charset=utf-8", "Upstream failed\n")
                return
            }
            activeHandles.add(upstream)
            try {
                val resp = "HTTP/1.1 200 Connection Established\r\nProxy-Agent: WilyScout-LAN\r\n\r\n"
                    .toByteArray(Charsets.ISO_8859_1)
                output.write(resp)
                output.flush()
                runCatching { client.soTimeout = 0 }
                relay(client, input, output, upstream, head.leftover, head.leftoverLen, counter)
            } finally {
                activeHandles.remove(upstream)
                runCatching { upstream.close() }
            }
            return
        }

        // Обычный HTTP-прокси (http://host[:port]/path).
        val parsed = parseAbsoluteHttpUrl(head.target, head.header("Host")) ?: run {
            writeHttpSimple(output, "400 Bad Request", "text/plain; charset=utf-8", "Unsupported proxy request\n")
            return
        }
        val (host, port, pathAndQuery) = parsed
        if (isForbiddenTarget(host, port)) {
            writeHttpSimple(output, "403 Forbidden", "text/plain; charset=utf-8", "Target not allowed\n")
            return
        }
        val upstream = try {
            openUpstream(host, port, cfg)
        } catch (_: Throwable) {
            writeHttpSimple(output, "502 Bad Gateway", "text/plain; charset=utf-8", "Upstream failed\n")
            return
        }
        activeHandles.add(upstream)
        try {
            val reqBuf = buildString {
                append(head.method).append(' ').append(pathAndQuery).append(" HTTP/1.1\r\n")
                var hasHost = false
                for ((k, v) in head.headers) {
                    val low = k.lowercase()
                    if (low == "proxy-authorization" || low == "proxy-connection" || low == "connection" || low == "keep-alive") {
                        continue
                    }
                    if (low == "host") hasHost = true
                    append(k).append(": ").append(v).append("\r\n")
                }
                if (!hasHost) {
                    val hostHdr = if (port == 80) LanProxyConfig.formatHost(host) else "${LanProxyConfig.formatHost(host)}:$port"
                    append("Host: ").append(hostHdr).append("\r\n")
                }
                append("Connection: close\r\n\r\n")
            }.toByteArray(Charsets.ISO_8859_1)
            upstream.output.write(reqBuf)
            upstream.output.flush()
            addBytesUp(counter, reqBuf.size.toLong())
            runCatching { client.soTimeout = 0 }
            relay(client, input, output, upstream, head.leftover, head.leftoverLen, counter)
        } finally {
            activeHandles.remove(upstream)
            runCatching { upstream.close() }
        }
    }

    private fun serveLocalPage(client: Socket, output: OutputStream, head: HttpHead, cfg: LanProxyConfig) {
        val path = head.target.substringBefore('?')
        val headOnly = head.method == "HEAD"
        val fallbackIp = LanProxyConfig.normalizeClientIp(client.localAddress)
        val rawHostHdr = head.header("Host")?.takeIf { it.isNotBlank() }
            ?: "${LanProxyConfig.formatHost(fallbackIp)}:$boundHttpPort"
        val cleanHost = LanDomainRouter.sanitizeHostPort(rawHostHdr)
        val safeHostPort = if (':' in cleanHost.substringAfterLast(']')) cleanHost else "$cleanHost:$boundHttpPort"
        val safeHostOnly = extractHostFromHostPort(safeHostPort).ifEmpty { fallbackIp }
        val escHost = htmlEscape(safeHostOnly)
        val escHostPort = htmlEscape(safeHostPort)

        when (path) {
            "/proxy.pac" -> {
                val pac = routerRef.get().buildPac(safeHostPort, cfg)
                writeHttpSimple(
                    output,
                    "200 OK",
                    "application/x-ns-proxy-autoconfig; charset=utf-8",
                    if (headOnly) "" else pac,
                    contentLengthOverride = pac.toByteArray(Charsets.UTF_8).size,
                )
            }
            "/", "/index.html" -> {
                val authNote = if (cfg.authRequired) {
                    "Требуются логин и пароль — посмотрите их на экране телефона в WilyScout Opera (на этой странице пароль скрыт). Системные настройки прокси (Android, iOS, Windows) логин/пароль не передают: для них отключите пароль или подключайтесь из Telegram/Firefox."
                } else {
                    "Авторизация отключена (открытый прокси в этой локальной сети)."
                }
                val modeNote = if (cfg.mode == LanProxyConfig.MODE_ALL) {
                    "весь внешний трафик"
                } else {
                    "по спискам и сайтам WilyScout"
                }
                val exitNote = when (cfg.exit) {
                    LanProxyConfig.EXIT_WARP -> "WARP"
                    LanProxyConfig.EXIT_OPERA -> "Opera VPN"
                    LanProxyConfig.EXIT_SECOND -> "второй выход"
                    else -> "авто по конфигу"
                }
                val socksLine = if (boundSocksPort > 0) "<code>$escHost:$boundSocksPort</code>" else "выключен"
                val httpLine = if (boundHttpPort > 0) "<code>$escHost:$boundHttpPort</code>" else "выключен"
                val html = """
                    <!doctype html>
                    <html lang="ru">
                    <head>
                    <meta charset="utf-8">
                    <meta name="viewport" content="width=device-width,initial-scale=1">
                    <title>WilyScout LAN Proxy</title>
                    <style>
                    body{font-family:system-ui,-apple-system,sans-serif;max-width:640px;margin:24px auto;padding:0 16px;line-height:1.5;background:#111418;color:#e6edf3}
                    .card{background:#1b2028;border:1px solid #30363d;border-radius:12px;padding:16px;margin:14px 0}
                    h1{font-size:1.3rem;margin:0 0 6px}h2{font-size:1rem;margin:0 0 8px;color:#8cc8ff}
                    code{background:#0d1117;padding:2px 6px;border-radius:6px;word-break:break-all}
                    a.btn{display:inline-block;background:#2f81f7;color:#fff;text-decoration:none;padding:10px 14px;border-radius:8px;margin-top:6px}
                    .muted{color:#9aa4b2;font-size:.9rem}
                    ul{padding-left:20px;margin:6px 0}
                    </style>
                    </head>
                    <body>
                    <h1>WilyScout Opera — LAN-прокси</h1>
                    <p class="muted">Режим: $modeNote · выход: $exitNote · только TCP</p>
                    <p class="muted">Это прокси, а не раздача всего трафика: подключаются только приложения, настроенные на этот прокси.</p>
                    <div class="card">
                    <h2>Адреса</h2>
                    <p>HTTP / HTTPS: $httpLine<br>SOCKS5: $socksLine</p>
                    <p>PAC-файл: <code>http://$escHostPort/proxy.pac</code></p>
                    <a class="btn" href="/proxy.pac">Открыть / скачать proxy.pac</a>
                    <p class="muted" style="margin-top:10px">$authNote</p>
                    </div>
                    <div class="card">
                    <h2>Как подключиться</h2>
                    <ul>
                    <li><b>Android (Wi-Fi):</b> Настройки → Wi-Fi → ваша сеть → Прокси → Вручную (<code>$escHost</code>, порт <code>$boundHttpPort</code>) или Автонастройка (URL PAC выше).</li>
                    <li><b>iPhone / iPad:</b> Настройки → Wi-Fi → (i) → Настройка прокси → Вручную или Авто.</li>
                    <li><b>Windows:</b> Параметры → Сеть и интернет → Прокси: только HTTP или PAC — SOCKS5 и логин/пароль там не настраиваются; для SOCKS5 используйте браузер/приложение (Firefox и т.п.).</li>
                    <li><b>macOS:</b> Системные настройки → Сеть → Прокси: HTTP или SOCKS5, логин/пароль поддерживаются.</li>
                    <li><b>Telegram:</b> отсканируйте QR-код на вкладке «Telegram» на телефоне или введите SOCKS5 вручную.</li>
                    </ul>
                    </div>
                    </body>
                    </html>
                """.trimIndent()
                writeHttpSimple(
                    output,
                    "200 OK",
                    "text/html; charset=utf-8",
                    if (headOnly) "" else html,
                    contentLengthOverride = html.toByteArray(Charsets.UTF_8).size,
                )
            }
            else -> {
                writeHttpSimple(output, "404 Not Found", "text/plain; charset=utf-8", "Not found\n")
            }
        }
    }

    private fun writeHttpSimple(
        output: OutputStream,
        status: String,
        contentType: String,
        body: String,
        extraHeaders: List<String> = emptyList(),
        contentLengthOverride: Int? = null,
    ) {
        val bodyBytes = body.toByteArray(Charsets.UTF_8)
        val len = contentLengthOverride ?: bodyBytes.size
        val header = buildString {
            append("HTTP/1.1 ").append(status).append("\r\n")
            append("Content-Type: ").append(contentType).append("\r\n")
            append("Content-Length: ").append(len).append("\r\n")
            append("Cache-Control: no-store\r\n")
            append("Connection: close\r\n")
            for (h in extraHeaders) append(h).append("\r\n")
            append("\r\n")
        }.toByteArray(Charsets.ISO_8859_1)
        output.write(header)
        if (bodyBytes.isNotEmpty()) output.write(bodyBytes)
        output.flush()
    }

    private fun readHttpHead(input: InputStream): HttpHead? {
        val buf = ByteArray(MAX_HEAD_BYTES)
        var total = 0
        var headerEnd = -1
        var sepLen = 0
        while (total < MAX_HEAD_BYTES) {
            val n = input.read(buf, total, MAX_HEAD_BYTES - total)
            if (n <= 0) return null
            val scanStart = (total - 3).coerceAtLeast(0)
            total += n
            for (i in scanStart until total) {
                if (i + 3 < total && buf[i] == '\r'.code.toByte() && buf[i + 1] == '\n'.code.toByte() &&
                    buf[i + 2] == '\r'.code.toByte() && buf[i + 3] == '\n'.code.toByte()
                ) {
                    headerEnd = i
                    sepLen = 4
                    break
                }
                if (i + 1 < total && buf[i] == '\n'.code.toByte() && buf[i + 1] == '\n'.code.toByte()) {
                    headerEnd = i
                    sepLen = 2
                    break
                }
            }
            if (headerEnd >= 0) break
        }
        if (headerEnd <= 0) return null

        val headText = String(buf, 0, headerEnd, Charsets.ISO_8859_1)
        val lines = headText.split('\n').map { it.trimEnd('\r') }
        val first = lines.firstOrNull()?.trim().orEmpty()
        val parts = first.split(' ')
        if (parts.size < 3) return null
        val method = parts[0].uppercase()
        val target = parts[1]
        val version = parts[2]
        val headers = ArrayList<Pair<String, String>>(lines.size.coerceAtMost(MAX_HEADERS))
        for (idx in 1 until lines.size) {
            val line = lines[idx]
            if (line.isEmpty()) continue
            if (headers.size >= MAX_HEADERS) return null
            val colon = line.indexOf(':')
            if (colon <= 0) continue
            headers.add(line.substring(0, colon).trim() to line.substring(colon + 1).trim())
        }
        val bodyStart = headerEnd + sepLen
        val leftoverLen = total - bodyStart
        val leftover = if (leftoverLen > 0) buf.copyOfRange(bodyStart, total) else EMPTY_BYTES
        return HttpHead(method, target, version, headers, leftover, leftoverLen)
    }

    private fun verifyHttpBasicAuth(header: String?, cfg: LanProxyConfig): Boolean {
        if (header == null) return false
        val trimmed = header.trim()
        if (trimmed.length < 7 || !trimmed.regionMatches(0, "Basic ", 0, 6, ignoreCase = true)) return false
        val decoded = runCatching { Base64.getDecoder().decode(trimmed.substring(6).trim()) }.getOrNull() ?: return false
        val expected = "${cfg.username}:${cfg.password}".toByteArray(Charsets.UTF_8)
        return constantTimeEquals(decoded, expected)
    }

    // ------------------------------------------------------------- routing/io

    private fun openUpstream(host: String, port: Int, cfg: LanProxyConfig): Upstream {
        val e = env()
        val decision = routerRef.get().decide(host, cfg, hasSecondExit = e.secondReady)
        return dialer.open(host, port, decision, cfg, dialTimeoutMs) { running.get() }
    }

    private fun isForbiddenTarget(host: String, port: Int): Boolean {
        if (LanDomainRouter.isLoopbackOrUnspecifiedHost(host)) return true
        val norm = LanDomainRouter.normalizeHost(host)
        if ((port == boundSocksPort && boundSocksPort > 0) || (port == boundHttpPort && boundHttpPort > 0)) {
            if (norm in ownIps) return true
        }
        return false
    }

    private fun relay(
        client: Socket,
        clientIn: InputStream,
        clientOut: OutputStream,
        upstream: Upstream,
        leftover: ByteArray?,
        leftoverLen: Int,
        counter: ClientCounter,
    ) {
        if (leftover != null && leftoverLen > 0) {
            upstream.output.write(leftover, 0, leftoverLen)
            upstream.output.flush()
            addBytesUp(counter, leftoverLen.toLong())
        }
        val exec = pool ?: return
        val upFuture = try {
            exec.submit {
                val buf = ByteArray(RELAY_BUF_SIZE)
                try {
                    while (running.get()) {
                        val n = clientIn.read(buf)
                        if (n < 0) {
                            runCatching { upstream.shutdownOutput() }
                            break
                        }
                        if (n > 0) {
                            upstream.output.write(buf, 0, n)
                            upstream.output.flush()
                            addBytesUp(counter, n.toLong())
                        }
                    }
                } catch (_: Throwable) {
                    runCatching { upstream.close() }
                }
            }
        } catch (_: Throwable) {
            return
        }

        val buf = ByteArray(RELAY_BUF_SIZE)
        try {
            while (running.get()) {
                val n = upstream.input.read(buf)
                if (n < 0) {
                    runCatching { client.shutdownOutput() }
                    break
                }
                if (n > 0) {
                    clientOut.write(buf, 0, n)
                    clientOut.flush()
                    addBytesDown(counter, n.toLong())
                }
            }
        } catch (_: Throwable) {
            runCatching { client.close() }
        } finally {
            runCatching { upFuture.get(1500L, TimeUnit.MILLISECONDS) }
            if (!upFuture.isDone) {
                runCatching { client.close() }
                runCatching { upstream.close() }
                upFuture.cancel(true)
            }
        }
    }

    private fun addBytesUp(counter: ClientCounter, n: Long) {
        if (n <= 0L) return
        counter.up.addAndGet(n)
        counter.lastSeenMs.set(System.currentTimeMillis())
        totalUp.addAndGet(n)
        emitStatus(force = false)
    }

    private fun addBytesDown(counter: ClientCounter, n: Long) {
        if (n <= 0L) return
        counter.down.addAndGet(n)
        counter.lastSeenMs.set(System.currentTimeMillis())
        totalDown.addAndGet(n)
        emitStatus(force = false)
    }

    private class ClientCounter {
        val active = AtomicInteger(0)
        val total = AtomicLong(0L)
        val up = AtomicLong(0L)
        val down = AtomicLong(0L)
        val lastSeenMs = AtomicLong(System.currentTimeMillis())
        val lastProto = AtomicReference("")
    }

    companion object {
        const val DEFAULT_MAX_CONNECTIONS = 96
        const val DEFAULT_DIAL_TIMEOUT_MS = 12_000
        const val DEFAULT_HEAD_TIMEOUT_MS = 15_000
        private const val MAX_HEAD_BYTES = 16 * 1024
        private const val MAX_HEADERS = 100
        private const val RELAY_BUF_SIZE = 32 * 1024
        private const val STATUS_THROTTLE_MS = 1_000L
        private const val MAX_TRACKED_CLIENTS = 128
        private const val MAX_REPORTED_CLIENTS = 32
        private val EMPTY_BYTES = ByteArray(0)

        private fun readFully(input: InputStream, dst: ByteArray, offset: Int, len: Int) {
            var pos = offset
            val end = offset + len
            while (pos < end) {
                val n = input.read(dst, pos, end - pos)
                if (n < 0) throw EOFException("Unexpected EOF")
                pos += n
            }
        }

        private fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean = MessageDigest.isEqual(a, b)

        internal fun parseHostPort(raw: String, defaultPort: Int): Pair<String, Int>? {
            val s = raw.trim()
            if (s.isEmpty() || ' ' in s || '\r' in s || '\n' in s) return null
            if (s.startsWith("[")) {
                val close = s.indexOf(']')
                if (close <= 1) return null
                val host = s.substring(1, close)
                val rest = s.substring(close + 1)
                if (rest.isEmpty()) return host to defaultPort
                if (!rest.startsWith(":")) return null
                val port = rest.substring(1).toIntOrNull() ?: return null
                return if (port in 1..65535) host to port else null
            }
            val colon = s.lastIndexOf(':')
            if (colon < 0) return s to defaultPort
            if (s.indexOf(':') != colon) return null // Голый IPv6 без скобок недопустим.
            val host = s.substring(0, colon)
            val port = s.substring(colon + 1).toIntOrNull() ?: return null
            return if (host.isNotEmpty() && port in 1..65535) host to port else null
        }

        internal fun parseAbsoluteHttpUrl(target: String, @Suppress("UNUSED_PARAMETER") hostHeader: String?): Triple<String, Int, String>? {
            val low = target.lowercase()
            if (!low.startsWith("http://")) return null
            val rest = target.substring(7)
            val slash = rest.indexOf('/')
            val authority = if (slash >= 0) rest.substring(0, slash) else rest
            val path = if (slash >= 0) rest.substring(slash) else "/"
            val (host, port) = parseHostPort(authority, 80) ?: return null
            return Triple(host, port, path)
        }

        private fun extractHostFromHostPort(hostPort: String): String {
            if (hostPort.startsWith("[")) {
                val close = hostPort.indexOf(']')
                return if (close > 1) hostPort.substring(0, close + 1) else hostPort
            }
            val colon = hostPort.lastIndexOf(':')
            return if (colon > 0 && hostPort.indexOf(':') == colon) hostPort.substring(0, colon) else hostPort
        }

        private fun htmlEscape(s: String): String = buildString(s.length) {
            for (c in s) {
                when (c) {
                    '<' -> append("&lt;")
                    '>' -> append("&gt;")
                    '&' -> append("&amp;")
                    '"' -> append("&quot;")
                    '\'' -> append("&#39;")
                    else -> append(c)
                }
            }
        }

        private fun collectOwnIps(): Set<String> {
            val out = HashSet<String>()
            runCatching {
                val ifaces = NetworkInterface.getNetworkInterfaces() ?: return@runCatching
                while (ifaces.hasMoreElements()) {
                    val nif = ifaces.nextElement()
                    val addrs = nif.inetAddresses
                    while (addrs.hasMoreElements()) {
                        val a = addrs.nextElement()
                        out.add(LanProxyConfig.normalizeClientIp(a).lowercase())
                    }
                }
            }
            return out
        }

        /** Оборачивает обычный TCP-[Socket] в [Upstream] с дополнительным callback при закрытии (например, `unpinAddr`). */
        fun wrapSocket(socket: Socket, onClose: () -> Unit = {}): Upstream = object : Upstream {
            override val input: InputStream = socket.getInputStream()
            override val output: OutputStream = socket.getOutputStream()
            override fun shutdownOutput() {
                runCatching { socket.shutdownOutput() }
            }
            override fun close() {
                try {
                    runCatching { socket.close() }
                } finally {
                    runCatching { onClose() }
                }
            }
        }
    }
}
