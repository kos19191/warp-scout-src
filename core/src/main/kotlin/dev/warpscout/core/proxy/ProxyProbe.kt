package dev.warpscout.core.proxy

import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * Проверка живости прокси-сервера (этап «резервный выход»): TCP-подключение к host:port
 * и, если tls, TLS-рукопожатие с SNI из ссылки. Возвращает задержку в мс или null.
 *
 * Открытый порт сам по себе не доказывает работу выхода. HTTPS-проверка тоже не доказывает, что сервер честный: бесплатные серверы из публичных
 * подборок видят адреса назначения — приложение предупреждает об этом в интерфейсе.
 */
object ProxyProbe {

    /** Один сервер: задержка подключения (+TLS) в мс или null, если не ответил. */
    fun probe(cfg: ProxyLink.Config, timeoutMs: Int): Long? = runCatching {
        val t0 = System.nanoTime()
        val raw = Socket()
        raw.connect(InetSocketAddress(cfg.host, cfg.port), timeoutMs)
        if (cfg.tls) {
            val name = cfg.sni.ifBlank { cfg.host }
            val factory = if (cfg.insecure) {
                val trustAll = object : javax.net.ssl.X509TrustManager {
                    override fun checkClientTrusted(chain: Array<java.security.cert.X509Certificate>, authType: String) {}
                    override fun checkServerTrusted(chain: Array<java.security.cert.X509Certificate>, authType: String) {}
                    override fun getAcceptedIssuers(): Array<java.security.cert.X509Certificate> = arrayOf()
                }
                val ctx = javax.net.ssl.SSLContext.getInstance("TLS")
                ctx.init(null, arrayOf<javax.net.ssl.TrustManager>(trustAll), java.security.SecureRandom())
                ctx.socketFactory
            } else {
                javax.net.ssl.SSLSocketFactory.getDefault() as javax.net.ssl.SSLSocketFactory
            }
            val tls = factory.createSocket(raw, name, cfg.port, true) as javax.net.ssl.SSLSocket
            if (!cfg.insecure) {
                val p = tls.sslParameters
                p.endpointIdentificationAlgorithm = "HTTPS"
                tls.sslParameters = p
            }
            tls.soTimeout = timeoutMs
            tls.startHandshake()
            tls.close()
        } else {
            raw.close()
        }
        (System.nanoTime() - t0) / 1_000_000
    }.getOrNull()

    /** HTTPS-проверка через реальный VLESS/Trojan CONNECT, а не только открытого порта.
     * Проверяем сертификат контрольного сайта независимо от allowInsecure прокси.
     * Для проверки используется IPv4 сайта cloudflare.com и HTTPS-запрос к нему.
     */
    fun probeThrough(cfg: ProxyLink.Config, timeoutMs: Int,
        socketFactory: () -> Socket = { Socket() },
        resolve: (String) -> java.net.InetAddress = { java.net.InetAddress.getByName(it) },
        targetTlsFactory: javax.net.ssl.SSLSocketFactory = javax.net.ssl.SSLSocketFactory.getDefault() as javax.net.ssl.SSLSocketFactory,
    ): Long? = runCatching {
        val start = System.nanoTime()
        val raw = socketFactory()
        try {
            raw.connect(InetSocketAddress(resolve(cfg.host), cfg.port), timeoutMs)
            raw.soTimeout = timeoutMs
            val proxy: Socket = if (cfg.tls) {
                val name = cfg.sni.ifBlank { cfg.host }
                val factory = if (cfg.insecure) {
                    val trustAll = object : javax.net.ssl.X509TrustManager {
                        override fun checkClientTrusted(chain: Array<java.security.cert.X509Certificate>, authType: String) {}
                        override fun checkServerTrusted(chain: Array<java.security.cert.X509Certificate>, authType: String) {}
                        override fun getAcceptedIssuers(): Array<java.security.cert.X509Certificate> = arrayOf()
                    }
                    javax.net.ssl.SSLContext.getInstance("TLS").apply {
                        init(null, arrayOf<javax.net.ssl.TrustManager>(trustAll), java.security.SecureRandom())
                    }.socketFactory
                } else javax.net.ssl.SSLSocketFactory.getDefault() as javax.net.ssl.SSLSocketFactory
                (factory.createSocket(raw, name, cfg.port, true) as javax.net.ssl.SSLSocket).apply {
                    soTimeout = timeoutMs
                    if (!cfg.insecure) sslParameters = sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
                    startHandshake()
                }
            } else raw
            proxy.use { socket ->
                // Адрес должен принадлежать именно cloudflare.com: 1.1.1.1 — это DNS,
                // а не адрес сайта, и проверка могла ошибочно отклонить рабочий прокси.
                val address = byteArrayOf(104, 16, 132.toByte(), 229.toByte())
                val request = when (cfg.proto) {
                    ProxyLink.Proto.VLESS -> ProxyProto.vlessRequest(cfg.secret, address, 443)
                    ProxyLink.Proto.TROJAN -> ProxyProto.trojanRequest(cfg.secret, address, 443)
                }
                val input = socket.getInputStream()
                socket.getOutputStream().apply { write(request); flush() }
                // Android TLS провайдер может читать системный дескриптор сокета в обход
                // InputStream-обёртки. Прозрачный локальный мост гарантированно снимает
                // VLESS-заголовок до TLS и на Android, и на JVM; обычный Socket отдаётся TLS.
                val listener = java.net.ServerSocket()
                listener.bind(InetSocketAddress(java.net.InetAddress.getByName("127.0.0.1"), 0), 1)
                val local = Socket()
                val bridge: Socket
                try {
                    local.connect(InetSocketAddress(java.net.InetAddress.getByName("127.0.0.1"), listener.localPort), timeoutMs)
                    listener.soTimeout = timeoutMs
                    bridge = listener.accept()
                    check(bridge.port == local.localPort)
                } finally {
                    listener.close()
                }
                val upstream = Thread {
                    runCatching {
                        val from = bridge.getInputStream()
                        val to = socket.getOutputStream()
                        val buf = ByteArray(8192)
                        while (true) {
                            val n = from.read(buf)
                            if (n < 0) break
                            to.write(buf, 0, n)
                            to.flush()
                        }
                    }
                    runCatching { socket.shutdownOutput() }
                }.apply { isDaemon = true; start() }
                val downstream = Thread {
                    runCatching {
                        if (cfg.proto == ProxyLink.Proto.VLESS) {
                            check(ProxyProto.skipVlessResponse { b ->
                                var offset = 0
                                while (offset < b.size) {
                                    val n = input.read(b, offset, b.size - offset)
                                    if (n < 0) break
                                    offset += n
                                }
                                offset == b.size
                            })
                        }
                        val to = bridge.getOutputStream()
                        val buf = ByteArray(8192)
                        while (true) {
                            val n = input.read(buf)
                            if (n < 0) break
                            to.write(buf, 0, n)
                            to.flush()
                        }
                    }
                    runCatching { bridge.shutdownOutput() }
                }.apply { isDaemon = true; start() }
                try {
                (targetTlsFactory.createSocket(local, "cloudflare.com", 443, true) as javax.net.ssl.SSLSocket).use { tls ->
                    tls.soTimeout = timeoutMs
                    tls.sslParameters = tls.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
                    tls.startHandshake()
                    tls.outputStream.apply {
                        write("GET /cdn-cgi/trace HTTP/1.1\r\nHost: cloudflare.com\r\nConnection: close\r\n\r\n".toByteArray(Charsets.US_ASCII))
                        flush()
                    }
                    val line = StringBuilder()
                    while (line.length < 256) {
                        val c = tls.inputStream.read()
                        if (c < 0 || c == 10) break
                        line.append(c.toChar())
                    }
                    val status = line.toString().trim().split(' ').getOrNull(1)?.toIntOrNull()
                    check((line.startsWith("HTTP/1.1 ") || line.startsWith("HTTP/1.0 ")) && status != null && status in 200..399)
                }
                } finally {
                    runCatching { local.close() }
                    runCatching { bridge.close() }
                    runCatching { socket.close() }
                    runCatching { upstream.join(200) }
                    runCatching { downstream.join(200) }
                }
            }
            (System.nanoTime() - start) / 1_000_000
        } finally { runCatching { raw.close() } }
    }.getOrNull()

    /**
     * Проверить [candidates] параллельно, вернуть живые по возрастанию задержки (максимум [limit]).
     * Общий бюджет времени: [perTimeoutMs] + небольшой запас на потоки — вызывать вне UI-потока.
     */
    fun probeBest(
        candidates: List<ProxyLink.Config>,
        limit: Int,
        perTimeoutMs: Int = 3500,
        parallelism: Int = 12,
        socketFactory: () -> Socket = { Socket() },
        resolve: (String) -> java.net.InetAddress = { java.net.InetAddress.getByName(it) },
        progress: Progress? = null,
    ): List<Pair<ProxyLink.Config, Long>> {
        if (candidates.isEmpty() || limit <= 0) return emptyList()
        val queue = ConcurrentLinkedQueue(candidates)
        val alive = ConcurrentLinkedQueue<Pair<ProxyLink.Config, Long>>()
        val left = CountDownLatch(minOf(parallelism, candidates.size))
        val stop = java.util.concurrent.atomic.AtomicBoolean(false)
        val workers = (1..minOf(parallelism, candidates.size)).map {
            Thread {
                while (!stop.get()) {
                    val cfg = queue.poll() ?: break
                    val ms = probeThrough(cfg, perTimeoutMs, socketFactory, resolve)
                    progress?.tried?.incrementAndGet()
                    if (ms != null) {
                        progress?.ok?.incrementAndGet()
                    }
                    if (ms != null) {
                        alive += cfg to ms
                        // Хватит для выбора: дальше не долбим чужие серверы.
                        if (alive.size >= limit * 2) stop.set(true)
                    }
                }
                left.countDown()
            }.apply { isDaemon = true; start() }
        }
        // Ждём: пока не наберётся достаточно живых или пока все не пройдут (с потолком).
        val budget = perTimeoutMs.toLong() * (candidates.size / parallelism + 2) + 4000
        left.await(budget.coerceAtMost(45_000), TimeUnit.MILLISECONDS)
        stop.set(true)
        workers.forEach { runCatching { it.join(300) } }
        return alive.sortedBy { it.second }.take(limit)
    }

    /** Для прогресса в журнал: сколько из скольки уже ответили. */
    class Progress {
        val tried = AtomicInteger()
        val ok = AtomicInteger()
    }
}
