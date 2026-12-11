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
 * Это проверка «сервер отвечает как прокси», а не «он честный»: бесплатные серверы из публичных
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

    /**
     * Проверить [candidates] параллельно, вернуть живые по возрастанию задержки (максимум [limit]).
     * Общий бюджет времени: [perTimeoutMs] + небольшой запас на потоки — вызывать вне UI-потока.
     */
    fun probeBest(
        candidates: List<ProxyLink.Config>,
        limit: Int,
        perTimeoutMs: Int = 3500,
        parallelism: Int = 12,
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
                    val ms = probe(cfg, perTimeoutMs)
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
