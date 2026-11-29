package dev.warpscout.core.tune

import dev.warpscout.core.net.NetSettings
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.Executors

/**
 * Сканирует белые списки мобильного оператора: какие домены из известного списка проходят по
 * TCP 443 через ТСПУ default-deny. Результат — рабочие SNI-домены, которые можно использовать
 * для маскировки MASQUE / TLS-проб при обходе белых списков.
 *
 * В режиме белых списков оператор режет весь трафик к иностранным IP, но пропускает TCP 443 к
 * доменам из белого списка (госуслуги, банки, поиск, маркетплейсы). Сканируем список таких
 * доменов и отдаём только те, что реально отвечают — они становятся приоритетным пулом SNI.
 *
 * Работает без Android-контекста — только java.net, пригоден и для core (CLI), и для приложения.
 */
object WhitelistScanner {

    /** Домены, которые почти наверняка в белом списке Минцифры (госуслуги, банки, поиск, новости). */
    private val WHITELIST_HOSTS = listOf(
        "gosuslugi.ru", "sber.ru", "yandex.ru", "vk.ru", "vk.com",
        "ok.ru", "mail.ru", "ozon.ru", "wildberries.ru", "2gis.ru",
        "ya.ru", "t.me", "telegram.org", "rutracker.org",
        "dl.google.com", "updates.cdn-apple.com", "gateway.icloud.com", "www.microsoft.com"
    )

    /** Порт для проверки: 443 (HTTPS, всегда в белом списке). */
    private val PORT = 443

    /** Таймаут одной проверки, мс. */
    private const val PROBE_TIMEOUT_MS = 3000

    /** Сколько потоков для параллельного сканирования. */
    private const val THREADS = 8

    /**
     * Сканирует все хосты белого списка и возвращает только те, что ответили на TCP 443.
     *
     * @param settings настройки сети (таймауты, фабрики сокетов);
     * @return список рабочих SNI-доменов (порядок случайный, для ротации).
     */
    fun scan(settings: NetSettings): List<String> {
        val executor = Executors.newFixedThreadPool(THREADS)
        val results = mutableListOf<String>()
        val lock = Any()

        try {
            val futures = WHITELIST_HOSTS.map { host ->
                executor.submit {
                    val ok = testTcpHost(host, settings)
                    if (ok) {
                        synchronized(lock) { results += host }
                    }
                }
            }
            futures.forEach { it.get() }
        } catch (e: Exception) {
            // Игнорируем ошибки сканирования — вернём то что набрали.
        } finally {
            executor.shutdown()
        }

        return results
    }

    /** Проверяем один хост по TCP 443 — достаточно установки соединения. */
    private fun testTcpHost(host: String, settings: NetSettings): Boolean {
        return runCatching {
            val addr = InetSocketAddress(host, PORT)
            val sock = settings.tcpFactory.create(dev.warpscout.core.model.Endpoint(host, PORT))
            sock.connect(addr, PROBE_TIMEOUT_MS)
            sock.soTimeout = PROBE_TIMEOUT_MS
            sock.close()
            true
        }.getOrElse { false }
    }

    /**
     * Нужно ли пересканировать: прошло более суток с последнего сканирования или список пуст.
     */
    fun needsRescan(lastScanAt: Long, workingSni: Set<String>): Boolean {
        val dayMs = 24L * 60 * 60 * 1000
        return workingSni.isEmpty() || (System.currentTimeMillis() - lastScanAt > dayMs)
    }
}
