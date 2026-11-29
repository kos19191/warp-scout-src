package dev.warpscout.core.junk

/**
 * SNI-доноры из белого списка гаджетов (selfsteal).
 *
 * Домены вроде dl.google.com, updates.cdn-apple.com, gateway.icloud.com, www.microsoft.com
 * попадают в белый список операторов для работы Android/iPhone обновлений. TSPU пропускает их
 * SNI, даже когда весь остальной зарубежный трафик режется. Используются как fallback, когда
 * основные российские домены белого списка не проходят.
 *
 * Источник: наблюдения за работой TSPU на мобильных сетях РФ, домены обновлений гаджетов.
 */
object SelfstealSniPool {

    /** Домены-доноры гаджетов, которые почти наверняка в белом списке любого оператора. */
    val DOMAINS = listOf(
        "dl.google.com",
        "updates.cdn-apple.com",
        "gateway.icloud.com",
        "www.microsoft.com",
        "assets.ubuntu.com",
        "download.fedoraproject.org",
        "static.rust-lang.org",
        "go.dev",
    )

    /** Случайный домен-донор для ротации. */
    fun random(): String {
        return DOMAINS.random()
    }

    /** Все домены в перемешанном порядке (для пула). */
    fun shuffled(): List<String> {
        return DOMAINS.shuffled()
    }
}
