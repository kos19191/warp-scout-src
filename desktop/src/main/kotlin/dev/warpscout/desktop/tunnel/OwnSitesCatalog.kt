package dev.warpscout.desktop.tunnel

import dev.warpscout.core.lists.AllowListPlanner

/**
 * «Свои сайты» — домены и подсети, которым пользователь сам назначает выход.
 *
 * Зачем отдельно от списков категорий. Списки отвечают на вопрос «что заблокировано в РФ» и
 * покрывают популярное, но не всё: RuTracker в списки не входит (его блокируют по имени, а не по
 * «российскости адреса»), и на десктопе с пресетом «Обход РФ» он уходил напрямую в физическую
 * карту, где провайдер его и режет. В мобильной версии такой проблемы нет — там в туннель идёт
 * всё, поэтому один и тот же сайт открывался с телефона и не открывался с компьютера.
 *
 * Здесь три части:
 *  • [RU_BLOCKED_TRACKERS] — короткий встроенный список трекеров, которые в РФ блокируются по
 *    адресу/имени; он включён по умолчанию, чтобы RuTracker работал сразу после обновления;
 *  • свои домены и подсети пользователя для основного туннеля (они вычитаются из «напрямую»);
 *  • сборка адресов: домены → IPv4 через DoH ([AllowListPlanner]), подсети — как есть.
 */
object OwnSitesCatalog {

    /**
     * Трекеры, которые в России блокируются по адресу или имени.
     *
     * Список намеренно короткий: это не «все торренты», а те, что люди ищут чаще всего, и те, что
     * проверены как недоступные с российских адресов. Пользователь может выключить его целиком
     * галочкой в окне «Свои сайты» — тогда через туннель пойдут только его собственные записи.
     */
    val RU_BLOCKED_TRACKERS: List<String> = listOf(
        "rutracker.org",
        "rutracker.net",
        "kinozal.tv",
        "nnmclub.to",
        "rutor.info"
    )

    /** Правила сборки. Растёт, когда меняется то, что считается «своим сайтом» — повод собрать заново. */
    const val RULES = 1

    /** «example.com, *.mysite.org 1.2.3.0/24» → отдельные записи, как их видит человек. */
    fun tokens(text: String): List<String> {
        val out = LinkedHashSet<String>()
        for (line in text.lines()) {
            val clean = line.substringBefore('#').trim()
            if (clean.isEmpty()) continue
            for (raw in clean.split(',', ';', ' ', '\t')) {
                val t = raw.trim()
                if (t.isNotEmpty()) out += t
            }
        }
        return out.toList()
    }

    /** Добавляет запись, если её ещё нет. Возвращает новое содержимое поля. */
    fun addToken(text: String, token: String): String {
        val clean = token.trim().trimEnd(',', ';')
        if (clean.isEmpty()) return text
        val has = tokens(text).any { it.equals(clean, ignoreCase = true) }
        if (has) return text
        val base = text.trimEnd().trimEnd(',', ';')
        return if (base.isEmpty()) clean else "$base, $clean"
    }

    /** Убирает запись (сравнение без учёта регистра и пробелов). */
    fun withoutToken(text: String, token: String): String =
        tokens(text).filterNot { it.equals(token.trim(), ignoreCase = true) }.joinToString(", ")

    /** Свои записи пользователя без встроенных трекеров — для показа в окне. */
    fun ownHosts(text: String): List<String> =
        SecondExitCatalog.parseCustomSites(text).hosts

    /** Подсети из поля пользователя (0.0.0.0/0, 1.2.3.0/24, одиночные адреса). */
    fun ownPrefixes(text: String): List<String> =
        SecondExitCatalog.parseCustomSites(text).prefixes

    data class Result(
        /** Адреса в виде CIDR: их понимает и маршрутизатор, и счётчик в интерфейсе. */
        val cidrs: List<String>,
        /** Сколько доменов просили разрешить. */
        val hostsAsked: Int,
        /** У скольких доменов адреса нашлись. */
        val hostsResolved: Int,
        /** Сколько подсетей задано руками. */
        val prefixes: Int
    ) {
        val unresolved: Int get() = hostsAsked - hostsResolved

        fun note(): String = buildString {
            append("адресов ${cidrs.size}")
            if (hostsAsked > 0) append(" · доменов $hostsResolved из $hostsAsked")
            if (unresolved > 0) append(" · не найдено $unresolved")
            if (prefixes > 0) append(" · подсетей $prefixes")
        }
    }

    /**
     * Собирает адреса для «через туннель». Сеть (DoH) — поэтому звать не из UI-потока.
     *
     * IPv6 отбрасываем: диспетчер Wintun в варианте C разбирает только IPv4, а адаптер поднимается
     * без IPv6, и адрес без маршрута только сбивал бы с толку.
     */
    fun build(
        text: String,
        includeTrackers: Boolean = true,
        resolve: (List<String>) -> Map<String, List<String>> = { AllowListPlanner.resolveAll(it) }
    ): Result {
        val parsed = SecondExitCatalog.parseCustomSites(text)
        val prefixes = parsed.prefixes.filter { ':' !in it }
        val hosts = LinkedHashSet<String>()
        hosts += parsed.hosts
        if (includeTrackers) hosts += RU_BLOCKED_TRACKERS
        val resolved = if (hosts.isEmpty()) emptyMap() else runCatching { resolve(hosts.toList()) }.getOrDefault(emptyMap())
        val cidrs = LinkedHashSet<String>()
        cidrs += prefixes
        var found = 0
        for (host in hosts) {
            val ips = resolved[host].orEmpty().filter { ':' !in it }
            if (ips.isEmpty()) continue
            found++
            for (ip in ips) cidrs += "$ip/32"
        }
        return Result(
            cidrs = cidrs.toList(),
            hostsAsked = hosts.size,
            hostsResolved = found,
            prefixes = prefixes.size
        )
    }

    /** Разбор сохранённого результата сборки (`a/32, b/32, …`) списком. */
    fun parseCidrs(csv: String): List<String> =
        csv.split(',', ';', '\n').map { it.trim() }.filter { it.isNotEmpty() }
}
