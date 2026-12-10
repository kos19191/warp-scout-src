package dev.warpscout.app

import android.content.Context
import dev.warpscout.core.config.ConfTarget
import dev.warpscout.core.config.SplitRoutes
import dev.warpscout.core.config.WgConf
import dev.warpscout.core.junk.withJunkSet
import dev.warpscout.core.lists.AllowList
import dev.warpscout.core.lists.AllowLists
import dev.warpscout.core.lists.AllowListPlanner
import dev.warpscout.core.lists.FileListStore
import dev.warpscout.core.lists.TunnelPlan
import dev.warpscout.core.model.Endpoint
import dev.warpscout.core.model.JunkProfile
import dev.warpscout.core.model.WarpConfig
import dev.warpscout.core.net.HttpClient
import dev.warpscout.core.report.ConfigExport
import java.io.File

/**
 * Финальная сборка конфига под выбранный клиент.
 *
 * Порядок именно такой: сначала ядро отдаёт «лучший» конфиг, потом сюда применяются ручные
 * пожелания пользователя — сервер и каналы. Так «выбрал сервер вручную» не расходится с тем, что
 * реально лежит в файле и что поднимает собственный туннель.
 */
object ConfigComposer {

    /** Сервер, указанный пользователем (`host:port`), или null — брать подобранный. */
    fun pinnedEndpoint(prefs: Prefs): Endpoint? = prefs.pinnedEndpoint.takeIf { it.isNotBlank() }?.let { line ->
        runCatching { WgConf.parseEndpoint(if (line.contains(':')) line else "$line:2408") }.getOrNull()
    }

    fun applyPrefs(
        base: WarpConfig,
        prefs: Prefs,
        junkPool: List<JunkProfile>,
        forExport: Boolean = false
    ): WarpConfig {
        val ep = pinnedEndpoint(prefs)
        val junk = prefs.pinnedJunk.takeIf { it.isNotBlank() }
            ?.let { name -> junkPool.firstOrNull { it.name == name } }
        val withServer = if (ep != null && ep != base.endpoint) {
            base.copy(endpoint = ep, comments = base.comments + "сервер выбран вручную: ${ep.render()}")
        } else {
            base
        }
        val withJunk = if (junk != null && junk.name != withServer.junk.name) {
            withServer.copy(junk = junk, comments = withServer.comments + "профиль шума выбран вручную: ${junk.name}")
        } else {
            withServer
        }
        // «Мусорные» параметры AWG (с 1.10.51-beta4-10.4): их меняют, когда WARP перестаёт работать
        // (16/40/70, 6/10/50 вместо 4/40/70). Своему серверу AmneziaWG числа не подменяем: там это
        // договорённость с сервером, а не маскировка от провайдера.
        val junkSet = prefs.junkSet()
        val warpPeer = withJunk.account.peerPublicB64.trim() == dev.warpscout.core.net.WarpDefaults.WARP_PEER_PUBLIC
        val paramsDiffer = withJunk.junk.awg.jc != junkSet.jc ||
            withJunk.junk.awg.jmin != junkSet.jmin || withJunk.junk.awg.jmax != junkSet.jmax
        val withParams = if (warpPeer && paramsDiffer) {
            withJunk.copy(
                junk = withJunk.junk.withJunkSet(junkSet),
                comments = withJunk.comments + "параметры мусора: ${junkSet.line()}"
            )
        } else {
            withJunk
        }
        // DNS — тот, что выбран в настройках сейчас (с адресами, найденными по имени), а не тот,
        // что стоял во время подбора: раньше смена DNS доходила до туннеля только после нового
        // подбора, хотя «Сохранить и применить» обещало применить её сразу.
        val dns = runCatching { prefs.dnsServers() }.getOrDefault(emptyList())
        val withDns = if (dns.isNotEmpty() && dns != withParams.dns) withParams.copy(dns = dns) else withParams
        val allowed = if (forExport) prefs.exportAllowedIpsValue() else prefs.allowedIps()
        val routesChanged = allowed.trim() != withDns.allowedIps.trim()
        val note = when {
            forExport && !prefs.exportAllowedIps ->
                withDns.comments + "экспорт AllowedIPs: весь трафик"
            routesChanged && (prefs.routesMode != 0 || SplitRoutes.prefixesOf(allowed).size > 2) ->
                withDns.comments + "каналы: ${prefs.routesModeName()} (${SplitRoutes.prefixesOf(allowed).size} маршрутов)"
            else -> withDns.comments
        }
        return withDns.copy(allowedIps = allowed, comments = note)
    }

    fun target(prefs: Prefs): ConfTarget = prefs.confTargetEnum()

    /** Текст «как его просили»: .conf с AWG, .conf без AWG, Clash YAML или только маршруты. */
    fun render(cfg: WarpConfig, prefs: Prefs): String = when (val t = target(prefs)) {
        ConfTarget.CLASH -> ConfigExport.clashYaml(cfg)
        ConfTarget.ROUTES -> WgConf.renderRoutes(cfg)
        else -> WgConf.render(cfg, t)
    }

    /** Short deterministic name for the legacy quick export, without exposing key material. */
    fun fileName(cfg: WarpConfig, prefs: Prefs): String {
        val hash = java.security.MessageDigest.getInstance("SHA-256")
            .digest(cfg.account.privateB64.toByteArray(Charsets.UTF_8))
            .take(5).joinToString("") { "%02x".format(it.toInt() and 255) }
        return "WARP$hash.${target(prefs).extension}"
    }

    /** Что сказать под кнопкой экспорта. */
    fun explain(cfg: WarpConfig, prefs: Prefs): String {
        val t = target(prefs)
        val server = pinnedEndpoint(prefs)?.let { "сервер вручную $it" } ?: "сервер из подбора"
        val prefixes = SplitRoutes.prefixesOf(cfg.allowedIps)
        val isFull = prefixes.all { it == "0.0.0.0/0" || it == "::/0" }
        val routes = when {
            !prefs.exportAllowedIps -> "весь трафик (AllowedIPs не учитываются)"
            isFull -> "весь трафик"
            else -> "${prefixes.size} маршрутов (${prefs.routesModeName()})"
        }
        return "${t.title} · $server · $routes"
    }
}

/**
 * Загрузка и сборка маршрутов из allow-domains. Отдельный класс, потому что тут есть сеть и файл,
 * а и то и другое нужно и кнопке «Обновить списки», и авто-обновлению в WorkManager.
 */
class AllowListsRepo(context: Context) {

    private val store = FileListStore(File(context.filesDir, "allowlists"))
    private val http = HttpClient(8000)
    private val prefs = Prefs(context)

    fun store(): FileListStore = store

    fun cached(): Map<String, AllowLists.Cached> = AllowLists.loadAll(store)

    /** Скачивает выбранные списки. Возвращает, что обновилось; ошибки не исключение, а строчка в UI. */
    fun refresh(ids: List<String>, log: (String) -> Unit): Result<Int> = runCatching {
        var updated = 0
        for (id in ids) {
            val list = AllowLists.byId[id] ?: continue
            log("списки: тяну ${list.id} …")
            val parts = AllowLists.fetch(
                { url -> runCatching { http.get(url, maxBytes = 4 * 1024 * 1024).body }.getOrNull() },
                list
            ) { path ->
                val part = when (path) {
                    list.subnetsV4 -> "v4"
                    list.subnetsV6 -> "v6"
                    else -> "domains"
                }
                prefs.allowListUrl(list.id, part, path)
            }
            if (parts.isEmpty()) {
                log("списки: ${list.id} не скачался — остаётся старый кеш")
                continue
            }
            store.write(list.id, AllowLists.merge(parts))
            updated++
        }
        updated
    }

    /**
     * Собирает AllowedIPs и кладёт в Prefs. [fullTunnel] — «туннелировать всё», тогда резолвинг не нужен.
     */
    fun buildPlan(prefs: Prefs, log: (String) -> Unit): TunnelPlanResult {
        val cache = cached()
        val parsed = cache.mapValues { it.value.parsed }
        val normalizedBlockIds = AllowLists.normalizeBlockSelection(prefs.allowBlockIds)
        // Пустой выбор — это «никаких списков» (с 1.10.51-beta4-10): человек снял все галочки,
        // и сборка не должна молча подставлять набор по умолчанию.
        val block = normalizedBlockIds.mapNotNull { AllowLists.byId[it] }
        val direct = prefs.allowDirectIds.mapNotNull { AllowLists.byId[it] }
        // Вариант 2 (Minus): если Russia all стоит на 1-м выходе (WARP), а отдельные категории
        // направлены на 2-й выход — вычитаем их из Russia all, чтобы два выхода не конфликтовали.
        val excludeIds = if (
            prefs.secondExitOn &&
            AllowLists.ALL_BLOCKED_ID in normalizedBlockIds &&
            AllowLists.ALL_BLOCKED_ID !in prefs.secondSources
        ) {
            AllowLists.activeSecondSources(normalizedBlockIds, prefs.secondSources)
        } else {
            emptySet()
        }
        log("маршруты: ${block.size} списков «туннелируем», ${direct.size} «держим напрямую», резолвим DoH…")
        val plan = AllowListPlanner.plan(
            block = block,
            direct = direct,
            parsed = parsed,
            fullTunnel = false,
            maxDomains = prefs.routeDomainBudget,
            excludeIds = excludeIds
        )
        return TunnelPlanResult(plan, block, direct, cache)
    }

    /** Сохраняет план в Prefs (текстом) и возвращает сводку для UI. */
    fun savePlan(prefs: Prefs, plan: TunnelPlan): String {
        prefs.allowedIpsText = plan.allowedIps
        prefs.routesGeneratedAt = System.currentTimeMillis()
        return plan.summary()
    }

    /**
     * Устарели ли списки: нет кеша вообще или самый свежий скачан давно. Фоновому подбору этого
     * достаточно — он не должен тянуть 25 файлов каждые 6 часов, но и молча маршрутизировать по
     * месячной давности спискам тоже не должен.
     */
    fun isStale(maxAgeDays: Long = 7L, now: Long = System.currentTimeMillis()): Boolean {
        val newest = cached().values.maxOfOrNull { it.fetchedAt } ?: return true
        return now - newest > maxAgeDays * 86_400_000L
    }

    /** Какие списки стоит подтянуть: отмеченные пользователем + автоподсети для Russia all + вычитаемые категории + DIRECT. */
    fun wantedIds(prefs: Prefs): List<String> {
        val normalizedBlock = AllowLists.normalizeBlockSelection(prefs.allowBlockIds)
        val out = LinkedHashSet<String>()
        out += normalizedBlock
        out += prefs.allowDirectIds
        out += AllowLists.DEFAULT_BLOCK_IDS
        if (AllowLists.ALL_BLOCKED_ID in normalizedBlock) {
            out += AllowLists.ALL_SUBNETS_V4_ID
            out += AllowLists.ALL_SUBNETS_V6_ID
            if (prefs.secondExitOn) {
                out += AllowLists.activeSecondSources(normalizedBlock, prefs.secondSources)
            }
        }
        return out.toList()
    }

    fun freshness(id: String): String {
        val list = AllowLists.byId[id] ?: return "нет такого списка"
        return AllowLists.freshness(AllowLists.readCache(store, list))
    }
}

/** Всё, что UI хочет знать о собранном плане маршрутов. */
data class TunnelPlanResult(
    val plan: dev.warpscout.core.lists.TunnelPlan,
    val block: List<AllowList>,
    val direct: List<AllowList>,
    val cache: Map<String, AllowLists.Cached>
) {
    fun missing(): List<AllowList> = block.filter { cache[it.id] == null }

    fun summary(): String = buildString {
        append(plan.summary())
        val miss = missing()
        if (miss.isNotEmpty()) append(" · не скачано: ").append(miss.joinToString(", ") { it.id })
        val directOnly = direct.mapNotNull { cache[it.id]?.parsed?.domains?.size }
        if (directOnly.isNotEmpty()) append(" · мимо туннеля оставляем ${directOnly.sum()} доменов")
    }
}
