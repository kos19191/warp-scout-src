package dev.warpscout.app

import android.content.Context
import dev.warpscout.core.config.WgConf
import dev.warpscout.core.junk.JunkLibrary
import dev.warpscout.core.junk.SniSettings
import dev.warpscout.core.lists.ProtonFree
import dev.warpscout.core.model.JunkProfile
import dev.warpscout.core.net.EndpointPool
import dev.warpscout.core.net.EndpointSpec
import dev.warpscout.core.net.NetSettings
import dev.warpscout.core.net.PoolMode
import dev.warpscout.core.presets.Presets
import dev.warpscout.core.presets.RoutePresets
import dev.warpscout.core.state.ServiceSettings
import dev.warpscout.core.tune.TuningPriority
import dev.warpscout.core.tune.TuningSpec

/**
 * Всё, что пользователь настроил в интерфейсе. Хранится в SharedPreferences; приватный ключ
 * сюда не попадает — для него есть [KeyVault] (AndroidKeyStore).
 */
class Prefs(private val context: Context) {

    private val sp = context.getSharedPreferences("warpscout", Context.MODE_PRIVATE)

    /** Начальные адресные настройки — одинаковые при первой установке и общем сбросе. */
    private fun applyFirstInstallRouteDefaults() {
        sp.edit()
            .putInt("routesMode", 2)
            .putStringSet("allowBlock", setOf("all-blocked"))
            .putStringSet("secondSources", emptySet())
            // Регистрация Cloudflare MASQUE запускается только после явного включения пользователем.
            .putBoolean("considerWhitelist", false)
            .apply()
    }

    init {
        val freshInstall = sp.all.isEmpty()
        // Начальные экраны (с 1.10.44, в бете — с 1.10.44-beta6) — только после новой установки. Решаем
        // один раз, при первом создании Prefs и до переносов ниже (они пишут свои отметки): настроек ещё
        // нет — приложение только что поставили, экраны покажем; есть — оно обновилось (в том числе с
        // 1.10.43.1 на 1.10.44), им уже пользуются, не показываем.
        // Отметка — в своём файле: «Сброс по умолчанию» и восстановление из копии стирают настройки
        // целиком, а показывать экраны после них не нужно; в резервную копию этот файл не входит.
        val welcome = context.getSharedPreferences(WELCOME_FILE, Context.MODE_PRIVATE)
        if (!welcome.contains(WELCOME_PENDING)) {
            welcome.edit().putBoolean(WELCOME_PENDING, sp.all.isEmpty()).apply()
        }
        // Ранее резервная точка была только ручной. Сохраняем имеющиеся значения как ручной выбор,
        // чтобы автоматический резерв из нового подбора не перезаписал настройки человека.
        if (!sp.getBoolean("backupManualMigrated", false)) {
            sp.edit()
                .putBoolean("backupManualMigrated", true)
                .putBoolean("backupManualWifi", sp.getString("backupEndpoint", "").orEmpty().isNotBlank())
                .putBoolean("backupManualMobile", sp.getString("backupMobile", "").orEmpty().isNotBlank())
                .apply()
        }
        // 1.10.51-beta3: ежедневный подбор и авто-применение — поведение по умолчанию для туннельной
        // сборки. Однократно обновляем старые значения, которые прежние версии записывали как false/6ч;
        // после миграции пользовательские переключатели и период сохраняются как выбраны.
        if (!sp.getBoolean("tuningDefaultsMigrated", false)) {
            sp.edit()
                .putBoolean("tuningDefaultsMigrated", true)
                .putBoolean("autoApply", true)
                .putBoolean("schedule", true)
                .putInt("scheduleHours", Schedule.DEFAULT_PERIOD_HOURS)
                .apply()
        }
        // The old whitelist toggle did not disclose Cloudflare registration. Reset it once so
        // installing this version never enrolls a device based on a pre-disclosure preference.
        if (!sp.getBoolean("masqueWhitelistOptInMigrated", false)) {
            sp.edit()
                .putBoolean("masqueWhitelistOptInMigrated", true)
                .putBoolean("considerWhitelist", false)
                .apply()
        }
        // 1.10.51-beta4-10.44: MASQUE TCP выключен из приложения. У кого-то в настройках остался
        // пул «только MASQUE» — с ним подбор искал бы точки по TCP 443, которых сеть не пропускает
        // (журналы 06.12 и 07.12), и человек видел бы «подбор ничего не нашёл». Переводим такой пул
        // на обычные AWG/WireGuard-подсети один раз.
        if (!sp.getBoolean("masquePoolMigrated", false)) {
            val edit = sp.edit().putBoolean("masquePoolMigrated", true)
            if (sp.getInt("poolMode", POOL_DEFAULT) == POOL_MASQUE) edit.putInt("poolMode", POOL_DEFAULT)
            edit.putBoolean("considerWhitelist", false)
            edit.putBoolean("whitelistForce", false)
            edit.apply()
        }
        // Раньше был один переключатель «split-tunnel: whitelist» (ключ «whitelist», по умолчанию
        // включён). Он стал 4-позиционным режимом + списочным режимом — мигрируем молча, чтобы у
        // обновившихся людей поведение не поменялось: включённый whitelist = пресет маршрутов.
        if (!sp.getBoolean("routesMigrated", false)) {
            val edit = sp.edit().putBoolean("routesMigrated", true)
            val wasWhitelist = if (sp.contains("whitelist")) sp.getBoolean("whitelist", true) else true
            if (wasWhitelist && sp.getInt("routesMode", 0) == 0) edit.putInt("routesMode", 1)
            edit.remove("whitelist").apply()
        }
        // 1.10.30: проверка доступности через туннель при подборе включается один раз для всех —
        // так решил человек («по кнопке и при подборе»). Раньше переключатель сохранялся
        // выключенным при каждом подборе, и одна смена умолчания до обновившихся не дошла бы.
        if (!sp.getBoolean("availMigrated", false)) {
            sp.edit().putBoolean("availMigrated", true).putBoolean("tunnel_verify", true).apply()
        }
        // 1.10.40: шум «как Chrome» (JunkLibrary.chrome) — новый профиль. Набор включённых профилей
        // хранится, как только настройки сохранили хоть раз, и новое имя в него само не попадёт: подбор
        // его бы не проверял. Добавляем один раз; снять галочку можно, как с любого профиля.
        if (!sp.getBoolean("junkChromeAdded", false)) {
            val edit = sp.edit().putBoolean("junkChromeAdded", true)
            sp.getStringSet("junk", null)?.let { stored ->
                edit.putStringSet("junk", HashSet(stored).apply { add(JunkLibrary.chrome().name) })
            }
            edit.apply()
        }
        // 1.10.51-beta4-6: ранее fillFromPrefs() → updatePoolSummary() → persistUi() вызывался до
        // buildJunkChecks(), из-за чего при каждом запуске сохранялся пустой набор «junk» и подбор
        // откатывался к одному «none». Если в настройках лежит пустой набор — возвращаем умолчание.
        if (!sp.getBoolean("junkEmptyStartupBugMigrated", false)) {
            val edit = sp.edit().putBoolean("junkEmptyStartupBugMigrated", true)
            val stored = sp.getStringSet("junk", null)
            if (stored != null && stored.isEmpty()) edit.remove("junk")
            edit.apply()
        }
        // Beta3-8: стартуем с режима «только сайты из списков» и единственного большого списка
        // Russia all. Список уже поставляется источником allow-domains — встроенную копию не создаём.
        if (freshInstall) applyFirstInstallRouteDefaults()
        // Даже если ранняя версия/путь создания Prefs успели заполнить другие ключи до экрана,
        // отсутствие именно выбора списков означает, что пользователь его ещё не задавал.
        // Не подменяем пустой сохранённый выбор: проверяем contains(), а не ifEmpty().
        if (!sp.contains("allowBlock")) {
            sp.edit().putStringSet("allowBlock", setOf("all-blocked")).apply()
        }
        // Переводим именно прежний стартовый набор beta3-6/7 на Russia all; любые ручные
        // настройки пользователя (включая другой режим или список) не перезаписываем.
        if (!sp.getBoolean("russiaAllDefaultMigrated", false)) {
            val previousDefault = (dev.warpscout.core.lists.AllowLists.DEFAULT_BLOCK_IDS + "ru-ip-blocked").toSet()
            val oldSelection = sp.getStringSet("allowBlock", null)?.toSet()
            if (sp.getInt("routesMode", 0) == 2 && oldSelection == previousDefault) {
                sp.edit().putStringSet("allowBlock", setOf("all-blocked")).putStringSet("secondSources", emptySet()).apply()
            }
            sp.edit().putBoolean("russiaAllDefaultMigrated", true).apply()
        }
        // The former built-in routing preset is removed from the advanced selector. Its closest
        // replacement is list routing with the user's selections plus the Russia All list enabled.
        if (!sp.getBoolean("routeBuiltinRemovedMigrated", false)) {
            if (sp.getInt("routesMode", 0) == 1) {
                val selected = sp.getStringSet("allowBlock", null)?.toSet().orEmpty() + "all-blocked"
                sp.edit()
                    .putInt("routesMode", 2)
                    .putStringSet("allowBlock", selected)
                    .apply()
            }
            sp.edit().putBoolean("routeBuiltinRemovedMigrated", true).apply()
        }
        // Previous builds could persist an empty selection. Seed Russia All once so the first
        // list-routing screen after upgrade has the requested checkbox checked.
        if (!sp.getBoolean("russiaAllEmptySelectionMigrated", false)) {
            val selected = sp.getStringSet("allowBlock", null)?.toSet()
            if (sp.getInt("routesMode", 2) == 2 && selected.isNullOrEmpty()) {
                sp.edit().putStringSet("allowBlock", setOf("all-blocked")).apply()
            }
            sp.edit().putBoolean("russiaAllEmptySelectionMigrated", true).apply()
        }
        // A backup from beta3-6/7 can carry the older seven-list preset and its migration marker.
        // Convert that exact preset too; later custom selections are left untouched.
        if (!sp.getBoolean("russiaAllLegacySelectionMigrated", false)) {
            val selected = sp.getStringSet("allowBlock", null)?.toSet()
            val legacyDefaults = listOf(
                dev.warpscout.core.lists.AllowLists.DEFAULT_BLOCK_IDS.toSet(),
                (dev.warpscout.core.lists.AllowLists.DEFAULT_BLOCK_IDS + "ru-ip-blocked").toSet(),
            )
            if (sp.getInt("routesMode", 2) == 2 && selected != null && selected in legacyDefaults) {
                sp.edit().putStringSet("allowBlock", setOf("all-blocked")).apply()
            }
            sp.edit().putBoolean("russiaAllLegacySelectionMigrated", true).apply()
        }
        // Keep the visible selection consistent with the planner: list routing historically treated
        // an empty/absent selection as the seven-list default, so an empty checkbox state did not
        // mean "no lists". Russia All is now the explicit default. Do this on every startup rather
        // than behind a one-shot migration marker (which may have been set while another route mode
        // was active, before the user later switched to list routing).
        // Но только если выбор ещё ни разу не делали: пустой набор после «Сохранить» — это
        // осознанное «никаких списков», и Russia all тогда не возвращается (beta4-10.1).
        if (!sp.getBoolean("allowBlockChosen", false) &&
            sp.getInt("routesMode", 2) == 2 && sp.getStringSet("allowBlock", null).isNullOrEmpty()
        ) {
            sp.edit().putStringSet("allowBlock", setOf("all-blocked")).putBoolean("allowBlockChosen", true).apply()
        }
        // Непустой сохранённый набор — значит выбор уже делали. Дальше пустой набор означает
        // осознанное «ничего не выбрано» (с 1.10.51-beta4-10), и Russia all сам не возвращается.
        val storedBlock = sp.getStringSet("allowBlock", null)
        if (!sp.getBoolean("allowBlockChosen", false) && !storedBlock.isNullOrEmpty()) {
            sp.edit().putBoolean("allowBlockChosen", true).apply()
        }
    }
    private val junkNames = JunkLibrary.defaultPool().map { it.name }

    var hostsText: String
        get() = sp.getString("hosts", "") ?: ""
        set(v) = sp.edit().putString("hosts", v).apply()

    /** «500-510, 2408» — пусто = порты генератора. */
    var portsText: String
        get() = sp.getString("ports", "") ?: ""
        set(v) = sp.edit().putString("ports", v).apply()

    var endpointCount: Int
        get() = sp.getInt("count", 120)
        set(v) = sp.edit().putInt("count", v.coerceIn(4, 4000)).apply()

    var dnsIndex: Int
        get() = sp.getInt("dns", 0)
        set(v) = sp.edit().putInt("dns", v).apply()

    var customDnsText: String
        get() = sp.getString("customDns", "") ?: ""
        set(v) = sp.edit().putString("customDns", v).apply()

    /** Адреса выбранного DNS для конфига: пресет или введённые вручную IP-адреса. */
    fun dnsServers(): List<String> = DnsBook.servers(context, dnsIndex, customDnsText)

    var keepalive: Int
        get() = sp.getInt("keepalive", 25)
        set(v) = sp.edit().putInt("keepalive", v.coerceIn(0, 120)).apply()

    var mtu: Int
        get() = sp.getInt("mtu", 1280)
        set(v) = sp.edit().putInt("mtu", v.coerceIn(576, 1420)).apply()

    var enableIpv6: Boolean
        get() = sp.getBoolean("ipv6", true)
        set(v) {
            sp.edit().putBoolean("ipv6", v).apply()
            // Маршруты сервис берёт из снимка (с 1.10.33) — снимок следует за настройкой.
            pushToService()
        }

    /** Дополнительно проверять IPv6 адреса серверов, отдельно от IPv6 внутри туннеля. */
    var scanIpv6Endpoints: Boolean
        get() = sp.getBoolean("scanIpv6Endpoints", false)
        set(v) { sp.edit().putBoolean("scanIpv6Endpoints", v).apply() }

    /** Показывать ли значок WilyScout в строке состояния, пока туннель активен (по умолчанию скрыт). */
    var showStatusIcon: Boolean
        get() = sp.getBoolean("showStatusIcon", true)
        set(v) {
            sp.edit().putBoolean("showStatusIcon", v).apply()
            pushToService()
        }

    var checkResources: Boolean
        get() = sp.getBoolean("resources", true)
        set(v) = sp.edit().putBoolean("resources", v).apply()

    /**
     * При подборе проверять доступность через туннель у трёх лучших точек. С 1.10.30 включено по
     * умолчанию: так выбрал человек («по кнопке и при подборе»), и только так список «Доступность»
     * показывает то, что откроется через туннель, а не без VPN.
     */
    var verifyInTunnel: Boolean
        get() = sp.getBoolean("tunnel_verify", true)
        set(v) = sp.edit().putBoolean("tunnel_verify", v).apply()

    /** Какие сервисы проверять (коды из Presets.SERVICE_CHECKS, с 1.10.30). По умолчанию — все. */
    var availServices: Set<String>
        get() = sp.getStringSet("availServices", null)?.toSet() ?: Presets.SERVICE_CHECKS.map { it.id }.toSet()
        set(v) = sp.edit().putStringSet("availServices", v.toSet()).apply()

    /** Свои сайты для проверки доступности: по одному в строке (с 1.10.30). */
    var availCustom: String
        get() = sp.getString("availCustom", "").orEmpty()
        set(v) = sp.edit().putString("availCustom", v).apply()

    /** Профили шума: встроенные плюс добавленные пользователем SNI-профили. */
    val availableJunkProfiles: List<JunkProfile>
        get() {
            val settings = SniSettings(remoteUrl = sniUrl.takeIf { it.isNotEmpty() })
            val custom = customNoiseSnis.mapNotNull { sni ->
                runCatching { JunkLibrary.quic(sni, seed = sni.hashCode().toLong()) }.getOrNull()
            }
            return (JunkLibrary.defaultPoolRemote(settings) + custom)
                .distinctBy { it.name }
                .filterNot { it.name in hiddenJunk }
        }

    /** Включённые профили шума (по именам из [JunkLibrary]). */
    var enabledJunk: Set<String>
        get() = sp.getStringSet("junk", junkNames.toSet())?.toSet().orEmpty() - hiddenJunk
        set(v) = sp.edit().putStringSet("junk", v - hiddenJunk).apply()

    /** SNI пользовательских шумов; при переносе в другой список приложению достаточно домена. */
    var customNoiseSnis: Set<String>
        get() = sp.getStringSet("customNoiseSnis", emptySet())?.toSet().orEmpty()
        set(v) = sp.edit().putStringSet("customNoiseSnis", v).apply()

    /** Имена скрытых из пользовательского списка шумов (встроенные всегда можно восстановить). */
    var hiddenJunk: Set<String>
        get() = sp.getStringSet("hiddenJunk", emptySet())?.toSet().orEmpty()
        set(v) = sp.edit().putStringSet("hiddenJunk", v).apply()

    /** Добавить QUIC-шум под заданный SNI; false — некорректный или уже существующий домен. */
    fun addCustomNoise(sni: String): Boolean {
        val host = sni.trim().lowercase()
        val valid = host.length in 3..253 && host.contains('.') &&
            host.split('.').all { label -> label.length in 1..63 && label.firstOrNull()?.isLetterOrDigit() == true &&
                label.lastOrNull()?.isLetterOrDigit() == true && label.all { it.isLetterOrDigit() || it == '-' } }
        if (!valid) return false
        val name = "quic:$host"
        if (availableJunkProfiles.any { it.name == name }) return false
        customNoiseSnis = customNoiseSnis + host
        enabledJunk = enabledJunk + name
        return true
    }

    /** Удалить профиль из пользовательского списка и пула текущего подбора. */
    fun deleteNoise(name: String) {
        hiddenJunk = hiddenJunk + name
        enabledJunk = enabledJunk - name
        if (name.startsWith("quic:")) customNoiseSnis = customNoiseSnis - name.removePrefix("quic:")
    }

    /** Восстановить все встроенные шумы, не удаляя пользовательские добавления. */
    fun restoreDefaultNoises() {
        hiddenJunk = emptySet()
        enabledJunk = availableJunkProfiles.map { it.name }.toSet()
    }

    /** Базовый HTTPS-каталог репозитория списков (пусто — встроенный источник allow-domains). */
    var allowListsBaseUrl: String
        get() = sp.getString("allowListsBaseUrl", dev.warpscout.core.lists.AllowLists.RAW).orEmpty()
        set(v) = sp.edit().putString("allowListsBaseUrl", v.trim()).apply()

    /** Точечные URL, по одному на строку: id=url или id:v4/id:v6=url. */
    var allowListsOverrides: String
        get() = sp.getString("allowListsOverrides", "").orEmpty()
        set(v) = sp.edit().putString("allowListsOverrides", v.trim()).apply()

    fun allowListUrl(id: String, part: String, path: String): String {
        val overrides = allowListsOverrides.lineSequence().mapNotNull { line ->
            val clean = line.substringBefore('#').trim()
            val key = clean.substringBefore('=', "").trim()
            val value = clean.substringAfter('=', "").trim()
            if (key.isBlank() || value.isBlank()) null else key to value
        }.toMap()
        val override = overrides["$id:$part"] ?: if (part == "domains") overrides[id] else null
        val base = allowListsBaseUrl.trim().ifBlank { dev.warpscout.core.lists.AllowLists.RAW }
        val candidate = override ?: base.trimEnd('/') + "/" + path.trimStart('/')
        return candidate.takeIf { it.startsWith("https://", ignoreCase = true) || it.startsWith("http://", ignoreCase = true) }
            ?: dev.warpscout.core.lists.AllowLists.RAW + path
    }

    /** URL удалённого источника SNI-доменов (plain-text, один домен в строке, # — комментарии). Пусто = локальный список. */
    var sniUrl: String
        get() = sp.getString("sniUrl", "") ?: ""
        set(v) = sp.edit().putString("sniUrl", v).apply()

    /** Принудительно включать режим белых списков (MASQUE TCP 443), игнорируя детект сети. */
    var whitelistForce: Boolean
        get() = sp.getBoolean("whitelistForce", false)
        set(v) = sp.edit().putBoolean("whitelistForce", v).apply()

    /** Ежедневный фоновый подбор включён по умолчанию; явный выбор пользователя сохраняется. */
    var scheduleOn: Boolean
        get() = sp.getBoolean("schedule", true)
        set(v) = sp.edit().putBoolean("schedule", v).apply()

    /** С какой пары «адрес:порт» начинать перебор: ротация между попытками подключения. */
    var endpointCursor: Int
        get() = sp.getInt("endpointCursor", 0)
        set(v) = sp.edit().putInt("endpointCursor", v).apply()

    /** Второй выход: свой сервер (WireGuard/AmneziaWG) для выбранных подсетей. */
    var secondExitOn: Boolean
        get() = sp.getBoolean("secondExitOn", false)
        set(v) {
            sp.edit().putBoolean("secondExitOn", v).apply()
            pushToService()
        }

    /** Конфиг второго выхода: текст [Interface]/[Peer] от своего сервера. */
    var secondConf: String
        get() = sp.getString("secondConf", "").orEmpty()
        set(v) {
            sp.edit().putString("secondConf", v).apply()
            pushToService()
        }

    /** Отдельные сохранённые профили: ручной «Свой» и Proton, независимо от выбранного сейчас выхода. */
    var secondOwnConf: String
        get() = sp.getString("secondOwnConf", "").orEmpty()
        set(v) = sp.edit().putString("secondOwnConf", v).apply()

    var secondProtonConf: String
        get() = sp.getString("secondProtonConf", "").orEmpty()
        set(v) = sp.edit().putString("secondProtonConf", v).apply()

    /** 0 — «Свой», 1 — Proton; выбранный профиль задаёт содержимое [secondConf]. */
    var secondProfile: Int
        get() = sp.getInt("secondProfile", 0).coerceIn(0, 1)
        set(v) = sp.edit().putInt("secondProfile", v.coerceIn(0, 1)).apply()

    /** Домены, которые должны идти через второй выход (для человека и для повторного сбора IP). */
    var secondDomains: String
        get() = sp.getString("secondDomains", "").orEmpty()
        set(v) = sp.edit().putString("secondDomains", v).apply()

    /** Развёрнутые в CIDR адреса этих доменов — ровно их и раскладывает ExitRouter. */
    var secondCidrs: String
        get() = sp.getString("secondCidrs", "").orEmpty()
        set(v) {
            sp.edit().putString("secondCidrs", v).apply()
            pushToService()
        }

    /** Списки, которым назначен второй выход; остальные выбранные списки идут через WARP. */
    var secondSources: Set<String>
        get() = sp.getStringSet("secondSources", null) ?: SecondRoutes.DEFAULT_SOURCES
        set(v) = sp.edit().putStringSet("secondSources", v).apply()

    /** Когда адреса второго выхода собраны в последний раз (мс; 0 — ещё ни разу). */
    var secondRoutesAt: Long
        get() = sp.getLong("secondRoutesAt", 0L)
        set(v) = sp.edit().putLong("secondRoutesAt", v).apply()

    /** Сводка последней сборки для экрана: «сайтов 489 → адресов 1520». */
    var secondRoutesNote: String
        get() = sp.getString("secondRoutesNote", "").orEmpty()
        set(v) = sp.edit().putString("secondRoutesNote", v).apply()

    /** Что собирали: списки и свои сайты. Изменились — адреса пора собрать заново. */
    var secondBuiltSig: String
        get() = sp.getString("secondBuiltSig", "").orEmpty()
        set(v) = sp.edit().putString("secondBuiltSig", v).apply()

    /** Какими правилами собраны адреса второго выхода (см. SecondRoutes.RULES; 0 — до 1.10.35). */
    var secondRules: Int
        get() = sp.getInt("secondRules", 0)
        set(v) = sp.edit().putInt("secondRules", v).apply()

    /**
     * Основной egress: false — WARP, true — весь трафик напрямую через профиль второго выхода.
     * Какой именно профиль — решает [primaryOwn] (1.10.51-beta4-10.18): Proton или свой конфиг.
     */
    var primaryProton: Boolean
        get() = sp.getBoolean("primaryProton", false)
        set(v) {
            sp.edit().putBoolean("primaryProton", v).apply()
            pushToService()
        }

    /**
     * Основной выход — свой конфиг (а не Proton). Действует только вместе с [primaryProton]:
     * весь трафик идёт через профиль «Свой» напрямую, WARP не используется.
     */
    var primaryOwn: Boolean
        get() = sp.getBoolean("primaryOwn", false)
        set(v) {
            sp.edit().putBoolean("primaryOwn", v).apply()
            pushToService()
        }

    /** Второй выход внутри WARP (по умолчанию) или напрямую — см. ServiceSettings.secondViaWarp. */
    var secondViaWarp: Boolean
        get() = sp.getBoolean("secondViaWarp", true)
        set(v) {
            sp.edit().putBoolean("secondViaWarp", v).apply()
            pushToService()
        }

    /** Последняя проверка выхода: «DE|1.2.3.4|время» или «!|причина|время». */
    var secondCheck: String
        get() = sp.getString("secondCheck", "").orEmpty()
        set(v) = sp.edit().putString("secondCheck", v).apply()

    /**
     * Proton VPN Free (с 1.10.31): страна второго выхода — код («NL»), пусто — любая, ближние
     * первыми. Сервер в этой стране приложение выбирает само (см. SecondProton).
     */
    var secondProtonCountry: String
        get() = sp.getString("secondProtonCountry", "").orEmpty()
        set(v) {
            sp.edit().putString("secondProtonCountry", v).apply()
            pushToService()
        }

    /** Сервер Proton, на котором второй выход работал последним: с него и начинается перебор. */
    var secondProtonLast: String
        get() = sp.getString("secondProtonLast", "").orEmpty()
        set(v) {
            if (v == secondProtonLast) return
            sp.edit().putString("secondProtonLast", v).apply()
            pushToService()
        }

    /**
     * Ключ второго выхода, полученный кнопкой «Подключить второй выход (Proton)» (с 1.10.44-beta5):
     * откуда он («account» — вход в аккаунт, «anonymous» — без аккаунта у Proton, «service» —
     * сторонний сервис), для какого аккаунта, до какого числа (мс, 0 — срок неизвестен) и открытый
     * ключ WireGuard — срок показываем, только пока в поле конфиг с этим же ключом. Пароль и токены
     * Proton не храним вовсе.
     */
    var protonKeySource: String
        get() = sp.getString("protonKeySource", "").orEmpty()
        set(v) = sp.edit().putString("protonKeySource", v).apply()

    var protonKeyAccount: String
        get() = sp.getString("protonKeyAccount", "").orEmpty()
        set(v) = sp.edit().putString("protonKeyAccount", v).apply()

    var protonKeyExpires: Long
        get() = sp.getLong("protonKeyExpires", 0L)
        set(v) = sp.edit().putLong("protonKeyExpires", v).apply()

    /** Последний ключ, для которого уже показали напоминание об окончании срока. */
    var protonExpiryNoticeSent: String
        get() = sp.getString("protonExpiryNoticeSent", "").orEmpty()
        set(v) = sp.edit().putString("protonExpiryNoticeSent", v).apply()

    /** Ключ, для которого поставлена отложенная задача напоминания. */
    var protonExpiryNoticeScheduled: String
        get() = sp.getString("protonExpiryNoticeScheduled", "").orEmpty()
        set(v) = sp.edit().putString("protonExpiryNoticeScheduled", v).apply()

    var protonKeyPublic: String
        get() = sp.getString("protonKeyPublic", "").orEmpty()
        set(v) = sp.edit().putString("protonKeyPublic", v).apply()

    /** Версия приложения Proton, с которой API согласился в последний раз (см. ProtonApi.newerVersion). */
    var protonAppVersion: String
        get() = sp.getString("protonAppVersion", "").orEmpty()
        set(v) = sp.edit().putString("protonAppVersion", v).apply()

    /** Однократная автоматическая настройка Proton Free после первого рабочего WARP-подбора. */
    var protonAutoSetupCompleted: Boolean
        get() = sp.getBoolean("protonAutoSetupCompleted", false)
        set(v) = sp.edit().putBoolean("protonAutoSetupCompleted", v).apply()

    /** Явный отказ на экране первого запуска: не запускать Proton автоматически после поиска. */
    var protonAutoSetupDisabled: Boolean
        get() = sp.getBoolean("protonAutoSetupDisabled", false)
        set(v) = sp.edit().putBoolean("protonAutoSetupDisabled", v).apply()

    /** Последняя попытка автоматической регистрации Proton (мс), чтобы не повторять её на каждом скане. */
    var protonAutoSetupAttemptAt: Long
        get() = sp.getLong("protonAutoSetupAttemptAt", 0L)
        set(v) = sp.edit().putLong("protonAutoSetupAttemptAt", v).apply()

    /** Период фонового подбора в часах: 0 — выключено; по умолчанию — сутки. */
    var scheduleHours: Int
        get() = sp.getInt("scheduleHours", Schedule.DEFAULT_PERIOD_HOURS).coerceIn(0, 24)
        set(v) = sp.edit().putInt("scheduleHours", v.coerceIn(0, 24)).apply()

    /**
     * Все настройки разом — для бекапа. Ключ аккаунта из [KeyVault] сюда не входит (его, файлы точек,
     * память и списки добавляет Backup.collect), а текст рабочего конфига содержит свой ключ, поэтому
     * поднять туннель из восстановленного бекапа можно и на другом устройстве.
     */
    fun snapshot(): Map<String, *> = sp.all

    /**
     * Сброс по умолчанию (с 1.10.32): все настройки — как после установки. commit, а не apply: сразу
     * после сброса экран создаётся заново и должен прочитать уже пустые настройки. Разовые переносы
     * из init (маршруты, проверка через туннель) отработают снова при следующем создании Prefs —
     * ровно как при первом запуске.
     */
    fun clearAll() {
        // Не полагаемся на следующий экземпляр Prefs для повторного применения defaults: сервис
        // синхронизируется сразу после очистки, а экран может быть пересоздан позже. Записываем
        // исходный выбор Russia all и режим списков прямо здесь — как на чистой установке.
        sp.edit().clear().commit()
        applyFirstInstallRouteDefaults()
        pushToService()
    }

    /**
     * Восстановление из бекапа: настройки становятся такими, как в копии («будут заменены» — так и
     * написано в вопросе). До 1.10.40 значения дописывались поверх текущих, и на свежей установке её
     * отметки разовых переносов (init) оставались: копия из прошлой версии не получала, например, шум
     * «как Chrome». Теперь сначала всё стирается, а переносы отрабатывают при следующем создании Prefs
     * (Backup.restoreText создаёт его сразу). commit, а не apply: экран тут же читает настройки заново.
     * Пишем только известные типы, мусор игнорируем.
     */
    fun restoreAll(values: Map<String, Any?>) {
        val edit = sp.edit().clear()
        values.forEach { (key, value) ->
            when (value) {
                is String -> edit.putString(key, value)
                is Int -> edit.putInt(key, value)
                is Long -> edit.putLong(key, value)
                is Boolean -> edit.putBoolean(key, value)
                is Float -> edit.putFloat(key, value)
                is Set<*> -> edit.putStringSet(key, value.map { it.toString() }.toSet())
            }
        }
        edit.commit()
        pushToService()
    }

    /** .conf, импортированный вручную: используется, если генератор недоступен. */
    var manualConf: String
        get() = sp.getString("manual_conf", "") ?: ""
        set(v) = sp.edit().putString("manual_conf", v).apply()

    var concurrency: Int
        get() = sp.getInt("concurrency", 48)
        set(v) = sp.edit().putInt("concurrency", v.coerceIn(4, 256)).apply()

    var attempts: Int
        get() = sp.getInt("attempts", 3)
        set(v) = sp.edit().putInt("attempts", v.coerceIn(1, 8)).apply()

    var timeoutMs: Int
        get() = sp.getInt("timeout", 1200)
        set(v) = sp.edit().putInt("timeout", v.coerceIn(300, 8000)).apply()

    /** 0 — пул генератора, 1 — только MASQUE, 2 — полный перебор. Выбирается кнопками в UI. */
    var poolMode: Int
        get() = sp.getInt("poolMode", POOL_DEFAULT)
        set(v) = sp.edit().putInt("poolMode", v.coerceIn(0, 2)).apply()

    /** Поднимать/переподнимать собственный туннель сразу после подбора (сборка tunnel). */
    // ---- экспорт: под кого компилируем, какой сервер, какие каналы ----

    /** 0 = AmneziaWG, 1 = обычный WireGuard, 2 = Clash YAML, 3 = только маршруты. */
    var confTarget: Int
        get() = sp.getInt("confTarget", 0)
        set(v) = sp.edit().putInt("confTarget", v.coerceIn(0, 3)).apply()

    /** «Сервер» вручную: `host:port`. Пусто — берём лучший по итогам подбора. */
    var pinnedEndpoint: String
        get() = sp.getString("pinnedEndpoint", "").orEmpty().trim()
        set(v) = sp.edit().putString("pinnedEndpoint", v.trim()).apply()

    /** Профиль шума для выбранного сервера (пусто = тот, что у лучшего кандидата). */
    var pinnedJunk: String
        get() = sp.getString("pinnedJunk", "").orEmpty().trim()
        set(v) = sp.edit().putString("pinnedJunk", v.trim()).apply()
    /**
     * «Мусорные» параметры AWG (Jc / Jmin / Jmax) — с 1.10.51-beta4-10.4. Именно их меняют, когда
     * WARP перестаёт работать: после очередной волны блокировок совет — 16/40/70 или 6/10/50 вместо
     * прежних 4/40/70. Раньше числа были зашиты в профилях шума, и поменять их было нечем.
     */
    // С 1.10.51-beta4-10.10 по умолчанию — набор из нового совета генератора (6 / 10 / 50):
    // прежние 4 / 40 / 70 отдаёт старый warp-generation, и на сетях, где провайдер их выучил,
    // туннель режется. Набор можно сменить в настройках, выбор человека миграция не трогает.
    var junkJc: Int
        get() = sp.getInt("junkJc", 6).coerceIn(0, 128)
        set(v) = sp.edit().putInt("junkJc", v.coerceIn(0, 128)).apply()

    var junkJmin: Int
        get() = sp.getInt("junkJmin", 10).coerceIn(0, 1280)
        set(v) = sp.edit().putInt("junkJmin", v.coerceIn(0, 1280)).apply()

    var junkJmax: Int
        get() = sp.getInt("junkJmax", 50).coerceIn(0, 1280)
        set(v) = sp.edit().putInt("junkJmax", v.coerceIn(0, 1280)).apply()

    /**
     * Один раз переводим «мусор» со старых 4 / 40 / 70 на новый набор 6 / 10 / 50 (beta4-10.10).
     * Кто выбирал числа руками (в том числе 16 / 40 / 70), остаётся как есть.
     */
    fun migrateJunkDefaults() {
        if (sp.getBoolean("junkDefaults110", false)) return
        sp.edit().putBoolean("junkDefaults110", true).apply()
        // junkSet() всегда возвращает «custom» (свои числа), поэтому сравниваем сами числа.
        val std = dev.warpscout.core.junk.AwgJunk.STANDARD
        if (junkJc != std.jc || junkJmin != std.jmin || junkJmax != std.jmax) return
        applyJunkSet(dev.warpscout.core.junk.AwgJunk.LIGHT)
        TunnelDebug.stage("мусор: 4 / 40 / 70 → 6 / 10 / 50 (новый совет генератора; сменить — «Настройки → Мусор»)")
    }

    /** Текущий набор «мусорных» параметров AWG. */
    fun junkSet(): dev.warpscout.core.junk.AwgJunk.Set3 = dev.warpscout.core.junk.AwgJunk.of(junkJc, junkJmin, junkJmax)

    fun applyJunkSet(set: dev.warpscout.core.junk.AwgJunk.Set3) {
        junkJc = set.jc
        junkJmin = set.jmin
        junkJmax = set.jmax
    }

    /** 0 = весь трафик, 2 = по спискам allow-domains, 3 = вручную; 1 мигрируется в списки. */
    var routesMode: Int
        get() {
            val stored = sp.getInt("routesMode", 2).coerceIn(0, 3)
            if (stored == 1) {
                // Backups may restore the removed preset even after the one-time migration ran.
                val selected = sp.getStringSet("allowBlock", null)?.toSet().orEmpty() + "all-blocked"
                sp.edit().putInt("routesMode", 2).putStringSet("allowBlock", selected).apply()
                return 2
            }
            return stored
        }
        set(v) {
            val normalized = if (v == 1) 2 else v.coerceIn(0, 3)
            val edit = sp.edit().putInt("routesMode", normalized)
            // Russia all ставим сами, только пока человек ни разу не выбирал списки. После явного
            // выбора пустой набор — это «никаких списков», и снятая галочка возвращаться не должна
            // (1.10.51-beta4-10.7). Здесь она и возвращалась: сохранение панели «Туннели» пишет
            // пустой набор, а сразу за ним prefs.routesMode = 2 засевал Russia all заново — в журнале
            // видно «записано — списков 0» и через секунду «панель открыта — списков 1».
            if (normalized == 2 && !sp.getBoolean("allowBlockChosen", false) &&
                sp.getStringSet("allowBlock", null).isNullOrEmpty()
            ) {
                edit.putStringSet("allowBlock", setOf("all-blocked"))
                dev.warpscout.app.TunnelDebug.stage("маршруты: списки включены впервые — отмечаю Russia all")
            }
            edit.apply()
            // Маршруты сервис берёт из снимка (с 1.10.33) — снимок следует за настройкой.
            pushToService()
        }

    /** Отдельное состояние переключателя «только эти сайты» при включённых списках. */
    var tunnelSitesSwitchOn: Boolean
        get() = dev.warpscout.core.config.TunnelPanelRoutes.sitesChecked(
            routesMode,
            if (sp.contains("tunnelSitesSwitchOn")) sp.getBoolean("tunnelSitesSwitchOn", false) else null
        )
        set(v) { sp.edit().putBoolean("tunnelSitesSwitchOn", v).apply() }

    /** Готовый AllowedIPs: сгенерированный из списков или вписанный руками (режимы 2 и 3). */
    var allowedIpsText: String
        get() = sp.getString("allowedIps", "").orEmpty()
        set(v) {
            sp.edit().putString("allowedIps", v.trim()).apply()
            // Маршруты сервис берёт из снимка (с 1.10.33) — снимок следует за настройкой.
            pushToService()
        }

    /**
     * «Сайты» вкладки «Туннелирование» (с 1.10.31): домены, адреса и подсети — как вписаны.
     * Режим маршрутов 3 («только мои сайты») пускает через туннель ровно их.
     */
    var tunnelSites: String
        get() = sp.getString("tunnelSites", "").orEmpty()
        set(v) {
            sp.edit().putString("tunnelSites", v).apply()
            // Маршруты сервис берёт из снимка (с 1.10.33) — снимок следует за настройкой.
            pushToService()
        }

    /** Адреса этих сайтов (CIDR через запятую), развёрнутые через DoH. */
    var tunnelSitesCidrs: String
        get() = sp.getString("tunnelSitesCidrs", "").orEmpty()
        set(v) {
            sp.edit().putString("tunnelSitesCidrs", v.trim()).apply()
            // Маршруты сервис берёт из снимка (с 1.10.33) — снимок следует за настройкой.
            pushToService()
        }

    /** Текст поля на момент сборки: поле правили — адреса пора собрать заново. */
    var tunnelSitesSig: String
        get() = sp.getString("tunnelSitesSig", "").orEmpty()
        set(v) = sp.edit().putString("tunnelSitesSig", v).apply()

    var tunnelSitesAt: Long
        get() = sp.getLong("tunnelSitesAt", 0L)
        set(v) = sp.edit().putLong("tunnelSitesAt", v).apply()

    var routesGeneratedAt: Long
        get() = sp.getLong("routesGeneratedAt", 0L)
        set(v) = sp.edit().putLong("routesGeneratedAt", v).apply()

    /** Какие списки были отмечены, когда собирались маршруты (с 1.10.31): поменяли — собрать заново. */
    var listsBuiltSig: String
        get() = sp.getString("listsBuiltSig", "").orEmpty()
        set(v) = sp.edit().putString("listsBuiltSig", v).apply()

    /**
     * Какие списки отмечены и по каким правилам собраны маршруты — по подписи видно, что выбор
     * или правила поменялись после сборки ([listsBuiltSig] — подпись на момент сборки). Версия
     * правил — с 1.10.33: сети Google для видео YouTube из 1.10.31 не дошли до телефона, потому что
     * маршруты пересобирались только при смене отметок.
     */
    fun listsSignature(): String {
        val lists = dev.warpscout.core.lists.AllowLists
        val minus = if (secondExitOn && lists.ALL_BLOCKED_ID in allowBlockIds && lists.ALL_BLOCKED_ID !in secondSources) {
            lists.activeSecondSources(allowBlockIds, secondSources).sorted().joinToString(",")
        } else ""
        return "v${dev.warpscout.core.lists.AllowListPlanner.VERSION};" +
            (allowBlockIds.sorted() + listOf("|") + allowDirectIds.sorted()).joinToString(",") +
            (if (minus.isNotEmpty()) ";minus=$minus" else "") +
            ";src=${allowListsBaseUrl.trimEnd('/')};${allowListsOverrides.trim()}"
    }

    /** Категории allow-domains: что туннелируем и что сознательно оставляем снаружи. */
    /**
     * Разделение трафика ПО ПРИЛОЖЕНИЯМ (как в Amnezia): 0 — всё через туннель,
     * 1 — только отмеченные, 2 — все, кроме отмеченных.
     */
    var appsMode: Int
        get() = sp.getInt("appsMode", APPS_ALL)
        set(v) {
            sp.edit().putInt("appsMode", v).apply()
            pushToService()
        }

    /**
     * Строгая изоляция исключённых приложений (см. `StrictIsolation`): пакетный контроль владельца
     * соединений поверх ядерных правил. По умолчанию выключена.
     */
    var strictIsolation: Boolean
        get() = sp.getBoolean("strictIsolation", false)
        set(v) {
            sp.edit().putBoolean("strictIsolation", v).apply()
            pushToService()
        }

    /** Пакеты, выбранные в режимах «только» и «кроме» (один список на оба режима). */
    /**
     * Набор по умолчанию (Telegram, Instagram, YouTube, Facebook, X — см. DefaultApps) уже
     * применён: «только выбранные» включаются один раз, а не при каждом запуске (с 1.10.31).
     */
    var appsDefaultsDone: Boolean
        get() = sp.getBoolean("appsDefaultsV1", false)
        set(v) = sp.edit().putBoolean("appsDefaultsV1", v).apply()

    /**
     * Начальные экраны (с 1.10.44, в бете — с 1.10.44-beta6) ещё не пройдены: приложение только что
     * поставили. Закрыли экраны любой кнопкой — false, больше не показываются (см. init).
     */
    var welcomePending: Boolean
        get() = context.getSharedPreferences(WELCOME_FILE, Context.MODE_PRIVATE).getBoolean(WELCOME_PENDING, false)
        set(v) = context.getSharedPreferences(WELCOME_FILE, Context.MODE_PRIVATE).edit().putBoolean(WELCOME_PENDING, v).apply()

    /** Приложения из набора по умолчанию, с которых человек сам снял галочку: обратно не ставим. */
    var appsUnticked: Set<String>
        get() = sp.getStringSet("appsUnticked", emptySet()).orEmpty()
        set(v) = sp.edit().putStringSet("appsUnticked", v.toSet()).apply()

    /** Приложения, которые добавлены автоматически из выбранных списков, а не вручную. */
    var appsListAuto: Set<String>
        get() = sp.getStringSet("appsListAuto", emptySet()).orEmpty()
        set(v) = sp.edit().putStringSet("appsListAuto", v.toSet()).apply()

    /** Установленные браузеры, найденные на экране приложений; сохраняем для VPN-процесса. */
    var browserPackages: Set<String>
        get() = sp.getStringSet("browserPackages", emptySet()).orEmpty()
        set(v) {
            val next = v.toSet()
            if (next == browserPackages) return
            sp.edit().putStringSet("browserPackages", next).apply()
            pushToService()
        }

    /** Установленные приложения, связанные с включёнными списками; используется для маршрутизации по UID. */
    var appsListRouteScope: Set<String>
        get() = sp.getStringSet("appsListRouteScope", emptySet()).orEmpty()
        set(v) = sp.edit().putStringSet("appsListRouteScope", v.toSet()).apply()

    /**
     * С 1.10.44 (в бете — с 1.10.44-beta4): приложения, которым «второй выход по умолчанию» уже поставлен
     * или решено не ставить (см. SecondDefaults) — больше их не трогаем: выбрал человек потом «Само» —
     * так и останется. Попадает в резервную копию; в копиях до 1.10.44 (и бет до beta4) этой отметки нет,
     * и после восстановления такой копии правило поставится тем, у кого в копии выход «Само».
     */
    var secondDefaultsSeen: Set<String>
        get() = sp.getStringSet("secondDefaultsSeen", emptySet()).orEmpty()
        set(v) = sp.edit().putStringSet("secondDefaultsSeen", v.toSet()).apply()

    /**
     * Человек хоть раз сохранил панель «Туннели» сам (1.10.51-beta4-10.3). После этого никакая
     * автоматика (набор по умолчанию, второй выход по умолчанию, привязка приложений к спискам)
     * больше не отмечает галочки: что сохранили — то и работает, пока человек сам не переменит.
     */
    var tunnelPanelChosen: Boolean
        get() = sp.getBoolean("tunnelPanelChosen", false)
        set(v) = sp.edit().putBoolean("tunnelPanelChosen", v).apply()

    /**
     * Приложения набора по умолчанию, которые приложение уже учло (1.10.51-beta4-10.2). Новые
     * приложения из набора отмечаются один раз — при установке; снятую руками галочку это больше
     * не возвращает.
     */
    var defaultAppsSeen: Set<String>
        get() = sp.getStringSet("defaultAppsSeen", emptySet()).orEmpty()
        set(v) = sp.edit().putStringSet("defaultAppsSeen", v).apply()

    var appsSelected: Set<String>
        get() = sp.getStringSet("appsSelected", emptySet()).orEmpty()
        set(v) {
            sp.edit().putStringSet("appsSelected", v).apply()
            pushToService()
        }

    /**
     * Выход по приложениям (с 1.10.39, см. AppExit): пакет → «Всегда WARP» или «Второй выход».
     * Приложения без записи — «Само», по адресам. Хранится строками «пакет|правило».
     *
     * В одном строковом наборе лежат и свои выходы (с 1.10.52.13): «пакет|c|uuid» — приложение
     * целиком через свой профиль из «Моих конфигов». Старые сборки такие строки не разбирают —
     * откат приложения правила не ломает. Здесь читаются обе формы; записывает этот сеттер только
     * числовые правила (свои строки должен передать [appExitsCustom]).
     */
    var appExits: Map<String, Int>
        get() {
            val lines = sp.getStringSet("appExits", emptySet()).orEmpty()
            val rules = dev.warpscout.core.tunnel.AppExit.decodeAll(lines).toMutableMap()
            dev.warpscout.core.tunnel.AppExit.decodeAllOpera(lines).forEach { pkg ->
                rules[pkg] = dev.warpscout.core.tunnel.AppExit.OPERA
            }
            return rules
        }
        set(v) {
            // Свои выходы сохраняем: сеттер вызывается из интерфейса при смене WARP/Второй выход/Opera —
            // назначенные профили терять нельзя. Свою строку снимаем, если приложению теперь назначено
            // другое правило (Opera/WARP/Второй) — иначе две строки спорят при чтении.
            val custom = appExitsCustom.filterKeys {
                v[it] != dev.warpscout.core.tunnel.AppExit.OPERA &&
                    v[it] != dev.warpscout.core.tunnel.AppExit.WARP &&
                    v[it] != dev.warpscout.core.tunnel.AppExit.SECOND
            }
            val opera = v.filterValues { it == dev.warpscout.core.tunnel.AppExit.OPERA }.keys
            sp.edit().putStringSet(
                "appExits",
                (dev.warpscout.core.tunnel.AppExit.encodeAll(v) +
                    dev.warpscout.core.tunnel.AppExit.encodeAllCustom(custom) +
                    dev.warpscout.core.tunnel.AppExit.encodeAllOpera(opera)).toSet()
            ).apply()
            pushToService()
        }

    /** Свои выходы (с 1.10.52.13): пакет → uuid профиля из «Моих конфигов». */
    var appExitsCustom: Map<String, String>
        get() = dev.warpscout.core.tunnel.AppExit.decodeAllCustom(sp.getStringSet("appExits", emptySet()).orEmpty())
        set(v) {
            val numeric = appExits
            // Назначение приложения своему выходу снимает его строку Opera (и наоборот в сеттере appExits).
            val opera = appExitsOpera.filter { it !in v }
            sp.edit().putStringSet(
                "appExits",
                (dev.warpscout.core.tunnel.AppExit.encodeAll(numeric) +
                    dev.warpscout.core.tunnel.AppExit.encodeAllCustom(v) +
                    dev.warpscout.core.tunnel.AppExit.encodeAllOpera(opera)).toSet()
            ).apply()
            pushToService()
        }

    /** Пакеты приложений, назначенных на выход Opera VPN («pkg|o» в том же наборе). */
    val appExitsOpera: Set<String>
        get() = dev.warpscout.core.tunnel.AppExit.decodeAllOpera(sp.getStringSet("appExits", emptySet()).orEmpty())

    /** Включён отдельный выход Opera VPN (в черновой сборке Opera включён по умолчанию; сеть не трогает, пока нет назначенных приложений). */
    var operaEnabled: Boolean
        get() = sp.getBoolean("operaEnabled", true)
        set(v) {
            sp.edit().putBoolean("operaEnabled", v).apply()
            pushToService()
        }

    /** Регион выхода Opera VPN: EU / AM / AS. */
    var operaRegion: String
        get() = dev.warpscout.core.opera.OperaApi.normalizeRegion(sp.getString("operaRegion", "EU"))
        set(v) {
            sp.edit().putString("operaRegion", dev.warpscout.core.opera.OperaApi.normalizeRegion(v)).apply()
            pushToService()
        }

    /** Подключаться к API и прокси Opera через WARP (true) или напрямую через protect() (false). */
    var operaViaWarp: Boolean
        get() = sp.getBoolean("operaViaWarp", true)
        set(v) {
            sp.edit().putBoolean("operaViaWarp", v).apply()
            pushToService()
        }

    /** Необязательный внешний SNI для прямого подключения к прокси Opera (пусто = автоподбор). */
    var operaFakeSni: String
        get() = sp.getString("operaFakeSni", "").orEmpty().trim()
        set(v) {
            val clean = v.trim()
            if (clean == operaFakeSni) return
            sp.edit().putString("operaFakeSni", clean).apply()
            pushToService()
        }

    /** Необязательный внешний прокси (`socks5://...` или `http://...`) для прямого подключения к Opera. */
    var operaUpstreamProxy: String
        get() = sp.getString("operaUpstreamProxy", "").orEmpty().trim()
        set(v) {
            val clean = v.trim()
            if (clean == operaUpstreamProxy) return
            sp.edit().putString("operaUpstreamProxy", clean).apply()
            pushToService()
        }

    // ------------------------------------------------------------- LAN / Wi-Fi прокси

    /** Включена ли раздача трафика по локальной сети (SOCKS5 + HTTP/PAC, только TCP). */
    var lanProxyEnabled: Boolean
        get() = sp.getBoolean("lanProxyEnabled", false)
        set(v) {
            if (v) ensureLanCredentials()
            sp.edit().putBoolean("lanProxyEnabled", v).apply()
            pushToService()
        }

    /** Порт SOCKS5 (0 = выключен, иначе 1024..65535). */
    var lanProxySocksPort: Int
        get() = dev.warpscout.core.lan.LanProxyConfig.normalizePort(
            sp.getInt("lanProxySocksPort", dev.warpscout.core.lan.LanProxyConfig.DEFAULT_SOCKS_PORT),
            dev.warpscout.core.lan.LanProxyConfig.DEFAULT_SOCKS_PORT,
        )
        set(v) {
            sp.edit().putInt(
                "lanProxySocksPort",
                dev.warpscout.core.lan.LanProxyConfig.normalizePort(
                    v,
                    dev.warpscout.core.lan.LanProxyConfig.DEFAULT_SOCKS_PORT,
                ),
            ).apply()
        }

    /** Порт HTTP / PAC / веб-памятки (0 = выключен, иначе 1024..65535). */
    var lanProxyHttpPort: Int
        get() = dev.warpscout.core.lan.LanProxyConfig.normalizePort(
            sp.getInt("lanProxyHttpPort", dev.warpscout.core.lan.LanProxyConfig.DEFAULT_HTTP_PORT),
            dev.warpscout.core.lan.LanProxyConfig.DEFAULT_HTTP_PORT,
        )
        set(v) {
            sp.edit().putInt(
                "lanProxyHttpPort",
                dev.warpscout.core.lan.LanProxyConfig.normalizePort(
                    v,
                    dev.warpscout.core.lan.LanProxyConfig.DEFAULT_HTTP_PORT,
                ),
            ).apply()
        }

    var lanProxyUser: String
        get() = sp.getString("lanProxyUser", "").orEmpty()
        set(v) {
            sp.edit().putString("lanProxyUser", v.trim()).apply()
        }

    var lanProxyPass: String
        get() = sp.getString("lanProxyPass", "").orEmpty()
        set(v) {
            sp.edit().putString("lanProxyPass", v.trim()).apply()
        }

    var lanProxyNoAuth: Boolean
        get() = sp.getBoolean("lanProxyNoAuth", false)
        set(v) {
            sp.edit().putBoolean("lanProxyNoAuth", v).apply()
        }

    var lanProxyMode: Int
        get() = dev.warpscout.core.lan.LanProxyConfig.normalizeMode(
            sp.getInt("lanProxyMode", dev.warpscout.core.lan.LanProxyConfig.MODE_CONFIG)
        )
        set(v) {
            sp.edit().putInt("lanProxyMode", dev.warpscout.core.lan.LanProxyConfig.normalizeMode(v)).apply()
        }

    var lanProxyExit: Int
        get() = dev.warpscout.core.lan.LanProxyConfig.normalizeExit(
            sp.getInt("lanProxyExit", dev.warpscout.core.lan.LanProxyConfig.EXIT_AUTO)
        )
        set(v) {
            sp.edit().putInt("lanProxyExit", dev.warpscout.core.lan.LanProxyConfig.normalizeExit(v)).apply()
        }

    var lanProxyLanOnly: Boolean
        get() = sp.getBoolean("lanProxyLanOnly", true)
        set(v) {
            sp.edit().putBoolean("lanProxyLanOnly", v).apply()
        }

    var lanProxyStrictTun: Boolean
        get() = sp.getBoolean("lanProxyStrictTun", false)
        set(v) {
            sp.edit().putBoolean("lanProxyStrictTun", v).apply()
        }

    /** Гарантирует, что для LAN-прокси сгенерирована случайная пара логин/пароль (если оба пусты). */
    fun ensureLanCredentials() {
        val u = sp.getString("lanProxyUser", "").orEmpty()
        val p = sp.getString("lanProxyPass", "").orEmpty()
        if (u.isEmpty() && p.isEmpty()) {
            regenerateLanProxyCredentials()
        }
    }

    fun regenerateLanProxyCredentials() {
        sp.edit()
            .putString("lanProxyUser", dev.warpscout.core.lan.LanProxyConfig.generateUsername())
            .putString("lanProxyPass", dev.warpscout.core.lan.LanProxyConfig.generatePassword())
            .apply()
    }

    /**
     * Правила, которые действуют сейчас: второй выход/Opera включены и Android 10+ (раньше система не
     * говорит VPN, чьё соединение). Выключили второй выход — правила хранятся, но не действуют: иначе
     * приложение со «Вторым выходом» шло бы через туннель, а кнопки в его строке не видно. Правила
     * Opera действуют только при включённом Opera-выходе.
     */
    fun appExitsActive(): Map<String, Int> =
        if (secondExitOn && android.os.Build.VERSION.SDK_INT >= 29) {
            appExits.filterValues { it != dev.warpscout.core.tunnel.AppExit.OPERA || operaEnabled }
        } else emptyMap()

    /** Приложения с выходом «Второй выход» — целиком через второй выход. */
    fun secondExitApps(): Set<String> =
        appExitsActive().filterValues { it == dev.warpscout.core.tunnel.AppExit.SECOND }.keys

    /** Приложения с выходом «Opera VPN» (только при включённом Opera и Android 10+). */
    fun operaExitApps(): Set<String> =
        if (operaEnabled && android.os.Build.VERSION.SDK_INT >= 29) appExitsOpera else emptySet()

    /**
     * Отмеченные BLOCK-списки. С 1.10.51-beta4-10 пустой выбор — это именно «ничего», а не повод
     * снова поставить Russia all: человек снял все галочки и сохранил — значит так и надо.
     * Флаг [allowBlockChosen] отличает «ни разу не настраивали» (тогда действует стартовый
     * Russia all) от «настроили и оставили пусто».
     */
    var allowBlockIds: Set<String>
        get() {
            val lists = dev.warpscout.core.lists.AllowLists
            val raw = sp.getStringSet("allowBlock", null)
                ?: return if (sp.getBoolean("allowBlockChosen", false)) emptySet() else setOf(lists.ALL_BLOCKED_ID)
            return lists.normalizeBlockSelection(raw)
        }
        set(v) {
            val norm = dev.warpscout.core.lists.AllowLists.normalizeBlockSelection(v)
            sp.edit()
                .putStringSet("allowBlock", norm)
                .putBoolean("allowBlockChosen", true)
                .apply()
            // Список YouTube решает, добавлять ли сети Google для видео (с 1.10.33, см. youtubeTunneled).
            pushToService()
        }

    /** Делал ли человек выбор списков хоть раз (после этого пустой набор — это «ничего»). */
    fun blockChosen(): Boolean = sp.getBoolean("allowBlockChosen", false)

    var allowDirectIds: Set<String>
        get() = sp.getStringSet("allowDirect", null)
            ?: dev.warpscout.core.lists.AllowLists.bySide(dev.warpscout.core.lists.ListSide.DIRECT)
                .map { it.id }.toSet()
        set(v) = sp.edit().putStringSet("allowDirect", v).apply()

    /** Сколько доменов максимум разворачиваем в маршруты (DoH-запросов будет в два раза больше). */
    var routeDomainBudget: Int
        get() = sp.getInt("routeBudget", 220)
        set(v) = sp.edit().putInt("routeBudget", v.coerceIn(0, 1200)).apply()

    /** true — в подбор добавляются проверки по загруженным спискам (и «заблокированное», и «_ru-side_»). */
    var checkByLists: Boolean
        get() = sp.getBoolean("checkByLists", false)
        set(v) = sp.edit().putBoolean("checkByLists", v).apply()

    var autoApply: Boolean
        get() = sp.getBoolean("autoApply", true)
        set(v) = sp.edit().putBoolean("autoApply", v).apply()

    /** Когда последний раз заканчивался подбор — чтобы на экране было видно «это свежий конфиг». */
    var lastTunedAt: Long
        get() = sp.getLong("lastTunedAt", 0L)
        set(v) = sp.edit().putLong("lastTunedAt", v).apply()

    /** Последняя точка входа, которая реально поднялась: её пробуем раньше «сегодняшней». */
    /**
     * Очередь точек входа из последнего подключения — её читает процесс туннеля, чтобы после
     * смены сети перейти на следующую точку самому, не ожидая нажатия «Подключить».
     */
    var failoverQueue: List<String>
        get() = (sp.getString("failoverQueue", "") ?: "")
            .split('\n')
            .map { it.trim() }
            .filter { it.isNotEmpty() }
        set(v) = sp.edit().putString("failoverQueue", v.distinct().take(12).joinToString("\n")).apply()

    var lastEndpoint: String
        get() = sp.getString("lastEndpoint", "").orEmpty()
        set(v) = sp.edit().putString("lastEndpoint", v).apply()

    /**
     * Резервная точка, выбранная человеком в «Резервном» (host:port; пусто — не выбрана). Её же
     * получает сервис: если текущая точка замолчит, он перейдёт на неё первой.
     *
     * С 1.10.28 это резервная для Wi-Fi (и любой немобильной сети), а для мобильной — своя,
     * [backupMobile]. Прежнее единственное значение остаётся здесь: выбирали его чаще всего дома.
     */
    var backupEndpoint: String
        get() = sp.getString("backupEndpoint", "").orEmpty()
        set(v) {
            sp.edit().putString("backupEndpoint", v.trim()).apply()
            pushToService()
        }

    /** Резервная точка для мобильной сети (см. [backupEndpoint]). */
    var backupMobile: String
        get() = sp.getString("backupMobile", "").orEmpty()
        set(v) {
            sp.edit().putString("backupMobile", v.trim()).apply()
            pushToService()
        }

    /** Резервная точка группы сетей (`ConfigShortlist.GROUP_WIFI` / `GROUP_MOBILE`). */
    fun backupFor(group: String): String =
        if (group == ConfigShortlist.GROUP_MOBILE) backupMobile else backupEndpoint

    /**
     * Отметить резервную для группы сетей. Только запоминает: туннель не трогается — переход
     * сейчас делает отдельная кнопка «Перейти сейчас».
     */
    fun setBackupFor(group: String, endpoint: String) {
        val mobile = group == ConfigShortlist.GROUP_MOBILE
        val trimmed = endpoint.trim()
        if (mobile) {
            backupMobile = trimmed
            sp.edit()
                .putBoolean("backupManualMobile", trimmed.isNotBlank())
                .putBoolean("backupClearedMobile", trimmed.isBlank())
                .apply()
        } else {
            backupEndpoint = trimmed
            sp.edit()
                .putBoolean("backupManualWifi", trimmed.isNotBlank())
                .putBoolean("backupClearedWifi", trimmed.isBlank())
                .apply()
        }
    }

    /** Пользователь вручную очистил резервную точку в этой группе сетей. */
    fun isBackupCleared(group: String): Boolean =
        sp.getBoolean(if (group == ConfigShortlist.GROUP_MOBILE) "backupClearedMobile" else "backupClearedWifi", false)

    /**
     * Автоматически поставить вторую лучшую проверенную точку, не трогая ручной выбор.
     * При [respectCleared] == true (подстановка из уже сохранённой очереди в UI) также уважает
     * явное «Убрать резервную»; новый подбор ([respectCleared] == false) ставит свежую пару.
     */
    fun updateAutomaticBackup(group: String, endpoint: String, respectCleared: Boolean = false): Boolean {
        val trimmed = endpoint.trim()
        if (trimmed.isBlank()) return false
        val mobile = group == ConfigShortlist.GROUP_MOBILE
        if (sp.getBoolean(if (mobile) "backupManualMobile" else "backupManualWifi", false)) return false
        if (respectCleared && isBackupCleared(group)) return false
        if (mobile) {
            backupMobile = trimmed
            sp.edit().putBoolean("backupClearedMobile", false).apply()
        } else {
            backupEndpoint = trimmed
            sp.edit().putBoolean("backupClearedWifi", false).apply()
        }
        return true
    }

    // ---------------------------------------------- переключатели новых функций
    //
    // Каждую новую автоматику можно выключить, не дожидаясь новой версии: если на каком-то
    // телефоне или сети она ведёт себя плохо, человек сам решает, без неё лучше или с ней.
    // По умолчанию всё включено. Читает их сервис — поэтому каждая запись уходит в его снимок.

    /** Поднимать туннель самому после перезагрузки телефона и обновления приложения. */
    var featAutoStart: Boolean
        get() = sp.getBoolean("featAutoStart", true)
        set(v) {
            sp.edit().putBoolean("featAutoStart", v).apply()
            pushToService()
        }

    /** Разрешить автозапуск после загрузки/обновления, даже если туннель выключили вручную. */
    var featAutoStartAfterManualStop: Boolean
        get() = sp.getBoolean("featAutoStartAfterManualStop", false)
        set(v) {
            sp.edit().putBoolean("featAutoStartAfterManualStop", v).apply()
            pushToService()
        }

    /** Проверка связи дважды не прошла — переподключаться. */
    var featLinkReconnect: Boolean
        get() = sp.getBoolean("featLinkReconnect", true)
        set(v) {
            sp.edit().putBoolean("featLinkReconnect", v).apply()
            pushToService()
        }

    /** Короткий замер скорости после подключения (он же ловит «заморозку»). */
    var featSpeedAuto: Boolean
        get() = sp.getBoolean("featSpeedAuto", true)
        set(v) {
            sp.edit().putBoolean("featSpeedAuto", v).apply()
            pushToService()
        }

    /** Загрузка дважды «замёрзла» — переходить на другую точку. */
    var featFreezeReconnect: Boolean
        get() = sp.getBoolean("featFreezeReconnect", true)
        set(v) {
            sp.edit().putBoolean("featFreezeReconnect", v).apply()
            pushToService()
        }

    /** В раздельном режиме отправлять DNS-запросы через туннель. */
    var featDnsInTunnel: Boolean
        get() = sp.getBoolean("featDnsInTunnel", true)
        set(v) {
            sp.edit().putBoolean("featDnsInTunnel", v).apply()
            pushToService()
        }

    /**
     * Искать точку с выходом за рубежом, если выход WARP на этой сети — в России (с 1.10.34): на
     * зарядке с погашенным экраном, не чаще раза в сутки на сеть, туннель гаснет примерно на минуту.
     */
    var featAbroadSearch: Boolean
        get() = sp.getBoolean("featAbroadSearch", true)
        set(v) {
            sp.edit().putBoolean("featAbroadSearch", v).apply()
            pushToService()
        }

    /** Главная цель подбора; без явного выбора повторяем порядок 1.10.50. */
    var tunnelPriority: TuningPriority
        get() = runCatching {
            TuningPriority.valueOf(sp.getString("tunnelPriority", TuningPriority.LEGACY.name) ?: TuningPriority.LEGACY.name)
        }.getOrDefault(TuningPriority.LEGACY)
        set(v) = sp.edit().putString("tunnelPriority", v.name).apply()

    /** Перед UDP-подбором проверять признаки белых списков; при отказе UDP разрешает резерв MASQUE H2/TCP. */
    var considerWhitelist: Boolean
        get() = sp.getBoolean("considerWhitelist", false)
        set(v) {
            sp.edit().putBoolean("considerWhitelist", v).apply()
            pushToService()
        }

    /**
     * «Браузер — только к нужным сайтам» (с 1.10.35, так решил человек 23.11): браузер среди
     * выбранных приложений идёт через туннель только к сайтам второго выхода, своим сайтам и
     * отмеченным спискам; выбранные приложения известных сервисов — целиком (см. [routeParts]).
     */
    var featBrowserSites: Boolean
        get() = sp.getBoolean("featBrowserSites", true)
        set(v) {
            sp.edit().putBoolean("featBrowserSites", v).apply()
            pushToService()
        }

    /**
     * Сети выбранных приложений (с 1.10.35): списки их сервисов (AppServices), собранные в адреса —
     * подсети из списков и адреса доменов через DoH. Собираются при «Сохранить и применить»
     * (см. [appNetsReady]), подпись — [appNetsSignature].
     */
    var appNetsText: String
        get() = sp.getString("appNetsText", "").orEmpty()
        set(v) = sp.edit().putString("appNetsText", v.trim()).apply()

    var appNetsSig: String
        get() = sp.getString("appNetsSig", "").orEmpty()
        set(v) = sp.edit().putString("appNetsSig", v).apply()

    var appNetsAt: Long
        get() = sp.getLong("appNetsAt", 0L)
        set(v) = sp.edit().putLong("appNetsAt", v).apply()

    /**
     * Обход DPI в туннеле (с 1.10.49-beta3, см. DpiRelay): YouTube и X — напрямую с приёмом, где
     * «Проверить DPI» нашла, что приём помогает. По умолчанию включён: без проверки сети он ничего не меняет.
     */
    var featDpiBypass: Boolean
        get() = sp.getBoolean("featDpiBypass", true)
        set(v) {
            sp.edit().putBoolean("featDpiBypass", v).apply()
            pushToService()
        }

    /**
     * Стратегия обхода DPI для всех сервисов (с 1.10.49-beta4): «auto» — по проверке этой сети,
     * «off» — не обходить, id встроенного приёма (DpiTrick) или «custom» — своя строка ByeDPI.
     */
    var dpiStrategy: String
        get() = sp.getString("dpiStrategy", null)?.takeIf { it.isNotBlank() } ?: dev.warpscout.core.dpi.DpiPlan.AUTO
        set(v) {
            sp.edit().putString("dpiStrategy", v.trim().ifBlank { dev.warpscout.core.dpi.DpiPlan.AUTO }).apply()
            pushToService()
        }

    /** Выбор по сервисам (с beta4): «youtube=oob», «discord=off»; нет строки — как для всех. */
    var dpiOverrides: List<String>
        get() = sp.getString("dpiOverrides", "").orEmpty().split(',').map { it.trim() }.filter { it.contains('=') && !it.endsWith("=") }
        set(v) {
            sp.edit().putString("dpiOverrides", v.map { it.trim() }.filter { it.contains('=') && !it.endsWith("=") }.joinToString(",")).apply()
            pushToService()
        }

    /** Выбор сервиса [service] (с beta4); пусто — как для всех. */
    fun dpiOverride(service: String): String = dev.warpscout.core.dpi.DpiPlan.parseOverrides(dpiOverrides)[service].orEmpty()

    fun setDpiOverride(service: String, choice: String) {
        val map = LinkedHashMap(dev.warpscout.core.dpi.DpiPlan.parseOverrides(dpiOverrides))
        if (choice.isBlank()) map.remove(service) else map[service] = choice.trim()
        dpiOverrides = map.map { (k, v) -> "$k=$v" }
    }

    /** Своя стратегия — строка ByeDPI (с beta4), например «--split 1+s --disorder 3+s». */
    var dpiCustom: String
        get() = sp.getString("dpiCustom", "").orEmpty()
        set(v) {
            sp.edit().putString("dpiCustom", v.replace('\n', ' ').replace('\t', ' ').trim()).apply()
            pushToService()
        }

    /** Перед переключением на выбранную точку спрашивать её пробой (рабочий туннель не трогая). */
    var featProbeBeforeSwitch: Boolean
        get() = sp.getBoolean("featProbeBeforeSwitch", true)
        set(v) = sp.edit().putBoolean("featProbeBeforeSwitch", v).apply()

    /**
     * Вид главного экрана: [UI_SIMPLE] — одна кнопка, запасная точка и проверка связи;
     * [UI_ADVANCED] — все вкладки, как раньше; [UI_DEFAULT] — ещё не выбирали, решает сборка
     * (tunnel открывается упрощённым, scout — расширенным).
     */
    var uiMode: Int
        get() = sp.getInt("uiMode", UI_DEFAULT)
        set(v) = sp.edit().putInt("uiMode", v).apply()

    /** Упрощённый ли экран сейчас: выбор человека, а без него — то, что задано сборкой. */
    fun simpleUi(): Boolean = when (uiMode) {
        UI_SIMPLE -> true
        UI_ADVANCED -> false
        else -> BuildConfig.DEFAULT_SIMPLE
    }

    /** Тема: [THEME_SYSTEM] — как в системе, [THEME_LIGHT] — светлая, [THEME_DARK] — тёмная. */
    var themeMode: Int
        get() = sp.getInt("themeMode", THEME_SYSTEM).coerceIn(THEME_SYSTEM, THEME_DARK)
        set(v) = sp.edit().putInt("themeMode", v.coerceIn(THEME_SYSTEM, THEME_DARK)).apply()

    /**
     * Язык интерфейса (с 1.10.52): [LANG_SYSTEM] — как в системе, [LANG_RU] — русский,
     * [LANG_EN] — English. Применяется через [Lang.applyFromPrefs] (AppCompatDelegate per-app
     * locales); процесс туннеля узнаёт язык из снимка [ServiceSettings] (поле appLanguage).
     */
    var appLanguage: Int
        get() = sp.getInt("appLanguage", LANG_SYSTEM).coerceIn(LANG_SYSTEM, LANG_EN)
        set(v) = sp.edit().putInt("appLanguage", v.coerceIn(LANG_SYSTEM, LANG_EN)).apply()

    /**
     * Дизайн (с 1.10.49-beta7): [DESIGN_PREMIUM] — по умолчанию (так решил человек: «по умолчанию новую
     * поставь»), [DESIGN_CLASSIC] — прежний вид; с 1.10.49-beta8 ещё [DESIGN_SOFT] («Нежный») и
     * [DESIGN_GLASS] («Стекло»). Тема (светлая/тёмная) — отдельно, [themeMode]. Неизвестное значение
     * (например, после отката на старую версию и обратно) — «Премиум».
     */
    var design: Int
        get() = sp.getInt("design", DESIGN_PREMIUM).let { if (it in DESIGN_CLASSIC..DESIGN_GLASS) it else DESIGN_PREMIUM }
        set(v) = sp.edit().putInt("design", if (v in DESIGN_CLASSIC..DESIGN_GLASS) v else DESIGN_PREMIUM).apply()

    /** Цвет «Нежного» (с 1.10.49-beta8): номер из [Design.SOFT_TONES], по умолчанию лаванда. */
    var softTone: Int
        get() = sp.getInt("softTone", 0).coerceIn(0, SOFT_TONES - 1)
        set(v) = sp.edit().putInt("softTone", v.coerceIn(0, SOFT_TONES - 1)).apply()

    /** Сочетание «Стекла» (с 1.10.49-beta8): номер из [Design.GLASS_TONES], по умолчанию «Киберпанк». */
    var glassTone: Int
        get() = sp.getInt("glassTone", 0).coerceIn(0, GLASS_TONES - 1)
        set(v) = sp.edit().putInt("glassTone", v.coerceIn(0, GLASS_TONES - 1)).apply()

    /**
     * Какие разделы «Настроек» раскрыты (с 1.10.49-beta5, см. [SettingsAccordion]): ключи через
     * запятую. Пусто — все свёрнуты, видны только заголовки. С 1.10.49-beta6 здесь же ключ
     * `apps_list` — раскрыт ли список приложений в «Маршрутах».
     */
    var settingsOpen: Set<String>
        get() = sp.getString("settingsOpen", "").orEmpty()
            .split(',').map { it.trim() }.filter { it.isNotEmpty() }.toSet()
        set(v) = sp.edit().putString("settingsOpen", v.sorted().joinToString(",")).apply()

    /** Историческая отметка старого поведения; секция стратегии теперь всегда свёрнута при входе. */
    var priorityStrategySeen: Boolean
        get() = sp.getBoolean("priorityStrategySeen", false)
        set(v) = sp.edit().putBoolean("priorityStrategySeen", v).apply()

    /** Регион выхода, определённый последним подключением (colo · страна · адрес). */
    var lastExitRegion: String
        get() = sp.getString("lastExitRegion", "").orEmpty()
        set(v) = sp.edit().putString("lastExitRegion", v).apply()

    /**
     * Какой конфиг из тройки сейчас работает (`host:port|шум`). Отдельно от [lastConfigText]:
     * текст последнего конфига зависит от выбранного клиента (Amnezia/WireGuard/Clash), и сравнивать
     * его с записью в списке напрямую нельзя — активная строка переставала бы подсвечиваться.
     */
    var shortlistActive: String
        get() = sp.getString("shortlistActive", "").orEmpty()
        set(v) = sp.edit().putString("shortlistActive", v).apply()

    /**
     * Последний конфиг, которым поднимали туннель (текст WireGuard/AmneziaWG). Нужен плитке
     * быстрых настроек: она подключает «то же, что в прошлый раз», не собирая конфиг заново.
     */
    var lastConfigText: String
        get() = sp.getString("lastConfigText", "").orEmpty()
        set(v) = sp.edit().putString("lastConfigText", v).apply()

    var lastTunedEndpoint: String
        get() = sp.getString("lastTunedEndpoint", "").orEmpty()
        set(v) = sp.edit().putString("lastTunedEndpoint", v).apply()

    var lastTunedScore: Int
        get() = sp.getInt("lastTunedScore", 0)
        set(v) = sp.edit().putInt("lastTunedScore", v).apply()

    /** Когда endpoint реально сменился: «новый конфиг» ≠ «тот же, просто перепроверен». */
    var lastChangedAt: Long
        get() = sp.getLong("lastChangedAt", 0L)
        set(v) = sp.edit().putLong("lastChangedAt", v).apply()

    val junkPool: List<JunkProfile>
        get() = availableJunkProfiles.filter { it.name in enabledJunk }
            .ifEmpty { listOf(JunkLibrary.none()) }

    /**
     * Что именно сканить.
     *
     *  • поле «IP или подсети» пустое — берём пул самого генератора (подсети Cloudflare × порты);
     *  • строки вида `1.2.3.4:500`, `engage.cloudflareclient.com:443`, `188.114.96.1-10:443`,
     *    `8.6.112.*:943` — сканируем ровно их (режим EXPLICIT, звёздочка и диапазоны разбираются ядром);
     *  • строка без порта — к ней применяются порты из второго поля (или все 52 порта AWG, если поле
     *    портов пустое).
     */
    fun endpointSpec(): EndpointSpec {
        val lines = hostsText.split('\n', ',').map { it.substringBefore('#').trim() }.filter { it.isNotEmpty() }
        val ports = portsText.split(',', ' ', '\n').mapNotNull { it.trim().toIntOrNull() }
        val seed = System.currentTimeMillis() / (24L * 3600_000L)   // один и тот же пул в течение суток
        val mode = when (poolMode) {
            POOL_MASQUE -> PoolMode.STRATIFIED
            POOL_FULL -> PoolMode.FULL
            else -> if (endpointCount >= 900) PoolMode.FULL else PoolMode.STRATIFIED
        }
        val base = when (poolMode) {
            POOL_MASQUE -> EndpointSpec(
                subnets = dev.warpscout.core.net.WarpDefaults.MASQUE_SUBNETS,
                ports = if (ports.isEmpty()) dev.warpscout.core.net.WarpDefaults.MASQUE_PORTS else ports,
                mode = mode, maxEndpoints = endpointCount, seed = seed
            )
            POOL_FULL -> EndpointSpec(mode = PoolMode.FULL, maxEndpoints = endpointCount, seed = seed, includeIpv6 = scanIpv6Endpoints)
            else -> EndpointSpec(
                ports = if (ports.isEmpty()) dev.warpscout.core.net.WarpDefaults.AWG_PORTS else ports,
                mode = mode, maxEndpoints = endpointCount, seed = seed, includeIpv6 = scanIpv6Endpoints
            )
        }
        if (lines.isEmpty()) return base
        // Набран свой список: он важнее режима (режим тогда только про «сколько» и про FULL/STRATIFIED).
        val explicit = lines.flatMap { line ->
            val p = if (line.contains(':')) null else ports
            when {
                line.contains(':') -> listOf(line)
                p != null && p.isNotEmpty() -> p.map { "$line:$it" }
                else -> listOf("$line:*")
            }
        }
        return base.copy(subnets = emptyList(), hostnames = explicit, mode = PoolMode.EXPLICIT,
            maxEndpoints = maxOf(endpointCount, explicit.size))
    }

    fun confTargetEnum(): dev.warpscout.core.config.ConfTarget =
        dev.warpscout.core.config.ConfTarget.values()[confTarget.coerceIn(0, 3)]

    fun routesModeName(): String = context.getString(
        when {
            runCatching { browserSitesActive() }.getOrDefault(false) -> R.string.routes_mode_browser
            routesMode == 2 -> R.string.routes_mode_lists
            routesMode == 3 -> R.string.routes_mode_manual
            else -> R.string.routes_mode_all
        }
    )

    // ------------------------------------------------ браузер — только к нужным сайтам (с 1.10.35)
    //
    // Android решает сначала по приложению, потом по адресам, и адреса у туннеля общие для всех
    // выбранных приложений. Поэтому «браузер — только к сайтам, Telegram — целиком» выражается так:
    // маршруты = нужные сайты + сети выбранных приложений. Telegram, Instagram, YouTube ходят только в
    // свои сети и идут целиком; браузеру из этих маршрутов достаются только сайты (и сайты тех же
    // сервисов: youtube.com, instagram.com — маршруты общие). Сайты второго выхода сервис добавляет
    // в маршруты сам. Приложения без известного сервиса при неполных маршрутах идут только к сайтам —
    // экран об этом предупреждает (так решил человек 23.11).

    /**
     * Чьи сети нужны маршрутам: выбранные приложения в режиме «только выбранные» и (с 1.10.39)
     * приложения с выходом «Второй выход» в любом режиме — они идут через туннель целиком.
     */
    fun appsForNets(): Set<String> = (if (appsMode == APPS_ONLY) appsSelected else emptySet()) + secondExitApps() + operaExitApps()

    /** Списки сервисов этих приложений. */
    fun appNetsLists(): List<String> = dev.warpscout.core.lists.AppServices.listsFor(appsForNets())

    /** Подпись сетей приложений: правила сборки и списки. Изменилась — собрать заново. */
    fun appNetsSignature(): String =
        "v${dev.warpscout.core.lists.AllowListPlanner.VERSION};" + appNetsLists().sorted().joinToString(",")

    /** Сети выбранных приложений собраны под нынешний выбор (или собирать нечего). */
    fun appNetsReady(): Boolean = appNetsLists().isEmpty() || (appNetsText.isNotBlank() && appNetsSig == appNetsSignature())

    /** Браузеры, которые реально включены в туннель при текущем режиме приложений. */
    fun selectedBrowsers(): List<String> = when (appsMode) {
        APPS_ONLY -> browserPackages.filter { it in appsSelected }
        APPS_EXCEPT -> browserPackages.filter { it !in appsSelected }
        else -> browserPackages.toList()
    }

    /** Пакеты, для которых адреса могут выбирать WARP/второй выход: браузеры плюс связанные приложения. */
    fun addressScopedApps(): Set<String> {
        val browserRulesOn = featBrowserSites || routesMode == 2 || routesMode == 3 ||
            (appsMode == APPS_ALL && routesMode == 0 && secondExitOn)
        val browsers = if (browserRulesOn) selectedBrowsers().toSet() else emptySet()
        val includedListApps = when (appsMode) {
            APPS_ONLY -> appsListRouteScope.intersect(appsSelected)
            APPS_EXCEPT -> appsListRouteScope - appsSelected
            else -> appsListRouteScope
        }
        return browsers + includedListApps
    }

    /** Выбранные приложения, сетей которых мы не знаем (не браузеры и не известные сервисы). */
    fun unknownSelectedApps(): List<String> {
        if (appsMode != APPS_ONLY) return emptyList()
        return appsSelected.filter { pkg ->
            dev.warpscout.core.lists.AppServices.serviceOf(pkg) == null && !Browsers.isBrowser(context, pkg)
        }.sorted()
    }

    /** Если включён адресный режим браузеров и в «только выбранные» отмечен хотя бы один браузер,
     * для него объединяем отмеченные списки и свои сайты независимо от основного режима адресов. */
    fun browserSitesWanted(): Boolean =
        selectedBrowsers().isNotEmpty() && (featBrowserSites || routesMode == 2 || routesMode == 3)

    /**
     * То же, и сети выбранных приложений собраны. Пока не собраны — по-старому (браузер целиком):
     * иначе Telegram и YouTube остались бы без своих сетей.
     */
    fun browserSitesActive(): Boolean = browserSitesWanted() && appNetsReady()

    /**
     * Полный маршрут в режиме «только выбранные» включаем автоматически, если ручной или аварийный
     * выбор может отправить приложение во второй выход. Иначе Android пропустил бы к диспетчеру только
     * адреса из списков, а неизвестные адреса того же приложения утекали бы мимо туннеля.
     * В режимах «все приложения» и «все, кроме» не расширяем частичные маршруты для всего набора.
     *
     * «Всё, кроме российских сетей» (журнал 24.11, 14:44–15:24): TikTok шёл через второй выход (Румыния),
     * но соединения к серверам в российских сетях — кешам CDN у операторов, которые подсказывает DNS через
     * московскую площадку WARP, — шли мимо туннеля, с российского адреса оператора.
     */
    /**
     * Полный захват в режиме «только выбранные», когда есть приложения на «Opera VPN»: чтобы их
     * адреса не из списков не утекали мимо tun и попали в диспетчер Opera.
     */
    fun operaWholeActive(): Boolean {
        if (appsMode != APPS_ONLY || !operaEnabled || android.os.Build.VERSION.SDK_INT < 29) return false
        if (operaExitApps().isEmpty()) return false
        val browser = runCatching { browserSitesWanted() }.getOrDefault(false)
        return routesMode == 1 || routesMode == 2 || routesMode == 3 || browser
    }

    fun secondWholeActive(): Boolean {
        if (appsMode != APPS_ONLY || !secondExitOn || android.os.Build.VERSION.SDK_INT < 29) return false
        val autoCandidate = appsSelected.any { pkg ->
            val rule = appExits[pkg]
            if (rule == dev.warpscout.core.tunnel.AppExit.WARP ||
                rule == dev.warpscout.core.tunnel.AppExit.SECOND ||
                rule == dev.warpscout.core.tunnel.AppExit.OPERA
            ) {
                false
            } else {
                val service = dev.warpscout.core.lists.AppServices.serviceOf(pkg)?.title
                service == "Telegram" || (service != null && dev.warpscout.core.tunnel.AppAuto.covers(service))
            }
        }
        if (secondExitApps().isEmpty() && !autoCandidate) return false
        val browser = runCatching { browserSitesWanted() }.getOrDefault(false)
        return routesMode == 1 || routesMode == 2 || routesMode == 3 || browser
    }

    /** Приложения «Второй выход» по названиям — для строки маршрутов и экрана. */
    fun secondWholeTitles(): String {
        val pm = context.packageManager
        return secondExitApps().map { pkg ->
            runCatching {
                @Suppress("DEPRECATION")
                pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString()
            }.getOrDefault(pkg)
        }.sorted().joinToString(", ")
    }

    /**
     * Приложения, из-за которых «браузер — только к нужным сайтам» перекрыт полным захватом туннеля.
     * null — конфликта нет (браузер либо не активен, либо второй/Opera-выход не забирает весь трафик).
     * Нужно для честного предупреждения на экране «Туннелирование»: иначе пользователь видит
     * «браузер — только к нужным сайтам», а реально браузер идёт целиком через WARP (см. secondWholeActive).
     */
    fun browserWholeConflictTitles(): String? {
        if (!runCatching { browserSitesActive() }.getOrDefault(false)) return null
        if (!runCatching { secondWholeActive() }.getOrDefault(false) &&
            !runCatching { operaWholeActive() }.getOrDefault(false)
        ) return null
        val pm = context.packageManager
        val names = (secondExitApps() + operaExitApps()).mapNotNull { pkg ->
            runCatching {
                @Suppress("DEPRECATION")
                pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString()
            }.getOrNull() ?: pkg
        }.sorted().distinct()
        return if (names.isEmpty()) null else names.joinToString(", ")
    }

    /** Маршруты по спискам собраны под нынешние отметки. */
    fun listsReady(): Boolean = allowedIpsText.isNotBlank() && listsBuiltSig == listsSignature()

    /**
     * Что реально попадёт в `AllowedIPs`.
     *
     * Режим 2 берёт уже собранный план (его собирают «Сохранить и применить» и «Обновить списки»:
     * домены разворачиваются в /32 и /128 через DoH, потому что WireGuard не умеет правила по именам).
     * Если плана нет — честно возвращаем «весь трафик», а не пустой конфиг, в котором ничего не едет.
     */
    /**
     * До 1.10.31 режим «вручную» брал AllowedIPs из поля CIDR (allowedIpsText). Теперь это «мои
     * сайты»: прежний список переносится туда один раз. В нём были только адреса и подсети —
     * маршруты готовы без сети, и туннель после обновления ведёт себя как раньше.
     */
    fun migrateManualRoutes() {
        if (routesMode != 3 || tunnelSites.isNotBlank() || allowedIpsText.isBlank()) return
        val text = allowedIpsText.split(',', '\n').map { it.trim() }.filter { it.isNotEmpty() }.joinToString("\n")
        tunnelSites = text
        val parsed = dev.warpscout.core.lists.SiteList.parse(text)
        if (parsed.hosts.isEmpty() && parsed.prefixes.isNotEmpty()) {
            tunnelSitesCidrs = dev.warpscout.core.lists.SiteList.cidrs(parsed, emptyMap()).joinToString(", ")
            tunnelSitesSig = text.trim()
            tunnelSitesAt = System.currentTimeMillis()
        }
    }

    /** Учитывать настроенные маршруты (AllowedIPs) при экспорте конфига для внешнего клиента. */
    var exportAllowedIps: Boolean
        get() = sp.getBoolean("exportAllowedIps", true)
        set(v) = sp.edit().putBoolean("exportAllowedIps", v).apply()

    /**
     * AllowedIPs для экспорта во внешний клиент (AmneziaWG, WireGuard, Clash).
     * При выключенной галочке — весь трафик (0.0.0.0/0 [, ::/0]).
     * При включённой — реально собранные маршруты (списки сайтов + свои сайты + сети выбранных
     * приложений + сети YouTube), без подмены на 0.0.0.0/0 ради внутреннего второго выхода.
     */
    fun exportAllowedIpsValue(useSelectedRoutes: Boolean = exportAllowedIps): String {
        if (!useSelectedRoutes) return onlyUsable(dev.warpscout.core.config.TunnelRoutes.FULL)
        val parts = routeParts()
        val combined = parts.all().ifBlank { dev.warpscout.core.config.TunnelRoutes.FULL }
        return onlyUsable(combined)
    }

    fun allowedIps(): String {
        // Основной выход Proton: весь захваченный Android VPN-трафик должен попасть в tun,
        // после чего сервис отправит его напрямую во второй WireGuard data plane.
        if (primaryProton && ProtonFree.isProton(secondProtonConf)) return "0.0.0.0/0, ::/0"
        // Полный захват выбранных приложений включается автоматически, когда нужен для второго выхода.
        if (runCatching { secondWholeActive() }.getOrDefault(false) ||
            runCatching { operaWholeActive() }.getOrDefault(false)
        ) return onlyUsable("0.0.0.0/0, ::/0")
        val parts = routeParts()
        return onlyUsable(parts.all())
    }

    /** Маршруты, которые нужны именно VpnService: плюс адреса второго выхода, чтобы браузерные
     * соединения из выбранных списков/сайтов действительно дошли до диспетчера и выбрали выход. */
    fun allowedIpsForTunnel(): String {
        val base = allowedIps()
        if (primaryProton || !secondExitOn || secondCidrs.isBlank() || addressScopedApps().isEmpty()) return base
        return onlyUsable(dev.warpscout.core.config.SplitRoutes.union(base, secondCidrs))
    }

    /**
     * Маршруты по режиму «Туннелирования» и сети Google для видео YouTube, которых в них нет.
     *
     * Сети Google (с 1.10.33) добавляются здесь, при подключении, а не только при сборке маршрутов:
     * маршруты, собранные прежней версией, их не содержали, а пересобираются они только по
     * «Сохранить и применить». Журнал 23.11: в режиме «сайты из списков» страница и превью YouTube
     * грузились, а видео шло мимо туннеля — по LTE, где его замедляет оператор, — и вставало.
     */
    private fun routeParts(): dev.warpscout.core.config.TunnelRoutes.Parts {
        val browser = runCatching { browserSitesActive() }.getOrDefault(false)
        // «Мои сайты» (с 1.10.31) — их адреса; до первой сборки — весь трафик. Прежний ручной
        // список переносится сам (см. migrateManualRoutes) — и здесь тоже: туннель может
        // подняться после обновления раньше, чем откроют экран (автозапуск, плитка).
        val own = when {
            browser && tunnelSites.isNotBlank() && tunnelSitesSig != tunnelSites.trim() -> ""
            browser -> tunnelSitesCidrs
            routesMode == 3 -> tunnelSitesCidrs.ifBlank { migrateManualRoutes(); tunnelSitesCidrs }
            else -> tunnelSitesCidrs
        }
        // Для браузера — только списки, собранные под нынешние отметки: устаревшие могли включать
        // то, с чего галочку уже сняли.
        val lists = if (browser && !listsReady()) "" else allowedIpsText
        // Сети выбранных приложений (с 1.10.35): Telegram, Instagram, YouTube идут целиком, даже
        // когда сайты выбраны не все. С 1.10.39 — и приложений с выходом «Второй выход».
        val appNets = if (appNetsLists().isNotEmpty() && appNetsReady()) appNetsText else ""
        return dev.warpscout.core.config.TunnelRoutes.compose(
            mode = routesMode,
            browser = browser,
            lists = lists,
            own = own,
            preset = dev.warpscout.core.presets.RoutePresets.BYPASS_WHITELIST_CSV,
            appNets = appNets,
            youtube = youtubeTunneled(),
        )
    }

    /**
     * Без IPv6-адреса в туннеле маршрут ::/0 — чёрная дыра: браузер радостно выбирает IPv6 и
     * половина сайтов «не открывается», хотя туннель поднят. Поэтому при выключенном IPv6
     * v6-маршруты не выпускаем вовсе.
     */
    private fun onlyUsable(routes: String): String {
        if (enableIpv6) return routes
        val v4 = routes.split(',').map { it.trim() }.filter { it.isNotEmpty() && !it.contains(':') }
        return if (v4.isEmpty()) "0.0.0.0/0" else v4.joinToString(", ")
    }

    /**
     * Идёт ли YouTube через туннель при маршрутах «только часть сайтов» (с 1.10.33): отмечен список
     * YouTube, среди выбранных приложений есть YouTube или его клиент, или он есть в «моих сайтах».
     * Тогда к маршрутам добавляются сети Google, откуда идёт видео: адреса видеосерверов выдаются
     * под каждое видео, и заранее в список их не внести.
     */
    fun youtubeTunneled(): Boolean {
        val lists = dev.warpscout.core.lists.AllowLists
        if (routesMode == 2 || runCatching { browserSitesActive() }.getOrDefault(false)) {
            // Пустой выбор — это «списки не выбраны»: сети Google для видео тогда не добавляем.
            val block = allowBlockIds.filter { lists.byId.containsKey(it) }
            if ("youtube" in block || lists.ALL_BLOCKED_ID in block) return true
        }
        if (appsMode == APPS_ONLY && appsSelected.any { DefaultApps.isYoutube(it) }) return true
        if (routesMode == 3 && YOUTUBE_SITE.containsMatchIn(tunnelSites)) return true
        return false
    }

    /**
     * Маршруты словами — строка в журнал сервиса при каждом подъёме (с 1.10.33): по ней видно, в
     * каком режиме поднялся туннель и добавились ли сети Google для видео YouTube.
     */
    fun routesNote(): String {
        if (primaryProton) return "основной выход Proton VPN: весь трафик напрямую"
        if (runCatching { secondWholeActive() }.getOrDefault(false)) {
            val rest = "сайты не из списков"
            return "весь трафик выбранных приложений вместо «${routesModeName()}»: на «Второй выход» стоят " +
                "${secondWholeTitles()} — они идут целиком; у остальных выбранных $rest идут через WARP, " +
                "а не мимо туннеля"
        }
        if (runCatching { operaWholeActive() }.getOrDefault(false)) {
            return "весь трафик выбранных приложений вместо «${routesModeName()}»: назначен выход Opera VPN " +
                "(${operaExitApps().size} прил.) — они целиком попадают в туннель (без утечки мимо)"
        }
        val parts = routeParts()
        val split = dev.warpscout.core.config.SplitRoutes
        val name = routesModeName()
        val full = split.prefixesOf(parts.base).any { it == "0.0.0.0/0" }
        val usable = { list: List<String> -> list.count { enableIpv6 || !it.contains(':') } }
        val base = when {
            parts.browser -> name + ": " + usable(split.prefixesOf(parts.base))
            routesMode == 0 && browserSitesWanted() -> "$name — браузер пока целиком: сети выбранных приложений ещё не собраны"
            routesMode == 0 -> name
            full && (routesMode == 2 || routesMode == 3) -> "$name — адреса ещё не собраны, пока весь трафик"
            else -> name + ": " + usable(split.prefixesOf(parts.base))
        }
        val apps = usable(parts.apps)
        val withApps = if (apps > 0) {
            val titles = dev.warpscout.core.lists.AppServices.titlesFor(appsSelected).joinToString(", ")
            "$base + сети выбранных приложений ($titles): $apps"
        } else {
            base
        }
        val added = usable(parts.video)
        val withVideo = if (added > 0) "$withApps + сети Google для видео YouTube: $added" else withApps
        val second = if (secondExitOn && secondCidrs.isNotBlank() && addressScopedApps().isNotEmpty()) {
            " + адреса второго выхода для браузеров и связанных приложений: ${usable(split.prefixesOf(secondCidrs))}"
        } else ""
        return withVideo + second
    }

    /**
     * Что проверять (с 1.10.30): отмеченные сервисы, свои сайты и, если включено, проверки по
     * скачанным спискам. Один и тот же список — для подбора и для «Проверить сейчас».
     */
    fun availabilityChecks(): List<dev.warpscout.core.model.ResourceCheck> {
        val chosen = availServices
        val services = Presets.SERVICE_CHECKS.filter { it.id in chosen }
        return services +
            Presets.customChecks(availCustom) +
            runCatching { listChecks() }.getOrDefault(emptyList())
    }

    /** Проверки по спискам: берём кеш `.lst` и превращаем в canary-запросы. */
    fun listChecks(limitPerList: Int = 3): List<dev.warpscout.core.model.ResourceCheck> {
        if (!checkByLists) return emptyList()
        val store = allowListStore()
        val picked = dev.warpscout.core.lists.AllowLists.loadAll(store)
        val out = mutableListOf<dev.warpscout.core.model.ResourceCheck>()
        for (list in dev.warpscout.core.lists.AllowLists.ALL) {
            val wantIds = if (list.side == dev.warpscout.core.lists.ListSide.BLOCK) allowBlockIds else allowDirectIds
            if (list.id !in wantIds) continue
            val cached = picked[list.id] ?: continue
            out += dev.warpscout.core.lists.AllowLists.checksFor(list, cached.parsed, limitPerList)
        }
        return out
    }

    /**
     * Донести «сервисные» настройки до процесса туннеля. SharedPreferences между процессами
     * расходятся (у каждого своя копия в памяти), поэтому сервис читает отдельный снимок в файле,
     * который переписывается здесь при каждом изменении.
     */
    private fun pushToService() {
        // Снимок собирается из настроек, и сборка маршрутов сама может записать настройку (перенос
        // ручного списка, см. migrateManualRoutes) — повторный вход пропускаем: внешний вызов
        // запишет снимок уже с перенесёнными значениями.
        if (pushing) return
        pushing = true
        try {
            val snapshot = serviceSettings()
            if (android.os.Looper.myLooper() == android.os.Looper.getMainLooper()) {
                dev.warpscout.app.status.ServiceSettingsStore.writeAsync(context, snapshot)
            } else {
                dev.warpscout.app.status.ServiceSettingsStore.write(context, snapshot)
            }
        } finally {
            pushing = false
        }
    }

    /** Идёт запись снимка для сервиса (см. pushToService). */
    private var pushing = false

    /**
     * Снимок для сервиса — в одном месте. Раньше он собирался здесь и ещё раз в
     * `ServiceSettingsStore.syncFromPrefs`, и новое поле легко было добавить только в одну копию.
     */
    fun serviceSettings(): ServiceSettings {
        // Профиль основного выхода: Proton или свой конфиг (beta4-10.18). Раньше основным мог быть
        // только Proton — свой конфиг приходилось держать вторым выходом, и включить его как основной
        // было нечем.
        val primaryConfText = if (primaryOwn) secondOwnConf else secondProtonConf
        // Парсинг в try: снимок собирается на каждом обновлении статуса, а toWarpConfig на битом
        // тексте может бросить — тогда падал бы весь процесс вместе с туннелем (beta4-10.21).
        val primaryProtonNow = primaryProton && when {
            primaryOwn -> runCatching { WgConf.toWarpConfig("свой", primaryConfText) != null }.getOrDefault(false)
            else -> ProtonFree.isProton(primaryConfText)
        }
        val effectiveSecondConf = if (primaryProtonNow) primaryConfText else secondConf
        // Тройки подбора для каждой сети — сервис перебирает их сам, когда текущая точка замолчит.
        val shortlist = runCatching { ConfigShortlist.load(context) }.getOrDefault(emptyList())
        fun endpointsOf(group: String): List<String> = shortlist
            .filter { ConfigShortlist.group(it.network) == group }
            .map { it.endpoint.trim() }
            .filter { it.isNotEmpty() }
            .distinct()
        return ServiceSettings(
            secondExitOn = secondExitOn || primaryProtonNow,
            secondConf = effectiveSecondConf,
            secondCidrs = if (primaryProtonNow) "0.0.0.0/0, ::/0" else secondCidrs,
            // Разбивка по приложениям и строгая изоляция при основном Proton сохраняются как
            // выбраны (см. applyAppSplit): Proton меняет маршрут (весь трафик напрямую в него),
            // но не состав захвата — «кроме выбранных» / «только выбранные» действуют, и строгая
            // проверка исключённых имеет что проверять. Раньше здесь режим принудительно
            // сбрасывался в «все», и переключатель при Proton был включён, а проверки не было.
            appsMode = appsMode,
            appsSelected = appsSelected.toList().sorted(),
            strictIsolation = strictIsolation,
            primaryProton = primaryProtonNow,
            failover = failoverQueue,
            backup = backupEndpoint,
            backupMobile = backupMobile,
            listWifi = endpointsOf(ConfigShortlist.GROUP_WIFI),
            listMobile = endpointsOf(ConfigShortlist.GROUP_MOBILE),
            autoStart = featAutoStart,
            autoStartAfterManualStop = featAutoStartAfterManualStop,
            linkReconnect = featLinkReconnect,
            speedAuto = featSpeedAuto,
            freezeReconnect = featFreezeReconnect,
            dnsInTunnel = featDnsInTunnel,
            secondViaWarp = if (primaryProtonNow) false else secondViaWarp,
            // Proton Free: серверы по порядку перебора; пусто — один сервер из конфига.
            secondPeers = runCatching { SecondProton.candidates(context, this) }.getOrDefault(emptyList()),
            // Маршруты «Туннелирования» (с 1.10.33): сервис ставит их любому конфигу при подъёме —
            // и точке из подбора, и сохранённому для автоподъёма.
            routes = if (primaryProtonNow) "0.0.0.0/0, ::/0" else runCatching { allowedIpsForTunnel() }.getOrDefault(""),
            routesConfigured = true,
            // Текущие «мусорные» параметры AWG: сервис поднимает туннель и меняет шум с ними.
            junkJc = junkJc,
            junkJmin = junkJmin,
            junkJmax = junkJmax,
            routesNote = if (primaryProtonNow) "основной выход Proton VPN — весь трафик напрямую" else runCatching { routesNote() }.getOrDefault(""),
            abroadSearch = featAbroadSearch,
            // «Само» у Telegram автоматически проверяет медиа и использует второй выход при отказе WARP.
            tgSecond = secondExitOn && !primaryProtonNow,
            // Выход по приложениям (с 1.10.39): сервис читает его при подъёме туннеля. Только
            // действующие правила — при выключенном втором выходе их нет.
            appExits = if (primaryProtonNow) emptyList() else dev.warpscout.core.tunnel.AppExit.encodeAll(appExitsActive()),
            addressScopedApps = if (primaryProtonNow) emptyList() else addressScopedApps().sorted(),
            addressScopedRouting = !primaryProtonNow,
            // «Само» автоматически уводит новое соединение на второй выход только при отказе WARP.
            appAuto = secondExitOn && !primaryProtonNow,
            // Свои выходы приложений (с 1.10.52.13): «пакет → uuid профиля». Действуют независимо от
            // второго выхода — профиль свой, свой и подъём. Сервис поднимает по одному туннелю на
            // уникальный профиль (максимум CustomExitSlots.MAX_ACTIVE).
            appExitsCustom = if (primaryProtonNow) emptyList() else
                dev.warpscout.core.tunnel.AppExit.encodeAllCustom(appExitsCustom),
            // Обход DPI в туннеле (с 1.10.49-beta3) рассчитан на WARP; в режиме Proton-direct его отключаем.
            dpiBypass = featDpiBypass && !primaryProtonNow,
            dpiPlans = if (primaryProtonNow) emptyList() else runCatching { DpiCheck.servicePlans(context) }.getOrDefault(emptyList()),

            // Выбор стратегии (с 1.10.49-beta4): общая, по сервисам и своя строка ByeDPI.
            dpiStrategy = dpiStrategy,
            dpiOverrides = dpiOverrides,
            dpiCustom = dpiCustom,
            showStatusIcon = showStatusIcon,
            considerWhitelist = considerWhitelist,
            // Язык интерфейса (с 1.10.52): сервис пишет уведомления и статусы на нём же.
            appLanguage = when (appLanguage) {
                LANG_RU -> "ru"
                LANG_EN -> "en"
                else -> ""
            },
            operaEnabled = operaEnabled && !primaryProtonNow,
            operaRegion = operaRegion,
            operaViaWarp = operaViaWarp,
            operaApps = if (primaryProtonNow || !operaEnabled) emptyList() else appExitsOpera.sorted(),
            operaFakeSni = operaFakeSni,
            operaUpstreamProxy = operaUpstreamProxy,
            lanProxyEnabled = lanProxyEnabled,
            lanProxySocksPort = lanProxySocksPort,
            lanProxyHttpPort = lanProxyHttpPort,
            lanProxyUser = lanProxyUser,
            lanProxyPass = lanProxyPass,
            lanProxyNoAuth = lanProxyNoAuth,
            lanProxyMode = lanProxyMode,
            lanProxyExit = lanProxyExit,
            lanProxyLanOnly = lanProxyLanOnly,
            lanProxyStrictTun = lanProxyStrictTun,
            lanBlockIds = if (lanProxyEnabled) allowBlockIds.sorted() else emptyList(),
            lanDirectIds = if (lanProxyEnabled) allowDirectIds.sorted() else emptyList(),
            lanSecondIds = if (lanProxyEnabled) secondSources.sorted() else emptyList(),
            lanTunnelSites = if (lanProxyEnabled) tunnelSites else "",
            lanSecondDomains = if (lanProxyEnabled) secondDomains else "",
        )
    }

    /** Куда класть скачанные списки. */
    fun allowListStore(): dev.warpscout.core.lists.FileListStore =
        dev.warpscout.core.lists.FileListStore(java.io.File(context.filesDir, "allowlists"))

    /** Как объяснить пользователю, что он сейчас выбрал. */
    fun poolModeName(): String = context.getString(
        when (poolMode) {
            POOL_MASQUE -> R.string.pool_mode_masque
            POOL_FULL -> R.string.pool_mode_full
            else -> R.string.pool_mode_default
        }
    )

    fun tuningSpec(): TuningSpec = TuningSpec(
        endpointSpec = endpointSpec(),
        junkProfiles = junkPool,
        considerWhitelist = considerWhitelist,
        whitelistForce = whitelistForce,
        net = NetSettings(attempts = attempts, timeoutMs = timeoutMs, concurrency = concurrency),
        // С 1.10.30 — отмеченное в «Что проверять». Проверки без VPN и через туннель включаются
        // отдельно, поэтому список нужен, если включена хоть одна из них.
        resources = if (checkResources || verifyInTunnel) availabilityChecks() else emptyList(),
        // Адреса выбранного DNS — с учётом найденных по имени (см. DnsBook): у «умных» DNS они
        // меняются, а без адресов набор подставил бы пустой список.
        dns = dnsServers(),
        mtu = mtu,
        allowedIps = allowedIps(),
        keepalive = keepalive.takeIf { it > 0 },
        enableIpv6Address = enableIpv6,
        checkBaselineResources = checkResources,
        verifyThroughTunnel = verifyInTunnel,
        tunnelSettleMs = 8000,
        seekAbroad = featAbroadSearch,
        tunnelPriority = tunnelPriority
    )

    companion object {
        const val POOL_DEFAULT = 0

        // Значения берутся из общей модели: сервис и интерфейс не должны разойтись в нумерации.
        const val APPS_ALL = ServiceSettings.APPS_ALL
        const val APPS_ONLY = ServiceSettings.APPS_ONLY
        const val APPS_EXCEPT = ServiceSettings.APPS_EXCEPT
        const val POOL_MASQUE = 1
        const val POOL_FULL = 2

        /** Вид экрана ещё не выбирали — решает сборка (BuildConfig.DEFAULT_SIMPLE). */
        const val UI_DEFAULT = 0
        const val UI_SIMPLE = 1
        const val UI_ADVANCED = 2

        const val DESIGN_CLASSIC = 0
        const val DESIGN_PREMIUM = 1
        const val DESIGN_SOFT = 2
        const val DESIGN_GLASS = 3
        const val SOFT_TONES = 6
        const val GLASS_TONES = 5
        const val THEME_SYSTEM = 0
        const val THEME_LIGHT = 1
        const val THEME_DARK = 2

        const val LANG_SYSTEM = 0
        const val LANG_RU = 1
        const val LANG_EN = 2

        /** Файл отметки начальных экранов (с 1.10.44-beta6): не настройки — сброс и копия его не трогают. */
        const val WELCOME_FILE = "warpscout_welcome"
        private const val WELCOME_PENDING = "pending"

        const val MIRROR_NOTE = "Ключи берутся из публичного генератора (warp-api.cfd); вводить PrivateKey не нужно."

        /** YouTube среди «моих сайтов» (с 1.10.33, см. youtubeTunneled). */
        private val YOUTUBE_SITE = Regex("(?i)youtube|youtu\\.be|googlevideo|ytimg")
    }
}
