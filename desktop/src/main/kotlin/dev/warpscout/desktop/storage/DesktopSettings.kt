package dev.warpscout.desktop.storage

import dev.warpscout.core.config.ConfTarget
import dev.warpscout.core.lists.AllowLists
import dev.warpscout.core.lists.ListSide
import dev.warpscout.core.tune.TuningPriority
import dev.warpscout.desktop.tunnel.ByeDpiPac
import dev.warpscout.desktop.tunnel.ByeDpiPresets
import dev.warpscout.desktop.tunnel.SecondExitCatalog

/**
 * Свой WireGuard/AmneziaWG-конфиг, сохранённый владельцем (1.10.80).
 *
 * Зачем: раньше «Второй выход» держал ровно один конфиг в настройках — чтобы вернуться к другому
 * серверу, приходилось заново искать файл. В Android-черновике для этого есть список своих конфигов
 * с переключением; здесь то же самое, но хранится в общих настройках приложения (отдельного файла
 * не заводим — иначе профили разъедутся с резервной копией).
 *
 * [conf] — исходный текст `.conf` (или развёрнутый ключ Amnezia), чтобы переключение не зависело от
 * того, что сейчас записано в activeConfText.
 */
data class OwnConfig(
    val id: String,
    val name: String,
    val conf: String,
    val addedAtMs: Long = 0L,
    val lastUsedAtMs: Long = 0L
)

/** Язык интерфейса приложения. Выбор хранится в настройках и не зависит от языка ОС. */
enum class InterfaceLanguage(val title: String) {
    RU("Русский"),
    EN("English")
}

enum class ThemeMode(val title: String) {
    DARK("Тёмная"),
    LIGHT("Светлая"),
    SYSTEM("Системная")
}

/** 4 стиля дизайна из WilyScout 1.10.51-beta2-r4. */
enum class DesignStyle(val title: String, val subtitle: String) {
    PREMIUM("Премиум", "Тёмный, оранжевое свечение и неоновое кольцо"),
    SOFT("Нежный", "Пастельные палитры, акварель и мягкие карточки"),
    GLASS("Стекло", "Матовое стекло поверх двухцветного неона"),
    CLASSIC("Классический", "Строгий минималистичный вид")
}

/** 6 пастельных оттенков дизайна «Нежный» (из tools/design_palettes.py). */
enum class SoftTone(val title: String, val pastelHex: Long, val deepHex: Long, val partnerHex: Long) {
    LAVENDER("Лаванда", 0xFFC9B8F2, 0xFF6B55C0, 0xFFF4BCD2),
    MINT("Мята", 0xFFA9E4D0, 0xFF2E8A6E, 0xFFB5D3F5),
    PEACH("Персик", 0xFFFFCAB0, 0xFFC8633A, 0xFFF7C2D4),
    SKY("Небо", 0xFFB3D1F6, 0xFF3A73BD, 0xFFCBBDF3),
    ROSE("Роза", 0xFFF6BED2, 0xFFBD4C77, 0xFFFFD3B8),
    VANILLA("Ваниль", 0xFFF2DE9A, 0xFF94700C, 0xFFB5E5D3)
}

/** 5 неоновых сочетаний дизайна «Стекло» (из tools/design_palettes.py). */
enum class GlassTone(
    val title: String,
    val neonAHex: Long,
    val neonBHex: Long,
    val lightAHex: Long,
    val lightBHex: Long
) {
    CYBER("Киберпанк", 0xFF22E1FF, 0xFFFF3DF2, 0xFF0096B8, 0xFFC215B8),
    AURORA("Аврора", 0xFF3DFFB0, 0xFF4D8DFF, 0xFF0E9F6E, 0xFF2E63D6),
    SUNSET("Закат", 0xFFFF4D8D, 0xFFFFB443, 0xFFDB2266, 0xFFD97706),
    VIOLET("Ультрафиолет", 0xFFA066FF, 0xFF38CFFF, 0xFF7434E0, 0xFF0284C7),
    ACID("Кислота", 0xFFC8FF3D, 0xFF2BF5D0, 0xFF4D8A06, 0xFF0B8F80)
}

enum class TunnelBackendMode(val title: String, val subtitle: String) {
    BUILTIN_WINTUN(
        "Встроенный туннель WilyScout (Wintun)",
        "Собственный WireGuard/AmneziaWG туннель из ядра :core — сторонние программы не нужны"
    ),
    EXTERNAL_AWG(
        "Внешний движок AmneziaWG",
        "Использовать установленный на ПК amneziawg.exe как системную службу"
    )
}

enum class DesktopPoolMode(val title: String) {
    DEFAULT("Пул генератора"),
    FULL("Полный перебор"),
    CUSTOM("Свой список")
}

enum class RouteMode(val title: String, val subtitle: String) {
    PRESET("Пресет обхода РФ (по умолчанию)", "Зарубежные сайты через туннель, российские и локальная сеть — напрямую"),
    ALL("Весь трафик", "0.0.0.0/0, ::/0 — всё идёт через туннель"),
    LISTS("Списки allow-domains", "CIDR из выбранных категорий (YouTube, Discord, Telegram, AI…)"),
    MANUAL("Вручную (CIDR)", "Точный список подсетей AllowedIPs ниже")
}

/** Один сохранённый вариант из Топ-3 лучших конфигов для мгновенного переключения. */
data class ShortlistEntry(
    val endpoint: String,
    val junkName: String,
    val score: Int,
    val resourcesOk: Int = -1,
    val resourcesTotal: Int = 0,
    val checkedAtMs: Long = 0L,
    val confText: String
)

/** Запомненная стратегия ByeDPI для конкретной сети (по Wi-Fi SSID и/или шлюзу). */
data class NetworkDpiProfile(
    val networkKey: String,
    val networkLabel: String,
    val presetId: String,
    val customArgs: String = "",
    val fixedCount: Int = 0,
    val totalChecks: Int = 0,
    val testedAtMs: Long = 0L
)

val TuningPriority.title: String
    get() = when (this) {
        TuningPriority.LEGACY -> "Универсальный"
        TuningPriority.SPEED -> "Скорость"
        TuningPriority.AVAILABILITY -> "Доступность"
        TuningPriority.ABROAD -> "Зарубеж"
        TuningPriority.STABILITY -> "Стабильность"
    }

val TuningPriority.hint: String
    get() = when (this) {
        TuningPriority.LEGACY -> "Сбалансированный подбор: доступность сайтов, площадка выхода и скорость."
        TuningPriority.SPEED -> "Минимальный пинг и максимальная пропускная способность."
        TuningPriority.AVAILABILITY -> "Приоритет точкам, через которые открывается больше проверяемых сервисов."
        TuningPriority.ABROAD -> "Приоритет зарубежным узлам Cloudflare (мимо российских дата-центров)."
        TuningPriority.STABILITY -> "Устойчивый поток данных и профиль шума без обрывов под нагрузкой."
    }

/** Все пользовательские настройки десктопного приложения. */
data class DesktopSettings(
    val interfaceLanguage: InterfaceLanguage = InterfaceLanguage.RU,
    val theme: ThemeMode = ThemeMode.DARK,
    val designStyle: DesignStyle = DesignStyle.PREMIUM,
    val softTone: SoftTone = SoftTone.LAVENDER,
    val glassTone: GlassTone = GlassTone.CYBER,
    val uiScale: Float = 1.0f,
    val windowWidthDp: Int = 540,
    val windowHeightDp: Int = 750,
    val minimizeToTrayOnClose: Boolean = !dev.warpscout.desktop.tunnel.WindowsAutostart.isLinux(),
    val autostartWindows: Boolean = false,
    val autoConnectOnStart: Boolean = false,
    val disconnectOnExit: Boolean = true,
    val autoCheckUpdates: Boolean = true,
    val includePrereleaseUpdates: Boolean = true,
    /**
     * «Меньше движения» (1.10.77): вращение кольца, бегущая линия карты и вспышка подключения
     * заменяются статичными кадрами. Нужно на слабых ПК и встроенной графике: интерфейс перестаёт
     * дёргаться, а в покое приложение совсем не нагружает процессор.
     */
    val reduceMotion: Boolean = false,

    // Движок туннеля (по умолчанию — встроенный Wintun + DataPlane из :core, без сторонних программ)
    val backendMode: TunnelBackendMode = TunnelBackendMode.BUILTIN_WINTUN,
    val customEnginePath: String = "",
    val autoElevateUac: Boolean = true,

    // Подбор (AutoTuner)
    val poolMode: DesktopPoolMode = DesktopPoolMode.DEFAULT,
    val customHostsText: String = "",
    val customPortsText: String = "",
    val endpointCount: Int = 120,
    val sniCount: Int = 3,
    val includeNoneJunk: Boolean = true,
    val includeTlsJunk: Boolean = true,
    /**
     * «Мусорные» параметры AWG (Jc/Jmin/Jmax). Прежние 4/40/70 отдаёт warp-generation, но после
     * декабрьской волны блокировок рабочими стали 16/40/70 и 6/10/50 — их надо уметь выставить
     * (1.10.51-beta4-10.4, на ПК — 1.10.65).
     */
    val awgJc: Int = 4,
    val awgJmin: Int = 40,
    val awgJmax: Int = 70,
    val includeQuicJunk: Boolean = true,
    val includeSipJunk: Boolean = true,
    val checkResources: Boolean = true,
    val verifyThroughTunnel: Boolean = true,
    val tuningPriority: TuningPriority = TuningPriority.LEGACY,
    val considerWhitelist: Boolean = true,
    val autoScheduleHours: Int = 0,
    val autoApplyScheduled: Boolean = false,

    // Сеть
    val dnsPresetIndex: Int = 0,
    val customDns: String = "1.1.1.1, 1.0.0.1, 2606:4700:4700::1111, 2606:4700:4700::1001",
    val mtu: Int = 1280,
    val keepalive: Int = 25,
    val enableIpv6: Boolean = true,

    // Маршруты (split-tunnel): по умолчанию — пресет обхода РФ (зарубежные в туннель, РФ напрямую)
    val routeMode: RouteMode = RouteMode.PRESET,
    val selectedBlockListIds: List<String> = AllowLists.DEFAULT_BLOCK_IDS,
    val selectedDirectListIds: List<String> = listOf("hosters-blocked", "russia-outside"),
    val builtAllowedIps: String = "",
    val manualAllowedIps: String = "0.0.0.0/0, ::/0",

    // Второй выход (свой WireGuard/AmneziaWG/ProtonVPN сервер для выбранных списков и сайтов)
    val secondExitEnabled: Boolean = false,
    val secondExitConf: String = "",
    /** Имя выбранного профиля из [ownConfigs]; пусто — конфиг вставлен вручную. */
    val secondExitConfName: String = "",
    val secondExitListIds: List<String> = SecondExitCatalog.DEFAULT_LIST_IDS,
    val secondExitViaWarp: Boolean = true,
    val secondExitDomains: String = "",
    val secondExitCidrs: String = "",

    /**
     * Свои конфиги (1.10.80): сохранённые `.conf`/Amnezia-ключи, между которыми владелец
     * переключается на экране «Маршруты» → «Второй выход». Пустой список — только ручной ввод.
     */
    val ownConfigs: List<OwnConfig> = emptyList(),

    /**
     * Несколько своих выходов (1.10.81): «эти списки — в эту страну». Номер 1 — тот же Второй
     * выход, дальше — свои серверы. Пустой список — прежнее поведение (один Второй выход).
     */
    val exits: List<dev.warpscout.desktop.tunnel.ExitSlot> = emptyList(),

    // «Свои сайты»: домены и подсети, которым выход назначает сам пользователь.
    // ownSitesTunnel — через основной туннель (перебивает «Обход РФ»: RuTracker и подобное),
    // ownSitesTunnelCidrs — собранные адреса (домены → IPv4), ownSitesTrackers — встроенный
    // список трекеров, блокируемых в РФ.
    val ownSitesTunnel: String = "",
    val ownSitesTunnelCidrs: String = "",
    val ownSitesTrackers: Boolean = true,
    val ownSitesBuiltAt: Long = 0L,
    val protonCountry: String = "NL",

    // Встроенный обход DPI (ByeDPI / ciadpi.exe — локальный SOCKS5-прокси без драйвера ядра)
    val byeDpiPresetId: String = ByeDpiPresets.DEFAULT_ID,
    val byeDpiPort: Int = 1080,
    val byeDpiCustomArgs: String = "",
    val byeDpiSystemProxy: Boolean = false,
    val byeDpiBypassTunnel: Boolean = true,
    val byeDpiPacDomains: String = ByeDpiPac.DEFAULT_DOMAINS_TEXT,
    val byeDpiNetworkProfiles: Map<String, NetworkDpiProfile> = emptyMap(),

    // Первый запуск: окно быстрого старта (1.10.56)
    val welcomeShown: Boolean = false,

    // Пользовательский путь к Telegram.exe (пусто — автопоиск)
    val telegramExePath: String = "",

    /**
     * Ключ WARP, вставленный вручную (1.10.75): последний путь для сети, где недоступны и зеркала,
     * и официальная регистрация. Понимает JSON зеркала/регистрации, wg-конфиг и две строки base64.
     */
    val manualWarpKey: String = "",

    // Экспорт
    val exportTarget: ConfTarget = ConfTarget.AMNEZIA,

    // Сводка последнего подбора и выбранной точки
    val activeShortlistIndex: Int = 0,
    val lastTuneAtMs: Long = 0L,
    val lastTuneDurationSec: Int = 0,
    val lastTuneEndpoint: String = "",
    val lastTuneJunk: String = "",
    /**
     * Сеть, на которой точка из [lastTuneEndpoint] действительно проверялась (1.10.78).
     * Пусто у настроек, записанных до 1.10.78: там метки не было, и быстрый старт работал
     * «на любой сети», то есть мог подсунуть точку с домашнего Wi-Fi в мобильной сети.
     */
    val lastTuneNetwork: String = "",
    val lastTuneSummary: String = "",
    val lastAccountSource: String = "",
    /**
     * Профили шума, которые на этой сети уже доказали свою бесполезность (1.10.60): с ними не
     * нашлось ни одной точки с данными, а с другими — нашлись. Следующий подбор их не предлагает,
     * иначе на сети с DPI он снова начинался бы с `none` и снова показывал «живых 0».
     */
    val deadJunkProfiles: List<String> = emptyList()
) {
    fun effectiveDns(): List<String> =
        customDns.split(',', ';', ' ', '\n', '\r', '\t')
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .ifEmpty { listOf("1.1.1.1", "1.0.0.1") }

    /**
     * Списки, которые реально пойдут в маршруты. Пустой выбор исторически означал
     * «пользователь ничего не выбрал», но на практике это чаще всего снятые галочки или
     * восстановленная копия настроек — и тогда в туннель не уходило вообще ничего (включая
     * сайты из пресета «Россия · всё»). Как в бете 3-20, пустой выбор трактуем как
     * «все заблокированные сервисы», чтобы маршруты оставались рабочими.
     */
    fun effectiveBlockListIds(): List<String> {
        val raw = selectedBlockListIds.ifEmpty { AllowLists.DEFAULT_BLOCK_IDS }
        // 1.10.51-beta4-8: «Все заблокированные» поглощает дочерние категории, скрытые сводные
        // подсети из пользовательского выбора убираем — иначе маршруты дублируются.
        val clean = raw.filter { it !in AllowLists.HIDDEN_UI_IDS && AllowLists.byId[it]?.side == ListSide.BLOCK }
            .distinct()
        if (AllowLists.ALL_BLOCKED_ID in clean) return listOf(AllowLists.ALL_BLOCKED_ID)
        return clean.ifEmpty { raw }
    }

    fun effectiveAllowedIps(): String = when (routeMode) {
        RouteMode.ALL -> if (enableIpv6) "0.0.0.0/0, ::/0" else "0.0.0.0/0"
        RouteMode.PRESET -> dev.warpscout.desktop.tunnel.RuBypassRoutes.allowedIpsCsv(includeIpv6 = enableIpv6)
        RouteMode.LISTS -> builtAllowedIps.takeIf { it.isNotBlank() }
            ?: if (enableIpv6) "0.0.0.0/0, ::/0" else "0.0.0.0/0"
        RouteMode.MANUAL -> manualAllowedIps.takeIf { it.isNotBlank() }
            ?: if (enableIpv6) "0.0.0.0/0, ::/0" else "0.0.0.0/0"
    }
}
