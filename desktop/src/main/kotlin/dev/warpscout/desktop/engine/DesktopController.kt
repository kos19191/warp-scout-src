package dev.warpscout.desktop.engine

import dev.warpscout.core.config.ConfTarget
import dev.warpscout.core.config.SplitRoutes
import dev.warpscout.core.config.WgConf
import dev.warpscout.core.dpi.DpiComparator
import dev.warpscout.core.dpi.DpiComparison
import dev.warpscout.core.junk.JunkLibrary
import dev.warpscout.core.keys.AccountStore
import dev.warpscout.core.keys.KeySource
import dev.warpscout.core.lists.AllowListPlanner
import dev.warpscout.core.lists.AllowLists
import dev.warpscout.core.lists.FileListStore
import dev.warpscout.core.lists.ListSide
import dev.warpscout.core.junk.AwgJunk
import dev.warpscout.core.junk.withJunkSet
import dev.warpscout.core.model.JunkProfile
import dev.warpscout.core.model.ResourceResult
import dev.warpscout.core.model.WarpConfig
import dev.warpscout.core.net.DnsCheck
import dev.warpscout.core.net.DnsInspector
import dev.warpscout.core.net.EndpointPool
import dev.warpscout.core.net.EndpointSpec
import dev.warpscout.core.net.HttpClient
import dev.warpscout.core.net.NetSettings
import dev.warpscout.core.net.PoolMode
import dev.warpscout.core.net.ResourceProber
import dev.warpscout.core.net.SiteCheckReport
import dev.warpscout.core.net.Socks5Endpoint
import dev.warpscout.core.net.TlsProber
import dev.warpscout.core.net.WarpDefaults
import dev.warpscout.core.net.WgProber
import dev.warpscout.core.presets.Presets
import dev.warpscout.core.report.Report
import dev.warpscout.core.tune.AutoTuner
import dev.warpscout.core.tune.ProgressSink
import dev.warpscout.core.tune.Shortlist
import dev.warpscout.core.tune.TuningSpec
import dev.warpscout.desktop.storage.DesktopPoolMode
import dev.warpscout.desktop.storage.DesktopSettings
import dev.warpscout.desktop.storage.DesktopStore
import dev.warpscout.desktop.storage.OwnConfig
import dev.warpscout.desktop.storage.NetworkDpiProfile
import dev.warpscout.desktop.storage.ShortlistEntry
import dev.warpscout.desktop.storage.TuneCache
import dev.warpscout.desktop.storage.TunnelBackendMode
import dev.warpscout.desktop.tunnel.ByeDpiManager
import dev.warpscout.desktop.tunnel.ByeDpiPac
import dev.warpscout.desktop.tunnel.ByeDpiPresets
import dev.warpscout.desktop.tunnel.ByeDpiSnapshot
import dev.warpscout.desktop.tunnel.CommandRunner
import dev.warpscout.desktop.tunnel.EngineInfo
import dev.warpscout.desktop.tunnel.EngineKind
import dev.warpscout.desktop.tunnel.EngineLocator
import dev.warpscout.desktop.tunnel.ExitSlot
import dev.warpscout.desktop.tunnel.MultiExitRoutes
import dev.warpscout.desktop.tunnel.NativeWintunTunnelManager
import dev.warpscout.desktop.tunnel.NetworkIdentity
import dev.warpscout.desktop.tunnel.NetworkIdentityDetector
import dev.warpscout.desktop.tunnel.PhysicalGateway
import dev.warpscout.desktop.tunnel.ProcessCommandRunner
import dev.warpscout.desktop.tunnel.SecondExitSpec
import dev.warpscout.desktop.tunnel.SpeedTestResult
import dev.warpscout.desktop.tunnel.TraceAndSpeed
import dev.warpscout.desktop.tunnel.TunnelPhase
import dev.warpscout.desktop.tunnel.TunnelSnapshot
import dev.warpscout.desktop.tunnel.WindowsAutostart
import dev.warpscout.desktop.tunnel.WindowsNetConfigurator
import dev.warpscout.desktop.tunnel.WindowsTunnelManager
import dev.warpscout.desktop.tunnel.WintunLoader
import dev.warpscout.desktop.update.AppUpdater
import dev.warpscout.desktop.tunnel.DesktopProtonClient
import dev.warpscout.desktop.tunnel.ProtonKeyFetchResult
import dev.warpscout.desktop.tunnel.OwnSitesCatalog
import dev.warpscout.desktop.tunnel.ProtonVpnHelper
import dev.warpscout.desktop.tunnel.SecondExitCatalog
import dev.warpscout.desktop.tunnel.SecondExitPreset
import dev.warpscout.desktop.tunnel.TelegramOpener
import dev.warpscout.desktop.tunnel.TelegramProxyEntry
import dev.warpscout.desktop.tunnel.TelegramProxyFinder
import dev.warpscout.desktop.update.BuildInfo
import dev.warpscout.desktop.update.InstallKind
import dev.warpscout.desktop.update.ReleaseInfo
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.io.File
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

enum class LogLevel { INFO, OK, WARN, ERROR }

/** Сколько строк журнала держим в памяти (как в 1.10.76 — 1500). */
private const val MAX_LOG_ENTRIES = 1500

/** Файл журнала не растёт бесконечно (1.10.78): при превышении остаётся хвост на [LOG_KEEP_BYTES]. */
private const val LOG_MAX_BYTES = 2L * 1024L * 1024L
private const val LOG_KEEP_BYTES = 512 * 1024

/** Через сколько минут повторять плановый подбор, отложенный из-за включённого туннеля (1.10.78). */
private const val RETRY_DELAY_MIN = 30L

data class LogEntry(
    val timestampMs: Long,
    val level: LogLevel,
    val message: String
)

data class UpdateUiState(
    val currentVersion: String = BuildInfo.current.version,
    val buildTimeUtc: String = BuildInfo.current.buildTimeUtc,
    val installKind: InstallKind = AppUpdater.detectInstallKind(),
    val checking: Boolean = false,
    val downloading: Boolean = false,
    val installing: Boolean = false,
    val downloadedBytes: Long = 0L,
    val totalBytes: Long = 0L,
    val available: ReleaseInfo? = null,
    val bannerDismissed: Boolean = false,
    val statusMessage: String = "",
    val error: String? = null,
    /** Не ошибка, но данные неполные: например, GitHub недоступен и показана последняя проверка. */
    val warning: String? = null
) {
    val busy: Boolean get() = checking || downloading || installing
    val progressFraction: Float
        get() = if (totalBytes > 0L) (downloadedBytes.toFloat() / totalBytes.toFloat()).coerceIn(0f, 1f) else 0f
}

data class DesktopUiState(
    val settings: DesktopSettings = DesktopSettings(),
    val tunnel: TunnelSnapshot = TunnelSnapshot(),
    val wintunReady: Boolean = false,
    val engine: EngineInfo = EngineInfo(EngineKind.NONE, null, null, "Проверка…"),
    val isElevated: Boolean = false,
    val shortlist: List<ShortlistEntry> = emptyList(),
    val activeConfText: String? = null,

    // Состояние подбора
    val scanning: Boolean = false,
    val scanDone: Int = 0,
    val scanTotal: Int = 0,
    val scanStep: String = "",

    // Результаты проверок
    val checkingResources: Boolean = false,
    val resourceResults: List<ResourceResult> = emptyList(),
    val dnsChecks: List<DnsCheck> = emptyList(),
    val speedTesting: Boolean = false,
    val speedResult: SpeedTestResult? = null,

    // Списки allow-domains и Второй выход
    val listsBusy: Boolean = false,
    val listsStatus: String = "",
    val cachedListStamps: Map<String, Long> = emptyMap(),
    val secondExitBusy: Boolean = false,
    /** Номер выхода, для которого сейчас собираются адреса (1.10.81); null — ничего не собирается. */
    val exitBuildBusy: Int? = null,
    /** Текст хода сборки адресов выхода. */
    val exitBuildText: String = "",
    /** Итог последней сборки адресов выхода. */
    val exitsStatus: String = "",
    val secondExitStatus: String = "",
    /** Окно «Свои сайты»: идёт сборка адресов. */
    val ownSitesBusy: Boolean = false,
    /** Итог сборки «своих сайтов»: «адресов 24 · доменов 10 из 10». */
    val ownSitesStatus: String = "",
    val protonBusy: Boolean = false,
    val protonNeedsTwoFactor: Boolean = false,
    val protonStatus: String = "",


    // Диагностика сети (1.10.56): обычный интернет отдельно от признаков белого списка.
    val diagBusy: Boolean = false,
    val diagStatus: String = "",
    val diagLines: List<String> = emptyList(),

    // Уведомление-баннер на текущем экране
    val banner: String? = null,
    val bannerIsError: Boolean = false,

    // Встроенный обход DPI (ByeDPI / ciadpi.exe) и сравнение «напрямую vs ByeDPI»
    val byeDpi: ByeDpiSnapshot = ByeDpiSnapshot(),
    val currentNetwork: NetworkIdentity? = null,
    val dpiBusy: Boolean = false,
    val dpiStatus: String = "",
    val dpiComparison: DpiComparison? = null,

    // Подбор бесплатных MTProto-прокси (Fake-TLS) для Telegram
    val tgProxyBusy: Boolean = false,
    val tgProxyStatus: String = "",
    val tgActionStatus: String = "",
    val tgActionIsError: Boolean = false,
    val tgProxies: List<TelegramProxyEntry> = emptyList(),

    // Обновления из GitHub Releases
    val update: UpdateUiState = UpdateUiState(),

    // Журнал
    /**
     * Журнал (1.10.77): кольцевой буфер вместо копирования всего списка на каждую строку.
     * Раньше `(logs + entry).takeLast(1500)` аллоцировал новый список под 1500 элементов
     * на каждое сообщение — во время подбора это десятки копий в секунду и лишние паузы GC.
     */
    val logs: ArrayDeque<LogEntry> = ArrayDeque()
) {
    val hasConfig: Boolean get() = !activeConfText.isNullOrBlank() || shortlist.isNotEmpty()
    val effectivePhase: TunnelPhase get() = if (scanning) TunnelPhase.SCANNING else tunnel.phase
    val tunnelBackendReady: Boolean
        get() = when (settings.backendMode) {
            TunnelBackendMode.BUILTIN_WINTUN -> wintunReady
            TunnelBackendMode.EXTERNAL_AWG -> engine.available
        }
    val backendTitle: String
        get() = when (settings.backendMode) {
            TunnelBackendMode.BUILTIN_WINTUN -> if (WindowsAutostart.isLinux()) "Встроенный туннель (/dev/net/tun)" else "Встроенный туннель (Wintun)"
            TunnelBackendMode.EXTERNAL_AWG -> engine.kind.title
        }
}

class DesktopController(
    val store: DesktopStore,
    private val runner: CommandRunner = ProcessCommandRunner(),
    private val autoConnectRequested: Boolean = false,
    private val noAutoElevate: Boolean = false,
    private val onTrayNotify: (title: String, message: String) -> Unit = { _, _ -> },
    private val onRelaunchElevated: (extraArgs: List<String>) -> String? = { "Перезапуск с правами администратора недоступен." },
    private val onExitForUpdate: () -> Unit = {}
) {
    private val elevateInProgress = java.util.concurrent.atomic.AtomicBoolean(false)
    @Volatile
    private var pendingProton2faSession: dev.warpscout.core.proton.ProtonApi.Session? = null
    private val _state = MutableStateFlow(DesktopUiState())
    val state: StateFlow<DesktopUiState> = _state.asStateFlow()

    private val worker = Executors.newSingleThreadExecutor { r ->
        Thread(r, "warpscout-worker").apply { isDaemon = true }
    }
    /** Адреса «своих сайтов» живут полсуток: домены меняют адреса, но не каждый час. */
    private val OWN_SITES_STALE_MS = 6L * 3_600_000L

    private val auxWorker = Executors.newFixedThreadPool(2) { r ->
        Thread(r, "warpscout-aux").apply { isDaemon = true }
    }
    private val scheduler = Executors.newSingleThreadScheduledExecutor { r ->
        Thread(r, "warpscout-schedule").apply { isDaemon = true }
    }

    private val scanCancel = AtomicBoolean(false)
    private val connectInFlight = AtomicBoolean(false)
    private val shutdownDone = AtomicBoolean(false)
    private var scheduledTune: ScheduledFuture<*>? = null
    /**
     * Отложенный плановый подбор (1.10.78): туннель был включён, поэтому подбор перенесён на
     * [RETRY_DELAY_MS]. Без этого «каждые 6 часов» при постоянно включённом туннеле не срабатывало
     * бы никогда — подбор откладывался бы и на следующем круге тоже.
     */
    private var retryTune: ScheduledFuture<*>? = null
    private var networkWatchTask: ScheduledFuture<*>? = null
    @Volatile
    private var lastNetworkKey: String? = null
    private val netProbe = WindowsNetConfigurator(runner = runner)

    val listStore = FileListStore(store.paths.listsDir)

    /** Встроенный туннель (по умолчанию): ядро :core (DataPlane + ExitRouter) поверх wintun.dll. */
    val nativeTunnel = NativeWintunTunnelManager(
        nativeDir = store.paths.nativeDir,
        runner = runner,
        onState = { snap ->
            if (_state.value.settings.backendMode == TunnelBackendMode.BUILTIN_WINTUN) {
                _state.update { it.copy(tunnel = snap) }
                maybeRecheckUpdatesOnTunnelUp(snap)
            }
        },
        onLog = { msg -> appendLog(msg) }
    )

    /** Опциональный внешний движок AmneziaWG (если пользователь выбрал его в Настройках). */
    val externalAwgTunnel = WindowsTunnelManager(
        tunnelsDir = store.paths.tunnelsDir,
        runner = runner,
        onState = { snap ->
            if (_state.value.settings.backendMode == TunnelBackendMode.EXTERNAL_AWG) {
                _state.update { it.copy(tunnel = snap) }
                maybeRecheckUpdatesOnTunnelUp(snap)
            }
        },
        onLog = { msg -> appendLog(msg) },
        autoElevateUac = { _state.value.settings.autoElevateUac }
    )

    /** Встроенный обход DPI (ByeDPI / ciadpi.exe — локальный SOCKS5-прокси без драйвера ядра). */
    val byeDpiManager = ByeDpiManager(
        nativeDir = store.paths.nativeDir,
        pacExportFile = File(store.paths.root, "warpscout.pac"),
        onState = { snap -> _state.update { it.copy(byeDpi = snap) } },
        onLog = { msg -> appendLog(msg) },
        physicalIpResolver = { resolvePhysicalGateway()?.sourceIp?.takeIf { it.isNotBlank() } }
    )

    private val isBuiltinMode: Boolean
        get() = _state.value.settings.backendMode == TunnelBackendMode.BUILTIN_WINTUN

    private val currentTunnelUp: Boolean
        get() = if (isBuiltinMode) nativeTunnel.snapshot.isUp else externalAwgTunnel.snapshot.isUp

    private val currentTunnelBusy: Boolean
        get() = if (isBuiltinMode) nativeTunnel.snapshot.isBusy else externalAwgTunnel.snapshot.isBusy

    private val currentActiveEndpoint: String
        get() = if (isBuiltinMode) nativeTunnel.snapshot.activeEndpoint else externalAwgTunnel.snapshot.activeEndpoint

    init {
        val loaded = store.loadSettings()
        // 1.10.78: топ-3, как в Android-бете, живёт неделю. Записи старше — не замены, а история:
        // сеть режет адреса выборочно, и «переключиться» на точку недельной давности только создаёт
        // видимость выбора. Показываем и используем только свежие.
        val shortlist = store.loadShortlist().filter { TuneCache.shortlistEntryAlive(it.checkedAtMs) }
        val activeConf = store.loadActiveConfigText() ?: shortlist.getOrNull(loaded.activeShortlistIndex)?.confText
        val stamps = AllowLists.cachedIds(listStore)

        _state.update {
            it.copy(
                settings = loaded,
                shortlist = shortlist,
                activeConfText = activeConf,
                cachedListStamps = stamps,
                byeDpi = byeDpiManager.snapshot
            )
        }

        // Гарантированное восстановление системного прокси и остановка ciadpi.exe даже при принудительном завершении JVM.
        runCatching {
            Runtime.getRuntime().addShutdownHook(Thread({
                runCatching { byeDpiManager.shutdown() }
            }, "warpscout-byedpi-shutdown"))
        }

        appendLog("WilyScout Desktop v${BuildInfo.current.version} запущен (каталог данных: ${store.paths.root.absolutePath})")
        AppUpdater.consumeLastUpdateError(store.paths.updatesDir)?.let { prevErr ->
            appendLog("Предыдущая попытка обновления не завершилась: $prevErr", LogLevel.WARN)
            showBanner(prevErr, isError = true)
        }
        refreshEngineAndPrivileges()
        warnAboutDuplicateInstalls()
        rescheduleBackgroundTune(loaded)
        startNetworkWatcher()

        if (loaded.autoCheckUpdates) {
            scheduler.schedule({ checkForUpdates(manual = false) }, 4, TimeUnit.SECONDS)
        }

        if (autoConnectRequested) {
            appendLog("Запуск с автоподключением (--autoconnect)…")
            if (activeConf != null) connectActive() else runScan(autoConnectAfter = true)
        } else if (loaded.autoConnectOnStart && activeConf != null) {
            appendLog("Автоподключение при запуске включено — поднимаю туннель…")
            connectActive()
        }
    }

    /**
     * Если в системе осталось несколько установленных копий (обновление встало рядом со старой),
     * честно об этом говорим: иначе выглядит так, будто приложение «поставилось начисто»,
     * а запускается при этом старая версия (1.10.64).
     */
    private fun warnAboutDuplicateInstalls() {
        if (!AppUpdater.isWindowsHost()) return
        auxWorker.execute {
            runCatching {
                val copies = AppUpdater.installedProducts()
                if (copies.size < 2) return@runCatching
                copies.forEach {
                    appendLog("Установленная копия: ${it.name} ${it.version} — ${it.installLocation ?: "путь неизвестен"}")
                }
                val warn = AppUpdater.duplicateInstallWarning(copies, AppUpdater.currentExeFile()?.parentFile)
                if (warn != null) {
                    appendLog(warn, LogLevel.WARN)
                    showBanner(warn, isError = true)
                }
            }
        }
    }

    fun refreshEngineAndPrivileges() {
        auxWorker.execute {
            val s = _state.value.settings
            val driverOk = nativeTunnel.isDriverReady()
            val engine = EngineLocator.locate(customPath = s.customEnginePath, runner = runner)
            val elevated = runCatching { runner.isElevated() }.getOrDefault(false)
            _state.update { it.copy(wintunReady = driverOk, engine = engine, isElevated = elevated) }

            val isLinux = WindowsAutostart.isLinux()
            val modeInfo = when (s.backendMode) {
                TunnelBackendMode.BUILTIN_WINTUN ->
                    if (driverOk) {
                        if (isLinux) "Встроенный туннель WilyScout (Linux /dev/net/tun готов)"
                        else "Встроенный туннель WilyScout (Wintun готов)"
                    } else {
                        if (isLinux) "Встроенный туннель (/dev/net/tun недоступен — выполните modprobe tun)"
                        else "Встроенный туннель (wintun.dll не найден в bin/)"
                    }
                TunnelBackendMode.EXTERNAL_AWG ->
                    if (engine.available) "Внешний движок: ${engine.kind.title} (${engine.sourceLabel})"
                    else "Внешний движок AmneziaWG не найден"
            }
            val privText = if (elevated) {
                if (isLinux) " · права root / CAP_NET_ADMIN" else " · права администратора"
            } else ""
            appendLog(
                "$modeInfo$privText",
                if ((s.backendMode == TunnelBackendMode.BUILTIN_WINTUN && driverOk) || engine.available) LogLevel.OK else LogLevel.WARN
            )
        }
    }

    /** Перезапускает WilyScout с правами администратора (UAC / Polkit pkexec) и сразу подключается. */
    fun relaunchAsAdministrator(autoConnect: Boolean = true) {
        if (!elevateInProgress.compareAndSet(false, true)) {
            showBanner("Ожидаю подтверждения прав администратора в системном окне…")
            return
        }
        val args = buildList {
            if (autoConnect) add("--autoconnect")
            add("--no-elevate")
        }
        if (WindowsAutostart.isLinux()) {
            showBanner("Открываю запрос пароля администратора (Polkit / pkexec)…")
            appendLog("Запрашиваю права root через pkexec для перезапуска WilyScout…")
        }
        auxWorker.execute {
            try {
                val err = onRelaunchElevated(args)
                if (err != null) {
                    appendLog(err, LogLevel.WARN)
                    showBanner(err, isError = true)
                }
            } finally {
                elevateInProgress.set(false)
            }
        }
    }

    fun clearBanner() {
        _state.update { it.copy(banner = null, bannerIsError = false) }
    }

    fun showBanner(text: String, isError: Boolean = false) {
        _state.update { it.copy(banner = text, bannerIsError = isError) }
    }

    fun dismissUpdateBanner() {
        _state.update { it.copy(update = it.update.copy(bannerDismissed = true)) }
    }

    @Volatile
    private var tunnelWasUpForUpdate = false

    /**
     * Туннель поднялся, а предыдущая проверка обновлений не дошла до GitHub (типичный случай:
     * проверка при запуске, когда туннель ещё выключен) — повторяем её молча (1.10.63).
     */
    private fun maybeRecheckUpdatesOnTunnelUp(snap: TunnelSnapshot) {
        if (snap.phase != TunnelPhase.CONNECTED) {
            tunnelWasUpForUpdate = false
            return
        }
        if (tunnelWasUpForUpdate) return
        tunnelWasUpForUpdate = true
        val u = _state.value.update
        if (u.busy) return
        if (u.error == null && u.warning == null) return
        scheduler.schedule({ checkForUpdates(manual = false) }, 3, TimeUnit.SECONDS)
    }

    /** Проверяет наличие новых релизов WarpScout Desktop на GitHub Releases. */
    fun checkForUpdates(manual: Boolean = true) {
        if (_state.value.update.busy) return
        _state.update {
            it.copy(
                update = it.update.copy(
                    checking = true,
                    error = null,
                    warning = null,
                    statusMessage = if (manual) "Проверяю новые релизы на GitHub…" else it.update.statusMessage
                )
            )
        }
        auxWorker.execute {
            val includePre = _state.value.settings.includePrereleaseUpdates
            val res = AppUpdater.checkForUpdate(
                current = BuildInfo.current,
                includePrereleases = includePre,
                cacheDir = store.paths.updatesDir,
                physicalIp = directRouteIp(),
                tunnelUp = nativeTunnel.snapshot.isUp,
                log = ::updateNetLog
            )
            val cacheNote = if (res.ok && res.fromCache) {
                "GitHub сейчас недоступен — показываю данные проверки от ${AppUpdater.cacheStampText(res.cachedAtEpochMs)}"
            } else null
            if (!res.ok) {
                if (manual) {
                    appendLog("Проверка обновлений: ${res.error}", LogLevel.WARN)
                    showBanner(res.error ?: "Не удалось проверить обновления", isError = true)
                }
                _state.update {
                    it.copy(
                        update = it.update.copy(
                            checking = false,
                            error = if (manual) res.error else null,
                            // Автопроверка не показывает красную плашку, но оставляет янтарную заметку:
                            // по ней видно, что GitHub не ответил, и она же включает автоповтор при подъёме туннеля.
                            warning = if (manual) null else res.error,
                            statusMessage = if (manual) (res.error ?: "Ошибка проверки")
                            else (res.error ?: it.update.statusMessage)
                        )
                    )
                }
                return@execute
            }

            if (cacheNote != null) appendLog(cacheNote, LogLevel.WARN)
            if (res.updateAvailable && res.release != null) {
                val rel = res.release
                appendLog("Доступно обновление: ${rel.title} (${rel.tagName})", LogLevel.OK)
                if (!manual) {
                    onTrayNotify("Доступно обновление WilyScout", "${rel.title} — можно обновить из программы")
                } else {
                    showBanner("Найдено обновление: ${rel.title}")
                }
                _state.update {
                    it.copy(
                        update = it.update.copy(
                            checking = false,
                            available = rel,
                            bannerDismissed = false,
                            statusMessage = res.message,
                            error = null,
                            warning = cacheNote
                        )
                    )
                }
            } else {
                if (manual) {
                    appendLog(res.message, LogLevel.OK)
                    showBanner(res.message)
                }
                _state.update {
                    it.copy(
                        update = it.update.copy(
                            checking = false,
                            available = null,
                            statusMessage = res.message,
                            error = null,
                            warning = cacheNote
                        )
                    )
                }
            }
        }
    }

    /** Скачивает релиз, проверяет SHA-256, запускает установщик и перезапускает WarpScout. */
    fun downloadAndInstallUpdate() {
        val u = _state.value.update
        if (u.downloading || u.installing) return
        val release = u.available ?: run {
            checkForUpdates(manual = true)
            return
        }

        _state.update {
            it.copy(
                update = it.update.copy(
                    downloading = true,
                    installing = false,
                    downloadedBytes = 0L,
                    totalBytes = release.assetFor(u.installKind)?.sizeBytes ?: 0L,
                    error = null,
                    statusMessage = "Скачиваю ${release.title}…"
                )
            )
        }
        appendLog("Начинаю загрузку обновления ${release.title} (${u.installKind.title})…")

        auxWorker.execute {
            val dl = AppUpdater.downloadUpdate(
                release = release,
                installKind = u.installKind,
                destDir = store.paths.updatesDir,
                onProgress = { got, total ->
                    _state.update { cur ->
                        cur.copy(
                            update = cur.update.copy(
                                downloadedBytes = got,
                                totalBytes = total,
                                statusMessage = if (total > 0L) {
                                    val pct = ((got * 100L) / total).coerceIn(0L, 100L)
                                    "Загрузка: ${Formatters.bytes(got)} / ${Formatters.bytes(total)} ($pct%)"
                                } else {
                                    "Загрузка: ${Formatters.bytes(got)}"
                                }
                            )
                        )
                    }
                },
                physicalIp = directRouteIp(),
                tunnelUp = nativeTunnel.snapshot.isUp,
                log = ::updateNetLog
            )

            if (!dl.ok || dl.file == null) {
                val err = dl.error ?: "Не удалось скачать обновление"
                appendLog("Ошибка загрузки обновления: $err", LogLevel.ERROR)
                showBanner("Обновление не загрузилось: $err", isError = true)
                _state.update {
                    it.copy(
                        update = it.update.copy(
                            downloading = false,
                            installing = false,
                            error = err,
                            statusMessage = err
                        )
                    )
                }
                return@execute
            }

            val shaNote = if (dl.sha256Verified) " (SHA-256 проверен)" else ""
            appendLog("Обновление загружено: ${dl.file.name}$shaNote — запускаю установку…", LogLevel.OK)
            _state.update {
                it.copy(
                    update = it.update.copy(
                        downloading = false,
                        installing = true,
                        statusMessage = "Запускаю установку обновления$shaNote…"
                    )
                )
            }

            val sameVersion = AppUpdater.compareVersions(release.version, BuildInfo.current.version) == 0
            val launched = AppUpdater.launchInstallerScript(
                downloadedFile = dl.file,
                isMsi = dl.isMsi,
                sameVersion = sameVersion,
                updatesDir = store.paths.updatesDir
            )

            if (launched) {
                appendLog("Установщик обновления запущен — закрываю WilyScout для замены файлов…", LogLevel.OK)
                onExitForUpdate()
            } else {
                val err = "Не удалось запустить установщик автоматически. Файл сохранён в ${dl.file.absolutePath}"
                appendLog(err, LogLevel.WARN)
                showBanner(err, isError = true)
                _state.update {
                    it.copy(
                        update = it.update.copy(
                            downloading = false,
                            installing = false,
                            error = err,
                            statusMessage = err
                        )
                    )
                }
            }
        }
    }

    fun updateSettings(transform: (DesktopSettings) -> DesktopSettings) {
        val prev = _state.value.settings
        val next = transform(prev)
        store.saveSettings(next)
        _state.update { it.copy(settings = next) }

        if (prev.backendMode != next.backendMode) {
            worker.execute {
                if (nativeTunnel.snapshot.isUp) nativeTunnel.disconnect("Смена движка туннеля")
                if (externalAwgTunnel.snapshot.isUp) externalAwgTunnel.disconnect("Смена движка туннеля")
            }
            refreshEngineAndPrivileges()
        } else if (prev.customEnginePath != next.customEnginePath) {
            refreshEngineAndPrivileges()
        }

        if (prev.autostartWindows != next.autostartWindows) {
            auxWorker.execute {
                val res = WindowsAutostart.setEnabled(next.autostartWindows, runner)
                if (res.ok) {
                    appendLog(if (next.autostartWindows) "Автозапуск с Windows включён" else "Автозапуск с Windows выключен", LogLevel.OK)
                } else {
                    appendLog("Не удалось изменить автозапуск: ${res.combined}", LogLevel.WARN)
                    showBanner("Не удалось изменить автозапуск: ${res.combined}", isError = true)
                }
            }
        }
        if (prev.autoScheduleHours != next.autoScheduleHours || prev.autoApplyScheduled != next.autoApplyScheduled) {
            rescheduleBackgroundTune(next)
        }
    }

    /**
     * Диагностика сети: обычный интернет (baseline) отдельно от признаков белого списка.
     * Результат кладём в состояние, чтобы панель показала стадии, а не только «ок/не ок».
     */
    fun runNetworkDiagnostics() {
        if (_state.value.diagBusy) return
        _state.update { it.copy(diagBusy = true, diagLines = emptyList(), diagStatus = "Проверяю сеть…") }
        worker.execute {
            val lines = mutableListOf<String>()
            // Память процесса — чтобы «приложение ест 300 МБ» проверялось числом, а не ощущением (1.10.76).
            lines += memoryLine()
            try {
                val net = NetSettings(attempts = 2, timeoutMs = 2500)
                val baseline = dev.warpscout.core.tune.InternetBaseline.run(net) { false }
                baseline.forEach { lines += "· ${it.line()}" }
                val okCount = baseline.count { it.httpStatus in 200..399 }
                _state.update {
                    it.copy(
                        diagBusy = false,
                        diagLines = lines.toList(),
                        diagStatus = "Обычный интернет: $okCount из ${baseline.size} контрольных узлов ответили"
                    )
                }
                lines.forEach { appendLog("диагностика: $it") }
            } catch (e: Exception) {
                _state.update {
                    it.copy(diagBusy = false, diagLines = lines.toList(), diagStatus = "Ошибка диагностики: ${e.message}")
                }
            }
        }
    }

    /** Полная проверка «белых списков» с WARP-эндпоинтами (занимает до минуты). */
    fun runWhitelistDiagnostics() {
        if (_state.value.diagBusy) return
        _state.update { it.copy(diagBusy = true, diagLines = emptyList(), diagStatus = "Проверяю признаки белых списков…") }
        worker.execute {
            val collected = mutableListOf<String>()
            try {
                val sink = object : ProgressSink {
                    override fun log(message: String) {
                        collected += message
                        appendLog("диагностика: $message")
                        _state.update { it.copy(diagLines = collected.toList()) }
                    }
                    override fun isCancelled(): Boolean = false
                }
                val res = dev.warpscout.core.tune.WhitelistDetector.detect(NetSettings(attempts = 3, timeoutMs = 2500), sink)
                val verdict = when (res.status.name) {
                    "WHITELIST" -> "Похоже на белый список: обычный интернет есть, WARP-эндпоинты закрыты"
                    "OPEN" -> "Фильтрации не видно: WARP-эндпоинты доступны"
                    else -> "Неоднозначно: часть проб не прошла"
                }
                _state.update {
                    it.copy(diagBusy = false, diagLines = collected.toList(), diagStatus = verdict)
                }
            } catch (e: Exception) {
                _state.update {
                    it.copy(diagBusy = false, diagLines = collected.toList(), diagStatus = "Ошибка: ${e.message}")
                }
            }
        }
    }

    /**
     * 1.10.84: разведка периметра (перенос из линии 1.11.0). Отвечает на вопрос «что именно
     * выжило в этой сети» — DNS/TCP/TLS/SNI/UDP отдельными пробами и коротким вердиктом о том,
     * какая стратегия подключения из этого следует. Ничего не меняет: только читает сеть.
     */
    fun runPerimeterDiagnostics() {
        if (_state.value.diagBusy) return
        _state.update { it.copy(diagBusy = true, diagLines = emptyList(), diagStatus = "Разведка периметра сети…") }
        Thread({
            val collected = mutableListOf<String>()
            try {
                var verdict = ""
                dev.warpscout.core.net.PerimeterProbe.run(
                    log = { message ->
                        collected += message
                        appendLog("периметр: $message")
                        _state.update { it.copy(diagLines = collected.toList()) }
                    },
                    onResult = { result -> verdict = result }
                )
                _state.update {
                    it.copy(
                        diagBusy = false,
                        diagLines = collected.toList(),
                        diagStatus = verdict.ifBlank { "Разведка периметра завершена" }
                    )
                }
                if (verdict.isNotBlank()) appendLog("периметр — вердикт: $verdict", LogLevel.OK)
            } catch (e: Exception) {
                _state.update {
                    it.copy(diagBusy = false, diagLines = collected.toList(), diagStatus = "Ошибка разведки: ${e.message}")
                }
            }
        }, "ws-perimeter-probe").apply { isDaemon = true }.start()
    }

    /**
     * 1.10.84: живая проверка MASQUE-подключения по QUIC/443 (перенос из линии 1.11.0).
     * Одноразовое устройство регистрируется один раз и переиспользуется (файл в каталоге данных);
     * ключи и аккаунт пользователя не используются. Маршруты и туннель не трогаются.
     */
    fun runMasqueDiagnostics() {
        if (_state.value.diagBusy) return
        _state.update { it.copy(diagBusy = true, diagLines = emptyList(), diagStatus = "Проверяю MASQUE-подключение (QUIC/443)…") }
        Thread({
            val collected = mutableListOf<String>()
            try {
                var verdict = ""
                dev.warpscout.core.net.MasqueProbe.run(
                    log = { message ->
                        collected += message
                        appendLog("masque: $message")
                        _state.update { it.copy(diagLines = collected.toList()) }
                    },
                    isCancelled = { false },
                    tunnelUp = _state.value.effectivePhase == TunnelPhase.CONNECTED,
                    savedDeviceFile = File(store.paths.root, "masque-device.txt"),
                    onResult = { result -> verdict = result }
                )
                _state.update {
                    it.copy(
                        diagBusy = false,
                        diagLines = collected.toList(),
                        diagStatus = verdict.ifBlank { "Проверка MASQUE завершена" }
                    )
                }
                if (verdict.isNotBlank()) appendLog("masque — вердикт: $verdict", LogLevel.OK)
            } catch (e: Exception) {
                _state.update {
                    it.copy(diagBusy = false, diagLines = collected.toList(), diagStatus = "Ошибка MASQUE: ${e.message}")
                }
            }
        }, "ws-masque-probe").apply { isDaemon = true }.start()
    }

    /** Сбрасывает флаг приветствия, чтобы показать окно быстрого старта снова. */
    fun reopenWelcome() {
        updateSettings { it.copy(welcomeShown = false) }
    }

    /**
     * Ручной ключ WARP (1.10.75): для сети, где недоступны и зеркала, и официальная регистрация.
     * Разбираем до сохранения — иначе пользователь узнает об опечатке только на подборе.
     */
    fun saveManualWarpKey(text: String) {
        val trimmed = text.trim()
        if (trimmed.isEmpty()) {
            clearManualWarpKey()
            return
        }
        val account = dev.warpscout.core.keys.KeySource.parseManual(trimmed)
        if (account == null) {
            // 1.10.77: говорим конкретную причину (обрезанная строка, один ключ вместо двух, сборка JSON),
            // а не общее «не разобрать» — раньше опечатка всплывала уже как «ошибка подбора».
            val why = dev.warpscout.core.keys.KeySource.explainManualKey(trimmed)
            appendLog("Ключ WARP не принят: $why", LogLevel.ERROR)
            showBanner("Ключ WARP не принят: $why".take(300), isError = true)
            return
        }
        updateSettings { it.copy(manualWarpKey = trimmed) }
        appendLog("Ключ WARP сохранён вручную — подбор будет использовать его, если зеркала недоступны", LogLevel.OK)
        showBanner("Ключ WARP сохранён. Запускаю подбор.")
        runScan(autoConnectAfter = true)
    }

    /** Убирает ручной ключ: снова работают зеркала и официальная регистрация. */
    fun clearManualWarpKey() {
        updateSettings { it.copy(manualWarpKey = "") }
        appendLog("Ручной ключ WARP удалён")
        showBanner("Ручной ключ удалён — ключи будут запрашиваться автоматически")
    }

    /** Главная одна кнопка на экране «Главная» и в трее. */
    fun onPrimaryButtonClick() {
        clearBanner()
        val s = _state.value
        when {
            s.scanning -> {
                cancelScan()
            }
            s.tunnel.isBusy -> {
                nativeTunnel.requestCancel()
                externalAwgTunnel.requestCancel()
                worker.execute {
                    if (isBuiltinMode) nativeTunnel.disconnect("Подключение отменено")
                    else externalAwgTunnel.disconnect("Подключение отменено")
                }
            }
            s.tunnel.isUp -> {
                disconnect()
            }
            !s.hasConfig -> {
                showBanner("Конфигурации ещё нет — подбираю рабочую точку и подключусь сам")
                runScan(autoConnectAfter = true)
            }
            else -> {
                connectActive()
            }
        }
    }

    fun connectActive(forceReconnect: Boolean = false) {
        if (!forceReconnect && !connectInFlight.compareAndSet(false, true)) {
            appendLog("Подключение уже выполняется — повторный запуск пропущен")
            return
        }
        if (forceReconnect) {
            connectInFlight.set(true)
        }
        val s = _state.value
        val confText = s.activeConfText ?: s.shortlist.firstOrNull()?.confText
        if (confText.isNullOrBlank()) {
            connectInFlight.set(false)
            runScan(autoConnectAfter = true)
            return
        }
        val parsed = WgConf.toWarpConfig("WarpScout-Active", confText)
        if (parsed == null) {
            connectInFlight.set(false)
            showBanner("Сохранённый конфиг повреждён — запускаю новый подбор", isError = true)
            runScan(autoConnectAfter = true)
            return
        }
        val appliedPrimary = applyCurrentNetworkSettings(parsed, s.settings)
        val fallbacks = s.shortlist
            .mapNotNull { WgConf.toWarpConfig("Shortlist", it.confText) }
            .map { applyCurrentNetworkSettings(it, s.settings) }
            .filter { it.endpoint != appliedPrimary.endpoint || it.junk.name != appliedPrimary.junk.name }

        val secondExit = buildSecondExitSpec(s.settings)
        worker.execute {
            try {
                if (s.settings.backendMode == TunnelBackendMode.BUILTIN_WINTUN) {
                    val elevated = runCatching { runner.isElevated() }.getOrDefault(false)
                    _state.update { it.copy(isElevated = elevated) }
                    if (!elevated && !noAutoElevate && s.settings.autoElevateUac && WindowsAutostart.isWindows()) {
                        appendLog("Запрашиваю права администратора (UAC) для запуска встроенного туннеля…")
                        if (onRelaunchElevated(listOf("--autoconnect", "--no-elevate")) == null) {
                            return@execute
                        }
                    }
                    // Вариант C (1.10.55): пресет «Обход РФ» на Windows через форвардер внутри приложения
                    // (2 маршрута в ОС, RU — напрямую через физическую карту). На Linux — маршруты ОС.
                    val useDirectRu = s.settings.routeMode == dev.warpscout.desktop.storage.RouteMode.PRESET &&
                        WindowsAutostart.isWindows()
                    val tunnelOnly = resolveOwnSitesForConnect(s.settings)
                    val ok = nativeTunnel.connect(
                        appliedPrimary, fallbacks, secondExit,
                        useDirectRu = useDirectRu,
                        tunnelOnlyCidrs = tunnelOnly
                    )
                    if (ok) {
                        val effectiveCfg = nativeTunnel.activeConfig ?: parsed
                        val compactConf = WgConf.render(
                            effectiveCfg.copy(
                                allowedIps = if (s.settings.routeMode == dev.warpscout.desktop.storage.RouteMode.PRESET) {
                                    if (s.settings.enableIpv6) "0.0.0.0/0, ::/0" else "0.0.0.0/0"
                                } else {
                                    effectiveCfg.allowedIps
                                }
                            )
                        )
                        store.saveActiveConfigText(compactConf)
                        val connectedEp = effectiveCfg.endpoint.render()
                        val currentShortlist = _state.value.shortlist
                        val alreadyInShortlist = currentShortlist.any {
                            it.endpoint == connectedEp && it.junkName == effectiveCfg.junk.name
                        }
                        if (!alreadyInShortlist && currentShortlist.all { it.score <= 60 && it.resourcesOk <= 0 }) {
                            val promoted = ShortlistEntry(
                                endpoint = connectedEp,
                                junkName = effectiveCfg.junk.name,
                                score = 0,
                                checkedAtMs = System.currentTimeMillis(),
                                confText = compactConf
                            )
                            val updated = (listOf(promoted) + currentShortlist).take(3)
                            store.saveShortlist(updated)
                            _state.update { it.copy(activeConfText = compactConf, shortlist = updated) }
                        } else {
                            _state.update { it.copy(activeConfText = compactConf) }
                        }
                        onTrayNotify("WilyScout подключён", "Точка: ${nativeTunnel.snapshot.activeEndpoint}")
                    }
                } else {
                    val engine = resolveFreshEngine()
                    val ok = externalAwgTunnel.connect(engine, appliedPrimary, fallbacks, secondExit)
                    if (ok) {
                        val compactConf = WgConf.render(parsed)
                        store.saveActiveConfigText(compactConf)
                        _state.update { it.copy(activeConfText = compactConf) }
                        onTrayNotify("WilyScout подключён", "Точка: ${externalAwgTunnel.snapshot.activeEndpoint}")
                    }
                }
            } finally {
                connectInFlight.set(false)
            }
        }
    }

    fun disconnect() {
        worker.execute {
            if (isBuiltinMode) nativeTunnel.disconnect("Туннель выключен пользователем")
            else externalAwgTunnel.disconnect("Туннель выключен пользователем")
        }
    }

    fun switchToNextEndpoint() {
        worker.execute {
            val ok = if (isBuiltinMode) nativeTunnel.switchToNextEndpoint() else externalAwgTunnel.switchToNextEndpoint()
            if (ok) {
                onTrayNotify("WilyScout", "Сменил точку на $currentActiveEndpoint")
            } else {
                showBanner("Не удалось сменить точку — попробуйте запустить подбор", isError = true)
            }
        }
    }

    fun switchToShortlist(index: Int) {
        val s = _state.value
        val entry = s.shortlist.getOrNull(index) ?: return
        val parsed = WgConf.toWarpConfig("Top3-${index + 1}", entry.confText)
        if (parsed == null) {
            showBanner("Выбранный конфиг повреждён", isError = true)
            return
        }
        updateSettings { it.copy(activeShortlistIndex = index) }
        store.saveActiveConfigText(entry.confText)
        _state.update { it.copy(activeConfText = entry.confText) }
        appendLog("Выбрана точка #${index + 1}: ${entry.endpoint} (${entry.junkName})")
        connectActive(forceReconnect = true)
    }

    fun clearShortlist() {
        store.saveShortlist(emptyList())
        _state.update { it.copy(shortlist = emptyList()) }
        showBanner("Список лучших конфигов очищен")
        appendLog("Список Топ-3 очищен")
    }

    /**
     * «Сбросить всё» из настроек: настройки, выходы, списки и свои сайты — к значениям после установки.
     *
     * Повод: чтобы вернуть приложение в рабочее состояние после экспериментов, приходилось по
     * одному выключать второй выход, чистить свои сайты, менять маршруты и темы — и легко забыть
     * что-то одно, а потом искать, почему «опять не работает».
     *
     * Туннель гасим: после сброса маршруты другие, и оставлять старое подключение — значит
     * показывать на экране одно, а применять другое. Журналы, скачанные списки и резервные
     * копии не трогаем — это данные, а не настройки.
     */
    fun resetToDefaults() {
        if (currentTunnelBusy) {
            showBanner("Идёт подключение — дождитесь его окончания и повторите", isError = true)
            return
        }
        val wasUp = currentTunnelUp
        if (wasUp) disconnect()
        runCatching { store.resetToDefaults() }
        _state.update {
            it.copy(
                settings = DesktopSettings(),
                shortlist = emptyList(),
                activeConfText = null,
                resourceResults = emptyList(),
                dnsChecks = emptyList(),
                cachedListStamps = emptyMap(),
                listsStatus = "",
                secondExitStatus = "",
                ownSitesStatus = "",
                protonStatus = "",
                protonNeedsTwoFactor = false,
                scanStep = ""
            )
        }
        appendLog(
            "[сброс] Все настройки, выходы (второй выход, .conf, свои сайты) и списки возвращены " +
                "к значениям по умолчанию" + if (wasUp) " · туннель выключен" else "",
            LogLevel.OK
        )
        showBanner("Всё сброшено: настройки, выходы и списки — по умолчанию")
    }

    fun cancelScan() {
        scanCancel.set(true)
        appendLog("Останавливаю подбор по запросу пользователя…", LogLevel.WARN)
    }

    /** Полный цикл подбора через `AutoTuner` из `:core`. */
    fun runScan(
        autoConnectAfter: Boolean = false,
        silentBackground: Boolean = false,
        forceFullScan: Boolean = false
    ) {
        if (_state.value.scanning) {
            if (!silentBackground) showBanner("Подбор уже идёт — дождитесь результата")
            return
        }
        val wasRussianColo = _state.value.tunnel.exitInfo.isRussianColo
        val topShortlistWeak = _state.value.shortlist.firstOrNull()?.let {
            it.resourcesTotal >= 5 && it.resourcesOk * 100 < it.resourcesTotal * 75
        } ?: false
        val skipCache = forceFullScan || wasRussianColo || topShortlistWeak
        scanCancel.set(false)
        _state.update {
            it.copy(
                scanning = true,
                scanDone = 0,
                scanTotal = 0,
                scanStep = if (skipCache) "Полный подбор без кэша (ищу зарубежный узел)…" else "Подготовка пула точек и ключей…"
            )
        }

        worker.execute {
            val startedMs = System.currentTimeMillis()
            val wasUp = currentTunnelUp
            val wasActiveOrBusy = wasUp || currentTunnelBusy
            try {
                // 1.10.78 (перенесено из Android-беты 1.10.52.9): плановый подбор раньше **не**
                // приостанавливал поднятый туннель, а проверку «изнутри туннеля» в этом режиме как раз
                // отключал (`verifyThroughTunnel && (!wasUp || !silentBackground)`). Итог: точки
                // мерились через собственный туннель, вердикты были искажены, а результат ещё и
                // записывался как «лучший». Теперь при поднятом туннеле плановый подбор, как в
                // Android, просто не мешает: соединение не трогаем и сообщаем, что перенесли.
                if (silentBackground && wasActiveOrBusy) {
                    appendLog(
                        "Плановый подбор отложен: туннель сейчас работает, а мерить точки через него " +
                            "нельзя — результат был бы неверным. Проверю позже.",
                        LogLevel.WARN
                    )
                    _state.update { it.copy(scanning = false, scanStep = "Отложено: туннель включён") }
                    onTrayNotify("Плановый подбор отложен", "Туннель включён — подберу точку, когда он будет выключен.")
                    scheduleTuneRetry()
                    return@execute
                }
                if (wasActiveOrBusy) {
                    appendLog("Приостанавливаю текущий туннель на время чистого сканирования…")
                    nativeTunnel.requestCancel()
                    externalAwgTunnel.requestCancel()
                    if (isBuiltinMode) nativeTunnel.disconnect("Приостановлен на время подбора")
                    else externalAwgTunnel.disconnect("Приостановлен на время подбора")
                }

                val settings = _state.value.settings
                val engine = resolveFreshEngine()
                // 1.10.78: быстрый старт привязан к сети, поэтому сеть нужна до сборки задания.
                // Наблюдатель мог ещё не сработать (первый запуск, только что включили ПК).
                if (_state.value.currentNetwork == null) {
                    runCatching { refreshCurrentNetwork(triggerAutoOnChange = false) }
                }
                val spec = buildTuningSpec(settings, skipCache = skipCache)
                if (!skipCache && spec.cachedStart == null) {
                    val why = TuneCache.skipReason(settings, _state.value.currentNetwork?.key)
                    if (why.isNotBlank()) appendLog("Быстрый старт пропущен: $why")
                }
                if (skipCache && !silentBackground) {
                    val reason = when {
                        forceFullScan -> "запрошен полный переподбор"
                        wasRussianColo -> "текущая точка выходила через российский узел (DME/LED)"
                        else -> "прошлая точка открывала слишком мало сайтов"
                    }
                    appendLog("Пропускаю быстрый старт ($reason) — запускаю полный скан по всем семействам подсетей")
                }
                val manualAccount = settings.manualWarpKey.trim()
                    .takeIf { it.isNotEmpty() }
                    ?.let { dev.warpscout.core.keys.KeySource.parseManual(it) }
                if (manualAccount != null) {
                    appendLog("Ключ WARP: введён вручную — зеркала и регистрация нужны только как запасной путь")
                }
                runCatching {
                    dev.warpscout.core.net.SystemProxy.describe(java.net.URI("https://warp-workers.warp-api.cfd"))
                }.getOrNull()?.let { appendLog("Прокси из системы: $it (через него запрашиваются ключи)") }
                val keySource = KeySource(
                    store = AccountStore.file(store.paths.accountCacheFile.absolutePath),
                    manual = manualAccount
                )

                // Проверяем топ-3 изнутри туннеля (встроенного Wintun или внешнего AmneziaWG).
                val verifier = if (settings.verifyThroughTunnel && (!wasUp || !silentBackground)) {
                    when (settings.backendMode) {
                        TunnelBackendMode.BUILTIN_WINTUN -> nativeTunnel.createVerifier()
                        TunnelBackendMode.EXTERNAL_AWG -> if (engine.available) externalAwgTunnel.createVerifier(engine) else null
                    }
                } else null

                val tuner = AutoTuner(
                    keySource = keySource,
                    wgProber = WgProber(spec.net),
                    tlsProber = TlsProber(spec.net),
                    resources = ResourceProber(HttpClient(timeoutMs = 7000)),
                    tunnel = verifier
                )

                val sink = object : ProgressSink {
                    override fun log(message: String) = appendLog(message)
                    override fun progress(done: Int, total: Int, current: String) {
                        _state.update { it.copy(scanDone = done, scanTotal = total, scanStep = current) }
                    }
                    override fun isCancelled(): Boolean = scanCancel.get()
                }

                appendLog("Старт подбора: пул ${settings.poolMode.title}, точек до ${spec.endpointSpec.maxEndpoints}, профилей шума: ${spec.junkProfiles.size}")
                appendLog(memoryLine())
                val result = tuner.run(spec, sink)
                val durSec = ((System.currentTimeMillis() - startedMs) / 1000L).toInt().coerceAtLeast(1)

                if (scanCancel.get()) {
                    appendLog("Подбор остановлен пользователем", LogLevel.WARN)
                    _state.update { it.copy(scanning = false, scanStep = "Остановлено") }
                    if (wasUp && !silentBackground) connectActive()
                    return@execute
                }

                runCatching { Report.writeAll(result.report, store.paths.reportsDir) }

                val picked = Shortlist.pick(result.report.candidates, priority = settings.tuningPriority)
                val nowMs = System.currentTimeMillis()
                val newShortlist = picked.map { c ->
                    ShortlistEntry(
                        endpoint = c.config.endpoint.render(),
                        junkName = c.junk.name,
                        score = c.score,
                        resourcesOk = c.resourcesOk,
                        resourcesTotal = c.resourcesTotal,
                        checkedAtMs = nowMs,
                        confText = WgConf.render(c.config)
                    )
                }

                // Профили шума, доказавшие на этой сети бесполезность (1.10.60): запоминаем, чтобы
                // следующий подбор не начинался с них. Осторожное правило — в deadProfiles().
                val dead = dev.warpscout.core.tune.deadProfiles(result.report)
                if (dead.isNotEmpty()) {
                    appendLog(
                        "Шум без единого ответа на этой сети: ${dead.joinToString(", ")} — " +
                            "в следующий раз проверять не буду", LogLevel.WARN
                    )
                }

                val bestConfText = result.configText ?: newShortlist.firstOrNull()?.confText
                val bestEndpoint = result.best?.endpoint?.render().orEmpty()
                val bestJunk = result.best?.junk?.name.orEmpty()

                if (newShortlist.isNotEmpty()) {
                    store.saveShortlist(newShortlist)
                }
                if (!bestConfText.isNullOrBlank()) {
                    store.saveActiveConfigText(bestConfText)
                }

                val summary = if (result.best != null) {
                    val b = result.report.best
                    val resPart = if (b != null && b.resourcesTotal > 0) " · открылось ${b.resourcesOk}/${b.resourcesTotal}" else ""
                    "$bestEndpoint · $bestJunk · ${b?.score ?: 0} б.$resPart"
                } else {
                    "Живых точек не нашлось"
                }

                updateSettings {
                    it.copy(
                        activeShortlistIndex = 0,
                        lastTuneAtMs = nowMs,
                        lastTuneDurationSec = durSec,
                        lastTuneEndpoint = bestEndpoint,
                        lastTuneJunk = bestJunk,
                        // 1.10.78: метка сети, на которой точка действительно проверялась. Без неё
                        // быстрый старт подсовывал точку с другой сети (Wi-Fi → мобильная).
                        lastTuneNetwork = _state.value.currentNetwork?.key.orEmpty(),
                        lastTuneSummary = summary,
                        lastAccountSource = result.accountSource,
                        // Только добавляем: то, что перестало работать раньше, не забываем.
                        deadJunkProfiles = (it.deadJunkProfiles + dead).distinct()
                    )
                }

                _state.update {
                    it.copy(
                        scanning = false,
                        scanStep = "Готово",
                        shortlist = if (newShortlist.isNotEmpty()) newShortlist else it.shortlist,
                        activeConfText = bestConfText ?: it.activeConfText,
                        resourceResults = if (result.report.resources.isNotEmpty()) result.report.resources else it.resourceResults
                    )
                }

                if (result.best == null) {
                    appendLog("Подбор завершён: живых точек не нашлось", LogLevel.WARN)
                    if (!silentBackground) showBanner("Живых точек не нашлось — попробуйте увеличить число точек или сменить режим пула", isError = true)
                    return@execute
                }

                appendLog("Подбор завершён за ${Formatters.duration(durSec.toLong())}: $summary", LogLevel.OK)
                if (!silentBackground) {
                    showBanner("Найдена лучшая точка: $summary")
                } else {
                    onTrayNotify("Фоновый подбор завершён", summary)
                }

                val shouldConnect = autoConnectAfter || (wasUp && !silentBackground) || (silentBackground && settings.autoApplyScheduled)
                if (shouldConnect && bestConfText != null) {
                    connectActive()
                }
            } catch (e: KeySource.NetworkUnavailable) {
                // 1.10.77: «нет сети/мешает прокси» — это не «нет ключа». Раньше оба случая выглядели
                // одинаково и человек (у которого интернет есть) не понимал, что делать.
                appendLog("Подбор остановлен: ${e.message}", LogLevel.ERROR)
                appendLog(
                    "Ключ WARP получить не удалось, но кеш пуст — поднимать нечего. " +
                        "Проверьте: 1) интернет в браузере, 2) прокси (Настройки Windows → Сеть), " +
                        "3) при необходимости вставьте ключ вручную в Настройках → «Ключ WARP».",
                    LogLevel.WARN
                )
                _state.update { it.copy(scanning = false, scanStep = "Нет сети или прокси") }
                if (!silentBackground) {
                    showBanner("Нет доступа к зеркалам ключей — проверьте интернет и прокси", isError = true)
                }
            } catch (e: KeySource.KeyUnavailable) {
                // Без ключа WARP подбор невозможен в принципе: раньше это выглядело как
                // «Ошибка подбора: ArrayIndexOutOfBoundsException» (1.10.73, Windows 11 в сети с
                // прокси). Говорим причину и что делать, без технического мусора.
                appendLog("Ключ WARP не получен — подбор остановлен. ${e.message}", LogLevel.ERROR)
                appendLog(
                    "Что делать: проверить, что сеть пускает к зеркалам ключей (warp-api.cfd), " +
                        "выключить/настроить прокси или повторить через минуту.", LogLevel.WARN
                )
                _state.update { it.copy(scanning = false, scanStep = "Нет ключа") }
                if (!silentBackground) {
                    showBanner("Не удалось получить ключ WARP — без него подключение невозможно. ${e.message}".take(300), isError = true)
                }
            } catch (e: Exception) {
                appendLog("Ошибка подбора: ${e.javaClass.simpleName}: ${e.message}", LogLevel.ERROR)
                _state.update { it.copy(scanning = false, scanStep = "Ошибка") }
                if (!silentBackground) showBanner("Ошибка подбора: ${e.message}", isError = true)
            }
        }
    }

    /** Проверка реальной доступности сайтов + сверка системного DNS с DoH. */
    fun runSiteAndDnsCheck() {
        if (_state.value.checkingResources) return
        _state.update { it.copy(checkingResources = true) }
        auxWorker.execute {
            try {
                appendLog("Проверяю доступность сайтов и DNS…")
                val checks = buildList {
                    addAll(Presets.RESOURCE_CHECKS)
                    if (currentTunnelUp) addAll(Presets.TUNNEL_ONLY_CHECKS)
                }
                val prober = ResourceProber(HttpClient(timeoutMs = 7000))
                val results = prober.checkAll(checks)
                val dns = runCatching {
                    DnsInspector().check(listOf("youtube.com", "discord.com", "chatgpt.com", "telegram.org"))
                }.getOrDefault(emptyList())

                // «Подмена» — только когда системный адрес ещё и не отвечает: у Google и Cloudflare
                // свой адрес на каждый запрос, и раньше это давало ложное предупреждение.
                val poisoned = dns.count { it.poisoned }
                // 1.10.71: пишем, какой именно сайт не открылся и почему. Раньше в журнале была
                // только цифра «открылось 8 из 10», и на вопрос «почему не работает YouTube»
                // приложение ответить не могло.
                appendLog(
                    SiteCheckReport.line(results) +
                        if (poisoned > 0) " · внимание: обнаружена подмена DNS ($poisoned домена)" else " · DNS чистый",
                    if (poisoned > 0 || results.any { !it.ok }) LogLevel.WARN else LogLevel.OK
                )
                for (d in dns) appendLog("DNS: " + SiteCheckReport.dnsLine(d), if (d.poisoned) LogLevel.WARN else LogLevel.INFO)
                _state.update {
                    it.copy(
                        checkingResources = false,
                        resourceResults = results,
                        dnsChecks = dns
                    )
                }
            } catch (e: Exception) {
                appendLog("Ошибка проверки ресурсов: ${e.message}", LogLevel.ERROR)
                _state.update { it.copy(checkingResources = false) }
            }
        }
    }

    /** Подбор бесплатных живых MTProto-прокси (приоритет Fake-TLS) для Telegram с замером пинга с этого ПК. */
    fun findTelegramProxies() {
        if (_state.value.tgProxyBusy) return
        _state.update { it.copy(tgProxyBusy = true, tgProxyStatus = "Загружаю свежие списки MTProto-прокси…") }
        auxWorker.execute {
            try {
                appendLog("Подбор MTProto-прокси для Telegram (приоритет Fake-TLS)…")
                val res = TelegramProxyFinder.findBestProxies(
                    onProgress = { msg -> _state.update { it.copy(tgProxyStatus = msg) } }
                )
                val status = when {
                    res.proxies.isNotEmpty() -> {
                        val fakeTlsCount = res.proxies.count { it.kind == dev.warpscout.desktop.tunnel.MtProtoSecretKind.FAKE_TLS }
                        "Найдено ${res.proxies.size} быстрых прокси (Fake-TLS: $fakeTlsCount) из ${res.totalTested} проверенных"
                    }
                    else -> res.error ?: "Рабочие MTProto-прокси не найдены"
                }
                appendLog(
                    "MTProto-прокси Telegram: $status",
                    if (res.proxies.isNotEmpty()) LogLevel.OK else LogLevel.WARN
                )
                _state.update {
                    it.copy(
                        tgProxyBusy = false,
                        tgProxyStatus = status,
                        tgProxies = res.proxies
                    )
                }
            } catch (e: Exception) {
                val msg = "Ошибка подбора MTProto-прокси: ${e.message}"
                appendLog(msg, LogLevel.ERROR)
                _state.update { it.copy(tgProxyBusy = false, tgProxyStatus = msg) }
            }
        }
    }

    /** Сохраняет выбранный пользователем путь к Telegram.exe. */
    fun setTelegramExePath(path: String) {
        val clean = path.trim()
        updateSettings { it.copy(telegramExePath = clean) }
        val msg = if (clean.isBlank()) "Путь к Telegram.exe сброшен на автопоиск" else "Указан клиент Telegram: $clean"
        appendLog(msg)
        _state.update { it.copy(tgActionStatus = msg, tgActionIsError = false) }
        showBanner(msg)
    }

    /** Передаёт выбранный MTProto-прокси напрямую в Telegram Desktop (без открытия браузера). */
    fun openTelegramProxy(entry: TelegramProxyEntry, onFallbackCopy: (String) -> Unit = {}) {
        _state.update { it.copy(tgActionStatus = "Открываю ${entry.server}:${entry.port} в Telegram…", tgActionIsError = false) }
        auxWorker.execute {
            try {
                val res = TelegramOpener.openTgLink(
                    tgUrl = entry.tgLink,
                    customExePath = _state.value.settings.telegramExePath
                )
                if (res.opened) {
                    appendLog("MTProto → Telegram (${entry.server}:${entry.port}): ${res.message} [${res.detail}]", LogLevel.OK)
                    _state.update { it.copy(tgActionStatus = res.message, tgActionIsError = false) }
                    showBanner(res.message)
                } else {
                    onFallbackCopy(entry.tmeLink)
                    appendLog("MTProto → Telegram: ${res.message} [${res.detail}]", LogLevel.WARN)
                    _state.update { it.copy(tgActionStatus = res.message, tgActionIsError = true) }
                    showBanner(res.message, isError = true)
                }
            } catch (t: Throwable) {
                onFallbackCopy(entry.tmeLink)
                val msg = "Ошибка передачи в Telegram (${t.javaClass.simpleName}: ${t.message}) — ссылка скопирована в буфер"
                appendLog(msg, LogLevel.ERROR)
                _state.update { it.copy(tgActionStatus = msg, tgActionIsError = true) }
                showBanner(msg, isError = true)
            }
        }
    }

    /** Включает встроенный ByeDPI (если выключен) и передаёт SOCKS5 127.0.0.1:<port> напрямую в Telegram Desktop. */
    fun openByeDpiInTelegram(onFallbackCopy: (String) -> Unit = {}) {
        _state.update { it.copy(tgActionStatus = "Запускаю ByeDPI и передаю SOCKS5 в Telegram…", tgActionIsError = false) }
        auxWorker.execute {
            val s = _state.value.settings
            val port = _state.value.byeDpi.port.takeIf { it in 1024..65535 } ?: s.byeDpiPort
            try {
                if (!byeDpiManager.snapshot.running && byeDpiManager.snapshot.available) {
                    byeDpiManager.start(
                        presetId = s.byeDpiPresetId,
                        port = s.byeDpiPort,
                        customArgs = s.byeDpiCustomArgs,
                        enableSystemProxy = s.byeDpiSystemProxy,
                        bypassTunnel = s.byeDpiBypassTunnel,
                        pacDomainsText = s.byeDpiPacDomains
                    )
                    _state.update { it.copy(byeDpi = byeDpiManager.snapshot) }
                }
                val activePort = _state.value.byeDpi.port.takeIf { it in 1024..65535 } ?: port
                val tgLink = TelegramProxyEntry.socksTgLink("127.0.0.1", activePort)
                val res = TelegramOpener.openTgLink(
                    tgUrl = tgLink,
                    customExePath = s.telegramExePath
                )
                if (res.opened) {
                    appendLog("ByeDPI SOCKS5 (127.0.0.1:$activePort) → Telegram: ${res.message} [${res.detail}]", LogLevel.OK)
                    _state.update { it.copy(tgActionStatus = res.message, tgActionIsError = false) }
                    showBanner(res.message)
                } else {
                    onFallbackCopy("127.0.0.1:$activePort")
                    val msg = "Telegram не найден — добавьте вручную: SOCKS5 127.0.0.1:$activePort (скопировано) или укажите Telegram.exe"
                    appendLog("ByeDPI → Telegram: ${res.message} [${res.detail}]", LogLevel.WARN)
                    _state.update { it.copy(tgActionStatus = msg, tgActionIsError = true) }
                    showBanner(msg, isError = true)
                }
            } catch (t: Throwable) {
                onFallbackCopy("127.0.0.1:$port")
                val msg = "Ошибка передачи ByeDPI в Telegram (${t.javaClass.simpleName}: ${t.message}) — адрес 127.0.0.1:$port скопирован"
                appendLog(msg, LogLevel.ERROR)
                _state.update { it.copy(tgActionStatus = msg, tgActionIsError = true) }
                showBanner(msg, isError = true)
            }
        }
    }

    /** Замер скорости через `speed.cloudflare.com`. */
    fun runSpeedTest() {
        if (_state.value.speedTesting) return
        _state.update { it.copy(speedTesting = true, speedResult = null) }
        auxWorker.execute {
            appendLog("Замеряю скорость через speed.cloudflare.com (10 МБ)…")
            val res = TraceAndSpeed.measureSpeed()
            if (res.ok) {
                appendLog(String.format("Скорость: %.1f Мбит/с · задержка %d мс", res.downloadMbps, res.latencyMs), LogLevel.OK)
            } else {
                appendLog("Замер скорости не удался: ${res.error}", LogLevel.WARN)
            }
            _state.update { it.copy(speedTesting = false, speedResult = res) }
        }
    }

    /** Скачивание свежих списков `allow-domains` с GitHub. */
    fun refreshAllowLists() {
        if (_state.value.listsBusy) return
        _state.update { it.copy(listsBusy = true, listsStatus = "Скачиваю списки allow-domains…") }
        auxWorker.execute {
            try {
                val http = HttpClient(timeoutMs = 10_000, followRedirects = true)
                val fetcher: (String) -> String? = { url ->
                    runCatching {
                        val r = http.get(url, maxBytes = 1024 * 1024)
                        if (r.status in 200..299) r.body else null
                    }.getOrNull()
                }
                val s = _state.value.settings
                val targetIds = (s.selectedBlockListIds + s.selectedDirectListIds).distinct()
                val lists = targetIds.mapNotNull { AllowLists.byId[it] }.ifEmpty { AllowLists.bySide(ListSide.BLOCK) }
                var ok = 0
                for (list in lists) {
                    val parts = AllowLists.fetch(fetcher, list)
                    val merged = AllowLists.merge(parts)
                    if (merged.isNotBlank()) {
                        listStore.write(list.id, merged)
                        ok++
                    }
                }
                val stamps = AllowLists.cachedIds(listStore)
                val msg = "Списки обновлены: $ok из ${lists.size}"
                appendLog(msg, if (ok > 0) LogLevel.OK else LogLevel.WARN)
                _state.update { it.copy(listsBusy = false, listsStatus = msg, cachedListStamps = stamps) }
            } catch (e: Exception) {
                val msg = "Ошибка загрузки списков: ${e.message}"
                appendLog(msg, LogLevel.ERROR)
                _state.update { it.copy(listsBusy = false, listsStatus = msg) }
            }
        }
    }

    /** Сборка `AllowedIPs` для WARP из выбранных списков `allow-domains` (при необходимости докачивает кеш сам). */
    fun buildAllowListRoutes(reconnectIfUp: Boolean = false) {
        if (_state.value.listsBusy) return
        _state.update { it.copy(listsBusy = true, listsStatus = "Проверяю списки и собираю маршруты WARP через DoH…") }
        auxWorker.execute {
            try {
                val s = _state.value.settings
                // Пустой выбор = «Россия · всё» (как в бете 3-20): иначе собранные маршруты
                // оказывались пустыми и в туннель не уходило ничего.
                val effectiveBlockIds = s.effectiveBlockListIds()
                if (s.selectedBlockListIds.isEmpty()) {
                    appendLog("Списки не выбраны — использую набор по умолчанию («Россия · всё»)", LogLevel.WARN)
                }
                val block = effectiveBlockIds.mapNotNull { AllowLists.byId[it] }
                val direct = s.selectedDirectListIds.mapNotNull { AllowLists.byId[it] }
                val allTargets = (block + direct).distinctBy { it.id }
                if (allTargets.isEmpty()) {
                    val msg = "Выберите хотя бы одну категорию для туннелирования"
                    _state.update { it.copy(listsBusy = false, listsStatus = msg) }
                    return@execute
                }
                ensureAllowListsCached(allTargets.map { it.id }) { status ->
                    _state.update { it.copy(listsStatus = status) }
                }
                val cached = AllowLists.loadAll(listStore)
                val parsed = cached.mapValues { it.value.parsed }
                if (parsed.isEmpty()) {
                    val msg = "Не удалось загрузить списки allow-domains (проверьте интернет)"
                    _state.update { it.copy(listsBusy = false, listsStatus = msg) }
                    return@execute
                }
                // 1.10.51-beta4-8: категории, вынесенные на Второй выход, вычитаем из маршрутов WARP,
                // чтобы их домены не дублировались в обоих туннелях.
                val excludeIds = if (s.secondExitEnabled) {
                    AllowLists.activeSecondSources(block.map { it.id }.toSet(), s.secondExitListIds.toSet())
                } else {
                    emptySet()
                }
                val plan = AllowListPlanner.plan(
                    block = block,
                    direct = direct,
                    parsed = parsed,
                    fullTunnel = false,
                    excludeIds = excludeIds
                )
                val extras = LinkedHashSet<String>()
                extras.addAll(SplitRoutes.prefixesOf(plan.allowedIps))
                if ("youtube" in effectiveBlockIds && "youtube" !in excludeIds) {
                    extras.addAll(SecondExitCatalog.YOUTUBE_VIDEO_NETS_V4)
                }
                if ("telegram" in effectiveBlockIds) {
                    extras.addAll(SecondExitCatalog.TELEGRAM_NETS_V4)
                }
                // Сети GitHub всегда в маршрутах WARP, чтобы обновления и списки не зависали.
                extras.addAll(SecondExitCatalog.GITHUB_NETS_V4)
                val finalAllowed = extras.joinToString(", ")
                updateSettings { it.copy(builtAllowedIps = finalAllowed) }
                val msg = "Маршруты WARP собраны: ${extras.size} подсетей (${plan.summary()})"
                appendLog(msg, LogLevel.OK)
                _state.update { it.copy(listsBusy = false, listsStatus = msg) }
                if (reconnectIfUp && currentTunnelUp) {
                    applySettingsAndReconnect()
                }
            } catch (e: Exception) {
                val msg = "Ошибка сборки маршрутов: ${e.message}"
                appendLog(msg, LogLevel.ERROR)
                _state.update { it.copy(listsBusy = false, listsStatus = msg) }
            }
        }
    }

    /** Докачивает отсутствующие или устаревшие (> 7 дней) списки `allow-domains` в локальный кеш. */
    private fun ensureAllowListsCached(ids: List<String>, onProgress: (String) -> Unit = {}) {
        val now = System.currentTimeMillis()
        val weekMs = 7L * 86_400_000L
        val stamps = AllowLists.cachedIds(listStore)
        val missing = ids.distinct().mapNotNull { AllowLists.byId[it] }
            .filter { list -> val ts = stamps[list.id] ?: 0L; ts <= 0L || (now - ts) > weekMs }
        if (missing.isEmpty()) return
        onProgress("Скачиваю ${missing.size} списков allow-domains…")
        val http = HttpClient(timeoutMs = 10_000, followRedirects = true)
        val fetcher: (String) -> String? = { url ->
            runCatching {
                val r = http.get(url, maxBytes = 1024 * 1024)
                if (r.status in 200..299) r.body else null
            }.getOrNull()
        }
        var ok = 0
        for (list in missing) {
            val parts = AllowLists.fetch(fetcher, list)
            val merged = AllowLists.merge(parts)
            if (merged.isNotBlank()) {
                listStore.write(list.id, merged)
                ok++
            }
        }
        if (ok > 0) {
            _state.update { it.copy(cachedListStamps = AllowLists.cachedIds(listStore)) }
        }
    }

    /** Переключает категорию-кнопку для Второго выхода («Весь зарубежный» взаимоисключается с точечными списками). */
    fun toggleSecondExitList(id: String) {
        updateSettings { cur ->
            val next = if (id == SecondExitCatalog.ALL_FOREIGN_ID) {
                if (SecondExitCatalog.ALL_FOREIGN_ID in cur.secondExitListIds) {
                    SecondExitCatalog.DEFAULT_LIST_IDS
                } else {
                    listOf(SecondExitCatalog.ALL_FOREIGN_ID)
                }
            } else {
                val withoutAll = cur.secondExitListIds.filterNot { it == SecondExitCatalog.ALL_FOREIGN_ID }
                if (id in withoutAll) withoutAll - id else withoutAll + id
            }
            cur.copy(secondExitEnabled = true, secondExitListIds = next)
        }
    }

    /**
     * Адреса «своих сайтов» для подключения — с досборкой, если их ещё нет или они устарели.
     *
     * Зовётся из рабочего потока подключения: DoH-резолв десятка доменов занимает доли секунды,
     * но в UI-потоке он недопустим. Если сеть подвела, отдаём прошлый результат — туннель важнее.
     */
    private fun resolveOwnSitesForConnect(settings: DesktopSettings): List<String> {
        val wanted = settings.ownSitesTrackers || OwnSitesCatalog.tokens(settings.ownSitesTunnel).isNotEmpty()
        if (!wanted) return emptyList()
        val cached = OwnSitesCatalog.parseCidrs(settings.ownSitesTunnelCidrs)
        val fresh = cached.isNotEmpty() &&
            System.currentTimeMillis() - settings.ownSitesBuiltAt < OWN_SITES_STALE_MS
        if (fresh) return cached
        val res = runCatching {
            OwnSitesCatalog.build(settings.ownSitesTunnel, includeTrackers = settings.ownSitesTrackers)
        }.getOrNull() ?: return cached
        if (res.cidrs.isEmpty()) return cached
        updateSettings {
            it.copy(
                ownSitesTunnelCidrs = res.cidrs.joinToString(", "),
                ownSitesBuiltAt = System.currentTimeMillis()
            )
        }
        appendLog("[свои сайты] собрано: ${res.note()}")
        _state.update { it.copy(ownSitesStatus = res.note()) }
        return res.cidrs
    }

    /** Пересобрать «свои сайты» и применить (с переподключением, если туннель уже поднят). */
    fun applyOwnSites(reconnectIfUp: Boolean = true) {
        if (_state.value.ownSitesBusy) return
        val s = _state.value.settings
        val wanted = s.ownSitesTrackers || OwnSitesCatalog.tokens(s.ownSitesTunnel).isNotEmpty()
        if (!wanted) {
            updateSettings { it.copy(ownSitesTunnelCidrs = "", ownSitesBuiltAt = 0L) }
            _state.update { it.copy(ownSitesStatus = "Своих сайтов нет — всё идёт по спискам") }
            if (reconnectIfUp && currentTunnelUp) applySettingsAndReconnect()
            return
        }
        _state.update { it.copy(ownSitesBusy = true, ownSitesStatus = "Собираю адреса «своих сайтов»…") }
        auxWorker.execute {
            val res = runCatching {
                OwnSitesCatalog.build(s.ownSitesTunnel, includeTrackers = s.ownSitesTrackers)
            }
            val built = res.getOrNull()
            if (built == null) {
                val msg = "не удалось собрать адреса: ${res.exceptionOrNull()?.message ?: "неизвестная ошибка"}"
                appendLog("[свои сайты] $msg", LogLevel.WARN)
                _state.update { it.copy(ownSitesBusy = false, ownSitesStatus = msg) }
                return@execute
            }
            updateSettings {
                it.copy(
                    ownSitesTunnelCidrs = built.cidrs.joinToString(", "),
                    ownSitesBuiltAt = System.currentTimeMillis()
                )
            }
            val note = built.note()
            appendLog("[свои сайты] $note", if (built.unresolved > 0) LogLevel.WARN else LogLevel.OK)
            _state.update { it.copy(ownSitesBusy = false, ownSitesStatus = note) }
            if (reconnectIfUp && currentTunnelUp) applySettingsAndReconnect() else showBanner("Свои сайты: $note")
        }
    }

    /**
     * Добавить свой сайт (домен, адрес или подсеть) в «через WARP» и сбросить собранные адреса.
     *
     * Сброс обязателен: иначе после правки списка подключение взяло бы прошлый кеш и новый домен
     * поехал бы напрямую — ровно та ошибка, из-за которой RuTracker не открывался.
     */
    fun addOwnSite(token: String) {
        if (token.isBlank()) return
        updateSettings {
            it.copy(
                ownSitesTunnel = OwnSitesCatalog.addToken(it.ownSitesTunnel, token),
                ownSitesBuiltAt = 0L
            )
        }
    }

    /** Убрать свой сайт из списка «через WARP». */
    fun removeOwnSite(token: String) {
        updateSettings {
            it.copy(
                ownSitesTunnel = OwnSitesCatalog.withoutToken(it.ownSitesTunnel, token),
                ownSitesBuiltAt = 0L
            )
        }
    }

    /** Встроенный список трекеров, блокируемых в РФ: включён по умолчанию, чтобы RuTracker работал сразу. */
    fun toggleOwnSitesTrackers() {
        updateSettings { it.copy(ownSitesTrackers = !it.ownSitesTrackers, ownSitesBuiltAt = 0L) }
    }

    // ---------------------------------------------------------------------------------------------
    // Свои конфиги (1.10.80) — как «Мои конфиги» в Android-черновике, но для Второго выхода десктопа.
    // ---------------------------------------------------------------------------------------------

    /** Название профиля по конфигу: имя сервера ProtonVPN, иначе Endpoint, иначе «Свой конфиг». */
    fun suggestOwnConfigName(confText: String): String {
        val (normalized, _) = ProtonVpnHelper.normalizeConfInput(confText)
        val info = ProtonVpnHelper.inspectConf(normalized)
        if (info != null && info.isProton) return "ProtonVPN · ${info.serverLabel}"
        val endpoint = info?.endpoint?.takeIf { it.isNotBlank() }
        if (endpoint != null) return endpoint
        return "Свой конфиг"
    }

    /**
     * Сохранить конфиг в список «своих». Возвращает id сохранённого профиля (существующего, если такой
     * конфиг уже был — дубли не плодим, как в Android). Ошибка разбора конфига — баннер и null.
     */
    fun saveOwnConfig(confText: String, name: String? = null): String? {
        val (normalized, decodeErr) = ProtonVpnHelper.normalizeConfInput(confText)
        if (decodeErr != null) {
            showBanner("Ключ Amnezia: $decodeErr", isError = true)
            return null
        }
        val clean = normalized.trim()
        if (ProtonVpnHelper.inspectConf(clean) == null) {
            showBanner("Не удалось прочитать конфиг: нужны [Interface] PrivateKey и [Peer] PublicKey + Endpoint", isError = true)
            return null
        }
        val cur = _state.value.settings
        val existing = cur.ownConfigs.firstOrNull { it.conf.trim() == clean }
        if (existing != null) {
            showBanner("Этот конфиг уже сохранён: ${existing.name}")
            return existing.id
        }
        val entry = OwnConfig(
            id = java.util.UUID.randomUUID().toString(),
            name = (name?.trim()?.take(60)).orEmpty().ifBlank { suggestOwnConfigName(clean) },
            conf = clean,
            addedAtMs = System.currentTimeMillis(),
            lastUsedAtMs = 0L
        )
        updateSettings { it.copy(ownConfigs = it.ownConfigs + entry) }
        appendLog("Сохранён свой конфиг: ${entry.name}", LogLevel.OK)
        showBanner("Конфиг сохранён: ${entry.name}")
        return entry.id
    }

    /** Сохранить текущий конфиг Второго выхода (если он ещё не в списке). */
    fun saveCurrentSecondExitConf(name: String? = null): String? {
        val conf = _state.value.settings.secondExitConf
        if (conf.isBlank()) {
            showBanner("Во Втором выходе пока нет конфига", isError = true)
            return null
        }
        return saveOwnConfig(conf, name)
    }

    /**
     * Переключиться на сохранённый профиль: он становится конфигом Второго выхода и сразу применяется
     * (маршруты при этом не меняются — только сам сервер).
     */
    fun activateOwnConfig(id: String, applyNow: Boolean = true) {
        val s = _state.value.settings
        val entry = s.ownConfigs.firstOrNull { it.id == id } ?: run {
            showBanner("Профиль не найден — возможно, он удалён", isError = true)
            return
        }
        updateSettings {
            it.copy(
                secondExitConf = entry.conf,
                secondExitConfName = entry.name,
                secondExitEnabled = true,
                ownConfigs = it.ownConfigs.map { c ->
                    if (c.id == id) c.copy(lastUsedAtMs = System.currentTimeMillis()) else c
                }
            )
        }
        val info = ProtonVpnHelper.inspectConf(entry.conf)
        val tag = when {
            info == null -> entry.name
            info.isProton -> "ProtonVPN (${info.serverLabel})"
            else -> info.endpoint
        }
        appendLog("Второй выход переключён на «${entry.name}» · $tag", LogLevel.OK)
        showBanner("Второй выход: ${entry.name}")
        if (applyNow && currentTunnelUp) applySettingsAndReconnect()
    }

    fun renameOwnConfig(id: String, name: String) {
        val clean = name.trim().take(60).ifBlank { "Свой конфиг" }
        updateSettings { s ->
            val changed = s.ownConfigs.map { if (it.id == id) it.copy(name = clean) else it }
            s.copy(
                ownConfigs = changed,
                secondExitConfName = if (s.secondExitConfName.isNotBlank() &&
                    s.ownConfigs.firstOrNull { it.id == id }?.name == s.secondExitConfName
                ) clean else s.secondExitConfName
            )
        }
    }

    /** Удалить профиль из списка. Активный конфиг при этом остаётся во Втором выходе. */
    fun removeOwnConfig(id: String) {
        val s = _state.value.settings
        val entry = s.ownConfigs.firstOrNull { it.id == id } ?: return
        if (s.secondExitConf.trim() == entry.conf.trim()) {
            showBanner("Этот профиль сейчас во Втором выходе — сначала выберите другой", isError = true)
            return
        }
        updateSettings { cur -> cur.copy(ownConfigs = cur.ownConfigs.filterNot { it.id == id }) }
        appendLog("Удалён свой конфиг: ${entry.name}")
        showBanner("Профиль удалён: ${entry.name}")
    }

    /** Признак того, что текущий конфиг Второго выхода совпадает с сохранённым профилем. */
    fun ownConfigIdForCurrentSecondExit(s: DesktopSettings): String? =
        s.ownConfigs.firstOrNull { it.conf.trim() == s.secondExitConf.trim() }?.id

    // ---------------------------------------------------------------------------------------------
    // Несколько своих выходов (1.10.81): «эти списки — в эту страну».
    // ---------------------------------------------------------------------------------------------

    /** Добавить новый выход: первый свободный номер и имя по умолчанию. */
    fun addExit(name: String = "", confText: String = ""): Int? {
        val s = _state.value.settings
        val index = MultiExitRoutes.nextIndex(s.exits.map { it.index }) ?: run {
            showBanner("Больше ${MultiExitRoutes.MAX_EXITS} выходов добавить нельзя", isError = true)
            return null
        }
        val entry = ExitSlot(
            index = index,
            name = name.ifBlank { confText.takeIf { it.isNotBlank() }?.let { suggestOwnConfigName(it) } ?: "Свой выход $index" },
            confText = confText,
            listIds = emptyList()
        )
        updateSettings { it.copy(exits = (it.exits + entry).sortedBy { e -> e.index }) }
        appendLog("Добавлен свой выход №$index: ${entry.name}", LogLevel.OK)
        return index
    }

    fun updateExit(index: Int, transform: (ExitSlot) -> ExitSlot) {
        updateSettings { s -> s.copy(exits = s.exits.map { if (it.index == index) transform(it) else it }) }
    }

    fun removeExit(index: Int) {
        val entry = _state.value.settings.exits.firstOrNull { it.index == index } ?: return
        updateSettings { s -> s.copy(exits = s.exits.filterNot { it.index == index }) }
        appendLog("Удалён свой выход №$index (${entry.name})")
    }

    /** Назначить выходу свой конфиг из «своих конфигов» (профиль выбирается по id). */
    fun assignOwnConfigToExit(index: Int, ownConfigId: String) {
        val cfg = _state.value.settings.ownConfigs.firstOrNull { it.id == ownConfigId } ?: return
        updateExit(index) { it.copy(confText = cfg.conf, name = it.name.ifBlank { cfg.name }) }
        showBanner("Выход №$index → ${cfg.name}")
    }

    /**
     * Собрать адреса для одного выхода: готовые подсети категорий + домены (DoH) + свои сайты.
     *
     * Делаем в фоне: резолвинг десятков доменов идёт секундами, а интерфейс не должен замирать.
     * Результат — в `cidrsCsv` выхода; при пересечении списков побеждает выход с меньшим номером
     * (это видно в интерфейсе: списки идут сверху вниз).
     */
    fun buildExitRoutes(index: Int) {
        val s0 = _state.value.settings
        val entry = s0.exits.firstOrNull { it.index == index } ?: return
        val ids = entry.listIds
        val custom = SecondExitCatalog.parseCustomSites(entry.customSites)
        val categories = ids.mapNotNull { SecondExitCatalog.byId[it] }
        val listStore = this.listStore
        _state.update { it.copy(exitBuildBusy = index, exitBuildText = "Собираю адреса для «${entry.name}»…") }
        Thread({
            val result = runCatching {
                val cached = AllowLists.loadAll(listStore)
                val prefixes = LinkedHashSet<String>()
                val hosts = LinkedHashSet<String>()
                custom.prefixes.forEach { prefixes += it }
                hosts.addAll(custom.hosts)
                for (cat in categories) {
                    cat.builtInPrefixes.forEach { prefixes += it }
                    hosts.addAll(cat.extraHosts)
                    val parsedList = cat.allowListId?.let { cached[it]?.parsed }
                    if (parsedList != null) {
                        parsedList.prefixes.forEach { p -> prefixes += SecondExitCatalog.normalizeCidr(p) ?: p }
                        hosts.addAll(parsedList.domains)
                    }
                }
                hosts.removeAll(custom.hosts)
                val resolved = SecondExitCatalog.resolveBatch(hosts.take(220).toList(), threads = 16) { host ->
                    SecondExitCatalog.resolveFastDoh(host, includeIpv6 = false)
                }
                for (host in hosts) {
                    for (ip in resolved[host].orEmpty()) {
                        val cidr = SecondExitCatalog.normalizeCidr(ip) ?: continue
                        if (':' !in cidr) prefixes += cidr
                    }
                }
                prefixes.take(MultiExitRoutes.MAX_CIDRS).toList()
            }
            val cidrs = result.getOrElse { e ->
                _state.update { it.copy(exitBuildBusy = null, exitBuildText = "") }
                showBanner("Не удалось собрать адреса: ${e.message}", isError = true)
                return@Thread
            }
            updateSettings { st ->
                st.copy(exits = st.exits.map {
                    if (it.index == index) it.copy(cidrsCsv = cidrs.joinToString(", "), builtAtMs = System.currentTimeMillis()) else it
                })
            }
            _state.update {
                it.copy(
                    exitBuildBusy = null,
                    exitBuildText = "",
                    exitsStatus = "«${entry.name}»: ${cidrs.size} подсетей"
                )
            }
            appendLog("Свои выходы: «${entry.name}» — собрано ${cidrs.size} подсетей", LogLevel.OK)
            showBanner("«${entry.name}»: ${cidrs.size} подсетей. Нажмите «Применить», чтобы включить")
        }, "ws-exit-build-$index").apply { isDaemon = true; start() }
    }

    /**
     * Собирает маршруты Второго выхода из выбранных кнопок-списков + своих сайтов (с докачкой `allow-domains`
     * и встроенными подсетями Telegram/YouTube + критичными поддоменами OpenAI/Claude/Grok) и применяет.
     */
    fun buildSecondExitRoutes(reconnectIfUp: Boolean = true) {
        if (_state.value.secondExitBusy) return
        val s = _state.value.settings
        val selectedIds = s.secondExitListIds
        val customSites = SecondExitCatalog.parseCustomSites(s.secondExitDomains)

        // Режим «Весь зарубежный трафик» — мгновенно без DoH!
        if (SecondExitCatalog.ALL_FOREIGN_ID in selectedIds) {
            updateSettings { it.copy(secondExitEnabled = true, secondExitCidrs = "0.0.0.0/0") }
            val msg = "Второй выход: весь зарубежный трафик (при «Обходе РФ» российские сайты остаются напрямую)"
            appendLog(msg, LogLevel.OK)
            _state.update { it.copy(secondExitStatus = msg) }
            if (reconnectIfUp && currentTunnelUp) {
                applySettingsAndReconnect()
            } else {
                showBanner(msg)
            }
            return
        }

        val categories = selectedIds.mapNotNull { SecondExitCatalog.byId[it] }
        if (categories.isEmpty() && customSites.hosts.isEmpty() && customSites.prefixes.isEmpty()) {
            _state.update { it.copy(secondExitStatus = "Выберите хотя бы один список или введите свои сайты") }
            return
        }

        _state.update { it.copy(secondExitBusy = true, secondExitStatus = "Собираю списки и адреса для Второго выхода…") }
        auxWorker.execute {
            try {
                val secondParsed = WgConf.toWarpConfig("second-exit", _state.value.settings.secondExitConf)
                val includeIpv6 = secondParsed == null || !secondParsed.account.ipv6.isNullOrBlank()

                // 1. Автоматически докачиваем недостающие списки allow-domains.
                val allowIds = categories.mapNotNull { it.allowListId }.distinct()
                if (allowIds.isNotEmpty()) {
                    ensureAllowListsCached(allowIds) { st ->
                        _state.update { it.copy(secondExitStatus = st) }
                    }
                }
                val cached = AllowLists.loadAll(listStore)

                // 2. Собираем приоритетные подсети и домены (свои сайты + критичные поддомены + встроенные CIDR).
                val priorityPrefixes = LinkedHashSet<String>()
                val listPrefixes = LinkedHashSet<String>()
                val priorityHosts = LinkedHashSet<String>()
                val listHosts = LinkedHashSet<String>()

                customSites.prefixes.forEach { p -> if (includeIpv6 || ':' !in p) priorityPrefixes.add(p) }
                priorityHosts.addAll(customSites.hosts)

                for (cat in categories) {
                    cat.builtInPrefixes.forEach { p -> if (includeIpv6 || ':' !in p) priorityPrefixes.add(p) }
                    priorityHosts.addAll(cat.extraHosts)
                    val parsedList = cat.allowListId?.let { cached[it]?.parsed }
                    if (parsedList != null) {
                        parsedList.prefixes.forEach { p ->
                            val norm = SecondExitCatalog.normalizeCidr(p) ?: p
                            if (includeIpv6 || ':' !in norm) listPrefixes.add(norm)
                        }
                        listHosts.addAll(parsedList.domains)
                    }
                }
                listHosts.removeAll(priorityHosts)

                val priorityList = priorityHosts.toList()
                val restList = listHosts.take(220)
                val resolved = LinkedHashMap<String, List<String>>()

                // Сначала отдельным быстрым батчем резолвим критичные домены (chatgpt.com, openai.com, claude.ai,
                // grok.com и свои сайты) через 1.1.1.1 DoH + dns.google DoH (+ системный DNS, если туннель поднят).
                if (priorityList.isNotEmpty()) {
                    _state.update { it.copy(secondExitStatus = "Разворачиваю ${priorityList.size} ключевых доменов (DoH + DNS)…") }
                    resolved.putAll(
                        SecondExitCatalog.resolveBatch(priorityList, threads = 16) { host ->
                            SecondExitCatalog.resolveMultiSource(
                                host = host,
                                includeIpv6 = includeIpv6,
                                includeSystemDns = currentTunnelUp
                            )
                        }
                    )
                }
                if (restList.isNotEmpty()) {
                    _state.update { it.copy(secondExitStatus = "Разворачиваю ещё ${restList.size} доменов списков через DoH…") }
                    resolved.putAll(
                        SecondExitCatalog.resolveBatch(restList, threads = 16) { host ->
                            SecondExitCatalog.resolveFastDoh(host, includeIpv6 = includeIpv6)
                        }
                    )
                }

                // 3. Формируем итоговую таблицу CIDR (приоритет: свои сайты + критичные поддомены + готовые подсети).
                val out = LinkedHashSet<String>()
                out.addAll(priorityPrefixes)
                for (host in priorityHosts) {
                    for (ip in resolved[host].orEmpty()) {
                        val cidr = SecondExitCatalog.normalizeCidr(ip) ?: continue
                        if (includeIpv6 || ':' !in cidr) out.add(cidr)
                    }
                }
                out.addAll(listPrefixes)
                for (host in listHosts) {
                    for (ip in resolved[host].orEmpty()) {
                        val cidr = SecondExitCatalog.normalizeCidr(ip) ?: continue
                        if (includeIpv6 || ':' !in cidr) out.add(cidr)
                    }
                }

                val capped = out.take(SecondExitCatalog.MAX_CIDRS)
                val csv = capped.joinToString(", ")
                updateSettings { it.copy(secondExitEnabled = true, secondExitCidrs = csv) }

                val catNames = categories.joinToString(", ") { it.title }
                val msg = if (capped.isEmpty()) {
                    "Адреса не найдены (проверьте интернет)"
                } else {
                    "Собрано подсетей: ${capped.size}" +
                        (if (catNames.isNotBlank()) " · $catNames" else "") +
                        (if (customSites.hosts.isNotEmpty() || customSites.prefixes.isNotEmpty()) " + свои сайты" else "")
                }
                appendLog("Второй выход: $msg", if (capped.isNotEmpty()) LogLevel.OK else LogLevel.WARN)
                _state.update { it.copy(secondExitBusy = false, secondExitStatus = msg) }

                if (capped.isNotEmpty() && reconnectIfUp && currentTunnelUp) {
                    applySettingsAndReconnect()
                }
            } catch (e: Exception) {
                val msg = "Ошибка сборки адресов 2-го выхода: ${e.message}"
                appendLog(msg, LogLevel.ERROR)
                _state.update { it.copy(secondExitBusy = false, secondExitStatus = msg) }
            }
        }
    }

    /** Совместимая обёртка для сбора адресов второго выхода. */
    fun resolveSecondExitDomains() = buildSecondExitRoutes(reconnectIfUp = false)

    /** Живая синхронизация DNS внутри туннеля + проверка реального выхода `chatgpt.com` без разрыва туннеля. */
    fun checkSecondExitNow() {
        if (_state.value.secondExitBusy) return
        if (!currentTunnelUp || !_state.value.tunnel.secondExitActive) {
            showBanner("Второй выход сейчас не активен — сначала подключите туннель", isError = true)
            return
        }
        val extra = collectSecondExitSyncHosts(_state.value.settings)
        _state.update { it.copy(secondExitBusy = true, secondExitStatus = "Проверяю выход chatgpt.com и синхронизирую DNS…") }
        auxWorker.execute {
            try {
                val ok = nativeTunnel.syncAndCheckSecondExit(extraHosts = extra) { newlyAdded ->
                    if (newlyAdded.isNotEmpty()) {
                        updateSettings { cur ->
                            val merged = (SplitRoutes.prefixesOf(cur.secondExitCidrs) + newlyAdded)
                                .distinct()
                                .take(SecondExitCatalog.MAX_CIDRS)
                                .joinToString(", ")
                            cur.copy(secondExitCidrs = merged)
                        }
                    }
                }
                val text = _state.value.tunnel.secondExitCheckText.ifBlank {
                    if (ok) "Проверка выхода пройдена" else "Проверка выхода не удалась"
                }
                _state.update { it.copy(secondExitBusy = false, secondExitStatus = text) }
                showBanner(text, isError = !ok)
            } catch (e: Exception) {
                val err = "Ошибка проверки выхода: ${e.message}"
                _state.update { it.copy(secondExitBusy = false, secondExitStatus = err) }
                showBanner(err, isError = true)
            }
        }
    }

    private fun collectSecondExitSyncHosts(s: DesktopSettings): List<String> {
        val out = LinkedHashSet<String>()
        out.add(SecondExitCatalog.CHECK_HOST)
        val custom = SecondExitCatalog.parseCustomSites(s.secondExitDomains)
        out.addAll(custom.hosts)
        for (id in s.secondExitListIds) {
            SecondExitCatalog.byId[id]?.extraHosts?.let { out.addAll(it) }
        }
        return out.toList()
    }

    /** Применяет изменённые настройки маршрутов/сети и переподключает туннель, если он был поднят. */
    fun applySettingsAndReconnect() {
        if (currentTunnelUp) {
            appendLog("Настройки изменены — переподключаю туннель…")
            showBanner("Настройки сохранены — переподключаю туннель")
            connectActive(forceReconnect = true)
        } else {
            showBanner("Настройки сохранены — применятся при следующем подключении")
        }
    }

    fun renderExportText(target: ConfTarget = _state.value.settings.exportTarget): String? {
        val raw = _state.value.activeConfText ?: return null
        val parsed = WgConf.toWarpConfig("WilyScout", raw) ?: return null
        val applied = applyCurrentNetworkSettings(parsed, _state.value.settings)
        return WgConf.render(applied, target)
    }

    fun importConfigText(text: String, connectNow: Boolean = false): Boolean {
        val info = ProtonVpnHelper.inspectConf(text)
        if (info == null) {
            showBanner("Не удалось прочитать конфиг: нужны [Interface] PrivateKey и [Peer] PublicKey + Endpoint", isError = true)
            return false
        }
        val parsed = info.config
        val label = if (info.isProton) "ProtonVPN · ${info.serverLabel}" else parsed.junk.name
        val rendered = WgConf.render(parsed)
        store.saveActiveConfigText(rendered)
        val entry = ShortlistEntry(
            endpoint = parsed.endpoint.render(),
            junkName = label,
            score = 0,
            checkedAtMs = System.currentTimeMillis(),
            confText = rendered
        )
        val updatedList = (listOf(entry) + _state.value.shortlist.filterNot { it.endpoint == entry.endpoint }).take(3)
        store.saveShortlist(updatedList)
        updateSettings { it.copy(activeShortlistIndex = 0) }
        _state.update { it.copy(activeConfText = rendered, shortlist = updatedList) }
        appendLog("Импортирован конфиг: ${parsed.endpoint.render()} ($label)", LogLevel.OK)
        showBanner(
            if (info.isProton) "Добавлен $label (${parsed.endpoint.render()})"
            else "Конфиг импортирован: ${parsed.endpoint.render()}"
        )
        if (connectNow) {
            if (currentTunnelUp) applySettingsAndReconnect() else connectActive()
        }
        return true
    }

    /**
     * Загружает WireGuard `.conf` (например, скачанный из ProtonVPN) во «Второй выход»,
     * включает его и при необходимости сразу заполняет маршруты (для Telegram — мгновенно без DoH).
     */
    fun importSecondExitConf(confText: String, preset: SecondExitPreset? = null, applyNow: Boolean = false): Boolean {
        val (normalizedConf, decodeErr) = ProtonVpnHelper.normalizeConfInput(confText)
        if (decodeErr != null) {
            showBanner("Ключ Amnezia: $decodeErr", isError = true)
            return false
        }
        val info = ProtonVpnHelper.inspectConf(normalizedConf)
        if (info == null) {
            showBanner("Не удалось прочитать конфиг: нужны [Interface] PrivateKey и [Peer] PublicKey + Endpoint (или ключ vpn://…)", isError = true)
            return false
        }
        val cur = _state.value.settings
        updateSettings { s ->
            val nextListIds = when (preset) {
                SecondExitPreset.ALL_FOREIGN -> listOf(SecondExitCatalog.ALL_FOREIGN_ID)
                SecondExitPreset.TELEGRAM -> listOf("telegram")
                SecondExitPreset.AI -> listOf("openai", "claude", "google-ai", "tiktok", "ru-ip-blocked")
                SecondExitPreset.SOCIAL_MEDIA -> listOf("youtube", "discord", "twitter", "meta")
                null -> s.secondExitListIds.ifEmpty { SecondExitCatalog.DEFAULT_LIST_IDS }
            }
            val nextCidrs = when {
                preset != null && preset.builtInCidrs.isNotBlank() -> preset.builtInCidrs
                else -> s.secondExitCidrs
            }
            s.copy(
                secondExitEnabled = true,
                secondExitConf = normalizedConf.trim(),
                // Если этот конфиг уже сохранён в «своих», показываем его имя; иначе — имя сервера.
                secondExitConfName = s.ownConfigs.firstOrNull { it.conf.trim() == normalizedConf.trim() }?.name
                    ?: if (info.isProton) "ProtonVPN · ${info.serverLabel}" else info.endpoint,
                secondExitListIds = nextListIds,
                secondExitCidrs = nextCidrs
            )
        }
        val tag = if (info.isProton) "ProtonVPN (${info.serverLabel})" else info.endpoint
        val msg = "Второй выход загружен: $tag · ${info.endpoint} (IP ${info.clientIpv4})"
        appendLog(msg, LogLevel.OK)
        _state.update { it.copy(secondExitStatus = msg) }
        showBanner(msg)

        if (cur.secondExitCidrs.isBlank() || preset != null) {
            buildSecondExitRoutes(reconnectIfUp = applyNow)
        } else if (applyNow && currentTunnelUp) {
            applySettingsAndReconnect()
        }
        return true
    }

    /** Получает бесплатный WireGuard-ключ ProtonVPN одной кнопкой без аккаунта (через ядро 1.10.51). */
    fun fetchProtonKeyWithoutAccount(preferCountry: String = _state.value.settings.protonCountry) {
        if (_state.value.protonBusy) return
        updateSettings { it.copy(protonCountry = preferCountry) }
        _state.update {
            it.copy(
                protonBusy = true,
                protonNeedsTwoFactor = false,
                protonStatus = "Запрашиваю бесплатный ключ ProtonVPN ($preferCountry)…"
            )
        }
        auxWorker.execute {
            try {
                val res = DesktopProtonClient.fetchWithoutAccount(preferCountry) { msg ->
                    appendLog(msg)
                    _state.update { it.copy(protonStatus = msg) }
                }
                handleProtonFetchResult(res)
            } finally {
                _state.update { it.copy(protonBusy = false) }
            }
        }
    }

    /** Входит в аккаунт ProtonVPN (SRP + 2FA) и выпускает WireGuard-ключ для Второго выхода. */
    fun loginProtonAndFetchKey(
        username: String,
        password: String,
        twoFactorCode: String? = null,
        preferCountry: String = _state.value.settings.protonCountry
    ) {
        if (_state.value.protonBusy) return
        if (pendingProton2faSession == null && (username.isBlank() || password.isBlank())) {
            showBanner("Введите логин и пароль аккаунта ProtonVPN", isError = true)
            return
        }
        updateSettings { it.copy(protonCountry = preferCountry) }
        _state.update {
            it.copy(
                protonBusy = true,
                protonStatus = if (twoFactorCode.isNullOrBlank()) "Вхожу в аккаунт ProtonVPN…" else "Проверяю код 2FA…"
            )
        }
        auxWorker.execute {
            try {
                val res = DesktopProtonClient.loginAndFetch(
                    username = username,
                    password = password,
                    pendingTwoFactorSession = pendingProton2faSession,
                    twoFactorCode = twoFactorCode,
                    preferCountry = preferCountry
                ) { msg ->
                    appendLog(msg)
                    _state.update { it.copy(protonStatus = msg) }
                }
                handleProtonFetchResult(res)
            } finally {
                _state.update { it.copy(protonBusy = false) }
            }
        }
    }

    fun cancelProtonTwoFactor() {
        pendingProton2faSession = null
        _state.update { it.copy(protonNeedsTwoFactor = false, protonStatus = "") }
    }

    private fun handleProtonFetchResult(res: ProtonKeyFetchResult) {
        when (res) {
            is ProtonKeyFetchResult.Success -> {
                pendingProton2faSession = null
                _state.update {
                    it.copy(
                        protonNeedsTwoFactor = false,
                        protonStatus = "Ключ получен: ${res.serverName} (${res.country}) · ${res.source}"
                    )
                }
                importSecondExitConf(res.confText, preset = null, applyNow = currentTunnelUp)
                // Истёкший бесплатный период — самая частая причина «второй выход не поднимается»
                // (в бете 3-19 для этого добавили напоминание). Пишем в журнал и баннер сразу,
                // а не ждём, пока пользователь сам заметит тишину.
                val expiryNote = res.expiryHint()
                if (expiryNote != null) {
                    appendLog("ProtonVPN: $expiryNote", LogLevel.WARN)
                    showBanner("ProtonVPN: $expiryNote", isError = false)
                }
            }
            is ProtonKeyFetchResult.NeedsTwoFactor -> {
                pendingProton2faSession = res.pendingSession
                _state.update {
                    it.copy(
                        protonNeedsTwoFactor = true,
                        protonStatus = res.message
                    )
                }
                showBanner(res.message)
            }
            is ProtonKeyFetchResult.Failure -> {
                pendingProton2faSession = null
                _state.update {
                    it.copy(
                        protonNeedsTwoFactor = false,
                        protonStatus = res.reason
                    )
                }
                appendLog(res.reason, LogLevel.WARN)
                showBanner(res.reason, isError = true)
            }
        }
    }

    fun setUiScale(scale: Float) {
        val clamped = (Math.round(scale * 100f) / 100f).coerceIn(0.70f, 2.00f)
        updateSettings { it.copy(uiScale = clamped) }
    }

    fun adjustUiScale(delta: Float) {
        setUiScale(_state.value.settings.uiScale + delta)
    }

    fun saveWindowSize(widthDp: Int, heightDp: Int) {
        val w = widthDp.coerceIn(460, 1920)
        val h = heightDp.coerceIn(600, 1400)
        val cur = _state.value.settings
        if (kotlin.math.abs(cur.windowWidthDp - w) >= 8 || kotlin.math.abs(cur.windowHeightDp - h) >= 8) {
            updateSettings { it.copy(windowWidthDp = w, windowHeightDp = h) }
        }
    }

    /** Применяет готовый пресет доменов/подсетей для Второго выхода (Telegram, ChatGPT/AI, YouTube/Discord). */
    fun applySecondExitPreset(preset: SecondExitPreset) {
        updateSettings { s ->
            s.copy(
                secondExitEnabled = true,
                secondExitDomains = preset.domains,
                secondExitCidrs = if (preset.builtInCidrs.isNotBlank()) preset.builtInCidrs else s.secondExitCidrs
            )
        }
        if (preset.builtInCidrs.isNotBlank()) {
            val count = SplitRoutes.prefixesOf(preset.builtInCidrs).size
            val msg = if (preset == SecondExitPreset.ALL_FOREIGN) {
                "Пресет «${preset.title}»: весь зарубежный трафик пойдёт через 2-й выход (при «Обходе РФ» российские сайты остаются напрямую) — нажмите «Применить»"
            } else {
                "Пресет «${preset.title}»: добавлено $count готовых официальных подсетей — нажмите «Применить»"
            }
            appendLog(msg, LogLevel.OK)
            _state.update { it.copy(secondExitStatus = msg) }
            showBanner(msg)
        } else {
            resolveSecondExitDomains()
        }
    }

    fun saveBackup(file: File): Boolean = try {
        val summary = store.exportBackup(file)
        appendLog("Резервная копия сохранена: ${file.absolutePath}", LogLevel.OK)
        showBanner("Бекап сохранён: ${summary.file.name}")
        true
    } catch (e: Exception) {
        appendLog("Ошибка сохранения бекапа: ${e.message}", LogLevel.ERROR)
        showBanner("Бекап не сохранился: ${e.message}", isError = true)
        false
    }

    fun restoreBackup(file: File): Boolean = try {
        val res = store.importBackup(file)
        _state.update {
            it.copy(
                settings = res.settings,
                shortlist = res.shortlist,
                activeConfText = res.activeConf ?: it.activeConfText
            )
        }
        rescheduleBackgroundTune(res.settings)
        appendLog("Восстановлено из ${file.name}: настроек — ${res.restoredFields}", LogLevel.OK)
        showBanner("Восстановлено из ${file.name}. Переподключите туннель для применения.")
        true
    } catch (e: Exception) {
        appendLog("Ошибка восстановления бекапа: ${e.message}", LogLevel.ERROR)
        showBanner("Ошибка восстановления: ${e.message}", isError = true)
        false
    }

    /**
     * Подробная строка о памяти (1.10.77): «приложение ест ~300 МБ» — это не одна цифра.
     *
     * heap — объекты Java (журнал, кеши, списки); metaspace — классы (Compose/Skiko/JNA);
     * direct/mapped — нативные буферы Skia/сетевых буферов, их JVM-профилировщики не показывают,
     * а в диспетчере задач они видны как «память процесса». Поэтому считаем всё вместе.
     */
    fun logMemoryBreakdown() {
        appendLog(memoryLine())
        appendLog(
            "Расшифровка: heap — данные приложения (журнал, кеши списков и ключей), " +
                "metaspace — загруженные классы и иконки, direct/mapped — нативные буферы отрисовки и сети. " +
                "Потолок heap задан в сборке (-Xmx448m), поэтому рост не бесконечен."
        )
    }

    /**
     * Записать в журнал строку извне контроллера (1.10.78) — например, падение при построении
     * интерфейса из `main()`. Публичный вход нужен потому, что `appendLog` приватный, а падение
     * случается выше уровня контроллера.
     */
    fun appendExternal(message: String, level: LogLevel = LogLevel.ERROR) {
        appendLog(message, level)
    }

    fun clearLogs() {
        _state.update { it.copy(logs = ArrayDeque()) }
        runCatching { store.paths.logFile.writeText("") }
    }

    fun exportLogsText(): String = _state.value.logs.joinToString("\n") {
        "[${Formatters.timeOf(it.timestampMs)}] [${it.level.name}] ${it.message}"
    }

    fun toggleByeDpi() {
        if (byeDpiManager.snapshot.running) stopByeDpi() else startByeDpi()
    }

    fun selectByeDpiPreset(presetId: String) {
        val norm = ByeDpiPresets.normalizeId(presetId)
        val net = _state.value.currentNetwork
        updateSettings { cur ->
            val updatedProfiles = if (net != null) {
                cur.byeDpiNetworkProfiles + (
                    net.key to NetworkDpiProfile(
                        networkKey = net.key,
                        networkLabel = net.label,
                        presetId = norm,
                        customArgs = if (norm == ByeDpiPresets.CUSTOM_ID) cur.byeDpiCustomArgs else "",
                        testedAtMs = System.currentTimeMillis()
                    )
                )
            } else cur.byeDpiNetworkProfiles
            cur.copy(byeDpiPresetId = norm, byeDpiNetworkProfiles = updatedProfiles)
        }
        if (byeDpiManager.snapshot.running) startByeDpi()
    }

    fun setByeDpiBypassTunnel(enabled: Boolean) {
        updateSettings { it.copy(byeDpiBypassTunnel = enabled) }
        if (byeDpiManager.snapshot.running) startByeDpi()
    }

    fun setByeDpiPacDomains(domainsText: String) {
        updateSettings { it.copy(byeDpiPacDomains = domainsText) }
        byeDpiManager.updatePacDomains(domainsText)
    }

    fun clearByeDpiNetworkProfiles() {
        updateSettings { it.copy(byeDpiNetworkProfiles = emptyMap()) }
        showBanner("Сохранённые стратегии по сетям очищены")
        appendLog("Кеш стратегий ByeDPI по сетям очищен")
    }

    fun startByeDpi(enableSystemProxyOverride: Boolean? = null) {
        val useSysProxy = enableSystemProxyOverride ?: _state.value.settings.byeDpiSystemProxy
        if (enableSystemProxyOverride != null && enableSystemProxyOverride != _state.value.settings.byeDpiSystemProxy) {
            updateSettings { it.copy(byeDpiSystemProxy = enableSystemProxyOverride) }
        }
        auxWorker.execute {
            // Определяем текущую сеть и применяем запомненную для неё стратегию (если есть).
            val net = refreshCurrentNetwork(triggerAutoOnChange = false)
            if (net != null) {
                val saved = _state.value.settings.byeDpiNetworkProfiles[net.key]
                if (saved != null && saved.presetId != _state.value.settings.byeDpiPresetId) {
                    updateSettings {
                        it.copy(
                            byeDpiPresetId = saved.presetId,
                            byeDpiCustomArgs = if (saved.presetId == ByeDpiPresets.CUSTOM_ID) saved.customArgs else it.byeDpiCustomArgs
                        )
                    }
                    appendLog("Сеть ${net.label}: применяю запомненную стратегию «${ByeDpiPresets.byId(saved.presetId).title}»")
                }
            }
            val s = _state.value.settings
            val ok = byeDpiManager.start(
                presetId = s.byeDpiPresetId,
                port = s.byeDpiPort,
                customArgs = s.byeDpiCustomArgs,
                enableSystemProxy = useSysProxy,
                bypassTunnel = s.byeDpiBypassTunnel,
                pacDomainsText = s.byeDpiPacDomains
            )
            if (ok) {
                val bindInfo = byeDpiManager.snapshot.bindConnIp?.let { " · мимо WARP (-I $it)" }.orEmpty()
                showBanner("ByeDPI запущен: SOCKS5 127.0.0.1:${s.byeDpiPort}$bindInfo")
            } else {
                showBanner(byeDpiManager.snapshot.lastError ?: "Не удалось запустить ByeDPI", isError = true)
            }
        }
    }

    fun stopByeDpi() {
        auxWorker.execute {
            byeDpiManager.stop()
            showBanner("ByeDPI остановлен")
        }
    }

    fun setByeDpiSystemProxy(enabled: Boolean) {
        updateSettings { it.copy(byeDpiSystemProxy = enabled) }
        if (byeDpiManager.snapshot.running) {
            auxWorker.execute {
                val ok = byeDpiManager.setSystemProxy(enabled, _state.value.settings.byeDpiPacDomains)
                showBanner(
                    if (enabled && ok) "PAC-прокси Windows включён (YouTube/Discord → ByeDPI, остальное → DIRECT/WARP)"
                    else if (!enabled) "PAC-прокси Windows выключен"
                    else "Не удалось изменить PAC-прокси Windows",
                    isError = enabled && !ok
                )
            }
        }
    }

    /** Автоподбор лучшей Windows-стратегии ByeDPI под текущую сеть через `:core` [DpiComparator]. */
    fun runByeDpiAutoTune(autoRestartIfRunning: Boolean = true) {
        if (_state.value.dpiBusy) return
        val wasRunning = byeDpiManager.snapshot.running
        _state.update { it.copy(dpiBusy = true, dpiStatus = "Подбираю Windows-стратегию ByeDPI…") }
        auxWorker.execute {
            try {
                val net = refreshCurrentNetwork(triggerAutoOnChange = false)
                val checks = Presets.RESOURCE_CHECKS.filterNot { it.baselineExpected }
                val res = byeDpiManager.autoTuneStrategy(
                    checks = checks,
                    bypassTunnel = _state.value.settings.byeDpiBypassTunnel
                ) { step ->
                    _state.update { it.copy(dpiStatus = step) }
                }
                if (res == null) {
                    val err = "Не удалось подобрать стратегию: ciadpi.exe не найден"
                    appendLog(err, LogLevel.WARN)
                    showBanner(err, isError = true)
                    _state.update { it.copy(dpiBusy = false, dpiStatus = err) }
                    return@execute
                }
                updateSettings { cur ->
                    val updatedProfiles = if (net != null) {
                        cur.byeDpiNetworkProfiles + (
                            net.key to NetworkDpiProfile(
                                networkKey = net.key,
                                networkLabel = net.label,
                                presetId = res.bestPresetId,
                                fixedCount = res.bestFixedCount,
                                totalChecks = res.totalChecks,
                                testedAtMs = System.currentTimeMillis()
                            )
                        )
                    } else cur.byeDpiNetworkProfiles
                    cur.copy(
                        byeDpiPresetId = res.bestPresetId,
                        byeDpiNetworkProfiles = updatedProfiles
                    )
                }
                val netSuffix = net?.let { " (сохранено для ${it.label})" }.orEmpty()
                appendLog("${res.summary}$netSuffix", LogLevel.OK)
                _state.update {
                    it.copy(
                        dpiBusy = false,
                        dpiStatus = "${res.summary}$netSuffix",
                        dpiComparison = res.comparison
                    )
                }
                showBanner("${res.summary}$netSuffix")
                if (wasRunning && autoRestartIfRunning) {
                    val s = _state.value.settings
                    byeDpiManager.start(
                        presetId = s.byeDpiPresetId,
                        port = s.byeDpiPort,
                        customArgs = s.byeDpiCustomArgs,
                        enableSystemProxy = s.byeDpiSystemProxy,
                        bypassTunnel = s.byeDpiBypassTunnel,
                        pacDomainsText = s.byeDpiPacDomains
                    )
                }
            } catch (e: Exception) {
                val err = "Ошибка подбора ByeDPI: ${e.message}"
                appendLog(err, LogLevel.ERROR)
                _state.update { it.copy(dpiBusy = false, dpiStatus = err) }
            }
        }
    }

    /** Диагностика `:core` [DpiComparator]: какие сайты чинит ByeDPI, а каким нужен WARP. */
    fun runDpiCompare() {
        if (_state.value.dpiBusy) return
        _state.update { it.copy(dpiBusy = true, dpiStatus = "Сравниваю напрямую vs через ByeDPI…") }
        auxWorker.execute {
            var startedTemp = false
            try {
                val s = _state.value.settings
                if (!byeDpiManager.snapshot.running) {
                    startedTemp = byeDpiManager.start(
                        presetId = s.byeDpiPresetId,
                        port = s.byeDpiPort,
                        customArgs = s.byeDpiCustomArgs,
                        enableSystemProxy = false,
                        bypassTunnel = s.byeDpiBypassTunnel,
                        pacDomainsText = s.byeDpiPacDomains
                    )
                    if (!startedTemp) {
                        val err = byeDpiManager.snapshot.lastError ?: "ByeDPI не запущен"
                        _state.update { it.copy(dpiBusy = false, dpiStatus = err) }
                        showBanner(err, isError = true)
                        return@execute
                    }
                }
                val port = byeDpiManager.snapshot.port
                val checks = Presets.RESOURCE_CHECKS.filterNot { it.baselineExpected }
                val cmp = DpiComparator(timeoutMs = 5500, connectTimeoutMs = 2500)
                    .compare(checks, Socks5Endpoint("127.0.0.1", port))
                appendLog("Сравнение DPI: ${cmp.headline()}", LogLevel.OK)
                _state.update {
                    it.copy(
                        dpiBusy = false,
                        dpiStatus = cmp.headline(),
                        dpiComparison = cmp
                    )
                }
                showBanner(cmp.headline())
            } catch (e: Exception) {
                val err = "Ошибка диагностики DPI: ${e.message}"
                appendLog(err, LogLevel.ERROR)
                _state.update { it.copy(dpiBusy = false, dpiStatus = err) }
            } finally {
                if (startedTemp) byeDpiManager.stop("Временный ByeDPI остановлен после диагностики")
            }
        }
    }

    fun shutdown(disconnectTunnel: Boolean = _state.value.settings.disconnectOnExit) {
        if (!shutdownDone.compareAndSet(false, true)) return
        scheduledTune?.cancel(false)
        networkWatchTask?.cancel(false)
        scanCancel.set(true)
        byeDpiManager.shutdown()
        if (nativeTunnel.snapshot.isUp) {
            nativeTunnel.disconnect("Туннель остановлен при закрытии приложения")
        }
        if (disconnectTunnel && externalAwgTunnel.snapshot.isUp) {
            externalAwgTunnel.disconnect("Туннель остановлен при закрытии приложения")
        }
        nativeTunnel.shutdown()
        externalAwgTunnel.shutdown()
        scheduler.shutdownNow()
        worker.shutdownNow()
        auxWorker.shutdownNow()
    }

    // ---------------------------------------------------------------- helpers

    /**
     * Определяет физический шлюз и локальный IPv4 сетевой карты.
     * Если встроенный Wintun поднят, берём шлюз, сохранённый до наката маршрутов туннеля,
     * иначе опрашиваем систему напрямую.
     */
    private fun resolvePhysicalGateway(): PhysicalGateway? {
        val cached = nativeTunnel.currentPhysicalGateway()
        if (nativeTunnel.snapshot.isUp && cached != null && cached.sourceIp.isNotBlank()) {
            return cached
        }
        return runCatching { netProbe.detectPhysicalGateway() }.getOrNull() ?: cached
    }

    /** Фоновое отслеживание смены сети (Wi-Fi SSID / шлюз) для переключения или перепроверки стратегии ByeDPI. */
    private fun startNetworkWatcher() {
        networkWatchTask?.cancel(false)
        networkWatchTask = scheduler.scheduleWithFixedDelay(
            {
                runCatching { refreshCurrentNetwork(triggerAutoOnChange = true) }
            },
            2L,
            20L,
            TimeUnit.SECONDS
        )
    }

    private fun refreshCurrentNetwork(triggerAutoOnChange: Boolean): NetworkIdentity? {
        val gw = resolvePhysicalGateway()
        val net = NetworkIdentityDetector.detect(gw, runner) ?: return null
        val prevKey = lastNetworkKey
        lastNetworkKey = net.key
        _state.update { it.copy(currentNetwork = net) }

        if (prevKey == null) {
            // Первый замер при запуске: если для этой сети есть запомненная стратегия — подхватываем её.
            val saved = _state.value.settings.byeDpiNetworkProfiles[net.key]
            if (saved != null && saved.presetId != _state.value.settings.byeDpiPresetId) {
                updateSettings {
                    it.copy(
                        byeDpiPresetId = saved.presetId,
                        byeDpiCustomArgs = if (saved.presetId == ByeDpiPresets.CUSTOM_ID) saved.customArgs else it.byeDpiCustomArgs
                    )
                }
                appendLog("Сеть ${net.label}: загружена сохранённая стратегия ByeDPI «${ByeDpiPresets.byId(saved.presetId).title}»")
            }
            return net
        }

        if (prevKey != net.key) {
            val saved = _state.value.settings.byeDpiNetworkProfiles[net.key]
            val dpiRunning = byeDpiManager.snapshot.running
            if (saved != null) {
                appendLog("Смена сети → ${net.label}: применяю запомненную стратегию ByeDPI «${ByeDpiPresets.byId(saved.presetId).title}»")
                updateSettings {
                    it.copy(
                        byeDpiPresetId = saved.presetId,
                        byeDpiCustomArgs = if (saved.presetId == ByeDpiPresets.CUSTOM_ID) saved.customArgs else it.byeDpiCustomArgs
                    )
                }
                if (dpiRunning && triggerAutoOnChange) {
                    val s = _state.value.settings
                    byeDpiManager.start(
                        presetId = s.byeDpiPresetId,
                        port = s.byeDpiPort,
                        customArgs = s.byeDpiCustomArgs,
                        enableSystemProxy = s.byeDpiSystemProxy,
                        bypassTunnel = s.byeDpiBypassTunnel,
                        pacDomainsText = s.byeDpiPacDomains
                    )
                }
            } else {
                appendLog("Обнаружена новая сеть: ${net.label}" + if (dpiRunning) " — перепроверяю стратегию ByeDPI…" else "")
                if (dpiRunning && triggerAutoOnChange && !_state.value.dpiBusy) {
                    runByeDpiAutoTune(autoRestartIfRunning = true)
                }
            }
        }
        return net
    }

    private fun resolveFreshEngine(): EngineInfo {
        val driverOk = nativeTunnel.isDriverReady()
        val engine = EngineLocator.locate(_state.value.settings.customEnginePath, runner = runner)
        val elevated = runCatching { runner.isElevated() }.getOrDefault(false)
        _state.update { it.copy(wintunReady = driverOk, engine = engine, isElevated = elevated) }
        return engine
    }

    private fun buildSecondExitSpec(s: DesktopSettings): SecondExitSpec = SecondExitSpec(
        enabled = s.secondExitEnabled,
        // Дополнительные выходы (1.10.81): включённые и с собранными адресами. Первый выход остаётся
        // в полях secondExit*, поэтому старые настройки работают без миграции.
        extraExits = s.exits.filter { it.enabled && it.confText.isNotBlank() && it.cidrsCsv.isNotBlank() },
        confText = s.secondExitConf,
        cidrsCsv = s.secondExitCidrs,
        preferViaWarp = s.secondExitViaWarp,
        syncHosts = collectSecondExitSyncHosts(s)
    )

    private fun applyCurrentNetworkSettings(cfg: WarpConfig, s: DesktopSettings): WarpConfig {
        // Вариант C: на Windows + встроенный Wintun + пресет «Обход РФ» в ОС нужен полный туннель
        // (2 маршрута), RU делит форвардер внутри приложения — не считаем 21 000 зарубежных CIDR.
        val useDirectRu = s.routeMode == dev.warpscout.desktop.storage.RouteMode.PRESET &&
            s.backendMode == TunnelBackendMode.BUILTIN_WINTUN && WindowsAutostart.isWindows()
        // Свои Jc/Jmin/Jmax применяем только к профилям из нашей библиотеки: у чужого конфига
        // (Proton, свой сервер) числа подобраны под него и трогать их нельзя.
        val junk = if (JunkLibrary.byName(cfg.junk.name) != null) {
            cfg.junk.withJunkSet(AwgJunk.of(s.awgJc, s.awgJmin, s.awgJmax))
        } else {
            cfg.junk
        }
        return cfg.copy(
            junk = junk,
            dns = s.effectiveDns(),
            mtu = s.mtu,
            persistentKeepalive = s.keepalive.takeIf { it > 0 },
            allowedIps = if (useDirectRu) "0.0.0.0/0" else s.effectiveAllowedIps(),
            enableIpv6Address = if (useDirectRu) false else s.enableIpv6
        )
    }

    private fun buildTuningSpec(s: DesktopSettings, skipCache: Boolean = false): TuningSpec {
        val ports = parsePorts(s.customPortsText)
        val endpointSpec = when (s.poolMode) {
            DesktopPoolMode.DEFAULT -> EndpointSpec(
                subnets = WarpDefaults.AWG_SUBNETS,
                hostnames = WarpDefaults.AWG_HOSTNAMES,
                ports = ports.ifEmpty { WarpDefaults.AWG_PORTS },
                mode = PoolMode.STRATIFIED,
                maxEndpoints = s.endpointCount
            )
            DesktopPoolMode.FULL -> EndpointSpec(
                subnets = WarpDefaults.AWG_SUBNETS,
                hostnames = WarpDefaults.AWG_HOSTNAMES,
                ports = ports.ifEmpty { WarpDefaults.AWG_PORTS },
                mode = PoolMode.FULL,
                maxEndpoints = s.endpointCount.coerceAtLeast(400)
            )
            DesktopPoolMode.CUSTOM -> {
                val parsed = EndpointPool.parseList(s.customHostsText)
                EndpointSpec(
                    subnets = emptyList(),
                    hostnames = parsed.map { it.render() },
                    ports = ports.ifEmpty { WarpDefaults.AWG_PORTS },
                    mode = PoolMode.EXPLICIT,
                    maxEndpoints = parsed.size.coerceAtLeast(1)
                )
            }
        }

        val profiles = buildList<JunkProfile> {
            if (s.includeNoneJunk) add(JunkLibrary.none())
            if (s.includeTlsJunk) add(JunkLibrary.tlsFixed())
            if (s.includeQuicJunk) {
                JunkLibrary.SNI_DOMAINS.take(s.sniCount.coerceIn(1, 10)).forEachIndexed { idx, sni ->
                    add(JunkLibrary.quic(sni, level = 3, seed = 7L + idx))
                }
            }
            if (s.includeSipJunk) add(JunkLibrary.sip())
        }.ifEmpty { JunkLibrary.defaultPool(sniCount = s.sniCount) }.let { built ->
            // Человек мог оставить включённым только шум, который на этой сети уже не работал
            // (например, один `none`): тогда подбор снова упёрся бы в мёртвый профиль. Добавляем
            // маску, чтобы у него был заведомо живой вариант (1.10.60).
            val alive = built.filter { it.name !in s.deadJunkProfiles }
            if (alive.isNotEmpty()) built
            else (built + JunkLibrary.chrome()).distinctBy { it.name }
        }.map { profile ->
            // «Мусорные» параметры AWG из настроек: 16/40/70 или 6/10/50 вместо 4/40/70 от
            // warp-generation. Профиль «без шума» (Jc = 0) остаётся чистым WireGuard.
            profile.withJunkSet(AwgJunk.of(s.awgJc, s.awgJmin, s.awgJmax))
        }

        // 1.10.78: кеш быстрого старта — только сутки и только на той же сети (правила в TuneCache,
        // как в Android-бете 1.10.52.9). Раньше точка бралась из настроек безусловно.
        val cachedStart = if (skipCache) null else TuneCache.cachedStart(
            settings = s,
            networkKey = _state.value.currentNetwork?.key,
            profiles = profiles
        )

        // В shortlist/отчётах храним компактный AllowedIPs, а при подключении и экспорте всегда
        // применяется актуальный режим маршрутизации пользователя (включая пресет обхода РФ).
        val compactAllowed = if (s.routeMode == dev.warpscout.desktop.storage.RouteMode.PRESET) {
            if (s.enableIpv6) "0.0.0.0/0, ::/0" else "0.0.0.0/0"
        } else {
            s.effectiveAllowedIps()
        }

        return TuningSpec(
            endpointSpec = endpointSpec,
            junkProfiles = profiles,
            // Профили, уже доказавшие бесполезность на этой сети (1.10.60): подбор их не берёт,
            // иначе на сети с DPI он снова начинал бы с `none` и показывал «живых 0».
            excludeJunk = s.deadJunkProfiles.toSet(),
            net = NetSettings(attempts = 3, timeoutMs = 1200, concurrency = 64),
            resources = if (s.checkResources) Presets.RESOURCE_CHECKS else emptyList(),
            dns = s.effectiveDns(),
            mtu = s.mtu,
            allowedIps = compactAllowed,
            keepalive = s.keepalive.takeIf { it > 0 },
            enableIpv6Address = s.enableIpv6,
            checkBaselineResources = s.checkResources,
            verifyThroughTunnel = s.verifyThroughTunnel,
            cachedStart = cachedStart,
            tunnelPriority = s.tuningPriority,
            considerWhitelist = s.considerWhitelist
        )
    }

    private fun parsePorts(raw: String): List<Int> {
        if (raw.isBlank()) return emptyList()
        val out = LinkedHashSet<Int>()
        for (token in raw.split(',', ';', ' ', '\n', '\r', '\t')) {
            val t = token.trim()
            if (t.isEmpty()) continue
            if ('-' in t || '–' in t) {
                val parts = t.split('-', '–')
                val a = parts.getOrNull(0)?.trim()?.toIntOrNull()
                val b = parts.getOrNull(1)?.trim()?.toIntOrNull()
                if (a != null && b != null && a in 1..65535 && b in a..65535) {
                    for (p in a..minOf(b, a + 200)) out.add(p)
                }
            } else {
                t.toIntOrNull()?.takeIf { it in 1..65535 }?.let { out.add(it) }
            }
        }
        return out.toList()
    }

    /**
     * Повтор отложенного планового подбора (1.10.78): через полчаса, один раз.
     *
     * Почему не «просто подождать конца основного периода»: при включённом весь день туннеле подбор
     * откладывался бы на каждом круге и не случился бы никогда. Полчаса — тот же порядок, что
     * `Result.retry()` у WorkManager в Android; повтор не копятся: новый отменяет предыдущий.
     */
    private fun scheduleTuneRetry() {
        retryTune?.cancel(false)
        retryTune = scheduler.schedule(
            {
                if (!_state.value.scanning && _state.value.settings.autoScheduleHours > 0) {
                    appendLog("Повторяю отложенный плановый подбор…")
                    runScan(autoConnectAfter = false, silentBackground = true)
                }
            },
            RETRY_DELAY_MIN,
            TimeUnit.MINUTES
        )
    }

    private fun rescheduleBackgroundTune(s: DesktopSettings) {
        scheduledTune?.cancel(false)
        scheduledTune = null
        retryTune?.cancel(false)
        retryTune = null
        if (s.autoScheduleHours <= 0) return
        val hours = s.autoScheduleHours.toLong()
        scheduledTune = scheduler.scheduleAtFixedRate(
            {
                if (!_state.value.scanning) {
                    appendLog("Запуск планового фонового подбора (каждые $hours ч)…")
                    runScan(autoConnectAfter = false, silentBackground = true)
                }
            },
            hours,
            hours,
            TimeUnit.HOURS
        )
    }

    /**
     * Адрес физической карты, которым обновление ходит на GitHub в обход туннеля (1.10.67).
     *
     * Адрес самого Wintun (172.16.0.2) не годится: привязанный к нему сокет всё равно уйдёт
     * в туннель, поэтому такие адреса отбрасываем.
     */
    private fun directRouteIp(): String? =
        runCatching { resolvePhysicalGateway()?.sourceIp }
            .getOrNull()
            ?.trim()
            ?.takeIf { it.isNotEmpty() && !it.startsWith("172.16.0.") }

    /** Журнал сетевых попыток обновления: видно, каким маршрутом пошёл запрос и почему не вышло. */
    private fun updateNetLog(message: String) {
        appendLog("Обновление: $message")
    }

    /**
     * Сколько памяти занимает приложение (1.10.76). Нужно, чтобы разговор «программа ест 300 МБ»
     * проверялся числом: heap, metaspace, потоки и потолки из jvmArgs.
     */
    private fun memoryLine(): String {
        val rt = Runtime.getRuntime()
        fun mb(bytes: Long) = bytes / (1024L * 1024L)
        val used = mb(rt.totalMemory() - rt.freeMemory())
        val committed = mb(rt.totalMemory())
        val max = mb(rt.maxMemory())
        val meta = runCatching {
            mb(java.lang.management.ManagementFactory.getMemoryMXBean().nonHeapMemoryUsage.used)
        }.getOrDefault(0L)
        // BufferPoolMXBean живёт в java.management (com.sun.management), но в урезанном JRE его может
        // не быть — поэтому читаем по имени и через рефлексию: диагностика не должна ронять приложение.
        fun poolUsedMb(name: String): Long = runCatching {
            val beanClass = Class.forName("com.sun.management.BufferPoolMXBean")
            val pool = java.lang.management.ManagementFactory::class.java
                .getMethod("getPlatformMXBean", Class::class.java, String::class.java)
                .invoke(null, beanClass, name)
            val used = beanClass.getMethod("getMemoryUsed").invoke(pool) as Long
            mb(used)
        }.getOrDefault(0L)
        val direct = poolUsedMb("direct")
        val mapped = poolUsedMb("mapped")
        return "Память: heap $used/$committed МБ (потолок $max), metaspace $meta МБ, " +
            "direct $direct МБ, mapped $mapped МБ, потоков ${Thread.activeCount()}"
    }

    private fun appendLog(message: String, level: LogLevel = LogLevel.INFO) {
        val entry = LogEntry(System.currentTimeMillis(), level, message)
        _state.update { cur ->
            val next = ArrayDeque<LogEntry>(cur.logs.size + 1)
            next.addAll(cur.logs)
            next.addLast(entry)
            while (next.size > MAX_LOG_ENTRIES) next.removeFirst()
            cur.copy(logs = next)
        }
        runCatching {
            store.paths.logsDir.mkdirs()
            val file = store.paths.logFile
            file.appendText("[${Formatters.timeOf(entry.timestampMs)}] [${level.name}] $message\n", Charsets.UTF_8)
            // 1.10.78: раньше файл рос безлимитно — за месяцы работы это десятки мегабайт, а толку от
            // старых строк нет. Держим последние [LOG_KEEP_BYTES]: этого хватает на разбор вчерашнего дня.
            if (file.length() > LOG_MAX_BYTES) trimLogFile(file)
        }
    }

    /**
     * Обрезает файл журнала до хвоста на [LOG_KEEP_BYTES], начиная с целой строки: половина строки в
     * начале выглядела бы как «журнал повреждён». Пишем через временный файл, чтобы при убийстве
     * процесса посреди обрезки на месте журнала не остался ноль байт.
     */
    private fun trimLogFile(file: File) {
        runCatching {
            val bytes = file.readBytes()
            if (bytes.size <= LOG_KEEP_BYTES) return
            val start = (bytes.size - LOG_KEEP_BYTES.toInt()).coerceAtLeast(0)
            var lineStart = start
            while (lineStart < bytes.size && bytes[lineStart] != '\n'.code.toByte()) lineStart++
            if (lineStart < bytes.size) lineStart++
            val tail = bytes.copyOfRange(lineStart, bytes.size)
            val tmp = File(file.parentFile, "${file.name}.tmp")
            tmp.writeBytes(tail)
            if (!tmp.renameTo(file)) {
                file.writeBytes(tail)
                tmp.delete()
            }
        }
    }
}

/**
 * Напоминание об окончании бесплатного периода ProtonVPN (как в бете 3-19).
 * Возвращает текст только когда срок уже истёк или истекает в ближайшие 3 дня, иначе null.
 */
private fun ProtonKeyFetchResult.Success.expiryHint(nowSec: Long = System.currentTimeMillis() / 1000L): String? {
    val until = expiresAtEpochSec ?: return null
    if (until <= 0L) return null
    val days = ((until - nowSec) / 86_400L).toInt()
    return when {
        until <= nowSec -> "бесплатный период закончился — серверы Proton могут не отвечать, выпустите новый ключ или смените страну"
        days <= 3 -> "бесплатный период заканчивается через $days дн. — после этого серверы Proton перестанут отвечать"
        else -> null
    }
}
