package dev.warpscout.app

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.view.MotionEvent
import android.view.View
import android.widget.ArrayAdapter
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.app.AppCompatDelegate
import androidx.core.content.ContextCompat
import androidx.core.widget.NestedScrollView
import androidx.core.widget.doAfterTextChanged
import com.google.android.material.button.MaterialButton
import com.google.android.material.checkbox.MaterialCheckBox
import com.google.android.material.radiobutton.MaterialRadioButton
import dev.warpscout.app.databinding.ActivityMainBinding
import dev.warpscout.app.databinding.LayoutOperaSectionBinding
import dev.warpscout.app.status.ServiceSettingsStore
import dev.warpscout.core.state.TunnelStatus
import dev.warpscout.app.status.TunnelStatusBus
import android.net.Uri
import dev.warpscout.core.config.WgConf
import dev.warpscout.core.model.ResourceCheck
import dev.warpscout.core.junk.JunkLibrary
import dev.warpscout.core.keys.KeySource
import dev.warpscout.core.lists.AllowListPlanner
import dev.warpscout.core.lists.AppServices
import dev.warpscout.core.lists.ProtonFree
import dev.warpscout.core.lists.SiteList
import dev.warpscout.core.model.WarpConfig
import dev.warpscout.core.net.ExitCheck
import dev.warpscout.core.net.RouteRanking
import dev.warpscout.core.net.RouteSample
import dev.warpscout.core.net.RouteScore
import dev.warpscout.core.net.SpeedTest
import dev.warpscout.core.net.WarpDefaults
import dev.warpscout.core.presets.Presets
import dev.warpscout.core.report.ConfigExport
import dev.warpscout.core.report.Report
import dev.warpscout.core.tune.ProgressSink
import dev.warpscout.core.tune.TuningPriority
import dev.warpscout.core.tune.TuningResult
import dev.warpscout.core.tunnel.AppExit
import dev.warpscout.core.tunnel.CustomExitPlan
import dev.warpscout.core.tunnel.CustomExitSlots
import dev.warpscout.core.tunnel.ExitRouter
import dev.warpscout.core.tunnel.SecondDefaults
import dev.warpscout.core.tunnel.WelcomeApps
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.math.abs

const val ACTION_PROTON_RENEW = "dev.warpscout.app.action.PROTON_RENEW"

/**
 * Шесть вкладок: первая — быстрый путь («проверить → сгенерировать → подключить») с настройками по
 * умолчанию, остальные пять — то же самое, но по частям, на случай когда быстрый путь не сработал.
 * Всё тяжёлое (подбор, скан, проверка ресурсов, запись файлов) делает [Engine] на своём потоке,
 * сюда прилетают только строки лога и готовый отчёт.
 */

class MainActivity : AppCompatActivity(), UpdateFlow.Ui {

    private lateinit var binding: ActivityMainBinding
    private val operaUi: LayoutOperaSectionBinding by lazy(LazyThreadSafetyMode.NONE) {
        LayoutOperaSectionBinding.bind(binding.root.findViewById(R.id.operaSectionRoot))
    }
    private lateinit var prefs: Prefs
    private val engine by lazy { Engine.shared(this) }
    private val tunnel by lazy { TunnelFactory.create(this) }
    /** Журнал подбора и флаг «Остановить» — общие для всех экранов (см. [scanLog]). */
    private val log: StringBuilder get() = scanLog
    private val cancelled: AtomicBoolean get() = scanCancelled
    private val junkChecks = mutableListOf<MaterialCheckBox>()
    private var runStartedAt = 0L
    private var endpointBeforeRun = ""
    private var suppressPoolListener = false
    private var suppressExportListener = false
    private val listChecks = LinkedHashMap<String, MaterialCheckBox>()
    private val tunnelHandler = android.os.Handler(android.os.Looper.getMainLooper())
    private val buttonFeedbackResets = java.util.IdentityHashMap<MaterialButton, Runnable>()
    private val buttonFeedbackOriginals = java.util.IdentityHashMap<MaterialButton, CharSequence>()
    @Volatile private var requestedSpeedTestAt = 0L
    @Volatile private var requestedSpeedBaselineAt = 0L
    private val speedCompareStore by lazy { getSharedPreferences("guided_speed_comparison", MODE_PRIVATE) }
    private var speedComparisonRunning = false
    /** Продолжение поиска после системного разрешения VPN. */
    private var pendingVpnPermissionAction: (() -> Unit)? = null

    /** Окна «Журнал» и «Диагностика»: сами держатся за самый свежий край (см. [TailKeeper]). */
    private val logTail by lazy { TailKeeper(binding.logBox) }
    private val diagTail by lazy { TailKeeper(binding.diagBox) }

    /**
     * Сколько точек пробуем за одно подключение.
     *
     * Шесть, а не пять: в перебор теперь входят проверенные точки из последнего подбора (до трёх),
     * и при пяти слотах они вытесняли запасные адреса Cloudflare целиком. Верхняя граница важна не
     * меньше нижней — каждая неудачная точка стоит около пяти секунд ожидания handshake, и десять
     * попыток означали бы минуту молчания.
     */
    private val MAX_ENDPOINT_TRIES = 6

    /**
     * Когда какая точка последний раз не поднялась (только в этом запуске приложения).
     *
     * Нужна, чтобы второй перебор не начинался с того же самого: в журнале за час было видно, как
     * подряд идут круги по одним и тем же пяти адресам, хотя сеть их уже отклонила. Точки, которые
     * не поднялись меньше десяти минут назад, уходят в конец очереди (но не выбрасываются: сеть
     * меняется, и «мёртвая минуту назад» через десять минут может работать).
     */
    private val failedPoints = HashMap<String, Long>()

    /** Сколько помним неудачу точки: дольше — уже неактуально, сеть успевает измениться. */
    private val FAILED_MEMORY_MS = 10 * 60 * 1000L

    /**
     * Не чаще этого подбираем точки сами, когда «Включить» не нашло ни одной рабочей: подбор,
     * который только что был, повторять бессмысленно (и так не будет круга «подбор → не
     * подключилось → подбор»).
     */
    private val AUTO_RESCAN_GAP_MS = 10 * 60 * 1000L

    /** Пауза после остановки туннеля перед первой точкой перебора (с 1.10.52.11). */
    private val POST_TEARDOWN_SETTLE_MS = 1_500L

    /** Если все точки молчат, но одна работала в пределах этого срока — даём контрольную попытку. */
    private val RECENT_WORKING_MS = 60_000L

    /** Пауза перед контрольной попыткой после «все молчат» (с 1.10.52.11). */
    private val CONTROL_RETRY_WAIT_MS = 7_000L
    private val lists by lazy { AllowListsRepo(this) }
    private var lastConfigFile: File? = null

    /** Панели разделов в том же порядке, что и кнопки нижней панели (см. [navButtons]). */
    private lateinit var pages: List<View>
    private val appChecks = LinkedHashMap<String, MaterialCheckBox>()
    private var appEntries: List<AppEntry> = emptyList()

    /** Кнопки выхода в строках вкладки «Туннелирование» (с 1.10.39): пакет → кнопка. */
    private val appExitButtons = HashMap<String, com.google.android.material.button.MaterialButton>()
    private val appExitStatusViews = HashMap<String, android.widget.TextView>()
    /** Статус в шторке списка приложений упрощённого экрана, отдельно от списка вкладки «Маршруты». */
    private val appRowExitStatusViews = HashMap<String, android.widget.TextView>()

    /** Список вкладки «Туннелирование» построен с кнопками выхода — чтобы перестроить, когда это меняется. */
    private var appExitsShown = false

    /** Панель «Туннели»: идёт построение, ждёт перестроения и когда строилась последний раз. */
    private var embeddedPanelBusy = false
    private var embeddedPanelDirty = false
    private var embeddedPanelBuiltAt = 0L
    private var embeddedPanelChoice: TunnelChoice? = null
    private var embeddedPanelAppKey = 0
    private var embeddedPanelExitsOn = false
    private val previewExecutor = java.util.concurrent.Executors.newSingleThreadExecutor { task ->
        Thread(task, "warpscout-route-preview").apply { isDaemon = true }
    }
    /** Фоновое чтение небольших файлов состояния и хвоста журнала без блокировки главного потока. */
    private val uiIoExecutor = java.util.concurrent.Executors.newSingleThreadExecutor { task ->
        Thread(task, "warpscout-ui-io").apply { isDaemon = true }
    }
    private var appsListDirty = false
    private var appsRefreshBatching = false
    private var appsRefreshPendingRebuild = false
    private var appsRefreshPendingState = false
    @Volatile
    private var cachedAppAutoStatus: dev.warpscout.core.tunnel.AppAuto.Status? = null
    private val appAutoReloading = java.util.concurrent.atomic.AtomicBoolean(false)
    private val diagDumpBusy = java.util.concurrent.atomic.AtomicBoolean(false)
    private var legacyAppSearchPending: Runnable? = null
    private var backupCheckKey = ""
    private var backupCheckAt = 0L

    /**
     * Выбор файла конфига второго выхода (с 1.10.39): файл .conf, скачанный с сайта Proton, — без
     * копирования текста. Системное окно выбора файла: разрешений не нужно.
     */
    private val pickSecondConf = registerForActivityResult(
        androidx.activity.result.contract.ActivityResultContracts.OpenDocument()
    ) { uri ->
        // Окно закрыли без выбора — «применить сразу» (начальные экраны) файла больше не ждёт.
        if (uri == null) secondConfApplyNow = false
        if (uri != null && ::binding.isInitialized) {
            runCatching { loadSecondConf(uri) }.onFailure { t ->
                TunnelDebug.error("второй выход: файл конфига — " + SafeMode.describe(t))
                banner(getString(R.string.second_file_fail, SafeMode.describe(t)), error = true)
            }
        }
    }

    /** Добавление отдельного сохранённого профиля, не переключая текущий профиль выхода. */
    private val pickCustomExitConf = registerForActivityResult(
        androidx.activity.result.contract.ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null && ::binding.isInitialized) {
            runCatching { loadCustomExitConf(uri) }.onFailure { t ->
                TunnelDebug.error("свой конфиг: добавление — " + SafeMode.describe(t))
                banner(getString(R.string.custom_exit_pick_fail, SafeMode.describe(t)), error = true)
            }
            runCatching { renderShortlist() }
        }
        if (reopenBackupSheetAfterCustomPick && ::binding.isInitialized) {
            reopenBackupSheetAfterCustomPick = false
            runCatching { showBackupSheet() }
        }
    }

    /**
     * Выбор файла бекапа (с 1.10.40). При удалении приложения Android стирает и его копии
     * (files/backups), и после переустановки «Восстановить из копии» писала только «Бекапов пока нет» —
     * хотя файл, сохранённый раньше кнопкой «Сохранить резервную копию», лежал в «Загрузках», на Диске
     * или в Telegram. Теперь открывается системное окно выбора файла. Разрешений не нужно.
     */
    private val pickBackup = registerForActivityResult(
        androidx.activity.result.contract.ActivityResultContracts.StartActivityForResult()
    ) { result ->
        val uri = result.data?.data
        if (result.resultCode == android.app.Activity.RESULT_OK && uri != null && ::binding.isInitialized) {
            runCatching { loadBackupFile(uri) }.onFailure { t ->
                TunnelDebug.error("бекап: файл не прочитался — " + SafeMode.describe(t))
                banner(getString(R.string.backup_file_fail, SafeMode.describe(t)), error = true)
            }
        }
    }

    /** Копия, которую человек сохраняет через окно «Сохранить как» (см. [exportBackupAs]). */
    private var pendingBackupExport: File? = null

    /**
     * «Сохранить как» для резервной копии (с 1.10.43.1) — когда в «Загрузки/WarpScout» записать не
     * вышло: Android 8–9 без разрешения на память или прошивка не дала записать. Место выбирает
     * человек, окно открывается в «Загрузках».
     */
    private val createBackupDoc = registerForActivityResult(
        androidx.activity.result.contract.ActivityResultContracts.StartActivityForResult()
    ) { result ->
        val uri = result.data?.data
        val file = pendingBackupExport ?: Backup.newest(this)
        pendingBackupExport = null
        if (result.resultCode == android.app.Activity.RESULT_OK && uri != null && file != null && ::binding.isInitialized) {
            runCatching { writeBackupTo(uri, file) }.onFailure { t ->
                TunnelDebug.error("бекап: «Сохранить как» — " + SafeMode.describe(t))
                banner(getString(R.string.backup_export_fail, SafeMode.describe(t)), error = true)
            }
        }
    }

    /** Одна строка списка приложений: только то, что нужно для показа и сохранения. */
    private data class AppEntry(val pkg: String, val label: String, val system: Boolean)
    private var selectedTab = 0

    /** Когда туннель поднялся (мс, локальные часы): от этой точки считаем расход по приложениям. */
    private var tunnelStartedAtLocal = 0L
    private var connecting = false

    /**
     * Подбор готовится к запуску: туннель гасится в фоне (с 1.10.52.9). Повторный запуск в это
     * время игнорируем — иначе два фоновых «остановить и подобрать» пошли бы параллельно.
     */
    private var scanPreparing = false

    /**
     * «Отменить подключение» нажато: перебор точек не стартует следующую и гасит текущую попытку.
     * Раньше кнопка все ~45 с перебора была неактивна, а выключение плиткой не останавливало
     * перебор — следующая точка стартовала и снимала отметку «выключил сам».
     */
    @Volatile
    private var connectCancel = false

    /** Когда показана текущая панель и ошибка ли это: «успех» после возврата не должен висеть вечно. */
    private var bannerShownAt = 0L
    private var bannerIsError = false


    /** Экран на виду (между onResume и onPause): только тогда нужен опрос состояния туннеля. */
    private var screenResumed = false

    /** Окно «остановить подбор?» уже открыто — второе не показываем (beta4-10.34). */
    private var stopAskShown = false

    /** Подбор запущен кнопкой подключения: когда закончится — сразу поднимаем туннель. */
    private var autoConnectAfterScan = false
    private var exitRegion = ""
    private var settingsReconnect: Runnable? = null

    /** Тройка подобранных конфигов, показанная сейчас (в порядке «лучший → третий»). */

    /** Пока true — переподключение по настройкам не затевается (идёт заполнение экрана из Prefs). */
    private var suppressSettingsReconnect = false

    /**
     * Экран в новом облике — «Премиум» (с 1.10.49-beta7), «Нежный» или «Стекло» (с 1.10.49-beta8):
     * кнопка-кольцо, карточка маршрута, значки вкладок. Решено в onCreate вместе с темой окна.
     */
    private var premium = false

    /** Какой именно дизайн (Prefs.DESIGN_*) — тоже решено в onCreate. */
    private var designKind = Prefs.DESIGN_CLASSIC

    /** Цвета, которые экран рисует сам, — из темы выбранного дизайна и оттенка (см. [Design.look]). */
    private val look: Design.Look by lazy { Design.look(this) }

    /** Фон со свечением (новый облик); null — классический дизайн. */
    private var backdrop: GlowBackdrop? = null

    /** Открытый экран «Маршрут» (с 1.10.49-beta7). */
    private var routeScreen: RouteScreen? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        // Тема — до super.onCreate: экран сразу создаётся светлым или тёмным, без пересоздания и
        // мигания. Ошибка чтения настроек темы не должна мешать запуску — тогда просто как в системе.
        runCatching { applyThemeMode(Prefs(this).themeMode) }
        // Дизайн (с 1.10.49-beta7; с 1.10.49-beta8 их четыре, у «Нежного» и «Стекла» ещё и цвет): своя тема
        // окна, и задать её можно только до создания экрана. Не прочиталось — классическая тема из манифеста.
        designKind = runCatching { Prefs(this).design }.getOrDefault(Prefs.DESIGN_CLASSIC)
        premium = designKind != Prefs.DESIGN_CLASSIC
        if (premium) runCatching { setTheme(Design.theme(this, designKind)) }.onFailure {
            premium = false
            designKind = Prefs.DESIGN_CLASSIC
        }
        super.onCreate(savedInstanceState)
        // Язык (с 1.10.52): на Android 13+ система сама помнит выбранную локаль приложения, на
        // прежних применяем её из настроек здесь, до первой разметки (AppCompat пересоздаст экран).
        // `android:autoStoreLocales` в манифесте не используем: CI собирает ресурсы старым
        // android.jar, в котором этого атрибута ещё нет.
        runCatching { Lang.applyFromPrefs(this) }
        // Первым делом: если приложение падало, это должно попасть в журнал, а не исчезнуть.
        CrashLog.install(this)
        // Журнал общий с процессом туннеля: строки обоих процессов сходятся в одном файле.
        TunnelDebug.attach(this)
        // Оборвался ли прошлый запуск без исключения — спрашиваем ДО отметки о новом запуске: эта
        // отметка перезаписывает след прошлого, и без такого порядка «прошлый запуск завершился
        // падением» находилось при каждом старте, даже после обычного закрытия (beta4-10.30).
        val interrupted = runCatching { CrashLog.silentShutdown(this) }.getOrNull()
        // Отметка «этот запуск идёт»: если процесс оборвётся без исключения, следующий запуск об этом
        // скажет в журнале (см. CrashLog.silentShutdown).
        runCatching { CrashLog.markUiRunAlive(this) }
        // Настройки сервиса — отдельным снимком: SharedPreferences между процессами расходятся.
        // «Назад» = свернуть раскрытый раздел (beta4-10.28). Ставим до сборки интерфейса: кнопка
        // должна работать и на аварийном экране.
        runCatching { setupBackToCollapse() }
        // Прошлое падение — только строкой в журнал (beta4-10.30, просьба 07.12): ни окна, ни плашки,
        // экран запускается как обычно. Причину разбираем по выгруженному журналу.
        runCatching { logCrashIfAny(interrupted) }
        buildUi(savedInstanceState)
    }

    /**
     * Построение экрана целиком.
     *
     * Любая ошибка здесь раньше означала системное «приложение закрыто из-за ошибки»: ни журнала,
     * ни возможности рассказать, что случилось. Теперь показываем аварийный экран с причиной — он
     * собран из системных View и не может не загрузиться (см. [SafeMode]).
     */
    private fun buildUi(savedInstanceState: Bundle?) {
        try {
            ServiceSettingsStore.syncFromPrefs(this)
            binding = ActivityMainBinding.inflate(layoutInflater)
            setContentView(binding.root)
            // С 1.10.47: если окно легло под строку состояния и панель навигации (так бывает на части
            // телефонов), строка статуса и вкладки отступают от них сами; иначе отступы нулевые.
            SystemBars.keepClear(binding.root)

            prefs = Prefs(this)
            // На каждом входе в приложение и каждый раздел начинать с закрытых сворачиваемых пунктов.
            // Исключение — пересоздание ради дизайна/цвета (с 1.10.52.10): оно не «вход», человек
            // выбирает тему и цвет за один заход, и раздел должен остаться открытым.
            val keepOpen = designOpenKeep
            designOpenKeep = null
            if (keepOpen != null) {
                prefs.settingsOpen = keepOpen
                suppressAccordionClose = true
            } else {
                prefs.settingsOpen = emptySet()
            }
            // Убедиться, что ежедневный фоновый подбор действительно зарегистрирован: WorkManager
            // сохраняет работу между перезагрузками, а KEEP не сдвигает её срок при каждом открытии.
            runCatching {
                if (prefs.scheduleOn && prefs.scheduleHours > 0) {
                    Schedule.ensureEnabled(this, prefs.scheduleHours)
                } else {
                    Schedule.disable(this)
                }
            }.onFailure { TunnelDebug.error("расписание фонового подбора не настроено: ${SafeMode.describe(it)}") }
            // Один раз обновляем «мусорные» параметры на новый совет генератора (beta4-10.10):
            // выбор человека не трогаем, см. Prefs.migrateJunkDefaults.
            runCatching { prefs.migrateJunkDefaults() }
            // Подключаемся к состоянию туннеля из его процесса (идемпотентно, см. TunnelStatusBus).
            TunnelStatusBus.install(this)
            // Каждый шаг — с замером (beta4-10.24): если запуск где-то стоит секундами, это видно
            // в журнале по шагам, а не только по «экран построен».
            step("навигация") { setupNav(savedInstanceState?.getInt(STATE_TAB) ?: 0) }
            step("разделы настроек") { setupSettingsGroups() }
            step("разделы обхода") { setupBypassGroups() }
            step("список приложений: свёртка") { setupAppsListFold() }
            step("разделы вкладки «Туннели»") { setupRouteSections() }
            step("настройки в поля") { fillFromPrefs() }
            if ((prefs.secondExitOn || prefs.primaryProton) && protonKeyLine() != null) {
                runCatching { ProtonExpiryNotice.ensureScheduled(this, prefs.protonKeyExpires, prefs.protonKeyPublic) }
                    .onFailure { TunnelDebug.stage("Proton: напоминание о сроке не запланировано (${it.javaClass.simpleName})") }
            }
            step("мусорные параметры") { buildJunkChecks() }
            step("список ресурсов") { buildResourceList() }
            step("кнопки") { setupButtons() }
            step("диагностика скорости") { renderGuidedSpeedDiagnostic() }
            runCatching { setupFeatureSwitches() }.onFailure { t ->
                TunnelDebug.error("переключатели автоматики: " + SafeMode.describe(t))
            }
            step("приложения") { setupApps() }
            step("списки сайтов") { buildListsChecks() }
            // Тяжёлое — следующим кадром (beta4-10.24): разметка уже на экране, а между шагами
            // главный поток успевает принять нажатия. Раньше всё это шло одной непрерывной очередью,
            // и на телефоне с 900+ маршрутами запуск мог выглядеть как «открылось и закрылось» —
            // система убивает приложение, которое не отвечает на нажатия несколько секунд.
            postStep("панель «Туннели»") {
                runCatching { refreshEmbeddedTunnelingPanel() }.onFailure { t ->
                    TunnelDebug.error("вкладка «Туннелирование»: " + SafeMode.describe(t))
                }
            }
            postStep("маршруты") { refreshRoutesState() }
            postStep("подпись точки") { updateEndpointNote() }
            postStep("список точек") { renderShortlist() }
            postStep("доступность") { renderAvailability() }
            // «А почему к утру выключено?» — если сервис закрыла система, говорим это и предлагаем
            // снять ограничение батареи (beta4-10.25).
            postStep("причина выключения") { explainKilledIfAny() }
            askNotificationPermission()
            binding.textStatus.setText(R.string.status_idle)
            // Номер сборки рядом с версией: мелкие доправки пересобирают ту же версию поверх, и
            // только так видно, какая именно сборка стоит. С 1.10.27 туннель есть в обеих сборках —
            // они различаются тем, каким экраном открываются.
            // С 1.10.31 внизу — только название и номер релиза. Номер сборки и вариант остались в
            // шапке выгружаемого журнала: по ним по-прежнему видно, какая сборка стоит.
            binding.textVersion.text = getString(R.string.version_footer, BuildConfig.VERSION_NAME)
            // Упрощённый экран и выбор вида — после всего остального: им нужны готовые настройки,
            // список лучших точек и подпись версии. Сбой здесь не должен снимать весь экран.
            runCatching { setupSimple() }.onFailure { t ->
                TunnelDebug.error("упрощённый экран не настроился: " + SafeMode.describe(t))
            }
            runCatching { setupThemeToggle() }
            runCatching { setupDesignToggle() }
            runCatching { setupLanguage() }
            runCatching { setupLanShare() }
            runCatching { applyDesign() }.onFailure { t ->
            runCatching { setupOpera() }
                TunnelDebug.error("оформление «Премиум» не настроилось: " + SafeMode.describe(t))
            }
            applyUiMode()
            shown = this
            // Отметка «экран достроен» (beta4-10.22): если процесс умирает без исключения, по журналу
            // видно, что запуск дошёл до конца и дело не в построении интерфейса.
            TunnelDebug.stage("экран: интерфейс построен, версия " + BuildConfig.VERSION_NAME)
            // Загрузка обновления живёт дольше экрана (с 1.10.40, см. UpdateFlow): ход и итог — этому экрану.
            UpdateFlow.ui = this
            // Подбор мог идти, пока экран создавался заново: показываем его и даём остановить.
            syncScanUi(fresh = true)
            // Экран создан заново после сброса по умолчанию (с 1.10.32): говорим, что дальше.
            // Плашку через секунду может сменить «приложения по умолчанию» — поэтому и всплывающей строкой.
            afterResetNote?.let { note ->
                afterResetNote = null
                banner(note)
                toast(note)
            }
            // APK, скачанный «Обновлениями» 1.10.31 в кеш приложения, больше не нужен: с 1.10.32
            // обновление качается в «Загрузки» (см. Updater). 11 МБ не должны лежать вечно.
            runCatching { File(cacheDir, "updates").takeIf { it.exists() }?.deleteRecursively() }
            // Системные загрузки обновлений, вставшие в прошлых версиях (с 1.10.40, см. UpdateFlow), — убрать.
            runCatching { cleanStaleUpdateDownloads() }
            // Ждали подключения, чтобы открыть выбор второго выхода (начальные экраны), — ждём и дальше.
            secondSetupUntil = savedInstanceState?.getLong(STATE_SECOND_SETUP, 0L) ?: 0L
            protonAutoSetupUntil = savedInstanceState?.getLong(STATE_PROTON_AUTO_SETUP, 0L) ?: 0L
            protonAutoSetupRequested = savedInstanceState?.getBoolean(STATE_PROTON_AUTO_REQUESTED, false) ?: false
            protonRenewAfterTunnel = savedInstanceState?.getBoolean(STATE_PROTON_RENEW_WAIT, false) ?: false
            protonAutoSetupUpSince = 0L
            // Начальные экраны (бета, с 1.10.44-beta6): после новой установки, один раз. Не открылись —
            // не пытаемся при каждом запуске: экран и без них работает.
            runCatching { maybeShowWelcome(savedInstanceState) }.onFailure { t ->
                TunnelDebug.error("начальные экраны не открылись: " + SafeMode.describe(t))
                runCatching { prefs.welcomePending = false }
            }
        } catch (t: Throwable) {
            SafeMode.show(this, t, "запуск интерфейса")
        }
    }

    /**
     * Защита от «нажал — и приложение закрылось» (beta4-10.22), часть про клавиши: «назад» и всё
     * остальное. Сбой в обработчике клавиши не должен выглядеть как вылет — причина уходит в журнал
     * ([noteHandlerFailure]), экран остаётся на месте. Для касаний та же защита внутри
     * [dispatchTouchEvent] ниже: там уже есть обработка свайпов, и второй такой функции быть не может.
     */
    override fun dispatchKeyEvent(event: android.view.KeyEvent): Boolean =
        try {
            super.dispatchKeyEvent(event)
        } catch (t: Throwable) {
            noteHandlerFailure("клавиша", t)
            true
        }

    private fun noteHandlerFailure(what: String, t: Throwable) {
        val head = t.javaClass.name + (t.message?.let { ": " + it.take(160) } ?: "")
        val stack = runCatching { android.util.Log.getStackTraceString(t).take(1200) }.getOrDefault("")
        runCatching { CrashLog.note(this, "сбой обработчика ($what): $head\n$stack") }
        runCatching { TunnelDebug.error("сбой обработчика ($what): $head") }
        runCatching { sink().log("✗ сбой обработчика ($what): $head") }
    }

    /**
     * «Назад» сначала сворачивает раскрытые разделы меню (beta4-10.28) — просьба 07.12.
     *
     * Привычка: развернул «Подбор и автоматика», прочитал, нажал «назад» — и ждёшь, что свернётся
     * раздел, а приложение закрывалось. Теперь один «назад» закрывает все раскрытые разделы текущей
     * вкладки, и только следующий выходит из приложения.
     */
    private fun setupBackToCollapse() {
        onBackPressedDispatcher.addCallback(this, object : androidx.activity.OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                if (collapseOpenSections()) return
                isEnabled = false
                onBackPressedDispatcher.onBackPressed()
                isEnabled = true
            }
        })
    }

    /** Есть ли что сворачивать; сворачивает и говорит «да», если было. */
    private fun collapseOpenSections(): Boolean {
        if (!uiReady()) return false
        val accs = listOfNotNull(
            settingsGroups, bypassGroups, appsListFold, listsAccordion, sitesAccordion,
            endpointsAccordion, checksAccordion, scanModeAccordion, tunnelPanelAccordion, strategyAccordion
        )
        val opened = accs.any { runCatching { it.anyOpen() }.getOrDefault(false) }
        if (!opened) return false
        accs.forEach { acc -> runCatching { acc.closeAll() } }
        TunnelDebug.stage("экран: «назад» свернул раскрытые разделы")
        return true
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        if (screenResumed && uiReady()) handleProtonRenewalIntent()
    }

    private fun handleProtonRenewalIntent() {
        if (intent?.action != ACTION_PROTON_RENEW) return
        intent.action = null
        requestAutomaticProtonRenewal()
    }

    /** Нажатие в уведомлении — подтверждение: запросить новый бесплатный ключ и подобрать сервер самому. */
    private fun requestAutomaticProtonRenewal() {
        if (tunnel.supported && !tunnel.isUp) {
            com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
                .setTitle(R.string.proton_need_tunnel_title)
                .setMessage(R.string.proton_renew_need_tunnel)
                .setPositiveButton(R.string.proton_need_tunnel_on) { _, _ ->
                    if (tunnel.isUp) {
                        launchAutomaticProtonConnect()
                    } else {
                        protonRenewAfterTunnel = true
                        beginSecondSetup()
                    }
                }
                .setNegativeButton(android.R.string.cancel, null)
                .show()
        } else {
            launchAutomaticProtonConnect()
        }
    }

    override fun onDestroy() {
        // Штатное закрытие снимает отметку «работаю»: иначе следующий запуск сообщал бы об обрыве
        // там, где человек просто вышел или повернул экран (beta4-10.23).
        if (isFinishing) {
            runCatching { CrashLog.markUiRunClosed(this) }
            runCatching { TunnelDebug.stage("экран: закрыт штатно (не обрыв)") }
        }
        welcome?.dismiss()
        welcome = null
        operaStatusListener?.let { TunnelStatusBus.removeListener(it) }
        operaStatusListener = null
        runCatching { routeScreen?.dismiss() }
        routeScreen = null
        stopTunnelPolling()
        previewExecutor.shutdownNow()
        uiIoExecutor.shutdownNow()
        legacyAppSearchPending?.let { if (::binding.isInitialized) binding.editAppSearch.removeCallbacks(it) }
        legacyAppSearchPending = null
        embeddedAutoRefresh = null
        sheetAutoRefresh = null
        embeddedAppsRefresh = null
        sheetAppsRefresh = null
        if (shown === this) shown = null
        if (UpdateFlow.ui === this) UpdateFlow.ui = null
        super.onDestroy()
    }

    /** Экран мог не построиться (см. [SafeMode]) — тогда обращаться к binding нельзя. */
    private fun uiReady(): Boolean =
        ::binding.isInitialized && ::prefs.isInitialized && ::pages.isInitialized

    /**
     * В фоне экран не нужен: останавливаем опрос состояния туннеля (он ходит каждые 700 мс, пока
     * туннель не поднят) и отложенное скрытие панели. Иначе «свернул приложение во время
     * подключения» = вечный таймер на процессоре.
     */
    override fun onPause() {
        screenResumed = false
        runCatching { LifeBeat.stop() }
        runCatching { TunnelDebug.stage("экран: ушёл с экрана (в фон или под шторку)") }
        // Свои сайты для «Доступности» — сохраняем и без кнопки «Сохранить»: набрал список и ушёл
        // из приложения — список не должен пропасть (с 1.10.30).
        // Во время сброса по умолчанию (с 1.10.32) экран пересоздаётся: старые поля не должны
        // записаться обратно в только что очищенные настройки.
        if (uiReady() && !resetInProgress) runCatching {
            prefs.availCustom = binding.editAvailCustom.text?.toString()?.trim().orEmpty()
        }
        stopTunnelPolling()
        tunnelHandler.removeCallbacks(bannerHide)
        tunnelHandler.removeCallbacks(simpleTick)
        tunnelHandler.removeCallbacks(appExitStatusTick)
        // Отложенное «изменено…» — сразу, а не после ухода с экрана.
        dirtyLater?.let { tunnelHandler.removeCallbacks(it); if (!resetInProgress) it.run() }
        super.onPause()
    }


    override fun onResume() {
        super.onResume()
        runCatching { refreshLanShareEntry() }
        screenResumed = true
        // Экран достроен: дальше выбор вкладки — действие человека, разделы сворачиваются как обычно.
        suppressAccordionClose = false
        // Пульс интерфейса: последние секунды жизни перед внешним закрытием (beta4-10.24).
        runCatching { LifeBeat.start(this) }
        // Хронология «был на экране / ушёл в фон» — по ней в отчёте видно, закрыли приложение на
        // глазах или в фоне (beta4-10.24).
        runCatching { TunnelDebug.stage("экран: на виду") }
        // Вернулись из системных настроек — перечитываем «без ограничений»: переключатель должен
        // показывать настоящее состояние системы, а не то, что было до похода в настройки.
        runCatching { bindBatteryFree() }
        if (!uiReady()) return
        // Опрос нужен всегда, пока экран открыт: сервис сам переподнимает туннель после смены
        // сети, и кнопка должна это показывать. В фоне опрос выключен (см. onPause).
        //
        // Всё обновление экрана — в runCatching: onResume вызывается после каждого возврата в
        // приложение, и исключение здесь раньше снимало приложение целиком (системное «закрыто
        // из-за ошибки»). Ошибка обновления — не повод терять экран.
        runCatching {
            shown = this
            UpdateFlow.ui = this
            startTunnelPolling()
            refreshInstalledApps()
            updateAppsState()
            // Внутри — проверка процесса сервиса сразу, а не через 2,5 минуты: после обновления
            // приложения или убийства системой экран иначе ещё долго показывал «работает».
            updateTunnelButton()
            // Панель «успех» прячется через 8 с, но onPause снимает этот таймер — и если уйти из
            // приложения раньше, «Туннель поднят: …» висела до следующего пересоздания экрана, даже
            // когда туннель давно выключен. Возвращаем таймер (или прячем сразу, если 8 с прошли).
            if (binding.cardBanner.visibility == View.VISIBLE && !bannerIsError) {
                val left = BANNER_MS - (System.currentTimeMillis() - bannerShownAt)
                if (left <= 0L) hideBanner() else tunnelHandler.postDelayed(bannerHide, left)
            }
            updateTunnelDiagnostics()
            refreshLogBox()
            renderShortlist()
            showKeys()
            syncScanUi(fresh = false)
            // «Подключено» на экране должно быть проверенным: открыли приложение — сервис ещё раз
            // проверяет связь через туннель (сам он делает это не чаще раза в 30 секунд).
            if (tunnel.supported && tunnel.isUp) tunnel.requestLinkCheck()
            // Адреса «умного» DNS — раз в сутки заново (они меняются, имя остаётся).
            refreshDnsByName(prefs.dnsIndex, force = false)
            startSimpleTick()
            // Адреса сайтов второго выхода — тоже раз в сутки (с 1.10.31).
            refreshSecondIfStale()
            // «Браузер — только к нужным сайтам» — собрать нужное, если ещё не собрано (с 1.10.35).
            prepareBrowserSitesInBackground()
            // Список бесплатных серверов Proton — раз в неделю.
            refreshProtonIfStale()
            updateSecondState()
            // Последнее состояние автоматического перехода могло обновиться, пока экран был закрыт.
            renderAppAuto()
            tunnelHandler.removeCallbacks(appExitStatusTick)
            tunnelHandler.postDelayed(appExitStatusTick, 10_000L)
            // Кнопка уведомления о недоступности Proton сразу открывает получение нового ключа.
            handleProtonRenewalIntent()
        }.onFailure { t ->
            TunnelDebug.error("обновление экрана: " + SafeMode.describe(t))
            runCatching { banner(getString(R.string.banner_ui_error, SafeMode.describe(t)), error = true) }
        }
    }

    // ------------------------------------------------------------- заполнение UI

    private fun fillFromPrefs() {
        binding.editHosts.setText(prefs.hostsText)
        binding.editPorts.setText(prefs.portsText)
        binding.editCount.setText(prefs.endpointCount.toString())
        binding.editKeepalive.setText(prefs.keepalive.toString())
        binding.editMtu.setText(prefs.mtu.toString())
        // «Мусорные» параметры AWG (beta4-10.4): поля без id — только теги, см. activity_main.xml.
        binding.root.findViewWithTag<android.widget.EditText>("editJunkJc")?.setText(prefs.junkJc.toString())
        binding.root.findViewWithTag<android.widget.EditText>("editJunkJmin")?.setText(prefs.junkJmin.toString())
        binding.root.findViewWithTag<android.widget.EditText>("editJunkJmax")?.setText(prefs.junkJmax.toString())
        binding.switchIpv6.isChecked = prefs.enableIpv6
        binding.switchScanIpv6Endpoints.isChecked = prefs.scanIpv6Endpoints
        binding.switchStatusIcon.isChecked = prefs.showStatusIcon
        binding.switchResources.isChecked = prefs.checkResources
        binding.switchTunnelVerify.isChecked = prefs.verifyInTunnel
        binding.switchTunnelVerify.isEnabled = tunnel.supported
        binding.editAvailCustom.setText(prefs.availCustom)
        binding.editListBaseUrl.setText(prefs.allowListsBaseUrl)
        binding.editListOverrides.setText(prefs.allowListsOverrides)
        fillDnsSpinner()
        fillFeatureSwitches()
        binding.btnSchedule.setText(if (prefs.scheduleOn) R.string.btn_schedule_off else R.string.btn_schedule)
        binding.spinnerSchedule.adapter = ArrayAdapter(
            this, android.R.layout.simple_spinner_dropdown_item, Schedule.PERIODS.map { periodLabel(it) }
        )
        binding.spinnerSchedule.setSelection(Schedule.PERIODS.indexOf(prefs.scheduleHours).coerceAtLeast(0))
        binding.btnTunnel.isEnabled = tunnel.supported
        if (!tunnel.supported) binding.btnTunnel.setText(R.string.tunnel_unavailable)

        suppressPoolListener = true
        binding.poolGroup.check(poolButtonId(prefs.poolMode))
        suppressPoolListener = false
        binding.checkAutoApply.isEnabled = tunnel.supported
        binding.checkAutoApply.isChecked = prefs.autoApply && tunnel.supported
        binding.checkAutoApply.text = getString(
            if (tunnel.supported) R.string.check_auto_apply else R.string.check_auto_apply_off
        )
        suppressExportListener = true
        binding.exportGroup.check(exportButtonId(prefs.confTarget))
        binding.root.findViewWithTag<com.google.android.material.checkbox.MaterialCheckBox>("checkExportAllowedIps")?.isChecked = prefs.exportAllowedIps
        binding.spinnerRoutes.adapter = ArrayAdapter(
            this, android.R.layout.simple_spinner_dropdown_item, routeLabels()
        )
        binding.spinnerRoutes.setSelection(routeSpinnerPosition(prefs.routesMode))
        binding.switchSecondExit.isChecked = prefs.secondExitOn
        // До профилей был один secondConf. Переносим его в соответствующий слот, не теряя Proton,
        // и восстанавливаем выбранный слот при следующем запуске.
        val activeSecondConf = prefs.secondConf
        if (activeSecondConf.isNotBlank()) {
            if (ProtonFree.isProton(activeSecondConf)) {
                if (prefs.secondProtonConf.isBlank()) prefs.secondProtonConf = activeSecondConf
                prefs.secondProfile = 1
            } else {
                if (prefs.secondOwnConf.isBlank()) prefs.secondOwnConf = activeSecondConf
                prefs.secondProfile = 0
            }
        } else {
            val savedProfile = if (prefs.secondProfile == 1) prefs.secondProtonConf else prefs.secondOwnConf
            if (savedProfile.isNotBlank()) prefs.secondConf = savedProfile
        }
        if (prefs.primaryProton) {
            val proton = prefs.secondProtonConf
            if (ProtonFree.isProton(proton) && runCatching { WgConf.toWarpConfig("Proton", proton) != null }.getOrDefault(false)) {
                prefs.secondProfile = 1
                prefs.secondConf = proton
                prefs.secondExitOn = true
                binding.switchSecondExit.isChecked = true
            } else {
                prefs.primaryProton = false
            }
        }
        binding.editSecondConf.setText(prefs.secondConf)
        binding.editSecondDomains.setText(prefs.secondDomains)
        refreshSecondProfileChoices()
        refreshPrimaryExitControls()
        updateSecondState()
        suppressExportListener = false
        binding.editServer.setText(prefs.pinnedEndpoint)
        // Прежний ручной список CIDR (режим «вручную») становится «моими сайтами» (с 1.10.31).
        prefs.migrateManualRoutes()
        // Маршруты по спискам, собранные прежней версией, актуальными больше не помечаем (с 1.10.33):
        // подпись включает версию правил сборки, и при следующем «Сохранить и применить» они
        // соберутся заново. До 1.10.33 здесь помечали — и сети Google для видео YouTube из 1.10.31
        // до телефона не дошли (журнал 23.11: те же 683 маршрута с 1.10.30 до 1.10.32).
        binding.editTunnelSites.setText(prefs.tunnelSites)
        binding.switchSecondViaWarp.isChecked = prefs.secondViaWarp
        // Режим приложений — кнопка с меню (с 1.10.52.10): слушатель в setupApps().
        showAppsModeButton()
        binding.checkListChecks.isChecked = prefs.checkByLists
        binding.textTargetNote.text = prefs.confTargetEnum().note
        updatePoolSummary(persist = false)
        binding.textNetwork.text = CleanNetwork.statusLine(this)
    }

    /** Собрать значения с экрана и сохранить — все настройки живут в Prefs, чтобы их видел WorkManager. */
    private fun persistUi() {
        prefs.hostsText = binding.editHosts.text?.toString()?.trim().orEmpty()
        prefs.portsText = binding.editPorts.text?.toString()?.trim().orEmpty()
        binding.editCount.text?.toString()?.toIntOrNull()?.let { prefs.endpointCount = it }
        binding.editKeepalive.text?.toString()?.toIntOrNull()?.let { prefs.keepalive = it }
        binding.editMtu.text?.toString()?.toIntOrNull()?.let { prefs.mtu = it }
        // Пустое поле не трогаем: иначе стёртая цифра обнулила бы Jc и выключила мусорные пакеты.
        binding.root.findViewWithTag<android.widget.EditText>("editJunkJc")?.text?.toString()?.toIntOrNull()
            ?.let { prefs.junkJc = it }
        binding.root.findViewWithTag<android.widget.EditText>("editJunkJmin")?.text?.toString()?.toIntOrNull()
            ?.let { prefs.junkJmin = it }
        binding.root.findViewWithTag<android.widget.EditText>("editJunkJmax")?.text?.toString()?.toIntOrNull()
            ?.let { prefs.junkJmax = it }
        prefs.enableIpv6 = binding.switchIpv6.isChecked
        prefs.scanIpv6Endpoints = binding.switchScanIpv6Endpoints.isChecked
        prefs.checkResources = binding.switchResources.isChecked
        prefs.verifyInTunnel = binding.switchTunnelVerify.isChecked
        prefs.availCustom = binding.editAvailCustom.text?.toString()?.trim().orEmpty()
        prefs.allowListsBaseUrl = binding.editListBaseUrl.text?.toString()?.trim().orEmpty()
        prefs.allowListsOverrides = binding.editListOverrides.text?.toString()?.trim().orEmpty()
        saveAvailServices()
        if (binding.dnsSpinner.selectedItemPosition >= 0) prefs.dnsIndex = binding.dnsSpinner.selectedItemPosition
        prefs.customDnsText = binding.editCustomDns.text?.toString()?.trim().orEmpty()
        prefs.poolMode = poolModeOf(binding.poolGroup.checkedButtonId)
        prefs.autoApply = binding.checkAutoApply.isChecked
        prefs.confTarget = confTargetOf(binding.exportGroup.checkedButtonId)
        prefs.exportAllowedIps = binding.root.findViewWithTag<com.google.android.material.checkbox.MaterialCheckBox>("checkExportAllowedIps")?.isChecked ?: prefs.exportAllowedIps
        prefs.routesMode = routeModeForSpinner(binding.spinnerRoutes.selectedItemPosition)
        prefs.secondExitOn = binding.switchSecondExit.isChecked
        prefs.secondConf = binding.editSecondConf.text?.toString()?.trim().orEmpty()
        if (prefs.secondProfile == 1) {
            prefs.secondProtonConf = prefs.secondConf
        } else {
            prefs.secondOwnConf = prefs.secondConf
            if (prefs.secondConf.isNotBlank() && !ProtonFree.isProton(prefs.secondConf)) {
                runCatching { WgConf.toWarpConfig("Свой выход", prefs.secondConf) }.getOrNull()
                    ?.let { CustomExitConfigs.add(this, it.endpoint.render(), prefs.secondConf) }
            }
        }
        prefs.secondDomains = binding.editSecondDomains.text?.toString()?.trim().orEmpty()
        prefs.pinnedEndpoint = binding.editServer.text?.toString()?.trim().orEmpty()
        // Готовые маршруты (allowedIpsText, адреса своих сайтов) с экрана больше не читаются:
        // их пишут только сборки — «Обновить списки», «Найти адреса сайтов», «Сохранить и применить».
        prefs.tunnelSites = binding.editTunnelSites.text?.toString().orEmpty()
        prefs.secondViaWarp = binding.switchSecondViaWarp.isChecked
        prefs.checkByLists = binding.checkListChecks.isChecked
        // Списки здесь не переписываем (1.10.51-beta4-10.3): их пишут сами галочки списков и панель
        // «Туннели». Иначе «Сохранить» где-то ещё затирало выбор панели старым состоянием экрана —
        // снятые списки возвращались.
        if (listChecks.isNotEmpty()) syncListLinkedApps(updateUi = false)
        if (junkChecks.isNotEmpty()) {
            prefs.enabledJunk = junkChecks.filter { it.isChecked }.map { it.tag.toString() }.toSet()
        }
    }

    // ------------------------------------------------ DNS по имени и проверка ChatGPT

    /** Список DNS: имя и то, что сейчас пойдёт в конфиг (адреса по имени или запасные). */
    private fun fillDnsSpinner() {
        val customIndex = DnsBook.CUSTOM_INDEX
        val index = prefs.dnsIndex.coerceIn(0, customIndex)
        binding.dnsSpinner.adapter = ArrayAdapter(
            this, android.R.layout.simple_spinner_dropdown_item,
            Presets.DNS.indices.map { DnsBook.label(this, it) } + getString(R.string.dns_custom_choice)
        )
        binding.dnsSpinner.setSelection(index)
        if (binding.editCustomDns.text?.toString() != prefs.customDnsText) {
            binding.editCustomDns.setText(prefs.customDnsText)
        }
        updateCustomDnsVisibility()
        updateDnsNote()
    }

    private fun updateCustomDnsVisibility() {
        val custom = DnsBook.isCustom(binding.dnsSpinner.selectedItemPosition)
        binding.customDnsInput.visibility = if (custom) View.VISIBLE else View.GONE
        if (custom) validateCustomDns(binding.editCustomDns.text?.toString().orEmpty())
    }

    private fun validateCustomDns(text: String) {
        val addresses = DnsBook.parseCustom(text)
        val layout = binding.customDnsInput
        layout.error = when {
            text.isBlank() -> getString(R.string.dns_custom_empty)
            addresses.isEmpty() -> getString(R.string.dns_custom_invalid)
            else -> null
        }
    }

    /** Подпись под списком DNS: откуда адреса и что делать, если их нет. */
    private fun updateDnsNote() {
        runCatching {
            val index = prefs.dnsIndex
            val note = if (DnsBook.isCustom(index)) {
                val addresses = DnsBook.parseCustom(prefs.customDnsText)
                if (addresses.isEmpty()) getString(R.string.dns_custom_empty_note)
                else getString(R.string.dns_custom_note, addresses.joinToString(", "))
            } else {
                val preset = DnsBook.preset(index)
                when {
                preset.host.isBlank() -> ""
                DnsBook.usesFallback(this, index) -> getString(R.string.dns_fallback_note, preset.name)
                else -> {
                    val byName = DnsBook.resolved(this, preset.host)
                    if (byName.isEmpty()) "" else getString(R.string.dns_resolved_note, preset.name, preset.host, byName.joinToString(", "))
                }
                }
            }
            binding.textDnsNote.text = note
            binding.textDnsNote.visibility = if (note.isBlank()) View.GONE else View.VISIBLE
        }
    }

    /** Найти адреса DNS по имени в фоне и обновить список (раз в сутки или по выбору набора). */
    private fun refreshDnsByName(index: Int, force: Boolean) {
        if (DnsBook.isCustom(index) || DnsBook.preset(index).host.isBlank()) return
        if (!force && !DnsBook.needsRefresh(this, index)) return
        val app = applicationContext
        Thread({
            val found = runCatching { DnsBook.refresh(app, index) }.getOrDefault(emptyList())
            runOnUiThread {
                if (!::binding.isInitialized) return@runOnUiThread
                if (found.isNotEmpty()) {
                    TunnelDebug.stage("DNS «${DnsBook.preset(index).name}»: адреса по имени — ${found.joinToString(", ")}")
                }
                // Пересобираем подписи, не трогая выбор (слушатель сравнит с prefs и промолчит).
                runCatching { fillDnsSpinner() }
            }
        }, "warpscout-dns-name").apply { isDaemon = true }.start()
    }

    // ------------------------------------------------ переключатели новых функций

    private fun fillFeatureSwitches() {
        binding.switchFeatAutoStart.isChecked = prefs.featAutoStart
        binding.root.findViewWithTag<com.google.android.material.materialswitch.MaterialSwitch>("autoStartAfterManualStop")?.let {
            it.isChecked = prefs.featAutoStartAfterManualStop
            it.isEnabled = prefs.featAutoStart
        }
        binding.switchFeatLink.isChecked = prefs.featLinkReconnect
        binding.switchFeatProbe.isChecked = prefs.featProbeBeforeSwitch
        binding.switchFeatSpeed.isChecked = prefs.featSpeedAuto
        binding.switchFeatFreeze.isChecked = prefs.featFreezeReconnect
        binding.switchFeatDns.isChecked = prefs.featDnsInTunnel
        binding.switchFeatAbroad.isChecked = prefs.featAbroadSearch
        renderAppAuto()
    }

    /** Последние проверки доступности выходов; файл пишет VPN-сервис. */
    private fun appAutoStatus(): dev.warpscout.core.tunnel.AppAuto.Status? = runCatching {
        val f = File(filesDir, dev.warpscout.core.tunnel.AppAuto.STATUS_FILE)
        val decoded = if (f.exists()) dev.warpscout.core.tunnel.AppAuto.Status.decode(f.readText()) else null
        cachedAppAutoStatus = decoded
        decoded
    }.getOrNull()

    /** Перечитать файл статусов «Само» в фоне и обновить видимые подписи без диска на главном потоке. */
    private fun reloadAppAutoStatusAsync() {
        if (isDestroyed || uiIoExecutor.isShutdown) return
        if (!appAutoReloading.compareAndSet(false, true)) return
        try {
            uiIoExecutor.execute {
                try {
                    val loaded = appAutoStatus()
                    runOnUiThread {
                        if (uiReady() && !isDestroyed && (appExitStatusViews.isNotEmpty() || appRowExitStatusViews.isNotEmpty())) {
                            refreshAppExitStatusViews(loaded)
                        }
                    }
                } finally {
                    appAutoReloading.set(false)
                }
            }
        } catch (_: Throwable) {
            appAutoReloading.set(false)
        }
    }

    /** Обновить подпись статуса «Само» только у одной строки, не трогая вёрстку без изменений. */
    private fun applyAppExitStatusView(
        pkg: String,
        view: TextView,
        secondOn: Boolean,
        rules: Map<String, Int>,
        liveStatus: dev.warpscout.core.tunnel.AppAuto.Status?,
        tunnelState: TunnelStatus?,
        now: Long,
    ) {
        if (!secondOn || effectiveExitRule(pkg, rules) != AppExit.AUTO) {
            if (view.visibility != View.GONE) view.visibility = View.GONE
            return
        }
        val text: String
        val colorRes: Int
        val service = AppServices.serviceOf(pkg)?.title
        if (service == "Telegram") {
            val s = tunnelState
            val at = s?.tgMediaAt ?: 0L
            val recent = at > 0L && now - at in 0..(2 * TG_MEDIA_GAP_FOR_UI_MS)
            val route = if (s?.tgSecond == true) getString(R.string.app_auto_route_second) else getString(R.string.app_auto_route_warp)
            val result = if (!recent) {
                getString(R.string.app_auto_check_pending)
            } else when (s?.tgMedia) {
                dev.warpscout.core.net.TelegramMedia.OK -> getString(R.string.app_auto_status_working)
                dev.warpscout.core.net.TelegramMedia.SLOW -> getString(R.string.app_auto_status_slow)
                dev.warpscout.core.net.TelegramMedia.STALL,
                dev.warpscout.core.net.TelegramMedia.FAIL -> getString(R.string.app_auto_status_failed)
                else -> getString(R.string.app_auto_check_pending)
            }
            text = getString(R.string.app_auto_current, route, result)
            colorRes = when {
                !recent -> android.R.color.darker_gray
                s?.tgMedia == dev.warpscout.core.net.TelegramMedia.OK -> android.R.color.holo_green_dark
                s?.tgMedia == dev.warpscout.core.net.TelegramMedia.SLOW -> android.R.color.holo_orange_dark
                else -> android.R.color.holo_red_dark
            }
        } else {
            val row = liveStatus?.rows?.firstOrNull { it.service.equals(service, ignoreCase = true) }
            when {
                row == null -> {
                    text = if (service == null || !dev.warpscout.core.tunnel.AppAuto.covers(service)) {
                        getString(R.string.app_auto_status_default)
                    } else getString(R.string.app_auto_check_pending)
                    colorRes = android.R.color.darker_gray
                }
                row.warp.unknown || row.second.unknown -> {
                    text = getString(R.string.app_auto_check_pending)
                    colorRes = android.R.color.darker_gray
                }
                row.exit == AppExit.SECOND && row.second.ok -> {
                    text = getString(R.string.app_auto_current, getString(R.string.app_auto_route_second), getString(R.string.app_auto_status_working))
                    colorRes = android.R.color.holo_green_dark
                }
                row.warp.ok -> {
                    text = getString(R.string.app_auto_current, getString(R.string.app_auto_route_warp), getString(R.string.app_auto_status_working))
                    colorRes = android.R.color.holo_green_dark
                }
                !row.second.ok -> {
                    text = getString(R.string.app_auto_status_both_failed)
                    colorRes = android.R.color.holo_red_dark
                }
                else -> {
                    text = getString(R.string.app_auto_check_pending)
                    colorRes = android.R.color.darker_gray
                }
            }
        }
        val resolvedColor = ContextCompat.getColor(this, colorRes)
        if (view.text?.toString() != text) view.text = text
        if (view.currentTextColor != resolvedColor) view.setTextColor(resolvedColor)
        if (view.visibility != View.VISIBLE) view.visibility = View.VISIBLE
    }

    /** Показать выход, который сейчас отвечает, под кнопкой «Само» (из кэша, без диска). */
    private fun refreshAppExitStatusViews(status: dev.warpscout.core.tunnel.AppAuto.Status? = cachedAppAutoStatus) {
        if (appExitStatusViews.isEmpty() && appRowExitStatusViews.isEmpty()) return
        val secondOn = prefs.secondExitOn
        if (!secondOn) {
            appExitStatusViews.values.forEach { if (it.visibility != View.GONE) it.visibility = View.GONE }
            appRowExitStatusViews.values.forEach { if (it.visibility != View.GONE) it.visibility = View.GONE }
            return
        }
        val now = System.currentTimeMillis()
        val liveStatus = status?.takeIf { now - it.at in 0..(2 * dev.warpscout.core.tunnel.AppAuto.GAP_MS) }
        val tunnelState = runCatching { TunnelStatusBus.snapshot(this) }.getOrNull()
        val rules = prefs.appExits
        appExitStatusViews.forEach { (pkg, view) ->
            applyAppExitStatusView(pkg, view, true, rules, liveStatus, tunnelState, now)
        }
        appRowExitStatusViews.forEach { (pkg, view) ->
            applyAppExitStatusView(pkg, view, true, rules, liveStatus, tunnelState, now)
        }
    }

    /** Каденс проверки медиа в сервисе (TG_MEDIA_GAP_MS в WarpVpnService): «свежее» — в пределах двух интервалов. */
    private val TG_MEDIA_GAP_FOR_UI_MS = 2 * 60_000L

    /** Сколько строк причины прошлого падения писать в журнал при запуске (beta4-10.30). */
    private val CRASH_STACK_LINES = 20

    /** Автоматическая настройка Proton идёт прямо сейчас: её итог покажем отдельной плашкой. */
    private var protonAutoSetupInFlight = false

    /** Идёт настройка второго выхода: волны вокруг главной кнопки и строки под ней (beta4-10.38). */
    private var protonSetupOn = false

    /** Что сейчас делает Proton — строка под кнопкой, как шаг подбора. */
    private var protonSetupStage = ""

    /** Открытое окно «остановить подбор?» — по нему видно, подтверждение действительно на экране. */
    private var stopAskDialog: androidx.appcompat.app.AlertDialog? = null

    /** Страховка: ответа нет — возвращаем обычный вид, чтобы экран не остался «настраивающимся». */
    private var protonSetupTimeout: Runnable? = null

    /** Предки кнопки, у которых на время настройки отключали обрезку: облаку нужно выйти за рамку. */
    private val protonSetupClip = ArrayList<android.view.ViewGroup>()

    /** Текущая автонастройка Proton: нужна, чтобы «Отмена» действительно её останавливала. */
    private var protonAutoConnect: ProtonConnect? = null

    /** Переключатель «без ограничений» обновляем программно — не считаем это действием человека. */
    private var suppressBatteryFree = false


    /** Сводка автоматического failover; текущий выход для каждого приложения — под кнопкой «Само». */
    private fun renderAppAuto() {
        // Проверка должна быть привязана к конкретному приложению с «Само», а не отдельным
        // общим списком, который захламляет раздел второго выхода.
        binding.textAppAuto.visibility = View.GONE
        refreshAppExitStatusViews()
        if (prefs.secondExitOn) reloadAppAutoStatusAsync()
    }

    private fun appsByPointSection(report: dev.warpscout.core.model.TuningReport): String {
        if (!prefs.secondExitOn) return ""
        return runCatching { "\n" + dev.warpscout.core.tunnel.AppAuto.byPointText(report, appAutoStatus()) }.getOrDefault("")
    }

    // MASQUE убран из приложения (1.10.51-beta4-10.15): сеть режет TLS до Cloudflare по SNI
    // consumer-masque.cloudflareclient.com — журнал 06.12, 17:01: TCP встаёт за 78 мс, дальше тишина
    // на всех адресах. Закомментированный код MASQUE (MasqueH2Channel, MasqueDataPlane,
    // MasqueKeySource, MasqueAccountProvisioner) удалён из дерева в 1.10.52.9 вместе с зависимостью
    // OkHttp — он целиком остался в истории git (тег v1.10.52.8 и раньше).


    /**
     * Переключатели автоматики. Сервис читает их из своего снимка при каждом решении, поэтому
     * действуют сразу; «DNS через туннель» — при следующем подъёме (это маршруты туннеля).
     */
    private fun setupFeatureSwitches() {
        val priorityGroup = binding.root.findViewWithTag<android.widget.RadioGroup>("tunnelPriorityGroup")
            ?: error("tunnelPriorityGroup missing from expanded settings")
        priorityGroup.check(
            when (prefs.tunnelPriority) {
                TuningPriority.LEGACY -> binding.radioTunnelPriorityLegacy.id
                TuningPriority.SPEED -> binding.radioTunnelPrioritySpeed.id
                TuningPriority.AVAILABILITY -> binding.radioTunnelPriorityAvailability.id
                TuningPriority.ABROAD -> binding.radioTunnelPriorityAbroad.id
                TuningPriority.STABILITY -> binding.radioTunnelPriorityStability.id
            }
        )
        priorityGroup.setOnCheckedChangeListener { _, checkedId ->
            val selected = when (checkedId) {
                binding.radioTunnelPriorityLegacy.id -> TuningPriority.LEGACY
                binding.radioTunnelPriorityAvailability.id -> TuningPriority.AVAILABILITY
                binding.radioTunnelPriorityAbroad.id -> TuningPriority.ABROAD
                binding.radioTunnelPriorityStability.id -> TuningPriority.STABILITY
                else -> TuningPriority.SPEED
            }
            if (selected != prefs.tunnelPriority) {
                prefs.tunnelPriority = selected
                val label = when (selected) {
                    TuningPriority.LEGACY -> R.string.tunnel_priority_legacy
                    TuningPriority.SPEED -> R.string.tunnel_priority_speed
                    TuningPriority.AVAILABILITY -> R.string.tunnel_priority_availability
                    TuningPriority.ABROAD -> R.string.tunnel_priority_abroad
                    TuningPriority.STABILITY -> R.string.tunnel_priority_stability
                }
                TunnelDebug.stage("приоритет подбора: ${getString(label)}")
            }
        }
        fun bind(view: com.google.android.material.materialswitch.MaterialSwitch, name: String, get: () -> Boolean, set: (Boolean) -> Unit) {
            view.setOnCheckedChangeListener { _, isChecked ->
                if (isChecked == get()) return@setOnCheckedChangeListener
                set(isChecked)
                TunnelDebug.stage("настройка «$name»: ${if (isChecked) "включена" else "выключена"}")
            }
        }
        val autoStartAfterStop = binding.root.findViewWithTag<com.google.android.material.materialswitch.MaterialSwitch>("autoStartAfterManualStop")
            ?: error("autoStartAfterManualStop switch missing from expanded settings")
        bind(binding.switchFeatAutoStart, getString(R.string.feat_autostart), { prefs.featAutoStart }, {
            prefs.featAutoStart = it
            autoStartAfterStop.isEnabled = it
        })
        bind(autoStartAfterStop, getString(R.string.feat_autostart_after_manual_stop),
            { prefs.featAutoStartAfterManualStop }, { prefs.featAutoStartAfterManualStop = it })
        bind(binding.switchFeatLink, getString(R.string.feat_link), { prefs.featLinkReconnect }, { prefs.featLinkReconnect = it })
        bind(binding.switchFeatProbe, getString(R.string.feat_probe), { prefs.featProbeBeforeSwitch }, { prefs.featProbeBeforeSwitch = it })
        bind(binding.switchFeatSpeed, getString(R.string.feat_speed), { prefs.featSpeedAuto }, { prefs.featSpeedAuto = it })
        bind(binding.switchFeatFreeze, getString(R.string.feat_freeze), { prefs.featFreezeReconnect }, { prefs.featFreezeReconnect = it })
        bind(binding.switchFeatDns, getString(R.string.feat_dns), { prefs.featDnsInTunnel }, { prefs.featDnsInTunnel = it })
        bind(binding.switchFeatAbroad, getString(R.string.feat_abroad), { prefs.featAbroadSearch }, { prefs.featAbroadSearch = it })
        // «Без ограничений» (beta4-10.28): это не наша настройка, а системная — поэтому она не лежит
        // в prefs: состоянием спрашиваем систему, а по нажатию ведём человека на её экран. Без этого
        // разрешения телефон выгружает сервис туннеля в фоне, и к утру туннель «сам» выключен.
        bindBatteryFree()
    }

    /** Показать в переключателе настоящее состояние системы (после возврата из настроек тоже). */
    private fun bindBatteryFree() {
        val view = binding.root.findViewWithTag<com.google.android.material.materialswitch.MaterialSwitch>("switchBatteryFree")
            ?: return
        suppressBatteryFree = true
        view.isChecked = BatteryFree.ignored(this)
        suppressBatteryFree = false
        view.setOnCheckedChangeListener { _, isChecked ->
            if (suppressBatteryFree) return@setOnCheckedChangeListener
            TunnelDebug.stage("разрешение «без ограничений»: ${if (isChecked) "прошу" else "открываю настройки"}")
            if (isChecked) BatteryFree.request(this) else BatteryFree.openSettings(this)
            // Состояние подтвердит сама система: вернёмся из настроек — перечитаем.
            tunnelHandler.postDelayed({ if (uiReady()) bindBatteryFree() }, 1_200L)
        }
    }

    private fun buildJunkChecks() {
        binding.junkBox.removeAllViews()
        junkChecks.clear()
        val enabled = prefs.enabledJunk
        prefs.availableJunkProfiles.forEach { profile ->
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = android.view.Gravity.CENTER_VERTICAL
                layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
            }
            val box = MaterialCheckBox(this).apply {
                text = "${profile.name}   ·   ${profile.note}"
                tag = profile.name
                isChecked = profile.name in enabled
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            }
            val remove = com.google.android.material.button.MaterialButton(
                this, null, com.google.android.material.R.attr.materialButtonOutlinedStyle
            ).apply {
                text = "×"
                contentDescription = "Удалить шум ${profile.name} из списка"
                minWidth = dp(40f)
                setOnClickListener {
                    android.app.AlertDialog.Builder(this@MainActivity)
                        .setTitle("Удалить профиль шума?")
                        .setMessage("${profile.name} будет убран из списка и из следующих подборов. Его можно вернуть кнопкой «Вернуть стандартные».")
                        .setNegativeButton(android.R.string.cancel, null)
                        .setPositiveButton("Удалить") { _, _ ->
                            prefs.deleteNoise(profile.name)
                            buildJunkChecks()
                            markSettingsDirty("список шумов изменён")
                        }
                        .show()
                }
            }
            junkChecks += box
            row.addView(box)
            row.addView(remove)
            binding.junkBox.addView(row)
        }
        binding.junkBox.addView(com.google.android.material.button.MaterialButton(
            this, null, com.google.android.material.R.attr.materialButtonOutlinedStyle
        ).apply {
            text = "＋ Добавить свой шум (SNI)"
            setOnClickListener { addCustomNoiseDialog() }
        })
        binding.junkBox.addView(com.google.android.material.button.MaterialButton(
            this, null, com.google.android.material.R.attr.materialButtonOutlinedStyle
        ).apply {
            text = "Вернуть стандартные"
            setOnClickListener {
                prefs.restoreDefaultNoises()
                buildJunkChecks()
                markSettingsDirty("список шумов восстановлен")
            }
        })
    }

    private fun addCustomNoiseDialog() {
        val input = com.google.android.material.textfield.TextInputEditText(this).apply {
            hint = "например, example.com"
            inputType = android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_VARIATION_URI
            setSingleLine(true)
            setPadding(dp(18f), dp(12f), dp(18f), dp(8f))
        }
        android.app.AlertDialog.Builder(this)
            .setTitle("Свой QUIC-шум")
            .setMessage("Укажи домен для SNI. Приложение создаст QUIC-профиль с этим именем.")
            .setView(input)
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton("Добавить", null)
            .create().also { dialog ->
                dialog.setOnShowListener {
                    dialog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                        if (prefs.addCustomNoise(input.text?.toString().orEmpty())) {
                            buildJunkChecks()
                            markSettingsDirty("добавлен свой шум")
                            dialog.dismiss()
                        } else {
                            input.error = "Проверь домен или профиль уже есть в списке"
                        }
                    }
                }
                dialog.show()
            }
    }

    /** Отметки «Что проверять»: код сервиса → его галочка (см. buildResourceList). */
    private val availBoxes = ArrayList<Pair<String, MaterialCheckBox>>()

    /**
     * «Что проверять» (с 1.10.30): галочки сервисов из Presets.SERVICE_CHECKS вместо прежнего
     * списка-подсказки, который нельзя было менять. Сохраняются сразу при нажатии.
     */
    private fun buildResourceList() {
        binding.resourceBox.removeAllViews()
        availBoxes.clear()
        val chosen = prefs.availServices
        Presets.SERVICE_CHECKS.forEach { check ->
            val box = MaterialCheckBox(this).apply {
                text = getString(R.string.avail_service_line, check.name, check.hint)
                isChecked = check.id in chosen
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                )
            }
            box.setOnCheckedChangeListener { _, _ -> runCatching { saveAvailServices() } }
            availBoxes += check.id to box
            binding.resourceBox.addView(box)
        }
    }

    private fun saveAvailServices() {
        if (availBoxes.isEmpty()) return
        prefs.availServices = availBoxes.filter { it.second.isChecked }.map { it.first }.toSet()
    }

    private fun showKeys() {
        val raw = runCatching { KeyVault(this).accountStore().load() }.getOrNull()
        val account = raw?.let { KeySource.parseAccount(it, "кеш") }
        binding.textKeys.text = if (account == null) {
            getString(R.string.keys_source, getString(R.string.keys_none))
        } else {
            val kind = if (KeySource.looksLikeCurve25519(account.privateB64)) "Curve25519" else "EC (MASQUE)"
            getString(R.string.keys_source, getString(R.string.keys_cached, kind, account.peerPublicB64.take(10)))
        }
    }

    // ---------------------------------------------------------------- кнопки

    /**
     * Шесть вкладок вместо одной длинной страницы. Первая — «быстрый путь»: проверить,
     * сгенерировать, подключить — с настройками по умолчанию. Остальные нужны только когда
     * быстрый путь не сработал или нужен особый конфиг, поэтому ничего не удалено — всё разложено.
     *
     * С 1.10.49-beta5 — по задачам: «Главная» · «Подбор» · «Маршруты» (что идёт через туннель) ·
     * «Обход» (доступность, DPI, прокси Telegram, а с beta6 и второй выход) · «Настройки» (гармошкой) ·
     * «Журнал» (только смотреть: журнал, диагностика, отчёт). Человек спросил, почему настройки
     * лежат в «Журнале», — раньше их туда складывали по мере появления. С 1.10.49-beta6 (тоже по его
     * просьбе) второй выход со своими настройками переехал из «Маршрутов» в «Обход», а список
     * приложений в «Маршрутах» сворачивается.
     */
    private fun setupNav(initial: Int) {
        pages = listOf(
            binding.pageStart, binding.pageScan, binding.pageApps,
            binding.pageBypass, binding.pageConfig, binding.pageLog
        )
        navButtons().forEachIndexed { index, button ->
            button.setOnClickListener { showPage(index) }
        }
        // Первый показ — тем же вызовом, что и по нажатию: один путь — одно поведение.
        showPage(initial.coerceIn(0, pages.size - 1))
    }

    /** Шесть кнопок нижней панели в том же порядке, что и [pages]. */
    private fun navButtons(): List<com.google.android.material.button.MaterialButton> = listOf(
        binding.navStart, binding.navScan, binding.navApps, binding.navBypass, binding.navSettings, binding.navLog
    )

    /**
     * Пересоздание ради дизайна: пока строится экран, показ вкладки не сворачивает восстановленные
     * разделы. Флаг ставит buildUi (он вызывает showPage дважды: setupNav и applyDesign→navIcons),
     * снимает onResume — дальше смахивание/нажатие вкладки сворачивают разделы как обычно.
     */
    @Volatile
    private var suppressAccordionClose = false

    /**
     * Показать раздел.
     *
     * Внутри `runCatching`: переключение разделов — самое частое действие, и оно не должно уметь
     * ронять приложение. Если что-то пойдёт не так, человек останется на прежнем экране, а причина
     * попадёт в журнал — это несравнимо лучше системного «приложение закрыто из-за ошибки».
     */
    private fun showPage(index: Int) {
        runCatching {
            val safe = index.coerceIn(0, pages.size - 1)
            selectedTab = safe
            if (!suppressAccordionClose) when (safe) {
                TAB_SCAN -> {
                    checksAccordion?.closeAll()
                    endpointsAccordion?.closeAll()
                    scanModeAccordion?.closeAll()
                }
                TAB_ROUTES -> {
                    appsListFold?.closeAll()
                    listsAccordion?.closeAll()
                    sitesAccordion?.closeAll()
                    refreshEmbeddedTunnelingPanel()
                }
                TAB_BYPASS -> {
                    bypassGroups?.closeAll()
                    strategyAccordion?.closeAll()
                }
                TAB_CONFIG -> {
                    settingsGroups?.closeAll()
                    AboutGuide.collapseAll()
                }
            }
            pages.forEachIndexed { i, page ->
                page.visibility = if (i == safe) View.VISIBLE else View.GONE
            }
            navButtons().forEachIndexed { i, button ->
                val active = i == safe
                button.isSelected = active
                val color = when {
                    premium && active -> look.accent
                    premium -> look.onSurfaceVariant
                    active -> ContextCompat.getColor(this, R.color.colorPrimary)
                    else -> ContextCompat.getColor(this, R.color.colorOnSurfaceVariant)
                }
                button.setTextColor(color)
                if (premium) button.iconTint = android.content.res.ColorStateList.valueOf(color)
            }
            if (safe == TAB_ROUTES && appsListDirty && isLegacyAppsBoxVisible()) {
                rebuildAppsList()
            }
            // Открыли «Журнал» — сразу видно, что происходит сейчас. Раньше окно показывало
            // начало списка, и свежую строку приходилось искать листанием.
            if (safe == TAB_LOG) {
                logTail.forceEnd()
                diagTail.forceEnd()
                updateTunnelDiagnostics()
            }
            // Подбор мог пройти в фоне — список «Доступность» показываем свежим (с 1.10.49-beta5 он
            // на вкладке «Обход», раньше был в «Журнале»).
            if (safe == TAB_BYPASS) renderAvailability()
        }.onFailure { t ->
            TunnelDebug.error("не удалось открыть раздел $index: " + SafeMode.describe(t))
        }
    }

    /** Начало пальца при смахивании: по нему считаем, было ли движение боковым. */
    private var swipeFromX = 0f
    private var swipeFromY = 0f
    private var swipeTracking = false

    /**
     * Смахивание влево-вправо переключает разделы — привычный жест «пейджера».
     *
     * Смотрим события раньше всех: иначе вложенные окна (журнал, диагностика) съедали жест
     * целиком. Переключаем только явно боковое движение — вертикальная прокрутка списков и
     * протаскивание ползунков должны остаться собой. Ошибка в жесте не имеет права уронить
     * экран, поэтому обработка в `runCatching`.
     */
    override fun dispatchTouchEvent(ev: MotionEvent): Boolean {
        // До построения экрана (или на аварийном) переключать нечего — жест просто не наш. В
        // упрощённом виде вкладок на экране нет — и листать нечего.
        if (::pages.isInitialized && !simpleShown()) runCatching {
            when (ev.actionMasked) {
                MotionEvent.ACTION_DOWN -> {
                    swipeFromX = ev.x
                    swipeFromY = ev.y
                    swipeTracking = true
                }
                MotionEvent.ACTION_UP -> {
                    if (swipeTracking) {
                        swipeTracking = false
                        val dx = ev.x - swipeFromX
                        val dy = ev.y - swipeFromY
                        val threshold = 72f * resources.displayMetrics.density
                        if (abs(dx) > threshold && abs(dx) > abs(dy) * 2f) {
                            showPage(selectedTab + if (dx < 0f) 1 else -1)
                        }
                    }
                }
                MotionEvent.ACTION_CANCEL -> swipeTracking = false
            }
        }
        // Ошибка в обработчике нажатия раньше уходила наверх и убивала процесс: человек видел, что
        // приложение просто закрылось, а причина никуда не попадала (beta4-10.22). Теперь она
        // пишется в журнал, а экран остаётся на месте: сломанным может быть один обработчик.
        return try {
            super.dispatchTouchEvent(ev)
        } catch (t: Throwable) {
            noteHandlerFailure("касание", t)
            true
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putInt(STATE_TAB, selectedTab)
        // Начальные экраны (с 1.10.44-beta6) переживают поворот: страница, отметки, ожидание туннеля.
        welcome?.takeIf { it.isShowing }?.let { w ->
            outState.putInt(STATE_WELCOME_PAGE, w.currentPage)
            outState.putBoolean(STATE_WELCOME_MANUAL, welcomeManualSetupSelected)
            w.checkedNow()?.let { outState.putStringArrayList(STATE_WELCOME_CHECKED, it) }
        }
        if (secondSetupUntil != 0L) outState.putLong(STATE_SECOND_SETUP, secondSetupUntil)
        if (protonAutoSetupUntil != 0L) {
            outState.putLong(STATE_PROTON_AUTO_SETUP, protonAutoSetupUntil)
            outState.putBoolean(STATE_PROTON_AUTO_REQUESTED, protonAutoSetupRequested)
        }
        if (protonRenewAfterTunnel) outState.putBoolean(STATE_PROTON_RENEW_WAIT, true)
    }

    /** Открыть показанный конфиг в текстовом редакторе и сохранить его как ручной второй выход. */
    private fun editShownConfigAsOwnExit() {
        val initial = binding.textConfig.text?.toString()?.trim().orEmpty()
        if (initial.isBlank()) {
            toast(getString(R.string.quick_config_ready))
            quickGenerate()
            return
        }
        val input = android.widget.EditText(this).apply {
            setText(initial)
            setSelection(0)
            typeface = android.graphics.Typeface.MONOSPACE
            gravity = android.view.Gravity.TOP or android.view.Gravity.START
            inputType = android.text.InputType.TYPE_CLASS_TEXT or
                android.text.InputType.TYPE_TEXT_FLAG_MULTI_LINE or
                android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            minLines = 12
            maxLines = 22
            isVerticalScrollBarEnabled = true
            setPadding(dp(16f), dp(12f), dp(16f), dp(12f))
        }
        val dialog = com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
            .setTitle(R.string.config_edit_title)
            .setView(input)
            .setPositiveButton(R.string.config_edit_save_own, null)
            .setNegativeButton(android.R.string.cancel, null)
            .create()
        dialog.setOnShowListener {
            dialog.getButton(androidx.appcompat.app.AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                val edited = input.text?.toString()?.replace("\r\n", "\n")?.trim().orEmpty()
                val parsed = runCatching { WgConf.toWarpConfig("Свой выход", edited) }.getOrNull()
                if (edited.isBlank() || parsed == null) {
                    input.error = getString(R.string.config_edit_invalid)
                    return@setOnClickListener
                }
                setConfigPreview(edited)
                prefs.primaryProton = false
                prefs.secondProfile = 0
                prefs.secondOwnConf = edited
                val endpoint = runCatching { WgConf.toWarpConfig("Свой выход", edited)?.endpoint?.render() }.getOrNull()
                CustomExitConfigs.add(this, endpoint ?: CustomExitConfigs.suggestedName(edited), edited)
                binding.editSecondConf.setText(edited)
                refreshSecondProfileChoices()
                if (!binding.switchSecondExit.isChecked) binding.switchSecondExit.isChecked = true
                updateSecondState()
                markSettingsDirty(getString(R.string.dirty_second_exit))
                dialog.dismiss()
                banner(getString(R.string.config_edit_saved))
            }
        }
        dialog.show()
    }

    /**
     * «Показать конфиг»: тот же конфиг, что уйдёт в файл, только на виду. С 1.10.49-beta5 кнопка
     * не на «Главной», а в «Настройки» → «Экспорт конфига», прямо над окном конфига.
     */
    private fun quickGenerate() {
        val cfg = exportConfig()
        if (cfg == null) {
            toast(getString(R.string.err_no_config))
            showSettingsGroup(GROUP_EXPORT)
            return
        }
        setConfigPreview(currentConfigText(cfg))
        binding.root.findViewWithTag<View>("configEditActions")?.visibility = View.VISIBLE
        // Кнопка — к верху экрана, конфиг сразу под ней и виден целиком, насколько влезает.
        showSettingsGroup(GROUP_EXPORT, binding.btnQuickConfig)
        toast(getString(R.string.quick_config_ready))
    }

    /** Выполнить явно выбранный пользователем безопасный сценарий из «Не работает?». */
    private fun handleTroubleshoot(action: AboutGuide.TroubleshootAction) {
        val needsWarpRoute = action in setOf(
            AboutGuide.TroubleshootAction.RESCAN_AND_CONNECT,
            AboutGuide.TroubleshootAction.CHECK_AVAILABILITY,
            AboutGuide.TroubleshootAction.RECONNECT_CURRENT,
            AboutGuide.TroubleshootAction.RESCAN_FOR_STABILITY,
        )
        if (prefs.primaryProton && needsWarpRoute) {
            openTroubleshootSecondExit()
            banner(getString(R.string.troubleshoot_primary_proton_guard))
            return
        }
        when (action) {
            AboutGuide.TroubleshootAction.RESCAN_AND_CONNECT -> {
                showPage(TAB_START)
                startScan(autoConnect = true, source = "справка «Не работает?»")
            }
            AboutGuide.TroubleshootAction.CHECK_AVAILABILITY -> {
                if (tunnel.supported && tunnel.isUp) {
                    showPage(TAB_BYPASS)
                    bypassGroups?.open(GROUP_BYPASS_AVAIL)
                    checkAvailabilityNow()
                } else {
                    showPage(TAB_START)
                    startScan(autoConnect = true, source = "справка «Не работает?»")
                }
            }
            AboutGuide.TroubleshootAction.RECONNECT_CURRENT -> {
                if (!tunnel.supported) {
                    banner(getString(R.string.tunnel_unavailable), error = true)
                    return
                }
                val cfg = currentConfig()
                if (cfg == null) {
                    showPage(TAB_START)
                    startScan(autoConnect = true, source = "справка «Не работает?»")
                    return
                }
                if (engine.running) {
                    banner(getString(R.string.scan_busy_scan))
                    return
                }
                if (!tunnel.ensurePermission(this)) {
                    pendingVpnPermissionAction = { handleTroubleshoot(action) }
                    banner(getString(R.string.vpn_permission_requesting))
                    return
                }
                connectWithFallback(cfg)
            }
            AboutGuide.TroubleshootAction.CHECK_DPI -> {
                showPage(TAB_BYPASS)
                bypassGroups?.open(GROUP_BYPASS_DPI)
                checkDpiNow()
            }
            AboutGuide.TroubleshootAction.RESCAN_FOR_STABILITY -> {
                binding.radioTunnelPriorityStability.isChecked = true
                showPage(TAB_START)
                startScan(autoConnect = true, source = "справка «Не работает?»")
            }
            AboutGuide.TroubleshootAction.OPEN_SECOND_EXIT -> openTroubleshootSecondExit()
        }
    }

    /**
     * Вопрос «не работает второй выход» (просьба 08.12): заново получаем бесплатный ключ Proton без
     * аккаунта — тем же путём, что при первом подключении, и с той же анимацией вокруг кнопки на
     * главном экране. Если туннель сейчас не поднят, сначала дождёмся его (ключ выдаётся только через
     * туннель), а затем всё равно получим новый ключ: прежний конфиг не переиспользуем.
     */
    private fun openTroubleshootSecondExit() {
        TunnelDebug.stage("вопрос «не работает второй выход»: заново получаю ключ Proton без аккаунта")
        prefs.protonAutoSetupCompleted = false
        prefs.protonAutoSetupDisabled = false
        prefs.protonAutoSetupAttemptAt = 0L
        protonAutoSetupRequested = true
        protonRenewAfterTunnel = true
        beginSecondSetup()
    }

    /** Разделы «Настроек» гармошкой (с 1.10.49-beta5); null — не собрались, всё раскрыто. */
    private var settingsGroups: SettingsAccordion? = null
    private var checksAccordion: SettingsAccordion? = null
    private var listsAccordion: SettingsAccordion? = null
    private var strategyAccordion: SettingsAccordion? = null
    private var endpointsAccordion: SettingsAccordion? = null
    private var scanModeAccordion: SettingsAccordion? = null
    private var sitesAccordion: SettingsAccordion? = null

    /** Раздел «Что идёт через туннель» (1.10.51-beta4-10.19) — сворачивается, как остальные. */
    private var tunnelPanelAccordion: SettingsAccordion? = null

    /**
     * «Настройки» гармошкой: при входе видны только заголовки. Не собралось — разделы остаются
     * раскрытыми (так они лежат в разметке): спрятать настройки хуже, чем показать их все сразу.
     */
    private fun setupSettingsGroups() {
        val accordion = SettingsAccordion(prefs) { open ->
            getString(if (open) R.string.group_expanded else R.string.group_collapsed)
        }
        runCatching {
            accordion.add(GROUP_CONN, binding.groupConnHead, binding.groupConnBody, binding.groupConnArrow)
            accordion.add(GROUP_EXPORT, binding.groupExportHead, binding.groupExportBody, binding.groupExportArrow)
            accordion.add(GROUP_BACKUP, binding.groupBackupHead, binding.groupBackupBody, binding.groupBackupArrow)
            accordion.add(GROUP_UPDATES, binding.groupUpdatesHead, binding.groupUpdatesBody, binding.groupUpdatesArrow)
            accordion.add(GROUP_THEME, binding.groupThemeHead, binding.groupThemeBody, binding.groupThemeArrow)
            accordion.add(GROUP_RESET, binding.groupResetHead, binding.groupResetBody, binding.groupResetArrow)
            val aboutHead = binding.root.findViewWithTag<View>("groupAboutHead")
            accordion.add(
                GROUP_ABOUT,
                aboutHead,
                binding.root.findViewWithTag("groupAboutBody"),
                binding.root.findViewWithTag("groupAboutArrow"),
            )
            aboutHead.setOnClickListener {
                if (!accordion.isOpen(GROUP_ABOUT)) AboutGuide.collapseAll()
                accordion.toggle(GROUP_ABOUT)
            }
            runCatching {
                AboutGuide.attach(
                    this,
                    prefs,
                    binding.root.findViewWithTag<LinearLayout>("aboutSections"),
                    ::handleTroubleshoot,
                )
            }.onFailure { t -> TunnelDebug.error("справка: не удалось построить разделы — " + SafeMode.describe(t)) }
            settingsGroups = accordion
        }.onFailure { t ->
            runCatching { accordion.showAll() }
            TunnelDebug.error("разделы настроек: " + SafeMode.describe(t))
        }
    }

    /**
     * «Память сетей» (с 1.10.52): какие сети приложение различает и что на них запомнило — рабочую
     * точку ([EndpointMemory]) и замерзающий шум ([NoiseMemory]). Сети можно переименовать
     * («Дом», «Работа» — имя Wi-Fi без доступа к местоположению недоступно, поэтому по умолчанию
     * показан ключ: шлюз или код оператора) и забыть по одной. Диалог перестраивается после каждого
     * действия, поэтому список всегда актуален.
     */
    private fun showNetworkMemoryDialog() {
        val density = resources.displayMetrics.density
        fun dp(v: Int) = (v * density).toInt()

        /** Ключ сети человеческим языком: имя, если человек его дал, иначе вид и уточнение. */
        fun displayName(key: String): String {
            val named = NetworkNames.nameFor(this, key)
            if (named.isNotEmpty()) return named
            val kind = NetIdentity.kindPart(key)
            val detail = key.substringAfter(NetIdentity.SEP, "")
            return if (detail.isEmpty()) {
                "$kind (${getString(R.string.netmem_any)})"
            } else {
                "$kind ${NetIdentity.SEP} $detail"
            }
        }

        val box = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val dialog = com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
            .setTitle(R.string.network_memory_title)
            .setView(android.widget.ScrollView(this).apply { addView(box) })
            .setPositiveButton(R.string.close_label, null)
            .create()

        fun textLine(text: String, small: Boolean = false, topPad: Int = 2): TextView =
            TextView(this).apply {
                this.text = text
                setPadding(dp(24), dp(topPad), dp(24), 0)
                setTextAppearance(
                    if (small) com.google.android.material.R.style.TextAppearance_Material3_BodySmall
                    else com.google.android.material.R.style.TextAppearance_Material3_BodyMedium
                )
            }

        fun rebuild() {
            box.removeAllViews()
            val endpoints = EndpointMemory.entries(this)
            val noiseNets = NoiseMemory.events(this).map { it.net }.toSet()
            val keys = (endpoints.keys + noiseNets).toMutableList()
            if (keys.isEmpty()) {
                box.addView(textLine(getString(R.string.network_memory_empty), topPad = 12))
                return
            }
            box.addView(textLine(getString(R.string.network_memory_intro), small = true, topPad = 8))
            val current = NetIdentity.currentKey(this)
            keys.sortWith(
                compareBy({ it != current }, { NetIdentity.kindPart(it) != NetIdentity.WIFI }, { it })
            )
            keys.forEachIndexed { index, key ->
                if (index > 0) {
                    box.addView(
                        com.google.android.material.divider.MaterialDivider(this).apply {
                            val m = LinearLayout.LayoutParams(
                                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
                            )
                            m.topMargin = dp(8)
                            m.bottomMargin = dp(4)
                            layoutParams = m
                        }
                    )
                }
                var title = displayName(key)
                if (key == current) title += " — " + getString(R.string.netmem_current)
                box.addView(textLine(title, topPad = 8))
                endpoints[key]?.let { ep ->
                    box.addView(textLine(getString(R.string.netmem_endpoint, ep), small = true))
                }
                val frozen = runCatching { NoiseMemory.frozen(this, key) }.getOrDefault(emptySet())
                if (frozen.isNotEmpty()) {
                    box.addView(textLine(getString(R.string.netmem_frozen, frozen.joinToString(", ")), small = true))
                }
                runCatching { NoiseMemory.preferred(this, key) }.getOrNull()?.let { pref ->
                    box.addView(textLine(getString(R.string.netmem_works, pref), small = true))
                }
                // Действия: переименовать (задать своё имя ключу) и забыть сеть целиком.
                val actions = LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    setPadding(dp(16), 0, dp(16), dp(4))
                }
                val rename = com.google.android.material.button.MaterialButton(
                    this, null, android.R.attr.borderlessButtonStyle
                ).apply { setText(R.string.netmem_rename) }
                val forget = com.google.android.material.button.MaterialButton(
                    this, null, android.R.attr.borderlessButtonStyle
                ).apply { setText(R.string.netmem_delete) }
                rename.setOnClickListener {
                    val input = android.widget.EditText(this).apply {
                        setText(NetworkNames.nameFor(this@MainActivity, key))
                        hint = getString(R.string.netmem_rename_hint)
                        setSingleLine()
                    }
                    val holder = android.widget.FrameLayout(this).apply {
                        setPadding(dp(20), dp(8), dp(20), 0)
                        addView(input)
                    }
                    com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
                        .setTitle(R.string.netmem_rename_title)
                        .setView(holder)
                        .setPositiveButton(R.string.btn_save_plain) { _, _ ->
                            NetworkNames.setName(this, key, input.text?.toString().orEmpty())
                            rebuild()
                        }
                        .setNegativeButton(android.R.string.cancel, null)
                        .show()
                }
                forget.setOnClickListener {
                    com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
                        .setMessage(getString(R.string.netmem_delete_confirm, displayName(key)))
                        .setPositiveButton(R.string.netmem_delete) { _, _ ->
                            EndpointMemory.forgetNet(this, key)
                            NoiseMemory.forgetNet(this, key)
                            NetworkNames.clear(this, key)
                            rebuild()
                        }
                        .setNegativeButton(android.R.string.cancel, null)
                        .show()
                }
                actions.addView(rename)
                actions.addView(forget)
                box.addView(actions)
            }
        }
        rebuild()
        dialog.show()
    }

    /**
     * Открыть «Настройки» на разделе [key]: раскрыть его и прокрутить так, чтобы [target] (иначе
     * заголовок раздела) встал к верху экрана. Прокручиваем после раскладки: только что раскрытый
     * раздел ещё не измерен, и до неё и место элемента, и длина страницы — прежние.
     */
    private fun showSettingsGroup(key: String, target: View? = null) {
        showPage(TAB_CONFIG)
        runCatching { settingsGroups?.open(key) }
        val view = target ?: settingsGroups?.head(key) ?: return
        val scroll = binding.pageConfig
        val go = Runnable {
            runCatching {
                var y = 0
                var v: View = view
                while (v !== scroll) {
                    y += v.top
                    v = v.parent as? View ?: return@runCatching
                }
                val margin = (8 * resources.displayMetrics.density).toInt()
                scroll.smoothScrollTo(0, (y - margin).coerceAtLeast(0))
            }
        }
        runCatching {
            scroll.viewTreeObserver.addOnGlobalLayoutListener(object : android.view.ViewTreeObserver.OnGlobalLayoutListener {
                override fun onGlobalLayout() {
                    runCatching { scroll.viewTreeObserver.removeOnGlobalLayoutListener(this) }
                    scroll.post(go)
                }
            })
            scroll.requestLayout()
        }.onFailure { scroll.post(go) }
    }

    /** Разделы «Обхода» гармошкой (с 1.10.49-beta8); null — не собрались, всё раскрыто. */
    private var bypassGroups: SettingsAccordion? = null

    /**
     * «Обход» гармошкой: доступность, DPI, Telegram и автоматика. Меню второго выхода живёт в «Маршрутах».
     * Не собралось — разделы остаются раскрытыми, как в разметке.
     */
    private fun setupBypassGroups() {
        val accordion = SettingsAccordion(prefs) { open ->
            getString(if (open) R.string.group_expanded else R.string.group_collapsed)
        }
        runCatching {
            accordion.add(GROUP_BYPASS_AVAIL, binding.bypassAvailHead, binding.bypassAvailBody, binding.bypassAvailArrow)
            accordion.add(GROUP_BYPASS_DPI, binding.bypassDpiHead, binding.bypassDpiBody, binding.bypassDpiArrow)
            accordion.add(GROUP_BYPASS_TG, binding.bypassTgHead, binding.bypassTgBody, binding.bypassTgArrow)
            accordion.add(GROUP_BYPASS_AUTO, binding.groupAutoHead, binding.groupAutoBody, binding.groupAutoArrow)
            bypassGroups = accordion
        }.onFailure { t ->
            runCatching { accordion.showAll() }
            TunnelDebug.error("разделы обхода: " + SafeMode.describe(t))
        }
    }

    /** Настраиваемые раскрывающиеся блоки на экранах подбора, маршрутов и обхода. */
    private fun setupRouteSections() {
        fun create(key: String, head: View, body: View, arrow: View): SettingsAccordion =
            SettingsAccordion(prefs) { open -> getString(if (open) R.string.group_expanded else R.string.group_collapsed) }
                .also { it.add(key, head, body, arrow) }
        runCatching {
            checksAccordion = create("checks_resources", binding.checksAccordionHead, binding.checksAccordionBody, binding.checksAccordionArrow)
            scanModeAccordion = create("scan_mode", requireNotNull(binding.root.findViewWithTag<View>("scanModeHead")), requireNotNull(binding.root.findViewWithTag<View>("scanModeBody")), requireNotNull(binding.root.findViewWithTag<View>("scanModeArrow")))
            listsAccordion = create("route_lists", binding.listsAccordionHead, binding.listsAccordionBody, binding.listsAccordionArrow)
            strategyAccordion = create("dpi_strategy", binding.dpiStrategyAccordionHead, binding.dpiStrategyAccordionBody, binding.dpiStrategyAccordionArrow)
            fun tagged(tag: String): View = requireNotNull(binding.root.findViewWithTag<View>(tag)) { "missing accordion view: $tag" }
            endpointsAccordion = create(
                "scan_endpoints", tagged("endpointsAccordionHead"), tagged("endpointsAccordionBody"), tagged("endpointsAccordionArrow")
            )
            sitesAccordion = create(
                "route_sites", tagged("sitesAccordionHead"), tagged("sitesAccordionBody"), tagged("sitesAccordionArrow")
            )
            // «Что идёт через туннель» — тот же механизм (1.10.51-beta4-10.19).
            tunnelPanelAccordion = create(
                GROUP_TUNNEL_PANEL, tagged("tunnelPanelHead"), tagged("tunnelPanelBody"), tagged("tunnelPanelArrow")
            )
        }.onFailure { t ->
            listOfNotNull(
                binding.checksAccordionBody, binding.root.findViewWithTag<View>("scanModeBody"), binding.listsAccordionBody, binding.dpiStrategyAccordionBody,
                binding.root.findViewWithTag<View>("endpointsAccordionBody"),
                binding.root.findViewWithTag<View>("sitesAccordionBody"),
                binding.root.findViewWithTag<View>("tunnelPanelBody"),
            ).forEach { it.visibility = View.VISIBLE }
            TunnelDebug.error("сворачиваемые настройки: " + SafeMode.describe(t))
        }
    }

    /** Свёрнутый список приложений в «Маршрутах» (с 1.10.49-beta6); null — не собрался, список раскрыт. */
    private var appsListFold: SettingsAccordion? = null

    /**
     * Список приложений в «Маршрутах»: виден заголовок с итогом — сколько отмечено и у скольких свой
     * выход; при каждом входе во вкладку список начинается свёрнутым. Не собралось — список остаётся
     * раскрытым, как в разметке: спрятать выбор приложений хуже, чем показать его.
     */
    private fun setupAppsListFold() {
        val fold = SettingsAccordion(prefs) { open ->
            getString(if (open) R.string.group_expanded else R.string.group_collapsed)
        }.apply {
            onToggle = { key, open -> if (key == GROUP_APPS_LIST && open && appsListDirty) rebuildAppsList() }
        }
        runCatching {
            binding.appsListBody.visibility = View.VISIBLE
            fold.add(GROUP_APPS_LIST, requireNotNull(binding.root.findViewWithTag<View>("routeAppsHead")), requireNotNull(binding.root.findViewWithTag<View>("routeAppsBody")), requireNotNull(binding.root.findViewWithTag<View>("routeAppsArrow")))
            fold.add(GROUP_ROUTES_SECOND_EXIT, binding.bypassSecondHead, binding.bypassSecondBody, binding.bypassSecondArrow)
            fold.add(GROUP_ROUTES_OPERA, operaUi.operaHead, operaUi.operaBody, operaUi.operaArrow)
            // Список приложений начинается свёрнутым, как и «Второй выход» (1.10.51-beta4-10.17):
            // раньше он держался раскрытым с прошлого захода, и вкладка открывалась сразу длинной.
            fold.close(GROUP_APPS_LIST)
            appsListFold = fold
        }.onFailure { t ->
            runCatching { fold.showAll() }
            TunnelDebug.error("список приложений: " + SafeMode.describe(t))
        }
    }

    /**
     * Подпись свёрнутого списка (с 1.10.49-beta6): «Отмечено: 16 · свой выход: 5». Свой выход считаем,
     * только когда кнопки выхода в строках есть ([exitsOn]) — как и строку «Выход по выбору».
     */
    private fun appsListSummary(exitsOn: Boolean): String {
        val selected = prefs.appsSelected.size
        val head = when (prefs.appsMode) {
            Prefs.APPS_ONLY ->
                if (selected == 0) getString(R.string.apps_list_only_none)
                else getString(R.string.apps_list_only, selected)

            Prefs.APPS_EXCEPT ->
                if (selected == 0) getString(R.string.apps_list_except_none)
                else getString(R.string.apps_list_except, selected)

            else -> getString(R.string.apps_list_all)
        }
        val exits = if (exitsOn) prefs.appExits.size else 0
        return if (exits > 0) head + " · " + getString(R.string.apps_list_exits, exits) else head
    }

    // ------------------------------------------------------ приложения в туннеле

    /**
     * Вкладка «Приложения»: то же разделение, что в Amnezia — пустить через туннель только
     * выбранные приложения или все, кроме выбранных. Правило применяется при следующем подключении:
     * `VpnService.Builder.addAllowedApplication/addDisallowedApplication` — это настройка туннеля,
     * а не что-то, что можно менять на лету.
     */
    /** Подписи режима приложений в порядке пунктов меню (все / только выбранные / все, кроме). */
    private fun appsModeLabels(): List<String> =
        listOf(R.string.apps_all, R.string.apps_only, R.string.apps_except).map { getString(it) }

    /** Кнопка режима приложений показывает текущий режим (с 1.10.52.10 — вместо Spinner). */
    private fun showAppsModeButton() {
        runCatching { binding.appsModeButton.text = appsModeLabels()[appsModePosition(prefs.appsMode)] }
    }

    /** Выбор режима приложений на странице «Приложения»: при необходимости — диалог про весь трафик. */
    private fun applyAppsModeChoice(selectedMode: Int) {
        if (selectedMode == prefs.appsMode) return
        fun applyMode(full: Boolean) {
            if (full) {
                prefs.featBrowserSites = false
                prefs.routesMode = 0
                prefs.tunnelSitesSwitchOn = false
                binding.switchBrowserSites.isChecked = false
                binding.spinnerRoutes.setSelection(routeSpinnerPosition(0), false)
            }
            prefs.appsMode = selectedMode
            showAppsModeButton()
            runCatching {
                val rules = prefs.appExitsActive().keys
                if (rules.isNotEmpty()) prefs.appsSelected = alignWithExits(prefs.appsMode, prefs.appsSelected, rules)
            }
            syncListLinkedApps(updateUi = false)
            rebuildAppsList()
            updateAppsState()
            markSettingsDirty(getString(R.string.dirty_apps_mode))
        }
        val ask = dev.warpscout.core.config.TunnelPanelRoutes.askAllApps(
            prefs.appsMode == Prefs.APPS_ALL, selectedMode == Prefs.APPS_ALL,
            prefs.routesMode == 2, prefs.tunnelSitesSwitchOn, prefs.featBrowserSites
        )
        if (ask) {
            android.app.AlertDialog.Builder(this)
                .setTitle(R.string.all_apps_full_title)
                .setMessage(R.string.all_apps_full_message)
                .setPositiveButton(R.string.all_apps_full_yes) { _, _ -> applyMode(true) }
                .setNegativeButton(R.string.all_apps_full_no) { _, _ -> applyMode(false) }
                .setOnCancelListener { applyMode(false) }
                .show()
        } else applyMode(false)
    }

    // Строгая изоляция исключённых приложений: view без id (по тегу — см. activity_main.xml),
    // поля, чтобы подпись состояния обновлялась из updateAppsState без повторного поиска.
    private var strictSwitch: com.google.android.material.materialswitch.MaterialSwitch? = null
    private var strictNote: android.widget.TextView? = null

    private fun setupApps() {
        refreshInstalledApps()
        // Режим приложений — явная кнопка с меню (с 1.10.52.10): строка Spinner с маленькой
        // стрелкой не выглядела нажимаемой. Логика выбора прежняя.
        binding.appsModeButton.setOnClickListener { anchor ->
            val labels = appsModeLabels()
            val popup = androidx.appcompat.widget.PopupMenu(this, anchor)
            labels.forEachIndexed { index, label -> popup.menu.add(0, index, index, label) }
            popup.menu.setGroupCheckable(0, true, true)
            popup.menu.getItem(appsModePosition(prefs.appsMode))?.isChecked = true
            popup.setOnMenuItemClickListener { item ->
                applyAppsModeChoice(appsModeForPosition(item.itemId))
                true
            }
            popup.show()
        }
        // Строгая изоляция исключённых приложений (StrictIsolation): отдельный переключатель,
        // по умолчанию выключен. Применяется при следующем подъёме туннеля — как и режимы выше.
        // View без id (по тегу): у activity_main.xml их и так 252 — ViewBinding упирается в
        // лимит параметров метода JVM, см. комментарий в макете.
        val switchStrictIsolation = binding.root.findViewWithTag<com.google.android.material.materialswitch.MaterialSwitch>("strictIsolationSwitch")
        val textStrictIsolationNote = binding.root.findViewWithTag<android.widget.TextView>("strictIsolationNote")
        if (switchStrictIsolation == null || textStrictIsolationNote == null) {
            TunnelDebug.stage("строгая изоляция исключённых приложений: переключатель не найден в макете (тег) — блок пропущен")
        } else {
            strictSwitch = switchStrictIsolation
            strictNote = textStrictIsolationNote
            switchStrictIsolation.isChecked = prefs.strictIsolation
            if (android.os.Build.VERSION.SDK_INT < 29) {
                switchStrictIsolation.isEnabled = false
            }
            switchStrictIsolation.setOnCheckedChangeListener { _, checked ->
                if (checked == prefs.strictIsolation) return@setOnCheckedChangeListener
                prefs.strictIsolation = checked
                TunnelDebug.stage(
                    "строгая изоляция исключённых приложений: " + if (checked) "включена" else "выключена"
                )
                markSettingsDirty(getString(R.string.dirty_apps_mode))
                updateStrictIsolationNote()
            }
            updateStrictIsolationNote()
        }
        binding.checkAppsSystem.setOnCheckedChangeListener { _, _ ->
            legacyAppSearchPending?.let { binding.editAppSearch.removeCallbacks(it) }
            legacyAppSearchPending = null
            rebuildAppsList()
        }
        binding.editAppSearch.doAfterTextChanged {
            legacyAppSearchPending?.let { binding.editAppSearch.removeCallbacks(it) }
            val task = Runnable {
                legacyAppSearchPending = null
                if (uiReady() && !isDestroyed) rebuildAppsList()
            }
            legacyAppSearchPending = task
            binding.editAppSearch.postDelayed(task, 180L)
        }
        // При открытой клавиатуре держим поле поиска у верхнего края прокручиваемой области,
        // чтобы под ним оставались строки приложений, а не скрытый клавиатурой список.
        binding.editAppSearch.setOnFocusChangeListener { _, hasFocus ->
            if (hasFocus) {
                binding.pageApps.postDelayed({ keepAppSearchAboveKeyboard() }, 250L)
                binding.pageApps.postDelayed({ keepAppSearchAboveKeyboard() }, 550L)
            }
        }
        binding.pageApps.viewTreeObserver.addOnGlobalLayoutListener {
            if (binding.editAppSearch.hasFocus()) {
                val visible = android.graphics.Rect()
                binding.root.getWindowVisibleDisplayFrame(visible)
                val keyboardOpen = binding.root.rootView.height - visible.bottom >
                    (160 * resources.displayMetrics.density).toInt()
                if (keyboardOpen) binding.pageApps.post { keepAppSearchAboveKeyboard() }
            }
        }
        rebuildAppsList()
        runCatching { setupTunnelTab() }.onFailure { t ->
            TunnelDebug.error("вкладка «Маршруты»: " + SafeMode.describe(t))
        }
    }

    /** Прокрутить вкладку так, чтобы поиск оказался сверху, а список — под ним. */
    private fun keepAppSearchAboveKeyboard() {
        if (!binding.editAppSearch.hasFocus() || binding.pageApps.visibility != View.VISIBLE) return
        val rect = android.graphics.Rect(0, 0, binding.tilAppSearch.width, binding.tilAppSearch.height)
        binding.pageApps.offsetDescendantRectToMyCoords(binding.tilAppSearch, rect)
        binding.pageApps.scrollTo(0, (binding.pageApps.scrollY + rect.top).coerceAtLeast(0))
    }

    // ------------------------------------------------ туннелирование: сайты и списки (с 1.10.31)

    /**
     * Вкладка «Туннелирование»: сверху выбор — приложения, сайты или списки. Это выбор того, что
     * настраиваем, а не режим: приложения и сайты действуют вместе. Режим маршрутов (все сайты /
     * кроме российских / из списков / мои) — выпадающий список над сайтами и списками.
     */
    private fun setupTunnelTab() {
        binding.tunnelKindGroup.addOnButtonCheckedListener { _, checkedId, isChecked ->
            if (!isChecked) return@addOnButtonCheckedListener
            showTunnelPanel(
                when (checkedId) {
                    R.id.btnKindSites -> KIND_SITES
                    R.id.btnKindLists -> KIND_LISTS
                    else -> KIND_APPS
                }
            )
        }
        // При режиме «сайты из списков» сразу показываем сами списки (включая дефолтный Russia All);
        // для остальных режимов открываем соответствующий редактор или приложения.
        val initialKind = when (prefs.routesMode) {
            2 -> KIND_LISTS
            3 -> KIND_SITES
            else -> KIND_APPS
        }
        binding.tunnelKindGroup.check(when (initialKind) {
            KIND_LISTS -> R.id.btnKindLists
            KIND_SITES -> R.id.btnKindSites
            else -> R.id.btnKindApps
        })
        showTunnelPanel(initialKind)
        binding.editTunnelSites.doAfterTextChanged { text ->
            val value = text?.toString().orEmpty()
            if (value == prefs.tunnelSites) return@doAfterTextChanged
            prefs.tunnelSites = value
            // Вписали сайты — значит, через туннель должны идти они; стёрли всё — снова все сайты. В
            // режиме браузера свои сайты и так в деле — режим не трогаем (с 1.10.43, browserHoldsRoutes).
            if (value.isNotBlank() && prefs.routesMode != 3 && !browserHoldsRoutes()) binding.spinnerRoutes.setSelection(routeSpinnerPosition(3))
            else if (value.isBlank() && prefs.routesMode == 3) binding.spinnerRoutes.setSelection(routeSpinnerPosition(0))
            updateSitesState()
            updateTunnelSummary()
            markSettingsDirtyLater(getString(R.string.dirty_sites))
        }
        binding.btnBuildSites.setOnClickListener { buildSites() }
        // «Браузер — только к нужным сайтам» (с 1.10.35). Маршруты задаются при подключении —
        // правка ставит переподключение в очередь, как и выбор приложений.
        binding.switchBrowserSites.isChecked = prefs.featBrowserSites
        binding.switchBrowserSites.setOnCheckedChangeListener { _, isChecked ->
            if (isChecked == prefs.featBrowserSites) return@setOnCheckedChangeListener
            prefs.featBrowserSites = isChecked
            updateTunnelSummary()
            markSettingsDirty(getString(R.string.browser_sites_switch))
        }
        updateSitesState()
        updateTunnelSummary()
    }

    private fun showTunnelPanel(@Suppress("UNUSED_PARAMETER") kind: Int) {
        // Все 4 раздела «Маршрутов» (Приложения, Мои сайты, Списки сайтов, Второй выход)
        // всегда видны одновременно как сворачиваемые секции с иконками и разделителями.
        binding.panelApps.visibility = View.VISIBLE
        binding.panelRoutes.visibility = View.VISIBLE
        binding.panelSites.visibility = View.VISIBLE
        binding.panelLists.visibility = View.VISIBLE
    }

    /** Сколько маршрутов в строке CIDR через запятую. */
    private fun routeCount(text: String): Int = text.split(',').count { it.isNotBlank() }

    /**
     * «Сейчас через туннель: …» и предупреждения о пустом выборе. Пустого туннеля не бывает: без
     * отмеченных приложений и без собранных адресов через туннель идёт всё, — об этом и говорим.
     */
    private fun updateTunnelSummary() {
        if (!uiReady()) return
        runCatching {
            val selected = prefs.appsSelected.size
            val apps = when (prefs.appsMode) {
                Prefs.APPS_ONLY -> if (selected == 0) getString(R.string.tunnel_sum_apps_all)
                else getString(R.string.tunnel_sum_apps_only, selected)
                Prefs.APPS_EXCEPT -> if (selected == 0) getString(R.string.tunnel_sum_apps_all)
                else getString(R.string.tunnel_sum_apps_except, selected)
                else -> getString(R.string.tunnel_sum_apps_all)
            }
            val sitesRoutes = routeCount(prefs.tunnelSitesCidrs)
            val listRoutes = routeCount(prefs.allowedIpsText)
            // Сколько маршрутов получит туннель: к собранным добавляются сети Google для видео
            // YouTube (с 1.10.33), а без IPv6 v6-маршруты не выпускаются.
            val liveRoutes = runCatching { routeCount(prefs.allowedIpsForTunnel()) }.getOrDefault(0)
            val browserWanted = runCatching { prefs.browserSitesWanted() }.getOrDefault(false)
            val browserActive = browserWanted && runCatching { prefs.browserSitesActive() }.getOrDefault(false)
            // «Второй выход» — приложение целиком (с 1.10.44-beta1): маршруты — весь трафик выбранных.
            val whole = runCatching { prefs.secondWholeActive() }.getOrDefault(false)
            val routes = when {
                whole -> getString(R.string.tunnel_sum_routes_whole)
                browserActive -> getString(R.string.tunnel_sum_routes_browser, liveRoutes)
                prefs.routesMode == 2 -> if (listRoutes == 0) getString(R.string.tunnel_sum_routes_all)
                else getString(R.string.tunnel_sum_routes_lists, if (liveRoutes > 0) liveRoutes else listRoutes)
                prefs.routesMode == 3 -> if (sitesRoutes == 0) getString(R.string.tunnel_sum_routes_all)
                else getString(R.string.tunnel_sum_routes_sites, if (liveRoutes > 0) liveRoutes else sitesRoutes)
                else -> getString(R.string.tunnel_sum_routes_all)
            }
            val text = buildString {
                append(getString(R.string.tunnel_sum, apps, routes))
                if (whole) {
                    append("\n").append(getString(R.string.tunnel_second_whole, prefs.secondWholeTitles()))
                }
                // «Браузер — только к нужным сайтам» перекрыт полным захватом ради второго/Opera-выхода:
                // routes становятся «весь трафик» (см. secondWholeActive/operaWholeActive), и браузер идёт
                // целиком, хотя на экране написано «только к нужным сайтам». Предупреждаем честно.
                val conflictTitles = runCatching { prefs.browserWholeConflictTitles() }.getOrDefault(null)
                if (conflictTitles != null) {
                    append("\n").append(getString(R.string.tunnel_browser_second_conflict, conflictTitles))
                }
                if (prefs.appsMode == Prefs.APPS_ONLY && selected == 0) {
                    append("\n").append(getString(R.string.tunnel_warn_apps_empty))
                }
                if (!whole && ((prefs.routesMode == 2 && listRoutes == 0) || (prefs.routesMode == 3 && sitesRoutes == 0))) {
                    append("\n").append(getString(R.string.tunnel_warn_routes_empty))
                }
                // Браузер выбран, а сети выбранных приложений ещё не собраны — пока браузер идёт целиком.
                if (browserWanted && !browserActive && !whole) {
                    append("\n").append(getString(R.string.tunnel_browser_pending))
                }
                // Сайты выбраны не все (с 1.10.35): известные сервисы идут целиком по своим сетям, а о
                // приложениях, чьих сетей мы не знаем, — предупреждаем: они идут только к выбранным
                // сайтам (так решил человек 23.11).
                val partial = !whole && (browserActive ||
                    ((prefs.routesMode == 2 && listRoutes > 0) || (prefs.routesMode == 3 && sitesRoutes > 0)))
                if (prefs.appsMode == Prefs.APPS_ONLY && selected > 0 && partial) {
                    val whole = dev.warpscout.core.lists.AppServices.titlesFor(prefs.appsSelected)
                    if (whole.isNotEmpty()) {
                        append("\n").append(getString(R.string.tunnel_apps_whole, whole.joinToString(", ")))
                    }
                    val unknown = runCatching { prefs.unknownSelectedApps() }.getOrDefault(emptyList())
                    if (unknown.isNotEmpty()) {
                        val names = unknown.take(6).joinToString(", ") { "«${labelOfPackage(it)}»" } +
                            if (unknown.size > 6) " и ещё ${unknown.size - 6}" else ""
                        append("\n").append(getString(R.string.tunnel_warn_unknown_apps, names))
                        if (browserActive || prefs.routesMode == 3) {
                            append(" ").append(getString(R.string.tunnel_warn_unknown_fix))
                        }
                    }
                }
                // Спутники (с 1.10.37): Gemini работает внутри приложения Google, и оно идёт через туннель
                // вместе с ним — иначе Gemini писал «Эта страна не поддерживается». Говорим, куда оно
                // идёт, и предупреждаем, если его нет на телефоне: без него Gemini не откроется.
                if (prefs.appsMode == Prefs.APPS_ONLY && selected > 0) {
                    dev.warpscout.core.lists.AppServices.companionsFor(prefs.appsSelected).forEach { j ->
                        val installed = runCatching {
                            @Suppress("DEPRECATION")
                            packageManager.getApplicationInfo(j.companion.pkg, 0)
                        }.isSuccess
                        val res = when {
                            !installed -> R.string.tunnel_apps_companion_missing
                            partial -> R.string.tunnel_apps_companion_sites
                            else -> R.string.tunnel_apps_companion
                        }
                        append("\n").append(getString(res, j.service, j.companion.title))
                    }
                }
                append(otherProfileNote())
            }
            binding.textTunnelSummary.text = text
        }
    }

    /** Что с моими сайтами: сколько вписано, сколько маршрутов собрано, не правили ли с тех пор. */
    private fun updateSitesState() {
        if (!uiReady()) return
        runCatching {
            val parsed = SiteList.parse(prefs.tunnelSites)
            val built = routeCount(prefs.tunnelSitesCidrs)
            val text = buildString {
                when {
                    parsed.isEmpty -> append(getString(R.string.sites_state_none))
                    prefs.tunnelSitesSig != prefs.tunnelSites.trim() || built == 0 ->
                        append(getString(R.string.sites_state_dirty))
                    else -> append(
                        getString(
                            R.string.sites_state_built, parsed.total, built,
                            agoText(prefs.tunnelSitesAt)
                        )
                    )
                }
                if (parsed.bad.isNotEmpty()) {
                    append("\n").append(getString(R.string.sites_bad, parsed.bad.take(5).joinToString(", ")))
                }
            }
            binding.textSitesState.text = text
        }
    }

    /** «Найти адреса сайтов»: домены → адреса через DoH, режим — «только мои сайты». */
    private fun buildSites() {
        persistUi()
        if (SiteList.parse(prefs.tunnelSites).isEmpty) {
            toast(getString(R.string.sites_state_none))
            return
        }
        binding.btnBuildSites.isEnabled = false
        binding.textSitesState.setText(R.string.sites_resolving)
        Thread {
            val result = runCatching { buildSitesSync() }
            runOnUiThread {
                if (!uiReady()) return@runOnUiThread
                binding.btnBuildSites.isEnabled = true
                result.onSuccess { n ->
                    if (n > 0) {
                        if (prefs.routesMode != 3 && !browserHoldsRoutes()) binding.spinnerRoutes.setSelection(routeSpinnerPosition(3))
                        toast(getString(R.string.sites_built, n))
                        markSettingsDirty(getString(R.string.dirty_sites))
                    } else {
                        toast(getString(R.string.sites_failed))
                    }
                }.onFailure { toast(it.message ?: it.javaClass.simpleName) }
                updateSitesState()
                updateTunnelSummary()
                refreshRoutesState()
            }
        }.apply { isDaemon = true; name = "warpscout-sites" }.start()
    }

    /** Мои сайты → маршруты (сеть: не из UI-потока). Возвращает число маршрутов. */
    private fun buildSitesSync(): Int {
        val text = prefs.tunnelSites
        val parsed = SiteList.parse(text)
        val resolved = if (parsed.hosts.isEmpty()) emptyMap() else AllowListPlanner.resolveAll(SiteList.withWww(parsed.hosts))
        val cidrs = SiteList.cidrs(parsed, resolved)
        if (cidrs.isNotEmpty()) {
            prefs.tunnelSitesCidrs = cidrs.joinToString(", ")
            prefs.tunnelSitesSig = text.trim()
            prefs.tunnelSitesAt = System.currentTimeMillis()
        }
        TunnelDebug.stage("мои сайты: ${parsed.total} → ${cidrs.size} маршрутов")
        return cidrs.size
    }

    /** Подпись отмеченных списков и правил сборки (см. Prefs.listsSignature). */
    private fun listsSignature(): String = prefs.listsSignature()

    /**
     * Сайты сейчас — это сайты браузера (с 1.10.43): «только выбранные», среди них браузер, включено
     * «Браузер — только к нужным сайтам», а режим сайтов — «все» или «всё, кроме российских сетей».
     * Тогда списки и «Мои сайты» задают, куда браузер идёт через туннель, и их правка не должна
     * переключать режим. Раньше галочка списка (и «Собрать маршруты») ставила «Только сайты из
     * списков», а правка своих сайтов — «Только мои сайты»: режим браузера выключался, и «Мои сайты»
     * (или списки) молча выпадали из маршрутов.
     */
    private fun browserHoldsRoutes(): Boolean = runCatching { prefs.browserSitesWanted() }.getOrDefault(false)

    /** Маршруты по спискам (сеть: не из UI-потока): недостающие списки скачиваются сами. */
    private fun buildListsSync(): String {
        val ids = (prefs.allowBlockIds + prefs.allowDirectIds).toList()
        val cache = lists.cached()
        val missing = ids.filter { cache[it] == null }
        if (missing.isNotEmpty()) lists.refresh(missing) { line -> runOnUiThread { sink().log(line) } }
        val r = lists.buildPlan(prefs) { line -> runOnUiThread { sink().log(line) } }
        val summary = lists.savePlan(prefs, r.plan)
        prefs.listsBuiltSig = listsSignature()
        return summary
    }

    /** Что собрать перед применением: свои сайты, маршруты по спискам, сети выбранных приложений. */
    private class RouteNeeds(val sites: Boolean, val lists: Boolean, val apps: Boolean) {
        val any: Boolean get() = sites || lists || apps
    }

    /**
     * Что не собрано или устарело. С 1.10.35 — и для «Браузер — только к нужным сайтам» (ему нужны
     * свои сайты и отмеченные списки), и сети выбранных приложений: при неполных маршрутах
     * Telegram, Instagram, YouTube идут через туннель целиком только с ними.
     */
    private fun routeNeeds(): RouteNeeds {
        // «Второй выход» — приложение целиком (с 1.10.44-beta1): маршруты — весь трафик выбранных
        // приложений, собирать адреса сайтов и сети приложений для них не нужно.
        if (runCatching { prefs.secondWholeActive() }.getOrDefault(false)) return RouteNeeds(false, false, false)
        val browser = runCatching { prefs.browserSitesWanted() }.getOrDefault(false)
        val sites = (prefs.routesMode == 3 || browser) && prefs.tunnelSites.isNotBlank() &&
            (prefs.tunnelSitesSig != prefs.tunnelSites.trim() || prefs.tunnelSitesCidrs.isBlank())
        // Ни одного отмеченного списка (в том числе осознанно пустой выбор) — собирать нечего.
        val anyLists = prefs.allowBlockIds.isNotEmpty() || prefs.allowDirectIds.isNotEmpty()
        val lists = anyLists && (prefs.routesMode == 2 || browser) &&
            (prefs.allowedIpsText.isBlank() || prefs.listsBuiltSig != listsSignature())
        val partial = browser || prefs.routesMode == 2 || prefs.routesMode == 3
        // Сети нужны выбранным приложениям («только выбранные») и, с 1.10.39, приложениям с выходом
        // «Второй выход» в любом режиме — appNetsReady() знает обоих.
        val apps = partial && !prefs.appNetsReady()
        return RouteNeeds(sites, lists, apps)
    }

    /**
     * Сети выбранных приложений → адреса (сеть: не из UI-потока, с 1.10.35): списки их сервисов
     * (AppServices) — подсети как есть, домены через DoH. false — не собрались: тогда маршруты
     * остаются прежними (браузер идёт целиком), а не без сетей Telegram и YouTube.
     */
    private fun buildAppNetsSync(): Boolean {
        val ids = prefs.appNetsLists()
        val sig = prefs.appNetsSignature()
        if (ids.isEmpty()) {
            prefs.appNetsText = ""
            prefs.appNetsSig = sig
            return true
        }
        val missing = ids.filter { lists.cached()[it] == null }
        if (missing.isNotEmpty()) lists.refresh(missing) { line -> runOnUiThread { sink().log(line) } }
        var cache = lists.cached()
        var absent = ids.filter { cache[it] == null }
        if (absent.isNotEmpty()) {
            // Вторая попытка сразу (beta4-10.44). Журнал Samsung, 07.12, 17:49:07: «не скачались
            // списки telegram, meta, youtube, twitter, discord, openai, claude, google-ai, tiktok» —
            // все разом за один проход, и маршруты упали в «весь трафик»: второй выход получил один
            // сайт, а Telegram пошёл через WARP. Списки лежат на raw.githubusercontent.com, и в
            // мобильной сети он то отвечает, то нет — один повторный проход заметно меняет исход.
            lists.refresh(absent) { line -> runOnUiThread { sink().log(line) } }
            cache = lists.cached()
            absent = ids.filter { cache[it] == null }
        }
        if (absent.isNotEmpty()) {
            TunnelDebug.stage(
                "сети выбранных приложений не собраны: не скачались списки ${absent.joinToString(", ")} " +
                    "(две попытки подряд — маршруты пока «весь трафик»)"
            )
            return false
        }
        val block = ids.mapNotNull { dev.warpscout.core.lists.AllowLists.byId[it] }
        val plan = AllowListPlanner.plan(
            block = block,
            direct = emptyList(),
            parsed = cache.mapValues { it.value.parsed },
            maxDomains = prefs.routeDomainBudget
        )
        if (plan.include.isEmpty()) return false
        // Адрес замера скорости — тоже в маршруты: при неполных маршрутах замер после подключения
        // шёл бы мимо туннеля и не мерился («не мерил — адрес замера не в маршрутах»), а по нему
        // ловится «заморозка» точки.
        val speed = runCatching { AllowListPlanner.dohResolve("speed.cloudflare.com") }.getOrDefault(emptyList())
            .mapNotNull { a ->
                when {
                    a.contains(':') -> "$a/128"
                    a.count { it == '.' } == 3 -> "$a/32"
                    else -> null
                }
            }
        prefs.appNetsText = (plan.include + speed).distinct().joinToString(", ")
        prefs.appNetsSig = sig
        prefs.appNetsAt = System.currentTimeMillis()
        TunnelDebug.stage(
            "сети выбранных приложений (" + dev.warpscout.core.lists.AppServices.titlesFor(prefs.appsForNets()).joinToString(", ") +
                "): ${plan.include.size} маршрутов"
        )
        return true
    }

    /** Идёт подготовка «Браузер — только к нужным сайтам» в фоне — второй раз не запускаем. */
    @Volatile
    private var browserPrepRunning = false

    /** Подготовка в фоне уже была в этом процессе (удалась или нет) — сама больше не запускается. */
    private var browserPrepTried = false

    /**
     * Браузер среди выбранных и «Браузер — только к нужным сайтам» включён, а нужное не собрано
     * (например, сразу после обновления до 1.10.35) — собираем сами, в фоне, один раз за процесс.
     * Маршруты меняются только при подключении: собранное поднимется со следующим подключением, а
     * сразу — по «Сохранить и применить» (так и говорим). Ради этого туннель сами не рвём.
     */
    private fun prepareBrowserSitesInBackground() {
        if (browserPrepRunning || browserPrepTried || preparingRoutes) return
        val wanted = runCatching { prefs.browserSitesWanted() }.getOrDefault(false)
        if (!wanted) return
        val needs = runCatching { routeNeeds() }.getOrNull() ?: return
        if (!needs.any) return
        browserPrepRunning = true
        browserPrepTried = true
        Thread {
            val ok = runCatching {
                if (needs.sites) buildSitesSync()
                if (needs.lists) buildListsSync()
                if (needs.apps) buildAppNetsSync() else true
            }.getOrDefault(false)
            runCatching { dev.warpscout.app.status.ServiceSettingsStore.syncFromPrefs(this) }
            runOnUiThread {
                browserPrepRunning = false
                if (!uiReady()) return@runOnUiThread
                runCatching {
                    updateTunnelSummary()
                    updateSimple()
                    if (ok && prefs.browserSitesActive()) {
                        TunnelDebug.stage("браузер — только к нужным сайтам: адреса собраны — с следующего подключения (сразу — «Сохранить и применить»)")
                        if (tunnel.supported && tunnel.isUp) banner(getString(R.string.browser_sites_ready))
                    } else if (!ok) {
                        TunnelDebug.stage("браузер — только к нужным сайтам: адреса не собрались — браузер пока идёт целиком")
                    }
                }
            }
        }.apply { isDaemon = true; name = "warpscout-browser-sites" }.start()
    }

    /** Идёт сборка перед «Сохранить и применить» — второй раз не запускаем. */
    private var preparingRoutes = false

    /**
     * «Сохранить и применить» (с 1.10.31): сначала собрать то, что не собрано или устарело, —
     * адреса своих сайтов, маршруты по спискам, адреса второго выхода, — потом применить. Помнить
     * про отдельные кнопки «Собрать» больше не нужно: одна кнопка делает всё.
     */
    private fun applyWithRoutes(why: String, upText: String? = null, downText: String? = null, afterApply: (() -> Unit)? = null) {
        runCatching { persistUi() }
        val needs = routeNeeds()
        val needSites = needs.sites
        val needLists = needs.lists
        val needApps = needs.apps
        val needSecond = SecondRoutes.needsBuild(prefs)
        if (!needSites && !needLists && !needApps && !needSecond) {
            saveAndApply(why, upText, downText)
            scheduleSecondCheck()
            afterApply?.invoke()
            return
        }
        if (preparingRoutes) {
            banner(getString(R.string.routes_preparing))
            return
        }
        preparingRoutes = true
        banner(getString(R.string.routes_preparing))
        Thread {
            val errors = mutableListOf<String>()
            if (needSites) {
                runCatching { buildSitesSync() }
                    .onSuccess { n -> if (n == 0) errors += getString(R.string.sites_failed) }
                    .onFailure { errors += (it.message ?: it.javaClass.simpleName) }
            }
            if (needLists) runCatching { buildListsSync() }.onFailure { errors += (it.message ?: it.javaClass.simpleName) }
            if (needApps) {
                runCatching { buildAppNetsSync() }
                    .onSuccess { ok -> if (!ok) errors += getString(R.string.app_nets_failed) }
                    .onFailure { errors += (it.message ?: it.javaClass.simpleName) }
            }
            if (needSecond) {
                runCatching {
                    val r = SecondRoutes.build(this, prefs) { line -> runOnUiThread { sink().log(line) } }
                    SecondRoutes.save(prefs, r)
                    TunnelDebug.stage("второй выход: ${r.note()}")
                    if (r.cidrs.isEmpty()) errors += "второй выход: " + r.note()
                }.onFailure { errors += (it.message ?: it.javaClass.simpleName) }
            }
            runOnUiThread {
                preparingRoutes = false
                if (!uiReady()) return@runOnUiThread
                runCatching {
                    // Не собралось — применяем как есть и говорим об этом той же плашкой: иначе
                    // «применяю…» сразу закрыла бы сообщение об ошибке.
                    val failed = if (errors.isEmpty()) null
                    else getString(R.string.routes_prepare_failed, errors.joinToString("; ").take(160))
                    if (failed != null) TunnelDebug.stage("сборка перед применением: " + errors.joinToString("; "))
                    saveAndApply(why, failed ?: upText, failed ?: downText)
                    updateSitesState()
                    updateTunnelSummary()
                    updateSecondState()
                    scheduleSecondCheck()
                    afterApply?.invoke()
                }.onFailure { t -> TunnelDebug.error("применение: " + SafeMode.describe(t)) }
            }
        }.apply { isDaemon = true; name = "warpscout-prepare" }.start()
    }

    private fun appsModeForPosition(position: Int): Int = when (position) {
        1 -> Prefs.APPS_ONLY
        2 -> Prefs.APPS_EXCEPT
        else -> Prefs.APPS_ALL
    }

    private fun appsModePosition(mode: Int): Int = when (mode) {
        Prefs.APPS_ONLY -> 1
        Prefs.APPS_EXCEPT -> 2
        else -> 0
    }

    /** Список только «запускаемых» приложений: библиотеки и сервисы без иконки пользователю не нужны. */
    /** Чтение списка приложений: дорогое (getApplicationLabel на каждое), поэтому зовём вне UI-потока. */
    private fun loadAppsSync(): List<AppEntry> = runCatching {
        val pm = packageManager
        pm.getInstalledApplications(0).mapNotNull { info ->
            if (info.packageName == packageName) return@mapNotNull null
            if (pm.getLaunchIntentForPackage(info.packageName) == null) return@mapNotNull null
            val system = (info.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0
            AppEntry(info.packageName, pm.getApplicationLabel(info).toString(), system)
        }.sortedBy { it.label.lowercase() }
    }.getOrDefault(emptyList())

    /**
     * Приложения могли установить, пока приложение открыто (или туннель уже поднят). Список
     * перечитывается при возврате в приложение — иначе только что установленное приложение просто
     * некуда отметить. Читаем в фоне: `getInstalledApplications` + подпись каждого приложения на
     * главном потоке — это заметные подтормаживания при каждом возврате в приложение.
     */
    private fun refreshInstalledApps() {
        val beforeKey = appEntries.map { it.pkg to it.label }.hashCode()
        val beforeSize = appEntries.size
        val app = applicationContext
        Thread {
            val loaded = loadAppsSync()
            val copies = DefaultApps.otherProfileCopies(this)
            val browsers = Browsers.among(app, loaded.map { it.pkg }).toSet()
            val loadedKey = loaded.map { it.pkg to it.label }.hashCode()
            runCatching { CustomExitConfigs.load(app) }
            runCatching { appAutoStatus() }
            runOnUiThread {
                if (!uiReady() || isDestroyed) return@runOnUiThread
                val changed = loaded.size != beforeSize || loadedKey != beforeKey
                appEntries = loaded
                otherProfileCopies = copies
                if (prefs.browserPackages != browsers) {
                    prefs.browserPackages = browsers
                }
                appsRefreshBatching = true
                appsRefreshPendingRebuild = false
                appsRefreshPendingState = false
                var pendingRebuild = false
                var pendingState = false
                try {
                    if (changed) {
                        rebuildAppsList()
                        updateAppsState()
                    }
                    val shown = runCatching { applyDefaultApps() }.onFailure { t ->
                        TunnelDebug.error("приложения по умолчанию: " + SafeMode.describe(t))
                    }.getOrNull()
                    runCatching { syncListLinkedApps() }.onFailure { t ->
                        TunnelDebug.error("приложения по спискам: " + SafeMode.describe(t))
                    }
                    // С 1.10.44 (в бете — с 1.10.44-beta4): TikTok, ChatGPT, Claude, Gemini, Grok — второй выход
                    // по умолчанию.
                    runCatching { applySecondDefaults(shown) }.onFailure { t ->
                        TunnelDebug.error("второй выход по умолчанию: " + SafeMode.describe(t))
                    }
                } finally {
                    appsRefreshBatching = false
                    pendingRebuild = appsRefreshPendingRebuild
                    pendingState = appsRefreshPendingState
                    appsRefreshPendingRebuild = false
                    appsRefreshPendingState = false
                }
                if (pendingRebuild) rebuildAppsList()
                if (pendingState) updateAppsState()
                if (changed) {
                    runCatching { sheetAppsRefresh?.invoke(loaded) }
                    if (embeddedAppsRefresh != null) {
                        embeddedPanelAppKey = loadedKey
                        runCatching { embeddedAppsRefresh?.invoke(loaded) }
                    }
                }
            }
        }.apply { isDaemon = true; name = "warpscout-apps" }.start()
    }

    /** Сервисы из набора по умолчанию, у которых есть копия в другом профиле Android. */
    private var otherProfileCopies: List<String> = emptyList()

    /** «⚠ Копия Telegram — в другом профиле…» с новой строки; пусто — копий нет. */
    private fun otherProfileNote(): String =
        if (otherProfileCopies.isEmpty()) ""
        else "\n" + getString(R.string.apps_other_profile, otherProfileCopies.joinToString(", "))

    /**
     * Набор по умолчанию (с 1.10.31): Telegram, Instagram, YouTube, Facebook, X и их дубликаты (см.
     * DefaultApps). Первый раз включаем «только выбранные», если человек сам ничего не выбирал;
     * дальше отмечаем новые приложения из набора: поставили Telegram X — он тоже в туннеле. Галочку,
     * снятую вручную, не возвращаем. Работающий туннель не переподключаем: список приложений
     * применится при следующем подключении. Возвращает текст показанной плашки (null — не показывали):
     * «второй выход по умолчанию» дописывает свою строку к ней, а не затирает.
     */
    private fun applyDefaultApps(): String? {
        if (!uiReady() || appEntries.isEmpty()) return null
        val serviceDefaults = DefaultApps.find(appEntries.map { Triple(it.pkg, it.label, it.system) }, packageName).keys
        // Браузеры включаются в режим приложений, но остаются «по адресам» (AUTO): им не ставим
        // per-app «Второй выход», который означал бы весь браузер целиком.
        val found = serviceDefaults + Browsers.among(this, appEntries.map { it.pkg }).toSet()
        val first = !prefs.appsDefaultsDone
        if (first) prefs.appsDefaultsDone = true
        // Человек уже сохранял панель «Туннели» сам — его выбор главнее набора (beta4-10.3).
        if (prefs.tunnelPanelChosen) {
            if (found.isNotEmpty()) prefs.defaultAppsSeen = prefs.defaultAppsSeen + found
            return null
        }
        // Каждое приложение набора учитываем один раз: новое — отметим, снятое руками — больше
        // никогда (1.10.51-beta4-10.2). Раньше на каждом возврате в приложение набор заново
        // отмечал всё, чего нет в списке, и снятая галочка браузера возвращалась.
        val seen = prefs.defaultAppsSeen
        val unseen = found - seen
        prefs.defaultAppsSeen = seen + found
        if (found.isEmpty()) return null
        var modeChanged = false
        if (first && prefs.appsMode == Prefs.APPS_ALL && prefs.appsSelected.isEmpty()) {
            prefs.appsMode = Prefs.APPS_ONLY
            modeChanged = true
        }
        if (prefs.appsMode != Prefs.APPS_ONLY) return null
        val add = (if (first) found else unseen) - prefs.appsSelected - prefs.appsUnticked
        if (add.isEmpty() && !modeChanged) return null
        prefs.appsSelected = prefs.appsSelected + add
        runCatching { ServiceSettingsStore.writeAsync(applicationContext, prefs.serviceSettings()) }
        val names = add.map { labelOfPackage(it) }.sortedBy { it.lowercase() }
        TunnelDebug.stage(
            "приложения по умолчанию: " + (if (modeChanged) "включено «только выбранные»; " else "") +
                "отмечены ${names.joinToString(", ")}"
        )
        suppressSettingsReconnect = true
        runCatching {
            binding.appsModeButton.text = appsModeLabels()[appsModePosition(prefs.appsMode)]
            rebuildAppsList()
            updateAppsState()
        }
        suppressSettingsReconnect = false
        updateSimple()
        if (names.isEmpty()) return null
        val text = getString(
            if (tunnel.supported && tunnel.isUp) R.string.apps_defaults_added_up else R.string.apps_defaults_added,
            names.joinToString(", ")
        )
        banner(text)
        return text
    }

    /** Плашка «второй выход по умолчанию» и когда её показали — см. [markSettingsDirty]. */
    private var secondDefaultsBanner: String? = null
    private var secondDefaultsBannerAt = 0L

    /**
     * С 1.10.44 (в бете — с 1.10.44-beta4): у TikTok, ChatGPT, Claude, Gemini и Grok выход по умолчанию — «Второй
     * выход», приложение целиком через свой сервер (человек попросил 24.11; правила — SecondDefaults).
     * Только когда выход приложений есть: второй выход включён, его конфиг читается, Android 10+ — без
     * второго выхода правило не действует, а отмеченные приложения шли бы через WARP с тем же
     * российским адресом. Каждое приложение — один раз: выбрал человек потом «Само» — так и останется.
     * Работающий туннель не переподключаем, как и с набором по умолчанию: правила и отметки — со
     * следующего подключения. [shown] — плашка, которую только что показал набор по умолчанию: её не
     * затираем, а дописываем.
     */
    private fun applySecondDefaults(shown: String?) {
        if (!uiReady() || appEntries.isEmpty()) return
        // Именно второй выход (не «выходы вообще»): с одними своими профилями «второй выход по
        // умолчанию» был бы инертным правилом-пустышкой.
        if (!runCatching { secondExitAvailable() }.getOrDefault(false) || Build.VERSION.SDK_INT < 29) return
        // После явного сохранения панели «Туннели» правила больше не расставляем сами (beta4-10.3).
        if (prefs.tunnelPanelChosen) return
        val seenBefore = prefs.secondDefaultsSeen
        val plan = SecondDefaults.plan(
            installed = appEntries.map { it.pkg },
            exits = prefs.appExits,
            appsMode = prefs.appsMode,
            selected = prefs.appsSelected,
            unticked = prefs.appsUnticked,
            seen = seenBefore,
        )
        if (plan.seen != seenBefore) prefs.secondDefaultsSeen = plan.seen
        val kept = plan.kept.map { pkg ->
            labelOfPackage(pkg) + " — " + when (plan.exits[pkg]) {
                AppExit.SECOND -> "уже второй выход"
                AppExit.OPERA -> "уже Opera VPN"
                AppExit.WARP -> "всегда WARP"
                else -> if (prefs.appsMode == Prefs.APPS_EXCEPT) "исключено из туннеля" else "снято с туннеля руками"
            }
        }.sortedBy { it.lowercase() }
        if (!plan.changed) {
            if (kept.isNotEmpty()) TunnelDebug.stage("второй выход по умолчанию: выбор человека не тронут — ${kept.joinToString(", ")}")
            return
        }
        prefs.appExits = plan.exits
        if (plan.selected != prefs.appsSelected) prefs.appsSelected = plan.selected
        runCatching { ServiceSettingsStore.writeAsync(applicationContext, prefs.serviceSettings()) }
        val names = plan.added.map { labelOfPackage(it) }.sortedBy { it.lowercase() }
        val ticked = plan.ticked.map { labelOfPackage(it) }.sortedBy { it.lowercase() }
        TunnelDebug.stage(
            "второй выход по умолчанию: ${names.joinToString(", ")} — целиком через второй выход" +
                (if (ticked.isNotEmpty()) "; отмечены в «только выбранные»: ${ticked.joinToString(", ")}" else "") +
                (if (kept.isNotEmpty()) "; выбор человека не тронут: ${kept.joinToString(", ")}" else "")
        )
        suppressSettingsReconnect = true
        runCatching {
            rebuildAppsList()
            updateAppsState()
        }
        suppressSettingsReconnect = false
        updateSimple()
        val text = getString(
            if (tunnel.supported && tunnel.isUp) R.string.second_defaults_added_up else R.string.second_defaults_added,
            names.joinToString(", ")
        )
        secondDefaultsBanner = text
        secondDefaultsBannerAt = System.currentTimeMillis()
        banner(if (shown.isNullOrEmpty()) text else "$shown\n$text")
    }

    /**
     * Галочку поставили или сняли руками: снятую больше не вернёт ни набор по умолчанию, ни второй
     * выход по умолчанию, ни привязка приложений к спискам (1.10.51-beta4-10.3).
     */
    private fun noteAppTick(pkg: String, checked: Boolean) {
        prefs.appsListAuto = prefs.appsListAuto - pkg
        prefs.appsUnticked = if (checked) prefs.appsUnticked - pkg else prefs.appsUnticked + pkg
    }

    /**
     * Очередь построения списка приложений: новый вызов [rebuildAppsList] отменяет недоделанную
     * порцию (10.44).
     */
    private var appsBuildToken = 0

    /**
     * Сколько строк списка строим за один кадр.
     *
     * Журнал Samsung, 07.12, 17:50:32–17:50:40: «главный поток занят 4884 → 6904 → 8905 → 10912 мс»
     * ровно на этом списке. Строк на телефоне около трёхсот, каждая — Material-строка с кнопкой и
     * иконкой; за один проход это 5–11 секунд замирания, за которые система закрывает приложение.
     * Теперь первые строки появляются сразу, остальные — по кадру, и экран остаётся живым.
     */
    private val appsRowsPerFrame = 24

    private fun isLegacyAppsBoxVisible(): Boolean =
        uiReady() && !simpleShown() && selectedTab == TAB_ROUTES &&
            binding.pageApps.visibility == View.VISIBLE &&
            (appsListFold?.isOpen(GROUP_APPS_LIST) ?: true)

    private fun rebuildAppsList() {
        if (appsRefreshBatching) {
            appsRefreshPendingRebuild = true
            return
        }
        if (!isLegacyAppsBoxVisible()) {
            ++appsBuildToken
            if (binding.appsBox.childCount > 0) binding.appsBox.removeAllViews()
            appChecks.clear()
            appExitButtons.clear()
            appExitStatusViews.clear()
            appsListDirty = true
            return
        }
        appsListDirty = false
        binding.appsBox.removeAllViews()
        appChecks.clear()
        appExitButtons.clear()
        appExitStatusViews.clear()
        val token = ++appsBuildToken
        val exitsOn = runCatching { appExitsAvailable() }.getOrDefault(false)
        appExitsShown = exitsOn
        binding.textAppExitHint.visibility = if (exitsOn) View.VISIBLE else View.GONE
        if (prefs.appsMode == Prefs.APPS_ALL && !exitsOn) return
        val query = binding.editAppSearch.text?.toString()?.trim()?.lowercase().orEmpty()
        val showSystem = binding.checkAppsSystem.isChecked
        val selected = prefs.appsSelected
        val exits = prefs.appExits
        val exitsCustom = if (exitsOn) prefs.appExitsCustom else emptyMap()
        val customNamesById = if (exitsOn && exitsCustom.isNotEmpty()) {
            (CustomExitConfigs.cached() ?: runCatching { CustomExitConfigs.load(this) }.getOrDefault(emptyList()))
                .associate { it.id to it.name }
        } else emptyMap()
        val appsListAuto = prefs.appsListAuto
        val browserSitesWanted = runCatching { prefs.browserSitesWanted() }.getOrDefault(false)
        val browserRules = if (browserSitesWanted) browserRulesLabel() else ""
        val addressLists = buildSet {
            val lists = dev.warpscout.core.lists.AllowLists
            if (prefs.routesMode == 2 || browserHoldsRoutes()) {
                addAll(prefs.allowBlockIds)
                if (lists.ALL_BLOCKED_ID in prefs.allowBlockIds) addAll(lists.ALL_BLOCKED_CHILDREN)
            }
            if (prefs.secondExitOn) addAll(lists.activeSecondSources(prefs.allowBlockIds, prefs.secondSources))
        }
        val matched = appEntries.filter { app ->
            val only = appsSheetFilterPkgs
            if (only != null && app.pkg !in only && app.label !in only) return@filter false
            (showSystem || !app.system) &&
                (query.isEmpty() || app.label.lowercase().contains(query) || app.pkg.contains(query))
        }
        fun addRow(app: AppEntry) {
            val title = if (app.system) getString(R.string.app_row_system, app.label) else app.label
            val linkedList = AppServices.serviceOf(app.pkg)?.lists?.firstOrNull { it in addressLists }
            val linkedTitle = linkedList?.let { dev.warpscout.core.lists.AllowLists.byId[it]?.title }
            val displayTitle = when {
                linkedTitle != null -> getString(R.string.app_row_list_policy, title, linkedTitle)
                app.pkg in appsListAuto -> getString(R.string.app_row_list_auto, title)
                browserSitesWanted && Browsers.isBrowser(this, app.pkg) ->
                    getString(R.string.app_row_browser_policy, title, browserRules)
                else -> title
            }
            val row = dev.warpscout.app.databinding.ItemAppRowBinding.inflate(layoutInflater, binding.appsBox, false)
            row.appLabel.text = displayTitle
            row.appPackage.text = app.pkg
            row.appCheck.visibility = if (prefs.appsMode == Prefs.APPS_ALL) View.GONE else View.VISIBLE
            row.appCheck.isClickable = prefs.appsMode != Prefs.APPS_ALL
            row.appCheck.isFocusable = false
            row.appCheck.isChecked = app.pkg in selected
            appChecks[app.pkg] = row.appCheck
            row.appExit.visibility = if (exitsOn) View.VISIBLE else View.GONE
            val rule = effectiveExitRule(app.pkg, exits)
            row.appExit.text = exitsCustom[app.pkg]?.let { id ->
                customNamesById[id] ?: getString(R.string.app_exit_custom_missing)
            } ?: exitLabel(rule)
            row.appExit.setOnClickListener { anchor ->
                showExitMenu(anchor, app.pkg, effectiveExitRule(app.pkg)) { picked, pickedUuid ->
                    pickExitAdvanced(app.pkg, picked, pickedUuid)
                }
            }
            if (exitsOn && row.appCheck.isChecked && prefs.appsMode != Prefs.APPS_ALL) {
                appExitStatusViews[app.pkg] = row.appAutoStatus
            } else {
                appExitStatusViews.remove(app.pkg)
                row.appAutoStatus.visibility = View.GONE
            }
            appExitButtons[app.pkg] = row.appExit
            row.appIcon.tag = app.pkg
            row.appIcon.setImageDrawable(AppIcons.cached(app.pkg))
            AppIcons.load(packageManager, app.pkg) { icon ->
                // Строка могла уже показывать другое приложение (список перестроили или
                // отфильтровали) — тогда поздняя иконка не должна её перекрашивать.
                if (row.appIcon.tag == app.pkg) row.appIcon.setImageDrawable(icon)
            }

            fun saveCheck(checked: Boolean) {
                noteAppTick(app.pkg, checked)
                val out = (prefs.appsMode == Prefs.APPS_ONLY && !checked) ||
                    (prefs.appsMode == Prefs.APPS_EXCEPT && checked)
                if (out && effectiveExitRule(app.pkg) != AppExit.AUTO) {
                    // Telegram — один сервис: снимаем правило у всех его клиентов, иначе оно вернётся
                    // на видимую строку через соседний пакет (журнал 06.12).
                    val drop = if (AppServices.serviceOf(app.pkg)?.title == "Telegram") telegramPackages() else listOf(app.pkg)
                    prefs.appExits = prefs.appExits - drop.toSet()
                    drop.forEach { p -> appExitButtons[p]?.text = exitLabelFor(p, AppExit.AUTO) }
                }
                saveAppsSelection()
                if (exitsOn && checked && prefs.appsMode != Prefs.APPS_ALL) {
                    appExitStatusViews[app.pkg] = row.appAutoStatus
                    refreshAppExitStatusViews()
                } else {
                    appExitStatusViews.remove(app.pkg)
                    row.appAutoStatus.visibility = View.GONE
                }
            }
            row.appCheck.setOnClickListener { saveCheck(row.appCheck.isChecked) }
            row.root.setOnClickListener {
                if (prefs.appsMode == Prefs.APPS_ALL) {
                    if (exitsOn) showExitMenu(row.appExit, app.pkg, effectiveExitRule(app.pkg)) { picked, pickedUuid ->
                        pickExitAdvanced(app.pkg, picked, pickedUuid)
                    }
                } else row.appCheck.performClick()
            }
            binding.appsBox.addView(row.root)
        }
        // Порциями по кадру: главный поток успевает отрисовать экран между порциями, а не стоит
        // 5–11 секунд над тремя сотнями строк (журнал Samsung, 07.12).
        var index = 0
        fun buildChunk() {
            if (token != appsBuildToken) return
            val end = minOf(index + appsRowsPerFrame, matched.size)
            while (index < end) addRow(matched[index++])
            if (index < matched.size) {
                binding.appsBox.postOnAnimation { buildChunk() }
                return
            }
            if (matched.isEmpty()) {
                binding.appsBox.addView(android.widget.TextView(this).apply {
                    text = getString(R.string.apps_none)
                    textSize = 12f
                })
            }
            updateAppsState()
        }
        buildChunk()
    }

    /** Отметки сохраняем поверх прежнего выбора: отфильтрованные строки не должны «слетать». */
    private fun saveAppsSelection() {
        val merged = prefs.appsSelected.toMutableSet()
        appChecks.forEach { (pkg, cb) -> if (cb.isChecked) merged.add(pkg) else merged.remove(pkg) }
        prefs.appsSelected = merged
        updateAppsState()
        // Список приложений в туннеле — часть конфигурации VpnService: применяется только при
        // установлении туннеля. Поэтому при поднятом туннеле ставим переподключение в очередь.
        markSettingsDirty(getString(R.string.dirty_apps_list))
    }

    private fun labelOfPackage(pkg: String): String =
        if (pkg == AppExit.ALL_PACKAGES) getString(R.string.app_exit_all_label)
        else appEntries.firstOrNull { it.pkg == pkg }?.label ?: pkg

    private fun summaryOf(pkgs: Set<String>): String {
        val names = pkgs.sortedBy { labelOfPackage(it) }
        val head = names.take(8).joinToString(", ") { labelOfPackage(it) }
        return if (names.size > 8) getString(R.string.apps_more_summary, head, names.size - 8) else head
    }

    /**
     * Подпись под переключателем строгой изоляции: положение переключателя — это НЕ проверка.
     * Показываем фактическое состояние текущей сессии (`TunnelStatus.STRICT_*`): работает /
     * не запущена / недоступна — иначе пользователь не узнает, что проверки в этой сессии нет.
     */
    private fun updateStrictIsolationNote() {
        val note = strictNote ?: return
        val sw = strictSwitch ?: return
        if (android.os.Build.VERSION.SDK_INT < 29) {
            note.text = getString(R.string.strict_isolation_unsupported)
            return
        }
        sw.isEnabled = true
        if (!prefs.strictIsolation) {
            note.text = getString(R.string.strict_isolation_note)
            return
        }
        val snap = runCatching { TunnelStatusBus.snapshot(this) }.getOrNull()
        val state = snap?.strictState ?: TunnelStatus.STRICT_OFF
        val up = tunnel.supported && tunnel.isUp
        note.text = when {
            state == TunnelStatus.STRICT_OK -> getString(R.string.strict_isolation_running)
            state == TunnelStatus.STRICT_UNAVAILABLE -> getString(R.string.strict_isolation_unavailable)
            state == TunnelStatus.STRICT_NOT_RUN -> getString(R.string.strict_isolation_not_running)
            // Переключатель включён, но проверять нечего — не пугаем «переподключите».
            prefs.appsMode == Prefs.APPS_ALL || prefs.appsSelected.isEmpty() ->
                getString(R.string.strict_isolation_no_exclusions)
            up -> getString(R.string.strict_isolation_reconnect)
            else -> getString(R.string.strict_isolation_pending)
        }
    }

    private fun updateAppsState() {
        if (appsRefreshBatching) {
            appsRefreshPendingState = true
            return
        }
        updateStrictIsolationNote()
        // Список нужен только там, где есть что выбирать. В режиме «все приложения» он
        // ничего не переключает, но занимает пол-экрана и выглядит как рабочая настройка —
        // поэтому прячем его целиком: поиск, «системные», сам список.
        // С 1.10.39 список нужен и в «Все приложения», когда есть второй выход: там выбирают выход.
        val exitsOn = runCatching { appExitsAvailable() }.getOrDefault(false)
        val needsList = prefs.appsMode != Prefs.APPS_ALL || exitsOn
        binding.textAppExitHint.visibility = if (exitsOn) View.VISIBLE else View.GONE
        // «Браузер — только к нужным сайтам» имеет смысл, только когда приложения выбраны (с 1.10.35).
        val onlyMode = if (prefs.appsMode == Prefs.APPS_ONLY) View.VISIBLE else View.GONE
        binding.switchBrowserSites.visibility = onlyMode
        binding.textBrowserSitesNote.visibility = onlyMode
        binding.tilAppSearch.visibility = if (needsList) View.VISIBLE else View.GONE
        binding.checkAppsSystem.visibility = if (needsList) View.VISIBLE else View.GONE
        binding.appsBox.visibility = if (needsList) View.VISIBLE else View.GONE
        binding.appsRowsScroll.visibility = if (needsList) View.VISIBLE else View.GONE
        runCatching { updateOperaState() }
        // Свёрнутый список (с 1.10.49-beta6): заголовок с итогом прячется вместе со списком. Ошибка в
        // подписи не должна мешать остальному — отметки и выходы важнее.
        runCatching {
            binding.appsListGroup.visibility = if (needsList) View.VISIBLE else View.GONE
            binding.textAppsListSummary.text = appsListSummary(exitsOn)
        }
        if (!needsList) {
            binding.appsBox.removeAllViews()
        } else if (binding.appsBox.childCount == 0) {
            rebuildAppsList()
        }
        val selected = prefs.appsSelected
        binding.textAppsState.text = when (prefs.appsMode) {
            Prefs.APPS_ONLY ->
                if (selected.isEmpty()) getString(R.string.apps_only_empty)
                else getString(R.string.apps_only_state, selected.size, summaryOf(selected))

            Prefs.APPS_EXCEPT ->
                if (selected.isEmpty()) getString(R.string.apps_except_empty)
                else getString(R.string.apps_except_state, selected.size, summaryOf(selected))

            else -> getString(R.string.apps_all_state)
        } + exitsStateLine(exitsOn) +
            if (prefs.appsMode == Prefs.APPS_ALL && (prefs.routesMode != 0 || prefs.featBrowserSites)) "\n" + getString(R.string.all_apps_partial) else ""
        updateTunnelSummary()
        refreshAppExitStatusViews()
    }

    /** « · свой выход: 2» на карточке «Туннелирование» упрощённого экрана (с 1.10.39). */
    private fun exitsCardNote(): String {
        val count = prefs.appExits.size
        if (count == 0 || !runCatching { appExitsAvailable() }.getOrDefault(false)) return ""
        return " · " + getString(R.string.simple_tun_exits, count)
    }

    /** Строка «Выход по выбору: Aurora Store — второй выход, Telegram — WARP» (с 1.10.39). */
    private fun exitsStateLine(exitsOn: Boolean): String {
        val rules = prefs.appExits
        if (!exitsOn || rules.isEmpty()) return ""
        return "\n" + getString(R.string.apps_exits_state, exitsSummary(rules))
    }

    // ------------------------------------------------ доступность (Журнал)

    /**
     * «Доступность» (с 1.10.30): два списка с подписями — через туннель (точка, время, при подборе
     * или по кнопке) и без VPN (база сравнения подбора). Раньше здесь был один список без подписи,
     * и итог без VPN читался как «через туннель открылось».
     */
    private fun renderAvailability() {
        if (!::binding.isInitialized) return
        runCatching { renderAvailabilityUnsafe() }.onFailure { t ->
            TunnelDebug.error("список доступности: " + SafeMode.describe(t))
        }
        runCatching { renderDpi() }.onFailure { t ->
            TunnelDebug.problem("итог проверки DPI: " + SafeMode.describe(t))
        }
    }

    /** Идёт «Проверить DPI» — второй раз не запускаем. */
    @Volatile
    private var dpiChecking = false

    @Volatile
    private var networkDiagnosticRunning = false

    /** «Стратегия обхода» и «Прокси для Telegram» (с 1.10.49-beta4) — в своих файлах. */
    private var dpiPanel: DpiStrategyPanel? = null
    private var tgPanel: TelegramProxyPanel? = null

    private fun dpiApplyToTunnel(): Boolean {
        if (!(tunnel.supported && (tunnel.isUp || tunnel.active))) return false
        runCatching { tunnel.reloadDpi() }
        return true
    }

    /**
     * «Проверить стратегию» (с 1.10.49-beta4): одна стратегия на YouTube, его видео, X и Discord —
     * открывает ли она их на этой сети. План сети не меняется.
     */
    private fun checkDpiStrategy(trick: dev.warpscout.core.dpi.DpiTrick) {
        if (dpiChecking) {
            banner(getString(R.string.dpi_running))
            return
        }
        if (engine.running || Availability.processBound(this)) {
            banner(getString(R.string.dpi_busy_scan))
            return
        }
        val ownUp = tunnel.supported && (tunnel.isUp || tunnel.active)
        val foreign = ForeignVpn.find(this, ownUp = ownUp)
        if (foreign != null) {
            TunnelDebug.stage("DPI: проверка стратегии не запущена — работает другой VPN ($foreign)")
            banner(getString(R.string.dpi_foreign_vpn, foreign), error = true)
            return
        }
        dpiChecking = true
        binding.btnDpiCheck.isEnabled = false
        dpiPanel?.showTesting(true)
        val app = applicationContext
        Thread({
            val result = runCatching {
                DpiCheck.runStrategy(app, ownUp, trick, progress = { line ->
                    runOnUiThread {
                        if (::binding.isInitialized && dpiChecking) dpiPanel?.showTesting(true, getString(R.string.dpi_progress, line))
                    }
                }, cancelled = { false })
            }
            runOnUiThread {
                dpiChecking = false
                if (!::binding.isInitialized || isFinishing || isDestroyed) return@runOnUiThread
                runCatching {
                    binding.btnDpiCheck.isEnabled = true
                    dpiPanel?.showTesting(false)
                    dpiPanel?.renderTest()
                    result.onSuccess { done ->
                        banner(getString(R.string.dpi_strategy_test_done, done.second.summary))
                    }.onFailure { t ->
                        if (t is DpiCheck.NoBypass) {
                            banner(getString(R.string.dpi_no_bypass), error = true)
                        } else {
                            TunnelDebug.problem("DPI: проверка стратегии не удалась: " + SafeMode.describe(t))
                            banner(getString(R.string.banner_ui_error, SafeMode.describe(t)), error = true)
                        }
                    }
                }
            }
        }, "warpscout-dpi-strategy").apply { isDaemon = true }.start()
    }

    // ------------------------------------------------ сравнение маршрутов (1.10.51-beta4-10)

    /**
     * Маршрут в «Сравнении маршрутов»: WARP, чистая сеть, второй выход или найденный на телефоне
     * VPN-сервис (с 1.10.51-beta4-10). Пакет нужен, чтобы открыть его приложение и дождаться
     * подключения — Android не даёт подключать чужой VPN за него.
     */
    private data class CompareLane(val key: String, val kind: String, val title: String, val pkg: String? = null)

    private val compareLanes = LinkedHashMap<String, MutableList<RouteSample>>()
    @Volatile private var compareCancelled = false
    @Volatile private var compareStatus: String = ""
    private var compareLastReport: String = ""
    private val compareLog = StringBuilder()
    private var compareConnectDialog: androidx.appcompat.app.AlertDialog? = null

    /** Кнопка «Сравнить маршруты»: запускает мастер или останавливает идущее сравнение. */
    private fun handleGuidedSpeedDiagnostic() {
        if (speedComparisonRunning) {
            compareCancelled = true
            compareStatus = getString(R.string.compare_stopping)
            banner(getString(R.string.compare_stopping))
            renderGuidedSpeedDiagnostic()
            return
        }
        if (networkDiagnosticRunning || engine.running || Availability.processBound(this) || availChecking || dpiChecking) {
            banner(getString(R.string.network_diag_busy), error = true)
            return
        }
        openCompareLanePicker()
    }

    /**
     * VPN-приложения на телефоне: те, у кого есть сервис с действием `android.net.VpnService`.
     * Android 11+ показывает такие приложения только при наличии `<queries>` в манифесте — он там
     * есть (это не разрешение «видеть все приложения»).
     */
    private fun vpnAppsOnDevice(): List<CompareLane> {
        val seen = LinkedHashSet<String>()
        val out = ArrayList<CompareLane>()
        val intent = android.content.Intent("android.net.VpnService")
        runCatching { packageManager.queryIntentServices(intent, 0) }.getOrDefault(emptyList()).forEach { info ->
            val pkg = runCatching { info.serviceInfo?.packageName }.getOrNull() ?: return@forEach
            if (pkg == packageName || !seen.add(pkg)) return@forEach
            val label = runCatching {
                packageManager.getApplicationLabel(packageManager.getApplicationInfo(pkg, 0)).toString()
            }.getOrDefault(pkg)
            out += CompareLane("app:$pkg", "external", label, pkg)
        }
        return out.sortedBy { it.title.lowercase(java.util.Locale.US) }
    }

    /** Какие маршруты вообще можно сравнить на этом телефоне. */
    private fun compareAvailableLanes(): List<CompareLane> {
        val out = ArrayList<CompareLane>()
        if (tunnel.supported) out += CompareLane("warp", "warp", getString(R.string.compare_lane_warp))
        out += CompareLane("direct", "direct", getString(R.string.compare_lane_direct))
        if (tunnel.supported && prefs.secondExitOn && prefs.secondConf.isNotBlank()) {
            out += CompareLane("second", "second", getString(R.string.compare_lane_second))
        }
        out += vpnAppsOnDevice()
        return out
    }

    private fun openCompareLanePicker() {
        if (speedComparisonRunning) return
        val lanes = compareAvailableLanes()
        if (lanes.isEmpty()) {
            banner(getString(R.string.compare_no_lanes), error = true)
            return
        }
        // Свой список галочек: в стандартном диалоге подпись `setMessage` перекрывает список
        // вариантов, и человек видел пустое окно без маршрутов (beta4-10.1).
        val density = resources.displayMetrics.density
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding((20 * density).toInt(), (4 * density).toInt(), (20 * density).toInt(), 0)
        }
        box.addView(TextView(this).apply {
            setText(R.string.compare_pick_hint)
            setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodySmall)
            setPadding(0, 0, 0, (6 * density).toInt())
        })
        // По умолчанию — WARP и чистая сеть; сторонние VPN отмечает человек.
        val boxes = ArrayList<MaterialCheckBox>()
        lanes.forEach { lane ->
            val check = MaterialCheckBox(this).apply {
                text = lane.title
                isChecked = lane.kind == "warp" || lane.kind == "direct"
            }
            boxes += check
            box.addView(check)
        }
        if (vpnAppsOnDevice().isEmpty()) {
            box.addView(TextView(this).apply {
                setText(R.string.compare_no_vpn_apps)
                setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodySmall)
                setPadding(0, (6 * density).toInt(), 0, 0)
            })
        }
        if (boxes.none { it.isChecked } && boxes.isNotEmpty()) boxes.first().isChecked = true
        val scroll = NestedScrollView(this).apply { addView(box) }
        com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
            .setTitle(R.string.compare_pick_title)
            .setView(scroll)
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(R.string.compare_next) { _, _ ->
                val picked = lanes.filterIndexed { index, _ -> boxes[index].isChecked }
                if (picked.isEmpty()) {
                    banner(getString(R.string.compare_nothing_picked), error = true)
                    return@setPositiveButton
                }
                askCompareProbes(picked)
            }
            .show()
    }

    private fun askCompareProbes(lanes: List<CompareLane>) {
        val names = arrayOf(
            getString(R.string.compare_probe_1), getString(R.string.compare_probe_2),
            getString(R.string.compare_probe_3), getString(R.string.compare_probe_4),
            getString(R.string.compare_probe_5),
        )
        var picked = 2
        com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
            .setTitle(R.string.compare_probes_title)
            .setSingleChoiceItems(names, picked) { _, which -> picked = which }
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(R.string.compare_start) { _, _ -> startRouteComparison(lanes, picked + 1) }
            .show()
    }

    private fun startRouteComparison(lanes: List<CompareLane>, probes: Int) {
        if (speedComparisonRunning) return
        speedComparisonRunning = true
        compareCancelled = false
        compareLanes.clear()
        lanes.forEach { compareLanes[it.key] = ArrayList() }
        compareLog.setLength(0)
        compareLastReport = ""
        compareStatus = getString(R.string.compare_started)
        speedCompareStore.edit()
            .putBoolean("active", true)
            .putLong("runningAt", System.currentTimeMillis())
            .putString("report", "")
            .apply()
        TunnelDebug.note(
            "Сравнение маршрутов: старт, проб на маршрут $probes; маршруты: " +
                lanes.joinToString(", ") { it.title }
        )
        renderGuidedSpeedDiagnostic()
        Thread({ runRouteComparison(lanes, probes) }, "warpscout-route-compare").apply { isDaemon = true }.start()
    }

    private fun setCompareProgress(text: String) {
        compareStatus = text
        runOnUiThread {
            if (::binding.isInitialized && !isFinishing && !isDestroyed) {
                binding.textGuidedSpeedDiagnostic.text = text
            }
        }
    }

    /** Ответ мастера сравнения: продолжить, пропустить маршрут или остановить сравнение. */
    private val compareStepStop = 0
    private val compareStepNext = 1
    private val compareStepSkip = 2

    /**
     * Мастер сравнения по шагам (1.10.51-beta4-10.3): маршруты идут строго по одному. Чужой VPN
     * Android не даёт включить за него, поэтому человека просят открыть приложение, включить VPN,
     * вернуться и нажать «Далее» — и только тогда замеряется этот VPN. После замера мастер зовёт
     * следующий маршрут, а в конце показывает итог и предлагает выгрузить.
     */
    private fun runRouteComparison(lanes: List<CompareLane>, probes: Int) {
        val startedAt = System.currentTimeMillis()
        try {
            lanes.forEachIndexed { index, lane ->
                if (compareCancelled) return@forEachIndexed
                val step = index + 1
                val external = lane.kind == "external"
                // Чужой VPN включает человек: ждём его «Далее» и только потом замеряем. Свои
                // маршруты (WARP, второй выход, чистая сеть) просят выключить сторонний VPN.
                if (external || foreignVpnUp()) {
                    setCompareProgress(getString(R.string.compare_step_wait, lane.title))
                    val title = getString(R.string.compare_step_title, step, lanes.size, lane.title)
                    val message = if (external) {
                        getString(R.string.compare_step_external, lane.title)
                    } else {
                        getString(R.string.compare_step_own)
                    }
                    val answer = askCompareStep(
                        title = title,
                        message = message,
                        openLabel = if (external && lane.pkg != null) getString(R.string.compare_open_app_named, lane.title) else null,
                        open = if (external && lane.pkg != null) {
                            { openPackage(lane.pkg) }
                        } else null,
                        check = {
                            if (external) {
                                // Свой туннель — не «включённый VPN»: пока он работает, чужой
                                // включить нельзя (Android держит один VPN), и замер ушёл бы не туда.
                                val foreignOn = anyVpnNetworkUp() && !runCatching { tunnel.isUp }.getOrDefault(false)
                                if (foreignOn) null else getString(R.string.compare_step_vpn_off)
                            } else {
                                if (!foreignVpnUp()) null else getString(R.string.compare_step_foreign_on)
                            }
                        },
                    )
                    when (answer) {
                        compareStepSkip -> {
                            compareLanes[lane.key]?.add(RouteSample(note = getString(R.string.compare_skipped)))
                            compareLog.append("• ${lane.title}: ${getString(R.string.compare_skipped)}\n")
                            TunnelDebug.note("Сравнение маршрутов: ${lane.title} — пропущено человеком")
                            return@forEachIndexed
                        }
                        compareStepStop -> {
                            compareCancelled = true
                            return@forEachIndexed
                        }
                    }
                }
                if (compareCancelled) return@forEachIndexed
                setCompareProgress(getString(R.string.compare_preparing, lane.title))
                val problem = prepareCompareLane(lane)
                if (compareCancelled) return@forEachIndexed
                if (problem != null) {
                    compareLanes[lane.key]?.add(RouteSample(note = problem))
                    compareLog.append("• ${lane.title}: $problem\n")
                    return@forEachIndexed
                }
                for (probe in 1..probes) {
                    if (compareCancelled) break
                    setCompareProgress(
                        getString(R.string.compare_progress, index + 1, lanes.size, lane.title, probe, probes)
                    )
                    val sample = measureCompareLane(lane)
                    compareLanes[lane.key]?.add(sample)
                    compareLog.append("• ${lane.title} · проба $probe: ${RouteRanking.sampleLine(sample)}\n")
                }
            }
        } catch (t: Throwable) {
            compareLog.append("• сравнение прервалось: ${SafeMode.describe(t)}\n")
            TunnelDebug.error("сравнение маршрутов: " + SafeMode.describe(t))
        } finally {
            runOnUiThread {
                speedComparisonRunning = false
                speedCompareStore.edit().putLong("runningAt", 0L).apply()
                showCompareResults(lanes, startedAt)
            }
        }
    }

    /** Работает ли сейчас чужой VPN (наш туннель при этом может быть и не поднят). */
    private fun foreignVpnUp(): Boolean = anyVpnNetworkUp() && !runCatching { tunnel.isUp }.getOrDefault(false)

    private fun openPackage(pkg: String?) {
        val intent = pkg?.let { runCatching { packageManager.getLaunchIntentForPackage(it) }.getOrNull() }
        if (intent != null) {
            runCatching { startActivity(intent) }.onFailure {
                banner(getString(R.string.compare_open_failed, SafeMode.describe(it)), error = true)
            }
        } else {
            openVpnSettings()
        }
    }

    /**
     * Шаг мастера: показать окно и дождаться ответа человека. «Далее» проверяет, что нужный VPN
     * действительно включён, «Открыть …» уводит в приложение VPN (окно остаётся ждать возврата),
     * «Пропустить» пропускает маршрут, назад — остановить сравнение.
     */
    private fun askCompareStep(
        title: String,
        message: String,
        openLabel: String?,
        open: (() -> Unit)?,
        check: (() -> String?)?,
    ): Int {
        val latch = java.util.concurrent.CountDownLatch(1)
        val answer = java.util.concurrent.atomic.AtomicInteger(compareStepStop)
        val decided = java.util.concurrent.atomic.AtomicBoolean(false)
        fun decide(value: Int) {
            if (decided.compareAndSet(false, true)) {
                answer.set(value)
                latch.countDown()
            }
        }
        runOnUiThread {
            if (isFinishing || isDestroyed || !::binding.isInitialized) {
                decide(compareStepStop)
                return@runOnUiThread
            }
            val builder = com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
                .setTitle(title)
                .setMessage(message)
                .setPositiveButton(R.string.compare_next, null)
                .setNegativeButton(R.string.compare_skip, null)
            if (openLabel != null && open != null) builder.setNeutralButton(openLabel, null)
            val dialog = builder.create()
            dialog.setOnShowListener {
                dialog.getButton(android.content.DialogInterface.BUTTON_POSITIVE).setOnClickListener {
                    val problem = check?.invoke()
                    if (problem != null) {
                        banner(problem, error = true)
                        dialog.setMessage(message + "\n\n" + problem)
                        return@setOnClickListener
                    }
                    decide(compareStepNext)
                    dialog.dismiss()
                }
                dialog.getButton(android.content.DialogInterface.BUTTON_NEGATIVE).setOnClickListener {
                    decide(compareStepSkip)
                    dialog.dismiss()
                }
                if (openLabel != null && open != null) {
                    dialog.getButton(android.content.DialogInterface.BUTTON_NEUTRAL).setOnClickListener {
                        runCatching { open.invoke() }
                    }
                }
            }
            dialog.setOnCancelListener { decide(compareStepStop) }
            compareConnectDialog = dialog
            runCatching { dialog.show() }
                .onSuccess { TunnelDebug.note("Сравнение маршрутов: шаг «$title» — ждём человека") }
                .onFailure { t ->
                    TunnelDebug.error("сравнение: шаг не показался — " + SafeMode.describe(t))
                    decide(compareStepNext)
                }
        }
        val answered = runCatching { latch.await(15, java.util.concurrent.TimeUnit.MINUTES) }.getOrDefault(false)
        runOnUiThread {
            compareConnectDialog?.dismiss()
            compareConnectDialog = null
        }
        if (!answered) return compareStepStop
        return answer.get()
    }

    private fun ensureWarpUp(): String? {
        if (!tunnel.supported) return getString(R.string.compare_no_tunnel)
        if (tunnel.isUp) return null
        val cfg = currentConfig() ?: return getString(R.string.compare_no_config)
        val allowed = java.util.concurrent.atomic.AtomicBoolean(false)
        val latch = java.util.concurrent.CountDownLatch(1)
        runOnUiThread {
            allowed.set(runCatching { tunnel.ensurePermission(this) }.getOrDefault(false))
            latch.countDown()
        }
        runCatching { latch.await(15, java.util.concurrent.TimeUnit.SECONDS) }
        if (!allowed.get()) return getString(R.string.compare_need_permission)
        setCompareProgress(getString(R.string.compare_raising_tunnel))
        val ok = runCatching {
            tunnel.startAndAwait(cfg, 15_000, System.currentTimeMillis()) { compareCancelled }
        }.getOrDefault(false)
        return if (ok) null else getString(R.string.compare_tunnel_failed, tunnel.lastError() ?: getString(R.string.no_answer))
    }

    private fun ensureSecondExitUp(): String? {
        val problem = ensureWarpUp()
        if (problem != null) return problem
        val until = System.currentTimeMillis() + 15_000L
        while (System.currentTimeMillis() < until && !compareCancelled) {
            val snapshot = runCatching { TunnelStatusBus.snapshot(this) }.getOrNull()
            if (snapshot?.second == TunnelStatus.SECOND_UP) return null
            Thread.sleep(300L)
        }
        return getString(R.string.compare_second_failed)
    }

    private fun ensureCleanNetwork(): String? {
        if (tunnel.isUp || tunnel.active) {
            runCatching { tunnel.stop() }
            runCatching { tunnel.waitStopped(8_000) }
        }
        val until = System.currentTimeMillis() + 10_000L
        while (System.currentTimeMillis() < until && !compareCancelled) {
            if (!anyVpnNetworkUp()) return null
            Thread.sleep(300L)
        }
        return if (anyVpnNetworkUp()) getString(R.string.compare_other_vpn_on) else null
    }

    /** Подготовка маршрута: поднять туннель или погасить его (чужой VPN уже включил человек). */
    private fun prepareCompareLane(lane: CompareLane): String? = when (lane.kind) {
        "warp" -> ensureWarpUp()
        "second" -> ensureSecondExitUp()
        "direct" -> ensureCleanNetwork()
        // Сторонний VPN: свой туннель гасим, но «чистой сети» не требуем — наоборот, нужен
        // включённый VPN. До 1.10.51-beta4-10.6 здесь стоял ensureCleanNetwork(), и замер любого
        // чужого VPN падал с «какой-то VPN всё ещё включён» — хотя это и был тот самый VPN.
        else -> {
            ensureOurTunnelDown()
            // После остановки своего туннеля VPN мог не остаться вовсе: тогда мерить нечего —
            // иначе «скорость AmneziaVPN» оказалась бы скоростью чистой сети.
            if (anyVpnNetworkUp()) null else getString(R.string.compare_step_vpn_off)
        }
    }

    /** Погасить наш туннель, не трогая VPN человека: замер пойдёт через него. */
    private fun ensureOurTunnelDown() {
        if (tunnel.isUp || tunnel.active) {
            runCatching { tunnel.stop() }
            runCatching { tunnel.waitStopped(8_000) }
        }
    }

    /** Есть ли сейчас любой включённый VPN (свой или чужой) — по сетям с транспортом VPN и маршрутами. */
    private fun anyVpnNetworkUp(): Boolean = runCatching {
        val cm = getSystemService(android.net.ConnectivityManager::class.java) ?: return@runCatching false
        @Suppress("DEPRECATION")
        val networks = cm.allNetworks
        networks.any { network ->
            val caps = cm.getNetworkCapabilities(network) ?: return@any false
            if (!caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN)) return@any false
            cm.getLinkProperties(network)?.routes.orEmpty().isNotEmpty()
        }
    }.getOrDefault(false)

    private fun measureCompareLane(lane: CompareLane): RouteSample = try {
        when (lane.kind) {
            "warp" -> tunnelLaneSample(0)
            "second" -> tunnelLaneSample(1)
            else -> {
                val result = NetworkDiagnostics.speedComparisonReport(
                    progress = { line -> setCompareProgress(line) },
                )
                RouteSample(
                    downloadKbps = result.downloadKbps,
                    uploadKbps = result.uploadKbps,
                    latencyMs = result.downloadTtfbMs.takeIf { it >= 0 },
                )
            }
        }
    } catch (t: Throwable) {
        RouteSample(note = getString(R.string.compare_probe_failed, SafeMode.describe(t)))
    }

    private fun tunnelLaneSample(lane: Int): RouteSample {
        val result = runTunnelLaneComparison(lane)
        return RouteSample(
            downloadKbps = result.downloadKbps,
            uploadKbps = result.uploadKbps,
            latencyMs = result.downloadTtfbMs.takeIf { it >= 0 },
            note = if (result.downloadKbps == null) getString(R.string.compare_probe_empty) else "",
        )
    }

    private fun showCompareResults(lanes: List<CompareLane>, startedAt: Long) {
        val scores = lanes.map { lane -> RouteScore(lane.key, lane.title, lane.kind, compareLanes[lane.key].orEmpty()) }
        val table = RouteRanking.table(scores).joinToString("\n")
        val moment = java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.US).format(java.util.Date(startedAt))
        val network = runCatching { NetIdentity.currentKey(applicationContext) }.getOrDefault("").ifBlank { "сеть не определена" }
        compareLastReport = getString(R.string.compare_result_header, moment, network) + "\n\n" + table
        speedCompareStore.edit()
            .putString("report", compareLastReport)
            .putBoolean("active", false)
            .putLong("runningAt", 0L)
            .apply()
        compareLastReport.lineSequence().filter { it.isNotBlank() }
            .forEach { TunnelDebug.note("Сравнение маршрутов: $it") }
        compareLog.lineSequence().filter { it.isNotBlank() }
            .forEach { TunnelDebug.note("Сравнение: $it") }
        renderGuidedSpeedDiagnostic()
        if (isFinishing || isDestroyed) return
        val tail = if (compareCancelled) "\n\n" + getString(R.string.compare_stopped_note) else ""
        com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
            .setTitle(R.string.compare_result_title)
            .setMessage(compareLastReport + tail)
            .setNegativeButton(R.string.compare_again) { _, _ -> openCompareLanePicker() }
            .setNeutralButton(R.string.compare_export) { _, _ -> exportCompareReport() }
            .setPositiveButton(R.string.compare_close, null)
            .show()
    }

    /** Итог — текстом в «Загрузки» (и плашкой с путём); нет доступа к файлам — в буфер обмена. */
    private fun exportCompareReport() {
        val text = buildString {
            appendLine("WilyScout — сравнение маршрутов")
            appendLine(compareLastReport)
            if (compareLog.isNotBlank()) {
                appendLine()
                appendLine("Подробно:")
                append(compareLog)
            }
        }
        val name = "wily-scout-routes-" +
            java.text.SimpleDateFormat("yyyyMMdd-HHmmss", java.util.Locale.US).format(java.util.Date()) + ".txt"
        // Итог всегда ещё и в буфер обмена: если «Загрузки» недоступны (или файл не нашёлся),
        // человек всё равно уходит с результатом.
        val copied = runCatching { ConfigFiles.copyToClipboard(this, text) }.isSuccess
        runCatching { ConfigFiles.saveTextToDownloads(this, name, text) }
            .onSuccess { path ->
                TunnelDebug.ok("сравнение маршрутов: итог выгружен — $path")
                // Плашка живёт на первой вкладке, а сравнение запускают из «Журнала»/«Туннелей»:
                // сообщение должно быть там, где человек смотрит.
                toast(getString(if (copied) R.string.compare_export_saved_copied else R.string.compare_export_saved, path))
                banner(getString(R.string.compare_export_saved, path))
            }
            .onFailure { t ->
                TunnelDebug.error("выгрузка сравнения маршрутов: " + SafeMode.describe(t))
                toast(getString(if (copied) R.string.compare_copied else R.string.compare_export_failed))
                banner(getString(if (copied) R.string.compare_copied else R.string.compare_export_failed), error = true)
            }
    }

    /**
     * Замер через туннель WARP (lane 0) или второй выход (lane 1): сервис сам открывает сокет в
     * нужном выходе, поэтому результат не зависит от правил маршрутов экрана.
     */
    private fun runTunnelLaneComparison(lane: Int): NetworkDiagnostics.SpeedComparisonResult {
        val id = java.util.UUID.randomUUID().toString()
        TunnelLaneComparisonBridge.clear(this, id)
        dev.warpscout.app.tunnel.WarpVpnService.requestTunnelLaneSpeedComparison(this, id, lane)
        val until = System.currentTimeMillis() + 90_000L
        try {
            while (System.currentTimeMillis() < until) {
                if (Thread.currentThread().isInterrupted || compareCancelled) throw InterruptedException("замер отменён")
                val data = TunnelLaneComparisonBridge.read(this, id)
                if (data != null && data.optString("requestId") == id) {
                    val linesJson = data.optJSONArray("lines") ?: org.json.JSONArray()
                    val lines = (0 until linesJson.length()).map { linesJson.optString(it) }
                    val down = data.optInt("downloadKbps", -1).takeIf { it > 0 }
                    val up = data.optInt("uploadKbps", -1).takeIf { it > 0 }
                    return NetworkDiagnostics.SpeedComparisonResult(
                        lines = lines,
                        downloadKbps = down,
                        downloadBytes = data.optLong("downloadBytes", 0L),
                        downloadMs = data.optLong("downloadMs", 0L),
                        downloadTtfbMs = data.optInt("downloadTtfbMs", -1),
                        uploadKbps = up,
                        uploadBytes = data.optInt("uploadBytes", 0),
                        uploadMs = data.optLong("uploadMs", 0L),
                        uploadHttpStatus = data.optInt("uploadHttpStatus", -1).takeIf { it >= 0 },
                    )
                }
                Thread.sleep(250L)
            }
            throw java.util.concurrent.TimeoutException("сервис WilyScout не вернул результат lane $lane за 90 секунд")
        } finally {
            TunnelLaneComparisonBridge.clear(this, id)
        }
    }

    private fun renderGuidedSpeedDiagnostic() {
        if (!::binding.isInitialized) return
        val running = speedComparisonRunning
        binding.btnGuidedSpeedDiagnostic.isEnabled = true
        binding.btnGuidedSpeedDiagnostic.setText(
            if (running) R.string.compare_stop else R.string.speed_compare_start
        )
        val stored = speedCompareStore.getString("report", "").orEmpty()
        val report = compareLastReport.ifBlank { stored }
        binding.textGuidedSpeedDiagnostic.text = when {
            running -> compareStatus.ifBlank { getString(R.string.compare_started) }
            report.isNotBlank() -> getString(R.string.speed_compare_hint) + "\n\n" + report
            else -> getString(R.string.speed_compare_hint)
        }
        val hasReport = !running && report.isNotBlank()
        binding.root.findViewWithTag<View>("btnGuidedSpeedClear")?.visibility =
            if (hasReport) View.VISIBLE else View.GONE
        binding.root.findViewWithTag<View>("guidedCompareActions")?.visibility =
            if (hasReport) View.VISIBLE else View.GONE
    }

    /** «Итог сравнения»: последняя таблица маршрутов, даже если окно уже закрывали. */
    private fun showLastCompareResult() {
        val report = compareLastReport.ifBlank { speedCompareStore.getString("report", "").orEmpty() }
        if (report.isBlank()) {
            toast(getString(R.string.compare_no_results))
            openCompareLanePicker()
            return
        }
        com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
            .setTitle(R.string.compare_result_title)
            .setMessage(report)
            .setNegativeButton(R.string.compare_again) { _, _ -> openCompareLanePicker() }
            .setNeutralButton(R.string.compare_export) { _, _ -> exportCompareReport() }
            .setPositiveButton(R.string.compare_close, null)
            .show()
    }

    private fun clearGuidedSpeedComparison() {
        speedCompareStore.edit().clear().apply()
        compareLastReport = ""
        compareLog.setLength(0)
        renderGuidedSpeedDiagnostic()
        toast(getString(R.string.speed_compare_cleared))
    }

    /** Полная диагностика напрямую через текущую сеть, без собственного VPN. */
    private fun runGlobalNetworkDiagnostic() {
        if (networkDiagnosticRunning) return
        if (engine.running || Availability.processBound(this) || availChecking || dpiChecking) {
            binding.textGlobalNetworkDiagnostic.visibility = View.VISIBLE
            binding.textGlobalNetworkDiagnostic.text = getString(R.string.network_diag_busy)
            return
        }
        val ownUp = tunnel.supported && (tunnel.isUp || tunnel.active)
        val foreign = ForeignVpn.find(this, ownUp = ownUp)
        if (foreign != null) {
            val message = getString(R.string.network_diag_foreign_vpn, foreign)
            binding.textGlobalNetworkDiagnostic.visibility = View.VISIBLE
            binding.textGlobalNetworkDiagnostic.text = message
            TunnelDebug.problem("Глобальная диагностика: $message")
            return
        }

        // Диагностика идёт мимо VPN: останавливаем свой туннель и не включаем его автоматически.
        if (ownUp) {
            runCatching { tunnel.stopByUser() }.onFailure { t ->
                TunnelDebug.problem("Глобальная диагностика: не удалось выключить туннель: " + SafeMode.describe(t))
            }
            secondSetupUntil = 0L
            tunnelStartedAtLocal = 0L
            binding.btnTunnel.setText(R.string.btn_tunnel_on)
            runCatching { renderShortlist() }
            runCatching { updateSimple() }
        }

        networkDiagnosticRunning = true
        binding.btnGlobalNetworkDiagnostic.isEnabled = false
        binding.textGlobalNetworkDiagnostic.visibility = View.VISIBLE
        binding.textGlobalNetworkDiagnostic.text = getString(R.string.network_diag_running)
        val app = applicationContext
        Thread({
            val result = runCatching {
                if (ownUp && !tunnel.waitStopped(12_000)) {
                    error(getString(R.string.network_diag_stop_timeout))
                }
                val otherVpn = ForeignVpn.find(app, ownUp = false)
                if (otherVpn != null) error(getString(R.string.network_diag_foreign_vpn, otherVpn))
                NetworkDiagnostics.globalReport { line ->
                    runOnUiThread {
                        if (::binding.isInitialized && networkDiagnosticRunning) {
                            binding.textGlobalNetworkDiagnostic.text = getString(R.string.network_diag_running) + "\n" + line
                        }
                    }
                }
            }
            runOnUiThread {
                networkDiagnosticRunning = false
                if (!::binding.isInitialized || isFinishing || isDestroyed) return@runOnUiThread
                binding.btnGlobalNetworkDiagnostic.isEnabled = true
                result.onSuccess { lines ->
                    val report = lines.joinToString("\n")
                    binding.textGlobalNetworkDiagnostic.text = report
                    lines.forEach { TunnelDebug.note("Глобальная диагностика: $it") }
                    TunnelDebug.note("Глобальная диагностика завершена; собственный туннель оставлен выключенным")
                    banner(getString(R.string.network_diag_done))
                }.onFailure { t ->
                    val message = SafeMode.describe(t)
                    binding.textGlobalNetworkDiagnostic.text = getString(R.string.network_diag_failed, message)
                    TunnelDebug.problem("Глобальная диагностика: $message")
                }
            }
        }, "warpscout-global-network-diagnostic").apply { isDaemon = true }.start()
    }

    /**
     * «Проверить DPI» (с 1.10.49-beta2, бета): YouTube, Discord и др. напрямую через провайдера — как
     * есть и с приёмами обхода (см. [DpiCheck]). Туннель не трогается: проверка идёт мимо него.
     */
    private fun checkDpiNow() {
        if (dpiChecking) return
        // Подбор привязывает процесс к сети и гасит туннель — проверять в это время незачем.
        if (engine.running || Availability.processBound(this)) {
            banner(getString(R.string.dpi_busy_scan))
            return
        }
        val ownUp = tunnel.supported && (tunnel.isUp || tunnel.active)
        // Чужой VPN обойти нельзя (Android пускает мимо, только если тот сам разрешил): проверка
        // показала бы его, а не провайдера.
        val foreign = ForeignVpn.find(this, ownUp = ownUp)
        if (foreign != null) {
            TunnelDebug.stage("DPI: проверка не запущена — работает другой VPN ($foreign)")
            banner(getString(R.string.dpi_foreign_vpn, foreign), error = true)
            return
        }
        dpiChecking = true
        binding.btnDpiCheck.isEnabled = false
        binding.btnDpiStrategyTest.isEnabled = false
        binding.btnDpiCheck.setText(R.string.dpi_checking)
        binding.textDpiProgress.visibility = View.VISIBLE
        binding.textDpiProgress.text = getString(R.string.dpi_running)
        val app = applicationContext
        Thread({
            val result = runCatching {
                DpiCheck.run(app, ownUp, progress = { line ->
                    runOnUiThread {
                        if (::binding.isInitialized && dpiChecking) {
                            binding.textDpiProgress.text = getString(R.string.dpi_progress, line)
                        }
                    }
                }, cancelled = { false })
            }
            runOnUiThread {
                dpiChecking = false
                if (!::binding.isInitialized || isFinishing || isDestroyed) return@runOnUiThread
                runCatching {
                    binding.btnDpiCheck.isEnabled = true
                    binding.btnDpiStrategyTest.isEnabled = true
                    binding.btnDpiCheck.setText(R.string.dpi_check_now)
                    binding.textDpiProgress.visibility = View.GONE
                    renderDpi()
                    result.onSuccess { done ->
                        banner(getString(R.string.dpi_done, done.second.label))
                        // План обхода этой сети — работающему туннелю (с 1.10.49-beta3).
                        if (tunnel.supported && (tunnel.isUp || tunnel.active)) runCatching { tunnel.reloadDpi() }
                    }.onFailure { t ->
                        if (t is DpiCheck.NoBypass) {
                            banner(getString(R.string.dpi_no_bypass), error = true)
                        } else {
                            TunnelDebug.problem("DPI: проверка не удалась: " + SafeMode.describe(t))
                            banner(getString(R.string.banner_ui_error, SafeMode.describe(t)), error = true)
                        }
                    }
                }
            }
        }, "warpscout-dpi").apply { isDaemon = true }.start()
    }

    /** Итоги «Проверить DPI»: подробно — по текущей сети, по остальным — строкой. */
    private fun renderDpi() {
        runCatching { renderDpiBypass() }
        runCatching { dpiPanel?.render() }
        runCatching { tgPanel?.render() }
        val all = DpiCheck.load(this)
        val key = NetIdentity.currentKey(this)
        val current = all.firstOrNull { it.network == key } ?: all.firstOrNull()
        val box = binding.dpiResultsBox
        box.removeAllViews()
        if (current == null) {
            binding.textDpiHead.visibility = View.GONE
            binding.textDpiSummary.visibility = View.GONE
            binding.textDpiOther.visibility = View.GONE
            return
        }
        binding.textDpiHead.visibility = View.VISIBLE
        binding.textDpiHead.text = getString(R.string.dpi_head, current.label, dpiWhen(current.at)) +
            (if (current.network != key) "\n" + getString(R.string.dpi_other_network_note) else "")
        current.rows.forEach { r -> box.addView(dpiRow(r)) }
        binding.textDpiSummary.visibility = View.VISIBLE
        binding.textDpiSummary.text = current.summary +
            (if (current.byedpi.isNotBlank()) "\n" + getString(R.string.dpi_byedpi, current.byedpi) else "")
        val others = all.filter { it !== current }
        binding.textDpiOther.visibility = if (others.isEmpty()) View.GONE else View.VISIBLE
        binding.textDpiOther.text = others.joinToString("\n\n") { o ->
            getString(R.string.dpi_head, o.label, dpiWhen(o.at)) + ": " + o.summary
        }
    }

    /**
     * Под переключателем «Обход DPI в туннеле» (с 1.10.49-beta3): что он сделает на текущей сети — по
     * плану из её последней проверки. Итог прежней версии (без плана) — «проверки ещё не было».
     */
    private fun renderDpiBypass() {
        val on = prefs.featDpiBypass
        if (binding.switchDpiBypass.isChecked != on) binding.switchDpiBypass.isChecked = on
        val key = NetIdentity.currentKey(this)
        val label = DpiCheck.labelOf(this, key)
        val saved = DpiCheck.load(this).firstOrNull { it.network == key }
        // С 1.10.49-beta4 — план, который туннель применит: проверка сети и выбор стратегии человеком.
        val plan = DpiCheck.effectivePlan(this, key)
        binding.textDpiBypass.text = when {
            !on -> getString(R.string.dpi_bypass_off)
            !plan.isEmpty -> getString(R.string.dpi_bypass_on, label, plan.describe())
            prefs.dpiStrategy == dev.warpscout.core.dpi.DpiPlan.OFF -> getString(R.string.dpi_bypass_chosen_off)
            saved != null && DpiCheck.isOldPlan(saved) -> getString(R.string.dpi_bypass_old, label)
            saved != null && saved.trusted && saved.plan == DpiCheck.PLAN_NONE -> getString(R.string.dpi_bypass_none, label)
            else -> getString(R.string.dpi_bypass_unknown, label)
        }
    }

    /** «14:05» сегодня, «24.11 14:05» раньше. */
    private fun dpiWhen(at: Long): String {
        val d = java.util.Date(at)
        val sameDay = java.text.SimpleDateFormat("yyyyMMdd", java.util.Locale.US).let {
            it.format(d) == it.format(java.util.Date())
        }
        return java.text.SimpleDateFormat(if (sameDay) "HH:mm" else "dd.MM HH:mm", java.util.Locale.getDefault()).format(d)
    }

    /** Строка итога DPI: зелёная — открыт, коричневая — только с обходом, красная — не открывается. */
    private fun dpiRow(r: DpiCheck.Row): android.widget.TextView =
        android.widget.TextView(this).apply {
            text = r.text
            textSize = 13f
            setPadding(0, 4, 0, 4)
            setTextColor(
                ContextCompat.getColor(
                    this@MainActivity,
                    when (r.kind) {
                        0 -> R.color.check_ok
                        1 -> R.color.state_warn
                        else -> R.color.check_fail
                    }
                )
            )
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        }

    private fun renderAvailabilityUnsafe() {
        val viaTunnel = Availability.load(this, Availability.VIA_TUNNEL)
        val direct = Availability.load(this, Availability.VIA_DIRECT)
        binding.textAvailTunnelHead.text = if (viaTunnel == null) {
            getString(R.string.avail_tunnel_title)
        } else {
            val head = getString(R.string.avail_tunnel_title) +
                (if (viaTunnel.point.isNotBlank()) " · " + viaTunnel.point else "")
            head + "\n" + availWhen(viaTunnel)
        }
        fillAvailBox(binding.availTunnelBox, viaTunnel, getString(R.string.avail_tunnel_none))
        binding.textAvailDirectHead.text = if (direct == null) {
            getString(R.string.avail_direct_title)
        } else {
            getString(R.string.avail_direct_title) + "\n" + availWhen(direct)
        }
        fillAvailBox(binding.resourceResultsBox, direct, getString(R.string.avail_direct_none))
        // «Что туннелировать» — не всё: сайты вне списков идут мимо туннеля, и проверка это покажет.
        binding.textAvailRoutesNote.visibility = if (prefs.routesMode >= 2) View.VISIBLE else View.GONE
    }

    /** «проверено сегодня в 14:05 · по кнопке» / «· при подборе». */
    private fun availWhen(report: Availability.Report): String {
        val at = java.util.Date(report.at)
        val sameDay = java.text.SimpleDateFormat("yyyyMMdd", java.util.Locale.US).let {
            it.format(at) == it.format(java.util.Date())
        }
        val time = java.text.SimpleDateFormat(if (sameDay) "HH:mm" else "dd.MM HH:mm", java.util.Locale.getDefault()).format(at)
        return getString(
            if (report.source == Availability.SOURCE_BUTTON) R.string.avail_when_button else R.string.avail_when_scan,
            if (sameDay) getString(R.string.avail_today, time) else time
        )
    }

    private fun fillAvailBox(box: LinearLayout, report: Availability.Report?, empty: String) {
        box.removeAllViews()
        if (report == null || report.lines.isEmpty()) {
            box.addView(
                android.widget.TextView(this).apply {
                    text = empty
                    textSize = 13f
                    setPadding(0, 4, 0, 4)
                    setTextColor(col(R.color.colorOnSurfaceVariant))
                }
            )
            return
        }
        report.lines.forEach { line ->
            box.addView(verdictRow((if (line.ok) "✓ " else "✗ ") + line.name + " — " + line.text, line.ok))
        }
    }

    /** Идёт «Проверить сейчас» — второй раз не запускаем. */
    @Volatile
    private var availChecking = false

    /**
     * «Проверить сейчас»: те же проверки, что при подборе, — из приложения через туннель, который
     * работает сейчас. Туннель не трогается; итог — в список «Через туннель».
     */
    private fun checkAvailabilityNow() {
        if (availChecking) return
        // Свой подбор или фоновый (у него свой движок): процесс привязан к сети без VPN.
        if (engine.running || Availability.processBound(this)) {
            banner(getString(R.string.avail_busy_scan))
            return
        }
        if (!tunnel.supported || !tunnel.isUp) {
            banner(getString(R.string.avail_need_tunnel))
            return
        }
        persistUi()
        if (prefs.availabilityChecks().isEmpty()) {
            banner(getString(R.string.avail_nothing))
            return
        }
        // Точка — та, что знает сервис (он мог сменить её сам); шум не пишем: сервис мог заменить
        // его под эту сеть (см. NoiseMemory), и подпись из настроек могла бы соврать.
        val point = runCatching { TunnelDebug.endpoint }.getOrDefault("").trim()
        availChecking = true
        binding.btnAvailCheck.isEnabled = false
        binding.btnAvailCheck.setText(R.string.avail_checking)
        TunnelDebug.stage("доступность: проверяю через туннель ${point.ifBlank { "(точка неизвестна)" }}")
        val app = applicationContext
        Thread({
            val result = runCatching { Availability.checkNow(app, point) { false } }
            runOnUiThread {
                availChecking = false
                if (!::binding.isInitialized || isFinishing || isDestroyed) return@runOnUiThread
                runCatching {
                    binding.btnAvailCheck.isEnabled = true
                    binding.btnAvailCheck.setText(R.string.avail_check_now)
                    renderAvailability()
                    result.onSuccess { r ->
                        val ok = r.lines.count { it.ok }
                        TunnelDebug.stage("доступность через туннель: открылось $ok из ${r.lines.size}" +
                            r.lines.filter { !it.ok }.joinToString("") { "; ✗ ${it.name}: ${it.text}" })
                        banner(getString(R.string.avail_done, ok, r.lines.size))
                    }.onFailure { t ->
                        TunnelDebug.error("доступность: проверка не удалась: " + SafeMode.describe(t))
                        banner(getString(R.string.banner_ui_error, SafeMode.describe(t)), error = true)
                    }
                }
            }
        }, "warpscout-avail").apply { isDaemon = true }.start()
    }

    private fun verdictRow(text: String, ok: Boolean): android.widget.TextView =
        android.widget.TextView(this).apply {
            this.text = text
            textSize = 13f
            setPadding(0, 4, 0, 4)
            setTextColor(
                androidx.core.content.ContextCompat.getColor(
                    this@MainActivity,
                    if (ok) R.color.check_ok else R.color.check_fail
                )
            )
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        }

    /**
     * Подбор точек. [autoConnect] — после успешного подбора сразу поднять туннель.
     *
     * Подбор и подключение **одновременно** не запускаются никогда: подбор гасит туннель перед
     * замерами, и попытка подъёма в это время обречена (в журнале это выглядело как «ни одна из
     * 5 точек не поднялась» сразу после «сеть чистая», плюс падения по таймауту foreground).
     * Подключение идёт строго после того, как движок закончил.
     */
    /**
     * Что подбирать на первом запуске (1.10.51-beta4-10.8). На Wi-Fi — сразу и текущую сеть, и
     * мобильную: её проверяем через SIM-карту, не уходя с Wi-Fi (см. Engine.SCAN_BOTH), чтобы к
     * моменту, когда человек выйдет из дома, точки для мобильной уже были готовы. Раньше так делала
     * только кнопка подключения, а «Не хочу ничего решать» на первых экранах сканировало лишь Wi-Fi —
     * и на улице подбор приходилось запускать заново.
     */
    private fun firstScanMode(): Int {
        val onWifi = ConfigShortlist.group(TuningCache.transportOf(this)) == ConfigShortlist.GROUP_WIFI
        val both = onWifi && CellularNetwork.maybeAvailable(this)
        if (both) TunnelDebug.stage("первый подбор: Wi-Fi и сразу мобильная сеть")
        return if (both) Engine.SCAN_BOTH else Engine.SCAN_CURRENT
    }

    private fun startScan(
        autoConnect: Boolean,
        mode: Int = Engine.SCAN_CURRENT,
        requestVpnPermission: Boolean = true,
        ignoreForeignVpn: Boolean = false,
        /**
         * Кто попросил подбор (с 1.10.52.11) — пишется в оба журнала при старте. Раньше старт
         * нигде не фиксировался, и по выгрузке было непонятно, сколько раз подбор запускался
         * подряд (журнал 10.12 14:25: «остановлен человеком» ×4 — и ни строки о перезапусках).
         */
        source: String = "кнопка «Подобрать»",
    ) {
        if (connecting) {
            banner(getString(R.string.scan_busy_connecting))
            return
        }
        if (engine.running) {
            // Повторный запуск подбора поверх идущего: молчать нельзя, иначе выглядит как
            // «кнопка не работает».
            banner(getString(R.string.scan_busy_scan))
            return
        }
        // Работает VPN другого приложения — подбор не запускаем (с 1.10.45, см. ForeignVpn): замеры
        // шли бы через чужой туннель, а проверка изнутри молча отключила бы его. Выключить чужой VPN
        // может только человек — говорим ему. Смотрим до остановки своего туннеля: свой — не чужой.
        if (!ignoreForeignVpn) {
            val foreignVpn = ForeignVpn.find(
                this,
                ownUp = tunnel.supported && (tunnel.isUp || tunnel.active),
                ownClosing = tunnel.supported && tunnel.recentlyClosing
            )
            if (foreignVpn != null) {
                warnForeignVpn(foreignVpn) {
                    startScan(autoConnect, mode, requestVpnPermission, ignoreForeignVpn = true, source = source)
                }
                return
            }
        }
        // Разрешение запрашиваем до отключения текущего туннеля и до запуска сетевых проб.
        // После ответа Android автоматически продолжаем именно тот поиск, который попросил человек.
        if (requestVpnPermission && tunnel.supported && !tunnel.ensurePermission(this)) {
            pendingVpnPermissionAction = { startScan(autoConnect, mode, requestVpnPermission = true, source = source) }
            banner(getString(R.string.vpn_permission_requesting))
            return
        }
        pendingVpnPermissionAction = null
        autoConnectAfterScan = autoConnect
        scanAutoConnect = autoConnect
        persistUi()
        if (scanPreparing) {
            // Остановка туннеля перед подбором идёт в фоне (с 1.10.52.9) — покажем, что уже заняты.
            banner(getString(R.string.scan_busy_scan))
            return
        }
        // Туннель, который мы сейчас погасим ради замеров, вернём в конце подбора — чем бы тот ни
        // кончился (см. restoreTunnelAfterScan). Запоминаем до остановки: после неё isUp уже false.
        // «Держит» — тоже считается: туннель, который ждёт повтора, поднялся бы посреди замеров.
        val tunnelWasUp = tunnel.supported && (tunnel.isUp || tunnel.active)
        // Важно: при поднятом туннеле замеры идут через сам туннель (и через WARP), поэтому
        // «живых 0 из 120» — это не сеть, а самообман. Перед подбором туннель гасим.
        if (tunnelWasUp) {
            banner(getString(R.string.banner_scan_stops_tunnel))
            binding.btnTunnel.setText(R.string.btn_tunnel_on)
            // Остановка ждёт до 3 с (waitStopped). С 1.10.52.9 это больше не ложится на главный
            // поток (в журналах beta4-10.35 этот шаг стоил 3,2 с замершего экрана): гасим в фоне,
            // а сам подбор запускаем на главном потоке после остановки.
            scanPreparing = true
            Thread({
                tunnel.stop()
                runCatching { tunnel.waitStopped(3000) }
                tunnelHandler.post {
                    scanPreparing = false
                    if (isFinishing || isDestroyed) return@post
                    tunnelStartedAtLocal = 0L
                    exitRegion = ""
                    launchScan(autoConnect, mode, tunnelWasUp = true, source)
                }
            }).apply { isDaemon = true; name = "warpscout-scan-stop" }.start()
            return
        }
        launchScan(autoConnect, mode, tunnelWasUp = false, source)
    }

    /** Запуск подбора после всех проверок и остановки туннеля. Только на главном потоке. */
    private fun launchScan(autoConnect: Boolean, mode: Int, tunnelWasUp: Boolean, source: String = "кнопка «Подобрать»") {
        runStartedAt = System.currentTimeMillis()
        endpointBeforeRun = prefs.lastTunedEndpoint
        // Журнал подбора накапливается между запусками (с 1.10.52.11): раньше каждый старт затирал
        // его целиком, и в выгрузке оставался только последний заход — по нему было не видно, что
        // перед ним подбор уже стартовал и останавливался (журнал 10.12 14:25: четыре строки
        // «остановлен человеком» — и ни одной о перезапусках). Запуски отделяем строкой-заголовком.
        if (log.isNotEmpty()) log.append("\n")
        log.append("── подбор ").append(
            java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.US).format(java.util.Date())
        ).append(" · ").append(source)
            .append(if (autoConnect) " · подключить после" else "").append(" ──\n")
        TunnelDebug.stage(
            "подбор: старт ($source" + (if (autoConnect) ", подключить после" else "") + ")"
        )
        binding.textLog.text = ""
        cancelled.set(false)
        refreshLogBox()
        binding.textScanTimeEstimate.visibility = View.VISIBLE
        binding.progress.visibility = View.VISIBLE
        binding.progress.isIndeterminate = true
        binding.textStatus.setText(R.string.status_running)
        binding.btnStop.visibility = View.VISIBLE
        binding.btnStop.isEnabled = true
        binding.btnStop.setText(R.string.btn_stop)
        // Пока идёт подбор, кнопка подключения честно говорит, чем занята: иначе кажется, что
        // нажатие не сработало.
        if (autoConnect) {
            binding.btnTunnel.isEnabled = false
            binding.btnTunnel.setText(R.string.btn_tunnel_searching)
        }
        scanProgressText = ""
        scanFraction = 0f
        scanActivityText = getString(if (mode == Engine.SCAN_MOBILE) R.string.simple_act_mobile else R.string.simple_act_start)
        if (mode == Engine.SCAN_MOBILE) banner(getString(R.string.scan_mobile_started))
        updateSimple()
        engine.start(prefs.tuningSpec(), manualConfig(), sink(), mode = mode) { result, error ->
            autoConnectAfterScan = false
            // Итог — на тот экран, что сейчас на виду: подбор переживает поворот и возврат в
            // приложение, а экран, который его запускал, к этому времени мог быть уже закрыт.
            val ui = shown?.takeIf { it.uiReady() } ?: this
            ui.onScanDone(result, error, autoConnect, tunnelWasUp, mode)
        }
        focusScanProgress()
    }

    /** Поднять к индикатору, если подбор начат на «Главной» расширенного экрана. */
    private fun focusScanProgress() {
        if (!::binding.isInitialized || simpleShown() || selectedTab != TAB_START) return
        binding.pageStart.post { binding.pageStart.smoothScrollTo(0, 0) }
    }

    /**
     * Подбор не запущен: работает VPN другого приложения (с 1.10.45). Говорим, что делать, и даём
     * дорогу в настройки VPN Android — там его можно отключить и снять «Постоянную VPN».
     */
    private fun warnForeignVpn(iface: String, onForceStart: (() -> Unit)? = null) {
        TunnelDebug.stage("подбор не запущен: работает другой VPN ($iface) — попросил его выключить")
        banner(getString(R.string.foreign_vpn_banner), error = true)
        if (isFinishing || isDestroyed) return
        val dlg = com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
            .setTitle(R.string.foreign_vpn_title)
            .setMessage(getString(R.string.foreign_vpn_msg, iface))
            .setPositiveButton(R.string.foreign_vpn_settings) { _, _ -> openVpnSettings() }
            .setNegativeButton(R.string.foreign_vpn_ok, null)
        if (onForceStart != null) {
            dlg.setNeutralButton(R.string.foreign_vpn_force) { _, _ ->
                TunnelDebug.stage("подбор запущен принудительно несмотря на интерфейс $iface")
                onForceStart()
            }
        }
        dlg.show()
    }

    /** Системные настройки VPN; нет такого экрана — общие настройки сетей. */
    private fun openVpnSettings() {
        val opened = runCatching { startActivity(Intent(android.provider.Settings.ACTION_VPN_SETTINGS)) }.isSuccess
        if (!opened) runCatching { startActivity(Intent(android.provider.Settings.ACTION_WIRELESS_SETTINGS)) }
    }

    /** Подбор закончился (или его остановили): показать итог и сделать то, что было обещано. */
    private fun onScanDone(
        result: TuningResult?,
        error: String?,
        connect: Boolean,
        tunnelWasUp: Boolean,
        mode: Int = Engine.SCAN_CURRENT
    ) {
        scanAutoConnect = false
        scanProgressText = ""
        scanFraction = -1f
        scanActivityText = ""
        if (!::binding.isInitialized) return
        // Список лучших точек обновился — его видно и в «Резервной» упрощённого экрана.
        runCatching { renderShortlist() }
        updateSimple()
        binding.progress.visibility = View.GONE
        binding.textScanTimeEstimate.visibility = View.GONE
        binding.btnStop.visibility = View.GONE
        if (mode == Engine.SCAN_MOBILE) {
            // Подбор для мобильной сети не трогает точку текущей сети: итог — тройка в «Резервной»,
            // туннель возвращаем на то, что работало до подбора.
            binding.textStatus.setText(R.string.status_idle)
            binding.btnTunnel.isEnabled = tunnel.supported
            binding.btnTunnel.setText(if (tunnel.isUp) R.string.btn_tunnel_off else R.string.btn_tunnel_on)
            val count = runCatching { ConfigShortlist.forGroup(this, ConfigShortlist.GROUP_MOBILE).size }.getOrDefault(0)
            when {
                error != null -> banner(getString(R.string.status_error, error), error = true)
                result == null -> banner(getString(R.string.scan_mobile_none), error = true)
                else -> banner(getString(R.string.scan_mobile_done, count))
            }
            if (tunnelWasUp && !tunnel.isUp) runCatching { restoreTunnelAfterScan(false, "") }
            return
        }
        when {
            error != null -> binding.textStatus.text = getString(R.string.status_error, error)
            result == null -> binding.textStatus.setText(R.string.status_cancelled)
            else -> showResult(result)
        }
        binding.btnTunnel.isEnabled = tunnel.supported
        binding.btnTunnel.setText(if (tunnel.isUp) R.string.btn_tunnel_off else R.string.btn_tunnel_on)
        val found = error == null && result?.best != null
        val target = result?.best?.endpoint?.render().orEmpty()
        when {
            // Подбор уже поднял туннель сам (авто-применение). Переключатель на поднятом
            // туннеле его ВЫКЛЮЧАЕТ — раньше «подобрать и подключиться» так и гасило только что
            // поднятое подключение.
            connect && found && tunnel.isUp -> banner(getString(R.string.top3_now, target))
            connect && found -> {
                banner(getString(R.string.scan_found_connecting_to, target))
                connectAfterScan()
            }
            // До подбора туннель работал — возвращаем его при любом исходе: ошибка, отмена,
            // «живых точек нет». Раньше в этих случаях человек оставался без туннеля.
            tunnelWasUp && !tunnel.isUp -> runCatching { restoreTunnelAfterScan(found, target) }
            connect && error == null && result != null -> banner(getString(R.string.scan_no_point))
        }
        // Первый успешный подбор автоматически настраивает безаккаунтный Proton только после
        // подключения к рабочей точке. Проверка через WARP и получение ключа Proton не конкурируют.
        if (connect && found) queueAutomaticProtonSetup()
    }

    /**
     * Подключиться по итогам подбора — то же, что «Включить» на выключенном туннеле, но без
     * переключателя: он теперь выключает и туннель, который сервис держит в ожидании повтора.
     */
    private fun connectAfterScan() {
        val cfg = currentConfig() ?: return noConfig()
        if (!ensureVpnPermission()) return
        connectWithFallback(cfg)
    }

    /**
     * Быстрое первое включение: подняться на уже известной точке, не запуская подбор.
     *
     * Возвращает true, если попытка начата — тогда экран получает обычный ход подключения, а запасные
     * точки, выход и дозор продолжают обновляться в фоне (это уже делает сервис). Если известной
     * точки нет, всё остаётся как было: подбор с проверкой обеих сетей.
     */
    private fun quickConnectKnownPoint(): Boolean {
        if (connecting || engine.running) return false
        if (!tunnel.supported || tunnel.isUp || tunnel.active) return false
        val cfg = currentConfig() ?: return false
        if (!ensureVpnPermission()) return false
        TunnelDebug.stage(
            "быстрое включение: подключаюсь к известной точке ${cfg.endpoint.render()} без подбора — " +
                "полный подбор остаётся кнопкой, фон (дозор, запасные точки, выход) обновляется сам"
        )
        connectWithFallback(cfg)
        return true
    }

    /** Разрешение Android — отдельный этап подключения, а не отказ без объяснения. */
    private fun ensureVpnPermission(): Boolean {
        if (tunnel.ensurePermission(this)) return true
        banner(getString(R.string.vpn_permission_requesting))
        return false
    }

    @Deprecated("Android permission result callback")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != TunnelController.REQUEST_VPN) return
        val continueSearch = pendingVpnPermissionAction
        pendingVpnPermissionAction = null
        if (resultCode == RESULT_OK && tunnel.ensurePermission(this)) {
            if (continueSearch != null) {
                banner(getString(R.string.vpn_permission_granted_search))
                continueSearch()
            } else {
                banner(getString(R.string.vpn_permission_granted))
            }
        } else {
            banner(getString(R.string.vpn_permission_denied), error = true)
        }
    }

    /**
     * Вернуть подключение, которое подбор погасил перед замерами.
     *
     * Подключаемся обычным путём — как будто нажата «Подключить»: с перебором точек и с очередью
     * для сервиса, по которой он сам переходит на соседнюю точку после аварии. Если подбор нашёл
     * точку, поднимаемся на ней (она только что проверена на этой сети), иначе — на прежней.
     */
    private fun restoreTunnelAfterScan(found: Boolean, target: String) {
        if (!tunnel.supported || tunnel.active || connecting) return
        // Без новой точки поднимаем ровно то, что работало до подбора (сохранённый текст), а не
        // лучшую точку какого-нибудь прошлого подбора: та могла давно умереть.
        val cfg = if (found) {
            currentConfig()
        } else {
            savedConfig()?.let { ConfigComposer.applyPrefs(it, prefs, prefs.junkPool) } ?: currentConfig()
        }
        if (cfg == null) {
            banner(getString(R.string.scan_restore_nothing), error = true)
            return
        }
        banner(
            if (found) getString(R.string.scan_restore_found, target)
            else getString(R.string.scan_restore_previous)
        )
        if (!ensureVpnPermission()) return
        connectWithFallback(cfg)
    }

    private fun setupButtons() {
        // «Сканировать и подобрать»: находит точку и, если она есть, сразу поднимает туннель.
        // Раньше после подбора надо было ещё нажать «Подключить», и это ровно тот шаг, на котором
        // человек терялся: подбор закончился, на экране цифры, кнопка внизу.
        binding.btnRun.setOnClickListener { startScan(autoConnect = true) }
        // Стратегия/автоматические переключатели хранятся в Prefs сразу; повторный полный подбор
        // пересчитывает точки с ними и подключает лучшую, чтобы выбор не оставался лишь в настройках.
        val applyAutomation = binding.root.findViewWithTag<com.google.android.material.button.MaterialButton>("applyAutomationScan")
            ?: error("applyAutomationScan button missing from automation settings")
        applyAutomation.setOnClickListener {
            // Подбор показывается на «Главной»: перейдём туда до старта, затем startScan поднимет
            // страницу к индикатору, чтобы было видно, что кнопка сработала.
            showPage(TAB_START)
            binding.pageStart.post { binding.pageStart.smoothScrollTo(0, 0) }
            startScan(autoConnect = true, source = "настройки автоматики")
        }

        binding.btnQuickConfig.setOnClickListener { quickGenerate() }
        binding.root.findViewWithTag<View>("btnEditConfig")?.setOnClickListener { editShownConfigAsOwnExit() }
        binding.root.findViewWithTag<View>("btnImportConfig")?.setOnClickListener {
            secondConfApplyNow = false
            openSecondConfPicker()
        }

        binding.exportGroup.addOnButtonCheckedListener { _, checkedId, isChecked ->
            if (!isChecked || suppressExportListener) return@addOnButtonCheckedListener
            prefs.confTarget = confTargetOf(checkedId)
            lastConfigFile = null
            binding.textTargetNote.text = dev.warpscout.core.config.ConfTarget.values()[prefs.confTarget].note
            refreshRoutesState()
            updateServerNote()
            if (binding.root.findViewWithTag<View>("configBox")?.visibility == View.VISIBLE) {
                setConfigPreview(exportConfig()?.let { currentConfigText(it) }.orEmpty())
            }
        }

        // Спиннер сам сообщает о выборе при первой раскладке, а вкладка «Настройки» раскладывается
        // при первом показе. Это не правка: раньше каждое первое открытие вкладки писало в журнал
        // «изменено: DNS / режим маршрутов (не применено)» и показывало плашку о несохранённых
        // изменениях (Диагностика-8, 12:57:10). Правка — только когда значение действительно другое.
        binding.spinnerRoutes.onItemSelectedListener = object : android.widget.AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: android.widget.AdapterView<*>?, view: View?, position: Int, id: Long) {
                val mode = routeModeForSpinner(position)
                if (mode == prefs.routesMode) return
                prefs.routesMode = mode
                syncListLinkedApps()
                refreshRoutesState()
                updateTunnelSummary()
                // «Только мои сайты» / «Только из списков» — сразу раскрываем нужный раздел.
                when (mode) {
                    3 -> sitesAccordion?.open("route_sites")
                    2 -> listsAccordion?.open("route_lists")
                }
                markSettingsDirty(getString(R.string.dirty_routes_mode))
            }

            override fun onNothingSelected(parent: android.widget.AdapterView<*>?) {}
        }

        // Всё, что попадает в VpnService.Builder, меняется только переустановлением туннеля —
        // поэтому правки настроек при поднятом туннеле ставят переподключение в очередь.
        // Переключатели и поля восстанавливают своё состояние сами (после пересоздания экрана) и
        // при этом зовут слушателя — то же значение, что в настройках, правкой не считаем.
        binding.switchIpv6.setOnCheckedChangeListener { _, isChecked ->
            if (isChecked == prefs.enableIpv6) return@setOnCheckedChangeListener
            prefs.enableIpv6 = isChecked
            markSettingsDirty("IPv6")
        }
        binding.switchScanIpv6Endpoints.setOnCheckedChangeListener { _, isChecked ->
            if (isChecked == prefs.scanIpv6Endpoints) return@setOnCheckedChangeListener
            prefs.scanIpv6Endpoints = isChecked
            toast("IPv6 адреса серверов: изменение вступит в силу при следующем подборе")
        }
        binding.switchStatusIcon.setOnCheckedChangeListener { _, isChecked ->
            if (isChecked == prefs.showStatusIcon) return@setOnCheckedChangeListener
            prefs.showStatusIcon = isChecked
            if (tunnel.active) tunnel.refreshNotification()
        }
        // «Память сетей» (1.10.52): тег вместо id — у разметки лимит android:id исчерпан.
        binding.root.findViewWithTag<View>("btnNetworkMemory")?.setOnClickListener {
            runCatching { showNetworkMemoryDialog() }
                .onFailure { t -> TunnelDebug.error("память сетей: " + SafeMode.describe(t)) }
        }
        binding.editCustomDns.doAfterTextChanged { text ->
            val value = text?.toString()?.trim().orEmpty()
            prefs.customDnsText = value
            validateCustomDns(value)
            updateDnsNote()
            if (DnsBook.isCustom(binding.dnsSpinner.selectedItemPosition)) markSettingsDirtyLater("DNS")
        }
        binding.dnsSpinner.onItemSelectedListener = object : android.widget.AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: android.widget.AdapterView<*>?, view: View?, position: Int, id: Long) {
                if (position == prefs.dnsIndex) return
                prefs.dnsIndex = position
                updateCustomDnsVisibility()
                updateDnsNote()
                // У «умных» DNS адреса берутся по имени: спрашиваем сразу, чтобы в конфиг пошли
                // настоящие адреса, а не запасные (или Cloudflare, если запасных нет).
                refreshDnsByName(position, force = true)
                markSettingsDirty("DNS")
            }

            override fun onNothingSelected(parent: android.widget.AdapterView<*>?) {}
        }
        binding.editMtu.doAfterTextChanged { text ->
            text?.toString()?.toIntOrNull()?.takeIf { it in 576..1420 && it != prefs.mtu }?.let {
                prefs.mtu = it
                markSettingsDirty("MTU")
            }
        }
        binding.editKeepalive.doAfterTextChanged { text ->
            text?.toString()?.toIntOrNull()?.takeIf { it != prefs.keepalive }?.let {
                prefs.keepalive = it
                markSettingsDirty("keepalive")
            }
        }
        binding.checkListChecks.setOnCheckedChangeListener { _, isChecked ->
            if (isChecked == prefs.checkByLists) return@setOnCheckedChangeListener
            prefs.checkByLists = isChecked
            refreshRoutesState()
            markSettingsDirty(getString(R.string.dirty_lists))
        }

        // «Сохранить» на каждой вкладке, где что-то меняется: применяем и только потом переподключаем.
        binding.switchSecondExit.setOnCheckedChangeListener { _, isChecked ->
            if (isChecked == prefs.secondExitOn) return@setOnCheckedChangeListener
            prefs.secondExitOn = isChecked
            updateSecondState()
            markSettingsDirty(getString(R.string.dirty_second_exit))
        }
        // Шаги Proton внутри приложения и конфиг из скачанного файла (с 1.10.39).
        binding.btnProtonGuide.setOnClickListener {
            runCatching { showProtonGuide() }.onFailure { t ->
                TunnelDebug.error("второй выход: шаги Proton — " + SafeMode.describe(t))
                banner(getString(R.string.banner_ui_error, SafeMode.describe(t)), error = true)
            }
        }
        binding.btnSecondFile.setOnClickListener { openSecondConfPicker() }
        // Ключ Proton кнопкой (с 1.10.44, в бете — с 1.10.44-beta5): вход в аккаунт, без аккаунта, сторонний
        // сервис.
        binding.btnProtonConnect.setOnClickListener {
            runCatching { startProtonConnect() }.onFailure { t ->
                TunnelDebug.problem("второй выход: Proton кнопкой — " + SafeMode.describe(t))
                banner(getString(R.string.banner_ui_error, SafeMode.describe(t)), error = true)
            }
        }
        binding.btnSecondResolve.setOnClickListener {
            runCatching { refreshSecondNow() }.onFailure { t ->
                secondBusy = false
                binding.btnSecondResolve.isEnabled = true
                TunnelDebug.error("второй выход: " + SafeMode.describe(t))
                secondDone(getString(R.string.banner_ui_error, SafeMode.describe(t)), RES_FAIL)
            }
        }
        // Сброс по умолчанию (с 1.10.32): всё как после установки — после подтверждения.
        binding.btnResetAll.setOnClickListener {
            runCatching { confirmResetAll() }.onFailure { t ->
                TunnelDebug.error("сброс: " + SafeMode.describe(t))
                banner(getString(R.string.banner_ui_error, SafeMode.describe(t)), error = true)
            }
        }
        binding.switchSecondViaWarp.setOnCheckedChangeListener { _, isChecked ->
            if (isChecked == prefs.secondViaWarp) return@setOnCheckedChangeListener
            prefs.secondViaWarp = isChecked
            updateSecondState()
            markSettingsDirty(getString(R.string.dirty_second_exit))
        }
        binding.root.findViewWithTag<View>("btnSecondProtonProfile")?.setOnClickListener {
            selectSecondProfile(1)
        }
        binding.root.findViewWithTag<View>("btnSecondOwnProfile")?.setOnClickListener {
            selectSecondProfile(0)
        }
        binding.root.findViewWithTag<View>("btnPrimaryWarp")?.setOnClickListener { setPrimaryProton(false) }
        binding.root.findViewWithTag<View>("btnPrimaryProton")?.setOnClickListener { setPrimaryProton(true) }
        binding.root.findViewWithTag<View>("btnPrimaryOwn")?.setOnClickListener { setPrimaryOwn() }
        binding.root.findViewWithTag<View>("btnSecondWarp")?.setOnClickListener { selectSecondWarp() }
        // Конфиг второго выхода вставляют копипастом: пока он не разобран, включённый
        // переключатель ничего не значит. Поэтому состояние пересчитываем сразу, а не
        // после «Сохранить и применить».
        binding.editSecondConf.doAfterTextChanged {
            val raw = it?.toString()?.trim().orEmpty()
            // Ключ AmneziaVPN «vpn://…» (с 1.10.49-beta1): в поле встаёт сам конфиг из ключа.
            if (dev.warpscout.core.config.AmneziaKey.looksLike(raw)) {
                val conf = amneziaKeyToConf(raw, "вставлен в поле")
                if (conf != null) {
                    prefs.primaryProton = false
                    prefs.secondProfile = 0
                    prefs.secondOwnConf = conf
                    binding.editSecondConf.post {
                        binding.editSecondConf.setText(conf)
                        refreshSecondProfileChoices()
                        if (!binding.switchSecondExit.isChecked) binding.switchSecondExit.isChecked = true
                        markSettingsDirty(getString(R.string.dirty_second_exit))
                    }
                    return@doAfterTextChanged
                }
            }
            prefs.secondConf = raw
            if (prefs.secondProfile == 1) prefs.secondProtonConf = raw else prefs.secondOwnConf = raw
            refreshSecondProfileChoices()
            updateSecondState()
            // Вставили конфиг Proton — свежий список бесплатных серверов (встроенный тоже годится).
            refreshProtonIfStale()
        }
        runCatching { setupSecondCountry() }.onFailure { t ->
            TunnelDebug.error("второй выход: выбор страны — " + SafeMode.describe(t))
        }
        binding.editSecondDomains.doAfterTextChanged {
            val value = it?.toString().orEmpty()
            if (value == prefs.secondDomains) return@doAfterTextChanged
            prefs.secondDomains = value
            updateSecondState()
            markSettingsDirtyLater(getString(R.string.dirty_second_sources))
        }

        binding.btnSaveAndApply.setOnClickListener {
            runSaveAction(binding.btnSaveAndApply) { applyWithRoutes(getString(R.string.dirty_config)) }
        }
        binding.btnSaveAndSend.setOnClickListener { saveAndSend() }
        binding.btnSaveScan.setOnClickListener {
            runSaveAction(binding.btnSaveScan) { saveAndApply(getString(R.string.dirty_scan)) }
        }
        binding.btnSaveApps.setOnClickListener {
            runSaveAction(binding.btnSaveApps) { applyWithRoutes(getString(R.string.dirty_apps)) }
        }
        // Кнопка второго выхода собирает адреса, сохраняет изменения и переподключает туннель.
        binding.btnSaveSecond.setOnClickListener {
            runSaveAction(binding.btnSaveSecond) { applyWithRoutes(getString(R.string.dirty_second_exit)) }
        }
        binding.btnSaveDpi.setOnClickListener {
            runSaveAction(binding.btnSaveDpi) { saveAndApply(getString(R.string.dirty_junk)) }
        }
        // Готовые наборы «мусорных» параметров: их советуют, когда WARP перестал работать.
        fun applyJunkPreset(set: dev.warpscout.core.junk.AwgJunk.Set3) {
            prefs.applyJunkSet(set)
            binding.root.findViewWithTag<android.widget.EditText>("editJunkJc")?.setText(set.jc.toString())
            binding.root.findViewWithTag<android.widget.EditText>("editJunkJmin")?.setText(set.jmin.toString())
            binding.root.findViewWithTag<android.widget.EditText>("editJunkJmax")?.setText(set.jmax.toString())
            TunnelDebug.stage("параметры мусора AWG: ${set.journal()}")
            markSettingsDirtyLater(getString(R.string.dirty_junk_params))
        }
        binding.root.findViewWithTag<View>("btnJunkPresetStandard")?.setOnClickListener {
            applyJunkPreset(dev.warpscout.core.junk.AwgJunk.STANDARD)
        }
        binding.root.findViewWithTag<View>("btnJunkPresetWide")?.setOnClickListener {
            applyJunkPreset(dev.warpscout.core.junk.AwgJunk.WIDE)
        }
        binding.root.findViewWithTag<View>("btnJunkPresetLight")?.setOnClickListener {
            applyJunkPreset(dev.warpscout.core.junk.AwgJunk.LIGHT)
        }
        binding.cardBanner.setOnClickListener { hideBanner() }

        binding.btnPickServer.setOnClickListener { pickServerFromReport() }

        binding.btnRefreshLists.setOnClickListener { refreshLists() }

        binding.btnTunnelRefresh.setOnClickListener { updateTunnelDiagnostics() }
        binding.btnGuidedSpeedDiagnostic.setOnClickListener { handleGuidedSpeedDiagnostic() }
        binding.root.findViewWithTag<View>("btnGuidedSpeedClear")?.setOnClickListener { clearGuidedSpeedComparison() }
        binding.root.findViewWithTag<View>("btnGuidedCompareResult")?.setOnClickListener { showLastCompareResult() }
        binding.root.findViewWithTag<View>("btnGuidedCompareExport")?.setOnClickListener { exportCompareReport() }
        binding.btnSpeedTest.setOnClickListener {
            if (!tunnel.isUp) {
                banner(getString(R.string.speed_test_need_tunnel), error = true)
            } else if (requestedSpeedTestAt == 0L) {
                requestedSpeedBaselineAt = TunnelStatusBus.snapshot(this).speedAt
                requestedSpeedTestAt = System.currentTimeMillis()
                binding.btnSpeedTest.isEnabled = false
                binding.btnSpeedTest.setText(R.string.btn_speed_test_running)
                tunnel.requestSpeedTest()
                banner(getString(R.string.speed_test_started))
            }
        }

        binding.btnTunnelCopy.setOnClickListener {
            ConfigFiles.copyToClipboard(this, TunnelDebug.dump() + "\n\n" + CrashLog.describe(this))
            toast(getString(R.string.copied_ok))
        }
        binding.btnTunnelExport.setOnClickListener { exportJournal() }
        // «Проверить обновления» рядом с версией (с 1.10.31) — то же, что кнопка в шапке
        // упрощённого экрана. Только по нажатию: в фоне приложение никуда не ходит.
        binding.btnCheckUpdate.setOnClickListener { checkForUpdate() }

        // «Остановить подбор» сначала спрашивает подтверждение (beta4-10.34, просьба 07.12):
        // кнопка стоит на виду и нажимается случайно, а подбор к этому моменту уже потратил минуты
        // и десятки проб — начинать заново дорого.
        binding.btnStop.setOnClickListener {
            if (protonSetupOn) cancelProtonSetup() else askStopScan()
        }

        binding.poolGroup.addOnButtonCheckedListener { _, checkedId, isChecked ->
            if (!isChecked) return@addOnButtonCheckedListener
            val mode = poolModeOf(checkedId)
            when (mode) {
                Prefs.POOL_MASQUE -> {
                    binding.editHosts.setText(WarpDefaults.MASQUE_SUBNETS.joinToString(", ") { "$it*" })
                    binding.editPorts.setText(WarpDefaults.MASQUE_PORTS.joinToString(", "))
                    binding.editCount.setText("60")
                    toast(getString(R.string.pool_note_masque))
                }
                Prefs.POOL_FULL -> {
                    binding.editHosts.setText("")
                    binding.editPorts.setText("")
                    binding.editCount.setText("1500")
                    toast(getString(R.string.pool_note_full))
                }
                else -> {
                    binding.editHosts.setText("")
                    binding.editPorts.setText("")
                    binding.editCount.setText("120")
                    toast(getString(R.string.pool_note_default))
                }
            }
            prefs.poolMode = mode
            updatePoolSummary()
        }

        // Период фонового подбора: 0 — выключен, иначе часы из Schedule.PERIODS.
        binding.spinnerSchedule.onItemSelectedListener = object : android.widget.AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: android.widget.AdapterView<*>?, view: View?, position: Int, id: Long) {
                val hours = Schedule.PERIODS.getOrElse(position) { 6 }
                // Начальный выбор при первой раскладке — не правка. Раньше он заодно включал
                // фоновый подбор обратно, если его выключили кнопкой: период оставался прежним,
                // и первое же открытие «Настроек» ставил scheduleOn = true.
                if (hours == prefs.scheduleHours) return
                prefs.scheduleHours = hours
                prefs.scheduleOn = hours > 0
                if (hours > 0) Schedule.enable(this@MainActivity, hours) else Schedule.disable(this@MainActivity)
                binding.btnSchedule.setText(if (hours > 0) R.string.btn_schedule_off else R.string.btn_schedule)
                updateScheduleNote()
            }

            override fun onNothingSelected(parent: android.widget.AdapterView<*>?) {}
        }

        binding.btnSchedule.setOnClickListener {
            persistUi()
            if (prefs.scheduleOn) {
                Schedule.disable(this)
                prefs.scheduleOn = false
                binding.btnSchedule.setText(R.string.btn_schedule)
                toast(getString(R.string.schedule_off))
            } else {
                val hours = prefs.scheduleHours.takeIf { it > 0 } ?: Schedule.DEFAULT_PERIOD_HOURS
                prefs.scheduleHours = hours
                prefs.scheduleOn = true
                Schedule.enable(this, hours)
                binding.spinnerSchedule.setSelection(Schedule.PERIODS.indexOf(hours).coerceAtLeast(0))
                binding.btnSchedule.setText(R.string.btn_schedule_off)
                toast(getString(R.string.schedule_on, periodLabel(hours)))
            }
            updateScheduleNote()
        }

        // Обход DPI в туннеле (с 1.10.49-beta3): YouTube, X и (с beta4) Discord напрямую с приёмом.
        binding.switchDpiBypass.isChecked = prefs.featDpiBypass
        binding.switchDpiBypass.setOnCheckedChangeListener { _, isChecked ->
            if (isChecked == prefs.featDpiBypass) return@setOnCheckedChangeListener
            prefs.featDpiBypass = isChecked
            TunnelDebug.stage("настройка «обход DPI в туннеле»: ${if (isChecked) "включена" else "выключена"}")
            runCatching { renderDpiBypass() }
            if (tunnel.supported && (tunnel.isUp || tunnel.active)) {
                runCatching { tunnel.reloadDpi() }
                banner(
                    getString(
                        R.string.dpi_bypass_applied,
                        getString(if (isChecked) R.string.dpi_bypass_state_on else R.string.dpi_bypass_state_off)
                    )
                )
            }
        }

        // «Стратегия обхода» (с 1.10.49-beta4): общая, по сервисам, своя строка ByeDPI, «Проверить стратегию».
        runCatching {
            dpiPanel = DpiStrategyPanel(
                this, binding, prefs,
                banner = { text, error -> banner(text, error) },
                applyToTunnel = { dpiApplyToTunnel() },
                startTest = { trick -> checkDpiStrategy(trick) },
                onChanged = { runCatching { renderDpiBypass() } },
            ).also { it.bind() }
        }.onFailure { t -> TunnelDebug.problem("стратегия DPI: экран — " + SafeMode.describe(t)) }

        // «Прокси для Telegram» (с 1.10.49-beta4): найти, проверить до ответа Telegram, добавить в Telegram.
        runCatching {
            tgPanel = TelegramProxyPanel(
                this, binding,
                banner = { text, error -> banner(text, error) },
                busy = { engine.running || Availability.processBound(this) },
                ownTunnelUp = { tunnel.supported && (tunnel.isUp || tunnel.active) },
            ).also { it.bind() }
        }.onFailure { t -> TunnelDebug.problem("Telegram: экран — " + SafeMode.describe(t)) }

        // «Проверить DPI» в Журнале (с 1.10.49-beta2): режут сайты по имени (поможет обход) или по адресу.
        binding.btnDpiCheck.setOnClickListener {
            runCatching { checkDpiNow() }.onFailure { t ->
                dpiChecking = false
                TunnelDebug.problem("DPI: " + SafeMode.describe(t))
                banner(getString(R.string.banner_ui_error, SafeMode.describe(t)), error = true)
            }
        }

        // «Проверить сейчас» в Журнале: доступность через работающий туннель (с 1.10.30).
        binding.btnAvailCheck.setOnClickListener {
            runCatching { checkAvailabilityNow() }.onFailure { t ->
                availChecking = false
                TunnelDebug.error("доступность: " + SafeMode.describe(t))
                banner(getString(R.string.banner_ui_error, SafeMode.describe(t)), error = true)
            }
        }
        binding.btnGlobalNetworkDiagnostic.setOnClickListener {
            runCatching { runGlobalNetworkDiagnostic() }.onFailure { t ->
                networkDiagnosticRunning = false
                TunnelDebug.problem("Глобальная диагностика: " + SafeMode.describe(t))
                banner(getString(R.string.banner_ui_error, SafeMode.describe(t)), error = true)
            }
        }

        binding.btnTop3Forget.setOnClickListener {
            // Список — подсказка из прошлого скана, а не настройка: убрать его должно быть так же
            // просто, как он появился. Следующий подбор соберёт новый.
            ConfigShortlist.forget(this)
            renderShortlist()
            banner(getString(R.string.top3_forgotten))
        }

        binding.btnBackup.setOnClickListener {
            runCatching { saveBackupForUser() }.onFailure { t ->
                TunnelDebug.error("бекап: сохранение — " + SafeMode.describe(t))
                banner(getString(R.string.banner_ui_error, SafeMode.describe(t)), error = true)
            }
        }

        binding.btnRestore.setOnClickListener {
            runCatching { restoreFromBackup() }.onFailure { t ->
                TunnelDebug.error("бекап: " + SafeMode.describe(t))
                banner(getString(R.string.banner_ui_error, SafeMode.describe(t)), error = true)
            }
        }

        binding.root.findViewWithTag<com.google.android.material.checkbox.MaterialCheckBox>("checkExportAllowedIps")?.setOnCheckedChangeListener { _, checked ->
            if (suppressExportListener) return@setOnCheckedChangeListener
            prefs.exportAllowedIps = checked
            lastConfigFile = null
            updateServerNote()
            if (binding.root.findViewWithTag<View>("configBox")?.visibility == View.VISIBLE) {
                setConfigPreview(exportConfig()?.let { currentConfigText(it) }.orEmpty())
            }
        }

        binding.btnMyConfigs.setOnClickListener {
            val base = exportConfig() ?: return@setOnClickListener noConfig()
            MyConfigs(this, prefs) { exportConfig() ?: base }.show()
        }

        binding.btnExportAmnezia.setOnClickListener {
            val cfg = exportConfig() ?: return@setOnClickListener noConfig()
            val text = currentConfigText(cfg)
            ConfigFiles.copyToClipboard(this, text)
            val target = prefs.confTargetEnum()
            val send = Intent(Intent.ACTION_SEND).apply {
                type = "text/plain"
                putExtra(
                    Intent.EXTRA_TEXT,
                    getString(R.string.hint_for_target, target.title) + "\n" +
                        ConfigFiles.amneziaHandoff(cfg, text)
                )
            }
            runCatching { startActivity(Intent.createChooser(send, getString(R.string.share_title))) }
                .onFailure { toast(getString(R.string.share_failed)) }
            toast(getString(R.string.copied_ok) + " · " + target.note)
        }

        binding.btnCopy.setOnClickListener {
            val cfg = exportConfig() ?: return@setOnClickListener noConfig()
            ConfigFiles.copyToClipboard(this, currentConfigText(cfg))
            toast(getString(R.string.copied_ok))
        }

        binding.btnSave.setOnClickListener {
            val cfg = exportConfig() ?: return@setOnClickListener noConfig()
            val name = ConfigComposer.fileName(cfg, prefs)
            val path = ConfigFiles.saveToDownloads(this, cfg, currentConfigText(cfg), name)
            lastConfigFile = runCatching { File(ConfigFiles.dir(this, "configs"), name).takeIf { it.exists() } }
                .getOrNull() ?: lastConfigFile
            toast(getString(R.string.saved_ok, path))
            flashSaved(binding.btnSave)
        }

        binding.btnShare.setOnClickListener {
            val cfg = exportConfig() ?: return@setOnClickListener noConfig()
            val file = runCatching { ConfigFiles.write(this, cfg, currentConfigText(cfg), ConfigComposer.fileName(cfg, prefs)) }.getOrNull()
            if (file == null) {
                toast(getString(R.string.err_no_config))
            } else {
                lastConfigFile = file
                runCatching { startActivity(Intent.createChooser(ConfigFiles.shareIntent(this, file), getString(R.string.share_title))) }
                    .onFailure { toast(getString(R.string.share_failed)) }
            }
        }

        binding.btnTunnel.setOnClickListener { toggleTunnel() }
        binding.btnLogClear.setOnClickListener { clearJournal() }
    }

    /**
     * Журнал — файлом .txt: копия в «Загрузки» и сразу окно «Поделиться».
     *
     * Зачем, если есть «Скопировать журнал»: буфер обмена несёт только хвост (24 КБ), и длинный
     * текст ещё режут мессенджеры — присланные журналы начинались с середины строки, без начала
     * аварии. В файл идёт весь журнал туннеля, последний подбор, падения и шапка: версия с номером
     * сборки, телефон и состояние сервиса прямо сейчас.
     */
    private fun exportJournal() {
        // Журнал подбора и состояние читаем здесь, на главном потоке, — файл собираем в фоне.
        val scanText = log.toString()
        val app = applicationContext
        Thread({
            // С проверкой процесса сервиса в фоне: в шапке журнала, выгруженного через минуту после
            // обновления, стояло «туннель работает», хотя обновление его уже закрыло (Диагностика-8).
            val snapshot = runCatching { TunnelStatusBus.snapshot(app, verify = true) }.getOrNull()
            val now = java.util.Date()
            val text = buildString {
                appendLine("WilyScout ${BuildConfig.VERSION_NAME} · сборка ${BuildConfig.BUILD_REV}")
                appendLine(
                    "выгружено: " +
                        java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss", java.util.Locale.getDefault()).format(now)
                )
                appendLine(
                    "телефон: ${Build.MANUFACTURER} ${Build.MODEL}, Android ${Build.VERSION.RELEASE} " +
                        "(API ${Build.VERSION.SDK_INT})"
                )
                if (snapshot != null) {
                    appendLine(
                        "состояние: " + (if (snapshot.up) "туннель работает" else "туннель не поднят") +
                            (if (snapshot.wanted) ", сервис держит туннель" else "") +
                            (if (snapshot.stoppedByUser) ", выключен вручную" else "") +
                            ", фаза ${snapshot.phase}" +
                            snapshot.endpoint.takeIf { it.isNotBlank() }?.let { ", точка $it" }.orEmpty() +
                            snapshot.status.takeIf { it.isNotBlank() }?.let { ", «$it»" }.orEmpty()
                    )
                    // Итог последней проверки связи: «подключено» и «данные ходят» — разные вещи.
                    if (snapshot.linkAt > 0L) {
                        fun code(c: Int, ms: Int): String = when (c) {
                            TunnelStatus.LINK_OK -> "✓" + (if (ms >= 0) " $ms мс" else "")
                            TunnelStatus.LINK_FAIL -> "✗ нет ответа"
                            TunnelStatus.LINK_BYPASS -> "мимо туннеля"
                            else -> "?"
                        }
                        appendLine(
                            "связь: интернет ${code(snapshot.linkWeb, snapshot.linkMs)}, " +
                                "Telegram ${code(snapshot.linkTg, snapshot.linkTgMs)}" +
                                snapshot.linkExit.takeIf { it.isNotBlank() }?.let { ", выход $it" }.orEmpty() +
                                ", проверено " + java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.getDefault())
                                .format(java.util.Date(snapshot.linkAt))
                        )
                    }
                }
                appendLine(
                    "вид экрана: " + (if (prefs.simpleUi()) "упрощённый" else "расширенный") +
                        prefs.backupEndpoint.takeIf { it.isNotBlank() }?.let { ", резервная Wi-Fi $it" }.orEmpty() +
                        prefs.backupMobile.takeIf { it.isNotBlank() }?.let { ", резервная мобильной $it" }.orEmpty()
                )
                if (snapshot != null && snapshot.speedAt > 0L) {
                    val speedText = when (snapshot.speedState) {
                        TunnelStatus.SPEED_OK -> SpeedTest.human(snapshot.speedKbps)
                        TunnelStatus.SPEED_FROZEN -> "загрузка встаёт (${snapshot.speedBytes / 1024} КБ)"
                        TunnelStatus.SPEED_BYPASS -> "адрес замера вне туннеля"
                        else -> "замер не удался"
                    }
                    appendLine(
                        "скорость через туннель: $speedText" +
                            (if (snapshot.speedPingMs >= 0) ", пинг ${snapshot.speedPingMs} мс" else "") +
                            (if (snapshot.speedFull) ", полный замер" else ", короткий замер") +
                            ", " + java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.getDefault())
                            .format(java.util.Date(snapshot.speedAt))
                    )
                }
                appendLine(
                    "сеть: " + NetIdentity.currentKey(app).ifBlank { "неизвестно" } +
                        ", приложения: " + when (prefs.appsMode) {
                            Prefs.APPS_ONLY -> "только выбранные (${prefs.appsSelected.size})"
                            Prefs.APPS_EXCEPT -> "все, кроме ${prefs.appsSelected.size}"
                            else -> "все"
                        } +
                        ", DNS: " + (if (DnsBook.isCustom(prefs.dnsIndex)) getString(R.string.dns_custom_choice) else DnsBook.preset(prefs.dnsIndex).name) + " " +
                        prefs.dnsServers().joinToString(", ")
                )
                appendLine()
                appendLine("── журнал туннеля ──")
                appendLine(TunnelDebug.fullDump())
                if (scanText.isNotBlank()) {
                    appendLine()
                    appendLine("── последний подбор ──")
                    appendLine(scanText)
                }
                appendLine()
                appendLine(CrashLog.describe(app))
            }
            val stamp = java.text.SimpleDateFormat("yyyyMMdd-HHmm", java.util.Locale.US).format(now)
            val name = "WilyScout-log-$stamp.txt"
            // Для «Поделиться» — копия во временном каталоге (его отдаёт FileProvider); прежние
            // выгрузки удаляем, чтобы они не копились.
            val shareFile = runCatching {
                val dir = java.io.File(app.cacheDir, "share").apply { mkdirs() }
                dir.listFiles()?.filter { it.name.startsWith("WilyScout-log-") || it.name.startsWith("WarpScout-log-") }
                    ?.forEach { it.delete() }
                java.io.File(dir, name).apply { writeText(text) }
            }.getOrNull()
            val saved = runCatching { ConfigFiles.saveTextToDownloads(app, name, text) }.getOrNull()
            runOnUiThread {
                if (shareFile == null && saved == null) {
                    toast(getString(R.string.log_export_failed))
                    return@runOnUiThread
                }
                if (saved != null) toast(getString(R.string.log_export_saved, saved))
                if (shareFile != null) {
                    runCatching { startActivity(ConfigFiles.shareIntent(this, shareFile)) }
                }
            }
        }, "warpscout-log-export").apply { isDaemon = true }.start()
    }

    /**
     * «Очистить журнал»: стирает и журнал подбора (этот экран), и журнал туннеля (его пишет
     * процесс сервиса в общий файл, поэтому удаления памяти мало — файл тоже).
     *
     * Ничего не спрашиваем: действие обратимое в том смысле, что журнал и так собирается заново
     * с первой же строки, а лишний диалог на вкладке «Журнал» только мешает.
     */
    /** Подсказка журнала уже возвращена к обычной после очистки (см. [clearJournal]). */
    private var hintRestored = true

    private fun clearJournal() {
        hintRestored = false
        log.setLength(0)
        TunnelDebug.clear()
        lastDiagDump = null
        binding.textLog.text = ""
        // Подсказка «журнал пуст: туннель ещё не запускался» здесь была бы неправдой: он был,
        // просто его стёрли. Об этом и говорим — иначе экран врёт о состоянии.
        binding.textLogHint.setText(R.string.journal_cleared_hint)
        refreshLogBox()
        updateTunnelDiagnostics()
        banner(getString(R.string.banner_log_cleared))
    }

    /**
     * Держит окно журнала у самого свежего края.
     *
     * Строки дописываются в конец, а окно после обновления текста остаётся там, где было: открыв
     * вкладку, человек видел начало журнала и должен был листать вниз, чтобы понять, что
     * происходит сейчас. Пока окно у конца — новая строка сама остаётся видимой; как только окно
     * отлистали вверх почитать, обновления больше не дёргают текст из-под пальца, а вернувшись
     * к концу, окно снова «прилипает».
     */
    private class TailKeeper(private val box: NestedScrollView) {

        /** Окно у конца содержимого: новые строки подтягиваем. */
        private var stick = true

        init {
            // Слушатель берём именно у NestedScrollView: у View есть одноимённый, и лямбда без
            // явного типа не даёт выбрать между ними.
            box.setOnScrollChangeListener(
                NestedScrollView.OnScrollChangeListener { view, _, top, _, _ ->
                    val content = view.getChildAt(0)?.height ?: 0
                    stick = top + view.height >= content - 24
                }
            )
        }

        /** Догнать хвост, если человек не отлистал выше. */
        fun toEnd() {
            if (!stick) return
            box.post { box.fullScroll(View.FOCUS_DOWN) }
        }

        /** Показать хвост принудительно: раздел только что открыли. */
        fun forceEnd() {
            stick = true
            box.post { box.fullScroll(View.FOCUS_DOWN) }
        }
    }

    /**
     * Пустое окно журнала не показываем: рамка на пол-экрана без единой строки выглядела как
     * «сломанный журнал» (и ровно так и попала на скриншот). Появилась первая строка — окно есть.
     */
    private fun refreshLogBox() {
        if (!::binding.isInitialized) return
        binding.logBox.visibility = if (log.isBlank()) View.GONE else View.VISIBLE
        binding.textLogHint.visibility = if (log.isBlank()) View.VISIBLE else View.GONE
    }

    /** Приёмник прогресса: ядро зовёт его из своего потока, поэтому всё в runOnUiThread. */
    private fun sink(): ProgressSink = object : ProgressSink {
        override fun isCancelled(): Boolean = cancelled.get()

        override fun log(message: String) = runOnUiThread {
            if (log.isNotEmpty()) log.append('\n')
            log.append(message)
            // Журнал подбора теперь накапливается между запусками (с 1.10.52.11) — подрезаем его
            // густо: 30 тыс. знаков — это день-два подборов, дальше старое уходит.
            if (log.length > 30000) log.delete(0, log.length - 30000)
            // Строки — на экран, который сейчас на виду: подбор мог запустить прежний экран, уже
            // пересозданный (поворот, смена темы, возврат в приложение).
            val ui = shown ?: this@MainActivity
            ui.showScanLog()
            runCatching { ui.noteScanLog(message) }
        }

        override fun progress(done: Int, total: Int, current: String) = runOnUiThread {
            (shown ?: this@MainActivity).showScanProgress(done, total, current)
        }
    }

    private fun showScanLog() {
        if (!::binding.isInitialized) return
        // После очистки подсказка другая; как только пошли строки, возвращаем обычную —
        // иначе она всплывёт при следующем пустом журнале и снова соврёт.
        if (!hintRestored) {
            hintRestored = true
            binding.textLogHint.setText(R.string.journal_empty)
        }
        binding.textLogHint.visibility = View.GONE
        // Журнал подбора хранится на русском (его строки ещё и разбираются логикой), переводим
        // только показываемый текст (с 1.10.52).
        binding.textLog.text = Lang.trBlock(this, log.toString())
        refreshLogBox()
        // Новые строки дописываются в конец: окно должно оставаться у них, пока человек сам не
        // отлистал вверх почитать — иначе текст выдёргивался бы из-под пальца.
        logTail.toEnd()
    }

    private fun showScanProgress(done: Int, total: Int, current: String) {
        if (!::binding.isInitialized) return
        binding.progress.visibility = View.VISIBLE
        binding.progress.isIndeterminate = total <= 0
        if (total > 0) {
            binding.progress.max = total
            binding.progress.progress = done
        }
        // После «Остановить» ещё приходят строки доделываемых проб: статус «останавливаю» не перетираем.
        if (!cancelled.get()) binding.textStatus.text = "[$done/$total] $current"
        scanProgressText = if (total > 0) getString(R.string.simple_scan_progress, done, total) else ""
        // Кольцо-прогресс (с 1.10.30): у каждой фазы подбора свой кусок кольца — первичный скан
        // до 45 %, подробные пробы до 85 %, проверка на заморозку до 97 %; остаток — проверка сайтов
        // и запись итога. Назад кольцо идёт, только если подбор начался заново (быстрый старт не
        // подтвердился и пошёл полный поиск).
        val part = if (total > 0) (done.toFloat() / total).coerceIn(0f, 1f) else 0f
        val next = when {
            current.startsWith("первичный") -> 0.03f + 0.32f * part
            current.startsWith("проверка на заморозку") -> 0.65f + 0.10f * part
            current.startsWith("проверка сайтов") -> 0.75f + 0.24f * part
            else -> 0.35f + 0.30f * part
        }
        scanFraction = if (next >= scanFraction || next < scanFraction - 0.25f) next else scanFraction
        scanActivityText = scanActivityFor(done, total, current)
        updateSimple()
    }

    /** Строка «что сейчас делаю» по шагу подбора: «Ищу точки: 45 из 120», «Проверяю … · шум …». */
    private fun scanActivityFor(done: Int, total: Int, current: String): String {
        val parts = current.split(" · ").map { it.trim() }
        return when {
            current.startsWith("первичный") ->
                if (total > 0) getString(R.string.simple_act_scan, done, total) else getString(R.string.simple_act_start)
            current.startsWith("проверка сайтов") ->
                parts.getOrNull(1)?.takeIf { it.isNotBlank() }?.let { "проверка сайтов · $it" }
                    ?: "проверка сайтов"
            current.startsWith("проверка на заморозку") ->
                parts.getOrNull(1)?.takeIf { it.isNotBlank() }?.let { getString(R.string.simple_act_sustain, it) }
                    ?: getString(R.string.simple_act_sustain_done)
            parts.size >= 2 && parts[0].isNotBlank() -> getString(R.string.simple_act_probe, parts[0], parts[1])
            else -> current
        }
    }

    /** Строки журнала подбора, после которых меняется «что сейчас делаю» (шаги без прогресса). */
    private fun noteScanLog(message: String) {
        if (!engine.running) return
        val m = message.trim()
        val text = when {
            m.startsWith("быстрый старт: проверяю") -> getString(R.string.simple_act_saved)
            m.startsWith("Проверяю доступность ресурсов") || m.startsWith("Проверяю топ-") ->
                getString(R.string.simple_act_sites)
            m.startsWith("мобильная сеть получена") -> getString(R.string.simple_act_mobile)
            else -> return
        }
        if (text == scanActivityText) return
        scanActivityText = text
        updateSimple()
    }

    /** Что сейчас делает сервис туннеля — по снимку его состояния (строка под кнопкой). */
    private fun serviceActivity(snap: TunnelStatus?): String {
        if (snap == null) return ""
        val ep = snap.endpoint.trim()
        val st = snap.status.trim()
        val now = System.currentTimeMillis()
        return when {
            ep.isNotBlank() && snap.dataCheckAt > 0L && now - snap.dataCheckAt < 15_000L ->
                getString(R.string.simple_act_data, ep)
            serviceActivityPrefixes.any { st.startsWith(it) } ->
                Lang.tr(this, st.replaceFirstChar { it.uppercaseChar() })
            ep.isNotBlank() && (snap.isStarting || snap.busy) -> getString(R.string.simple_act_handshake, ep)
            else -> ""
        }
    }

    /**
     * Подбор на этом экране. Экран мог создаться заново посреди подбора (поворот, смена темы,
     * возврат в приложение): тогда он обязан показать, что подбор идёт, и дать его остановить.
     * Раньше новый экран показывал «Готово», а кнопка «Остановить подбор» висела всегда — и
     * останавливала уже не тот подбор. Теперь кнопка видна только пока подбор идёт.
     */
    private fun syncScanUi(fresh: Boolean) {
        if (!::binding.isInitialized) return
        val running = engine.running
        binding.btnStop.visibility = if (running) View.VISIBLE else View.GONE
        if (!running) return
        val stopping = cancelled.get()
        binding.btnStop.isEnabled = !stopping
        binding.btnStop.setText(if (stopping) R.string.btn_stopping else R.string.btn_stop)
        binding.progress.visibility = View.VISIBLE
        binding.textScanTimeEstimate.visibility = View.VISIBLE
        when {
            stopping -> binding.textStatus.setText(R.string.status_stopping)
            fresh -> binding.textStatus.setText(R.string.status_running)
        }
        if (scanAutoConnect) {
            binding.btnTunnel.isEnabled = false
            binding.btnTunnel.setText(R.string.btn_tunnel_searching)
        }
        if (fresh && log.isNotEmpty()) showScanLog()
    }

    // ----------------------------------------------------------------- итог

    private fun manualConfig(): WarpConfig? = prefs.manualConf
        .takeIf { it.isNotBlank() }
        ?.let { runCatching { WgConf.toWarpConfig("импорт", it) }.getOrNull() }

    /**
     * «Текущий» конфиг — уже с учётом ручного выбора сервера/шума/каналов. И Engine, и кнопки
     * экспорта берут его отсюда, чтобы то, что показано на экране, и то, что легло в файл,
     * не отличались.
     */
    private fun currentConfig(): WarpConfig? =
        (engine.last?.best ?: savedConfig() ?: manualConfig())
            ?.let { ConfigComposer.applyPrefs(it, prefs, prefs.junkPool) }

    /** Конфиг для экспорта во внешний клиент — учитывает флажок «Учитывать AllowedIPs». */
    private fun exportConfig(): WarpConfig? =
        (engine.last?.best ?: savedConfig() ?: manualConfig())
            ?.let { ConfigComposer.applyPrefs(it, prefs, prefs.junkPool, forExport = true) }

    private fun setConfigPreview(text: String) {
        binding.textConfig.text = text
        binding.root.findViewWithTag<View>("configBox")?.visibility = if (text.isNotBlank()) View.VISIBLE else View.GONE
    }

    /**
     * Конфиг, которым поднимали туннель в прошлый раз (тот самый текст, что работает у плитки).
     * Нужен, чтобы «Отключить → Подключить» не требовало нового подбора: подключаемся ровно тем,
     * что уже доказало работоспособность. Подбор — отдельная кнопка, и он не обязан быть частью
     * подключения.
     */
    private fun savedConfig(): WarpConfig? = prefs.lastConfigText
        .takeIf { it.isNotBlank() }
        ?.let { runCatching { WgConf.toWarpConfig("сохранённый", it) }.getOrNull() }

    private fun currentConfigText(cfg: WarpConfig): String =
        runCatching { ConfigComposer.render(cfg, prefs) }.getOrElse { ConfigFiles.render(cfg) }

    private fun showResult(result: TuningResult) {
        showPage(TAB_START)
        runCatching { Backup.saveAsync(this, getString(R.string.backup_note_tuned, result.best?.endpoint?.render().orEmpty())) }
        binding.textStatus.setText(R.string.status_done)
        binding.textNetwork.text = CleanNetwork.statusLine(this)
        val best = result.best
        resetStalePin(result, best)
        binding.textBest.text = best?.let {
            getString(R.string.best_endpoint, it.endpoint.render(), it.junk.name, result.report.best?.score ?: 0)
        } ?: getString(R.string.report_no_alive)
        binding.textKeys.text = getString(R.string.keys_source, result.accountSource)
        setConfigPreview(
            exportConfig()?.let { runCatching { ConfigComposer.render(it, prefs) }.getOrNull() }
                ?: result.configText
                ?: best?.let { ConfigFiles.render(it) }.orEmpty()
        )
        updateServerNote()
        renderAvailability()
        binding.textReport.text = runCatching { Report.toMarkdown(result.report) + appsByPointSection(result.report) }
            .getOrElse { getString(R.string.report_broken, it.message.orEmpty()) }
        renderShortlist()
        lastConfigFile = engine.storedConfigFile ?: best?.let { cfg ->
            runCatching { File(ConfigFiles.dir(this, "configs"), ConfigExport.filename(cfg)) }
                .getOrNull()?.takeIf { it.exists() }
        }
        showKeys()
    }

    /**
     * Ручной сервер в настройках сильнее подбора — и это ровно то, из-за чего «после скана
     * подключился не к лучшему»: поле было заполнено когда-то раньше (или после переключения
     * на точку из списка), и любое подключение шло туда, хотя подбор уже нашёл точку лучше.
     *
     * Правило: если вручную выбранная точка всё ещё в тройке лучших — уважаем выбор; если она
     * оттуда выпала (умерла или стала хуже) — снимаем её и подключаемся к лучшей, сказав об этом.
     */
    private fun resetStalePin(result: dev.warpscout.core.tune.TuningResult, best: dev.warpscout.core.model.WarpConfig?) {
        val pinnedLine = prefs.pinnedEndpoint
        if (pinnedLine.isBlank()) return
        val pinned = runCatching {
            dev.warpscout.core.config.WgConf.parseEndpoint(
                if (pinnedLine.contains(':')) pinnedLine else "$pinnedLine:2408"
            )
        }.getOrNull()?.render() ?: return
        val top = result.report.candidates.sortedByDescending { it.score }
            .take(3)
            .map { it.config.endpoint.render() }
        if (pinned in top) return
        prefs.pinnedEndpoint = ""
        runCatching { binding.editServer.setText("") }
        val target = best?.endpoint?.render()
        TunnelDebug.stage("снял ручной сервер $pinnedLine: в тройке лучших его нет")
        if (target != null) banner(getString(R.string.pin_reset_to_best, pinnedLine, target))
    }

    // ------------------------------------------------ второй выход (с 1.10.31: сайты — сами)

    // ------------------------------------------------ Proton VPN Free: автопоиск сервера (с 1.10.31)

    /** Коды стран в выпадающем списке Proton: первая строка — «любая». */
    private var secondCountryCodes: List<String> = emptyList()

    /**
     * Страна второго выхода для Proton VPN Free: сервер в ней приложение находит само (см.
     * SecondProton). Применится при следующем подключении — как и остальные настройки туннеля.
     */
    private var operaStatusListener: ((TunnelStatus) -> Unit)? = null

    private fun setupOpera() {
        val codes = dev.warpscout.core.opera.OperaApi.REGIONS
        val labels = listOf(
            getString(R.string.opera_region_eu),
            getString(R.string.opera_region_am),
            getString(R.string.opera_region_as),
        )
        operaUi.spinnerOperaRegion.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, labels)
        operaUi.spinnerOperaRegion.setSelection(codes.indexOf(prefs.operaRegion).coerceAtLeast(0))
        operaUi.switchOperaEnabled.isChecked = prefs.operaEnabled
        operaUi.switchOperaViaWarp.isChecked = prefs.operaViaWarp
        operaUi.editOperaFakeSni.setText(prefs.operaFakeSni)
        operaUi.editOperaProxy.setText(prefs.operaUpstreamProxy)
        val syncOperaDirectFields = {
            val sni = operaUi.editOperaFakeSni.text?.toString()?.trim().orEmpty()
            val proxy = operaUi.editOperaProxy.text?.toString()?.trim().orEmpty()
            var changed = false
            if (sni != prefs.operaFakeSni) {
                prefs.operaFakeSni = sni
                changed = true
            }
            if (proxy != prefs.operaUpstreamProxy) {
                prefs.operaUpstreamProxy = proxy
                changed = true
            }
            if (changed) markSettingsDirty(getString(R.string.dirty_opera))
        }
        val operaTextWatcher = object : android.text.TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) = Unit
            override fun afterTextChanged(s: android.text.Editable?) {
                syncOperaDirectFields()
            }
        }
        operaUi.editOperaFakeSni.addTextChangedListener(operaTextWatcher)
        operaUi.editOperaProxy.addTextChangedListener(operaTextWatcher)

        operaUi.switchOperaEnabled.setOnCheckedChangeListener { _, checked ->
            if (checked == prefs.operaEnabled) return@setOnCheckedChangeListener
            prefs.operaEnabled = checked
            TunnelDebug.stage("Opera VPN: " + if (checked) "включён" else "выключен")
            runCatching {
                rebuildAppsList()
                updateAppsState()
                refreshEmbeddedTunnelingPanel()
            }
            updateOperaState()
            markSettingsDirty(getString(R.string.dirty_opera))
        }

        operaUi.spinnerOperaRegion.onItemSelectedListener = object : android.widget.AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: android.widget.AdapterView<*>?, view: View?, position: Int, id: Long) {
                val code = codes.getOrNull(position) ?: return
                if (code == prefs.operaRegion) return
                prefs.operaRegion = code
                TunnelDebug.stage("Opera VPN: регион — $code")
                updateOperaState()
                markSettingsDirty(getString(R.string.dirty_opera))
            }

            override fun onNothingSelected(parent: android.widget.AdapterView<*>?) = Unit
        }

        operaUi.switchOperaViaWarp.setOnCheckedChangeListener { _, checked ->
            if (checked == prefs.operaViaWarp) return@setOnCheckedChangeListener
            prefs.operaViaWarp = checked
            TunnelDebug.stage("Opera VPN: транспорт — " + if (checked) "через WARP" else "напрямую")
            updateOperaState()
            markSettingsDirty(getString(R.string.dirty_opera))
        }

        operaUi.btnOperaCheck.setOnClickListener {
            if (!tunnel.supported) return@setOnClickListener
            syncOperaDirectFields()
            tunnel.requestOperaCheck()
            operaUi.textOperaState.text = getString(
                R.string.opera_state_starting,
                prefs.operaRegion,
                getString(if (prefs.operaViaWarp) R.string.opera_via_label_warp else R.string.opera_via_label_direct),
            )
            operaUi.textOperaState.setTextColor(androidx.core.content.ContextCompat.getColor(this, R.color.state_off))
        }

        val listener: (TunnelStatus) -> Unit = {
            runOnUiThread {
                updateOperaState()
                // Состояние строгой изоляции меняется сервисом при старте/остановке сессии —
                // подпись под переключателем должна это показывать, а не ждать правки настроек.
                updateStrictIsolationNote()
                if (uiReady() && TunnelStatusBus.death != TunnelStatusBus.DEATH_NONE) {
                    runCatching {
                        updateConnStatus()
                        refreshTunnelButtonLabel()
                    }
                }
            }
        }
        operaStatusListener?.let { TunnelStatusBus.removeListener(it) }
        operaStatusListener = listener
        TunnelStatusBus.addListener(listener)

        updateOperaState()
    }

    private fun updateOperaState() {
        if (!uiReady()) return
        runCatching {
            val enabled = prefs.operaEnabled
            val supported = Build.VERSION.SDK_INT >= 29
            val apps = prefs.appExitsOpera
            val region = prefs.operaRegion
            val viaLabel = getString(if (prefs.operaViaWarp) R.string.opera_via_label_warp else R.string.opera_via_label_direct)
            // Фактически активный маршрут (снимок сервиса) против желаемой настройки: живая сессия
            // по старому маршруту не подтверждение новой настройки — см. OperaRoute.needsReconnect.
            fun viaLabelOf(code: Int): String = when (code) {
                TunnelStatus.OPERA_VIA_WARP -> getString(R.string.opera_via_label_warp)
                TunnelStatus.OPERA_VIA_DIRECT -> getString(R.string.opera_via_label_direct)
                TunnelStatus.OPERA_VIA_PROXY -> getString(R.string.opera_via_label_proxy)
                TunnelStatus.OPERA_VIA_SECOND -> getString(R.string.opera_via_label_second)
                else -> viaLabel
            }
            operaUi.spinnerOperaRegion.isEnabled = enabled
            operaUi.switchOperaViaWarp.isEnabled = enabled
            operaUi.operaDirectOptions.visibility = if (!prefs.operaViaWarp) View.VISIBLE else View.GONE
            operaUi.editOperaFakeSni.isEnabled = enabled
            operaUi.editOperaProxy.isEnabled = enabled
            val snap = runCatching { TunnelStatusBus.snapshot(this) }.getOrNull()
            val up = tunnel.supported && tunnel.isUp
            val desiredVia = dev.warpscout.core.opera.OperaRoute.code(
                viaWarp = prefs.operaViaWarp,
                upstreamProxyConfigured = prefs.operaUpstreamProxy.isNotBlank(),
            )
            val activeVia = snap?.operaVia ?: TunnelStatus.OPERA_VIA_UNKNOWN
            val reconnectNote = if (
                snap?.opera == TunnelStatus.OPERA_UP &&
                dev.warpscout.core.opera.OperaRoute.needsReconnect(desiredVia, activeVia)
            ) {
                "\n" + getString(
                    R.string.opera_via_stale,
                    viaLabelOf(activeVia),
                    viaLabelOf(desiredVia),
                )
            } else ""
            val (text, colorRes) = when {
                !enabled -> getString(R.string.opera_state_off) to R.color.state_off
                !supported -> getString(R.string.opera_state_unsupported) to R.color.state_off
                snap?.opera == TunnelStatus.OPERA_STARTING -> getString(R.string.opera_state_starting, region, viaLabel) to R.color.state_off
                snap?.opera == TunnelStatus.OPERA_UP -> (getString(
                    R.string.opera_state_up,
                    snap.operaPeer.ifBlank { region },
                    viaLabelOf(activeVia),
                ) + reconnectNote) to R.color.state_ok
                snap?.opera == TunnelStatus.OPERA_FAILED && snap.operaPeer.isNotBlank() -> getString(
                    R.string.opera_state_check_failed_live,
                    snap.operaError.ifBlank { "ошибка подключения" },
                    snap.operaPeer,
                ) to R.color.state_error
                snap?.opera == TunnelStatus.OPERA_FAILED -> getString(
                    R.string.opera_state_failed,
                    snap.operaError.ifBlank { "ошибка подключения" },
                ) to R.color.state_error
                apps.isEmpty() -> getString(R.string.opera_state_idle) to R.color.state_off
                !up -> getString(R.string.opera_state_waiting_tunnel, apps.size, region, viaLabel) to R.color.state_off
                else -> getString(R.string.opera_state_starting, region, viaLabel) to R.color.state_off
            }
            if (operaUi.textOperaState.text.toString() != text) {
                operaUi.textOperaState.text = text
            }
            operaUi.textOperaState.setTextColor(androidx.core.content.ContextCompat.getColor(this, colorRes))
        }
    }

    private fun setupSecondCountry() {
        val codes = listOf("") + ProtonFree.countries(SecondProton.servers(this))
        secondCountryCodes = codes
        val labels = codes.map { code ->
            if (code.isEmpty()) getString(R.string.second_country_any) else SecondProton.countryName(this, code)
        }
        binding.spinnerSecondCountry.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, labels)
        binding.spinnerSecondCountry.setSelection(codes.indexOf(prefs.secondProtonCountry).coerceAtLeast(0))
        binding.spinnerSecondCountry.onItemSelectedListener = object : android.widget.AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: android.widget.AdapterView<*>?, view: View?, position: Int, id: Long) {
                val code = secondCountryCodes.getOrNull(position) ?: return
                if (code == prefs.secondProtonCountry) return
                prefs.secondProtonCountry = code
                TunnelDebug.stage("второй выход: страна — " + code.ifEmpty { "любая, ближние первыми" })
                updateSecondState()
                markSettingsDirty(getString(R.string.dirty_second_exit))
            }

            override fun onNothingSelected(parent: android.widget.AdapterView<*>?) = Unit
        }
    }

    /** «Proton VPN Free: сервер выбирается сам…» и на каком сервере второй выход сейчас. */
    private fun renderSecondProton(up: Boolean, snap: TunnelStatus?) {
        val proton = prefs.secondExitOn && ProtonFree.isProton(prefs.secondConf)
        binding.panelSecondProton.visibility = if (proton) View.VISIBLE else View.GONE
        if (!proton) return
        val servers = SecondProton.servers(this)
        val counts = ProtonFree.countries(servers).joinToString(", ") { code -> "$code ${servers.count { it.code == code }}" }
        val fetched = SecondProton.fetchedAt(this)
        val listAge = if (fetched > 0L) agoText(fetched) else getString(R.string.second_proton_builtin)
        val peer = snap?.secondPeer.orEmpty()
        // Сервер работает — с него и начнём в следующий раз.
        if (up && snap?.second == TunnelStatus.SECOND_UP && peer.isNotBlank()) prefs.secondProtonLast = peer
        binding.textSecondProton.text = buildString {
            append(getString(R.string.second_proton_info, servers.size, counts, listAge))
            if (up && peer.isNotBlank()) append("\n").append(getString(R.string.second_proton_now, peer))
            runCatching { protonKeyLine() }.getOrNull()?.let { append("\n").append(it) }
        }
    }

    private var protonRefreshAt = 0L

    /** Список бесплатных серверов Proton — раз в неделю; не скачался — снова не раньше чем через час. */
    private fun refreshProtonIfStale() {
        if (!prefs.secondExitOn || !ProtonFree.isProton(prefs.secondConf) || !SecondProton.isStale(this)) return
        val now = System.currentTimeMillis()
        if (now - protonRefreshAt < 3_600_000L) return
        protonRefreshAt = now
        Thread {
            val result = runCatching { SecondProton.refresh(this) }
            runOnUiThread {
                result.onSuccess { n ->
                    TunnelDebug.stage("Proton Free: список серверов обновлён — бесплатных $n")
                    runCatching { ServiceSettingsStore.syncFromPrefs(this) }
                    if (uiReady()) {
                        runCatching { setupSecondCountry() }
                        updateSecondState()
                    }
                }.onFailure { TunnelDebug.stage("Proton Free: список серверов не обновился — ${it.message}") }
            }
        }.apply { isDaemon = true; name = "warpscout-proton" }.start()
    }

    // ------------------------------------------- второй выход: кнопка с ходом и итогом (с 1.10.32)

    /** Кнопка «Обновить адреса и проверить выход» работает — второй раз не запускаем. */
    private var secondBusy = false

    /** Что уже сделано кнопкой (адреса собраны…) — начало итоговой строки. */
    private var secondBuilt = ""

    /** По итогу кнопки предложить переподключение (новые адреса вне маршрутов, второго выхода нет в сессии). */
    private var secondWantReconnect = false

    /** Шаг работы — строкой под кнопкой, с полосой хода. */
    private fun secondProgress(text: String) {
        if (!uiReady()) return
        runCatching {
            binding.progressSecond.visibility = View.VISIBLE
            binding.textSecondResult.visibility = View.VISIBLE
            binding.textSecondResult.setTextColor(col(R.color.colorOnSurfaceVariant))
            binding.textSecondResult.text = text
        }
    }

    /** Итог: цветная точка (зелёная — работает, красная — нет, жёлтая — нужно действие, серая — к сведению). */
    private fun secondDone(text: String, kind: Int) {
        if (!uiReady()) return
        runCatching {
            binding.progressSecond.visibility = View.GONE
            binding.textSecondResult.visibility = View.VISIBLE
            binding.textSecondResult.setTextColor(col(R.color.colorOnSurface))
            val color = ContextCompat.getColor(
                this,
                when (kind) {
                    RES_OK -> R.color.check_ok
                    RES_FAIL -> R.color.check_fail
                    RES_WARN -> R.color.orb_warn
                    else -> R.color.state_off
                }
            )
            binding.textSecondResult.text = dotLine(text, color)
        }
    }

    /** Кнопка закончила: итог под кнопкой, кнопка снова доступна, при нужде — предложить переподключение. */
    private fun finishSecond(text: String, kind: Int) {
        secondBusy = false
        val reconnect = secondWantReconnect
        secondWantReconnect = false
        if (!uiReady()) return
        binding.btnSecondResolve.isEnabled = true
        secondDone(text, kind)
        updateSecondState()
        TunnelDebug.stage("второй выход: итог — " + text.replace('\n', ' '))
        if (reconnect) offerSecondReconnect()
    }

    /**
     * «Обновить адреса и проверить выход». Три шага, каждый виден под кнопкой:
     *  1) собрать адреса сайтов второго выхода (списки + свои сайты, DoH) — с ходом «N из M»;
     *  2) отдать новую таблицу работающему туннелю без переподключения;
     *  3) проверить, из какой страны выходит запрос (ExitCheck: на адрес из таблицы второго выхода).
     * Итог — цветной строкой прямо под кнопкой: что сделано, работает ли второй выход и что делать,
     * если нет. В 1.10.31 итог уходил в плашку на «Главной» — с «Настроек» её не видно, и человек
     * не понимал, работает ли кнопка (22.11).
     */
    private fun refreshSecondNow() {
        persistUi()
        if (secondBusy) {
            toast(getString(R.string.second_busy))
            return
        }
        val conf = prefs.secondConf
        when {
            !prefs.secondExitOn -> {
                secondDone(getString(R.string.second_res_off), RES_FAIL)
                return
            }
            conf.isBlank() -> {
                secondDone(getString(R.string.second_need_conf), RES_FAIL)
                return
            }
            runCatching { WgConf.toWarpConfig("второй выход", conf) }.getOrNull() == null -> {
                secondDone(getString(R.string.second_bad_conf), RES_FAIL)
                return
            }
        }
        secondBusy = true
        secondBuilt = ""
        secondWantReconnect = false
        binding.btnSecondResolve.isEnabled = false
        secondProgress(getString(R.string.second_step_lists))
        TunnelDebug.stage("второй выход: кнопка «Обновить адреса и проверить выход»")
        val before = ExitRouter.parse(prefs.secondCidrs).toSet()
        val upAtStart = tunnel.supported && tunnel.isUp
        val lastShown = java.util.concurrent.atomic.AtomicLong(0L)
        Thread {
            val result = runCatching {
                SecondRoutes.build(
                    this, prefs,
                    log = { line -> runOnUiThread { sink().log(line) } },
                    progress = { done, total ->
                        // Строку хода обновляем не чаще четырёх раз в секунду: доменов сотни.
                        val now = android.os.SystemClock.elapsedRealtime()
                        val prev = lastShown.get()
                        if ((done == total || now - prev >= 250L) && lastShown.compareAndSet(prev, now)) {
                            runOnUiThread { if (secondBusy) secondProgress(getString(R.string.second_step_resolve, done, total)) }
                        }
                    }
                )
            }
            val changed = result.getOrNull()?.let { SecondRoutes.save(prefs, it) } ?: false
            val after = ExitRouter.parse(prefs.secondCidrs).toSet()
            val added = after - before
            val removed = before - after
            // Новые адреса вне маршрутов туннеля (раздельный режим) заработают только после
            // переподключения: считаем их здесь, вне главного потока.
            val outside = if (changed && upAtStart) SecondRoutes.uncovered(this, added) else 0
            runOnUiThread {
                if (!uiReady()) {
                    secondBusy = false
                    return@runOnUiThread
                }
                runCatching { afterSecondBuild(result, changed, added.size, removed.size, outside) }.onFailure { t ->
                    TunnelDebug.error("второй выход: " + SafeMode.describe(t))
                    finishSecond(getString(R.string.banner_ui_error, SafeMode.describe(t)), RES_FAIL)
                }
            }
        }.apply { isDaemon = true; name = "warpscout-second" }.start()
    }

    /** Шаг 2: адреса собраны — отдать туннелю и перейти к проверке выхода. */
    private fun afterSecondBuild(result: Result<SecondRoutes.Result>, changed: Boolean, added: Int, removed: Int, outside: Int?) {
        val r = result.getOrElse { t ->
            finishSecond(getString(R.string.second_res_build_failed, t.message ?: t.javaClass.simpleName), RES_FAIL)
            return
        }
        if (r.cidrs.isEmpty()) {
            finishSecond(getString(R.string.second_res_no_cidrs, r.note()), RES_FAIL)
            return
        }
        secondBuilt = getString(R.string.second_res_built, r.note()) + " · " +
            if (changed) getString(R.string.second_res_diff, added, removed) else getString(R.string.second_res_same)
        updateSecondState()
        if (!tunnel.supported || !tunnel.isUp) {
            finishSecond(secondBuilt + "\n" + getString(R.string.second_res_tunnel_off), RES_INFO)
            return
        }
        if (changed && (outside ?: 0) > 0) {
            secondBuilt += "\n" + getString(R.string.second_res_need_reconnect, outside ?: 0)
            secondWantReconnect = true
        }
        if (!changed) {
            waitSecondThenCheck(0)
            return
        }
        // Таблицу работающего туннеля сервис меняет на лету, без переподключения, — но не мгновенно
        // (команда идёт в его процесс). Проверка раньше времени ушла бы через WARP и показала бы
        // «второй выход не принял запрос», поэтому даём сервису полторы секунды.
        tunnel.reloadSecondRoutes()
        secondProgress(getString(R.string.second_step_apply))
        tunnelHandler.postDelayed({ runCatching { waitSecondThenCheck(0) } }, 1_500L)
    }

    /** Шаг 3: второй выход в работающем туннеле поднят — проверяем; поднимается — ждём до 20 с. */
    private fun waitSecondThenCheck(attempt: Int) {
        if (!uiReady()) {
            secondBusy = false
            return
        }
        val snap = runCatching { TunnelStatusBus.snapshot(this) }.getOrNull()
        when (snap?.second) {
            TunnelStatus.SECOND_UP -> runSecondCheck(fromButton = true)
            TunnelStatus.SECOND_STARTING -> {
                if (attempt < 10) {
                    secondProgress(getString(R.string.second_step_wait_up))
                    tunnelHandler.postDelayed({ runCatching { waitSecondThenCheck(attempt + 1) } }, 2_000L)
                } else {
                    finishSecond(secondBuilt + "\n" + getString(R.string.second_res_still_starting), RES_WARN)
                }
            }
            TunnelStatus.SECOND_FAILED -> {
                secondWantReconnect = true
                finishSecond(secondBuilt + "\n" + getString(R.string.second_res_failed), RES_FAIL)
            }
            else -> {
                // В этом подключении второго выхода нет (включили после подключения).
                secondWantReconnect = true
                finishSecond(secondBuilt + "\n" + getString(R.string.second_res_not_in_session), RES_WARN)
            }
        }
    }

    /** Итог проверки словами и цветом — для строки под кнопкой. */
    private fun checkVerdict(r: ExitCheck.Result?): Pair<String, Int> = when {
        r == null -> getString(R.string.second_res_fail, "нет ответа") to RES_FAIL
        r.ok -> {
            val name = SecondProton.countryName(this, r.code)
            getString(
                R.string.second_res_ok,
                if (name == r.code) r.code else "$name (${r.code})",
                r.detail,
                if (r.ms >= 0) getString(R.string.second_res_ms, r.ms) else ""
            ) to RES_OK
        }
        r.code == "RU" -> getString(R.string.second_res_ru, r.detail) to RES_FAIL
        r.code == ExitCheck.VIA_WARP -> getString(R.string.second_res_warp) to RES_FAIL
        r.code == ExitCheck.NOT_ROUTED -> getString(R.string.second_res_not_routed, r.detail) to RES_WARN
        else -> getString(R.string.second_res_fail, r.detail) to RES_FAIL
    }

    /** Переподключить туннель, чтобы второй выход заработал с новыми адресами (по согласию). */
    private fun offerSecondReconnect() {
        if (!uiReady() || !tunnel.supported || !tunnel.isUp) return
        android.app.AlertDialog.Builder(this)
            .setTitle(R.string.second_reconnect_title)
            .setMessage(R.string.second_reconnect_msg)
            .setPositiveButton(R.string.second_reconnect_ok) { _, _ ->
                runCatching {
                    secondProgress(getString(R.string.second_step_reconnect))
                    TunnelDebug.stage("второй выход: переподключаю по кнопке — новые адреса в маршруты")
                    applyWithRoutes(getString(R.string.second_reconnect_why))
                    // Проверку после переподключения запускает scheduleSecondCheck. Если туннель так и
                    // не поднялся, строка хода не должна «крутиться» вечно: через минуту — итог.
                    tunnelHandler.postDelayed({
                        runCatching {
                            if (uiReady() && binding.progressSecond.visibility == View.VISIBLE && !secondBusy && !secondCheckRunning) {
                                secondDone(getString(R.string.second_res_reconnect_slow), RES_WARN)
                            }
                        }
                    }, 60_000L)
                }.onFailure { t -> TunnelDebug.error("второй выход: " + SafeMode.describe(t)) }
            }
            .setNegativeButton(R.string.update_later, null)
            .show()
    }

    private var secondCheckRunning = false
    private var secondRefreshRunning = false

    /**
     * Из какой страны выходит второй выход (ExitCheck через туннель). Только когда туннель поднят и
     * второй выход в нём работает — иначе проверять нечего, и это тоже пишется под кнопкой.
     * [fromButton] — проверка — последний шаг кнопки: итог дописывается к уже сделанному.
     */
    private fun runSecondCheck(fromButton: Boolean = false) {
        if (!prefs.secondExitOn || prefs.secondConf.isBlank()) {
            if (fromButton) finishSecond(secondBuilt, RES_INFO)
            return
        }
        if (secondCheckRunning) {
            // Проверка уже идёт (после «Сохранить и применить»): её итог сам появится под кнопкой.
            if (fromButton) {
                secondBusy = false
                binding.btnSecondResolve.isEnabled = true
            }
            return
        }
        if (!tunnel.supported || !tunnel.isUp) {
            updateSecondState()
            if (fromButton) finishSecond(secondBuilt + "\n" + getString(R.string.second_res_tunnel_off), RES_INFO)
            return
        }
        // Второй выход в этой сессии не работает — запрос ушёл бы через WARP, и «выход: RU»
        // приписался бы своему серверу. Не проверяем: состояние и так видно в строке выше.
        val snap = runCatching { TunnelStatusBus.snapshot(this) }.getOrNull()
        if (snap?.second != TunnelStatus.SECOND_UP) {
            updateSecondState()
            if (fromButton) finishSecond(secondBuilt + "\n" + getString(R.string.second_res_failed), RES_FAIL)
            return
        }
        secondCheckRunning = true
        binding.textSecondState.text = getString(R.string.second_checking)
        secondProgress(getString(R.string.second_step_check))
        Thread {
            val check = {
                runCatching { SecondRoutes.checkExit(this, prefs) }.getOrElse { t ->
                    ExitCheck.Result(ExitCheck.FAIL, t.message ?: t.javaClass.simpleName, System.currentTimeMillis()).encode()
                }
            }
            var res = check()
            // Адресов chatgpt.com в таблице нет (с 1.10.44-beta3): нынешние — в таблицу, сервис меняет её на
            // лету, и проверка — ещё раз. Раньше строка «не попал во второй выход» повторялась при каждом
            // подключении, пока адреса не обновят кнопкой, а chatgpt.com всё это время шёл через WARP.
            if (SecondRoutes.notInTable(res)) {
                val added = runCatching { SecondRoutes.addCheckHost(prefs) }.getOrDefault(0)
                if (added > 0) {
                    TunnelDebug.stage("второй выход: адресов ${SecondRoutes.CHECK_HOST} в таблице не было — добавил $added, проверяю ещё раз")
                    runCatching { tunnel.reloadSecondRoutes() }
                    runCatching { Thread.sleep(1_500L) }
                    res = check()
                }
            }
            runOnUiThread {
                secondCheckRunning = false
                prefs.secondCheck = res
                val r = ExitCheck.decode(res)
                TunnelDebug.stage(
                    "второй выход: проверка — " + (r?.let { "${it.code} ${it.detail}" + (if (it.ms >= 0) ", ${it.ms} мс" else "") } ?: res)
                )
                if (!uiReady()) {
                    secondBusy = false
                    return@runOnUiThread
                }
                runCatching {
                    val (text, kind) = checkVerdict(r)
                    if (r?.code == ExitCheck.NOT_ROUTED) secondWantReconnect = true
                    if (fromButton) {
                        finishSecond(secondBuilt + "\n" + text, kind)
                    } else {
                        updateSecondState()
                        secondDone(text, kind)
                    }
                }.onFailure { t -> TunnelDebug.error("второй выход: " + SafeMode.describe(t)) }
            }
        }.apply { isDaemon = true; name = "warpscout-second-check" }.start()
    }

    /**
     * После «Сохранить и применить» туннель переподключается: страну второго выхода проверяем,
     * когда он поднимется (и только если второй выход в нём заработал).
     */
    private fun scheduleSecondCheck(attempt: Int = 0) {
        if (!prefs.secondExitOn || prefs.secondConf.isBlank()) return
        if (attempt == 0 && !(tunnel.supported && (tunnel.isUp || tunnel.active))) return
        tunnelHandler.postDelayed({
            runCatching {
                if (isFinishing || isDestroyed) return@runCatching
                val snap = runCatching { TunnelStatusBus.snapshot(this) }.getOrNull()
                val up = tunnel.supported && tunnel.isUp
                when {
                    up && snap?.second == TunnelStatus.SECOND_UP -> runSecondCheck()
                    up && snap?.second == TunnelStatus.SECOND_FAILED -> {
                        updateSecondState()
                        secondDone(getString(R.string.second_res_failed), RES_FAIL)
                    }
                    attempt < 8 -> scheduleSecondCheck(attempt + 1)
                    else -> {
                        updateSecondState()
                        // Строка хода под кнопкой не должна «крутиться» вечно (с 1.10.32).
                        if (binding.progressSecond.visibility == View.VISIBLE) {
                            secondDone(getString(R.string.second_res_still_starting), RES_WARN)
                        }
                    }
                }
            }
        }, if (attempt == 0) 6_000L else 5_000L)
    }

    /** Когда последний раз пробовали обновить адреса второго выхода сами. */
    private var secondRefreshTriedAt = 0L

    /**
     * Раз в сутки адреса второго выхода — заново (когда приложение открыто и туннель работает).
     * Таблицу сервис меняет на лету. Если выбор сайтов правили и не применили — не трогаем: это
     * решит «Сохранить и применить».
     */
    private fun refreshSecondIfStale() {
        if (secondRefreshRunning || preparingRoutes) return
        // Не собралось (DoH молчит) — следующая попытка не раньше чем через полчаса.
        if (System.currentTimeMillis() - secondRefreshTriedAt < 30 * 60_000L) return
        if (prefs.primaryProton || !prefs.secondExitOn || prefs.secondConf.isBlank() || prefs.secondCidrs.isBlank()) return
        // Правила сборки поменялись (1.10.35 — поддомены ChatGPT, Claude, Gemini; 1.10.38 — Grok) —
        // собираем сразу, не дожидаясь суток: иначе после обновления вход в ChatGPT (а теперь и Grok)
        // ещё сутки шёл бы через WARP.
        if (System.currentTimeMillis() - prefs.secondRoutesAt < SecondRoutes.STALE_MS && !SecondRoutes.rulesChanged(prefs)) return
        if (SecondRoutes.signature(prefs) != prefs.secondBuiltSig) return
        if (!tunnel.supported || !tunnel.isUp) return
        secondRefreshRunning = true
        secondRefreshTriedAt = System.currentTimeMillis()
        Thread {
            val result = runCatching { SecondRoutes.build(this, prefs) { } }
            val changed = result.getOrNull()?.let { SecondRoutes.save(prefs, it) } ?: false
            runOnUiThread {
                secondRefreshRunning = false
                result.onSuccess { r ->
                    TunnelDebug.stage("второй выход: адреса обновлены сами — ${r.note()}")
                    if (changed && tunnel.supported && tunnel.isUp) tunnel.reloadSecondRoutes()
                }.onFailure { TunnelDebug.stage("второй выход: адреса не обновились — ${it.message}") }
                if (uiReady()) updateSecondState()
            }
        }.apply { isDaemon = true; name = "warpscout-second-daily" }.start()
    }

    /** Показать две отдельные сохранённые конфигурации и отметить активный выход. */
    private fun refreshSecondProfileChoices() {
        if (!::binding.isInitialized) return
        val own = prefs.secondOwnConf.isNotBlank()
        val proton = prefs.secondProtonConf.isNotBlank()
        // Три варианта видны всегда: «WARP» полезен и когда своих профилей ещё нет.
        binding.root.findViewWithTag<View>("secondProfileChoices")?.visibility = View.VISIBLE
        binding.root.findViewWithTag<com.google.android.material.button.MaterialButton>("btnSecondWarp")?.let {
            // «WARP» — отдельного второго выхода нет: всё идёт через основной выход.
            it.isEnabled = true
            it.isChecked = !prefs.secondExitOn
        }
        binding.root.findViewWithTag<com.google.android.material.button.MaterialButton>("btnSecondOwnProfile")?.let {
            it.isEnabled = own
            it.isChecked = prefs.secondExitOn && prefs.secondProfile == 0 && own
        }
        binding.root.findViewWithTag<com.google.android.material.button.MaterialButton>("btnSecondProtonProfile")?.let {
            it.isEnabled = proton
            it.isChecked = prefs.secondExitOn && prefs.secondProfile == 1 && proton
        }
    }

    private fun refreshPrimaryExitControls() {
        if (!::binding.isInitialized) return
        binding.root.findViewWithTag<com.google.android.material.button.MaterialButton>("btnPrimaryWarp")?.let {
            it.isEnabled = true
            it.isChecked = !prefs.primaryProton
        }
        binding.root.findViewWithTag<com.google.android.material.button.MaterialButton>("btnPrimaryProton")?.let {
            it.isEnabled = Build.VERSION.SDK_INT >= 29 && ProtonFree.isProton(prefs.secondProtonConf) &&
                runCatching { WgConf.toWarpConfig("Proton", prefs.secondProtonConf) != null }.getOrDefault(false)
            it.isChecked = prefs.primaryProton && !prefs.primaryOwn
        }
        binding.root.findViewWithTag<com.google.android.material.button.MaterialButton>("btnPrimaryOwn")?.let {
            it.isEnabled = runCatching { WgConf.toWarpConfig("свой", prefs.secondOwnConf) != null }.getOrDefault(false)
            it.isChecked = prefs.primaryProton && prefs.primaryOwn
        }
        binding.root.findViewWithTag<android.widget.TextView>("primaryExitNote")?.let { note ->
            note.visibility = if (prefs.primaryProton) View.VISIBLE else View.GONE
            if (prefs.primaryProton) {
                note.setText(if (prefs.primaryOwn) R.string.primary_exit_own_note else R.string.primary_exit_proton_note)
            }
        }
        binding.switchSecondViaWarp.visibility = if (prefs.primaryProton) View.GONE else View.VISIBLE
        binding.switchSecondExit.isEnabled = !prefs.primaryProton
        binding.editSecondConf.isEnabled = !prefs.primaryProton
        binding.btnSecondResolve.isEnabled = !prefs.primaryProton && !secondBusy
    }

    /** Выбрать главный egress. Proton использует прямой second data plane, full-tunnel routes и fail-closed. */
    private fun setPrimaryProton(enable: Boolean) {
        if (enable && prefs.primaryProton) {
            // Уже Proton/свой: переключаем профиль, если человек нажал другую кнопку.
            if (enable && prefs.primaryOwn) {
                prefs.primaryOwn = false
                prefs.secondProfile = 1
                prefs.secondConf = prefs.secondProtonConf
                binding.editSecondConf.setText(prefs.secondProtonConf)
                refreshSecondProfileChoices(); refreshPrimaryExitControls(); updateSecondState()
                markSettingsDirty(getString(R.string.dirty_second_exit))
            }
            return
        }
        if (enable) {
            val proton = prefs.secondProtonConf
            if (!ProtonFree.isProton(proton) || runCatching { WgConf.toWarpConfig("Proton", proton) == null }.getOrDefault(true)) {
                toast(getString(R.string.primary_proton_need_config))
                return
            }
            prefs.secondProfile = 1
            binding.editSecondConf.setText(proton)
            prefs.secondConf = proton
            prefs.secondExitOn = true
            binding.switchSecondExit.isChecked = true
        }
        prefs.primaryProton = enable
        if (enable) prefs.primaryOwn = false
        refreshSecondProfileChoices()
        refreshPrimaryExitControls()
        refreshRoutesState()
        updateSecondState()
        markSettingsDirty(getString(R.string.dirty_second_exit))
    }

    /**
     * Основной выход — свой конфиг (1.10.51-beta4-10.18). Весь трафик идёт через профиль «Свой»
     * напрямую: WARP в этом режиме не используется, а без своего конфига приложение трафик не пустит.
     */
    private fun setPrimaryOwn() {
        val own = prefs.secondOwnConf
        if (runCatching { WgConf.toWarpConfig("свой", own) }.getOrNull() == null) {
            toast(getString(R.string.primary_own_need_config))
            return
        }
        if (prefs.primaryProton && prefs.primaryOwn) return
        prefs.secondProfile = 0
        prefs.secondConf = own
        binding.editSecondConf.setText(own)
        prefs.secondExitOn = true
        binding.switchSecondExit.isChecked = true
        prefs.primaryOwn = true
        prefs.primaryProton = true
        refreshSecondProfileChoices()
        refreshPrimaryExitControls()
        refreshRoutesState()
        updateSecondState()
        markSettingsDirty(getString(R.string.dirty_second_exit))
    }

    /**
     * Второй выход = WARP: отдельного профиля нет, выбранные приложения идут как все — через
     * основной выход. Так же, как «WARP» в меню выхода приложения.
     */
    private fun selectSecondWarp() {
        if (!prefs.secondExitOn) {
            refreshSecondProfileChoices()
            return
        }
        prefs.secondExitOn = false
        binding.switchSecondExit.isChecked = false
        refreshSecondProfileChoices()
        updateSecondState()
        markSettingsDirty(getString(R.string.dirty_second_exit))
    }

    /** Переключить активный маршрутный профиль; обе конфигурации остаются сохранены. */
    private fun selectSecondProfile(profile: Int) {
        val conf = if (profile == 1) prefs.secondProtonConf else prefs.secondOwnConf
        if (conf.isBlank()) return
        if (!prefs.secondExitOn) {
            prefs.secondExitOn = true
            binding.switchSecondExit.isChecked = true
        }
        if (prefs.secondProfile == profile && prefs.secondConf == conf) return
        prefs.secondProfile = profile
        binding.editSecondConf.setText(conf)
        prefs.secondConf = conf
        refreshSecondProfileChoices()
        updateSecondState()
        markSettingsDirty(getString(R.string.dirty_second_exit))
    }

    private fun updateSecondState() {
        if (!uiReady()) return
        refreshSecondProfileChoices()
        refreshPrimaryExitControls()
        // Второй выход включили или выключили, вставили конфиг — кнопки выхода в строках приложений
        // появляются или пропадают (с 1.10.39). Перестраиваем, только когда это меняется.
        runCatching {
            if (appExitsAvailable() != appExitsShown) {
                rebuildAppsList()
                updateAppsState()
                // С 1.10.44 (в бете — с 1.10.44-beta4): выход приложений появился — сразу «второй выход по
                // умолчанию», чтобы первое же подключение со вторым выходом шло уже с ним.
                if (appExitsShown) applySecondDefaults(null)
            }
        }.onFailure { t -> TunnelDebug.error("выход приложений: список не обновился — " + SafeMode.describe(t)) }
        runCatching {
            val server = runCatching {
                WgConf.toWarpConfig("второй выход", prefs.secondConf)?.endpoint?.render()
            }.getOrNull()
            val up = tunnel.supported && tunnel.isUp
            val snap = if (up) runCatching { TunnelStatusBus.snapshot(this) }.getOrNull() else null
            renderSecondProton(up, snap)
            updateOperaState()
            binding.textSecondState.text = buildString {
                when {
                    !prefs.secondExitOn -> append(getString(R.string.second_off))
                    // Конфиг вставлен, но не разбирается — это единственная ошибка, которую человек
                    // не увидит сам: переключатель включён, а сервера фактически нет.
                    prefs.secondConf.isBlank() -> append(getString(R.string.second_need_conf))
                    server == null -> append(getString(R.string.second_bad_conf))
                    prefs.primaryProton -> {
                        append(getString(R.string.primary_proton_status, server))
                        if (up) append("\n").append(
                            when (snap?.second) {
                                TunnelStatus.SECOND_UP -> getString(R.string.second_state_up)
                                TunnelStatus.SECOND_STARTING -> getString(R.string.second_state_starting)
                                TunnelStatus.SECOND_FAILED -> getString(R.string.second_state_failed)
                                else -> getString(R.string.second_apply_note)
                            }
                        )
                    }
                    prefs.secondCidrs.isBlank() -> append(getString(R.string.second_need_cidrs))
                    else -> {
                        val transport = getString(
                            if (prefs.secondViaWarp) R.string.second_transport_warp else R.string.second_transport_direct
                        ) + (dev.warpscout.core.tunnel.AwgChannel.paramsOf(prefs.secondConf)?.let { " · AmneziaWG ${it.version}" } ?: "")
                        append(
                            getString(
                                R.string.second_on_summary, server, transport,
                                prefs.secondRoutesNote.ifBlank { "адресов: ${routeCount(prefs.secondCidrs)}" },
                                agoText(prefs.secondRoutesAt)
                            )
                        )
                        if (SecondRoutes.signature(prefs) != prefs.secondBuiltSig) {
                            append("\n").append(getString(R.string.second_changed))
                        }
                        // Что с ним в работающем туннеле — по снимку сервиса, а не по настройкам.
                        if (up) {
                            append("\n").append(
                                when (snap?.second) {
                                    TunnelStatus.SECOND_UP -> getString(R.string.second_state_up)
                                    TunnelStatus.SECOND_STARTING -> getString(R.string.second_state_starting)
                                    TunnelStatus.SECOND_FAILED -> getString(R.string.second_state_failed)
                                    else -> getString(R.string.second_apply_note)
                                }
                            )
                        }
                        // Строка проверки (с 1.10.32 — и «ушло через WARP», «вне маршрутов», время ответа).
                        val check = ExitCheck.decode(prefs.secondCheck)
                        append("\n").append(
                            when {
                                check == null -> getString(R.string.second_check_none)
                                check.code == ExitCheck.FAIL -> getString(R.string.second_check_fail, check.detail, clock(check.at))
                                check.code == ExitCheck.VIA_WARP -> getString(R.string.second_check_warp, clock(check.at))
                                check.code == ExitCheck.NOT_ROUTED -> getString(R.string.second_check_not_routed, clock(check.at))
                                check.code == "RU" -> getString(R.string.second_check_ru, clock(check.at))
                                else -> getString(R.string.second_check_ok, check.code, check.detail, clock(check.at)) +
                                    if (check.ms >= 0) getString(R.string.second_check_ms, check.ms) else ""
                            }
                        )
                        // Списки второму выходу не назначены (beta4-10.31): по адресам через него идут
                        // только свои сайты и chatgpt.com — отсюда «сайтов 1 → адресов 4» в строке
                        // сборки. Это не поломка, а пустой выбор, и человеку надо сказать это прямо.
                        if (prefs.secondSources.isEmpty()) {
                            append("\n").append(getString(R.string.second_lists_none))
                        }
                        if (prefs.appsMode == Prefs.APPS_ONLY && prefs.appsSelected.isNotEmpty()) {
                            append("\n").append(getString(R.string.second_apps_warn))
                        }
                    }
                }
            }
        }
    }

    private fun periodLabel(hours: Int): String = when {
        hours <= 0 -> getString(R.string.schedule_period_off)
        hours == 1 -> getString(R.string.schedule_period_hour)
        hours >= 24 -> getString(R.string.schedule_period_day)
        else -> getString(R.string.schedule_period_hours, hours)
    }

    private fun updateScheduleNote() {
        // Подпись кнопки уже говорит «включить/выключить» — здесь только период для тоста и бекапа.
        if (prefs.scheduleOn) prefs.scheduleHours = prefs.scheduleHours.coerceAtLeast(1)
    }

    private fun updateTunnelButton() {
        // Снимок мог «зависнуть» на «работает», если сервис убила система или его закрыло
        // обновление приложения: проверяем процесс сервиса до того, как кнопка покажет состояние.
        runCatching { TunnelStatusBus.snapshot(this, verify = true) }
        updateConnStatus()
        if (!tunnel.supported) {
            binding.btnTunnel.isEnabled = false
            binding.btnTunnel.setText(R.string.tunnel_unavailable)
            return
        }
        // Идёт перебор точек: кнопка — «Отменить подключение», а не «Выключить туннель».
        if (connecting) {
            binding.btnTunnel.isEnabled = !connectCancel
            binding.btnTunnel.setText(if (connectCancel) R.string.btn_connect_cancelling else R.string.btn_connect_cancel)
            return
        }
        binding.btnTunnel.isEnabled = true
        refreshTunnelButtonLabel()
    }

    /**
     * Подпись главной кнопки по состоянию сервиса. Зовётся и из опроса: туннель меняет состояние
     * сам (переподключился, выключен из плитки или уведомления), и кнопка не должна звать
     * «Включить», когда он работает, — как на снимке экрана с «выключен» при живом туннеле.
     */
    private fun refreshTunnelButtonLabel() {
        if (!tunnel.supported) return
        // Пока конфигурации нет, кнопка называется «Найти и подключить»: иначе «Подключить»
        // обещает действие, которого без конфига не будет.
        val hasConfig = engine.last?.best != null || prefs.lastConfigText.isNotBlank() || prefs.manualConf.isNotBlank()
        val text = getString(
            when {
                tunnel.isUp || tunnel.active -> R.string.btn_tunnel_off
                !hasConfig -> R.string.btn_tunnel_search
                else -> R.string.btn_tunnel_on
            }
        )
        // Опрос идёт раз в 0,7–3 с: одинаковый текст заново не ставим, иначе кнопка
        // переверстывается на каждом тике.
        if (binding.btnTunnel.text.toString() != text) binding.btnTunnel.text = text
    }

    private fun poolButtonId(mode: Int): Int = when (mode) {
        Prefs.POOL_MASQUE -> R.id.btnPoolMasque
        Prefs.POOL_FULL -> R.id.btnPoolFull
        else -> R.id.btnPoolDefault
    }

    private fun poolModeOf(buttonId: Int): Int = when (buttonId) {
        R.id.btnPoolMasque -> Prefs.POOL_MASQUE
        R.id.btnPoolFull -> Prefs.POOL_FULL
        else -> Prefs.POOL_DEFAULT
    }

    /** Явная строчка «что именно я выбрал» — сколько сетей, портов и точек реально пойдёт в скан. */
    private fun updatePoolSummary(persist: Boolean = true) {
        if (persist) persistUi()
        val spec = prefs.endpointSpec()
        val explicit = prefs.hostsText.isNotBlank()
        val count = runCatching { dev.warpscout.core.net.EndpointPool.build(spec).size }.getOrDefault(0)
        binding.textPoolSummary.text = if (explicit) {
            getString(R.string.pool_summary_explicit, count)
        } else {
            getString(R.string.pool_summary_default, prefs.poolModeName(), spec.subnets.size, spec.ports.size, count)
        }
    }

    private fun humanDuration(ms: Long): String {
        val s = (ms / 1000).coerceAtLeast(0)
        return when {
            s < 60 -> getString(R.string.duration_sec, s.toInt())
            s < 3600 -> getString(R.string.duration_min, (s / 60).toInt())
            else -> getString(R.string.duration_hours, (s / 3600).toInt(), ((s % 3600) / 60).toInt())
        }
    }

    // ------------------------------------------- топ-3 подобранных конфигов

    /**
     * «Чем заменить текущую точку»: три конфига из последнего подбора. Строим вручную, а не через
     * адаптер — строк максимум три, зато каждая должна выглядеть как выбор, а не как текст: работающая
     * сейчас отмечена, остальные доступны одним нажатием.
     */
    private fun renderShortlist() {
        if (!::binding.isInitialized) return
        runCatching { renderShortlistUnsafe() }.onFailure { t ->
            // Список замен — удобство, а не основа работы: его сбой не должен снимать экран.
            TunnelDebug.error("список лучших конфигов: " + SafeMode.describe(t))
            binding.cardTop3.visibility = View.GONE
        }
    }

    private fun renderShortlistUnsafe() {
        // Что дозор знает о точках этой сети: «отвечает» / «не ответила в 12:53» — до нажатия.
        // Запоминаем в самом начале: опрос сравнивает с этим и не перерисовывает список зря.
        val marksText = runCatching { TunnelStatusBus.snapshot(this).marks }.getOrDefault("")
        lastMarksRendered = marksText
        // С 1.10.30 карточка — то же, что шторка «Резервная точка» упрощённого экрана: обе сети,
        // отметка резервной, «Перейти сейчас» и свой подбор у каждой (см. fillPointGroups).
        // Карточку показываем всегда: даже без точек в ней кнопки подбора для обеих сетей.
        binding.cardTop3.visibility = View.VISIBLE
        val any = fillPointGroups(binding.groupTop3, leave = {}, changed = { runCatching { renderShortlist() } })
        binding.btnTop3Forget.visibility = if (any) View.VISIBLE else View.GONE
    }

    private fun ensureCurrentOwnExitSaved() {
        val config = prefs.secondOwnConf.trim()
        if (config.isBlank() || ProtonFree.isProton(config)) return
        val parsed = runCatching { WgConf.toWarpConfig("Свой выход", config) }.getOrNull() ?: return
        CustomExitConfigs.add(this, parsed.endpoint.render(), config)
    }

    private fun activateCustomExit(entry: CustomExitConfigs.Entry, changed: () -> Unit) {
        // Этап 2: TCP-прокси (vless://trojan://) — выход приложений, вторым выходом он не бывает:
        // второй выход — это UDP-туннель WG/AWG. Профиль при этом остаётся для назначения приложениям.
        if (dev.warpscout.core.proxy.ProxyLink.looksLike(entry.config)) {
            banner(getString(R.string.custom_exit_proxy_note), error = false)
            changed()
            return
        }
        val parsed = runCatching { WgConf.toWarpConfig("Свой выход", entry.config) }.getOrNull()
        if (parsed == null || ProtonFree.isProton(entry.config)) {
            CustomExitConfigs.remove(this, entry.id)
            banner(getString(R.string.custom_exit_invalid), error = true)
            changed()
            return
        }
        prefs.primaryProton = false
        prefs.secondProfile = 0
        prefs.secondOwnConf = entry.config
        prefs.secondConf = entry.config
        prefs.secondExitOn = true
        binding.editSecondConf.setText(entry.config)
        binding.switchSecondExit.isChecked = true
        refreshSecondProfileChoices()
        refreshPrimaryExitControls()
        refreshRoutesState()
        updateSecondState()
        val endpoint = parsed.endpoint.render()
        TunnelDebug.stage("выбран сохранённый собственный профиль: $endpoint")
        banner(getString(R.string.custom_exit_selected, entry.name))
        if (simpleShown()) {
            applyWithRoutes(
                getString(R.string.dirty_second_exit),
                getString(R.string.second_file_applying, endpoint),
                getString(R.string.second_file_saved, endpoint),
            )
        } else {
            markSettingsDirty(getString(R.string.dirty_second_exit))
        }
        changed()
    }

    private fun showCustomExitActions(entry: CustomExitConfigs.Entry, changed: () -> Unit) {
        val canProbe = XrayLinks.isXrayLink(entry.config)
        val actions = if (canProbe) arrayOf("Проверить соединение", getString(R.string.custom_exit_edit), getString(R.string.custom_exit_delete))
            else arrayOf(getString(R.string.custom_exit_edit), getString(R.string.custom_exit_delete))
        com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
            .setTitle(getString(R.string.custom_exit_actions_title, entry.name))
            .setItems(actions) { _, which ->
                when {
                    canProbe && which == 0 -> showXrayProbe(entry)
                    which == if (canProbe) 1 else 0 -> editCustomExit(entry, changed)
                    else -> confirmDeleteCustomExit(entry, changed)
                }
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun showXrayProbe(entry: CustomExitConfigs.Entry) {
        if (anyVpnNetworkUp() || tunnel.isUp || tunnel.active) {
            banner("Для проверки отключите все VPN и попробуйте снова", error = true)
            return
        }
        com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
            .setTitle("Проверить точку")
            .setMessage("Расширенная проверка сравнит параметры ссылки, проверит TCP к серверу и сайты напрямую и через него, включая штатную проверку Xray без SOCKS. Может занять больше минуты. Владелец сервера увидит адреса сайтов. Все VPN должны быть отключены. Временный технический журнал Xray сохраняется в закрытой папке приложения и удаляется после проверки; при аварийном завершении он может остаться в кэше. В общий журнал попадут только категории ошибок и результаты без ключей.")
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton("Проверить") { _, _ ->
                if (anyVpnNetworkUp() || tunnel.isUp || tunnel.active) {
                    banner("Для проверки отключите все VPN", error = true)
                } else {
                    banner("Проверяю точку…")
                    Thread({
                        val result = XrayProbe.run(entry.config, cacheDir)
                        runOnUiThread {
                            val vpnChanged = anyVpnNetworkUp() || tunnel.isUp || tunnel.active
                            val message = if (vpnChanged) "Во время проверки включился VPN — результат недостоверен" else result.message
                            message.lineSequence().filter { it.isNotBlank() }.forEach {
                                TunnelDebug.stage("проверка резервной точки: $it")
                            }
                            if (!isFinishing && !isDestroyed) {
                                com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
                                    .setTitle(if (result.ok && !vpnChanged) "Точка ответила" else "Проверка не пройдена")
                                    .setMessage(message)
                                    .setPositiveButton(android.R.string.ok, null).show()
                            }
                        }
                    }, "warpscout-xray-probe").apply { isDaemon = true }.start()
                }
            }.show()
    }

    private fun editCustomExit(entry: CustomExitConfigs.Entry, changed: () -> Unit) {
        val density = resources.displayMetrics.density
        fun dp(value: Int) = (value * density).toInt()
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(8), dp(24), 0)
        }
        val name = android.widget.EditText(this).apply {
            hint = getString(R.string.custom_exit_name_hint)
            setText(entry.name)
            maxLines = 1
        }
        val config = android.widget.EditText(this).apply {
            hint = getString(R.string.custom_exit_config_hint)
            setText(entry.config)
            typeface = android.graphics.Typeface.MONOSPACE
            gravity = android.view.Gravity.TOP or android.view.Gravity.START
            inputType = android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_FLAG_MULTI_LINE or
                android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            minLines = 8
            maxLines = 16
            isVerticalScrollBarEnabled = true
        }
        box.addView(name, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT))
        box.addView(config, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(240)).apply { topMargin = dp(8) })
        val dialog = com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
            .setTitle(R.string.custom_exit_edit)
            .setView(box)
            .setPositiveButton(R.string.config_edit_save_own, null)
            .setNegativeButton(android.R.string.cancel, null)
            .create()
        dialog.setOnShowListener {
            dialog.getButton(androidx.appcompat.app.AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                val updatedText = config.text?.toString()?.replace("\r\n", "\n")?.trim().orEmpty()
                // Этап 2: прокси-ссылка тоже годится — проверяем её своим разбором (без «второго выхода»).
                val proxyOk = if (XrayLinks.isXrayLink(updatedText)) {
                    if (runCatching { XrayLinks.outbound(updatedText) }.isFailure) {
                        config.error = "Не удалось разобрать ссылку VLESS/REALITY или Shadowsocks"
                        return@setOnClickListener
                    }
                    true
                } else if (dev.warpscout.core.proxy.ProxyLink.looksLike(updatedText)) {
                    val r = dev.warpscout.core.proxy.ProxyLink.parse(updatedText)
                    if (r is dev.warpscout.core.proxy.ProxyLink.Result.Bad) {
                        config.error = getString(R.string.config_edit_invalid) + ": " + r.why
                        return@setOnClickListener
                    }
                    true
                } else false
                val parsed = if (proxyOk) null else runCatching { WgConf.toWarpConfig("Свой выход", updatedText) }.getOrNull()
                if (!proxyOk && (parsed == null || ProtonFree.isProton(updatedText))) {
                    config.error = getString(R.string.config_edit_invalid)
                    return@setOnClickListener
                }
                val fallbackName = if (proxyOk) {
                    (dev.warpscout.core.proxy.ProxyLink.parse(updatedText) as? dev.warpscout.core.proxy.ProxyLink.Result.Ok)?.cfg?.describe().orEmpty()
                } else parsed!!.endpoint.render()
                val updated = entry.copy(
                    name = name.text?.toString()?.trim().orEmpty().ifBlank { fallbackName },
                    config = updatedText,
                )
                CustomExitConfigs.update(this, updated)
                if (!proxyOk && prefs.secondProfile == 0 && prefs.secondOwnConf == entry.config && parsed != null) {
                    prefs.secondOwnConf = updatedText
                    prefs.secondConf = updatedText
                    binding.editSecondConf.setText(updatedText)
                    updateSecondState()
                    if (simpleShown()) {
                        applyWithRoutes(
                            getString(R.string.dirty_second_exit),
                            getString(R.string.second_file_applying, parsed.endpoint.render()),
                            getString(R.string.second_file_saved, parsed.endpoint.render()),
                        )
                    } else markSettingsDirty(getString(R.string.dirty_second_exit))
                }
                dialog.dismiss()
                changed()
                banner(getString(R.string.custom_exit_added) + ": " + updated.name)
            }
        }
        dialog.show()
    }

    private fun confirmDeleteCustomExit(entry: CustomExitConfigs.Entry, changed: () -> Unit) {
        com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
            .setTitle(R.string.custom_exit_delete)
            .setMessage(getString(R.string.custom_exit_delete_confirm, entry.name))
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(R.string.custom_exit_delete) { _, _ ->
                val wasActive = prefs.secondProfile == 0 && prefs.secondOwnConf == entry.config
                CustomExitConfigs.remove(this, entry.id)
                if (wasActive) {
                    prefs.secondOwnConf = ""
                    prefs.secondConf = ""
                    prefs.secondExitOn = false
                    binding.switchSecondExit.isChecked = false
                    binding.editSecondConf.setText("")
                    refreshSecondProfileChoices()
                    refreshPrimaryExitControls()
                    refreshRoutesState()
                    updateSecondState()
                    if (simpleShown()) {
                        applyWithRoutes(
                            getString(R.string.dirty_second_exit),
                            getString(R.string.custom_exit_delete),
                            getString(R.string.custom_exit_delete),
                        )
                    } else markSettingsDirty(getString(R.string.dirty_second_exit))
                }
                changed()
                banner(getString(R.string.custom_exit_delete) + ": " + entry.name)
            }
            .show()
    }

    /**
     * Лучшие точки двумя частями — Wi-Fi и мобильная сеть — одинаково в шторке упрощённого экрана
     * и в карточке расширенного (с 1.10.30). Раньше в расширенном была только тройка текущей сети:
     * нажатие переключало, резервная ставилась долгим нажатием — «в расширенном немного другое».
     * Теперь везде одно и то же:
     *  • отметка (кружок) — только резервная точка своей сети, туннель не трогается;
     *  • «Перейти сейчас» — отдельной кнопкой, только у точек текущей сети и не у работающей;
     *  • «Снять отметку» — у каждой сети своя;
     *  • у каждой части своя кнопка подбора: Wi-Fi — когда телефон на Wi-Fi, мобильная — и с Wi-Fi.
     *
     * [leave] — перед действием, которое уводит с экрана (шторку надо закрыть); [changed] — после
     * смены отметки. Возвращает true, если есть что показать (точки или работающая точка).
     */
    private fun fillPointGroups(
        container: LinearLayout,
        leave: () -> Unit,
        changed: () -> Unit,
        reopenAfterCustomPick: Boolean = false,
    ): Boolean {
        container.removeAllViews()
        val transport = runCatching { TuningCache.transportOf(this) }.getOrDefault("")
        val all = runCatching { ConfigShortlist.ordered(this, transport) }.getOrDefault(emptyList())
        val snap = runCatching { TunnelStatusBus.snapshot(this) }.getOrNull()
        val marks = parseMarks(snap?.marks)
        val up = runCatching { tunnel.isUp }.getOrDefault(false)
        val live = if (up) runCatching { TunnelDebug.endpoint }.getOrDefault("").trim() else ""
        val currentGroup = ConfigShortlist.group(transport)
        val otherGroup = if (currentGroup == ConfigShortlist.GROUP_MOBILE) ConfigShortlist.GROUP_WIFI else ConfigShortlist.GROUP_MOBILE
        val canScanMobile = currentGroup == ConfigShortlist.GROUP_WIFI && runCatching { CellularNetwork.maybeAvailable(this) }.getOrDefault(false)
        val density = resources.displayMetrics.density
        fun dp(v: Int): Int = (v * density).toInt()
        fun wrap() = LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT)
        fun caption(text: CharSequence, bottom: Int = 4) = android.widget.TextView(this).apply {
            this.text = text
            setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodySmall)
            setTextColor(col(R.color.colorOnSurfaceVariant))
            setPadding(0, 0, 0, dp(bottom))
        }
        fun textAction(text: String, onClick: () -> Unit) = android.widget.TextView(this).apply {
            // Простая текстовая кнопка цвета темы — как «Снять отметку» в шторке.
            this.text = text
            setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_LabelLarge)
            setTextColor(col(R.color.colorPrimary))
            setPadding(0, dp(8), dp(16), dp(8))
            isClickable = true
            isFocusable = true
            setOnClickListener { onClick() }
        }

        for (group in listOf(currentGroup, otherGroup)) {
            val entries = all.filter { ConfigShortlist.group(it.network) == group }.take(ConfigShortlist.MAX)
            val isCurrent = group == currentGroup
            val title = getString(if (group == ConfigShortlist.GROUP_MOBILE) R.string.sheet_group_mobile else R.string.sheet_group_wifi)
            container.addView(
                android.widget.TextView(this).apply {
                    text = if (isCurrent) getString(R.string.sheet_group_now, title) else title
                    setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_TitleSmall)
                    setPadding(0, dp(14), 0, dp(2))
                }
            )
            val hint = when {
                entries.isEmpty() -> getString(R.string.sheet_group_empty)
                entries.any { it.handshakeOnly } -> getString(R.string.sheet_group_handshake) +
                    (if (!isCurrent) " " + getString(R.string.sheet_group_other) else "")
                !isCurrent -> getString(R.string.sheet_group_other)
                else -> ""
            }
            if (hint.isNotBlank()) container.addView(caption(hint))
            // Подключены к точке не из списка (сохранённый конфиг, ручной сервер): молчать нельзя,
            // иначе при живом туннеле в списке «ничего не работает».
            if (isCurrent && live.isNotEmpty() && entries.none { it.endpoint.trim() == live }) {
                container.addView(caption(dotLine(getString(R.string.points_live_other, live), ContextCompat.getColor(this, R.color.check_ok))))
            }
            // Автоматически подставляем вторую лучшую точку как резервную (и для Wi-Fi, и для мобильной),
            // если резервная ещё не задана и пользователь её явно не очищал.
            if (entries.size >= 2 && prefs.backupFor(group).isBlank() && !prefs.isBackupCleared(group)) {
                val firstEp = entries.first().endpoint.trim()
                val candidate = entries.firstOrNull { it.endpoint.trim() != firstEp }?.endpoint?.trim()
                    ?: entries[1].endpoint.trim()
                if (prefs.updateAutomaticBackup(group, candidate, respectCleared = true)) {
                    runCatching { ServiceSettingsStore.syncFromPrefs(this) }
                }
            }
            val backup = prefs.backupFor(group)
            val radios = ArrayList<MaterialRadioButton>()
            for (entry in entries) {
                val ep = entry.endpoint.trim()
                val row = dev.warpscout.app.databinding.ItemBackupRowBinding.inflate(layoutInflater, container, false)
                val isLive = isCurrent && ep == live && live.isNotEmpty()
                // Метки дозора — про текущую сеть: у точек другой сети их не показываем.
                val state = when {
                    isLive -> getString(R.string.mark_current)
                    isCurrent -> markText(ep, marks) ?: getString(R.string.mark_unknown)
                    else -> getString(R.string.mark_unknown)
                }
                val color = when {
                    isLive -> ContextCompat.getColor(this, R.color.check_ok)
                    isCurrent -> markColor(ep, marks)
                    else -> ContextCompat.getColor(this, R.color.state_off)
                }
                val line = android.text.SpannableStringBuilder()
                    .append(ep)
                    .append("\n")
                    .append(dotLine(state, color))
                    .append(" · ")
                    .append(getString(R.string.sheet_row_junk, entry.junk))
                if (entry.resourcesOk >= 0 && entry.resourcesTotal > 0) {
                    line.append(" · ").append(getString(R.string.top3_res, entry.resourcesOk, entry.resourcesTotal))
                } else if (entry.dataMs >= 0) {
                    line.append(" · ").append(getString(R.string.sheet_row_data))
                }
                if (entry.speedKbps > 0) line.append(" · ").append(SpeedTest.human(entry.speedKbps))
                row.rowRadio.text = line
                row.rowRadio.isChecked = ep == backup
                row.rowRadio.setOnClickListener { clicked ->
                    radios.forEach { other -> other.isChecked = other === clicked }
                    // Только запоминаем: туннель не трогаем (просьба «выбрать, но не применять»).
                    if (prefs.backupFor(group) != ep) {
                        prefs.setBackupFor(group, ep)
                        TunnelDebug.stage("резервная точка для сети «${groupName(group)}» выбрана: $ep (туннель не трогаю)")
                        banner(getString(R.string.backup_set_group, groupName(group), ep))
                        changed()
                    }
                }
                radios += row.rowRadio
                // Перейти сейчас — только на точку текущей сети и не на ту, что уже работает.
                row.rowConnect.visibility = if (isCurrent && !isLive) View.VISIBLE else View.GONE
                row.rowConnect.setOnClickListener {
                    leave()
                    switchToShortlist(entry)
                }
                container.addView(row.root)
            }
            if (backup.isNotBlank()) {
                container.addView(
                    textAction(getString(R.string.sheet_clear_group)) {
                        if (prefs.backupFor(group).isNotBlank()) toggleBackup(prefs.backupFor(group), group)
                        changed()
                    },
                    wrap()
                )
            }
            // Свой подбор у каждой сети. Wi-Fi подбирается только на Wi-Fi; мобильная — и с Wi-Fi
            // (через мобильную сеть, не уходя с Wi-Fi), если в телефоне есть SIM.
            val scanMode = when {
                isCurrent -> Engine.SCAN_CURRENT
                group == ConfigShortlist.GROUP_MOBILE && canScanMobile -> Engine.SCAN_MOBILE
                else -> -1
            }
            if (scanMode >= 0) {
                val label = if (group == ConfigShortlist.GROUP_MOBILE) R.string.points_scan_mobile else R.string.points_scan_wifi
                container.addView(
                    com.google.android.material.button.MaterialButton(
                        this, null, com.google.android.material.R.attr.materialButtonOutlinedStyle
                    ).apply {
                        text = getString(label)
                        setOnClickListener {
                            leave()
                            // Подбор гасит туннель на время замеров и возвращает его сам (на новой
                            // точке, если найдёт), — см. restoreTunnelAfterScan.
                            startScan(autoConnect = false, mode = scanMode, source = "список точек")
                        }
                    },
                    wrap().apply { topMargin = dp(4) }
                )
            } else if (group == ConfigShortlist.GROUP_WIFI) {
                container.addView(caption(getString(R.string.points_scan_wifi_later)))
            }
        }

        ensureCurrentOwnExitSaved()
        val custom = runCatching { CustomExitConfigs.load(this) }.getOrDefault(emptyList())
        container.addView(
            android.widget.TextView(this).apply {
                text = getString(R.string.sheet_group_custom)
                setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_TitleSmall)
                setPadding(0, dp(18), 0, dp(2))
            }
        )
        container.addView(caption(if (custom.isEmpty()) getString(R.string.sheet_group_custom_empty) else getString(R.string.sheet_group_custom_hint)))
        custom.forEach { entry ->
            // Прокси-профиль (этап 2): endpoint из ссылки (WG-разбор его не знает).
            val proxy = if (dev.warpscout.core.proxy.ProxyLink.looksLike(entry.config)) {
                (dev.warpscout.core.proxy.ProxyLink.parse(entry.config) as? dev.warpscout.core.proxy.ProxyLink.Result.Ok)?.cfg
            } else null
            val parsed = if (proxy == null) runCatching { WgConf.toWarpConfig("Свой выход", entry.config) }.getOrNull() else null
            val endpoint = proxy?.describe() ?: parsed?.endpoint?.render().orEmpty()
            val selected = prefs.secondProfile == 0 && prefs.secondOwnConf == entry.config
            val row = android.widget.TextView(this).apply {
                val details = buildList {
                    if (endpoint.isNotBlank() && endpoint != entry.name) add(endpoint)
                    if (selected) add(getString(R.string.custom_exit_current))
                }
                text = entry.name + if (details.isEmpty()) "" else "\n" + details.joinToString(" · ")
                setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodyMedium)
                setPadding(dp(12), dp(12), dp(12), dp(12))
                isClickable = true
                isFocusable = true
                background = androidx.appcompat.content.res.AppCompatResources.getDrawable(this@MainActivity, android.R.drawable.list_selector_background)
                setOnClickListener { activateCustomExit(entry, changed) }
                setOnLongClickListener {
                    showCustomExitActions(entry, changed)
                    true
                }
            }
            container.addView(row, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT))
        }
        container.addView(
            com.google.android.material.button.MaterialButton(
                this, null, com.google.android.material.R.attr.materialButtonOutlinedStyle
            ).apply {
                text = getString(R.string.sheet_add_custom)
                setOnClickListener {
                    leave()
                    reopenBackupSheetAfterCustomPick = reopenAfterCustomPick
                    addCustomExitFromSheet()
                }
            },
            wrap().apply { topMargin = dp(4) }
        )
        container.addView(
            com.google.android.material.button.MaterialButton(this, null, com.google.android.material.R.attr.materialButtonOutlinedStyle).apply {
                text = getString(R.string.reserve_title)
                setOnClickListener { showReserveExitSheet() }
            }, wrap().apply { topMargin = dp(4) }
        )
        return all.isNotEmpty() || live.isNotEmpty()
    }

    /**
     * Переключение на один из трёх: тот же путь, что и «Включить туннель», поэтому работает и когда
     * туннель уже поднят (он перезапускается), и когда выключен.
     */
    private fun switchToShortlist(entry: ConfigShortlist.Entry) {
        if (!tunnel.supported) {
            banner(getString(R.string.tunnel_unavailable), error = true)
            return
        }
        // Проверка выбранной точки уже идёт — второе нажатие ждёт её итога.
        if (probing) {
            banner(getString(R.string.tunnel_connecting_busy))
            return
        }
        val cfg = ConfigShortlist.config(entry)
        if (cfg == null) {
            // Испорченную запись не оставляем: иначе нажатие «переключиться» просто ничего не делает.
            // Переписываем весь список без неё — тройка другой сети должна остаться.
            val rest = runCatching { ConfigShortlist.load(this) }.getOrDefault(emptyList())
                .filter { !(ConfigShortlist.key(it) == ConfigShortlist.key(entry) && it.network == entry.network) }
            ConfigShortlist.saveAll(this, rest)
            renderShortlist()
            banner(getString(R.string.top3_broken), error = true)
            return
        }
        if (tunnel.isUp && ConfigShortlist.isActive(entry, prefs)) {
            banner(getString(R.string.top3_already))
            return
        }
        if (!ensureVpnPermission()) return
        TunnelDebug.stage("переключение из топа: ${entry.endpoint} · шум ${entry.junk}")
        // Туннель работает — сначала спрашиваем выбранную точку пробой рядом с ним, рабочий туннель
        // не трогая. В журнале 14:29 человек трижды выбирал точки, которые дозор уже полтора часа
        // видел молчащими: каждый раз туннель гас, три секунды ждал мёртвую точку и возвращался на
        // прежнюю, а на экране это выглядело как «переподключил ту же». Теперь молчащая точка
        // называется прямо, и рабочий туннель остаётся как был.
        if (tunnel.isUp && !connecting && !engine.running && prefs.featProbeBeforeSwitch) {
            val current = TunnelDebug.endpoint.trim().ifBlank { prefs.lastEndpoint }
            probing = true
            banner(getString(R.string.probe_checking, entry.endpoint))
            Thread {
                val code = runCatching { tunnel.probe(entry.endpoint, 6_000) }.getOrDefault(-1)
                runOnUiThread {
                    probing = false
                    if (!::binding.isInitialized) return@runOnUiThread
                    if (code == TunnelStatus.PROBE_SILENT || code == TunnelStatus.PROBE_CLOSED) {
                        failedPoints[pointKey(cfg)] = System.currentTimeMillis()
                        val msg = getString(
                            if (code == TunnelStatus.PROBE_CLOSED) R.string.probe_closed else R.string.probe_silent,
                            entry.endpoint,
                            current.ifBlank { "—" }
                        )
                        TunnelDebug.stage("переключение не начато: $msg")
                        banner(msg, error = true)
                        renderShortlist()
                        updateSimple()
                    } else {
                        // Ответила — или проверить не вышло (туннель как раз переподнимался): тогда
                        // переключаемся как раньше, но итог всё равно назовём честно.
                        banner(getString(R.string.top3_switching, entry.endpoint))
                        connectWithFallback(cfg, cfg)
                    }
                }
            }.apply { isDaemon = true; name = "warpscout-probe-ui" }.start()
            return
        }
        banner(getString(R.string.top3_switching, entry.endpoint))
        // Нажатая строка пробуется первой: раньше перебор начинался с «последнего сохранённого»
        // конфига, и нажатие на второй-третий вариант фактически игнорировалось.
        connectWithFallback(cfg, cfg)
    }

    // ------------------------------------------------ экспорт/сервер/каналы

    private val BLOCK_IDS get() = dev.warpscout.core.lists.AllowLists.bySide(dev.warpscout.core.lists.ListSide.BLOCK).map { it.id }.toSet()
    private val DIRECT_IDS get() = dev.warpscout.core.lists.AllowLists.bySide(dev.warpscout.core.lists.ListSide.DIRECT).map { it.id }.toSet()

    private fun exportButtonId(target: Int): Int = when (target) {
        1 -> R.id.btnTargetWg
        2 -> R.id.btnTargetClash
        3 -> R.id.btnTargetRoutes
        else -> R.id.btnTargetAmnezia
    }

    private fun confTargetOf(buttonId: Int): Int = when (buttonId) {
        R.id.btnTargetWg -> 1
        R.id.btnTargetClash -> 2
        R.id.btnTargetRoutes -> 3
        else -> 0
    }

    /**
     * Включить связанные приложения, когда выбран их список (например, список YouTube → приложение YouTube).
     * Ручной выбор сильнее: запомненное ручное снятие галочки не отменяем, а автоматическое включение
     * снимаем, если список перестал быть активным. Только в «Только выбранные» меняем состав пакетов.
     */
    private fun syncListLinkedApps(updateUi: Boolean = true): Boolean {
        if (appEntries.isEmpty()) return false
        // После явного сохранения панели «Туннели» состав приложений не переписываем вовсе
        // (1.10.51-beta4-10.5). Здесь собирался manual = «выбранные + приложения с выходом», и
        // приложение, у которого стоял выход («Второй выход» / «Всегда WARP»), снова получало
        // галочку: человек снимал её, выходил из панели, возвращался — и она стояла. Панель —
        // источник правды: что сохранили, то и остаётся, пока человек сам не поменяет.
        if (prefs.tunnelPanelChosen) {
            if (prefs.appsListAuto.isNotEmpty()) prefs.appsListAuto = emptySet()
            // Панель владеет галочками, но область адресного второго выхода всё равно нужно
            // пересчитывать: сохранение выбора не должно выключать связанные приложения.
            val active = buildSet {
                val lists = dev.warpscout.core.lists.AllowLists
                if (prefs.routesMode == 2 || browserHoldsRoutes()) {
                    addAll(prefs.allowBlockIds)
                    if (lists.ALL_BLOCKED_ID in prefs.allowBlockIds) addAll(lists.ALL_BLOCKED_CHILDREN)
                }
                if (prefs.secondExitOn) addAll(lists.activeSecondSources(prefs.allowBlockIds, prefs.secondSources))
            }
            val linked = appEntries.mapNotNull { app ->
                val service = AppServices.serviceOf(app.pkg) ?: return@mapNotNull null
                app.pkg.takeIf { service.lists.any { id -> id in active } }
            }.toMutableSet()
            AppServices.companionsFor(linked.toList()).forEach { joined ->
                if (appEntries.any { it.pkg == joined.companion.pkg }) linked += joined.companion.pkg
            }
            if (linked != prefs.appsListRouteScope) {
                prefs.appsListRouteScope = linked
                return true
            }
            return false
        }
        val priorAuto = prefs.appsListAuto
        val activeLists = buildSet {
            val lists = dev.warpscout.core.lists.AllowLists
            if (prefs.routesMode == 2 || browserHoldsRoutes()) {
                addAll(prefs.allowBlockIds)
                if (lists.ALL_BLOCKED_ID in prefs.allowBlockIds) addAll(lists.ALL_BLOCKED_CHILDREN)
            }
            if (prefs.secondExitOn) addAll(lists.activeSecondSources(prefs.allowBlockIds, prefs.secondSources))
        }
        val linked = LinkedHashSet<String>()
        appEntries.forEach { app ->
            val service = AppServices.serviceOf(app.pkg) ?: return@forEach
            if (service.lists.any { it in activeLists }) linked += app.pkg
        }
        val linkedServices = linked.toList()
        AppServices.companionsFor(linkedServices).forEach { joined ->
            if (appEntries.any { it.pkg == joined.companion.pkg }) linked += joined.companion.pkg
        }
        val nextScope = linked.toSet()
        val manualBase = prefs.appsSelected - priorAuto
        val manual = if (prefs.appsMode == Prefs.APPS_ONLY) manualBase + prefs.appExits.keys else manualBase
        val nextAuto = if (prefs.appsMode == Prefs.APPS_ONLY && !prefs.tunnelPanelChosen) {
            nextScope - manual - prefs.appsUnticked
        } else {
            emptySet()
        }
        val nextSelected = if (prefs.appsMode == Prefs.APPS_ONLY) manual + nextAuto else manual
        val changed = nextAuto != priorAuto || nextSelected != prefs.appsSelected || nextScope != prefs.appsListRouteScope
        if (!changed) return false
        prefs.appsListRouteScope = nextScope
        prefs.appsListAuto = nextAuto
        prefs.appsSelected = nextSelected
        runCatching { ServiceSettingsStore.syncFromPrefs(this) }
        if (updateUi && uiReady()) {
            rebuildAppsList()
            updateAppsState()
            updateTunnelSummary()
        }
        if (nextAuto != priorAuto) {
            val names = nextAuto.map { labelOfPackage(it) }.sortedBy { it.lowercase() }
            TunnelDebug.stage(
                "приложения по спискам: " + if (names.isEmpty()) "автоматические отметки сняты" else names.joinToString(", ")
            )
        }
        return true
    }

    /** Visible selector omits the former built-in preset; persisted route-mode IDs stay backward compatible. */
    private fun routeLabels(): List<String> = listOf(
        getString(R.string.route_all_dd),
        getString(R.string.route_lists_dd),
        getString(R.string.route_manual_dd)
    )

    private fun routeModeForSpinner(position: Int): Int = when (position.coerceIn(0, 2)) {
        1 -> 2 // sites from lists
        2 -> 3 // custom sites
        else -> 0 // all sites
    }

    private fun routeSpinnerPosition(mode: Int): Int = when (mode) {
        2 -> 1 // sites from lists
        3 -> 2 // custom sites
        else -> 0 // all sites (also maps legacy preset safely)
    }

    private val listExitButtons = LinkedHashMap<String, com.google.android.material.button.MaterialButton>()

    /** Небольшой выбор выхода у списка; это маршрут по доменам, а не отдельная запись приложения. */
    private fun listExitButton(id: String, isSecond: () -> Boolean, onPick: (Int) -> Unit) =
        com.google.android.material.button.MaterialButton(this).apply {
            val initSecond = isSecond()
            text = getString(if (initSecond) R.string.list_exit_second_short else R.string.list_exit_first_short)
            setTextSize(android.util.TypedValue.COMPLEX_UNIT_SP, 12f)
            minWidth = (68 * resources.displayMetrics.density).toInt()
            minHeight = (40 * resources.displayMetrics.density).toInt()
            val listTitle = dev.warpscout.core.lists.AllowLists.byId[id]?.title ?: id
            contentDescription = "$listTitle: " + getString(if (initSecond) R.string.list_exit_second else R.string.list_exit_first)
            setOnClickListener { anchor ->
                val curSecond = isSecond()
                val popup = androidx.appcompat.widget.PopupMenu(this@MainActivity, anchor)
                popup.menu.add(0, AppExit.WARP, 0, getString(R.string.list_exit_first))
                popup.menu.add(0, AppExit.SECOND, 1, getString(R.string.list_exit_second))
                popup.menu.setGroupCheckable(0, true, true)
                popup.menu.findItem(if (curSecond) AppExit.SECOND else AppExit.WARP)?.isChecked = true
                popup.setOnMenuItemClickListener { item ->
                    onPick(item.itemId)
                    true
                }
                popup.show()
            }
        }

    /**
     * Обновляет визуальное состояние галочек и кнопок «1-й / 2-й выход» для списков сайтов (вариант 2):
     * - если отмечен `all-blocked` («Russia all»), дочерние категории снимаются и блокируются
     *   (чтобы не дублировать домены на 1-м выходе), но их кнопки 1-й/2-й выход остаются активными
     *   (Minus-режим: можно перенести, например, OpenAI/Claude на 2-й выход с автоматическим вычитанием);
     * - если сам `all-blocked` отправлен на 2-й выход — кнопки дочерних категорий тоже блокируются
     *   в положении «2-й», так как весь Russia all уже идёт на 2-й выход.
     */
    private fun applyListsConflictState(
        checks: Map<String, MaterialCheckBox>,
        exits: Map<String, com.google.android.material.button.MaterialButton>,
        secondSet: Set<String>
    ) {
        val lists = dev.warpscout.core.lists.AllowLists
        val allBlockedOn = checks[lists.ALL_BLOCKED_ID]?.isChecked == true
        val allBlockedSecond = allBlockedOn && lists.ALL_BLOCKED_ID in secondSet
        lists.visibleBySide(dev.warpscout.core.lists.ListSide.BLOCK).forEach { list ->
            val cb = checks[list.id] ?: return@forEach
            val exitBtn = exits[list.id]
            val covered = allBlockedOn && lists.isCoveredByAllBlocked(list.id)
            if (covered) {
                cb.isChecked = false
                cb.isEnabled = false
                cb.alpha = 0.65f
                val inSecond = allBlockedSecond || list.id in secondSet
                cb.text = when {
                    allBlockedSecond -> "${list.title} (в Russia all · 2-й)"
                    inSecond -> "${list.title} (из Russia all → 2-й выход)"
                    else -> "${list.title} (входит в Russia all)"
                }
                if (exitBtn != null) {
                    exitBtn.isEnabled = !allBlockedSecond
                    exitBtn.alpha = if (allBlockedSecond) 0.5f else 1f
                    exitBtn.text = getString(if (inSecond) R.string.list_exit_second_short else R.string.list_exit_first_short)
                    exitBtn.contentDescription = list.title + ": " +
                        getString(if (inSecond) R.string.list_exit_second else R.string.list_exit_first)
                }
            } else {
                cb.isEnabled = true
                cb.alpha = 1f
                cb.text = list.title
                if (exitBtn != null) {
                    val inSecond = list.id in secondSet
                    exitBtn.isEnabled = true
                    exitBtn.alpha = 1f
                    exitBtn.text = getString(if (inSecond) R.string.list_exit_second_short else R.string.list_exit_first_short)
                    exitBtn.contentDescription = list.title + ": " +
                        getString(if (inSecond) R.string.list_exit_second else R.string.list_exit_first)
                }
            }
        }
    }

    private fun buildListsChecks() {
        binding.listsBlockBox.removeAllViews()
        binding.listsDirectBox.removeAllViews()
        listChecks.clear()
        listExitButtons.clear()
        val lists = dev.warpscout.core.lists.AllowLists
        val wantBlock = lists.normalizeBlockSelection(prefs.allowBlockIds)
        val wantDirect = prefs.allowDirectIds
        val displayLists = lists.visibleAll().sortedBy { if (it.id == lists.ALL_BLOCKED_ID) 0 else 1 }
        displayLists.forEach { list ->
            val isBlock = list.side == dev.warpscout.core.lists.ListSide.BLOCK
            val want = if (isBlock) wantBlock else wantDirect
            val box = if (isBlock) binding.listsBlockBox else binding.listsDirectBox
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = android.view.Gravity.CENTER_VERTICAL
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
                )
            }
            val cb = MaterialCheckBox(this).apply {
                text = list.title
                isChecked = list.id in want
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                setOnClickListener {
                    // Если включили `all-blocked` — снимаем дочерние категории (вариант 2).
                    if (list.id == lists.ALL_BLOCKED_ID && isChecked) {
                        lists.ALL_BLOCKED_CHILDREN.forEach { listChecks[it]?.isChecked = false }
                    }
                    // Отметили список — через туннель должны идти сайты из списков (с 1.10.31). В режиме
                    // браузера списки и так в деле — режим не трогаем (с 1.10.43, browserHoldsRoutes).
                    // С 1.10.51-beta4-10 пустой выбор — это именно «никаких списков»: сняли все
                    // галочки — значит так и надо, Russia all сама обратно не ставится.
                    val selectedBlock = lists.normalizeBlockSelection(
                        listChecks.filter { it.value.isChecked && it.key in BLOCK_IDS }.map { it.key }.toSet()
                    )
                    prefs.allowBlockIds = selectedBlock
                    prefs.allowDirectIds = listChecks.filter { it.value.isChecked && it.key in DIRECT_IDS }.map { it.key }.toSet()
                    applyListsConflictState(listChecks, listExitButtons, prefs.secondSources)
                    if (prefs.routesMode != 2 && !browserHoldsRoutes()) binding.spinnerRoutes.setSelection(routeSpinnerPosition(2))
                    syncListLinkedApps()
                    refreshRoutesState()
                    updateTunnelSummary()
                    markSettingsDirty(getString(R.string.dirty_lists))
                }
            }
            listChecks[list.id] = cb
            row.addView(cb)
            if (isBlock) {
                lateinit var exit: com.google.android.material.button.MaterialButton
                exit = listExitButton(list.id, { list.id in prefs.secondSources }) { rule ->
                    val next = prefs.secondSources.toMutableSet()
                    if (rule == AppExit.SECOND) next += list.id else next -= list.id
                    prefs.secondSources = next
                    applyListsConflictState(listChecks, listExitButtons, next)
                    syncListLinkedApps()
                    refreshRoutesState()
                    updateSecondState()
                    markSettingsDirty(getString(R.string.dirty_second_sources))
                }
                listExitButtons[list.id] = exit
                row.addView(exit)
            }
            box.addView(row)
        }
        applyListsConflictState(listChecks, listExitButtons, prefs.secondSources)
    }

    private fun refreshRoutesState() {
        val cached = lists.cached()
        val state = buildString {
            append(getString(R.string.routes_state_off, prefs.routesModeName(), getString(R.string.lists_cached, cached.size)))
            val age = cached.values.map { it.fetchedAt }.maxOrNull() ?: 0L
            if (age > 0L) append(" · ").append(dev.warpscout.core.lists.AllowLists.freshnessOf(age))
            // Сайты из списков в деле и в режиме браузера (с 1.10.43).
            val listsInUse = prefs.routesMode == 2 || browserHoldsRoutes()
            if (listsInUse && prefs.allowedIpsText.isBlank()) {
                append("\n").append(getString(R.string.routes_none_yet))
            } else if (listsInUse && prefs.listsBuiltSig != listsSignature()) {
                append("\n").append(getString(R.string.routes_lists_changed))
            }
            if (cached.isEmpty()) append("\n").append(getString(R.string.routes_download_hint))
        }
        binding.textRoutesState.text = state
    }

    /** Идёт «Обновить списки» — второй раз не запускаем. */
    @Volatile
    private var listsRefreshing = false

    /**
     * «Обновить списки» (с 1.10.43 — одна кнопка вместо «Скачать списки» и «Собрать маршруты»):
     * скачать свежие списки и сразу пересобрать по ним адреса — маршруты по спискам (если сайты из
     * списков в деле: «Только сайты из списков» или браузер — только к нужным сайтам) и сети
     * выбранных приложений. Туннель не трогаем: новые адреса поднимутся со следующим подключением,
     * сразу — по «Сохранить и применить» (оно увидит, что всё собрано, и только применит).
     *
     * Раньше скачанные списки не шли в дело, пока не нажмёшь ещё и «Собрать маршруты»: «Сохранить и
     * применить» пересобирает только несобранное или собранное под другие отметки. А «Собрать
     * маршруты» вдобавок ставило режим «Только сайты из списков» и этим выключало режим браузера.
     */
    private fun refreshLists() {
        if (listsRefreshing || preparingRoutes || browserPrepRunning) {
            toast(getString(R.string.lists_busy))
            return
        }
        runCatching { persistUi() }
        val ids = (lists.wantedIds(prefs) + DIRECT_IDS + prefs.appNetsLists()).distinct()
        listsRefreshing = true
        binding.btnRefreshLists.isEnabled = false
        binding.textRoutesState.setText(R.string.state_working)
        Thread {
            val res = lists.refresh(ids) { line -> runOnUiThread { sink().log(line) } }
            val useLists = prefs.routesMode == 2 || browserHoldsRoutes()
            val useApps = prefs.appNetsLists().isNotEmpty()
            var summary = ""
            val errors = ArrayList<String>()
            if (res.isSuccess && (useLists || useApps)) {
                runOnUiThread { if (uiReady()) binding.textRoutesState.setText(R.string.routes_expanding) }
                if (useLists) {
                    runCatching { buildListsSync() }
                        .onSuccess { summary = it }
                        .onFailure { errors += (it.message ?: it.javaClass.simpleName) }
                }
                if (useApps) {
                    runCatching { buildAppNetsSync() }
                        .onSuccess { ok -> if (!ok) errors += getString(R.string.app_nets_failed) }
                        .onFailure { errors += (it.message ?: it.javaClass.simpleName) }
                }
                // Сети приложений сервис берёт из снимка настроек — переписываем его сразу.
                runCatching { dev.warpscout.app.status.ServiceSettingsStore.syncFromPrefs(this) }
                TunnelDebug.stage(
                    "обновить списки: " + (if (summary.isNotEmpty()) "маршруты — $summary" else "маршруты по спискам не в деле") +
                        (if (errors.isNotEmpty()) "; не собралось: " + errors.joinToString("; ") else "")
                )
            }
            runOnUiThread {
                listsRefreshing = false
                if (!uiReady()) return@runOnUiThread
                runCatching {
                    binding.btnRefreshLists.isEnabled = true
                    res.onSuccess { n ->
                        when {
                            errors.isNotEmpty() -> banner(
                                getString(R.string.lists_rebuild_failed, n, ids.size, errors.joinToString("; ").take(160)),
                                error = true
                            )
                            useLists || useApps -> banner(
                                getString(
                                    R.string.lists_rebuilt, n, ids.size,
                                    summary.ifEmpty { getString(R.string.lists_rebuilt_apps) }
                                )
                            )
                            else -> toast(getString(R.string.lists_refreshed, n, ids.size))
                        }
                        updateServerNote()
                    }.onFailure { toast(getString(R.string.lists_failed, it.message ?: it.javaClass.simpleName)) }
                    refreshRoutesState()
                    updateTunnelSummary()
                    runCatching { sheetAutoRefresh?.invoke() }
                    runCatching { embeddedAutoRefresh?.invoke() }
                }.onFailure { t -> TunnelDebug.error("обновить списки: " + SafeMode.describe(t)) }
            }
        }.apply { isDaemon = true; name = "warpscout-lists" }.start()
    }

    /** Выбор сервера из отчёта: endpoint + шум + балл, как в таблице, только тапабельно. */
    private fun pickServerFromReport() {
        val report = engine.last?.report
        val cands = report?.candidates.orEmpty()
        if (cands.isEmpty()) {
            toast(getString(R.string.no_report_yet))
            return
        }
        val top = cands.take(12)
        val labels = (listOf(getString(R.string.server_auto_choice)) + top.map {
            getString(R.string.server_picked, it.config.endpoint.render(), it.junk.name, it.score)
        }).toTypedArray()
        android.app.AlertDialog.Builder(this)
            .setTitle(R.string.hint_server)
            .setItems(labels) { _, which ->
                if (which == 0) {
                    prefs.pinnedEndpoint = ""
                    prefs.pinnedJunk = ""
                    binding.editServer.setText("")
                    toast(getString(R.string.server_auto))
                } else {
                    val c = top[which - 1]
                    prefs.pinnedEndpoint = c.config.endpoint.render()
                    prefs.pinnedJunk = c.junk.name
                    binding.editServer.setText(c.config.endpoint.render())
                    toast(getString(R.string.server_picked, c.config.endpoint.render(), c.junk.name, c.score))
                }
                updateServerNote()
            }
            .setNegativeButton(R.string.close_label, null)
            .show()
    }

    private fun updateServerNote() {
        val cfg = exportConfig() ?: return
        binding.textBest.text = getString(
            R.string.best_endpoint, cfg.endpoint.render(), cfg.junk.name,
            engine.last?.report?.best?.score ?: 0
        ) + "\n" + ConfigComposer.explain(cfg, prefs)
    }

    // ------------------------------------------- туннель: перебор и смена точки входа

    /**
     * Подключение с перебором точек входа.
     *
     * Один endpoint — одна точка отказа: если именно эта точка не отвечает (у Cloudflare их много,
     * и часть адресов в конкретной сети режется), «туннель не поднимается» и объяснений нет.
     * Поэтому пробуем по очереди: текущая точка → последняя доказанно рабочая → точки из последнего
     * скана → запасные anycast-адреса Cloudflare на разных портах. Поднялась — она и запоминается.
     */
    private fun toggleTunnel() {
        if (!tunnel.supported) {
            banner(getString(R.string.tunnel_unavailable), error = true)
            return
        }
        // Идёт перебор точек — кнопка его отменяет. Раньше она была неактивна до конца перебора.
        if (connecting) {
            requestConnectCancel()
            return
        }
        // «Выключить» — и когда туннель работает, и когда сервис его держит в ожидании повтора:
        // раньше в ожидании кнопка звала «Включить», и выключить переподключения было нечем.
        if (tunnel.isUp || tunnel.active) {
            // Выключает человек: сервис запомнит это и сам туннель больше не включит.
            tunnel.stopByUser()
            secondSetupUntil = 0L
            tunnelStartedAtLocal = 0L
            binding.btnTunnel.setText(R.string.btn_tunnel_on)
            renderShortlist()
            banner(getString(R.string.banner_stopped))
            return
        }
        val cfg = currentConfig()
        if (cfg == null) {
            // Конфигурации ещё нет — первый запуск или всё стёрли. Раньше кнопка отвечала тостом
            // «сначала выполните подбор», человек жал её ещё раз и только потом догадывался, что
            // нужная кнопка ниже. Теперь она делает то, чего от неё ждут: ищет точку и подключается.
            if (!tunnel.supported) {
                banner(getString(R.string.tunnel_unavailable), error = true)
                return
            }
            banner(getString(R.string.banner_no_config_scanning))
            animateShield()
            startScan(autoConnect = true, mode = firstScanMode(), source = "кнопка «Включить» (нет конфига)")
            return
        }
        // Битый ключ аккаунта: журнал Samsung, 07.12, 17:49:23 — «PrivateKey не разбирается как
        // base64 или короче 32 байт», подсказка «нажми «Включить туннель» ещё раз». Человеку здесь
        // делать нечего: ключ получаем заново сами и подключаемся (beta4-10.44).
        if (!KeySource.looksLikeCurve25519(cfg.account.privateB64)) {
            refreshKeyThenConnect(cfg)
            return
        }
        if (!ensureVpnPermission()) return
        connectWithFallback(cfg)
    }

    /**
     * Ключ аккаунта негоден — берёт свежий и сразу подключается (beta4-10.44).
     *
     * Раньше в этом случае туннель просто не поднимался, а человеку предлагалось нажать кнопку
     * ещё раз: сколько ни нажимай, ключ из сохранённого конфига другим не станет. Теперь один
     * запрос к генератору — и подключение идёт обычным путём.
     */
    private fun refreshKeyThenConnect(broken: WarpConfig) {
        if (connecting) {
            banner(getString(R.string.tunnel_connecting_busy))
            return
        }
        banner(getString(R.string.banner_key_refresh))
        animateShield()
        val vault = KeyVault(this)
        Thread {
            val fresh = runCatching {
                KeySource(
                    http = dev.warpscout.core.net.HttpClient(timeoutMs = 4000),
                    store = vault.accountStore(),
                    config = dev.warpscout.core.keys.KeySourceConfig()
                ).fetchFresh()
            }.getOrNull()
            runOnUiThread {
                if (fresh == null) {
                    banner(getString(R.string.banner_key_refresh_failed), error = true)
                    return@runOnUiThread
                }
                TunnelDebug.stage("ключ аккаунта был негодным — взял свежий и подключаюсь")
                connectWithFallback(broken.copy(account = fresh))
            }
        }.apply { isDaemon = true }.start()
    }

    /**
     * «Отменить подключение». Сам туннель гасит поток перебора — он единственный, кто шлёт старты,
     * поэтому после его «Выключить» никакой старт следующей точки уже не придёт.
     */
    private fun requestConnectCancel() {
        if (!connecting || connectCancel) return
        connectCancel = true
        secondSetupUntil = 0L
        binding.btnTunnel.isEnabled = false
        binding.btnTunnel.setText(R.string.btn_connect_cancelling)
    }

    private fun connectWithFallback(base: WarpConfig, preferred: WarpConfig? = null) {
        if (connecting) {
            // Молча игнорировать нельзя: со стороны это выглядит как «кнопка не работает».
            banner(getString(R.string.tunnel_connecting_busy))
            return
        }
        // Пока идёт подбор, подключаться нельзя: подбор перед замерами гасит туннель, и любая
        // попытка подъёма в это время обречена — плюс перегруженный процесс не успевает вызвать
        // startForeground() за отведённые пять секунд, за что система убивает приложение.
        if (engine.running) {
            banner(getString(R.string.connect_busy_scan))
            // И в журнал (с 1.10.52.11): без этой строки «мёртвый» клик по точке во время подбора
            // не оставлял следа — в журнале 10.12 14:25:41 видно «переключение из топа» и тишину.
            TunnelDebug.stage("подключение отложено: идёт подбор — перебор не начат")
            return
        }
        animateShield()
        val candidates = tunnelCandidates(base, preferred)
        if (candidates.isEmpty()) return noConfig()
        // На какой точке туннель работал до переключения: если выбранная не поднимется, итог
        // называем честно — «работает прежняя», а не просто «туннель поднят».
        val liveBefore = if (tunnel.isUp) TunnelDebug.endpoint.trim() else ""
        // Очередь целиком — в журнал. Вопрос «куда он вообще лезет» должен иметь ответ в тексте, а
        // не в чтении исходников: первая строка всегда человеку (выбранная или проверенная точка).
        TunnelDebug.stage(
            "перебор ${candidates.size}: " +
                candidates.joinToString(", ") { it.endpoint.render() + "/" + it.junk.name }
        )
        // Очередь отдаём и процессу туннеля: если после смены сети точка перестанет отвечать,
        // сервис сам возьмёт следующую, а не будет трижды стучаться в мёртвую и сдаваться.
        prefs.failoverQueue = candidates.map { it.endpoint.render() }
        runCatching { ServiceSettingsStore.syncFromPrefs(this) }
        val savedFirst = savedConfig()?.takeIf { it.endpoint == candidates.first().endpoint }
        connecting = true
        connectCancel = false
        // С этой минуты любое ручное «Выключить» (плитка, «Отключить» в уведомлении) — сигнал
        // остановить перебор: сервис ставит отметку времени, и она новее этой.
        val connectMark = System.currentTimeMillis()
        // Кнопка во время перебора — «Отменить подключение», а ход перебора — в строке состояния.
        binding.btnTunnel.isEnabled = true
        binding.btnTunnel.setText(R.string.btn_connect_cancel)
        val statusBefore: CharSequence = binding.textStatus.text
        startTunnelPolling()
        Thread {
            // Если туннель уже поднят (переподключение по «Сохранить и применить»), сначала гасим
            // текущую сессию: иначе сервис ответит «уже поднимается» и попытки пройдут впустую.
            val preStopped = tunnel.isUp || tunnel.active
            if (preStopped) {
                runCatching { tunnel.stop() }
                runCatching { tunnel.waitStopped(3000) }
                // Сеть пару секунд «отходит» от разобранного туннеля: маршрут по умолчанию уже не
                // tun, но ещё не всегда готов. Первая точка сразу после этого молчала чаще других
                // (журнал 10.12 14:24–14:25: минуту назад рабочий 8.6.112.6:5279 не ответил ни на
                // одну из 5 инициаций за 2600 мс, а 14:26 та же сеть взяла точку за 204 мс).
                runCatching { Thread.sleep(POST_TEARDOWN_SETTLE_MS) }
            }
            // Выключили ли туннель руками после начала перебора. Снимок читаем с диска (его пишет
            // процесс сервиса), но не чаще раза в 400 мс: ожидание подъёма спрашивает каждые 150 мс.
            var manualStop = false
            var manualCheckedAt = 0L
            fun stopRequested(fresh: Boolean = false): Boolean {
                if (connectCancel || manualStop) return true
                val now = System.currentTimeMillis()
                if (fresh || now - manualCheckedAt >= 400L) {
                    manualCheckedAt = now
                    val at = runCatching { TunnelStatusBus.read(this@MainActivity)?.stoppedByUserAt }.getOrNull() ?: 0L
                    manualStop = at >= connectMark
                }
                return manualStop
            }
            var winner: WarpConfig? = null
            val failures = StringBuilder()
            var preferredWhy = ""
            // Контрольный повтор, если молчали ВСЕ точки (с 1.10.52.11): «сеть молчит» бывает
            // минутной просадкой после разбора туннеля, а не блокировкой. Одна из точек работала
            // меньше минуты назад — ждём несколько секунд и пробуем её ещё раз, и только потом
            // объявляем «сетевую блокировку»/авто-подбор.
            var controlTried = false
            // Внимание: здесь НЕЛЬЗЯ проверять cancelled — это флаг отмены скана. Он остаётся true
            // после любого нажатия «Стоп» и раньше тихо обрывал подключение на первой же итерации.
            for ((i, cfg) in candidates.withIndex()) {
                if (winner != null) break
                // Выключили во время перебора — следующую точку не стартуем. Раньше перебор шёл
                // дальше, а новый старт снимал отметку «выключил сам»: туннель включался вопреки
                // человеку, выключившему его плиткой или из уведомления.
                if (stopRequested(fresh = true)) break
                val n = i + 1
                runOnUiThread {
                    if (!::binding.isInitialized) return@runOnUiThread
                    // Строка «что сейчас делаю» под кнопкой упрощённого экрана (с 1.10.30).
                    connectActivityText = getString(R.string.simple_act_try, n, candidates.size, cfg.endpoint.render())
                    updateSimple()
                    binding.textStatus.text = if (n == 1 && savedFirst != null && cfg.endpoint == savedFirst.endpoint) {
                        getString(R.string.tunnel_connecting_saved, cfg.endpoint.render())
                    } else {
                        getString(R.string.tunnel_trying, n, candidates.size, cfg.endpoint.render())
                    }
                }
                TunnelDebug.stage("точка $n/${candidates.size}: ${cfg.endpoint.render()}, шум ${cfg.junk.name}")
                // На H+/3G/2G сервис ждёт рукопожатия до 5,4 с — не обрубаем попытку интерфейсом
                // раньше (с 1.10.51-beta4-4); если сервис сдастся раньше, startAndAwait выйдет сам.
                // Первой точке после остановки туннеля даём ещё пару секунд (с 1.10.52.11): сеть
                // в этот момент только перестраивает маршруты, и обычные 5 с поджимали.
                var awaitMs = if (NetIdentity.isSlowRadio(NetIdentity.currentRadio(this))) 7_500 else 5_000
                if (i == 0 && preStopped) awaitMs += POST_TEARDOWN_SETTLE_MS.toInt()
                val ok = runCatching { tunnel.startAndAwait(cfg, awaitMs, connectMark) { stopRequested() } }.getOrDefault(false)
                if (stopRequested(fresh = true)) break
                if (ok) {
                    winner = cfg
                    break
                }
                val why = tunnel.lastError() ?: getString(R.string.no_answer)
                if (i == 0 && preferred != null) preferredWhy = why
                failedPoints[pointKey(cfg)] = System.currentTimeMillis()
                if (failures.isNotEmpty()) failures.append("; ")
                failures.append("${cfg.endpoint.render()} — $why")
                // Гасим неудачную попытку и ДОЖИДАЕМСЯ фактической остановки: сервис
                // асинхронный, и без ожидания следующий старт упирался в «уже поднимается».
                runCatching { tunnel.stop() }
                runCatching { tunnel.waitStopped(2500) }
            }
            var cancelled = stopRequested(fresh = true)
            if (!cancelled && winner == null && !controlTried) {
                // Ни одна точка не ответила. Если какая-то из очереди работала в последнюю минуту,
                // это сильнее похоже на просадку сети после разбора туннеля, чем на её блокировку:
                // ждём несколько секунд и даём ей контрольную попытку (журнал 10.12: «сетевая
                // блокировка» в 14:25 снималась сама через минуту-две). «Работала недавно» — это
                // последняя подобранная точка свежего подбора или прежняя точка живого туннеля.
                val recentMark = System.currentTimeMillis() - RECENT_WORKING_MS
                val control = candidates.firstOrNull {
                    failedPoints[pointKey(it)] == null &&
                        (prefs.lastTunedAt >= recentMark && prefs.lastTunedEndpoint == it.endpoint.render() ||
                            liveBefore.isNotBlank() && liveBefore == it.endpoint.render())
                }
                if (control != null) {
                    controlTried = true
                    TunnelDebug.stage(
                        "все точки молчат, но ${control.endpoint.render()} работал меньше минуты назад — " +
                            "контрольная попытка через ${CONTROL_RETRY_WAIT_MS / 1000} с"
                    )
                    runOnUiThread {
                        if (!::binding.isInitialized) return@runOnUiThread
                        connectActivityText = getString(R.string.simple_act_try, 1, 1, control.endpoint.render())
                        updateSimple()
                        binding.textStatus.text = getString(R.string.tunnel_trying, 1, 1, control.endpoint.render())
                    }
                    runCatching { Thread.sleep(CONTROL_RETRY_WAIT_MS) }
                    if (!stopRequested(fresh = true)) {
                        val awaitMs = if (NetIdentity.isSlowRadio(NetIdentity.currentRadio(this))) 7_500 else 5_000
                        val ok = runCatching { tunnel.startAndAwait(control, awaitMs, connectMark) { stopRequested() } }
                            .getOrDefault(false)
                        if (ok && !stopRequested(fresh = true)) {
                            winner = control
                            TunnelDebug.stage("контрольная попытка удалась: ${control.endpoint.render()}")
                        } else {
                            failedPoints[pointKey(control)] = System.currentTimeMillis()
                            runCatching { tunnel.stop() }
                            runCatching { tunnel.waitStopped(2500) }
                        }
                    }
                }
            }
            cancelled = stopRequested(fresh = true)
            if (cancelled) {
                if (connectCancel) {
                    // «Отменить подключение»: текущую попытку гасим как ручное выключение — сервис
                    // запомнит, что выключил человек, и сам туннель не включит. Шлёт его этот же
                    // поток, единственный, кто шлёт старты, — так «Выключить» гарантированно последнее.
                    runCatching { tunnel.stopByUser() }
                    TunnelDebug.stage("подключение отменено кнопкой — следующие точки не пробую")
                } else {
                    // Выключили плиткой или из уведомления: сервис это уже сделал. Старт, который
                    // мог разминуться с выключением, сервис пропустит сам (он новее отметки начала).
                    TunnelDebug.stage("туннель выключен вручную во время перебора — следующие точки не пробую")
                }
            }
            val used = if (cancelled) null else winner
            runOnUiThread {
                connecting = false
                connectCancel = false
                connectActivityText = ""
                if (!::binding.isInitialized) return@runOnUiThread
                binding.btnTunnel.isEnabled = true
                binding.textStatus.text = statusBefore
                // Опрос оставляем, пока экран на виду (его остановит onPause): раньше он гас здесь, и
                // кнопка до следующего возврата в приложение не замечала, что сервис сделал сам.
                if (screenResumed) startTunnelPolling() else stopTunnelPolling()
                updateTunnelButton()
                updateTunnelDiagnostics()
                if (cancelled) {
                    // Сервис ещё может не успеть сообщить, что выключился: подпись ставим сразу.
                    binding.btnTunnel.setText(R.string.btn_tunnel_on)
                    renderShortlist()
                    banner(getString(R.string.banner_connect_cancelled))
                } else if (used != null) {
                    prefs.endpointCursor = 0
                    prefs.lastConfigText = runCatching { WgConf.render(used) }.getOrDefault("")
                    prefs.lastEndpoint = used.endpoint.render()
                    // Какой строке из топа соответствует работающий туннель (точка + профиль шума).
                    prefs.shortlistActive = used.endpoint.render() + "|" + used.junk.name
                    tunnelStartedAtLocal = System.currentTimeMillis()
                    exitRegion = ""
                    renderShortlist()
                    updateEndpointNote()
                    val chosen = preferred?.endpoint?.render()
                    if (chosen != null && chosen != used.endpoint.render()) {
                        // Выбранная точка не поднялась, поднялась другая: так и говорим. Раньше здесь
                        // было «Туннель поднят: <прежняя>», и выбор выглядел проигнорированным.
                        val why = preferredWhy.ifBlank { getString(R.string.no_answer) }.take(90)
                        val msg = getString(
                            if (used.endpoint.render() == liveBefore) R.string.switch_fell_back else R.string.switch_fell_back_other,
                            chosen, why, used.endpoint.render()
                        )
                        TunnelDebug.stage("выбранная точка $chosen не поднялась — работает ${used.endpoint.render()}")
                        banner(msg, error = true)
                    } else {
                        banner(getString(R.string.banner_connect_ok, used.endpoint.render()))
                    }
                    // Бекап «на всякий случай»: после каждого удачного подключения, молча.
                    runCatching { Backup.saveAsync(this, getString(R.string.backup_note_connected, used.endpoint.render())) }
                    // Ручное подключение тоже наполняет кеш: следующая «Подбор» начнётся с этой точки.
                    runCatching { TuningCache.save(this, used.endpoint, used.junk.name) }
                    probeExitRegion()
                    // Второй выход: страна выхода — когда он поднимется; адреса — если устарели.
                    scheduleSecondCheck()
                    refreshSecondIfStale()
                } else {
                    TunnelDebug.error(
                        getString(R.string.no_candidates_up, candidates.size),
                        failures.toString().take(300) +
                            " · " + getString(R.string.tunnel_failed_hint)
                    )
                    // Ни одна известная точка не заработала — подбираем новые сами и подключаемся
                    // к лучшей. Человек нажал «Включить», а не «разберись с точками»: одна кнопка
                    // должна доводить дело до конца. Не чаще раза в 10 минут — без кругов.
                    val sinceScan = System.currentTimeMillis() - prefs.lastTunedAt
                    if (tunnel.supported && !engine.running && sinceScan > AUTO_RESCAN_GAP_MS) {
                        TunnelDebug.stage("известные точки не работают — подбираю новые и подключусь к лучшей")
                        prefs.endpointCursor = prefs.endpointCursor + 1
                        banner(getString(R.string.banner_auto_rescan))
                        runCatching { startScan(autoConnect = true, source = "авто-подбор после молчания точек") }
                        return@runOnUiThread
                    }
                    updateEndpointNote()
                    // «Не получилось» — на первой вкладке, а не всплывающей плашкой поверх любой вкладки.
                    prefs.endpointCursor = prefs.endpointCursor + 1
                    // В панель — только последняя причина: полный список из пяти точек в неё не
                    // влезает и обрезается на полуслове. Всё остальное уже в журнале.
                    banner(
                        getString(
                            R.string.banner_connect_failed,
                            candidates.size,
                            failures.toString().substringAfterLast("; ").take(160)
                        ),
                        error = true
                    )
                    showPage(TAB_START)
                }
            }
        }.apply { isDaemon = true; name = "warpscout-connect" }.start()
    }

    /**
     * Правка настроек больше не переподключает туннель сама: сначала пользователь нажимает
     * «Сохранить и применить» на соответствующей вкладке. Здесь только напоминание об этом.
     */
    private fun markSettingsDirty(why: String) {
        if (suppressSettingsReconnect) return
        TunnelDebug.stage("изменено: $why (не применено)")
        // Включили второй выход — бета тут же ставит «второй выход по умолчанию» (applySecondDefaults) и
        // говорит об этом плашкой: «есть несохранённые изменения» её не затирает, а дописывается.
        val recent = secondDefaultsBanner?.takeIf { System.currentTimeMillis() - secondDefaultsBannerAt < 2_000L }
        banner(if (recent != null) recent + "\n" + getString(R.string.banner_unsaved) else getString(R.string.banner_unsaved))
    }

    private var dirtyLater: Runnable? = null

    /**
     * То же для полей со списками сайтов: отмечаем, когда человек перестал печатать. Иначе каждая
     * буква писала бы в журнал «изменено…» — в журнале 2122 так набралось девять строк подряд.
     */
    private fun markSettingsDirtyLater(why: String) {
        if (suppressSettingsReconnect) return
        dirtyLater?.let { tunnelHandler.removeCallbacks(it) }
        val r = Runnable {
            dirtyLater = null
            if (uiReady()) runCatching { markSettingsDirty(why) }
        }
        dirtyLater = r
        tunnelHandler.postDelayed(r, 1500L)
    }

    /**
     * «Сохранить и применить»: сохраняем экран в Prefs и — если туннель поднят — переподключаем
     * его с новыми настройками (до трёх попыток). Если туннель не поднят, применять нечего:
     * настройки вступят в силу при следующем подключении.
     */
    private fun saveAndApply(why: String, upText: String? = null, downText: String? = null) {
        persistUi()
        // Сервис (процесс туннеля) читает общий снимок настроек: при переподключении по сети он
        // должен взять новые маршруты, даже если туннель сейчас выключен и подключения отсюда нет.
        runCatching { ServiceSettingsStore.syncFromPrefs(this) }
        updateServerNote()
        refreshRoutesState()
        setConfigPreview(runCatching { exportConfig()?.let { currentConfigText(it) } }.getOrNull().orEmpty())
        if (tunnel.supported && (tunnel.isUp || tunnel.active)) {
            val cfg = currentConfig()
            if (cfg == null) {
                banner(getString(R.string.banner_saved_only))
                return
            }
            banner(upText ?: getString(R.string.banner_applying))
            Thread {
                runCatching { tunnel.stop() }
                runCatching { tunnel.waitStopped(3000) }
                tunnelStartedAtLocal = 0L
                exitRegion = ""
                runOnUiThread {
                    binding.btnTunnel.setText(R.string.btn_tunnel_on)
                    connectWithFallback(cfg)
                }
            }.apply { isDaemon = true; name = "warpscout-apply" }.start()
        } else {
            banner(downText ?: getString(R.string.banner_saved_only))
        }
    }

    /**
     * «Сохранить и отправить»: конфиг собирается с текущими настройками (включая AllowedIPs —
     * то есть CIDR вписаны жёстко), сохраняется в «Загрузки» и отдаётся в «Поделиться». Туннель
     * при этом не трогаем: это режим «сделать конфиг для других / для другого клиента».
     */
    private fun saveAndSend() {
        persistUi()
        val cfg = exportConfig()
        if (cfg == null) {
            noConfig()
            return
        }
        val text = currentConfigText(cfg)
        val name = runCatching { ConfigComposer.fileName(cfg, prefs) }.getOrDefault("warpscout.conf")
        val path = runCatching { ConfigFiles.saveToDownloads(this, cfg, text, name) }.getOrNull()
        setConfigPreview(text)
        if (path == null) {
            banner(getString(R.string.err_no_config), error = true)
            return
        }
        flashSaved(binding.btnSaveAndSend)
        lastConfigFile = runCatching { File(ConfigFiles.dir(this, "configs"), name).takeIf { it.exists() } }
            .getOrNull() ?: lastConfigFile
        banner(getString(R.string.banner_sent, path))
        val file = runCatching { ConfigFiles.write(this, cfg, text, name) }.getOrNull()
        if (file != null) {
            lastConfigFile = file
            runCatching { startActivity(ConfigFiles.shareIntent(this, file)) }
                .onFailure { toast(getString(R.string.share_failed)) }
        } else toast(getString(R.string.share_failed))
    }

    /** Сохранение принято: показываем короткое подтверждение прямо на нажатой кнопке. */
    private fun runSaveAction(button: MaterialButton, action: () -> Unit) {
        runCatching(action)
            .onSuccess { flashSaved(button) }
            .onFailure { t ->
                TunnelDebug.error("сохранение настроек: " + SafeMode.describe(t))
                banner(getString(R.string.banner_ui_error, SafeMode.describe(t)), error = true)
            }
    }

    private fun flashSaved(button: MaterialButton) {
        buttonFeedbackResets.remove(button)?.let(button::removeCallbacks)
        val original = buttonFeedbackOriginals.getOrPut(button) { button.text }
        button.setText(R.string.feedback_saved)
        val reset = Runnable {
            if (button.text == getString(R.string.feedback_saved)) button.text = original
            buttonFeedbackResets.remove(button)
            buttonFeedbackOriginals.remove(button)
        }
        buttonFeedbackResets[button] = reset
        button.postDelayed(reset, 1_700L)
    }

    /** Сообщение внизу первой вкладки вместо всплывающей плашки. Ошибки висят до следующего действия. */
    /**
     * Отчёт об аварийном завершении прямо на главном экране (beta4-10.23).
     *
     * Открывается сам при первом запуске после падения — человеку не нужно искать журнал, которого
     * он может не открыть, если приложение вылетает снова. Дальше отчёт остаётся доступным с красной
     * плашки: она не исчезает сама и открывает тот же отчёт по нажатию.
     */
    /**
     * Шаг построения экрана с замером времени в журнале (beta4-10.24).
     *
     * Нужен из-за жалобы «закрывается при нажатии»: если экран строится несколькими секундами
     * подряд, система считает приложение зависшим и закрывает его. Тогда в журнале должно быть
     * видно, какой именно шаг столько занял, — иначе остаётся только гадать.
     */
    private fun step(name: String, block: () -> Unit) {
        val started = System.currentTimeMillis()
        LifeBeat.step = name
        try {
            block()
        } catch (t: Throwable) {
            TunnelDebug.error("шаг «$name» не удался: " + SafeMode.describe(t))
        } finally {
            val ms = System.currentTimeMillis() - started
            LifeBeat.step = ""
            if (ms >= 60) TunnelDebug.stage("экран: шаг «$name» — $ms мс")
        }
    }

    /**
     * Шаг, отложенный на следующий кадр (beta4-10.24): главный поток между шагами успевает
     * обработать нажатия, поэтому длинный запуск больше не выглядит как зависание.
     */
    private fun postStep(name: String, block: () -> Unit) {
        tunnelHandler.post {
            if (isFinishing || isDestroyed) return@post
            step(name, block)
        }
    }

    /**
     * Туннель выключился сам или его закрыли (beta4-10.25).
     *
     * Снимок сервиса с сердцебиением уже умеет отличать «выключен человеком» от «процесс убит
     * системой» ([dev.warpscout.app.status.TunnelStatusBus.death]). Раньше это была одна строка
     * состояния; теперь к ней добавляется объяснение и действие: если приложение не исключено из
     * оптимизации батареи, телефон выгрузит его снова — и ночью, и через час.
     */
    private fun explainKilledIfAny() {
        if (!uiReady()) return
        if (TunnelStatusBus.death != TunnelStatusBus.DEATH_KILLED) return
        if (BatteryFree.ignored(this)) {
            TunnelDebug.stage("сервис закрыла система; ограничение батареи для приложения уже снято")
            return
        }
        TunnelDebug.stage("сервис закрыла система, а ограничение батареи включено — предлагаю снять")
        banner(getString(R.string.banner_killed_battery), error = true) { askBatteryFree() }
    }

    private fun askBatteryFree() {
        runCatching {
            com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
                .setTitle(R.string.battery_free_title)
                .setMessage(R.string.battery_free_text)
                .setPositiveButton(R.string.battery_free_open) { _, _ -> BatteryFree.request(this) }
                .setNegativeButton(R.string.battery_free_later, null)
                .show()
        }.onFailure { t -> TunnelDebug.error("окно про ограничение батареи не открылось: " + SafeMode.describe(t)) }
    }

    /**
     * Прошлое падение — строкой и стеком в журнал, и только туда (beta4-10.30, просьба 07.12).
     *
     * История: в beta4-10.23 причину вынесли на главный экран, потому что после краха не открывался
     * журнал. Теперь приложение стартует стабильно, а сообщение о крахе на старте стало помехой:
     * человек закрыл приложение сам, открыл снова — и получил «прошлый запуск завершился падением»,
     * хотя ничего не падало. Поэтому на экране об этом больше ни слова: причина остаётся в журнале
     * («✗ прошлый запуск завершился падением» + стек) и целиком в выгруженном журнале — раздел
     * «падения» (см. [exportJournal]).
     *
     * [interrupted] — уже прочитанный «тихий» обрыв прошлого запуска (его нельзя читать после отметки
     * о новом запуске, см. onCreate).
     */
    private fun logCrashIfAny(interrupted: String?) {
        // Сначала — падение с исключением (есть стек). Если его не было, но прошлый запуск оборвался
        // без штатного закрытия, в журнал идёт и это: именно такой случай человек описывает как
        // «закрылось, а в журнале ничего».
        val crashed = runCatching { CrashLog.fullReport(this) }.getOrNull()
        val report = crashed ?: interrupted ?: return
        val firstLine = report.lineSequence().drop(4).firstOrNull { it.isNotBlank() }.orEmpty()
        // Именно problem, а не error: строка должна остаться в журнале, но не становиться «последней
        // ошибкой туннеля» — иначе старый крах висел бы в строке состояния как сбой подключения.
        TunnelDebug.problem("прошлый запуск завершился падением", firstLine.take(160))
        // Причина стеком — тоже в журнал: экран об аварии молчит, разобрать её можно только по
        // выгруженному журналу. Двадцать строк хватает, чтобы увидеть место падения, и не превращает
        // журнал в простыню.
        runCatching {
            report.lineSequence().drop(4)
                .filter { it.isNotBlank() }
                .take(CRASH_STACK_LINES)
                .forEach { TunnelDebug.note(it.take(200)) }
        }
        if (crashed != null) runCatching { CrashLog.markAutoShown(this) }
    }

    private fun banner(text: String, error: Boolean = false, onClick: (() -> Unit)? = null) {
        if (!::binding.isInitialized) return
        binding.textBanner.text = text
        binding.textBanner.setTextColor(
            androidx.core.content.ContextCompat.getColor(this, if (error) R.color.state_error else R.color.state_ok)
        )
        binding.cardBanner.visibility = View.VISIBLE
        // Плашка с действием (например, «разрешить работу в фоне») не гаснет и выполняет его по
        // нажатию; у остальных сообщений действия нет — иначе человек ткнул бы в «ничего».
        binding.cardBanner.isClickable = onClick != null
        binding.cardBanner.setOnClickListener(onClick?.let { action -> View.OnClickListener { action() } })
        // То же сообщение — строкой над плитками упрощённого экрана: панель вкладки «Главная» там
        // не видна, а «точка не отвечает — оставил текущую» человек должен прочитать.
        runCatching {
            val m = binding.simple.simpleMessage
            m.text = text
            m.setTextColor(
                androidx.core.content.ContextCompat.getColor(this, if (error) R.color.state_error else R.color.state_ok)
            )
            m.visibility = View.VISIBLE
            // На упрощённом экране та же плашка с тем же действием: с него приложение чаще всего и
            // запускают, и «точка не отвечает» человек должен прочитать именно здесь.
            m.isClickable = onClick != null
            m.setOnClickListener(onClick?.let { action -> View.OnClickListener { action() } })
        }
        bannerShownAt = System.currentTimeMillis()
        bannerIsError = error
        tunnelHandler.removeCallbacks(bannerHide)
        if (!error) tunnelHandler.postDelayed(bannerHide, BANNER_MS)
    }

    private val bannerHide = Runnable {
        if (::binding.isInitialized) {
            binding.cardBanner.visibility = View.GONE
            runCatching { binding.simple.simpleMessage.visibility = View.GONE }
        }
    }

    private fun hideBanner() {
        tunnelHandler.removeCallbacks(bannerHide)
        if (::binding.isInitialized) {
            binding.cardBanner.visibility = View.GONE
            runCatching { binding.simple.simpleMessage.visibility = View.GONE }
        }
    }

    /** Wi-Fi / мобильная / Ethernet по активной сети — ключ для памяти рабочих точек. */
    private fun netKindNow(): String = runCatching {
        val cm = getSystemService(android.net.ConnectivityManager::class.java)
            ?: return@runCatching ""
        val caps = cm.getNetworkCapabilities(cm.activeNetwork ?: return@runCatching "")
            ?: return@runCatching ""
        when {
            caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
            caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR) -> "мобильная"
            caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_ETHERNET) -> "Ethernet"
            else -> ""
        }
    }.getOrDefault("")

    /**
     * Очередь точек входа для перебора.
     *
     * Порядок — от «доказано в этой сети» к «догадка»:
     * 0) нажатая человеком строка топ-3 (если подключение начато с неё);
     * 1) конфиг, который работал последним;
     * 2) все точки из последнего подбора — единственный список, где handshake уже проходил;
     * 3) текущие настройки;
     * 4) разные anycast-адреса Cloudflare на разных портах, с ротацией от попытки к попытке;
     * 5) два «чистых» варианта — без мусорных пакетов и без IPv6-адреса на интерфейсе.
     *
     * Это же и есть ответ на «предлагает три варианта, а пробует другие»: раньше пункта 2 здесь не
     * было вообще, и проверенные подбором точки в перебор не попадали. Плюс точки, которые только
     * что не поднялись, уезжают в конец очереди — второй перебор не должен повторять первый.
     */
    private fun tunnelCandidates(base: WarpConfig, preferred: WarpConfig? = null): List<WarpConfig> {
        val out = mutableListOf<WarpConfig>()
        val seen = HashSet<String>()
        val netKey = runCatching { NetIdentity.currentKey(this) }.getOrDefault("")
        val frozenHere = if (netKey.isBlank()) emptySet() else NoiseMemory.frozen(this, netKey)
        val replacementMask: dev.warpscout.core.model.JunkProfile? = if (frozenHere.isEmpty()) null else runCatching {
            val available = prefs.availableJunkProfiles
            val prefName = NoiseMemory.preferred(this, netKey)
            prefName?.takeIf { it !in frozenHere }?.let { name -> available.firstOrNull { it.name == name } }
                ?: available.firstOrNull { !it.isEmpty && it.name !in frozenHere }
                ?: JunkLibrary.chrome().takeIf { it.name !in frozenHere }
        }.getOrNull()
        fun add(cfg: WarpConfig?, allowFrozen: Boolean = false) {
            if (cfg == null || out.size >= MAX_ENDPOINT_TRIES) return
            // Если сервис всё равно заменит замерзающий шум на рабочий профиль из NoiseMemory,
            // подменяем его ДО дедупликации (с 1.10.51-beta4-4): иначе один и тот же адрес с
            // «imported», «chrome:apteka.ru» и «none» занимает три слота из шести.
            val frozen = !allowFrozen && (cfg.junk.name in frozenHere || (cfg.junk.isEmpty && "none" in frozenHere))
            val eff = if (frozen && replacementMask != null) cfg.copy(junk = replacementMask) else cfg
            val key = pointKey(eff)
            if (seen.add(key)) out += eff
        }
        fun addAll(list: List<WarpConfig?>) = list.forEach { add(it) }

        // 0) Выбор человека: нажатая строка топ-3. Она идёт первой и не сдвигается никакой
        //    статистикой — если человек показал пальцем, спорить не о чем.
        add(preferred, allowFrozen = true)

        // 0.5) Точка, которая уже работала на такой же сети. Адреса Cloudflare не универсальны:
        //    адрес, живой на домашнем Wi-Fi, может закрывать порт на мобильной сети. В журнале с
        //    улицы это стоило лишней попытки и секунд тишины при каждом переключении.
        runCatching {
            val remembered = EndpointMemory.goodFor(this, netKey.ifBlank { netKindNow() })
            if (!remembered.isNullOrBlank()) {
                val ep = WgConf.parseEndpoint(
                    if (remembered.contains(':')) remembered else "$remembered:2408"
                )
                add(base.copy(endpoint = ep))
            }
        }

        val head = mutableListOf<WarpConfig?>()
        // 0.9) Первая строка топа этой сети — то, что подбор подтвердил последним (beta4-10.34).
        //    Раньше она стояла после «конфига, который работал последним», а тот после подбора
        //    часто оказывается точкой, на которую сервис откатился в самом конце («возвращаю
        //    прежний»). Журнал 07.12, 15:55: подбор за 4 минуты до этого дал 188.114.99.5:500,
        //    а «Подключить» первым делом 3,6 с стучалось в 188.114.96.8:1002 — и только потом
        //    дошло до рабочей точки.
        runCatching { ConfigShortlist.ordered(this, TuningCache.transportOf(this)).firstOrNull() }
            .getOrNull()
            ?.let { head += runCatching { ConfigShortlist.config(it) }.getOrNull() }
        // 1) конфиг, который работал последним
        head += savedConfig()
        // 2) точки из последнего подбора: их handshake уже проходил в этой сети, и это
        //    единственный список, который не является догадкой. Раньше его здесь не было вовсе —
        //    отсюда и «предлагает три варианта, а пробует какие-то другие адреса».
        // Тройка текущей сети — первой: точки, подобранные на мобильной, на Wi-Fi часто молчат.
        runCatching { ConfigShortlist.ordered(this, TuningCache.transportOf(this)) }.getOrDefault(emptyList())
            .forEach { entry -> head += runCatching { ConfigShortlist.config(entry) }.getOrNull() }
        // 3) текущие настройки
        head += base
        addAll(head)

        // 4) запасные anycast-адреса Cloudflare с ротацией: следующий перебор начинается со
        //    следующего порта, чтобы ручные попытки не повторяли одну и ту же пятёрку.
        val dials = listOf(
            "162.159.192.1" to 2408,
            "188.114.97.1" to 500,
            "162.159.195.1" to 1701,
            "188.114.99.1" to 2408,
            "162.159.192.9" to 854,
            "188.114.96.1" to 4500
        )
        val start = prefs.endpointCursor.mod(dials.size)
        for (i in dials.indices) {
            val (host, port) = dials[(start + i) % dials.size]
            add(runCatching { base.copy(endpoint = dev.warpscout.core.model.Endpoint(host, port)) }.getOrNull())
        }
        // 5) «чистые» варианты: на сетях с DPI отказ чаще всего даёт именно мусор —
        //    но если «none» на этой сети сам замерзает, не тратим на него слот.
        if ("none" !in frozenHere) {
            add(runCatching { base.copy(junk = JunkLibrary.none(), mtu = 1280) }.getOrNull())
        }
        add(runCatching { base.copy(enableIpv6Address = false, mtu = 1280) }.getOrNull())

        // Точки, которые только что не поднялись, — в конец. Порядок остальных не меняем.
        val now = System.currentTimeMillis()
        failedPoints.entries.removeAll { now - it.value > FAILED_MEMORY_MS }
        val first = out.firstOrNull().takeIf { preferred != null }
        val rest = out.filter { it !== first }
        val ordered = rest.sortedBy { failedPoints[pointKey(it)] ?: 0L }
        // DNS у всех кандидатов — выбранный сейчас: тексты из подбора и сохранённый конфиг несут
        // DNS того времени, и смена DNS в настройках иначе до туннеля не доходила.
        val dns = runCatching { prefs.dnsServers() }.getOrDefault(emptyList())
        // Маршруты — тоже нынешние (с 1.10.33): точка из топа несла маршруты времени подбора, и в
        // журнале 23.11 «переключение из топа» поднимало туннель с 56 маршрутами «всё, кроме
        // российских сетей», хотя выбраны были списки. То же сервис делает и сам (см.
        // WarpVpnService.routesFromSettings) — для автоподъёма, где этого кода нет.
        val routes = runCatching { dev.warpscout.core.config.SplitRoutes.prefixesOf(prefs.allowedIps()) }
            .getOrDefault(emptyList())
        return (listOfNotNull(first) + ordered).take(MAX_ENDPOINT_TRIES)
            .map { cfg -> if (dns.isNotEmpty() && cfg.dns != dns) cfg.copy(dns = dns) else cfg }
            .map { cfg ->
                if (routes.isEmpty() || dev.warpscout.core.config.SplitRoutes.prefixesOf(cfg.allowedIps) == routes) cfg
                else cfg.copy(allowedIps = routes.joinToString(", "))
            }
    }

    /**
     * Ключ точки: адрес, порт и фактические параметры шума (без имени профиля).
     *
     * MTU сюда намеренно не входит. Также «imported» и «chrome:apteka.ru» с одинаковыми I1/I2/AWG
     * дают один ключ (с 1.10.51-beta4-4) — для handshake это одна и та же точка.
     */
    private fun pointKey(cfg: WarpConfig): String =
        cfg.endpoint.render() + "|" + cfg.junk.wireSignature()

    private fun endpointOf(text: String): dev.warpscout.core.model.Endpoint? {
        val t = text.trim()
        if (t.isEmpty()) return null
        val port = t.substringAfterLast(':', "").toIntOrNull() ?: return null
        val host = t.substringBeforeLast(':').removePrefix("[").removeSuffix("]").trim()
        if (host.isEmpty()) return null
        return runCatching { dev.warpscout.core.model.Endpoint(host, port) }.getOrNull()
    }

    /**
     * Какая точка входа и какой регион выхода. Регион — тот, что реально ответил через туннель
     * (`cdn-cgi/trace`): WARP — anycast, страну выхода выбирает Cloudflare по сети, из приложения
     * её не назначить. А точку входа (адрес:порт) — можно, она и переключается.
     */
    private fun updateEndpointNote() {
        val now = prefs.lastEndpoint.ifBlank { runCatching { currentConfig()?.endpoint?.render() }.getOrNull().orEmpty() }
        // Выход по проверке связи сервиса — самый свежий: он проверен запросом через туннель.
        val snap = runCatching { TunnelStatusBus.snapshot(this) }.getOrNull()
        val serviceExit = snap?.takeIf { it.up && it.linkWeb == TunnelStatus.LINK_OK }?.linkExit.orEmpty()
        // Выход — только страной («RU»): площадка Cloudflare (HEL, DME) читалась как страна, а город с
        // предупреждением про Telegram («Москва — Telegram может тормозить») человек попросил убрать
        // (23.11): площадка и что с Telegram — в журнале. Страна — по свежей проверке, иначе запомненная.
        val fresh = listOf(serviceExit, exitRegion).firstOrNull { dev.warpscout.core.net.CfTrace.countryOf(it).isNotBlank() }
        val region = exitPlace(fresh ?: prefs.lastExitRegion)
            .ifBlank { getString(R.string.region_unknown) }
        val text = StringBuilder(getString(R.string.endpoint_now, now.ifBlank { "—" }, region))
        // Второй выход — третьей строкой, только когда он поднят (см. secondExitCountry).
        secondExitCountry(snap)?.let { country ->
            text.append('\n').append(
                getString(R.string.endpoint_second, country.ifBlank { getString(R.string.region_unknown) })
            )
        }
        binding.textEndpointNow.text = text
    }

    /**
     * Выход WARP для экрана (с 1.10.49-beta4): город площадки Cloudflare («Стокгольм»), а не страна
     * адреса. 26.11 экран писал «выход RU», а выход был в Стокгольме (ARN): Cloudflare записывает
     * адреса WARP в страну человека («RU · Novosibirsk»). Городом, а не кодом площадки: «HEL» читалось
     * как страна (23.11). Города не знаем — страна, как раньше.
     */
    private fun exitPlace(summary: String?): String {
        val site = dev.warpscout.core.net.ExitSite.fromSummary(summary)
        if (site.isNotBlank()) {
            val city = dev.warpscout.core.net.ExitSite.city(site)
            if (city.isNotBlank() && city != site) return city
        }
        return dev.warpscout.core.net.CfTrace.countryOf(summary)
    }

    /**
     * Страна второго выхода для строк «где мы» (с 1.10.40): null — в этой сессии он не поднят (о нём не
     * пишем), "" — поднят, страна неизвестна. По серверу Proton, иначе по последней проверке своего
     * сервера (см. ExitCheck.secondCountry).
     */
    private fun secondExitCountry(snap: TunnelStatus?): String? = runCatching {
        ExitCheck.secondCountry(
            snap != null && snap.up && snap.second == TunnelStatus.SECOND_UP,
            snap?.secondPeer.orEmpty(),
            ExitCheck.decode(prefs.secondCheck)
        )
    }.getOrNull()

    /** Вопрос про Telegram, уже показанный окном на этом экране (по времени вопроса). */
    private var tgAskShownAt = 0L

    /**
     * Вопрос «пустить Telegram через второй выход?» (с 1.10.36) задаёт уведомление. Если уведомления
     * приложения или их канал выключены, его никто не увидит — тогда спрашиваем окном, пока экран
     * открыт. Один раз на вопрос; ответ уходит в сервис, как кнопка уведомления.
     */
    private fun maybeAskTelegram() {
        if (!screenResumed || isFinishing || isDestroyed) return
        val snap = runCatching { TunnelStatusBus.snapshot(this) }.getOrNull() ?: return
        if (snap.tgAskAt <= 0L || snap.tgAsk.isBlank() || snap.tgAskAt == tgAskShownAt) return
        val nm = androidx.core.app.NotificationManagerCompat.from(this)
        val channelOff = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
            nm.getNotificationChannel(TelegramChoiceMemory.ASK_CHANNEL)?.importance == android.app.NotificationManager.IMPORTANCE_NONE
        if (nm.areNotificationsEnabled() && !channelOff) return
        tgAskShownAt = snap.tgAskAt
        android.app.AlertDialog.Builder(this)
            .setTitle(R.string.tg_ask_dialog_title)
            .setMessage(snap.tgAsk)
            .setPositiveButton(R.string.tg_ask_switch) { _, _ -> runCatching { tunnel.answerTelegram(true) } }
            .setNegativeButton(R.string.tg_ask_stay) { _, _ -> runCatching { tunnel.answerTelegram(false) } }
            .show()
    }

    private fun probeExitRegion() {
        Thread {
            // Сначала по адресу 1.1.1.1 (с 1.10.35): при раздельных маршрутах он в туннеле (DNS идёт
            // через туннель), а www.cloudflare.com — нет, и регион выходил «мимо WARP» (журнал 23.11).
            fun traceOf(url: String): dev.warpscout.core.net.CfTrace? = runCatching {
                val conn = java.net.URL(url).openConnection() as java.net.HttpURLConnection
                conn.connectTimeout = 5000
                conn.readTimeout = 5000
                val text = conn.inputStream.bufferedReader().use { it.readText() }
                dev.warpscout.core.net.CfTrace.parse(text)
            }.getOrNull()
            val trace = traceOf(dev.warpscout.core.net.CfTrace.URL_BY_IP)?.takeIf { it.viaWarp }
                ?: traceOf("https://www.cloudflare.com/cdn-cgi/trace")
            runOnUiThread {
                when {
                    trace == null -> {
                        exitRegion = getString(R.string.region_unknown)
                        TunnelDebug.stage("регион выхода не определён: Cloudflare не ответил")
                    }
                    trace.viaWarp -> {
                        exitRegion = trace.summary()
                        prefs.lastExitRegion = exitRegion
                        TunnelDebug.stage("регион выхода через WARP: $exitRegion")
                    }
                    else -> {
                        // Запрос ушёл мимо WARP: туннель ещё поднимался или уже переключался. Раньше
                        // это записывалось как «регион выхода через WARP: HEL · RU · <адрес провайдера>»
                        // (журнал 13:35:37 и 14:29:55) — свой адрес выдавался за выход WARP.
                        exitRegion = ""
                        TunnelDebug.stage("регион выхода не определён: запрос ушёл мимо WARP (${trace.summary()})")
                    }
                }
                updateEndpointNote()
            }
        }.apply { isDaemon = true; name = "warpscout-region" }.start()
    }

    // ------------------------------------------------ диагностика туннеля

    private fun startTunnelPolling() {
        tunnelHandler.removeCallbacks(tunnelPollerTask)
        tunnelHandler.postDelayed(tunnelPollerTask, 400L)
    }

    private fun stopTunnelPolling() = tunnelHandler.removeCallbacks(tunnelPollerTask)

    /** Каким был признак «туннель работает» на прошлом тике — чтобы не перерисовывать список зря. */
    private var lastShortlistUp = false

    /** Журнал, для которого уже построены подсказки: чтобы не пересобирать их на каждом тике. */
    private var lastDiagDump: String? = null

    /** Страна второго выхода в строке «Точка входа / Выход» на прошлом тике (null — его не было). */
    private var lastSecondNote: String? = null

    private val tunnelPollerTask = object : Runnable {
        override fun run() {
            updateTunnelDiagnostics()
            if (!tunnel.supported) return
            runCatching { maybeAskTelegram() }
            // Отметка «сейчас подключён» в списке трёх должна появляться сразу после подъёма
            // (и сниматься после падения), а не при следующем случайном обновлении экрана.
            // Кнопка свободна (не идёт подключение и подбор) — держим её подпись в согласии с сервисом.
            if (!connecting && !engine.running) runCatching { refreshTunnelButtonLabel() }
            val upNow = runCatching { tunnel.isUp }.getOrDefault(false)
            // Начальные экраны: «Настроить» второй выход ждёт подключения — потом выбор Proton.
            if (secondSetupUntil != 0L) runCatching { continueSecondSetup(upNow) }
            if (protonAutoSetupUntil != 0L) runCatching { continueAutomaticProtonSetup(upNow) }
            val marksNow = runCatching { TunnelStatusBus.snapshot(this@MainActivity).marks }.getOrDefault("")
            if (upNow != lastShortlistUp) {
                lastShortlistUp = upNow
                renderShortlist()
                if (upNow) learnLiveEndpoint()
            } else if (marksNow != lastMarksRendered) {
                // Дозор узнал новое о точках — отметки в списке должны это показать сразу.
                renderShortlist()
            }
            // Второй выход поднимается через секунды после туннеля и может сменить сервер: строка
            // «Точка входа / Выход / Второй выход» (расширенный вид) обновляется, как только это случилось.
            runCatching {
                val secondNow = secondExitCountry(TunnelStatusBus.snapshot(this@MainActivity))
                if (secondNow != lastSecondNote) {
                    lastSecondNote = secondNow
                    if (uiReady()) updateEndpointNote()
                }
            }
            // Пока туннель не поднят — часто (видно этапы подъёма), когда работает — редко.
            tunnelHandler.postDelayed(this, if (tunnel.isUp) 3000L else 700L)
        }
    }

    /**
     * Сервис мог сам сменить точку (прежняя замолчала — см. `restartAfterNetworkChange`), и тогда
     * сохранённый текст конфига описывает уже мёртвый адрес: плитка быстрого доступа и следующий
     * запуск взяли бы его. Как только туннель поднялся, подставляем фактический endpoint в
     * сохранённый конфиг — ровно ту строку, которая сейчас работает.
     */
    private fun learnLiveEndpoint() {
        // Пока идёт подбор, туннель поднимают его проверки (quiet) — это ещё не выбор точки
        // (с 1.10.34). Журнал 23.11: «конфиг обновлён на работающую точку» писался посреди подбора,
        // и следующий подъём пошёл на 8.39.214.6:928, через которую данные не шли.
        if (engine.running || Availability.processBound(this)) return
        val live = TunnelDebug.endpoint.trim()
        if (live.isEmpty() || ':' !in live) return
        if (prefs.lastEndpoint == live) return
        val saved = prefs.lastConfigText
        if (saved.isBlank()) {
            prefs.lastEndpoint = live
            return
        }
        val current = saved.lineSequence()
            .firstOrNull { it.trimStart().startsWith("Endpoint") && '=' in it }
            ?.substringAfter('=')?.trim()
        if (current == live) {
            prefs.lastEndpoint = live
            return
        }
        val swapped = saved.lineSequence().joinToString("\n") { line ->
            if (line.trimStart().startsWith("Endpoint") && '=' in line) "Endpoint = $live" else line
        }
        prefs.lastConfigText = swapped
        prefs.lastEndpoint = live
        TunnelDebug.stage("конфиг обновлён на работающую точку: $live")
    }

    /**
     * Постоянный статус соединения: зелёный «работает», красный «потерян», серый «выключен».
     * В отличие от [banner] он никогда не исчезает сам — по просьбе: состояние должно быть видно
     * в любой момент, а не последние восемь секунд.
     */
    private fun updateConnStatus() {
        if (!::binding.isInitialized) return
        val up = tunnel.supported && tunnel.isUp
        // Раньше здесь искали подстроки в русском статусе («Поднимаю», «переподключаюсь»,
        // «нет сети»). Любая правка формулировки в сервисе молча ломала оформление, поэтому
        // состояние приходит машинным кодом.
        val snapshot = runCatching { TunnelStatusBus.snapshot(this) }.getOrNull()
        val phase = snapshot?.phase ?: TunnelStatus.PHASE_IDLE
        val starting = connecting || phase == TunnelStatus.PHASE_STARTING || phase == TunnelStatus.PHASE_RECONNECTING
        val noNet = phase == TunnelStatus.PHASE_NO_NETWORK
        // Туннель лежит, но сервис его держит и переподключится сам (медленный повтор, ожидание
        // сети). Это не «не удалось» и не «выключен» — так и говорим, с причиной от сервиса.
        val waiting = snapshot?.wanted == true
        val failed = TunnelDebug.lastError
        val text: String
        val color: Int
        when {
            up -> {
                // Время работы берём из снимка сервиса: он помнит, когда началась текущая сессия,
                // даже если экран был закрыт, а приложение перезапущено или обновлено. Локальная
                // отметка ставится только при подключении из этого экрана, поэтому после
                // перезапуска интерфейса она была нулевой и экран показывал «активен 0 с» при
                // часе реальной работы (Диагностика-5: подъём 13:59:58, экран открыт в 15:00).
                val since = snapshot?.startedAt?.takeIf { it > 0L } ?: tunnelStartedAtLocal
                val uptime = if (since > 0L && since <= System.currentTimeMillis()) {
                    humanDuration(System.currentTimeMillis() - since)
                } else {
                    getString(R.string.duration_sec, 0)
                }
                val endpoint = TunnelDebug.endpoint.ifBlank { prefs.lastEndpoint.ifBlank { "endpoint?" } }
                // Итог проверки связи — прямо в строке: «работает» без него значило лишь «handshake
                // прошёл», а данные могли и не ходить (Telegram молчал при «подключено»).
                val link = snapshot?.takeIf { it.linkAt > 0L && it.linkAt >= it.startedAt }
                // Проверка медиа Telegram этой сессии (с 1.10.34): соединение есть, а данные идут
                // медленно или встают — «Telegram: связь есть, медиа тормозит».
                val tgMediaSlow = snapshot != null && snapshot.tgMediaAt > 0L && snapshot.tgMediaAt >= snapshot.startedAt &&
                    (snapshot.tgMedia == dev.warpscout.core.net.TelegramMedia.SLOW ||
                        snapshot.tgMedia == dev.warpscout.core.net.TelegramMedia.STALL)
                val linkText = when {
                    link == null -> ""
                    link.linkWeb == TunnelStatus.LINK_FAIL -> getString(R.string.conn_link_fail)
                    link.linkWeb == TunnelStatus.LINK_OK && link.linkTg == TunnelStatus.LINK_FAIL ->
                        getString(R.string.conn_link_ok, link.linkMs.coerceAtLeast(0)) + getString(R.string.conn_link_tg)
                    link.linkWeb == TunnelStatus.LINK_OK && tgMediaSlow ->
                        getString(R.string.conn_link_ok, link.linkMs.coerceAtLeast(0)) + getString(R.string.conn_link_tg_media)
                    link.linkWeb == TunnelStatus.LINK_OK -> getString(R.string.conn_link_ok, link.linkMs.coerceAtLeast(0))
                    else -> ""
                }
                text = getString(R.string.conn_on, uptime, endpoint) + linkText
                color = androidx.core.content.ContextCompat.getColor(
                    this,
                    if (link?.linkWeb == TunnelStatus.LINK_FAIL) R.color.state_warn else R.color.state_ok
                )
            }
            noNet -> {
                text = getString(R.string.conn_no_network)
                color = androidx.core.content.ContextCompat.getColor(this, R.color.state_warn)
            }
            starting -> {
                text = getString(R.string.conn_starting_plain)
                color = androidx.core.content.ContextCompat.getColor(this, R.color.state_warn)
            }
            waiting -> {
                val why = snapshot?.status.orEmpty().ifBlank { getString(R.string.status_reconnect_net) }
                text = getString(R.string.conn_waiting, why.take(90))
                color = androidx.core.content.ContextCompat.getColor(this, R.color.state_warn)
            }
            // Сервис закрыло обновление, перезагрузка или система: говорим это словами и что делать.
            // Раньше после обновления здесь было просто «выключен» (а первые 2,5 минуты — «работает»).
            TunnelStatusBus.death != TunnelStatusBus.DEATH_NONE -> {
                text = getString(
                    when (TunnelStatusBus.death) {
                        TunnelStatusBus.DEATH_UPDATE -> R.string.conn_off_updated
                        TunnelStatusBus.DEATH_REBOOT -> R.string.conn_off_rebooted
                        else -> R.string.conn_off_killed
                    }
                )
                color = androidx.core.content.ContextCompat.getColor(this, R.color.state_off)
            }
            // Выключил сам человек — это «выключен», а не красное «не удалось» от прошлой ошибки,
            // которая в журнале ещё висит последней.
            snapshot?.stoppedByUser == true -> {
                text = getString(R.string.conn_off)
                color = androidx.core.content.ContextCompat.getColor(this, R.color.state_off)
            }
            failed != null -> {
                text = getString(R.string.conn_failed, failed.take(90))
                color = androidx.core.content.ContextCompat.getColor(this, R.color.state_error)
            }
            else -> {
                text = getString(R.string.conn_off)
                color = androidx.core.content.ContextCompat.getColor(this, R.color.state_off)
            }
        }
        binding.textConnStatus.text = text
        binding.textConnStatus.setTextColor(color)
        updateOperaState()
        updateSimple()
    }

    private fun updateSpeedTestControl() {
        if (!::binding.isInitialized) return
        val button = binding.btnSpeedTest
        val snapshot = runCatching { TunnelStatusBus.snapshot(this) }.getOrNull()
        val requestedAt = requestedSpeedTestAt
        if (requestedAt > 0L && snapshot != null) {
            if (snapshot.speedAt > requestedSpeedBaselineAt && snapshot.speedFull) {
                requestedSpeedTestAt = 0L
                button.isEnabled = tunnel.isUp
                button.setText(R.string.btn_speed_test_again)
                val result = when (snapshot.speedState) {
                    TunnelStatus.SPEED_OK -> getString(
                        R.string.speed_test_done,
                        SpeedTest.human(snapshot.speedKbps),
                        (snapshot.speedBytes / 1024).toInt(),
                        snapshot.speedPingMs.takeIf { it >= 0 }?.toString() ?: "—",
                    )
                    TunnelStatus.SPEED_FROZEN -> getString(R.string.speed_test_frozen, (snapshot.speedBytes / 1024).toInt())
                    else -> getString(R.string.speed_test_failed)
                }
                binding.textSpeedTestResult.text = result
            } else if (System.currentTimeMillis() - requestedAt > 25_000L) {
                requestedSpeedTestAt = 0L
                button.isEnabled = tunnel.isUp
                button.setText(R.string.btn_speed_test_again)
                binding.textSpeedTestResult.setText(R.string.speed_test_timed_out)
            } else {
                button.isEnabled = false
                button.setText(R.string.btn_speed_test_running)
            }
        } else {
            val fullResult = snapshot?.takeIf { it.speedAt > 0L && it.speedFull }
            button.isEnabled = tunnel.isUp
            button.setText(if (fullResult != null) R.string.btn_speed_test_again else R.string.btn_speed_test)
            if (fullResult != null) {
                binding.textSpeedTestResult.text = when (fullResult.speedState) {
                    TunnelStatus.SPEED_OK -> getString(
                        R.string.speed_test_done,
                        SpeedTest.human(fullResult.speedKbps),
                        (fullResult.speedBytes / 1024).toInt(),
                        fullResult.speedPingMs.takeIf { it >= 0 }?.toString() ?: "—",
                    )
                    TunnelStatus.SPEED_FROZEN -> getString(R.string.speed_test_frozen, (fullResult.speedBytes / 1024).toInt())
                    else -> getString(R.string.speed_test_failed)
                }
            }
        }
    }

    private fun updateTunnelDiagnostics() {
        updateSpeedTestControl()
        updateConnStatus()
        binding.tunnelDiagBox.visibility = if (tunnel.supported) View.VISIBLE else View.GONE
        if (!tunnel.supported) return
        if (simpleShown() || selectedTab != TAB_LOG) return
        if (isDestroyed || uiIoExecutor.isShutdown) return
        if (!diagDumpBusy.compareAndSet(false, true)) return
        val app = applicationContext
        val prevDump = lastDiagDump
        val status = when {
            tunnel.isUp -> getString(R.string.tunnel_state_up, TunnelDebug.endpoint.ifBlank { "endpoint неизвестен" })
            TunnelDebug.touched && System.currentTimeMillis() - TunnelDebug.lastStageMs < 30_000L ->
                getString(R.string.tunnel_state_starting)
            TunnelDebug.lastError != null -> getString(R.string.tunnel_state_failed, TunnelDebug.lastError)
            else -> getString(R.string.tunnel_state_idle)
        }
        try {
            uiIoExecutor.execute {
                try {
                    val dump = runCatching { tunnel.debugDump() }.getOrDefault("")
                    // Журнал в дампе хранится на русском — его же разбирает TunnelTrouble.advise ниже; переводим
                    // только показываемый текст (с 1.10.52), хранимый и экспортируемый остаётся исходным.
                    val full = "$status\n${runCatching { Lang.trBlock(app, dump) }.getOrDefault(dump)}"
                    val advices = if (dump != prevDump) runCatching { TunnelTrouble.advise(dump) }.getOrDefault(emptyList()) else null
                    runOnUiThread {
                        if (!uiReady() || isDestroyed) return@runOnUiThread
                        if (binding.textTunnelState.text.toString() != full) {
                            binding.textTunnelState.text = full
                            // Новые шаги дописываются в конец: если человек не отлистал выше, держимся за хвост,
                            // иначе свежие строки уезжали бы вниз за пределы окна.
                            diagTail.toEnd()
                        }
                        if (dump == lastDiagDump) return@runOnUiThread
                        lastDiagDump = dump
                        val list = advices ?: TunnelTrouble.advise(dump)
                        binding.tunnelAdviceBox.removeAllViews()
                        list.forEach { advice ->
                            binding.tunnelAdviceBox.addView(
                                android.widget.TextView(this).apply {
                                    text = "• ${getString(advice.titleRes)}: ${getString(advice.whatToDoRes)}"
                                    textSize = 12f
                                    setPadding(0, 6, 0, 6)
                                    layoutParams = LinearLayout.LayoutParams(
                                        LinearLayout.LayoutParams.MATCH_PARENT,
                                        LinearLayout.LayoutParams.WRAP_CONTENT
                                    )
                                }
                            )
                        }
                    }
                } finally {
                    diagDumpBusy.set(false)
                }
            }
        } catch (_: Throwable) {
            diagDumpBusy.set(false)
        }
    }

    private fun noConfig() {
        toast(getString(R.string.err_no_config))
    }

    /**
     * Лиса «появляется» на щите, когда начинается подключение.
     *
     * Простая и короткая: щит чуть меньше своего размера, прозрачный, за 400 мс проявляется с
     * лёгким перелётом. Это единственная анимация в приложении — она сообщает «я начал работать»
     * раньше, чем успевает обновиться текст статуса, и ничего не стоит: длится доли секунды,
     * при выключенном экране не запускается вовсе (экран в этот момент не рисуется).
     */
    private fun animateShield() {
        runCatching {
            val v = if (premium) binding.advPower else binding.imageShield
            v.animate().cancel()
            v.alpha = 0f
            v.scaleX = 0.82f
            v.scaleY = 0.82f
            v.animate()
                .alpha(1f)
                .scaleX(1f)
                .scaleY(1f)
                .setDuration(420)
                .setInterpolator(android.view.animation.OvershootInterpolator(0.9f))
                .start()
        }
    }

    // ------------------------------------------------ упрощённый экран

    /** Идёт проверка выбранной точки перед переключением — второе нажатие ждёт её итога. */
    @Volatile
    private var probing = false

    /** «проверено 40 из 120» — ход подбора для упрощённого экрана (там нет журнала и полосы). */
    private var scanProgressText = ""

    /**
     * Кольцо-прогресс подбора вокруг кнопки (с 1.10.30): доля 0..1, меньше нуля — подбор не идёт.
     * Фазы подбора — свои куски кольца (см. [showScanProgress]), поэтому оно не обнуляется между ними.
     */
    private var scanFraction = -1f

    /** «Что сейчас делаю» во время подбора — строка под кнопкой упрощённого экрана. */
    private var scanActivityText = ""

    /** «Что сейчас делаю» во время перебора точек при подключении. */
    private var connectActivityText = ""

    /** Статусы сервиса, которые показываем под кнопкой как есть: они уже написаны для человека. */
    private val serviceActivityPrefixes = listOf(
        "переключаюсь", "точки очереди", "нет связи", "сеть пропала", "нет сети",
        "сервер не отвечает", "загрузка через туннель", "рукопожатие есть"
    )

    /** Метки дозора, с которыми последний раз рисовался список лучших. */
    private var lastMarksRendered = ""

    /** Пока true — тумблеры вида выставляются кодом, и их слушатели молчат. */
    private var suppressModeListener = false

    /** Прошлый отсчёт трафика для «↓ … · ↑ …» на кнопке: (время, принято, отправлено). */
    private var trafficSample: Triple<Long, Long, Long>? = null

    /** Какое состояние сейчас нарисовано на кнопке: по нему таймер решает, что показывать. */
    private var lastOrbState = PowerOrbView.STATE_OFF

    /** Что дозор знает о точке на текущей сети. */
    private data class PointMark(val okAt: Long, val fails: Int, val failAt: Long)

    /** «адрес|отвечала|молчала подряд|когда;…» из снимка → по адресу. Битые куски пропускаем. */
    private fun parseMarks(text: String?): Map<String, PointMark> {
        if (text.isNullOrBlank()) return emptyMap()
        val out = HashMap<String, PointMark>()
        for (chunk in text.split(';')) {
            val parts = chunk.split('|')
            if (parts.size < 4) continue
            val ep = parts[0].trim()
            if (ep.isEmpty()) continue
            out[ep] = PointMark(
                okAt = parts[1].trim().toLongOrNull() ?: 0L,
                fails = parts[2].trim().toIntOrNull() ?: 0,
                failAt = parts[3].trim().toLongOrNull() ?: 0L
            )
        }
        return out
    }

    private fun clock(ms: Long): String =
        java.text.SimpleDateFormat("HH:mm", java.util.Locale.getDefault()).format(java.util.Date(ms))

    /** «только что» / «12 мин назад» / «3 ч назад» / «2 дн назад»; 0 — «ещё не собирались». */
    private fun agoText(at: Long): String {
        if (at <= 0L) return getString(R.string.second_never)
        val min = ((System.currentTimeMillis() - at) / 60_000L).coerceAtLeast(0L)
        return when {
            min < 1 -> "только что"
            min < 60 -> "$min мин назад"
            min < 48 * 60 -> "${min / 60} ч назад"
            else -> "${min / 1440} дн назад"
        }
    }

    /** Отметка дозора словами, без точки-маркера: «отвечает, проверено в 14:24». null — не знаем. */
    private fun markText(endpoint: String, marks: Map<String, PointMark>): String? {
        val m = marks[endpoint.trim()] ?: return null
        return when {
            m.fails > 0 && m.failAt >= m.okAt -> getString(R.string.mark_silent, clock(m.failAt))
            m.okAt > 0L -> getString(R.string.mark_ok, clock(m.okAt))
            else -> null
        }
    }

    /** Цвет отметки: зелёный — отвечает, красный — молчит, серый — не знаем. */
    private fun markColor(endpoint: String, marks: Map<String, PointMark>): Int {
        val m = marks[endpoint.trim()]
        val res = when {
            m == null -> R.color.state_off
            m.fails > 0 && m.failAt >= m.okAt -> R.color.check_fail
            m.okAt > 0L -> R.color.check_ok
            else -> R.color.state_off
        }
        return ContextCompat.getColor(this, res)
    }

    /** «● текст» с цветной точкой: состояние видно издалека, а текст остаётся обычным. */
    private fun dotLine(text: String, color: Int): CharSequence {
        val line = android.text.SpannableString("●  $text")
        line.setSpan(
            android.text.style.ForegroundColorSpan(color), 0, 1,
            android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
        )
        return line
    }

    private fun linkColor(code: Int): Int = ContextCompat.getColor(
        this,
        when (code) {
            TunnelStatus.LINK_OK -> R.color.check_ok
            TunnelStatus.LINK_FAIL -> R.color.check_fail
            else -> R.color.state_off
        }
    )

    /** Сейчас на экране упрощённый вид. */
    private fun simpleShown(): Boolean =
        ::binding.isInitialized && runCatching { binding.simple.root.visibility == View.VISIBLE }.getOrDefault(false)

    /** Обработчики упрощённого экрана — один раз при построении. */
    private fun setupSimple() {
        val s = binding.simple
        s.simpleOrb.setOnClickListener { onSimpleOrbClick() }
        // «Туннелирование» (с 1.10.31) — на месте карточки скорости: приложения, сайты, списки.
        s.simpleCardTunnel.setOnClickListener { showAppsSheet() }
        s.simpleCardBackup.setOnClickListener { showBackupSheet() }
        s.simpleReserveConnect.setOnClickListener { quickReserveConnect() }
        s.simpleReserveConnect.setOnLongClickListener {
            getSharedPreferences("reserve_quick", MODE_PRIVATE).edit().remove("full").apply()
            quickReserveConnect()
            true
        }
        // В шапке есть быстрый вход в справку/поддержку рядом с проверкой обновлений.
        s.simpleHelp.setOnClickListener { AboutGuide.showHelpDialog(this, ::handleTroubleshoot) }
        s.simpleUpdate.setOnClickListener { checkForUpdate() }
        s.simpleVersion.text = binding.textVersion.text
        // Один и тот же тумблер «Расширенный режим» в обоих видах (с 1.10.30): в упрощённом он
        // выключен, в расширенном включён. Раньше в расширенном стоял «Упрощённый режим», и тумблер
        // по смыслу менялся местами. Нажали — ползунок переезжает, подпись меняется на
        // «включено»/«выключено», и через мгновение меняется вид. Выбор запоминается.
        s.simpleModeSwitch.setOnCheckedChangeListener { _, isChecked ->
            if (suppressModeListener || !isChecked) return@setOnCheckedChangeListener
            showModeLabels(advanced = true)
            switchUiModeSoon(Prefs.UI_ADVANCED)
        }
        binding.switchSimpleMode.setOnCheckedChangeListener { _, isChecked ->
            if (suppressModeListener || isChecked) return@setOnCheckedChangeListener
            showModeLabels(advanced = false)
            switchUiModeSoon(Prefs.UI_SIMPLE)
        }
    }

    /** Подписи у тумблеров: «Расширенный режим · включено» / «· выключено». */
    private fun showModeLabels(advanced: Boolean) {
        runCatching {
            val text = getString(
                R.string.mode_switch_label,
                getString(R.string.mode_advanced),
                getString(if (advanced) R.string.mode_state_on else R.string.mode_state_off)
            )
            binding.simple.simpleModeLabel.text = text
            binding.textModeLabel.text = text
        }
    }

    /** Сменить вид чуть позже: чтобы было видно, как ползунок переехал (не мгновенный скачок). */
    private fun switchUiModeSoon(mode: Int) {
        tunnelHandler.postDelayed({
            runCatching {
                if (isFinishing || isDestroyed) return@runCatching
                // Передумали за эти доли секунды (ползунок вернули назад) — вид не меняем.
                val still = if (mode == Prefs.UI_ADVANCED) binding.simple.simpleModeSwitch.isChecked
                else !binding.switchSimpleMode.isChecked
                if (!still) {
                    showModeLabels(advanced = !prefs.simpleUi())
                    return@runCatching
                }
                prefs.uiMode = mode
                applyUiMode()
            }
        }, MODE_SWITCH_DELAY_MS)
    }

    /**
     * Показать упрощённый или расширенный вид. Это не два разных экрана с двумя логиками: та же
     * активность, тот же код подключения и статуса — меняется только то, что видно.
     */
    private fun applyUiMode() {
        runCatching {
            val simple = prefs.simpleUi()
            binding.simple.root.visibility = if (simple) View.VISIBLE else View.GONE
            binding.pagesFrame.visibility = if (simple) View.GONE else View.VISIBLE
            binding.navBar.visibility = if (simple) View.GONE else View.VISIBLE
            binding.cardConnStatus.visibility = if (simple) View.GONE else View.VISIBLE
            // Тумблер «Расширенный режим»: в упрощённом виде выключен, в расширенном включён.
            suppressModeListener = true
            binding.simple.simpleModeSwitch.isChecked = false
            binding.switchSimpleMode.isChecked = true
            suppressModeListener = false
            binding.simple.simpleModeLabel.text = getString(
                R.string.mode_switch_label, getString(R.string.mode_advanced), getString(R.string.mode_state_off)
            )
            binding.textModeLabel.text = getString(
                R.string.mode_switch_label, getString(R.string.mode_advanced), getString(R.string.mode_state_on)
            )
            if (simple) {
                updateSimple()
                startSimpleTick()
            } else {
                tunnelHandler.removeCallbacks(simpleTick)
                runCatching { renderShortlist() }
                if (selectedTab == TAB_ROUTES && appsListDirty && isLegacyAppsBoxVisible()) {
                    runCatching { rebuildAppsList() }
                }
                if (selectedTab == TAB_LOG) {
                    runCatching { updateTunnelDiagnostics() }
                }
                if (premium) {
                    runCatching { updateAdvOrb() }
                    startSimpleTick()
                }
            }
            backdrop?.calm = !simple
            if (simple && premium) binding.root.post { runCatching { placeGlow() } }
        }.onFailure { t ->
            suppressModeListener = false
            TunnelDebug.error("переключение вида экрана: " + SafeMode.describe(t))
        }
    }

    /**
     * Остановка подбора с подтверждением (beta4-10.34, просьба 07.12).
     *
     * Окно показывается только когда подбор действительно идёт: если проба уже закончилась, спрашивать
     * не о чем — кнопка просто убирается, как раньше. Второе нажатие, пока окно открыто, второго окна не
     * плодит. Если окно не открылось (сломанная тема, нет активности) — подбор останавливается сразу:
     * человек нажал «остановить», и отказ из-за окна выглядел бы как «кнопка не работает».
     */
    private fun askStopScan() {
        if (!engine.running) {
            cancelled.set(true)
            engine.cancel()
            binding.btnStop.visibility = View.GONE
            binding.textStatus.setText(R.string.status_cancelled)
            return
        }
        // Остановка уже запрошена — повторное нажатие не открывает окно заново, а говорит, что
        // подбор останавливается (с 1.10.52.11). Раньше каждое нажатие открывало окно снова, и в
        // журнале росла пачка «остановлен человеком» без единого старта между ними: так было и
        // при нажатии кольца на упрощённом экране — оно жмёт btnStop через performClick(), а на
        // выключенную после первой остановки кнопку это не смотрит (журнал 10.12 14:25: ×4).
        if (cancelled.get()) {
            binding.btnStop.isEnabled = false
            binding.btnStop.setText(R.string.btn_stopping)
            binding.textStatus.setText(R.string.status_stopping)
            banner(getString(R.string.btn_stopping))
            return
        }
        // Флаг мог остаться от окна, которого на экране уже нет (сбой показа, чужой дизайн/тема):
        // тогда «Остановить» выглядело мёртвым — нажатие ничего не делало. Если окна нет, останавливаем
        // сразу (beta4-10.43, жалоба с vivo «начал подбор — не остановить»).
        if (stopAskShown && stopAskDialog?.isShowing != true) stopAskShown = false
        if (stopAskShown) return
        stopAskShown = true
        runCatching {
            val d = com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
                .setTitle(R.string.scan_stop_title)
                .setMessage(R.string.scan_stop_text)
                .setPositiveButton(R.string.scan_stop_yes) { _, _ -> stopScanNow() }
                .setNegativeButton(R.string.scan_stop_no, null)
                .create()
            d.setOnDismissListener {
                stopAskShown = false
                stopAskDialog = null
            }
            stopAskDialog = d
            d.show()
        }.onFailure { t ->
            stopAskShown = false
            stopAskDialog = null
            TunnelDebug.error("окно «остановить подбор?» не открылось: " + SafeMode.describe(t))
            stopScanNow()
        }
    }

    /** Остановить подбор прямо сейчас — то, что раньше делало нажатие кнопки. */
    private fun stopScanNow() {
        stopAskShown = false
        // Повторное нажатие не повторяет остановку: одна строка в журнал — одна остановка.
        val already = cancelled.getAndSet(true)
        engine.cancel()
        if (!uiReady()) return
        if (engine.running) {
            // Подбор доделывает уже начатые пробы (секунда-две) и только потом сообщает итог —
            // показываем, что остановка идёт, а не делаем вид, что нажатие не сработало.
            binding.btnStop.isEnabled = false
            binding.btnStop.setText(R.string.btn_stopping)
            binding.textStatus.setText(R.string.status_stopping)
        } else {
            binding.btnStop.visibility = View.GONE
            binding.textStatus.setText(R.string.status_cancelled)
        }
        if (!already) TunnelDebug.stage("подбор остановлен человеком")
    }

    private fun onSimpleOrbClick() {
        runCatching {
            if (protonSetupOn) {
                // Пока настраивается второй выход, кнопка его и отменяет — как во время подбора.
                cancelProtonSetup()
            } else if (engine.running) {
                // Идёт подбор — кнопка его останавливает, как «Остановить подбор» в расширенном виде.
                binding.btnStop.performClick()
            } else {
                toggleTunnel()
            }
            updateSimple()
        }.onFailure { t ->
            TunnelDebug.error("кнопка упрощённого экрана: " + SafeMode.describe(t))
            banner(getString(R.string.banner_ui_error, SafeMode.describe(t)), error = true)
        }
    }

    /** Обновить упрощённый экран по состоянию сервиса. Сбой — строка в журнале, не падение. */
    private fun updateSimple() {
        if (!::prefs.isInitialized) return
        refreshRouteScreen()
        if (!simpleShown()) {
            if (premium) runCatching { updateAdvOrb() }
            return
        }
        runCatching { updateSimpleUnsafe() }.onFailure { t ->
            TunnelDebug.error("упрощённый экран: " + SafeMode.describe(t))
        }
    }

    /** Что на кнопке-кольце: состояние, надпись и строка под ней. */
    private class OrbFace(val state: Int, val title: String, val sub: String)

    /**
     * Одно правило для кнопки упрощённого экрана и кольца «Главной» («Премиум», с 1.10.49-beta7): идёт
     * подбор — проценты, подключение — «нажмите, чтобы отменить», работает — время сессии.
     */
    private fun orbFace(snap: TunnelStatus?, up: Boolean, phase: Int, held: Boolean, linkBad: Boolean): OrbFace = when {
        // Настройка второго выхода (beta4-10.38): на кнопке — то же «подключаюсь», что при подборе,
        // под кнопкой — шаг Proton; нажатие на кнопку отменяет.
        protonSetupOn -> OrbFace(
            PowerOrbView.STATE_CONNECTING,
            getString(R.string.second_connect_state),
            getString(R.string.simple_tap_to_cancel)
        )
        engine.running -> {
            // В кнопке — проценты кольца; что именно проверяется — строкой под кнопкой.
            val pct = (scanFraction * 100f).toInt()
            OrbFace(
                PowerOrbView.STATE_CONNECTING, getString(R.string.simple_state_scanning),
                if (pct > 0) getString(R.string.simple_scan_percent, pct)
                else scanProgressText.ifBlank { getString(R.string.simple_tap_to_stop_scan) }
            )
        }
        connecting -> OrbFace(
            PowerOrbView.STATE_CONNECTING,
            getString(if (connectCancel) R.string.simple_state_cancelling else R.string.simple_state_connecting),
            getString(R.string.simple_tap_to_cancel)
        )
        up && linkBad -> OrbFace(PowerOrbView.STATE_ERROR, getString(R.string.simple_state_no_link), uptimeClock(snap))
        up -> OrbFace(PowerOrbView.STATE_ON, getString(R.string.simple_state_on), uptimeClock(snap))
        phase == TunnelStatus.PHASE_NO_NETWORK ->
            OrbFace(PowerOrbView.STATE_CONNECTING, getString(R.string.simple_state_no_network), getString(R.string.simple_tap_to_stop))
        held || phase == TunnelStatus.PHASE_STARTING || phase == TunnelStatus.PHASE_RECONNECTING ->
            OrbFace(PowerOrbView.STATE_CONNECTING, getString(R.string.simple_state_waiting), getString(R.string.simple_tap_to_stop))
        // С 1.10.31 без подсказки «нажмите, чтобы включить»: кнопка и так одна.
        else -> OrbFace(PowerOrbView.STATE_OFF, getString(R.string.simple_state_off), "")
    }

    /** Цвет значка питания на кнопке по состоянию — у каждого дизайна свой. */
    private fun powerTint(state: Int): Int = if (premium) {
        when (state) {
            PowerOrbView.STATE_ON -> look.accent
            PowerOrbView.STATE_ERROR -> look.error
            PowerOrbView.STATE_CONNECTING -> look.accentLight
            else -> look.outline
        }
    } else ContextCompat.getColor(
        this,
        run {
            when (state) {
                PowerOrbView.STATE_ON -> R.color.orb_accent
                PowerOrbView.STATE_ERROR -> R.color.orb_error
                PowerOrbView.STATE_CONNECTING -> R.color.orb_warn
                else -> R.color.colorOnSurfaceVariant
            }
        }
    )

    /** «Премиум»: время и проценты под надписью — крупно, подсказки «нажмите…» — мелко. */
    private fun sizeOrbSub(view: android.widget.TextView, sub: String, big: Float, small: Float) {
        val sp = if (sub.firstOrNull()?.isDigit() == true) big else small
        val px = android.util.TypedValue.applyDimension(android.util.TypedValue.COMPLEX_UNIT_SP, sp, resources.displayMetrics)
        if (abs(view.textSize - px) > 0.5f) view.setTextSize(android.util.TypedValue.COMPLEX_UNIT_SP, sp)
    }

    private fun updateSimpleUnsafe() {
        val s = binding.simple
        val snap = runCatching { TunnelStatusBus.snapshot(this) }.getOrNull()
        val up = tunnel.supported && tunnel.isUp
        val phase = snap?.phase ?: TunnelStatus.PHASE_IDLE
        val held = !up && snap?.wanted == true
        val linkFresh = up && snap != null && snap.linkAt > 0L && snap.linkAt >= snap.startedAt
        val linkBad = linkFresh && snap?.linkWeb == TunnelStatus.LINK_FAIL
        val face = orbFace(snap, up, phase, held, linkBad)
        val state = face.state
        val title = face.title
        val sub = face.sub
        lastOrbState = state
        s.simpleOrbView.setState(state)
        if (s.simpleState.text.toString() != title) s.simpleState.text = title
        if (s.simpleTimer.text.toString() != sub) s.simpleTimer.text = sub
        if (premium) sizeOrbSub(s.simpleTimer, sub, 20f, 13f)
        // Пустая строка не должна занимать место: надпись «Выключено» стоит ровно по центру кнопки.
        val timerVisibility = if (sub.isBlank()) View.GONE else View.VISIBLE
        if (s.simpleTimer.visibility != timerVisibility) s.simpleTimer.visibility = timerVisibility
        // Кольцо-прогресс и строка «что сейчас делаю» (с 1.10.30): пока идёт подбор — доля кольца
        // и шаг подбора; пока подключаемся — светлая дуга бежит по кольцу, а под кнопкой видно,
        // к какой точке и что именно проверяется.
        runCatching {
            s.simpleOrbView.setProgress(if (engine.running && scanFraction >= 0f) scanFraction else null)
            val activity = when {
                protonSetupOn -> listOf(getString(R.string.second_connect_title), protonSetupStage)
                    .filter { it.isNotBlank() }.joinToString("\n")
                engine.running -> listOf(scanActivityText, getString(R.string.scan_time_estimate))
                    .filter { it.isNotBlank() }.joinToString("\n")
                connecting -> serviceActivity(snap).ifBlank { connectActivityText }
                state == PowerOrbView.STATE_CONNECTING -> serviceActivity(snap)
                else -> ""
            }
            if (s.simpleActivity.text.toString() != activity) s.simpleActivity.text = activity
            s.simpleActivity.visibility = if (activity.isBlank()) View.GONE else View.VISIBLE
        }
        s.simplePowerIcon.imageTintList = android.content.res.ColorStateList.valueOf(powerTint(state))

        // Где мы: вид сети, точка входа, страна выхода WARP (если проверка связи прошла) и страна второго
        // выхода (если он поднят): «мобильная · вход 8.35.211.3:864 · выход RU · второй выход NL». Так
        // попросил человек 23.11: «просто мобильная, какой вход, какой выход, какой выход у второго;
        // если второго нет — просто не пиши». Страной, а не площадкой Cloudflare: «выход HEL» читалось
        // как Финляндия; город и предупреждение про Telegram — только в журнале.
        val endpoint = if (up) TunnelDebug.endpoint.trim().ifBlank { snap?.endpoint.orEmpty() } else ""
        val net = netKindNow().ifBlank { "сеть" }
        val exitSummary = snap?.takeIf { linkFresh && it.linkWeb == TunnelStatus.LINK_OK }?.linkExit
        val country = exitPlace(exitSummary)
        val protonCountry = secondExitCountry(snap)
        val where = if (endpoint.isBlank()) {
            ""
        } else {
            val parts = arrayListOf(getString(R.string.simple_where, net, endpoint))
            if (prefs.primaryProton) {
                parts += protonCountry?.takeIf { it.isNotBlank() }?.let { getString(R.string.where_primary_proton, it) }
                    ?: getString(R.string.where_primary_proton_unknown)
            } else {
                if (country.isNotBlank()) parts += getString(R.string.where_exit, country)
                protonCountry?.let { second ->
                    parts += if (second.isBlank()) getString(R.string.where_second_plain) else getString(R.string.where_second, second)
                }
            }
            parts.joinToString(" · ")
        }
        if (premium) {
            // «Премиум» (с 1.10.49-beta7): то же самое — карточкой маршрута над карточками.
            if (s.simpleWhere.visibility != View.GONE) s.simpleWhere.visibility = View.GONE
            runCatching { renderRouteCard(state, net, endpoint, country, protonCountry, prefs.primaryProton) }
        } else {
            s.simpleWhere.text = where
            s.simpleWhere.visibility = if (where.isBlank()) View.INVISIBLE else View.VISIBLE
        }

        // Скорость — на самой кнопке (живой поток раз в секунду, см. updateLiveRate); ручного
        // замера больше нет (с 1.10.31). На месте её карточки — «Туннелирование».
        if (!up) {
            trafficSample = null
            if (s.simpleRate.visibility != View.GONE) s.simpleRate.visibility = View.GONE
        }
        renderTunnelCard()

        // Резервная точка текущей сети (у Wi-Fi и мобильной — свои) и что о ней знает дозор.
        val marks = parseMarks(snap?.marks)
        val group = ConfigShortlist.group(runCatching { TuningCache.transportOf(this) }.getOrDefault(""))
        s.simpleBackupTitle.text = getString(
            R.string.simple_backup_title_net,
            getString(if (group == ConfigShortlist.GROUP_MOBILE) R.string.net_mobile else R.string.net_wifi)
        )
        val backup = prefs.backupFor(group)
        if (backup.isNotBlank() && (!up || backup != endpoint)) {
            val bm = marks[backup.trim()]
            if (bm != null && bm.fails > 0 && bm.failAt >= bm.okAt) {
                scheduleBackupReplacement(group, backup, endpoint, up, snap?.marks.orEmpty(), marks)
            }
        }
        if (backup.isBlank()) {
            s.simpleBackupValue.text = getString(R.string.simple_backup_none)
            s.simpleBackupState.text = getString(R.string.simple_backup_hint_none)
            s.simpleBackupState.setTextColor(col(R.color.colorOnSurfaceVariant))
        } else {
            s.simpleBackupValue.text = backup
            val text = if (up && backup == endpoint) getString(R.string.mark_current)
            else markText(backup, marks) ?: getString(R.string.mark_unknown)
            val color = if (up && backup == endpoint) ContextCompat.getColor(this, R.color.check_ok)
            else markColor(backup, marks)
            s.simpleBackupState.text = dotLine(text, color)
            s.simpleBackupState.setTextColor(col(R.color.colorOnSurfaceVariant))
        }
    }

    /**
     * «↓ … · ↑ …» на кнопке — сколько качается в эту секунду. Считаем по трафику своего приложения:
     * через его сокет идёт весь туннель (в зашифрованном виде), так что это и есть поток всех
     * приложений в туннеле. Снимок сервиса для этого не годится: он обновляется раз в минуту.
     * С 1.10.31 это и есть «скорость» упрощённого экрана — без ручного замера.
     */
    private fun updateLiveRate() {
        val s = binding.simple
        val on = lastOrbState == PowerOrbView.STATE_ON || lastOrbState == PowerOrbView.STATE_ERROR
        if (!on) {
            trafficSample = null
            if (s.simpleRate.visibility != View.GONE) s.simpleRate.visibility = View.GONE
            return
        }
        val uid = android.os.Process.myUid()
        val rx = android.net.TrafficStats.getUidRxBytes(uid)
        val tx = android.net.TrafficStats.getUidTxBytes(uid)
        if (rx < 0L || tx < 0L) {
            s.simpleRate.visibility = View.GONE
            return
        }
        val t = android.os.SystemClock.elapsedRealtime()
        val prev = trafficSample
        trafficSample = Triple(t, rx, tx)
        if (prev == null) return
        val dt = t - prev.first
        if (dt <= 0L) return
        // Байты за миллисекунды × 8 = килобиты в секунду.
        val down = ((rx - prev.second).coerceAtLeast(0L) * 8L / dt).toInt()
        val upRate = ((tx - prev.third).coerceAtLeast(0L) * 8L / dt).toInt()
        // С 1.10.32 — две строки, «↓ …» над «↑ …», стрелки цветом кнопки: в одну строку скорость
        // упиралась в кольцо (снимок экрана 22.11).
        val text = getString(R.string.simple_rate, SpeedTest.human(down), SpeedTest.human(upRate))
        if (s.simpleRate.text.toString() != text) {
            val styled = android.text.SpannableString(text)
            val accent = if (premium) look.accent else ContextCompat.getColor(this, R.color.orb_accent)
            val upColor = if (designKind == Prefs.DESIGN_GLASS) look.partner else accent
            text.forEachIndexed { i, c ->
                if (c == '↓' || c == '↑') {
                    styled.setSpan(
                        android.text.style.ForegroundColorSpan(if (c == '↑') upColor else accent),
                        i, i + 1, android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
                    )
                    styled.setSpan(android.text.style.StyleSpan(android.graphics.Typeface.BOLD), i, i + 1, android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                }
            }
            s.simpleRate.text = styled
        }
        s.simpleRate.visibility = View.VISIBLE
        runCatching { fitRateToOrb(text.split('\n')) }
    }

    /** Обычный размер строки скорости (px) — из разметки; запоминается до первого уменьшения. */
    private var rateBasePx = 0f

    /**
     * Скорость — целиком внутри внутреннего кольца кнопки (с 1.10.32). Строки стоят в нижней
     * половине круга, где он уже; ширина круга на высоте строки — хорда. Не помещается (крупный
     * шрифт в настройках телефона, «100 Мбит/с») — уменьшаем шрифт, но не меньше 9sp.
     *
     * Колонка (значок, «Подключено», время, скорость) стоит по центру кнопки, поэтому низ i-й строки
     * лежит на above/2 + (i + 1 − n/2)·h ниже центра, где above — высота всего, что над скоростью (от
     * размера скорости не зависит), h — высота строки. Расчёт не опирается на текущий размер строки:
     * размер не «прыгает» туда-обратно каждую секунду.
     */
    private fun fitRateToOrb(lines: List<String>) {
        val s = binding.simple
        val rate = s.simpleRate
        val orb = s.simpleOrb
        if (orb.width <= 0 || !rate.isLaidOut || rate.height <= 0) {
            // Строка только что появилась и ещё не разложена — посчитаем после раскладки.
            rate.post { runCatching { if (rate.isLaidOut && rate.height > 0) fitRateToOrb(lines) } }
            return
        }
        val dm = resources.displayMetrics
        if (rateBasePx <= 0f) rateBasePx = rate.textSize
        val base = rateBasePx
        // Внутреннее кольцо — 0.76 размера кнопки минус 7dp (см. PowerOrbView), и ещё 5dp поля.
        val radius = s.simpleOrbView.innerRadius() - 5f * dm.density
        val above = rate.top.toFloat()
        val paint = android.text.TextPaint(rate.paint).apply { textSize = base }
        val fm = paint.fontMetrics
        val lineH = (fm.bottom - fm.top) + rate.lineSpacingExtra
        val widths = lines.map { paint.measureText(it) }
        val n = lines.size
        val min = android.util.TypedValue.applyDimension(android.util.TypedValue.COMPLEX_UNIT_SP, 9f, dm)
        val step = android.util.TypedValue.applyDimension(android.util.TypedValue.COMPLEX_UNIT_SP, 0.5f, dm)
        var size = base
        while (size > min) {
            val k = size / base
            val fits = widths.indices.all { i ->
                val y = above / 2f + (i + 1 - n / 2f) * lineH * k
                val half = if (y >= radius) 0f else kotlin.math.sqrt(radius * radius - y * y)
                widths[i] * k / 2f <= half
            }
            if (fits) break
            size -= step
        }
        size = size.coerceAtLeast(min)
        if (abs(rate.textSize - size) > 0.5f) rate.setTextSize(android.util.TypedValue.COMPLEX_UNIT_PX, size)
    }

    /** «00:12:34» от начала текущей сессии (время помнит сервис — переживает перезапуск экрана). */
    private fun uptimeClock(snap: TunnelStatus?): String {
        val since = snap?.startedAt?.takeIf { it > 0L } ?: tunnelStartedAtLocal
        if (since <= 0L) return "00:00:00"
        val sec = ((System.currentTimeMillis() - since) / 1000L).coerceAtLeast(0L)
        return String.format(java.util.Locale.US, "%02d:%02d:%02d", sec / 3600, (sec % 3600) / 60, sec % 60)
    }

    /** Чтение тройки — не во время рисования; результат применяем только к прежнему состоянию. */
    private fun scheduleBackupReplacement(
        group: String, backup: String, endpoint: String, up: Boolean,
        marksText: String, marks: Map<String, PointMark>
    ) {
        val key = "$group|$backup|$endpoint|$up|$marksText"
        val now = android.os.SystemClock.elapsedRealtime()
        if (key == backupCheckKey && now - backupCheckAt < 30_000L) return
        backupCheckKey = key
        backupCheckAt = now
        Thread({
            val replacement = runCatching {
                ConfigShortlist.forGroup(applicationContext, group).firstOrNull { candidate ->
                    val ep = candidate.endpoint.trim()
                    val cm = marks[ep]
                    ep.isNotBlank() && ep != backup.trim() && (!up || ep != endpoint) &&
                        (cm == null || cm.fails == 0 || cm.okAt > cm.failAt)
                }?.endpoint
            }.getOrNull()
            if (replacement.isNullOrBlank()) return@Thread
            runOnUiThread {
                if (isDestroyed || backupCheckKey != key || prefs.backupFor(group) != backup) return@runOnUiThread
                val current = runCatching { TunnelStatusBus.snapshot(this) }.getOrNull()
                val currentUp = runCatching { tunnel.isUp }.getOrDefault(false)
                val currentGroup = ConfigShortlist.group(runCatching { TuningCache.transportOf(this) }.getOrDefault(""))
                if (currentGroup != group || current?.marks.orEmpty() != marksText || currentUp != up ||
                    (currentUp && current?.endpoint != endpoint)) return@runOnUiThread
                prefs.setBackupFor(group, replacement)
                updateSimple()
            }
        }, "warpscout-backup-choice").apply { isDaemon = true }.start()
    }

    /** Перечитываем выходы приложений из снимка VPN-процесса, пока экран открыт. */
    private val appExitStatusTick = object : Runnable {
        override fun run() {
            if (!screenResumed) return
            if (prefs.secondExitOn && (appExitStatusViews.isNotEmpty() || appRowExitStatusViews.isNotEmpty())) {
                runCatching { reloadAppAutoStatusAsync() }
            }
            tunnelHandler.postDelayed(this, 10_000L)
        }
    }

    /**
     * Таймер работы на кнопке — раз в секунду, только пока упрощённый экран на виду и туннель
     * работает. Перерисовывается одна строка текста; в фоне таймер стоит (см. onPause).
     */
    private val simpleTick = object : Runnable {
        override fun run() {
            if (!screenResumed) return
            val ticking = lastOrbState == PowerOrbView.STATE_ON || lastOrbState == PowerOrbView.STATE_ERROR
            if (!simpleShown()) {
                // «Премиум» (с 1.10.49-beta7): часы на кольце «Главной» расширенного вида. Туннель не
                // работает — тик не нужен; его снова запустит [updateAdvOrb], когда подключится.
                if (!premium || !ticking) return
                if (selectedTab == TAB_START) runCatching {
                    binding.advTimer.text = uptimeClock(TunnelStatusBus.snapshot(this@MainActivity))
                }
                tunnelHandler.postDelayed(this, 1000L)
                return
            }
            if (ticking) {
                runCatching {
                    val snap = TunnelStatusBus.snapshot(this@MainActivity)
                    binding.simple.simpleTimer.text = uptimeClock(snap)
                }
            }
            runCatching { updateLiveRate() }
            tunnelHandler.postDelayed(this, 1000L)
        }
    }

    private fun startSimpleTick() {
        tunnelHandler.removeCallbacks(simpleTick)
        if (screenResumed && (simpleShown() || premium)) tunnelHandler.postDelayed(simpleTick, 1000L)
    }

    /** Подпись группы сетей для сообщений: «Wi-Fi» / «мобильная». */
    private fun groupName(group: String): String =
        getString(if (group == ConfigShortlist.GROUP_MOBILE) R.string.net_mobile else R.string.net_wifi)

    /**
     * Сделать точку резервной для её сети или снять отметку, если она уже резервная. Только
     * запоминает: туннель не трогается (переход сейчас — отдельной кнопкой «Перейти сейчас»).
     */
    private fun toggleBackup(endpoint: String, group: String) {
        val ep = endpoint.trim()
        if (ep.isEmpty()) return
        if (prefs.backupFor(group) == ep) {
            prefs.setBackupFor(group, "")
            TunnelDebug.stage("резервная точка для сети «${groupName(group)}» снята")
            banner(getString(R.string.backup_cleared_group, groupName(group)))
        } else {
            prefs.setBackupFor(group, ep)
            TunnelDebug.stage("резервная точка для сети «${groupName(group)}» выбрана: $ep (туннель не трогаю)")
            banner(getString(R.string.backup_set_group, groupName(group), ep))
        }
        runCatching { renderShortlist() }
        updateSimple()
    }

    private fun showBackupSheet() {
        runCatching { showBackupSheetUnsafe() }.onFailure { t ->
            TunnelDebug.error("выбор резервной точки: " + SafeMode.describe(t))
            banner(getString(R.string.banner_ui_error, SafeMode.describe(t)), error = true)
        }
    }

    /** Единая механика свайпа для нижних шторок «Туннелирование» и «Резервные выходы». */
    private fun configureStandardBottomSheet(dialog: com.google.android.material.bottomsheet.BottomSheetDialog) {
        dialog.behavior.apply {
            isFitToContents = true
            isHideable = true
            isDraggable = true
            skipCollapsed = false
            state = com.google.android.material.bottomsheet.BottomSheetBehavior.STATE_EXPANDED
        }
    }

    /**
     * Выбор резервной точки: две части — Wi-Fi и мобильная сеть, у каждой своя тройка лучших и
     * своя резервная (обе можно выбрать, находясь на Wi-Fi). Отметка только запоминает точку: если
     * текущая замолчит, сервис сам перейдёт на резервную своей сети. «Перейти сейчас» — отдельная
     * кнопка, и только у точек текущей сети (сначала проба рядом с работающим туннелем).
     */
    private fun showBackupSheetUnsafe() {
        val dialog = com.google.android.material.bottomsheet.BottomSheetDialog(this)
        val sheet = dev.warpscout.app.databinding.SheetBackupBinding.inflate(layoutInflater)
        ensureCurrentOwnExitSaved()
        val all = runCatching { ConfigShortlist.load(this) }.getOrDefault(emptyList())
        val custom = runCatching { CustomExitConfigs.load(this) }.getOrDefault(emptyList())
        sheet.sheetEmpty.visibility = if (all.isEmpty() && custom.isEmpty()) View.VISIBLE else View.GONE
        // Части «Wi-Fi» и «Мобильная сеть» — общей функцией с карточкой расширенного вида: выбор
        // резервной и подбор для каждой сети выглядят и работают одинаково в обоих режимах.
        // После смены отметки шторка перерисовывается сама: «Снять отметку» появляется и уходит.
        fun fill() {
            val hasPoints = runCatching { ConfigShortlist.load(this) }.getOrDefault(emptyList()).isNotEmpty()
            val hasCustom = runCatching { CustomExitConfigs.load(this) }.getOrDefault(emptyList()).isNotEmpty()
            sheet.sheetEmpty.visibility = if (hasPoints || hasCustom) View.GONE else View.VISIBLE
            fillPointGroups(
                sheet.sheetRows,
                leave = { dialog.dismiss() },
                changed = {
                    runCatching { renderShortlist() }
                    updateSimple()
                    runCatching { fill() }
                },
                reopenAfterCustomPick = true,
            )
        }
        fill()
        dialog.setContentView(sheet.root)
        configureStandardBottomSheet(dialog)
        dialog.setOnDismissListener { updateSimple() }
        dialog.show()
    }

    // -------------------------------------------- резервный выход: свои серверы (этап 3)
    //
    // Отдельный пункт (не «второй выход»): профили vless://trojan:// — TCP-выходы, назначаемые
    // приложениям в «Туннелировании» (и «всему трафику»); WG/AWG-конфиги здесь же. Способы
    // добавить: само (открытые подборки с проверкой живости — как в Proton-приложении), ссылкой
    // из буфера, подпиской по ссылке (сама обновляется кнопкой) и файлом. Хранилище общее —
    // CustomExitConfigs: те же профили видны и в шторке резервных точек.

    /** Открытые подборки бесплатных серверов для «Найти самому» (plain-списки ссылок). */
    private val autosearchSources = listOf(
        "https://raw.githubusercontent.com/MhdiTaheri/V2rayCollector/main/sub/vless",
        "https://raw.githubusercontent.com/MhdiTaheri/V2rayCollector/main/sub/trojan",
        "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/Eternity.txt",
    )

    private fun selectedReserveId(): String = getSharedPreferences("reserve_quick", MODE_PRIVATE)
        .getString("selected_id", "").orEmpty()

    private fun showReserveExitSheet() {
        val dialog = com.google.android.material.bottomsheet.BottomSheetDialog(this)
        val scroll = android.widget.ScrollView(this)
        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20f), dp(8f), dp(20f), dp(24f))
        }
        scroll.addView(container)

        fun caption(text: CharSequence, top: Float = 2f, bottom: Float = 6f) = android.widget.TextView(this).apply {
            this.text = text
            setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodySmall)
            setTextColor(col(R.color.colorOnSurfaceVariant))
            setPadding(0, dp(top), 0, dp(bottom))
        }
        fun bigButton(text: String, onClick: () -> Unit) = com.google.android.material.button.MaterialButton(
            this, null, com.google.android.material.R.attr.materialButtonOutlinedStyle
        ).apply {
            this.text = text
            setOnClickListener { onClick() }
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(4f) }
        }

        var statusView: android.widget.TextView? = null
        var searchButton: com.google.android.material.button.MaterialButton? = null
        fun fill() {
            container.removeAllViews()
            container.addView(
                android.widget.TextView(this).apply {
                    text = getString(R.string.reserve_title)
                    setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_TitleLarge)
                    setPadding(0, 0, 0, dp(4f))
                }
            )
            container.addView(caption(getString(R.string.reserve_hint)))

            val search = bigButton(if (reserveSearchRunning) getString(R.string.reserve_quick_searching) else getString(R.string.reserve_add_auto)) {
                autoFindReserveExits(onStatus = { status ->
                    statusView?.text = status
                    searchButton?.isEnabled = !reserveSearchRunning
                    searchButton?.setText(if (reserveSearchRunning) R.string.reserve_quick_searching else R.string.reserve_add_auto)
                }) { if (dialog.isShowing) fill() }
            }
            search.isEnabled = !reserveSearchRunning
            searchButton = search
            container.addView(search)
            statusView = caption(reserveSearchStatus, top = 0f, bottom = 4f)
            container.addView(statusView)
            container.addView(caption(getString(R.string.reserve_add_auto_warn), top = 0f, bottom = 8f))
            container.addView(bigButton(getString(R.string.reserve_add_link)) { showAddReserveLinkDialog { fill() } })
            container.addView(bigButton(getString(R.string.reserve_add_sub)) { showAddReserveSubDialog { fill() } })
            container.addView(bigButton(getString(R.string.reserve_add_file)) {
                dialog.dismiss()
                addCustomExitFromSheet()
            })

            val subs = runCatching { CustomExitSubs.list(this) }.getOrDefault(emptyList())
            if (subs.isNotEmpty()) {
                container.addView(caption(getString(R.string.reserve_subs_header), top = 14f, bottom = 2f))
                subs.forEach { sub ->
                    container.addView(
                        android.widget.TextView(this).apply {
                            val stamp = if (sub.updatedAt > 0) {
                                java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.SHORT, java.text.DateFormat.SHORT)
                                    .format(java.util.Date(sub.updatedAt))
                            } else "—"
                            text = sub.url.take(70) + "\n" + getString(R.string.reserve_sub_stamp, stamp)
                            setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodyMedium)
                            setPadding(dp(12f), dp(10f), dp(12f), dp(10f))
                            isClickable = true
                            isFocusable = true
                            background = androidx.appcompat.content.res.AppCompatResources.getDrawable(this@MainActivity, android.R.drawable.list_selector_background)
                            setOnClickListener { refreshReserveSub(sub) { fill() } }
                            setOnLongClickListener {
                                confirmDeleteReserveSub(sub) { fill() }
                                true
                            }
                        }
                    )
                }
            }

            val entries = runCatching { CustomExitConfigs.load(this) }.getOrDefault(emptyList())
            container.addView(caption(getString(R.string.reserve_profiles_header), top = 14f, bottom = 2f))
            if (entries.isEmpty()) {
                container.addView(caption(getString(R.string.reserve_profiles_empty)))
            } else {
                entries.forEach { entry ->
                    container.addView(
                        android.widget.TextView(this).apply {
                            val endpoint = when {
                                dev.warpscout.core.proxy.ProxyLink.looksLike(entry.config) ->
                                    (dev.warpscout.core.proxy.ProxyLink.parse(entry.config) as? dev.warpscout.core.proxy.ProxyLink.Result.Ok)?.cfg?.describe().orEmpty()
                                else -> runCatching { WgConf.toWarpConfig("Свой выход", entry.config) }.getOrNull()?.endpoint?.render().orEmpty()
                            }
                            val tag = if (entry.sub.isNotBlank()) " · " + getString(R.string.reserve_from_sub) else ""
                            val selected = entry.id == selectedReserveId()
                            text = (if (selected) "✓ " else "") + shortExitName(entry) + tag + if (endpoint.isBlank()) "" else "\n" + endpoint
                            setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodyMedium)
                            setPadding(dp(12f), dp(10f), dp(12f), dp(10f))
                            isClickable = true
                            isFocusable = true
                            background = androidx.appcompat.content.res.AppCompatResources.getDrawable(this@MainActivity, android.R.drawable.list_selector_background)
                            setOnClickListener {
                                getSharedPreferences("reserve_quick", MODE_PRIVATE).edit().putString("selected_id", entry.id).apply()
                                fill()
                            }
                            setOnLongClickListener {
                                showCustomExitActions(entry) { fill(); runCatching { renderShortlist() } }
                                true
                            }
                        }
                    )
                }
            }
            container.addView(caption(getString(R.string.reserve_choose_hint), top = 8f))
        }

        fill()
        dialog.setContentView(scroll)
        configureStandardBottomSheet(dialog)
        dialog.show()
    }

    private fun applyReserveProfile(entry: CustomExitConfigs.Entry, full: Boolean, startIfStopped: Boolean) {
        val before = currentTunnelChoice()
        val wasActive = tunnel.isUp || tunnel.active
        val after = before.copy(
            appsMode = Prefs.APPS_ALL,
            routes = if (full) 0 else before.routes,
            sitesOn = if (full) false else before.sitesOn,
            browserSites = if (full) false else before.browserSites,
            exits = mapOf(AppExit.ALL_PACKAGES to AppExit.CUSTOM_BASE),
            customExits = mapOf(AppExit.ALL_PACKAGES to entry.id),
        )
        saveTunnelSheet(after, before) {
            if (startIfStopped && !wasActive) {
                // Продолжить после системного разрешения VPN, не заставляя повторять поиск.
                pendingVpnPermissionAction = { toggleTunnel() }
                if (tunnel.ensurePermission(this)) {
                    pendingVpnPermissionAction = null
                    toggleTunnel()
                }
            }
        }
    }

    private var reserveSearchRunning = false
    private var reserveSearchStatus = ""

    private fun quickReserveConnect() {
        if (prefs.primaryProton) {
            banner(getString(R.string.reserve_primary_conflict), error = true)
            return
        }
        if (Build.VERSION.SDK_INT < 29) {
            banner(getString(R.string.reserve_android_required), error = true)
            return
        }
        if (reserveSearchRunning || preparingRoutes || connecting || engine.running) {
            banner(getString(R.string.reserve_busy), error = true)
            return
        }
        val settings = getSharedPreferences("reserve_quick", MODE_PRIVATE)
        fun find(full: Boolean) {
            binding.simple.simpleReserveConnect.isEnabled = false
            binding.simple.simpleReserveConnect.setText(R.string.reserve_quick_searching)
            autoFindReserveExits { profiles ->
                binding.simple.simpleReserveConnect.isEnabled = true
                binding.simple.simpleReserveConnect.setText(R.string.reserve_quick_connect)
                if (profiles.isNotEmpty()) {
                    banner(getString(R.string.reserve_connecting))
                    applyReserveProfile(profiles.first(), full, true)
                }
            }
        }
        if (settings.contains("full")) {
            find(settings.getBoolean("full", false))
        } else {
            android.app.AlertDialog.Builder(this)
                .setTitle(R.string.reserve_quick_connect)
                .setMessage(R.string.reserve_quick_warning)
                .setPositiveButton(R.string.all_apps_full_yes) { _, _ ->
                    settings.edit().putBoolean("full", true).apply(); find(true)
                }
                .setNegativeButton(R.string.all_apps_full_no) { _, _ ->
                    settings.edit().putBoolean("full", false).apply(); find(false)
                }
                .setNeutralButton(android.R.string.cancel, null).show()
        }
    }

    /** «Найти самому»: скачать открытые подборки, проверить живость, добавить самые быстрые. */
    private fun autoFindReserveExits(
        onStatus: (String) -> Unit = {},
        done: (List<CustomExitConfigs.Entry>) -> Unit,
    ) {
        if (reserveSearchRunning) {
            onStatus(reserveSearchStatus)
            return
        }
        reserveSearchRunning = true
        fun progress(message: String) {
            reserveSearchStatus = message
            onStatus(message)
        }
        fun finish(entries: List<CustomExitConfigs.Entry>, message: String) {
            reserveSearchRunning = false
            progress(message)
            banner(message, error = entries.isEmpty())
            done(entries)
        }
        progress(getString(R.string.reserve_search_loading))
        val cm = getSystemService(android.content.Context.CONNECTIVITY_SERVICE) as android.net.ConnectivityManager
        val network = cm.allNetworks.filter { net ->
            val caps = cm.getNetworkCapabilities(net)
            caps != null && caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
                (caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI) || caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR) || caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_ETHERNET))
        }.sortedByDescending { net ->
            val caps = cm.getNetworkCapabilities(net)
            (if (caps?.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true) 2 else 0) +
                (if (caps?.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI) == true) 1 else 0)
        }.firstOrNull()
        if (network == null) {
            finish(emptyList(), getString(R.string.reserve_search_no_network))
            return
        }
        Thread({
            try {
                val found = LinkedHashMap<String, dev.warpscout.core.proxy.ProxyLink.Config>()
                val xrayCandidates = LinkedHashSet<String>()
                var downloads = 0
                for (url in autosearchSources) {
                    // Сначала обычная сеть, затем системный путь (возможно, действующий VPN).
                    val body = runCatching { fetchText(url, 8_000, 2 * 1024 * 1024, network) }
                        .recoverCatching { fetchText(url, 8_000, 2 * 1024 * 1024) }
                        .onFailure { TunnelDebug.stage("автопоиск: источник недоступен — " + SafeMode.describe(it)) }
                        .getOrNull() ?: continue
                    downloads++
                    val parsed = dev.warpscout.core.proxy.ProxyFetch.parseSubscriptionBody(body)
                    xrayCandidates.addAll(dev.warpscout.core.proxy.ProxyFetch.realityLinks(body))
                    xrayCandidates.addAll(dev.warpscout.core.proxy.ProxyFetch.shadowsocksLinks(body))
                    parsed.configs.forEach { cfg -> found.putIfAbsent("${cfg.proto}|${cfg.secret}|${cfg.host}|${cfg.port}", cfg) }
                    TunnelDebug.stage("автопоиск: обычный разбор " + url.substringAfterLast('/') + " — " + dev.warpscout.core.proxy.ProxyFetch.summary(parsed) + "; Xray проверяется отдельно")
                }
                val all = found.values.shuffled()
                // Не отдаём все места TLS: в бесплатных подборках часто неверные сертификаты.
                val candidates = (all.filter { it.tls }.take(48) + all.filterNot { it.tls }.take(48)).shuffled()
                if (candidates.isNotEmpty()) runOnUiThread {
                    progress(getString(R.string.reserve_search_checking, candidates.size))
                }
                val probeProgress = dev.warpscout.core.proxy.ProxyProbe.Progress()
                val best = dev.warpscout.core.proxy.ProxyProbe.probeBest(candidates, limit = 5, perTimeoutMs = 3500,
                    socketFactory = { network.socketFactory.createSocket() }, resolve = { network.getByName(it) },
                    progress = probeProgress)
                val xrayOk = ArrayList<String>()
                var xrayTried = 0
                var xraySkipped = false
                for (link in xrayCandidates.shuffled().take(6)) {
                    if (anyVpnNetworkUp() || tunnel.isUp || tunnel.active) { xraySkipped = true; break }
                    xrayTried++
                    runOnUiThread { progress("Проверяю Xray: $xrayTried из не более 6") }
                    val result = XrayProbe.run(link, cacheDir, detailed = false)
                    if (anyVpnNetworkUp() || tunnel.isUp || tunnel.active) {
                        xraySkipped = true
                        xrayOk.clear()
                        break
                    }
                    if (result.ok) xrayOk.add(link)
                }
                runOnUiThread {
                    val added = best.map { (cfg, ms) ->
                        CustomExitConfigs.add(this, getString(R.string.reserve_auto_name, cfg.host, ms), CustomExitSubs.renderLink(cfg))
                    }.toMutableList()
                    if (!anyVpnNetworkUp() && !tunnel.isUp && !tunnel.active) xrayOk.forEach { link ->
                        val name = if (XrayLinks.isShadowsocksLink(link)) "Shadowsocks · найден" else "VLESS REALITY · найден"
                        added.add(CustomExitConfigs.add(this, name, link))
                    }
                    val message = when {
                        added.isNotEmpty() -> getString(R.string.reserve_auto_done, added.size)
                        downloads == 0 -> getString(R.string.reserve_search_sources_failed)
                        candidates.isEmpty() && xrayCandidates.isEmpty() -> getString(R.string.reserve_search_no_supported)
                        else -> getString(R.string.reserve_search_none_verified, probeProgress.tried.get())
                    }
                    val detail = if (xraySkipped) " Xray не проверен полностью: отключите VPN." else " Xray проверено: $xrayTried (не более 6)."
                    TunnelDebug.stage("автопоиск: $message$detail")
                    finish(added, message + detail)
                }
            } catch (t: Exception) {
                TunnelDebug.error("автопоиск: " + SafeMode.describe(t))
                runOnUiThread { finish(emptyList(), getString(R.string.reserve_search_error)) }
            }
        }, "warpscout-autosearch").apply { isDaemon = true }.start()
    }

    /** «Вставить ссылку»: поле ввода + кнопка из буфера обмена. */
    private fun showAddReserveLinkDialog(changed: () -> Unit) {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20f), dp(4f), dp(20f), 0)
        }
        val input = android.widget.EditText(this).apply {
            hint = getString(R.string.reserve_link_hint)
            minLines = 2
            maxLines = 6
            typeface = android.graphics.Typeface.MONOSPACE
            inputType = android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_FLAG_MULTI_LINE or
                android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
        }
        box.addView(input, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT))
        val errorText = android.widget.TextView(this).apply {
            setTextColor(col(R.color.check_fail))
            visibility = View.GONE
            setPadding(0, dp(8f), 0, dp(8f))
        }
        box.addView(errorText)
        val dialog = com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
            .setTitle(R.string.reserve_add_link)
            .setView(box)
            .setPositiveButton(R.string.reserve_add, null)
            .setNeutralButton(R.string.reserve_paste, null)
            .setNegativeButton(android.R.string.cancel, null)
            .create()
        dialog.setOnShowListener {
            dialog.getButton(androidx.appcompat.app.AlertDialog.BUTTON_NEUTRAL).setOnClickListener {
                val clip = (getSystemService(android.content.Context.CLIPBOARD_SERVICE) as? android.content.ClipboardManager)
                    ?.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(this)?.toString().orEmpty()
                if (clip.isNotBlank()) input.setText(clip.trim())
            }
            dialog.getButton(androidx.appcompat.app.AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                errorText.visibility = View.GONE
                if (addReserveText(input.text?.toString().orEmpty()) { message ->
                    errorText.text = message
                    errorText.visibility = View.VISIBLE
                }) {
                    dialog.dismiss()
                    changed()
                }
            }
        }
        dialog.show()
    }

    /**
     * Добавить профиль из текста (ссылка vless/trojan или WG-конфиг). Возвращает true при успехе;
     * причина отказа показывается баннером.
     */
    private fun addReserveText(raw: String, onError: (String) -> Unit): Boolean {
        val text = raw.replace("\uFEFF", "").trim()
        if (text.isEmpty()) {
            onError(getString(R.string.reserve_empty_link))
            return false
        }
        if (XrayLinks.isXrayLink(text)) {
            if (runCatching { XrayLinks.outbound(text) }.isFailure) {
                onError("Не удалось разобрать ссылку VLESS/REALITY или Shadowsocks")
                return false
            }
            val name = runCatching { java.net.URLDecoder.decode(text.substringAfter('#', ""), "UTF-8") }
                .getOrDefault("").trim().ifBlank { if (XrayLinks.isShadowsocksLink(text)) "Shadowsocks" else "VLESS REALITY" }
            val entry = CustomExitConfigs.add(this, name, text)
            if (CustomExitConfigs.load(this).none { it.id == entry.id && it.config == text }) {
                onError(getString(R.string.reserve_save_failed))
                return false
            }
            banner(getString(R.string.custom_exit_added) + ": " + entry.name)
            return true
        }
        if (dev.warpscout.core.proxy.ProxyLink.looksLike(text)) {
            return when (val r = dev.warpscout.core.proxy.ProxyLink.parse(text)) {
                is dev.warpscout.core.proxy.ProxyLink.Result.Ok -> {
                    val entry = CustomExitConfigs.add(this, r.cfg.name.ifBlank { r.cfg.describe() }, text)
                    if (CustomExitConfigs.load(this).none { it.id == entry.id && it.config == text }) {
                        onError(getString(R.string.reserve_save_failed))
                        return false
                    }
                    TunnelDebug.stage("резервный выход: добавлен по ссылке — ${r.cfg.describe()}")
                    banner(getString(R.string.custom_exit_added) + ": " + entry.name)
                    true
                }
                is dev.warpscout.core.proxy.ProxyLink.Result.Bad -> {
                    onError(getString(R.string.reserve_link_error, r.why))
                    false
                }
            }
        }
        val parsed = runCatching { WgConf.toWarpConfig("Свой выход", text) }.getOrNull()
        if (parsed == null || ProtonFree.isProton(text)) {
            onError(getString(R.string.reserve_invalid_link))
            return false
        }
        val entry = CustomExitConfigs.add(this, parsed.endpoint.render(), text)
        if (CustomExitConfigs.load(this).none { it.id == entry.id && it.config == text }) {
            onError(getString(R.string.reserve_save_failed))
            return false
        }
        TunnelDebug.stage("резервный выход: добавлен WG — ${parsed.endpoint.render()}")
        banner(getString(R.string.custom_exit_added) + ": " + entry.name)
        return true
    }

    /** «Подписка по ссылке»: ввести URL → скачать → разобрать → сохранить для обновлений. */
    private fun showAddReserveSubDialog(changed: () -> Unit) {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20f), dp(4f), dp(20f), 0)
        }
        val input = android.widget.EditText(this).apply {
            hint = getString(R.string.reserve_sub_hint_url)
            maxLines = 1
            inputType = android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_VARIATION_URI
        }
        box.addView(input, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT))
        com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
            .setTitle(R.string.reserve_add_sub)
            .setMessage(R.string.reserve_sub_hint)
            .setView(box)
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(R.string.reserve_add) { _, _ ->
                val url = input.text?.toString()?.trim().orEmpty()
                if (!url.startsWith("https://") && !url.startsWith("http://")) {
                    banner(getString(R.string.reserve_sub_bad_url), error = true)
                    return@setPositiveButton
                }
                banner(getString(R.string.reserve_sub_fetching))
                Thread({
                    val body = runCatching { fetchText(url, 12_000, 2 * 1024 * 1024) }.getOrElse {
                        runOnUiThread { banner(getString(R.string.reserve_sub_fail, SafeMode.describe(it)), error = true) }
                        return@Thread
                    }
                    val sub = CustomExitSubs.add(this, url)
                    val result = CustomExitSubs.applyBody(this, sub, body)
                    TunnelDebug.stage("подписка ${url.take(50)}: ${result.detail}")
                    runOnUiThread {
                        banner(getString(R.string.reserve_sub_added, result.detail))
                        changed()
                    }
                }, "warpscout-sub-fetch").apply { isDaemon = true }.start()
            }
            .show()
    }

    /** Обновить подписку: выжившие серверы сохраняют id (назначения приложений не слетают). */
    private fun refreshReserveSub(sub: CustomExitSubs.Sub, done: () -> Unit) {
        banner(getString(R.string.reserve_sub_fetching))
        Thread({
            val body = runCatching { fetchText(sub.url, 12_000, 2 * 1024 * 1024) }.getOrElse {
                runOnUiThread { banner(getString(R.string.reserve_sub_fail, SafeMode.describe(it)), error = true) }
                return@Thread
            }
            val result = CustomExitSubs.applyBody(this, sub, body)
            TunnelDebug.stage("подписка обновлена: ${result.detail} (новых ${result.added}, ушло ${result.removed})")
            runOnUiThread {
                banner(getString(R.string.reserve_sub_updated, result.total, result.added, result.removed))
                done()
            }
        }, "warpscout-sub-refresh").apply { isDaemon = true }.start()
    }

    private fun confirmDeleteReserveSub(sub: CustomExitSubs.Sub, done: () -> Unit) {
        com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
            .setTitle(R.string.reserve_sub_delete)
            .setMessage(getString(R.string.reserve_sub_delete_confirm, sub.url.take(60)))
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(R.string.custom_exit_delete) { _, _ ->
                CustomExitSubs.remove(this, sub.id)
                done()
            }
            .show()
    }

    /** GET текст: таймауты и потолок размера (подборки бывают большими). */
    private fun fetchText(url: String, timeoutMs: Int, maxBytes: Int, network: android.net.Network? = null): String {
        val target = java.net.URL(url)
        val conn = (network?.openConnection(target) ?: target.openConnection()) as java.net.HttpURLConnection
        conn.connectTimeout = timeoutMs
        conn.readTimeout = timeoutMs
        conn.setRequestProperty("User-Agent", "WilyScout/1.10.52.13")
        try {
            val code = conn.responseCode
            if (code !in 200..299) throw java.io.IOException("HTTP $code")
            conn.inputStream.use { input ->
                val out = java.io.ByteArrayOutputStream()
                val buf = ByteArray(16 * 1024)
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    out.write(buf, 0, n)
                    if (out.size() > maxBytes) throw java.io.IOException("слишком большой ответ")
                }
                return String(out.toByteArray(), Charsets.UTF_8)
            }
        } finally {
            conn.disconnect()
        }
    }

    // ------------------------------------------------ выход по приложениям (с 1.10.39)
    //
    // Человек 23.11: «дай возможность пропускать через второй канал любые приложения и отключать
    // второй канал для них». Кнопка в строке приложения — «Само» / «Всегда WARP» / «Второй выход»
    // (решил человек: в строке, в обоих режимах). Решает сервис, по владельцу соединения (AppExit).

    /**
     * Выход приложения можно выбирать: Android 10+ (раньше система не говорит VPN, чьё соединение),
     * второй выход включён и его конфиг читается. Иначе кнопки в строках нет.
     */
    /** Второй выход настроен и включён (без учёта своих профилей) — для правил «через второй выход». */
    private fun secondExitAvailable(): Boolean =
        prefs.secondExitOn &&
            runCatching { WgConf.toWarpConfig("второй выход", prefs.secondConf) != null }.getOrDefault(false)

    /**
     * Доступны ли выходы приложений (кнопка выхода в строке, «весь трафик»): второй выход настроен
     * и включён — или есть хоть один профиль в «Моих конфигах» (1.10.52.13: свои выходы живут без
     * второго; раньше без него кнопок не было вовсе, и первое назначение сделать было негде).
     * Android 10+ — система называет владельца соединения только с него.
     */
    private fun appExitsAvailable(): Boolean {
        if (Build.VERSION.SDK_INT < 29) return false
        if (secondExitAvailable()) return true
        if (prefs.operaEnabled || prefs.appExitsOpera.isNotEmpty()) return true
        return (CustomExitConfigs.cached() ?: runCatching { CustomExitConfigs.load(this) }.getOrDefault(emptyList())).isNotEmpty()
    }

    /** Имя своего профиля по uuid назначения; null — назначения нет. */
    private fun customNameOf(pkg: String): String? {
        val uuid = prefs.appExitsCustom[pkg] ?: return null
        return (CustomExitConfigs.cached() ?: runCatching { CustomExitConfigs.load(this) }.getOrDefault(emptyList()))
            .firstOrNull { it.id == uuid }?.name ?: getString(R.string.app_exit_custom_missing)
    }

    private fun exitLabel(rule: Int): String = getString(
        when (rule) {
            AppExit.WARP -> R.string.app_exit_warp
            AppExit.SECOND -> R.string.app_exit_second
            AppExit.OPERA -> R.string.app_exit_opera
            else -> R.string.app_exit_auto
        }
    )

    /** Точный понятный режим адресных правил браузера, отдельно от общего выхода приложения. */
    /** Какие адресные правила у браузера — подпись под названием в списке приложений. */
    private fun browserRulesLabel(): String {
        val lists = prefs.allowBlockIds.any { dev.warpscout.core.lists.AllowLists.byId.containsKey(it) }
        val sites = prefs.tunnelSites.isNotBlank()
        return getString(
            when {
                lists && sites -> R.string.browser_rules_both
                lists -> R.string.browser_rules_lists
                sites -> R.string.browser_rules_sites
                else -> R.string.browser_rules_none
            }
        )
    }

    /**
     * Подпись выхода в строке приложения — ровно «Само», «WARP» или «Второй выход»
     * (1.10.51-beta4-10.16). Раньше у браузера вместо «Само» стояло «По спискам и сайтам»:
     * человек видел в строке не тот набор вариантов, что в меню.
     */
    private fun exitLabelFor(pkg: String, rule: Int): String = customNameOf(pkg) ?: exitLabel(rule)

    /** «Aurora Store — второй выход, Telegram — WARP». */
    private fun exitsSummary(rules: Map<String, Int>): String {
        return rules.entries
            .sortedBy { labelOfPackage(it.key).lowercase() }
            .joinToString(", ") { (pkg, rule) ->
                val exit = customNameOf(pkg) ?: getString(
                    when (rule) {
                        AppExit.SECOND -> R.string.app_exit_second
                        AppExit.OPERA -> R.string.app_exit_opera
                        else -> R.string.app_exit_warp
                    }
                )
                "${labelOfPackage(pkg)} — $exit"
            }
    }

    /**
     * Android применяет IP-маршруты ко всему VPN, а не к отдельному приложению. Поэтому явное
     * правило «Второй выход» гарантирует любые адреса только при полном маршруте либо когда
     * secondWholeActive() расширяет его в режиме «только выбранные». В остальных режимах нельзя
     * незаметно расширить маршруты: это поменяло бы выход и для других приложений.
     */
    private fun exitPartialFor(rule: Int, appsMode: Int = prefs.appsMode): Boolean {
        if (rule != AppExit.SECOND && rule != AppExit.OPERA) return false
        val browser = runCatching { prefs.browserSitesWanted() }.getOrDefault(false)
        val partialRoutes = prefs.routesMode != 0 || browser
        if (!partialRoutes) return false
        // В режиме «только выбранные» полный маршрут включается автоматически для защиты от утечек.
        if (appsMode == Prefs.APPS_ONLY) return false
        return true
    }

    /** Предупредить сразу при выборе (строка тоже подписана). */
    private fun warnExitPartial(pkg: String, rule: Int, appsMode: Int = prefs.appsMode) {
        if (exitPartialFor(rule, appsMode)) {
            toast(getString(R.string.app_exit_partial_toast, prefs.routesModeName(), labelOfPackage(pkg)))
        }
    }

    /**
     * Слот uuid по тому же правилу, что в сервисе (CustomExitPlan), для числовых правил шторки:
     * sortedBy uuid, не больше MAX_ACTIVE. Сверх лимита uuid слота не получает — назначение
     * хранится и поднимется, когда место освободится (сервис пишет об этом в журнал).
     */
    private fun planSheetSlots(assigned: Map<String, String>): Map<String, Int> {
        val entries = runCatching { CustomExitConfigs.load(this) }.getOrDefault(emptyList())
        val plan = CustomExitPlan.of(assigned, entries.map { it.id }.toSet()) { id ->
            entries.firstOrNull { it.id == id }?.name ?: getString(R.string.app_exit_custom_missing)
        }
        return plan.slotById
    }

    private fun shortExitName(entry: CustomExitConfigs.Entry): String {
        val all = CustomExitConfigs.load(this)
        val auto = entry.name.startsWith("Авто ") || entry.name.startsWith("Auto ")
        if (!auto && entry.name.length <= 16) return entry.name
        val group = all.filter { (it.name.startsWith("Авто ") || it.name.startsWith("Auto ")) == auto }
        val index = (group.indexOfFirst { it.id == entry.id } + 1).coerceAtLeast(1)
        return getString(if (auto) R.string.reserve_short_auto else R.string.reserve_short_own, index)
    }

    /** Меню выхода приложения: «Само» автоматизирует failover, фиксированные выходы — ручные. */
    private fun showExitMenu(anchor: View, pkg: String, current: Int, stagedCustoms: Map<String, String> = prefs.appExitsCustom, onPick: (Int, String?) -> Unit) {
        val popup = androidx.appcompat.widget.PopupMenu(this, anchor)
        val menu = popup.menu
        // Номера пунктов 1..3 — правило + 1: пункт с номером 0 у меню значит «без номера».
        // Пункты — ровно три и коротко (1.10.51-beta4-10.16): «Само», «WARP», «Второй выход».
        // Пояснения к ним больше не пишем: в строке приложения и в меню видно одно и то же слово.
        // «Второй выход» — только когда он настроен и включён (1.10.52.13): без него правило
        // сохранилось бы, но не действовало (см. Prefs.appExitsActive) — пункт-пустышка.
        menu.add(0, AppExit.AUTO + 1, 0, getString(R.string.app_exit_menu_auto))
        menu.add(0, AppExit.WARP + 1, 1, getString(R.string.app_exit_menu_warp))
        val secondOn = secondExitAvailable()
        if (secondOn) menu.add(0, AppExit.SECOND + 1, 2, getString(R.string.app_exit_menu_second))
        if (prefs.operaEnabled || current == AppExit.OPERA) {
            val operaLabel = if (prefs.operaEnabled) {
                getString(R.string.app_exit_menu_opera, prefs.operaRegion)
            } else {
                getString(R.string.app_exit_menu_opera_off)
            }
            menu.add(0, AppExit.OPERA + 1, 2, operaLabel)
        }
        // Свои выходы (с 1.10.52.13): все профили «Моих конфигов», пункты ««имя»» с номерами
        // 100+индекс. Текущий узнаём по uuid в назначениях (prefs.appExitsCustom): номер слота в
        // правиле при переименованиях/переупорядочении съезжается, uuid — нет. Профиль, удалённый
        // из «Моих конфигов», но ещё назначенный этому приложению, виден тоже — чтобы его снять.
        val profiles = runCatching { CustomExitConfigs.load(this) }.getOrDefault(emptyList())
            .sortedWith(compareBy<CustomExitConfigs.Entry>({ it.id != selectedReserveId() }, { it.name.lowercase() }, { it.id }))
        val currentUuid = stagedCustoms[pkg]
        profiles.forEachIndexed { i, entry ->
            val label = (if (entry.id == selectedReserveId()) "✓ " else "") + shortExitName(entry)
            menu.add(0, 100 + i, 3 + i, label)
        }
        var checkedId = current + 1
        if (currentUuid != null) {
            val idx = profiles.indexOfFirst { it.id == currentUuid }
            checkedId = if (idx >= 0) 100 + idx else {
                // Только информационная строка (выбор через неё профиля не даёт): ид без пересечения
                // с правилами 1..3 и с профилями 100+.
                menu.add(0, 10_000, 3 + profiles.size, getString(R.string.app_exit_custom_missing))
                10_000
            }
        }
        menu.setGroupCheckable(0, true, true)
        menu.findItem(checkedId)?.isChecked = true
        popup.setOnMenuItemClickListener { item ->
            runCatching {
                when {
                    item.itemId in 1..3 -> onPick(item.itemId - 1, null)
                    item.itemId == AppExit.OPERA + 1 -> onPick(AppExit.OPERA, null)
                    item.itemId == 10_000 -> { /* строка-индикатор удалённого профиля: не выбирается */ }
                    else -> onPick(AppExit.CUSTOM_BASE, profiles.getOrNull(item.itemId - 100)?.id)
                }
            }.onFailure { t ->
                TunnelDebug.error("выход приложения: " + SafeMode.describe(t))
                banner(getString(R.string.banner_ui_error, SafeMode.describe(t)), error = true)
            }
            true
        }
        popup.show()
    }

    /**
     * Отметки под выход приложений: в «только выбранные» — отмечены, в «все, кроме» — не исключены.
     * Всегда новый набор: шторка очищает свой и заливает этим (тот же объект очистился бы вместе с ним).
     */
    private fun alignWithExits(mode: Int, selected: Set<String>, withExit: Set<String>): Set<String> = when (mode) {
        Prefs.APPS_ONLY -> selected + withExit
        Prefs.APPS_EXCEPT -> selected - withExit
        else -> selected.toSet()
    }

    /** Строка вкладки «Туннелирование» с кнопкой выхода справа. */
    private fun exitRow(main: View, pkg: String, rule: Int): View {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = android.view.Gravity.CENTER_VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        }
        main.layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        row.addView(main)
        val button = layoutInflater.inflate(R.layout.item_exit_button, row, false) as com.google.android.material.button.MaterialButton
        button.text = exitLabelFor(pkg, rule)
        button.setOnClickListener { v ->
            showExitMenu(v, pkg, effectiveExitRule(pkg)) { picked, pickedUuid -> pickExitAdvanced(pkg, picked, pickedUuid) }
        }
        appExitButtons[pkg] = button
        val exitColumn = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = android.view.Gravity.CENTER_HORIZONTAL
        }
        exitColumn.addView(button)
        val status = android.widget.TextView(this).apply {
            textSize = 10f
            gravity = android.view.Gravity.CENTER
            visibility = View.GONE
            setPadding(4, 0, 4, 2)
        }
        appExitStatusViews[pkg] = status
        exitColumn.addView(status)
        row.addView(exitColumn)
        return row
    }

    /**
     * Выход выбран на вкладке «Туннелирование»: сразу в настройки (как отметки там же), применяется
     * по «Сохранить и применить». «WARP» или «Второй выход» — приложение идёт через туннель.
     */
    /**
     * Все установленные клиенты Telegram (включая спутники вроде Telegram Web): у сервиса Telegram
     * правило одно на всех — так его читает WarpVpnService.telegramFixed.
     */
    private fun telegramPackages(): List<String> {
        val base = appEntries.map { it.pkg }.filter { AppServices.serviceOf(it)?.title == "Telegram" }
        val all = (base + base.flatMap { p -> AppServices.serviceOf(p)?.companions.orEmpty().map { it.pkg } }).distinct()
        return all.filter { p -> runCatching { packageManager.getApplicationInfo(p, 0) }.isSuccess }
    }

    /**
     * Действующее правило выхода для строки приложения. Для Telegram — общее по всем клиентам:
     * сервис один и правило у него одно. Журнал 06.12: у одного клиента Telegram стояло «Всегда
     * WARP» (так писала автоматика прошлых версий), а строка другого показывала «Само» — человек был
     * уверен, что Telegram идёт сам, и удивлялся, что автопереход на второй выход не срабатывает.
     */
    private fun effectiveExitRule(pkg: String, rules: Map<String, Int> = prefs.appExits): Int {
        if (AppServices.serviceOf(pkg)?.title == "Telegram") {
            val chosen = rules.filterKeys { AppServices.serviceOf(it)?.title == "Telegram" }.values.toSet()
            if (chosen.size == 1) return chosen.first()
        }
        return rules[pkg] ?: AppExit.AUTO
    }

    /** Confirm before a browser rule changes the reach of the VPN's shared IP routes. */
    private fun confirmBrowserExit(
        pkg: String, rule: Int, mode: Int, partialRoutes: Boolean, apply: () -> Unit
    ) {
        if ((rule != AppExit.SECOND && rule != AppExit.OPERA) || !partialRoutes || !Browsers.isBrowser(this, pkg)) {
            apply()
            return
        }
        val message = if (mode == Prefs.APPS_ONLY) {
            getString(R.string.browser_exit_expand_warning, labelOfPackage(pkg))
        } else {
            getString(R.string.browser_exit_partial_warning, labelOfPackage(pkg))
        }
        android.app.AlertDialog.Builder(this)
            .setTitle(R.string.browser_exit_warning_title)
            .setMessage(message)
            .setPositiveButton(R.string.browser_exit_continue) { _, _ -> apply() }
            .setNegativeButton(R.string.browser_exit_cancel, null)
            .show()
    }

    private fun pickExitAdvanced(pkg: String, rule: Int, customUuid: String? = null) {
        val partial = routeModeForSpinner(binding.spinnerRoutes.selectedItemPosition) != 0 ||
            prefs.routesMode != 0 || prefs.featBrowserSites
        confirmBrowserExit(pkg, rule, prefs.appsMode, partial) { applyExitAdvanced(pkg, rule, customUuid) }
    }

    private fun applyExitAdvanced(pkg: String, rule: Int, customUuid: String? = null) {
        val rules = prefs.appExits.toMutableMap()
        // Свой выход (с 1.10.52.13): назначение хранится как «pkg|c|uuid» (см. Prefs.appExitsCustom);
        // числовое правило — только подсказка для интерфейса (слот пересчитывается при подъёме, а
        // сервис раскладывает по uuid). Слот вычисляем планом по обновлённым назначениям.
        val custom = prefs.appExitsCustom.toMutableMap()
        // Telegram имеет общее правило для всех установленных клиентов. «*» (весь трафик) — один ключ.
        val targets = when {
            pkg == AppExit.ALL_PACKAGES -> listOf(pkg)
            AppServices.serviceOf(pkg)?.title == "Telegram" -> telegramPackages().ifEmpty { listOf(pkg) }
            else -> listOf(pkg)
        }
        targets.forEach { target ->
            if (rule == AppExit.AUTO) rules.remove(target) else rules[target] = rule
            if (customUuid == null) custom.remove(target) else custom[target] = customUuid
        }
        if (customUuid != null) {
            // Слот выбранного профиля по обновлённым назначениям (см. CustomExitPlan): сверх лимита
            // активных — числового правила нет, назначение сохраняется и поднимется, когда место
            // освободится (сервис пишет об этом в журнал).
            val entries = runCatching { CustomExitConfigs.load(this) }.getOrDefault(emptyList())
            val plan = CustomExitPlan.of(custom, entries.map { it.id }.toSet()) { id ->
                entries.firstOrNull { it.id == id }?.name ?: getString(R.string.app_exit_custom_missing)
            }
            val slot = plan.slotById[customUuid]
            targets.forEach { target ->
                if (slot != null) rules[target] = AppExit.ruleForSlot(slot) else rules.remove(target)
            }
            if (slot == null) {
                toast(getString(R.string.app_exit_custom_limit, CustomExitSlots.MAX_ACTIVE))
            }
        }
        // Сначала свои назначения: сеттер appExits перечитывает appExitsCustom и должен взять
        // уже обновлённые (иначе строка «pkg|c|uuid» только что назначенного профиля потеряется).
        prefs.appExitsCustom = custom
        prefs.appExits = rules
        if (rule != AppExit.AUTO && pkg != AppExit.ALL_PACKAGES) {
            when (prefs.appsMode) {
                Prefs.APPS_ONLY -> if (pkg !in prefs.appsSelected) {
                    prefs.appsSelected = prefs.appsSelected + pkg
                    noteAppTick(pkg, checked = true)
                    appChecks[pkg]?.isChecked = true
                }
                Prefs.APPS_EXCEPT -> if (pkg in prefs.appsSelected) {
                    prefs.appsSelected = prefs.appsSelected - pkg
                    appChecks[pkg]?.isChecked = false
                }
            }
            if (!Browsers.isBrowser(this, pkg)) warnExitPartial(pkg, rule)
        }
        val label = exitLabelFor(pkg, rule)
        appExitButtons[pkg]?.text = label
        if (targets.size > 1) {
            targets.filter { it != pkg }.forEach { other -> appExitButtons[other]?.text = exitLabelFor(other, rule) }
            TunnelDebug.stage("выход приложения: Telegram — правило одно на всех клиентов (${targets.size}): $label")
        }
        TunnelDebug.stage("выход приложения: ${labelOfPackage(pkg)} — $label")
        updateAppsState()
        markSettingsDirty(getString(R.string.dirty_app_exits))
    }

    // ------------------------------------------------ Proton кнопкой (с 1.10.44-beta5)

    /**
     * «Подключить второй выход (Proton)»: ключ у Proton без сайта — см. ProtonConnect.
     *
     * С 1.10.45 — сначала туннель. Proton из России закрыт, ключ приложение получает через свой
     * туннель; при выключенном запрос уходил напрямую и падал с «Unable to resolve host
     * vpn-api.proton.me» (скриншот 25.11). Теперь кнопка говорит, что туннель выключен, и даёт включить
     * его ([beginSecondSetup] сам откроет выбор, когда туннель заработает); «Всё равно продолжить» —
     * для тех, у кого Proton открыт и без туннеля.
     */
    private fun startProtonConnect() {
        if (tunnel.supported && !tunnel.isUp) {
            askTunnelForProton()
            return
        }
        launchProtonConnect()
    }

    private fun launchProtonConnect() {
        ProtonConnect(this, prefs) { result ->
            runCatching { applyProtonResult(result) }.onFailure { t ->
                // problem, а не error: сбой ключа Proton — не «Не удалось подключиться» туннеля.
                TunnelDebug.problem("второй выход: Proton кнопкой — " + SafeMode.describe(t))
                banner(getString(R.string.banner_ui_error, SafeMode.describe(t)), error = true)
            }
        }.start()
    }

    /** Туннель выключен или ещё подключается — без него Proton кнопкой из России не дойдёт. */
    private fun askTunnelForProton() {
        if (isFinishing || isDestroyed) return
        val held = tunnel.active || connecting || engine.running
        val foreign = if (held) null else ForeignVpn.find(this, ownUp = false)
        TunnelDebug.stage(
            "Proton: туннель " + (if (held) "ещё подключается" else "выключен") + " — прошу сначала туннель" +
                (foreign?.let { "; работает другой VPN ($it)" } ?: "")
        )
        val msg = StringBuilder(getString(if (held) R.string.proton_need_tunnel_wait else R.string.proton_need_tunnel_msg))
        if (foreign != null) msg.append("\n\n").append(getString(R.string.proton_need_tunnel_foreign, foreign))
        com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
            .setTitle(R.string.proton_need_tunnel_title)
            .setMessage(msg.toString())
            .setPositiveButton(if (held) R.string.proton_need_tunnel_later else R.string.proton_need_tunnel_on) { _, _ ->
                runCatching { beginSecondSetup() }.onFailure { t ->
                    TunnelDebug.problem("второй выход: туннель для Proton — " + SafeMode.describe(t))
                    banner(getString(R.string.banner_ui_error, SafeMode.describe(t)), error = true)
                }
            }
            .setNeutralButton(R.string.proton_need_tunnel_anyway) { _, _ -> launchProtonConnect() }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    /**
     * Ключ получен, сервер выбран: конфиг встаёт во второй выход (как выбранный файл), страна и сервер
     * — в автопоиск (сервер — «работавшим последним», с него перебор и начнётся), свежий список
     * серверов — в proton_free.txt. И сразу «Сохранить и применить»: человек нажал «Подключить» —
     * ждать второй кнопки незачем.
     */
    private fun applyProtonResult(r: ProtonConnect.Result) {
        if (isFinishing || isDestroyed) return
        runCatching { stopProtonSetupUi() }
        if (r.servers.isNotEmpty() && runCatching { SecondProton.save(this, r.servers) }.getOrDefault(false)) {
            TunnelDebug.stage("Proton: список серверов обновлён — ${r.servers.size} от Proton")
        }
        prefs.protonKeySource = r.via.id
        prefs.protonKeyAccount = r.account
        prefs.protonKeyExpires = r.expiresAt
        prefs.protonKeyPublic = r.wgPublic
        prefs.protonAutoSetupCompleted = true
        prefs.protonAutoSetupDisabled = false
        prefs.secondProtonCountry = r.country
        prefs.secondProtonLast = r.server.name
        prefs.secondProtonConf = r.conf
        prefs.secondProfile = 1
        runCatching {
            ProtonExpiryNotice.clear(this)
            ProtonExpiryNotice.schedule(this, r.expiresAt, r.wgPublic)
        }.onFailure { TunnelDebug.stage("Proton: напоминание о сроке не запланировано (${it.javaClass.simpleName})") }
        binding.editSecondConf.setText(r.conf)
        refreshSecondProfileChoices()
        if (!binding.switchSecondExit.isChecked) binding.switchSecondExit.isChecked = true
        runCatching { setupSecondCountry() }
        updateSecondState()
        val name = r.server.name.ifBlank { r.server.ip }
        val where = SecondProton.countryName(this, r.server.code)
        TunnelDebug.stage("второй выход: Proton кнопкой (${r.via.id}) — $name, страна ${r.country.ifEmpty { "любая" }}")
        // Тихо настроили сами — говорим, что готово (после ручного нажатия своё сообщение уже есть).
        if (protonAutoSetupInFlight) {
            protonAutoSetupInFlight = false
            runCatching { banner(getString(R.string.proton_auto_setup_ready)) }
        }
        applyWithRoutes(
            getString(R.string.dirty_second_exit),
            getString(R.string.proton_connect_applying, name, where),
            getString(R.string.proton_connect_saved, name, where),
        )
    }

    /**
     * «Ключ: вход в аккаунт kos, до 25.11.2027» — пока во втором выходе конфиг с ключом, полученным
     * кнопкой (сверяем открытый ключ). За две недели до срока — подсказка получить новый.
     */
    private fun protonKeyLine(): String? {
        val pub = prefs.protonKeyPublic
        if (pub.isBlank()) return null
        val priv = prefs.secondConf.lineSequence()
            .map { it.substringBefore('#').trim() }
            .firstOrNull { it.substringBefore('=').trim().equals("PrivateKey", ignoreCase = true) }
            ?.substringAfter('=')?.trim() ?: return null
        // Ключ в конфиге может быть пустым или битым (правка руками, старая копия настроек): тогда
        // publicOf бросает, а это строка подписи в панели — падать из-за неё нельзя (07.12).
        val current = runCatching {
            dev.warpscout.core.crypto.Crypto.base64(
                dev.warpscout.core.crypto.Crypto.publicOf(dev.warpscout.core.crypto.Crypto.unBase64(priv))
            )
        }.getOrNull() ?: return null
        if (current != pub) return null
        val source = when (prefs.protonKeySource) {
            ProtonConnect.Via.ACCOUNT.id -> getString(R.string.proton_key_account, prefs.protonKeyAccount)
            ProtonConnect.Via.ANONYMOUS.id -> getString(R.string.proton_key_anonymous)
            ProtonConnect.Via.SERVICE.id -> getString(R.string.proton_key_service)
            else -> return null
        }
        val exp = prefs.protonKeyExpires
        if (exp <= 0L) return getString(R.string.proton_key_line, source, getString(R.string.proton_until_unknown))
        val until = java.text.SimpleDateFormat("dd.MM.yyyy", java.util.Locale.getDefault()).format(java.util.Date(exp))
        val soon = exp - System.currentTimeMillis() < 14L * 86_400_000L
        return getString(if (soon) R.string.proton_key_line_soon else R.string.proton_key_line, source, until)
    }

    // ------------------------------------------------ Proton: шаги и конфиг из файла (с 1.10.39)

    /**
     * Шаги подключения Proton VPN Free прямо в приложении (человек попросил 23.11): что нажать на
     * сайте Proton и здесь. Кнопки — выбрать скачанный файл и открыть сайт.
     */
    private fun showProtonGuide() {
        com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
            .setTitle(R.string.proton_guide_title)
            .setMessage(R.string.proton_guide_text)
            .setPositiveButton(R.string.proton_guide_pick) { _, _ -> openSecondConfPicker() }
            .setNeutralButton(R.string.proton_guide_site) { _, _ -> openProtonSite() }
            .setNegativeButton(R.string.proton_guide_close, null)
            .show()
    }

    private fun openProtonSite() {
        val opened = runCatching {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(PROTON_DOWNLOADS_URL)))
        }.isSuccess
        if (!opened) toast(getString(R.string.proton_site_fail))
    }

    private fun openSecondConfPicker() {
        // Тип у .conf в «Загрузках» бывает любой (text/plain, application/octet-stream) — показываем все.
        runCatching { pickSecondConf.launch(arrayOf("*/*")) }.onFailure { t ->
            secondConfApplyNow = false
            TunnelDebug.error("второй выход: окно выбора файла не открылось — " + SafeMode.describe(t))
            banner(getString(R.string.second_file_fail, SafeMode.describe(t)), error = true)
        }
    }

    /**
     * Конфиг из выбранного файла: не больше 64 КБ, текстом. Разобрался — встаёт в поле (дальше как
     * при вставке: Proton узнаётся сам), второй выход включается; применяется по «Сохранить и
     * применить». Ключ из файла в журнал не пишем — только сервер.
     */
    /**
     * Ключ AmneziaVPN «vpn://…» → текст конфига второго выхода (с 1.10.49-beta1, см. AmneziaKey). null —
     * ключ не подходит (Premium, полный доступ к серверу, XRay/OpenVPN, битый): причина уже на плашке
     * и в журнале. Ключи из ключа в журнал не пишем — только протокол и имя сервера.
     */
    private fun amneziaKeyToConf(key: String, source: String): String? =
        when (val r = dev.warpscout.core.config.AmneziaKey.decode(key)) {
            is dev.warpscout.core.config.AmneziaKey.Result.Conf -> {
                TunnelDebug.stage("второй выход: ключ AmneziaVPN ($source) — ${r.protocol}, сервер «${r.name}»")
                banner(getString(R.string.second_key_ok, r.protocol, r.name))
                r.text
            }
            is dev.warpscout.core.config.AmneziaKey.Result.Unsupported -> {
                TunnelDebug.stage("второй выход: ключ vpn:// ($source) не подошёл — ${r.reason}")
                banner(getString(R.string.second_key_bad, r.reason), error = true)
                null
            }
        }

    /** Добавить ещё один собственный профиль в «Резервные» без переключения активного выхода. */
    private fun addCustomExitFromSheet() {
        runCatching { pickCustomExitConf.launch(arrayOf("*/*")) }.onFailure { t ->
            TunnelDebug.error("свой конфиг: окно выбора не открылось — " + SafeMode.describe(t))
            banner(getString(R.string.custom_exit_pick_fail, SafeMode.describe(t)), error = true)
            if (reopenBackupSheetAfterCustomPick) {
                reopenBackupSheetAfterCustomPick = false
                runCatching { showBackupSheet() }
            }
        }
    }

    private fun loadCustomExitConf(uri: Uri) {
        val limit = 64 * 1024
        val bytes = contentResolver.openInputStream(uri)?.use { input ->
            val out = java.io.ByteArrayOutputStream()
            val buffer = ByteArray(8192)
            while (out.size() <= limit) {
                val count = input.read(buffer)
                if (count < 0) break
                out.write(buffer, 0, count)
            }
            out.toByteArray()
        } ?: throw java.io.IOException("файл не открылся")
        if (bytes.size > limit) {
            banner(getString(R.string.second_file_big), error = true)
            return
        }
        val source = String(bytes, Charsets.UTF_8).replace("\uFEFF", "").replace("\r\n", "\n").trim()
        val config = if (dev.warpscout.core.config.AmneziaKey.looksLike(source)) {
            amneziaKeyToConf(source, "в свои конфиги") ?: return
        } else source
        // Этап 2: прокси-ссылка (vless://trojan://) — тоже свой профиль, только это TCP-выход
        // приложений, а не кандидат во «второй выход».
        if (XrayLinks.isXrayLink(config)) {
            addReserveText(config) { message -> banner(message, error = true) }
            return
        }
        if (dev.warpscout.core.proxy.ProxyLink.looksLike(config)) {
            when (val r = dev.warpscout.core.proxy.ProxyLink.parse(config)) {
                is dev.warpscout.core.proxy.ProxyLink.Result.Ok -> {
                    val entry = CustomExitConfigs.add(this, r.cfg.name.ifBlank { r.cfg.describe() }, config)
                    TunnelDebug.stage("свой профиль добавлен в список резервных: TCP-прокси ${r.cfg.describe()}")
                    banner(getString(R.string.custom_exit_added) + ": " + entry.name)
                }
                is dev.warpscout.core.proxy.ProxyLink.Result.Bad -> {
                    TunnelDebug.stage("свой профиль не добавлен: ${r.why}")
                    banner(getString(R.string.custom_exit_invalid) + ": " + r.why, error = true)
                }
            }
            return
        }
        val parsed = runCatching { WgConf.toWarpConfig("Свой выход", config) }.getOrNull()
        if (parsed == null || ProtonFree.isProton(config)) {
            banner(getString(R.string.custom_exit_invalid), error = true)
            return
        }
        val entry = CustomExitConfigs.add(this, parsed.endpoint.render(), config)
        TunnelDebug.stage("свой профиль добавлен в список резервных: ${parsed.endpoint.render()}")
        banner(getString(R.string.custom_exit_added) + ": " + entry.name)
    }

    private fun loadSecondConf(uri: Uri) {
        val limit = 64 * 1024
        val bytes = contentResolver.openInputStream(uri)?.use { input ->
            val out = java.io.ByteArrayOutputStream()
            val buf = ByteArray(8192)
            while (out.size() <= limit) {
                val n = input.read(buf)
                if (n < 0) break
                out.write(buf, 0, n)
            }
            out.toByteArray()
        } ?: throw java.io.IOException("файл не открылся")
        if (bytes.size > limit) {
            banner(getString(R.string.second_file_big), error = true)
            return
        }
        val fileText = String(bytes, Charsets.UTF_8).replace("\uFEFF", "").replace("\r\n", "\n").trim()
        // В файле может лежать ключ AmneziaVPN «vpn://…» (с 1.10.49-beta1) — берём конфиг из него.
        val text = if (dev.warpscout.core.config.AmneziaKey.looksLike(fileText)) {
            amneziaKeyToConf(fileText, "из файла") ?: return
        } else {
            fileText
        }
        val server = runCatching { WgConf.toWarpConfig("второй выход", text) }.getOrNull()
        if (server == null) {
            TunnelDebug.stage("второй выход: в выбранном файле нет конфига WireGuard")
            banner(getString(R.string.second_file_bad), error = true)
            return
        }
        val proton = ProtonFree.isProton(text)
        if (!proton) prefs.primaryProton = false
        prefs.secondProfile = if (proton) 1 else 0
        if (proton) {
            prefs.secondProtonConf = text
        } else {
            prefs.secondOwnConf = text
            CustomExitConfigs.add(this, server.endpoint.render(), text)
        }
        binding.editSecondConf.setText(text)
        refreshSecondProfileChoices()
        if (!binding.switchSecondExit.isChecked) binding.switchSecondExit.isChecked = true
        updateSecondState()
        val endpoint = server.endpoint.render()
        TunnelDebug.stage("второй выход: конфиг из файла (${if (proton) "Proton" else "свой сервер"}, сервер $endpoint)")
        // Файл выбран из начальных экранов — применяем сразу, как конфиг Proton кнопкой (с 1.10.44-beta6):
        // «Сохранить и применить» там нет. На упрощённом экране его тоже нет — так бывает, если экран
        // пересоздался, пока было открыто окно выбора файла, и отметка «из начальных экранов» потерялась.
        val applyNow = secondConfApplyNow || simpleShown()
        secondConfApplyNow = false
        if (applyNow) {
            updateSecondState()
            applyWithRoutes(
                getString(R.string.dirty_second_exit),
                getString(R.string.second_file_applying, endpoint),
                getString(R.string.second_file_saved, endpoint),
            )
            return
        }
        markSettingsDirty(getString(R.string.dirty_second_exit))
        banner(getString(if (proton) R.string.second_file_ok_proton else R.string.second_file_ok, endpoint))
    }

    // ------------------------------------------------ бекап: восстановление (с 1.10.40)

    /**
     * «Восстановить из копии». Есть копии — список: последняя копия этого приложения, последняя в
     * «Загрузках/WarpScout» и «Выбрать файл…» (копия обычного приложения для беты, с прошлого телефона).
     * Нет — а после переустановки их нет всегда — сразу открываем выбор файла, а не пишем «Бекапов пока
     * нет» и всё.
     */
    private fun restoreFromBackup() {
        val inApp = Backup.newest(this)
        val inDownloads = Backup.downloads(this).firstOrNull()?.takeIf { it.name != inApp?.name }
        if (inApp == null && inDownloads == null) {
            toast(getString(R.string.backup_none))
            openBackupPicker()
            return
        }
        // Что можно восстановить: последняя копия этого приложения, последняя из «Загрузок/WarpScout»
        // (если она другая) и любой файл. В бете своя копия появляется после первого же подключения —
        // раньше «Восстановить из копии» сразу предлагала её, и копию из обычного приложения легко было
        // не заметить за кнопкой «Выбрать файл…».
        val titles = ArrayList<String>()
        val actions = ArrayList<() -> Unit>()
        if (inApp != null) {
            val details = runCatching { Backup.describe(inApp.readText()) }.getOrNull() ?: inApp.name
            titles += getString(R.string.backup_choice_app, details)
            actions += {
                val text = inApp.readText()
                confirmRestore(inApp.name, text, pickOther = false) { Backup.restoreText(this, text) }
            }
        }
        if (inDownloads != null) {
            val date = java.text.SimpleDateFormat("dd.MM.yyyy HH:mm", java.util.Locale.getDefault()).format(java.util.Date(inDownloads.modifiedMs))
            titles += getString(R.string.backup_choice_downloads, Backup.FOLDER, date)
            actions += { loadBackupFile(inDownloads.uri, inDownloads.name) }
        }
        titles += getString(R.string.backup_choice_file, Backup.FOLDER)
        actions += { openBackupPicker() }
        androidx.appcompat.app.AlertDialog.Builder(this)
            .setTitle(R.string.backup_choice_title)
            .setItems(titles.toTypedArray()) { _, which ->
                runCatching { actions[which]() }.onFailure { t ->
                    TunnelDebug.error("бекап: " + SafeMode.describe(t))
                    banner(getString(R.string.banner_ui_error, SafeMode.describe(t)), error = true)
                }
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    /**
     * «Сохранить резервную копию» (с 1.10.43.1): копия — в приложении и в «Загрузках/WarpScout», откуда
     * её откроет «Восстановить из копии» → «Выбрать файл…» — и в бете, и после переустановки. До
     * 1.10.43.1 кнопка только открывала «Поделиться»: копия оказывалась там, куда её отправили, а в ней
     * были только основные настройки (24.11: «я загрузил, а там половины данных нет»).
     */
    private fun saveBackupForUser() {
        persistUi()
        val file = Backup.save(this, getString(R.string.backup_note_manual))
        if (file == null) {
            toast(getString(R.string.backup_failed))
            return
        }
        val where = Backup.saveToDownloads(this, file)
        if (where == null) {
            TunnelDebug.stage("бекап: в «Загрузки» не записался — предлагаю «Сохранить как»")
            exportBackupAs(file)
            return
        }
        TunnelDebug.stage("бекап: сохранён — $where, ${file.length() / 1024} КБ")
        showBackupSaved(file, where)
    }

    /** Окно «Сохранить как» (сразу в «Загрузках»); его нет — остаётся «Поделиться». */
    private fun exportBackupAs(file: File) {
        pendingBackupExport = file
        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = Backup.MIME
            putExtra(Intent.EXTRA_TITLE, file.name)
            putExtra(android.provider.DocumentsContract.EXTRA_INITIAL_URI, backupFolderUri())
        }
        if (runCatching { createBackupDoc.launch(intent) }.isFailure) {
            pendingBackupExport = null
            TunnelDebug.error("бекап: окно «Сохранить как» не открылось — отдаю через «Поделиться»")
            shareBackup(file)
        }
    }

    /** Записать копию в место, выбранное в окне «Сохранить как». В своём потоке: это может быть Диск. */
    private fun writeBackupTo(uri: Uri, file: File) {
        Thread {
            val written = runCatching {
                contentResolver.openOutputStream(uri)?.use { out -> file.inputStream().use { it.copyTo(out) } } != null
            }
            val where = displayName(uri) ?: file.name
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                if (written.getOrDefault(false)) {
                    TunnelDebug.stage("бекап: сохранён через «Сохранить как» — $where")
                    runCatching { showBackupSaved(file, where) }
                } else {
                    val why = written.exceptionOrNull()?.let { SafeMode.describe(it) } ?: "файл не открылся"
                    TunnelDebug.error("бекап: «Сохранить как» — $why")
                    banner(getString(R.string.backup_export_fail, why), error = true)
                }
            }
        }.apply { isDaemon = true; name = "warpscout-backup-export" }.start()
    }

    /** «Копия сохранена»: где лежит, что внутри и как восстановить; отправить — по кнопке. */
    private fun showBackupSaved(file: File, where: String) {
        val inside = runCatching { Backup.contents(this, file.readText()) }.getOrNull().orEmpty()
        banner(getString(R.string.backup_saved_where, where))
        androidx.appcompat.app.AlertDialog.Builder(this)
            .setTitle(R.string.backup_saved_title)
            .setMessage(getString(R.string.backup_saved_message, where, inside, Backup.FOLDER))
            .setPositiveButton(android.R.string.ok, null)
            .setNeutralButton(R.string.backup_share) { _, _ -> shareBackup(file) }
            .show()
    }

    /** Отдать копию наружу: Диск, Telegram — что угодно. */
    private fun shareBackup(file: File) {
        runCatching {
            val uri = androidx.core.content.FileProvider.getUriForFile(this, "$packageName.fileprovider", file)
            val send = Intent(Intent.ACTION_SEND).apply {
                type = "text/plain"
                putExtra(Intent.EXTRA_STREAM, uri)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            startActivity(Intent.createChooser(send, getString(R.string.backup_share_title)))
        }.onFailure { toast(getString(R.string.share_failed)) }
    }

    /**
     * Папка копий для окон выбора: «Загрузки/WilyScout», если она уже есть, иначе «Загрузки/WarpScout»
     * (копии до 1.10.48), иначе просто «Загрузки».
     */
    private fun backupFolderUri(): Uri = android.provider.DocumentsContract.buildDocumentUri(
        "com.android.externalstorage.documents",
        Backup.pickerFolder()?.let { "primary:Download/$it" } ?: "primary:Download"
    )

    /**
     * Системное окно выбора файла — сразу в «Загрузках/WarpScout», куда копию кладёт «Сохранить
     * резервную копию» (с 1.10.43.1; папки ещё нет — в «Загрузках»). Через «Внутреннюю память», а не
     * через «Загрузки» окна: файл, записанный другим приложением (обычным WarpScout для беты), Samsung
     * оттуда не отдаёт (журнал 23.11, см. [offerOtherPicker]).
     */
    private fun openBackupPicker() {
        // Тип у .bak бывает любой (text/plain, application/octet-stream) — показываем все файлы.
        val open = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
            putExtra(android.provider.DocumentsContract.EXTRA_INITIAL_URI, backupFolderUri())
        }
        // Прошивка без системного окна документов — тогда любое приложение, которое отдаёт файлы.
        val get = Intent(Intent.ACTION_GET_CONTENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
        }
        val opened = runCatching { pickBackup.launch(open) }.isSuccess ||
            runCatching { pickBackup.launch(get) }.isSuccess
        if (!opened) {
            TunnelDebug.error("бекап: окно выбора файла не открылось")
            banner(getString(R.string.backup_picker_fail), error = true)
        }
    }

    /**
     * Бекап из выбранного файла: не больше 4 МБ, текстом. Читаем в своём потоке: файл с Диска система
     * может сначала докачивать, и в потоке экрана это было бы зависание. Потом — на экране: проверяем,
     * что это наш файл (первая строка — заголовок бекапа), и показываем, когда и почему он записан;
     * применяем — только после «Восстановить».
     */
    private fun loadBackupFile(uri: Uri, knownName: String? = null) {
        Thread {
            val fileName = knownName ?: displayName(uri) ?: uri.lastPathSegment ?: "файл"
            val read = runCatching { readBackupBytes(uri) }
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                read.onSuccess { bytes ->
                    runCatching { onBackupFileRead(fileName, bytes) }.onFailure { t ->
                        TunnelDebug.error("бекап: «$fileName» — " + SafeMode.describe(t))
                        banner(getString(R.string.banner_ui_error, SafeMode.describe(t)), error = true)
                    }
                }.onFailure { t ->
                    TunnelDebug.error("бекап: «$fileName» не прочитался — " + SafeMode.describe(t))
                    if (t is SecurityException) {
                        runCatching { offerOtherPicker(fileName) }
                            .onFailure { banner(getString(R.string.backup_file_fail, SafeMode.describe(t)), error = true) }
                    } else {
                        banner(getString(R.string.backup_file_fail, SafeMode.describe(t)), error = true)
                    }
                }
            }
        }.apply { isDaemon = true; name = "warpscout-backup-read" }.start()
    }

    /** Байты файла, не больше [BACKUP_FILE_LIMIT] + 1 (лишний байт — признак «файл больше»). */
    private fun readBackupBytes(uri: Uri): ByteArray =
        contentResolver.openInputStream(uri)?.use { input ->
            val out = java.io.ByteArrayOutputStream()
            val buf = ByteArray(8192)
            while (out.size() <= BACKUP_FILE_LIMIT) {
                val n = input.read(buf)
                if (n < 0) break
                out.write(buf, 0, n)
            }
            out.toByteArray()
        } ?: throw java.io.IOException("файл не открылся")

    private fun onBackupFileRead(fileName: String, bytes: ByteArray) {
        if (bytes.size > BACKUP_FILE_LIMIT) {
            banner(getString(R.string.backup_file_big), error = true)
            return
        }
        val text = String(bytes, Charsets.UTF_8)
        if (!Backup.isBackup(text)) {
            TunnelDebug.stage("бекап: «$fileName» — не бекап WilyScout")
            banner(getString(R.string.backup_file_bad, fileName), error = true)
            return
        }
        val details = Backup.describe(text)
        TunnelDebug.stage("бекап: выбран файл «$fileName»" + (details?.let { " ($it)" } ?: ""))
        confirmRestore(fileName, text, pickOther = false) { Backup.restoreText(this, text) }
    }

    /**
     * Samsung не дал прочитать выбранный файл (журнал 23.11, 19:31 и 19:32: «SecurityException:
     * com.samsung.android.providers.media has no access to content://media/…»). Так бывает с файлами,
     * открытыми через «Загрузки» или «Недавние»: окно отдаёт ссылку медиатеки, а она файл не читает.
     * Тот же файл через «Мои файлы» или «Внутреннюю память» открывается — в журнале с третьей попытки.
     */
    private fun offerOtherPicker(fileName: String) {
        val dialog = androidx.appcompat.app.AlertDialog.Builder(this)
            .setTitle(R.string.backup_denied_title)
            .setMessage(getString(R.string.backup_denied_message, fileName))
            .setNegativeButton(android.R.string.cancel, null)
            .setNeutralButton(R.string.backup_pick_again) { _, _ -> runCatching { openBackupPicker() } }
        if (Build.MANUFACTURER.equals("samsung", ignoreCase = true)) {
            // «Мои файлы» отдаёт файл через свой провайдер, без медиатеки. Проверять заранее, есть ли
            // оно, нельзя без запроса списка приложений, — пробуем открыть, не вышло — обычное окно.
            dialog.setPositiveButton(R.string.backup_pick_myfiles) { _, _ ->
                val myFiles = Intent(Intent.ACTION_GET_CONTENT).apply {
                    addCategory(Intent.CATEGORY_OPENABLE)
                    type = "*/*"
                    setPackage("com.sec.android.app.myfiles")
                }
                runCatching { pickBackup.launch(myFiles) }.onFailure { runCatching { openBackupPicker() } }
            }
        }
        dialog.show()
    }

    /** Имя выбранного файла, как его показывает система. */
    private fun displayName(uri: Uri): String? = runCatching {
        contentResolver.query(uri, arrayOf(android.provider.OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) c.getString(0) else null
        }
    }.getOrNull()

    /**
     * Вопрос «Восстановить настройки?»: имя файла, когда и почему он записан и что внутри (точки,
     * второй выход, приложения — с 1.10.43.1). [pickOther] — кнопка «Выбрать файл…».
     */
    private fun confirmRestore(name: String, text: String, pickOther: Boolean, doRestore: () -> Backup.Result?) {
        val details = runCatching { Backup.describe(text) }.getOrNull()
        val inside = runCatching { Backup.contents(this, text) }.getOrNull()
        val label = "«$name»" + (details?.let { " ($it)" } ?: "")
        val message = getString(R.string.backup_restore_message, label) + (inside?.let { "\n\n$it" } ?: "")
        val dialog = androidx.appcompat.app.AlertDialog.Builder(this)
            .setTitle(R.string.backup_restore_title)
            .setMessage(message)
            .setPositiveButton(R.string.backup_restore_ok) { _, _ ->
                runCatching { applyRestore(name, doRestore) }.onFailure { t ->
                    TunnelDebug.error("бекап: восстановление — " + SafeMode.describe(t))
                    banner(getString(R.string.banner_ui_error, SafeMode.describe(t)), error = true)
                }
            }
            .setNegativeButton(android.R.string.cancel, null)
        if (pickOther) {
            dialog.setNeutralButton(R.string.backup_pick) { _, _ -> runCatching { openBackupPicker() } }
        }
        dialog.show()
    }

    private fun applyRestore(name: String, doRestore: () -> Backup.Result?) {
        val result = doRestore()
        if (result == null) {
            TunnelDebug.error("бекап: «$name» не восстановился")
            banner(getString(R.string.backup_restore_failed, name), error = true)
            return
        }
        val old = result.format < 2
        TunnelDebug.stage(
            "бекап: восстановлено из «$name» — ${result.text()}" +
                if (old) " (копия старого формата: только основные настройки)" else ""
        )
        banner(
            getString(if (old) R.string.backup_restored_old else R.string.backup_restored, name, result.text()),
            error = old
        )
        suppressSettingsReconnect = true
        runCatching { fillFromPrefs() }
        suppressSettingsReconnect = false
        // Галочки шума и «Что проверять» — тоже из восстановленных настроек. Раньше они оставались
        // прежними, и следующее сохранение экрана (persistUi) записывало старые отметки обратно.
        runCatching { buildJunkChecks() }
        runCatching { buildResourceList() }
        runCatching { buildListsChecks() }
        runCatching { rebuildAppsList() }
        runCatching { refreshRoutesState() }
        runCatching { updateEndpointNote() }
        // Тройки точек, резервная точка и ключи — из восстановленных файлов (с 1.10.43.1).
        runCatching { renderShortlist() }
        runCatching { showKeys() }
        runCatching { renderAppAuto() }
        runCatching { updateTunnelSummary() }
        runCatching { updateSimple() }
    }

    // ------------------------------------------------ начальные экраны (бета, с 1.10.44-beta6)

    /** Начальные экраны, пока открыты. */
    private var welcome: WelcomeScreens? = null
    private var welcomeManualSetupSelected = false

    /** «Настроить» второй выход из начальных экранов ждёт подключения до этого времени (0 — не ждёт). */
    private var secondSetupUntil = 0L

    /** С какого тика опроса туннель работает, пока ждём (0 — ещё не работает). */
    private var secondSetupUpSince = 0L

    /** Автонастройка Proton ждёт стабильный рабочий WARP-туннель после успешного поиска. */
    private var protonAutoSetupUntil = 0L
    private var protonAutoSetupUpSince = 0L
    private var protonAutoSetupRequested = false
    private var protonRenewAfterTunnel = false

    /** Файл второго выхода выбран из начальных экранов: применить сразу, без «Сохранить и применить». */
    private var secondConfApplyNow = false
    private var reopenBackupSheetAfterCustomPick = false

    /**
     * Начальные экраны (просьба 25.11) — после новой установки, один раз (Prefs.welcomePending): какие
     * приложения пускать через туннель и второй выход. С 1.10.44 (в бете — с 1.10.44-beta6). Экран
     * создан заново (поворот) — продолжаем с той же страницы и с теми же отметками.
     */
    private fun maybeShowWelcome(saved: Bundle?) {
        if (!prefs.welcomePending) return
        prefs.welcomePending = false
        if (prefs.uiMode == Prefs.UI_DEFAULT) {
            prefs.uiMode = Prefs.UI_SIMPLE
            applyUiMode()
        }
        TunnelDebug.stage("начальные экраны: пропущены — сразу упрощённый режим")
        queueAutomaticProtonSetup(requested = false)
    }

    private val welcomeHost = object : WelcomeScreens.Host {
        override fun knownApps(): List<WelcomeScreens.App> =
            appEntries.map { WelcomeScreens.App(it.pkg, it.label, it.system) }

        override fun readApps(): List<WelcomeScreens.App> =
            loadAppsSync().map { WelcomeScreens.App(it.pkg, it.label, it.system) }

        override fun preset(apps: List<WelcomeScreens.App>): Set<String> = welcomePreset(apps)

        // Как в шторке «Туннелирование»: спутник (с Gemini пойдёт приложение Google) и что у приложения
        // второй выход по умолчанию.
        override fun rowNote(pkg: String): String {
            val joined = runCatching {
                dev.warpscout.core.lists.AppServices.serviceOf(pkg)?.companions.orEmpty()
                    .filter { it.pkg != pkg }.joinToString(", ") { it.title }
            }.getOrDefault("")
            val line = if (joined.isEmpty()) pkg else getString(R.string.apps_row_companion, pkg, joined)
            return if (SecondDefaults.wants(pkg)) getString(R.string.welcome_row_second, line) else line
        }

        override fun saveApps(installed: List<String>, preset: Set<String>, checked: Set<String>) =
            saveWelcomeApps(installed, preset, checked)

        override fun finished(how: String) {
            val manual = welcomeManualSetupSelected
            welcome = null
            prefs.welcomePending = false
            welcomeManualSetupSelected = false
            if (how == "приветствие — «Не хочу ничего решать»" ||
                (how == "второй выход — «Пропустить»" && !manual)) {
                prefs.protonAutoSetupDisabled = true
            }
            TunnelDebug.stage("начальные экраны: пройдены — $how")
            if (manual && how == "второй выход — «Пропустить»") {
                // Вручную выбранный сценарий всё равно приводит к подбору с подключением; Proton
                // настраивается после рабочего WARP, а VPN-разрешение запрашивается до сканирования.
                beginAutomaticProtonSetup()
            }
        }

        override fun manualSetupChosen() {
            welcomeManualSetupSelected = true
        }

        override fun quickStart() {
            // «Не хочу ничего решать» отключает автонастройку на будущее, но быстрый сценарий
            // явно просит выполнить её после успешного подбора.
            prefs.protonAutoSetupDisabled = false
            // Сначала — быстрое включение (1.10.51-beta4-10.16). Если точка уже известна (сохранённый
            // конфиг, прошлый подбор, ручной импорт), подключаемся к ней сразу: обычный подъём
            // занимает доли секунды, а не полторы минуты, пока перебирается весь пул. Не подтвердится —
            // подключение само уйдёт в подбор (см. «известные точки не работают» в connectWithFallback).
            if (quickConnectKnownPoint()) return
            // Точки ещё нет — только что установили: тут подбор обязателен. Он сразу проверяет и
            // мобильную сеть, как и кнопка подключения (beta4-10.8).
            // Подготовка первого подбора тяжёлая (список приложений, набор по умолчанию, списки
            // сайтов) и занимает секунды на главном потоке. Поэтому сначала говорим, что начали,
            // и только следующим кадром запускаем — иначе экран после окна просто замирает
            // (beta4-10.35).
            banner(getString(R.string.scan_preparing))
            tunnelHandler.post {
                if (isFinishing || isDestroyed) return@post
                startScan(autoConnect = true, mode = firstScanMode(), source = "первый запуск")
            }
        }

        override fun setupSecond() = beginAutomaticProtonSetup()

        override fun pickSecondFile() {
            secondConfApplyNow = true
            openSecondConfPicker()
        }
    }

    /**
     * Что отмечено на первой странице сразу (WelcomeApps.preset): набор по умолчанию (DefaultApps),
     * «второй выход по умолчанию» (SecondDefaults) и то, что уже отмечено, кроме снятого руками.
     */
    private fun welcomePreset(apps: List<WelcomeScreens.App>): Set<String> {
        val defaults = runCatching {
            DefaultApps.find(apps.map { Triple(it.pkg, it.label, it.system) }, packageName).keys +
                Browsers.among(this, apps.map { it.pkg }).toSet()
        }.getOrDefault(emptySet())
        val second = apps.map { it.pkg }.filter { SecondDefaults.wants(it) }
        return WelcomeApps.preset(
            installed = apps.map { it.pkg },
            defaults = defaults,
            second = second,
            appsMode = prefs.appsMode,
            selected = prefs.appsSelected,
            unticked = prefs.appsUnticked,
        )
    }

    /**
     * «Сохранить» на первой странице: «только выбранные» ровно с отмеченными. Снятое из отмеченных сразу —
     * «сняли руками»: ни набор по умолчанию, ни второй выход по умолчанию его обратно не отметят.
     * Записывается так же, как из шторки «Туннелирование»: настройки, вкладка расширенного вида, применение.
     */
    private fun saveWelcomeApps(installed: List<String>, preset: Set<String>, checked: Set<String>) {
        val start = TunnelChoice(
            appsMode = prefs.appsMode,
            apps = prefs.appsSelected,
            routes = prefs.routesMode,
            sitesOn = prefs.tunnelSitesSwitchOn,
            browserSites = prefs.featBrowserSites,
            sites = prefs.tunnelSites,
            secondSites = prefs.secondDomains,
            block = prefs.allowBlockIds,
            direct = prefs.allowDirectIds,
            exits = prefs.appExits,
            customExits = prefs.appExitsCustom,
            secondLists = prefs.secondSources,
        )
        // Выбор сделан здесь: набор по умолчанию «только выбранные» больше сам не включает.
        prefs.appsDefaultsDone = true
        val unticked = WelcomeApps.untickedOnSave(preset, checked)
        prefs.appsUnticked = prefs.appsUnticked - checked + unticked
        val now = start.copy(
            appsMode = Prefs.APPS_ONLY,
            apps = WelcomeApps.selectedAfterSave(installed, checked, start.appsMode, start.apps),
        )
        fun names(pkgs: Collection<String>) = pkgs.map { labelOfPackage(it) }.sortedBy { it.lowercase() }.joinToString(", ")
        TunnelDebug.stage(
            "начальные экраны: приложения — «Сохранить», только выбранные (${checked.size}): " +
                names(checked).take(400) + (if (unticked.isEmpty()) "" else "; сняты: " + names(unticked).take(200))
        )
        if (now == start) return
        saveTunnelSheet(now, start)
    }

    /** Запрос автоматической настройки из первого экрана; новый WARP-поиск сам создаст туннель. */
    private fun beginAutomaticProtonSetup() {
        prefs.protonAutoSetupDisabled = false
        protonAutoSetupRequested = true
        queueAutomaticProtonSetup(requested = true)
        if (!tunnel.isUp && !connecting && !engine.running && !tunnel.active) {
            val cfg = currentConfig()
            if (cfg == null) {
                // startScan запрашивает системное VPN-разрешение до любых сетевых проб.
                toggleTunnel()
            } else if (!tunnel.ensurePermission(this)) {
                // При сохранённой точке можно сразу подключиться; не теряем действие onboarding,
                // если Android ещё не выдал VPN-разрешение.
                pendingVpnPermissionAction = { beginAutomaticProtonSetup() }
                banner(getString(R.string.vpn_permission_requesting))
            } else {
                connectWithFallback(cfg)
            }
        }
    }

    /** Вызывается после удачного пользовательского поиска; регистрацию не повторяем чаще раза в сутки. */
    private fun queueAutomaticProtonSetup(requested: Boolean = false) {
        if (!requested && (prefs.protonAutoSetupDisabled || prefs.protonAutoSetupCompleted)) return
        if (requested) protonAutoSetupRequested = true
        val conf = prefs.secondConf
        if (conf.isNotBlank()) {
            if (requested && ProtonFree.isProton(conf) && !prefs.secondExitOn) {
                protonAutoSetupUntil = System.currentTimeMillis() + PROTON_AUTO_WAIT_MS
                protonAutoSetupUpSince = 0L
                TunnelDebug.stage("Proton: сохранённый конфиг найден — включу второй выход после стабильного WARP")
                return
            }
            prefs.protonAutoSetupCompleted = true
            protonAutoSetupRequested = false
            TunnelDebug.stage("Proton: второй выход уже настроен пользователем — автоматическую замену не делаю")
            return
        }
        if (prefs.secondExitOn) {
            prefs.protonAutoSetupCompleted = true
            protonAutoSetupRequested = false
            TunnelDebug.stage("Proton: второй выход включён без конфига — не перезаписываю настройки автоматически")
            return
        }
        val now = System.currentTimeMillis()
        val attemptedAt = prefs.protonAutoSetupAttemptAt
        if (!requested && attemptedAt > 0L && now - attemptedAt < PROTON_AUTO_RETRY_MS) {
            TunnelDebug.stage("Proton: автоматическую попытку уже делал недавно — повторю после паузы")
            return
        }
        protonAutoSetupUntil = now + PROTON_AUTO_WAIT_MS
        protonAutoSetupUpSince = 0L
        TunnelDebug.stage("Proton: жду успешный WARP-туннель для автоматической настройки без аккаунта")
    }

    /** Не вызываем Proton до устойчивого WARP: сам запрос ключа из мобильной сети может быть недоступен. */
    private fun continueAutomaticProtonSetup(upNow: Boolean) {
        val now = System.currentTimeMillis()
        if (now > protonAutoSetupUntil) {
            protonAutoSetupUntil = 0L
            protonAutoSetupUpSince = 0L
            protonAutoSetupRequested = false
            TunnelDebug.stage("Proton: WARP не стал доступен за отведённое время — автонастройку отложил")
            return
        }
        if (!upNow || connecting || engine.running || !screenResumed) {
            protonAutoSetupUpSince = 0L
            return
        }
        if (protonAutoSetupUpSince == 0L) {
            protonAutoSetupUpSince = now
            return
        }
        if (now - protonAutoSetupUpSince < 2_000L) return
        protonAutoSetupUntil = 0L
        protonAutoSetupUpSince = 0L

        val conf = prefs.secondConf
        if (conf.isNotBlank()) {
            if (protonAutoSetupRequested && ProtonFree.isProton(conf) && !prefs.secondExitOn) {
                prefs.secondExitOn = true
                binding.switchSecondExit.isChecked = true
                updateSecondState()
                applyWithRoutes(
                    getString(R.string.dirty_second_exit),
                    "Включаю сохранённый Proton Free после успешного поиска точек",
                    "Второй выход Proton включён",
                )
            } else {
                prefs.protonAutoSetupCompleted = true
                TunnelDebug.stage("Proton: сохранённый пользовательский конфиг оставляю без изменений")
            }
            protonAutoSetupRequested = false
            return
        }
        if (prefs.secondExitOn) {
            prefs.protonAutoSetupCompleted = true
            protonAutoSetupRequested = false
            return
        }
        prefs.protonAutoSetupAttemptAt = now
        protonAutoSetupRequested = false
        launchAutomaticProtonConnect()
    }

    /**
     * Ход настройки второго выхода — строками на главном экране (beta4-10.38, просьба 08.12): ни окон,
     * ни отдельного экрана. Волновая сетка вокруг той же кнопки, что при подборе точек, и текст под
     * ней: человек остаётся там же, где нажимал.
     */
    private val secondConnectStatus = object : ProtonConnect.Status {
        override fun say(text: String) {
            protonSetupStage = text
            runOnUiThread { runCatching { renderProtonSetup() } }
        }

        override fun failed(text: String) {
            say(text)
            // Ошибку видно несколько секунд, затем главный экран возвращается к обычному виду.
            protonAutoSetupInFlight = false
            tunnelHandler.postDelayed({
                runCatching {
                    if (protonSetupOn) stopProtonSetupUi()
                    banner(getString(R.string.second_connect_cancelled))
                }
            }, 5_000L)
        }
    }

    /**
     * Облако должно быть больше, а кнопка — прежней (просьба 08.12): на время настройки вид кнопки
     * растягивается на 44 dp с каждой стороны и выходит за свою рамку (предки перестают обрезать), а
     * сама кнопка рисуется уменьшенной ровно на столько же. Ничего не сдвигается, кнопка не меняет
     * размер, а волнам становится где разойтись.
     */
    private fun widenOrbsForProton() {
        val extra = (PROTON_ORB_EXTRA_DP * resources.displayMetrics.density).toInt()
        runCatching { widenOrb(binding.simple.simpleOrb, binding.simple.simpleOrbView, extra) }
        runCatching { widenOrb(binding.advOrb, binding.advOrbView, extra) }
    }

    private fun widenOrb(frame: android.view.ViewGroup, orb: PowerOrbView, extra: Int) {
        val base = (if (frame.width > 0) frame.width else frame.layoutParams.width).toFloat()
        if (base <= 0f) return
        orb.orbScale = base / (base + 2f * extra)
        orb.layoutParams = (orb.layoutParams as android.view.ViewGroup.MarginLayoutParams).apply {
            leftMargin = -extra
            topMargin = -extra
            rightMargin = -extra
            bottomMargin = -extra
        }
        var p: android.view.ViewParent? = frame
        while (p is android.view.ViewGroup) {
            if (p.clipChildren) {
                p.clipChildren = false
                protonSetupClip += p
            }
            p = p.parent
        }
        frame.requestLayout()
    }

    private fun narrowOrbsForProton() {
        for (g in protonSetupClip) runCatching { g.clipChildren = true }
        protonSetupClip.clear()
        runCatching {
            binding.simple.simpleOrbView.orbScale = 1f
            binding.advOrbView.orbScale = 1f
            for (orb in listOf(binding.simple.simpleOrbView, binding.advOrbView)) {
                orb.layoutParams = (orb.layoutParams as android.view.ViewGroup.MarginLayoutParams).apply {
                    leftMargin = 0
                    topMargin = 0
                    rightMargin = 0
                    bottomMargin = 0
                }
                orb.requestLayout()
            }
        }
    }

    /** Начали настройку второго выхода: волны у главной кнопки, строка под ней, «Отмена» на месте. */
    private fun startProtonSetupUi() {
        protonSetupOn = true
        protonSetupStage = getString(R.string.proton_busy_anonymous)
        TunnelDebug.stage("Proton: сетка вокруг кнопки — вид растянут на $PROTON_ORB_EXTRA_DP dp, кнопка прежнего размера")
        widenOrbsForProton()
        runCatching {
            binding.simple.simpleOrbView.waveConnect = true
            binding.advOrbView.waveConnect = true
        }
        renderProtonSetup()
        protonSetupTimeout?.let { tunnelHandler.removeCallbacks(it) }
        val timeout = Runnable {
            if (!protonSetupOn) return@Runnable
            TunnelDebug.stage("Proton: ответа нет дольше $SECOND_CONNECT_MAX_MS мс — возвращаю обычный вид")
            protonAutoConnect?.cancel()
            protonAutoConnect = null
            protonAutoSetupInFlight = false
            runCatching { stopProtonSetupUi() }
            runCatching { banner(getString(R.string.second_connect_cancelled)) }
        }
        protonSetupTimeout = timeout
        tunnelHandler.postDelayed(timeout, SECOND_CONNECT_MAX_MS)
    }

    /** Настройка кончилась (успех, отмена или ошибка): обычный вид, волны убираем. */
    private fun stopProtonSetupUi() {
        protonSetupTimeout?.let { tunnelHandler.removeCallbacks(it) }
        protonSetupTimeout = null
        protonSetupOn = false
        protonSetupStage = ""
        runCatching { narrowOrbsForProton() }
        runCatching {
            binding.simple.simpleOrbView.waveConnect = false
            binding.advOrbView.waveConnect = false
            binding.textScanTimeEstimate.visibility = View.GONE
            binding.progress.visibility = View.GONE
            binding.btnStop.visibility = View.GONE
            binding.btnStop.setText(R.string.btn_stop)
        }
        runCatching { updateSimple() }
        runCatching { if (premium) updateAdvOrb() }
    }

    /**
     * Строки о втором выходе — в те же места, где при подборе видно, что проверяется: «Настраиваю
     * второй выход» и под ней шаг Proton.
     */
    private fun renderProtonSetup() {
        if (!protonSetupOn || !::binding.isInitialized) return
        val stage = protonSetupStage.ifBlank { getString(R.string.proton_busy_anonymous) }
        runCatching {
            val s = binding.simple
            val activity = getString(R.string.second_connect_title) + "\n" + stage
            if (s.simpleActivity.text.toString() != activity) s.simpleActivity.text = activity
            s.simpleActivity.visibility = View.VISIBLE
        }
        runCatching {
            if (binding.textStatus.text.toString() != getString(R.string.second_connect_title)) {
                binding.textStatus.setText(R.string.second_connect_title)
            }
            if (binding.textScanTimeEstimate.text.toString() != stage) binding.textScanTimeEstimate.text = stage
            binding.textScanTimeEstimate.visibility = View.VISIBLE
            binding.progress.visibility = View.VISIBLE
            binding.btnStop.visibility = View.VISIBLE
            binding.btnStop.isEnabled = true
            binding.btnStop.setText(R.string.second_connect_cancel)
        }
    }

    /** «Отмена» на главном экране: останавливаем настройку второго выхода и возвращаем обычный вид. */
    private fun cancelProtonSetup() {
        protonAutoConnect?.cancel()
        protonAutoConnect = null
        protonAutoSetupInFlight = false
        runCatching { stopProtonSetupUi() }
        runCatching { banner(getString(R.string.second_connect_cancelled)) }
    }

    private fun launchAutomaticProtonConnect() {
        if (isFinishing || isDestroyed) return
        TunnelDebug.stage("Proton: запрашиваю безаккаунтный ключ у Proton через рабочий WARP; ближняя страна — первой")
        // Молчаливая пауза до минуты выглядела как «Proton не подтянулся» (beta4-10.29): человек
        // видел, что ChatGPT идёт через WARP, и не понимал, чего ждёт приложение. Показываем.
        protonAutoSetupInFlight = true
        // Всё видно на главном экране: волны вокруг кнопки и шаг Proton строкой под ней (beta4-10.38).
        startProtonSetupUi()
        protonAutoConnect = ProtonConnect(this, prefs, automaticAnonymous = true, status = secondConnectStatus) { result ->
            protonAutoConnect = null
            runCatching { applyProtonResult(result) }.onFailure { t ->
                TunnelDebug.problem("Proton: автоматическое применение — " + SafeMode.describe(t))
                banner(getString(R.string.banner_ui_error, SafeMode.describe(t)), error = true)
            }
        }
        protonAutoConnect?.start()
    }

    /**
     * «Настроить» второй выход из начальных экранов и «Включить туннель» в окне Proton-кнопки (с 1.10.45,
     * см. [askTunnelForProton]). Proton из России без туннеля не открывается
     * (proton_connect_tunnel_hint): туннель работает — сразу выбор способа; нет — включаем его, как
     * большой кнопкой (после новой установки — с подбором точки), и открываем выбор, как только он
     * заработает ([continueSecondSetup]). Ждём не дольше 15 минут; «Выключить» и «Отменить» — не ждём.
     */
    private fun beginSecondSetup() {
        if (!tunnel.supported) {
            banner(getString(R.string.tunnel_unavailable), error = true)
            return
        }
        if (tunnel.isUp && !connecting && !engine.running) {
            if (protonRenewAfterTunnel) {
                protonRenewAfterTunnel = false
                TunnelDebug.stage("Proton: туннель работает — запрашиваю новый бесплатный ключ и подбираю сервер")
                launchAutomaticProtonConnect()
            } else {
                TunnelDebug.stage("второй выход: туннель работает — открываю выбор Proton")
                openProtonConnect()
            }
            return
        }
        secondSetupUntil = System.currentTimeMillis() + SECOND_SETUP_WAIT_MS
        secondSetupUpSince = 0L
        TunnelDebug.stage("второй выход: сначала туннель, потом выбор Proton")
        // Туннель уже поднимается (подбор, перебор точек, сервис ждёт повтора) — просто ждём.
        if (!connecting && !engine.running && !tunnel.active) toggleTunnel()
        banner(getString(R.string.welcome_second_wait))
    }

    /** Опрос туннеля: ждали подключения для «Настроить» — заработал и держится пару секунд — выбор Proton. */
    private fun continueSecondSetup(upNow: Boolean) {
        val now = System.currentTimeMillis()
        if (now > secondSetupUntil) {
            secondSetupUntil = 0L
            protonRenewAfterTunnel = false
            TunnelDebug.stage("второй выход: туннель за 15 минут не заработал — выбор Proton не открываю")
            return
        }
        if (!upNow || connecting || engine.running) {
            secondSetupUpSince = 0L
            return
        }
        if (secondSetupUpSince == 0L) {
            secondSetupUpSince = now
            return
        }
        if (now - secondSetupUpSince < 2_000L || !screenResumed || isFinishing) return
        secondSetupUntil = 0L
        val renew = protonRenewAfterTunnel
        protonRenewAfterTunnel = false
        if (renew) {
            TunnelDebug.stage("Proton: туннель заработал — запрашиваю новый бесплатный ключ и подбираю сервер")
            launchAutomaticProtonConnect()
        } else {
            TunnelDebug.stage("второй выход: туннель заработал — открываю выбор Proton")
            openProtonConnect()
        }
    }

    private fun openProtonConnect() {
        runCatching { startProtonConnect() }.onFailure { t ->
            TunnelDebug.problem("второй выход: Proton кнопкой — " + SafeMode.describe(t))
            banner(getString(R.string.banner_ui_error, SafeMode.describe(t)), error = true)
        }
    }

    // ------------------------------------------------ приложения (упрощённый экран)

    private var appsSheetFilterPkgs: Set<String>? = null

    private fun showAppsSheet(filterPkgs: Set<String>? = null) {
        appsSheetFilterPkgs = filterPkgs
        runCatching { showAppsSheetUnsafe() }.onFailure { t ->
            TunnelDebug.error("выбор приложений: " + SafeMode.describe(t))
            banner(getString(R.string.banner_ui_error, SafeMode.describe(t)), error = true)
        }
    }

    private var embeddedTunnelKind: Int = KIND_APPS

    /**
     * Живое обновление открытой шторки «Туннелирование»: после «Обновить списки» свежие подсети и
     * домены должны появиться в «Сайтах» сразу, не закрывая окно. Ставится шторкой, снимается при
     * её закрытии.
     */
    private var sheetAutoRefresh: (() -> Unit)? = null
    private var embeddedAutoRefresh: (() -> Unit)? = null
    private var sheetAppsRefresh: ((List<AppEntry>) -> Unit)? = null
    private var embeddedAppsRefresh: ((List<AppEntry>) -> Unit)? = null

    /**
     * Обновляет встроенную панель «Туннелирование» во вкладке расширенного режима — использует
     * тот же самый макет (`SheetAppsBinding`) и контроллер [bindTunnelingPanel], что и шторка
     * упрощённого экрана.
     */
    /**
     * Панель «Туннели» на вкладке [TAB_ROUTES] — самая дорогая часть экрана: разметка `sheet_apps`
     * вставляется заново, а это 1,4 секунды главного потока (замерено на телефоне).
     *
     * beta4-10.27, по делу о зависаниях. Раньше панель строилась при **каждой** сборке экрана, даже
     * когда открыта другая вкладка, и её же просили перестроить обработчики внутри неё. На медленном
     * устройстве очередь главного потока переставала разгружаться: одно построение не успевало
     * закончиться, а следом уже стояло следующее — экран переставал отвечать, система закрывала
     * приложение (ANR), и в журнале оставалось только «главный поток занят 20033 мс».
     *
     * Теперь: на другой вкладке не строим; существующую панель сохраняем, пока настройки и
     * доступные приложения не изменились. Обновление предпросмотра списков не перестраивает её.
     */
    private fun refreshEmbeddedTunnelingPanel() {
        if (!uiReady()) return
        if (selectedTab != TAB_ROUTES) return
        if (embeddedPanelBusy) {
            embeddedPanelDirty = true
            return
        }
        val choice = currentTunnelChoice()
        val appKey = appEntries.map { it.pkg to it.label }.hashCode()
        val exitsOn = runCatching { appExitsAvailable() }.getOrDefault(false)
        val existingHost = binding.root.findViewWithTag<android.widget.FrameLayout>("embeddedTunnelingHost") ?: return
        if (!embeddedPanelDirty && existingHost.childCount > 0 && embeddedPanelChoice == choice &&
            embeddedPanelAppKey == appKey && embeddedPanelExitsOn == exitsOn) return
        embeddedPanelBusy = true
        embeddedPanelDirty = false
        try {
            val host = existingHost
            embeddedAutoRefresh = null
            embeddedAppsRefresh = null
            host.removeAllViews()
            val sheet = dev.warpscout.app.databinding.SheetAppsBinding.inflate(layoutInflater, host, false)
            host.addView(sheet.root)
            bindTunnelingPanel(
                sheet = sheet,
                embedded = true,
                initialKind = embeddedTunnelKind,
                onKindChanged = { embeddedTunnelKind = it },
                onCancel = null,
                onSaved = null
            )
            embeddedPanelChoice = choice
            embeddedPanelAppKey = appKey
            embeddedPanelExitsOn = exitsOn
        } catch (t: Throwable) {
            TunnelDebug.error("встроенное «Туннелирование»: " + SafeMode.describe(t))
        } finally {
            embeddedPanelBusy = false
            embeddedPanelBuiltAt = System.currentTimeMillis()
        }
        if (embeddedPanelDirty) {
            tunnelHandler.postDelayed({ if (uiReady() && selectedTab == TAB_ROUTES) refreshEmbeddedTunnelingPanel() }, 600L)
        }
    }

    /** Попросить перестроить панель «Туннели» — но не чаще, чем получится (см. [refreshEmbeddedTunnelingPanel]). */
    private fun markEmbeddedPanelDirty() {
        embeddedPanelDirty = true
        if (embeddedPanelBusy) return
        if (System.currentTimeMillis() - embeddedPanelBuiltAt < 600L) {
            tunnelHandler.postDelayed({ if (uiReady() && selectedTab == TAB_ROUTES) refreshEmbeddedTunnelingPanel() }, 600L)
            return
        }
        tunnelHandler.post { if (uiReady() && selectedTab == TAB_ROUTES) refreshEmbeddedTunnelingPanel() }
    }

    /**
     * Строит живой текст «Подтянуто из приложений и списков» для 1-го (WARP) и 2-го выхода:
     * если выбрано, например, приложение Telegram или список YouTube, их подсети и ключевые домены
     * сразу видны в разделе «Сайты» (с фильтрацией по поисковому запросу [query]).
     */
    private fun buildAutoRoutesPreview(
        mode: Int,
        allApps: List<AppEntry>,
        selectedApps: Set<String>,
        exits: Map<String, Int>,
        listsActive: Boolean,
        blockSelected: Set<String>,
        directSelected: Set<String>,
        secondLists: Set<String>,
        cached: Map<String, dev.warpscout.core.lists.AllowLists.Cached>,
        query: String,
    ): Pair<String, String> {
        val allow = dev.warpscout.core.lists.AllowLists
        val q = query.trim().lowercase()

        data class AutoBucket(val label: String, val items: LinkedHashSet<String> = LinkedHashSet(), var uncached: Boolean = false)

        val firstBuckets = LinkedHashMap<String, AutoBucket>()
        val secondBuckets = LinkedHashMap<String, AutoBucket>()

        // Разбор выбранного списка дорогой (текст до тысяч строк), а ниже он нужен многократно —
        // на каждый список разбираем один раз за вызов.
        val parsedCache = HashMap<String, dev.warpscout.core.lists.AllowLists.Parsed?>()
        fun cat(id: String): dev.warpscout.core.lists.AllowLists.Parsed? {
            if (parsedCache.containsKey(id)) return parsedCache[id]
            val p = runCatching { cached[id]?.parsed }.getOrNull()
            parsedCache[id] = p
            return p
        }

        fun collectDirectExclusions(): Pair<Set<String>, Set<String>> {
            val doms = LinkedHashSet<String>()
            val nets = LinkedHashSet<String>()
            directSelected.forEach { dId ->
                cat(dId)?.let { p ->
                    doms += p.domains
                    nets += p.prefixes
                }
            }
            return doms to nets
        }

        val (directDomains, directPrefixes) = collectDirectExclusions()

        fun addItemsForList(
            target: LinkedHashMap<String, AutoBucket>,
            key: String,
            label: String,
            listId: String,
            excludeDomains: Set<String> = directDomains,
            excludePrefixes: Set<String> = directPrefixes,
            minusIds: Set<String> = emptySet(),
        ) {
            val bucket = target.getOrPut(key) { AutoBucket(label) }
            val p = cat(listId)
            if (listId == allow.ALL_BLOCKED_ID) {
                val minusDom = LinkedHashSet<String>(excludeDomains)
                val minusPre = LinkedHashSet<String>(excludePrefixes)
                minusIds.forEach { mId ->
                    cat(mId)?.let { mp ->
                        minusDom += mp.domains
                        minusPre += mp.prefixes
                    }
                }
                cat(allow.ALL_SUBNETS_V4_ID)?.prefixes?.forEach { if (it !in minusPre) bucket.items += it }
                cat(allow.ALL_SUBNETS_V6_ID)?.prefixes?.forEach { if (it !in minusPre) bucket.items += it }
                if ("youtube" !in minusIds) {
                    allow.EXTRA_PREFIXES["youtube"]?.forEach { if (it !in minusPre) bucket.items += it }
                }
                p?.domains?.forEach { if (it !in minusDom) bucket.items += it }
                if (p == null && cached[allow.ALL_SUBNETS_V4_ID] == null) bucket.uncached = true
            } else {
                p?.prefixes?.forEach { if (it !in excludePrefixes) bucket.items += it }
                allow.EXTRA_PREFIXES[listId]?.forEach { if (it !in excludePrefixes) bucket.items += it }
                allow.EXTRA_HOSTS[listId]?.forEach { if (it !in excludeDomains) bucket.items += it }
                p?.domains?.forEach { if (it !in excludeDomains) bucket.items += it }
                if (p == null && allow.EXTRA_PREFIXES[listId].isNullOrEmpty() && allow.EXTRA_HOSTS[listId].isNullOrEmpty()) {
                    bucket.uncached = true
                }
            }
        }

        // 1) Подсети и домены от выбранных приложений (Telegram, YouTube, Discord, Meta, ChatGPT и др.)
        val activeApps: Set<String> = when (mode) {
            Prefs.APPS_ONLY -> selectedApps + exits.keys
            Prefs.APPS_EXCEPT -> allApps.map { it.pkg }.filterNot { it in selectedApps }.toSet() + exits.keys
            else -> exits.keys
        }
        activeApps.forEach { pkg ->
            if (exits[pkg] == AppExit.OPERA) return@forEach
            val svc = dev.warpscout.core.lists.AppServices.serviceOf(pkg) ?: return@forEach
            val isSecond = (exits[pkg] == AppExit.SECOND)
            val target = if (isSecond) secondBuckets else firstBuckets
            val key = "app:${svc.title}"
            val label = "${svc.title} (приложение)"
            if (svc.lists.isEmpty()) {
                if (svc.title == "Grok") {
                    val b = target.getOrPut(key) { AutoBucket(label) }
                    b.items += "grok.com"
                    b.items += "x.ai"
                }
            } else {
                svc.lists.forEach { listId ->
                    addItemsForList(target, key, label, listId)
                }
            }
        }

        // 2) Подсети и домены от активных списков категорий (с учётом Minus-режима 2-го выхода)
        if (listsActive) {
            val normBlock = allow.normalizeBlockSelection(blockSelected)
            val activeSecond = allow.activeSecondSources(normBlock, secondLists)
            val activeFirst = if (allow.ALL_BLOCKED_ID in normBlock && allow.ALL_BLOCKED_ID !in secondLists) {
                setOf(allow.ALL_BLOCKED_ID)
            } else {
                normBlock - activeSecond
            }
            activeFirst.forEach { id ->
                val title = allow.byId[id]?.title ?: id
                val minus = if (id == allow.ALL_BLOCKED_ID) activeSecond else emptySet()
                addItemsForList(firstBuckets, "list:$id", "$title (список)", id, minusIds = minus)
            }
            activeSecond.forEach { id ->
                val title = allow.byId[id]?.title ?: id
                addItemsForList(secondBuckets, "list:$id", "$title (список)", id)
            }
        }

        fun render(buckets: LinkedHashMap<String, AutoBucket>): String {
            if (buckets.isEmpty()) return getString(R.string.sites_auto_empty)
            val lines = ArrayList<String>()
            buckets.values.forEach { b ->
                val labelMatch = q.isNotEmpty() && b.label.lowercase().contains(q)
                val filtered = if (q.isEmpty() || labelMatch) {
                    b.items.toList()
                } else {
                    b.items.filter { it.lowercase().contains(q) }
                }
                if (q.isNotEmpty() && !labelMatch && filtered.isEmpty()) return@forEach
                val prefixes = filtered.filter { '/' in it }
                val domains = filtered.filter { '/' !in it }
                val previewLimit = if (q.isEmpty()) 12 else 40
                val summary = when {
                    filtered.isEmpty() && b.uncached -> "подсети загрузятся по «Обновить списки»"
                    filtered.isEmpty() -> "список пуст"
                    else -> {
                        val parts = ArrayList<String>()
                        if (prefixes.isNotEmpty()) parts += "подсетей: ${prefixes.size}"
                        if (domains.isNotEmpty()) parts += "доменов: ${domains.size}"
                        val shown = (prefixes + domains).take(previewLimit).joinToString(", ")
                        val tail = if (filtered.size > previewLimit) " … (+${filtered.size - previewLimit})" else ""
                        "${parts.joinToString(", ")}\n  $shown$tail"
                    }
                }
                lines += "• ${b.label}: $summary"
            }
            return if (lines.isEmpty()) getString(R.string.sites_auto_no_match) else lines.joinToString("\n")
        }

        return render(firstBuckets) to render(secondBuckets)
    }

    private fun currentTunnelChoice(): TunnelChoice = TunnelChoice(
        appsMode = prefs.appsMode, apps = prefs.appsSelected, routes = prefs.routesMode,
        sitesOn = prefs.tunnelSitesSwitchOn, browserSites = prefs.featBrowserSites,
        sites = prefs.tunnelSites, secondSites = prefs.secondDomains,
        block = dev.warpscout.core.lists.AllowLists.normalizeBlockSelection(prefs.allowBlockIds),
        direct = prefs.allowDirectIds, exits = prefs.appExits, customExits = prefs.appExitsCustom,
        secondLists = prefs.secondSources,
    )

    /**
     * Единый контроллер окна «Туннелирование» для упрощённого (шторка) и расширенного (вкладка)
     * режимов: 3 кнопки сверху (Приложения / Сайты / Списки), прокрутка внутри окна, поиск во всех
     * трёх разделах, живые автоподсети в «Сайтах» и честная индикация 1-го/2-го выхода.
     */
    private fun bindTunnelingPanel(
        sheet: dev.warpscout.app.databinding.SheetAppsBinding,
        embedded: Boolean,
        initialKind: Int = KIND_APPS,
        onKindChanged: ((Int) -> Unit)? = null,
        onCancel: (() -> Unit)? = null,
        onSaved: (() -> Unit)? = null,
    ): (Boolean) -> Unit {
        if (!embedded) appRowExitStatusViews.clear()
        val allow = dev.warpscout.core.lists.AllowLists
        var start = currentTunnelChoice()
        var mode = start.appsMode
        var browserSites = start.browserSites
        var forceFullRoutes = false
        // Видно в журнале, с чем открылась панель: если «галочка вернулась», по этой строке сразу
        // понятно, лежит ли она в настройках или её рисует интерфейс.
        TunnelDebug.stage(
            "туннелирование: панель открыта — " + when (start.appsMode) {
                Prefs.APPS_ONLY -> "только выбранные (${start.apps.size})"
                Prefs.APPS_EXCEPT -> "все, кроме выбранных (${start.apps.size})"
                else -> "все приложения"
            } + "; списков ${start.block.size}, напрямую ${start.direct.size}"
        )
        val selected = start.apps.toMutableSet()
        val exits = start.exits.toMutableMap()
        // Назначения своих выходов (uuid) живут отдельно от числовых правил — сохраняем вместе.
        val customs = prefs.appExitsCustom.toMutableMap()
        val listSecond = start.secondLists.toMutableSet()
        val blockChecks = LinkedHashMap<String, MaterialCheckBox>()
        val directChecks = LinkedHashMap<String, MaterialCheckBox>()
        val sheetExitButtons = LinkedHashMap<String, com.google.android.material.button.MaterialButton>()
        val listRows = LinkedHashMap<String, Pair<dev.warpscout.core.lists.AllowList, View>>()
        val exitsOn = runCatching { appExitsAvailable() }.getOrDefault(false)
        var keyboardCompact = false

        // «Весь трафик через выбранный выход» (этап 1): одна строка над списком приложений —
        // умолчание для всего туннеля (ключ «*»), правила отдельных приложений сильнее.
        // Строгость — по типу выхода: свой профиль при отказе держит трафик, второй выход
        // возвращается в WARP (см. AppExitTable.defaultRule).
        if (exitsOn) {
            fun refreshAllTrafficButton() {
                sheet.appsAllTrafficExit.text = exits[AppExit.ALL_PACKAGES]?.let { exitLabelFor(AppExit.ALL_PACKAGES, it) }
                    ?: exitLabel(AppExit.AUTO)
            }
            refreshAllTrafficButton()
            sheet.appsAllTrafficRow.visibility = View.GONE
            sheet.appsAllTrafficRow.setOnClickListener { anchor ->
                showExitMenu(anchor, AppExit.ALL_PACKAGES, exits[AppExit.ALL_PACKAGES] ?: AppExit.AUTO) { picked, pickedUuid ->
                    confirmBrowserExit(AppExit.ALL_PACKAGES, picked, mode, partialRoutes = false) {
                        val norm = if (picked == AppExit.AUTO || pickedUuid != null) picked else AppExit.AUTO
                        if (norm == AppExit.AUTO) exits.remove(AppExit.ALL_PACKAGES) else exits[AppExit.ALL_PACKAGES] = norm
                        if (pickedUuid == null) customs.remove(AppExit.ALL_PACKAGES) else customs[AppExit.ALL_PACKAGES] = pickedUuid
                        refreshAllTrafficButton()
                    }
                }
            }
        } else {
            sheet.appsAllTrafficRow.visibility = View.GONE
        }

        if (embedded) {
            sheet.sheetTitle.visibility = View.GONE
            sheet.sheetHint.visibility = View.GONE
            sheet.appsCancel.visibility = View.GONE
            sheet.appsSave.setText(R.string.btn_save_apply)
            sheet.root.setPadding(0, 0, 0, (8 * resources.displayMetrics.density).toInt())
            // Вкладка — это прокручиваемая страница: высота у неё не задана, и layout_weight
            // (он нужен шторке, чтобы кнопки оставались внизу) здесь схлопнул бы списки в ноль.
            // Список и прокрутки держат свою высоту в dp — им убираем только вес.
            fun dropWeight(v: View, wrapHeight: Boolean) {
                val lp = v.layoutParams as? LinearLayout.LayoutParams ?: return
                lp.weight = 0f
                if (wrapHeight) lp.height = LinearLayout.LayoutParams.WRAP_CONTENT
                v.layoutParams = lp
            }
            dropWeight(sheet.sheetPanelApps, true)
            dropWeight(sheet.sheetPanelSites, true)
            dropWeight(sheet.sheetPanelLists, true)
            dropWeight(sheet.appsListBox, true)
            dropWeight(sheet.appsList, false)
            dropWeight(sheet.sheetSitesScroll, false)
            dropWeight(sheet.sheetListsScroll, false)
        }

        fun setKeyboardCompact(compact: Boolean) {
            if (embedded || keyboardCompact == compact) return
            keyboardCompact = compact
            val visibility = if (compact) View.GONE else View.VISIBLE
            sheet.sheetTitle.visibility = visibility
            sheet.sheetHint.visibility = visibility
            sheet.sheetKindGroup.visibility = visibility
            sheet.appsModeButton.visibility = visibility
            sheet.appsExitHint.visibility = if (exitsOn && !compact) View.VISIBLE else View.GONE
            sheet.appsAllTrafficRow.visibility = View.GONE
        }

        fun enableInnerScroll(v: View) {
            runCatching { v.isNestedScrollingEnabled = true }
            v.setOnTouchListener { view, event ->
                when (event.actionMasked) {
                    android.view.MotionEvent.ACTION_DOWN,
                    android.view.MotionEvent.ACTION_MOVE -> view.parent?.requestDisallowInterceptTouchEvent(true)
                    android.view.MotionEvent.ACTION_UP,
                    android.view.MotionEvent.ACTION_CANCEL -> view.parent?.requestDisallowInterceptTouchEvent(false)
                }
                false
            }
        }

        var pickExit: (String, Int, String?) -> Unit = { _, _, _ -> }
        var apps: List<AppEntry> = appEntries
        // Иконки — в общем кэше процесса (AppIcons, 10.44).
        var visibleApps: List<AppEntry> = emptyList()
        var customNames: Map<String, String> = emptyMap()
        var rowSecondOn = false
        var rowStatusNow = 0L
        var rowLiveStatus: dev.warpscout.core.tunnel.AppAuto.Status? = null
        var rowTunnelState: TunnelStatus? = null
        var searchPending: Runnable? = null
        if (exitsOn && prefs.secondExitOn) reloadAppAutoStatusAsync()

        val previewGeneration = java.util.concurrent.atomic.AtomicInteger(0)
        var previewPending: Runnable? = null
        fun refreshAutoSites() {
            if (sheet.sheetPanelSites.visibility != View.VISIBLE) return
            val version = previewGeneration.incrementAndGet()
            previewPending?.let { tunnelHandler.removeCallbacks(it) }
            val loading = getString(R.string.sites_auto_loading)
            if (sheet.sheetAutoFirstText.text.toString() != loading) sheet.sheetAutoFirstText.text = loading
            if (sheet.sheetAutoSecondText.text.toString() != loading) sheet.sheetAutoSecondText.text = loading
            val requestMode = mode
            val requestApps = apps.toList()
            val requestSelected = selected.toSet()
            val requestExits = exits.toMap()
            val requestListsActive = sheet.sheetListsOn.isChecked || browserHoldsRoutes()
            val requestBlock = allow.normalizeBlockSelection(blockChecks.filter { it.value.isChecked }.keys.toSet())
            val requestDirect = directChecks.filter { it.value.isChecked }.keys.toSet()
            val requestSecond = listSecond.toSet()
            val requestQuery = sheet.sheetSitesSearch.text?.toString().orEmpty()
            val task = Runnable {
                if (isDestroyed || previewExecutor.isShutdown) return@Runnable
                runCatching { previewExecutor.execute {
                    if (previewGeneration.get() != version || Thread.currentThread().isInterrupted) return@execute
                    val result = runCatching {
                        buildAutoRoutesPreview(requestMode, requestApps, requestSelected, requestExits,
                            requestListsActive, requestBlock, requestDirect, requestSecond, lists.cached(), requestQuery)
                    }
                    runOnUiThread {
                        if (isDestroyed || !sheet.root.isAttachedToWindow || previewGeneration.get() != version) return@runOnUiThread
                        result.onSuccess { (first, second) ->
                            sheet.sheetAutoFirstText.text = first
                            sheet.sheetAutoSecondText.text = second
                        }.onFailure { TunnelDebug.error("предпросмотр маршрутов: " + SafeMode.describe(it)) }
                    }
                } }.onFailure { if (!isDestroyed) TunnelDebug.error("очередь предпросмотра: " + SafeMode.describe(it)) }
            }
            previewPending = task
            tunnelHandler.postDelayed(task, 120L)
        }

        fun visibleList(): List<AppEntry> {
            val q = sheet.appsSearch.text?.toString()?.trim()?.lowercase().orEmpty()
            val showSystem = sheet.appsSystemCheck.isChecked
            return apps.filter { app ->
                val allowedSystem = showSystem || !app.system || app.pkg in selected || app.pkg in exits
                allowedSystem && (q.isEmpty() || app.label.lowercase().contains(q) || app.pkg.lowercase().contains(q))
            }.sortedWith(
                compareByDescending<AppEntry> {
                    if (mode == Prefs.APPS_ALL) it.pkg in exits else it.pkg in selected || it.pkg in exits
                }.thenBy { it.label.lowercase() }
            )
        }

        val adapter = object : android.widget.BaseAdapter() {
            override fun getCount(): Int = visibleApps.size
            override fun getItem(position: Int): Any = visibleApps[position]
            override fun getItemId(position: Int): Long = position.toLong()
            override fun getView(position: Int, convertView: View?, parent: android.view.ViewGroup): View {
                val row = if (convertView != null) {
                    dev.warpscout.app.databinding.ItemAppRowBinding.bind(convertView)
                } else {
                    dev.warpscout.app.databinding.ItemAppRowBinding.inflate(layoutInflater, parent, false)
                }
                val app = visibleApps[position]
                row.appLabel.text = if (app.system) getString(R.string.app_row_system, app.label) else app.label
                val joined = if (mode == Prefs.APPS_ONLY) {
                    dev.warpscout.core.lists.AppServices.serviceOf(app.pkg)?.companions.orEmpty()
                        .filter { it.pkg != app.pkg }.joinToString(", ") { it.title }
                } else {
                    ""
                }
                row.appPackage.text = if (joined.isEmpty()) app.pkg else getString(R.string.apps_row_companion, app.pkg, joined)
                row.appCheck.isChecked = app.pkg in selected
                row.appCheck.visibility = if (mode == Prefs.APPS_ALL) View.GONE else View.VISIBLE
                val rule = effectiveExitRule(app.pkg, exits)
                val prevPkg = row.appAutoStatus.tag as? String
                if (prevPkg != null && prevPkg != app.pkg && appRowExitStatusViews[prevPkg] === row.appAutoStatus) {
                    appRowExitStatusViews.remove(prevPkg)
                }
                row.appAutoStatus.tag = app.pkg
                if (exitsOn && mode != Prefs.APPS_ALL && app.pkg in selected && rule == AppExit.AUTO) {
                    appRowExitStatusViews[app.pkg] = row.appAutoStatus
                    applyAppExitStatusView(
                        app.pkg,
                        row.appAutoStatus,
                        rowSecondOn,
                        exits,
                        rowLiveStatus,
                        rowTunnelState,
                        rowStatusNow,
                    )
                } else {
                    if (appRowExitStatusViews[app.pkg] === row.appAutoStatus) {
                        appRowExitStatusViews.remove(app.pkg)
                    }
                    if (row.appAutoStatus.visibility != View.GONE) row.appAutoStatus.visibility = View.GONE
                }
                row.appExit.visibility = if (exitsOn) View.VISIBLE else View.GONE
                if (exitsOn) {
                    row.appExit.text = customs[app.pkg]?.let { id ->
                        customNames[id] ?: getString(R.string.app_exit_custom_missing)
                    } ?: exitLabel(rule)
                    row.appExit.setOnClickListener { v ->
                        showExitMenu(v, app.pkg, effectiveExitRule(app.pkg, exits), customs) { picked, pickedUuid -> pickExit(app.pkg, picked, pickedUuid) }
                    }
                    if (exitPartialFor(rule, mode)) {
                        row.appPackage.text = getString(R.string.app_exit_row_partial, row.appPackage.text)
                    }
                } else {
                    row.appExit.setOnClickListener(null)
                }
                row.appIcon.tag = app.pkg
                row.appIcon.setImageDrawable(AppIcons.cached(app.pkg))
                AppIcons.load(packageManager, app.pkg) { icon ->
                    if (row.appIcon.tag == app.pkg) row.appIcon.setImageDrawable(icon)
                }
                return row.root
            }
        }

        fun countText(): String = when {
            apps.isEmpty() -> getString(R.string.sheet_apps_loading)
            mode == Prefs.APPS_ALL -> getString(R.string.sheet_apps_exits_count, exits.size) +
                if (sheet.sheetListsOn.isChecked || sheet.sheetSitesOn.isChecked || browserSites) "\n" + getString(R.string.all_apps_partial) else ""
            else -> getString(R.string.sheet_apps_count, selected.size) + otherProfileNote() + "\n" + getString(R.string.clone_app_hint)
        }

        fun refresh(includeAutoSites: Boolean = true) {
            val needsList = mode != Prefs.APPS_ALL || exitsOn
            sheet.appsListBox.visibility = if (needsList) View.VISIBLE else View.GONE
            sheet.appsExitHint.visibility = if (exitsOn && !keyboardCompact) View.VISIBLE else View.GONE
            customNames = if (exitsOn) {
                (CustomExitConfigs.cached() ?: runCatching { CustomExitConfigs.load(this@MainActivity) }.getOrDefault(emptyList()))
                    .associate { it.id to it.name }
            } else emptyMap()
            rowSecondOn = exitsOn && prefs.secondExitOn
            if (rowSecondOn) {
                rowStatusNow = System.currentTimeMillis()
                rowLiveStatus = cachedAppAutoStatus?.takeIf { rowStatusNow - it.at in 0..(2 * dev.warpscout.core.tunnel.AppAuto.GAP_MS) }
                rowTunnelState = runCatching { TunnelStatusBus.snapshot(this@MainActivity) }.getOrNull()
            } else {
                rowLiveStatus = null
                rowTunnelState = null
            }
            sheet.appsAllTrafficRow.visibility = View.GONE
            visibleApps = if (needsList) visibleList() else emptyList()
            appRowExitStatusViews.clear()
            adapter.notifyDataSetChanged()
            sheet.appsCount.text = countText()
            if (includeAutoSites) refreshAutoSites()
        }

        pickExit = { pkg, rule, customUuid ->
            val partial = sheet.sheetListsOn.isChecked || sheet.sheetSitesOn.isChecked ||
                start.routes == 1 || prefs.featBrowserSites
            confirmBrowserExit(pkg, rule, mode, partial) {
                // Выбор в строке всегда относится к приложению, а не ко всем спискам.
                // Свой выход: uuid в `customs`, числовое правило — планом при сохранении.
                val targets = if (AppServices.serviceOf(pkg)?.title == "Telegram") {
                    telegramPackages().ifEmpty { listOf(pkg) }
                } else listOf(pkg)
                if (customUuid != null) {
                    val planned = planSheetSlots(customs.toMap() + targets.associateWith { customUuid })
                    val slot = planned[customUuid]
                    targets.forEach { target ->
                        customs[target] = customUuid
                        if (slot != null) exits[target] = AppExit.ruleForSlot(slot) else exits.remove(target)
                    }
                } else {
                    targets.forEach { target ->
                        customs.remove(target)
                        if (rule == AppExit.AUTO) exits.remove(target) else exits[target] = rule
                    }
                }
                if (rule != AppExit.AUTO) {
                    when (mode) {
                        Prefs.APPS_ONLY -> selected.add(pkg)
                        Prefs.APPS_EXCEPT -> selected.remove(pkg)
                    }
                    if (!Browsers.isBrowser(this, pkg)) warnExitPartial(pkg, rule, mode)
                }
                sheet.appsCount.text = countText()
                adapter.notifyDataSetChanged()
                refreshAutoSites()
            }
        }

        sheet.appsList.adapter = adapter
        enableInnerScroll(sheet.appsList)
        sheet.appsList.setOnItemClickListener { _, view, position, _ ->
            val app = visibleApps.getOrNull(position) ?: return@setOnItemClickListener
            if (mode == Prefs.APPS_ALL) {
                if (exitsOn) {
                    val anchor = view.findViewById<View>(R.id.appExit) ?: view
                    showExitMenu(anchor, app.pkg, effectiveExitRule(app.pkg, exits), customs) { picked, pickedUuid -> pickExit(app.pkg, picked, pickedUuid) }
                }
                return@setOnItemClickListener
            }
            if (!selected.add(app.pkg)) selected.remove(app.pkg)
            val out = (mode == Prefs.APPS_ONLY && app.pkg !in selected) || (mode == Prefs.APPS_EXCEPT && app.pkg in selected)
            if (out) {
                val drop = if (AppServices.serviceOf(app.pkg)?.title == "Telegram") telegramPackages() else listOf(app.pkg)
                drop.forEach { p -> exits.remove(p); customs.remove(p) }
            }
            sheet.appsCount.text = countText()
            adapter.notifyDataSetChanged()
            refreshAutoSites()
        }
        // Режим приложений — кнопка с меню (с 1.10.52.10): строка Spinner с маленькой стрелкой
        // не выглядела нажимаемой. Логика выбора та же, что была у спиннера.
        val modeLabels = listOf(R.string.apps_mode_short_all, R.string.apps_mode_short_only, R.string.apps_mode_short_except).map { getString(it) }
        fun refreshModeButton() {
            val allId = customs[AppExit.ALL_PACKAGES]
            val profile = CustomExitConfigs.load(this).firstOrNull { it.id == allId }
            sheet.appsModeButton.text = if (mode == Prefs.APPS_ALL && allId != null) {
                getString(R.string.apps_all_custom_selected, profile?.let { shortExitName(it) } ?: getString(R.string.app_exit_custom_missing))
            } else modeLabels[appsModePosition(mode)]
        }
        fun applyModeChoice(next: Int) {
            if (next == mode && customs[AppExit.ALL_PACKAGES] == null) return
            exits.remove(AppExit.ALL_PACKAGES)
            customs.remove(AppExit.ALL_PACKAGES)
            val askFull = dev.warpscout.core.config.TunnelPanelRoutes.askAllApps(
                mode == Prefs.APPS_ALL, next == Prefs.APPS_ALL,
                sheet.sheetListsOn.isChecked, sheet.sheetSitesOn.isChecked, browserSites
            )
            mode = next
            refreshModeButton()
            if (askFull) {
                android.app.AlertDialog.Builder(this@MainActivity)
                    .setTitle(R.string.all_apps_full_title)
                    .setMessage(R.string.all_apps_full_message)
                    .setPositiveButton(R.string.all_apps_full_yes) { _, _ ->
                        sheet.sheetSitesOn.isChecked = false
                        sheet.sheetListsOn.isChecked = false
                        browserSites = false
                        refresh()
                    }
                    .setNegativeButton(R.string.all_apps_full_no) { _, _ -> refresh() }
                    .setOnCancelListener { refresh() }
                    .show()
            }
            if (exitsOn && exits.isNotEmpty() && mode != Prefs.APPS_ALL) {
                val aligned = alignWithExits(mode, selected, exits.keys)
                selected.clear()
                selected.addAll(aligned)
            }
            refresh()
        }
        refreshModeButton()
        sheet.appsModeButton.setOnClickListener { anchor ->
            val popup = androidx.appcompat.widget.PopupMenu(this, anchor)
            // Пункты — те же три режима в прежнем порядке; текущий отмечен галочкой.
            modeLabels.forEachIndexed { index, label -> popup.menu.add(0, index, index, label) }
            if (Build.VERSION.SDK_INT >= 29) {
                popup.menu.add(0, 100, 100, getString(R.string.apps_mode_short_own))
                popup.menu.add(0, 101, 101, getString(R.string.apps_mode_short_reserve))
            }
            popup.menu.setGroupCheckable(0, true, true)
            if (customs[AppExit.ALL_PACKAGES] == null) popup.menu.getItem(appsModePosition(mode))?.isChecked = true
            popup.setOnMenuItemClickListener { item ->
                if (item.itemId == 100 || item.itemId == 101) {
                    if (prefs.primaryProton) {
                        banner(getString(R.string.reserve_primary_conflict), error = true)
                        return@setOnMenuItemClickListener true
                    }
                    val profiles = CustomExitConfigs.load(this).sortedBy { it.name.lowercase() }
                    if (profiles.isEmpty()) {
                        android.app.AlertDialog.Builder(this)
                            .setMessage(R.string.apps_all_no_profiles)
                            .setPositiveButton(R.string.reserve_exit_btn) { _, _ -> showReserveExitSheet() }
                            .setNegativeButton(android.R.string.cancel, null).show()
                    } else {
                        fun selectProfile(profile: CustomExitConfigs.Entry) {
                            android.app.AlertDialog.Builder(this)
                                .setTitle(R.string.apps_all_custom_question)
                                .setMessage(R.string.apps_all_custom_explanation)
                                .setPositiveButton(R.string.all_apps_full_yes) { _, _ ->
                                    mode = Prefs.APPS_ALL
                                    exits.clear(); customs.clear()
                                    exits[AppExit.ALL_PACKAGES] = AppExit.CUSTOM_BASE
                                    customs[AppExit.ALL_PACKAGES] = profile.id
                                    sheet.sheetSitesOn.isChecked = false
                                    sheet.sheetListsOn.isChecked = false
                                    browserSites = false
                                    forceFullRoutes = true
                                    refreshModeButton(); refresh()
                                }
                                .setNegativeButton(R.string.all_apps_full_no) { _, _ ->
                                    mode = Prefs.APPS_ALL
                                    exits.clear(); customs.clear()
                                    exits[AppExit.ALL_PACKAGES] = AppExit.CUSTOM_BASE
                                    customs[AppExit.ALL_PACKAGES] = profile.id
                                    forceFullRoutes = false
                                    refreshModeButton(); refresh()
                                }
                                .setNeutralButton(android.R.string.cancel, null)
                                .show()
                        }
                        val selectedProfile = if (item.itemId == 101) profiles.firstOrNull { it.id == selectedReserveId() } else null
                        if (selectedProfile != null) selectProfile(selectedProfile)
                        else android.app.AlertDialog.Builder(this)
                            .setTitle(if (item.itemId == 100) R.string.apps_all_own_exit else R.string.apps_all_reserve_exit)
                            .setItems(profiles.map { shortExitName(it) }.toTypedArray()) { _, index -> selectProfile(profiles[index]) }
                            .setNegativeButton(android.R.string.cancel, null).show()
                    }
                } else applyModeChoice(appsModeForPosition(item.itemId))
                true
            }
            popup.show()
        }
        sheet.appsSearch.doAfterTextChanged {
            searchPending?.let { sheet.appsSearch.removeCallbacks(it) }
            val task = Runnable {
                searchPending = null
                if (!isDestroyed && sheet.root.isAttachedToWindow) refresh(includeAutoSites = false)
            }
            searchPending = task
            sheet.appsSearch.postDelayed(task, 180L)
        }
        sheet.appsSystemCheck.setOnCheckedChangeListener { _, _ ->
            searchPending?.let { sheet.appsSearch.removeCallbacks(it) }
            searchPending = null
            refresh(includeAutoSites = false)
        }
        if (!embedded) {
            sheet.appsSearch.setOnFocusChangeListener { _, hasFocus ->
                if (hasFocus) {
                    setKeyboardCompact(true)
                    sheet.root.postDelayed({
                        val visible = android.graphics.Rect()
                        sheet.root.getWindowVisibleDisplayFrame(visible)
                        val keyboardOpen = resources.displayMetrics.heightPixels - visible.bottom >
                            (160 * resources.displayMetrics.density).toInt()
                        if (!keyboardOpen) setKeyboardCompact(false)
                    }, 500L)
                } else {
                    setKeyboardCompact(false)
                }
            }
        }

        fun showKind(kind: Int) {
            sheet.sheetPanelApps.visibility = if (kind == KIND_APPS) View.VISIBLE else View.GONE
            sheet.sheetPanelSites.visibility = if (kind == KIND_SITES) View.VISIBLE else View.GONE
            sheet.sheetPanelLists.visibility = if (kind == KIND_LISTS) View.VISIBLE else View.GONE
            if (kind == KIND_SITES) {
                refreshAutoSites()
            }
            onKindChanged?.invoke(kind)
        }
        sheet.sheetKindGroup.check(
            when (initialKind) {
                KIND_SITES -> R.id.sheetKindSites
                KIND_LISTS -> R.id.sheetKindLists
                else -> R.id.sheetKindApps
            }
        )
        showKind(initialKind)
        sheet.sheetKindGroup.addOnButtonCheckedListener { _, checkedId, isChecked ->
            if (!isChecked) return@addOnButtonCheckedListener
            showKind(
                when (checkedId) {
                    R.id.sheetKindSites -> KIND_SITES
                    R.id.sheetKindLists -> KIND_LISTS
                    else -> KIND_APPS
                }
            )
        }

        // «Сайты»: ручные поля + живые автоподсети с поиском и прокруткой.
        sheet.sheetSites.setText(start.sites)
        sheet.sheetSecondSites.setText(start.secondSites)
        // Состояния переключателей независимы: режим списков не должен возвращать галочку сайтов.
        sheet.sheetSitesOn.isChecked = start.sitesOn
        sheet.sheetListsOn.isChecked = start.routes == 2
        sheet.sheetSitesSearch.doAfterTextChanged { refreshAutoSites() }
        sheet.sheetListsOn.setOnCheckedChangeListener { _, _ -> refresh() }
        sheet.sheetSitesOn.setOnCheckedChangeListener { _, _ -> refresh() }
        enableInnerScroll(sheet.sheetSitesScroll)

        // «Списки»: видимые BLOCK + DIRECT, поиск, вариант 2 (защита от конфликтов) + живая индикация выхода.
        val startBlockNorm = allow.normalizeBlockSelection(start.block)
        allow.visibleBySide(dev.warpscout.core.lists.ListSide.BLOCK)
            .sortedBy { if (it.id == allow.ALL_BLOCKED_ID) 0 else 1 }
            .forEach { list ->
                val row = LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = android.view.Gravity.CENTER_VERTICAL
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
                    )
                }
                val cb = MaterialCheckBox(this).apply {
                    text = list.title
                    isChecked = list.id in startBlockNorm
                    layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                }
                cb.setOnClickListener {
                    if (list.id == allow.ALL_BLOCKED_ID && cb.isChecked) {
                        allow.ALL_BLOCKED_CHILDREN.forEach { blockChecks[it]?.isChecked = false }
                    }
                    if (cb.isChecked) sheet.sheetListsOn.isChecked = true
                    applyListsConflictState(blockChecks, sheetExitButtons, listSecond)
                    refreshAutoSites()
                }
                blockChecks[list.id] = cb
                row.addView(cb)
                val exit = listExitButton(list.id, { list.id in listSecond }) { rule ->
                    if (rule == AppExit.SECOND) listSecond += list.id else listSecond -= list.id
                    applyListsConflictState(blockChecks, sheetExitButtons, listSecond)
                    refreshAutoSites()
                }
                sheetExitButtons[list.id] = exit
                row.addView(exit)
                sheet.sheetListsBox.addView(row)
                listRows[list.id] = list to row
            }

        val directHeader = TextView(this).apply {
            text = getString(R.string.lists_direct_header)
            setPadding(0, (12 * resources.displayMetrics.density).toInt(), 0, (4 * resources.displayMetrics.density).toInt())
            setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_TitleSmall)
        }
        sheet.sheetListsBox.addView(directHeader)
        allow.visibleBySide(dev.warpscout.core.lists.ListSide.DIRECT).forEach { list ->
            val cb = MaterialCheckBox(this).apply {
                text = list.title
                isChecked = list.id in start.direct
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
                )
                setOnClickListener { refreshAutoSites() }
            }
            directChecks[list.id] = cb
            sheet.sheetListsBox.addView(cb)
            listRows[list.id] = list to cb
        }

        applyListsConflictState(blockChecks, sheetExitButtons, listSecond)
        enableInnerScroll(sheet.sheetListsScroll)

        sheet.sheetListsSearch.doAfterTextChanged { qEditable ->
            val q = qEditable?.toString()?.trim()?.lowercase().orEmpty()
            var anyDirect = false
            listRows.values.forEach { (list, rowView) ->
                val matches = q.isEmpty() ||
                    list.title.lowercase().contains(q) ||
                    list.id.lowercase().contains(q) ||
                    list.note.lowercase().contains(q)
                rowView.visibility = if (matches) View.VISIBLE else View.GONE
                if (matches && list.side == dev.warpscout.core.lists.ListSide.DIRECT) anyDirect = true
            }
            directHeader.visibility = if (q.isEmpty() || anyDirect) View.VISIBLE else View.GONE
        }

        sheet.sheetRefreshListsBtn.setOnClickListener { refreshLists() }
        // Список скачался, пока окно открыто, — подсети и домены в «Сайтах» показываем свежими.
        val onAppsUpdated: (List<AppEntry>) -> Unit = { updated ->
            if (!isDestroyed && sheet.root.isAttachedToWindow) {
                apps = updated
                refresh(includeAutoSites = false)
            }
        }
        if (embedded) {
            embeddedAutoRefresh = { refreshAutoSites() }
            embeddedAppsRefresh = onAppsUpdated
        } else {
            sheetAutoRefresh = { refreshAutoSites() }
            sheetAppsRefresh = onAppsUpdated
        }

        sheet.appsCancel.setOnClickListener { onCancel?.invoke() }
        sheet.appsSave.setOnClickListener {
            val routes = if (forceFullRoutes && !sheet.sheetListsOn.isChecked && !sheet.sheetSitesOn.isChecked) 0 else
                dev.warpscout.core.config.TunnelPanelRoutes.mode(
                    start.routes, sheet.sheetListsOn.isChecked, sheet.sheetSitesOn.isChecked
                )
            val now = TunnelChoice(
                appsMode = mode,
                apps = selected.toSet(),
                routes = routes,
                sitesOn = sheet.sheetSitesOn.isChecked,
                browserSites = browserSites,
                sites = sheet.sheetSites.text?.toString().orEmpty(),
                secondSites = sheet.sheetSecondSites.text?.toString().orEmpty(),
                block = allow.normalizeBlockSelection(blockChecks.filter { it.value.isChecked }.keys.toSet()),
                direct = directChecks.filter { it.value.isChecked }.keys.toSet(),
                exits = exits.toMap(),
                customExits = customs.toMap(),
                secondLists = listSecond.toSet(),
            )
            val prev = start
            start = now
            val applied = saveTunnelSheet(now, prev)
            if (applied) {
                // Окно после сохранения не закрываем (beta4-10.3): человек видит «✓ Сохранено» и
                // свои галочки на месте. Панель перечитывает настройки только на вкладке — там она
                // и так живёт постоянно.
                flashSaved(sheet.appsSave)
                if (embedded) {
                    embeddedPanelChoice = currentTunnelChoice()
                    embeddedPanelAppKey = appEntries.map { it.pkg to it.label }.hashCode()
                    embeddedPanelExitsOn = runCatching { appExitsAvailable() }.getOrDefault(false)
                } else {
                    updateSimple()
                }
            }
        }

        refresh(includeAutoSites = false)
        if (apps.isEmpty()) {
            Thread({
                val loaded = loadAppsSync()
                runOnUiThread {
                    if (!::binding.isInitialized || isDestroyed) return@runOnUiThread
                    appEntries = loaded
                    apps = loaded
                    if (sheet.root.isAttachedToWindow) runCatching { refresh(includeAutoSites = false) }
                }
            }, "warpscout-apps-sheet").apply { isDaemon = true }.start()
        }
        return ::setKeyboardCompact
    }

    /**
     * Шторка «Туннелирование» упрощённого экрана — использует единый компонент [bindTunnelingPanel].
     */
    private fun showAppsSheetUnsafe() {
        val dialog = com.google.android.material.bottomsheet.BottomSheetDialog(this)
        val sheet = dev.warpscout.app.databinding.SheetAppsBinding.inflate(layoutInflater)
        var imeWasOpen = false
        val setKeyboardCompact = bindTunnelingPanel(
            sheet = sheet,
            embedded = false,
            initialKind = KIND_APPS,
            onCancel = { dialog.dismiss() },
            // Окно не закрываем после сохранения: «✓ Сохранено» остаётся на кнопке (beta4-10.3).
            onSaved = null,
        )
        dialog.setContentView(sheet.root)
        runCatching { configureStandardBottomSheet(dialog) }
            .onFailure { t -> TunnelDebug.error("шторка «Туннелирование»: не раскрылась целиком — " + SafeMode.describe(t)) }
        dialog.setOnDismissListener {
            sheetAutoRefresh = null
            sheetAppsRefresh = null
            appRowExitStatusViews.clear()
            refreshAppExitStatusViews()
            updateSimple()
            refreshEmbeddedTunnelingPanel()
        }
        val adjustForKeyboard = android.view.WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE
        dialog.window?.setSoftInputMode(adjustForKeyboard)
        dialog.show()
        dialog.window?.setSoftInputMode(adjustForKeyboard)
        sheet.root.viewTreeObserver.addOnGlobalLayoutListener {
            val visible = android.graphics.Rect()
            sheet.root.getWindowVisibleDisplayFrame(visible)
            val keyboardOpen = resources.displayMetrics.heightPixels - visible.bottom >
                (160 * resources.displayMetrics.density).toInt()
            if (keyboardOpen) {
                imeWasOpen = true
                if (sheet.appsSearch.hasFocus()) setKeyboardCompact(true)
            } else if (imeWasOpen) {
                imeWasOpen = false
                setKeyboardCompact(false)
            }
        }
    }

    /** Выбор в окне «Туннелирование»: приложения + режим маршрутов + свои сайты + списки + выход приложений. */
    private data class TunnelChoice(
        val appsMode: Int,
        val apps: Set<String>,
        val routes: Int,
        val sitesOn: Boolean,
        val browserSites: Boolean,
        val sites: String,
        val secondSites: String = "",
        val block: Set<String>,
        val direct: Set<String> = emptySet(),
        /** Выход приложений (с 1.10.39): пакет → «Всегда WARP» или «Второй выход». */
        val exits: Map<String, Int> = emptyMap(),
        /** Назначения своих выходов (с 1.10.52.13): пакет → uuid профиля «Моих конфигов». */
        val customExits: Map<String, String> = emptyMap(),
        /** Списки, назначенные второму выходу; остальные идут через первый (WARP). */
        val secondLists: Set<String> = emptySet(),
    )

    /**
     * «Сохранить» в едином окне «Туннелирование»: записать выбор, синхронизировать оба режима и применить —
     * адреса сайтов соберутся сами, при включённом туннеле он переподключится.
     */
    private fun saveTunnelSheet(now: TunnelChoice, start: TunnelChoice, afterApply: (() -> Unit)? = null): Boolean {
        if (now == start) {
            banner(getString(R.string.apps_unchanged))
            afterApply?.invoke()
            return false
        }
        prefs.appsMode = now.appsMode
        // С этого момента никакая автоматика не отмечает галочки сама (beta4-10.3).
        prefs.tunnelPanelChosen = true
        // Панель — источник правды: сохраняем ровно то, что в ней отмечено (1.10.51-beta4-10.2).
        // Раньше писалось «только изменённое относительно открытия панели», и приложение, которое
        // набор по умолчанию отметил уже во время работы панели, переживало сохранение: человек
        // снимал с него галочку, а она возвращалась.
        val beforeApps = prefs.appsSelected
        // Снятым считаем всё, что было отмечено в панели (или в настройках) и осталось без галочки:
        // набор по умолчанию и второй выход по умолчанию после этого его не вернут.
        val removed = (beforeApps + start.apps) - now.apps
        val added = now.apps - beforeApps
        prefs.appsSelected = now.apps.toSet()
        // Автоматические отметки «по спискам» больше не нужны: панель пишет выбор целиком.
        prefs.appsListAuto = emptySet()
        removed.forEach { noteAppTick(it, checked = false) }
        added.forEach { noteAppTick(it, checked = true) }
        prefs.tunnelSites = now.sites
        prefs.secondDomains = now.secondSites
        // Пустой выбор тоже пишем: «снял все галочки и сохранил» — это решение, а не «как было».
        prefs.allowBlockIds = now.block
        TunnelDebug.stage(
            "туннелирование: приложения — " + when (now.appsMode) {
                Prefs.APPS_ONLY -> "только выбранные (${now.apps.size})"
                Prefs.APPS_EXCEPT -> "все, кроме выбранных (${now.apps.size})"
                else -> "все приложения"
            } + (if (removed.isEmpty()) "" else "; сняты: " + removed.map { labelOfPackage(it) }.take(6).joinToString(", "))
        )
        TunnelDebug.stage(
            "туннелирование: списки — " +
                (if (now.block.isEmpty()) "никакие (галочки сняты)" else now.block.sorted().joinToString(", ")) +
                "; напрямую — " + (if (now.direct.isEmpty()) "ничего" else now.direct.sorted().joinToString(", "))
        )
        prefs.allowDirectIds = now.direct
        // Читаем обратно то, что легло в настройки: если «галочка возвращается», эта строка сразу
        // показывает, лежит ли она в настройках или её рисует уже интерфейс.
        TunnelDebug.stage(
            "туннелирование: записано — приложений ${prefs.appsSelected.size}, " +
                "списков ${prefs.allowBlockIds.size}, напрямую ${prefs.allowDirectIds.size}"
        )
        if (now.secondLists != start.secondLists) {
            val changedIds = (start.secondLists - now.secondLists) + (now.secondLists - start.secondLists)
            val merged = prefs.secondSources.toMutableSet()
            changedIds.forEach { id -> if (id in now.secondLists) merged += id else merged -= id }
            prefs.secondSources = merged
        }
        prefs.routesMode = now.routes
        prefs.tunnelSitesSwitchOn = now.sitesOn
        prefs.featBrowserSites = now.browserSites
        // Выход приложений — тоже только изменённое (с 1.10.44-beta4): пока шторка была открыта, бета
        // могла поставить «Второй выход» по умолчанию (SecondDefaults) — его не теряем.
        if (now.exits != start.exits || now.customExits != start.customExits) {
            val merged = prefs.appExits.toMutableMap()
            (start.exits.keys - now.exits.keys).forEach { merged.remove(it) }
            now.exits.forEach { (pkg, rule) -> if (start.exits[pkg] != rule) merged[pkg] = rule }
            // Свои назначения (uuid) сохраняем до записи правил: сеттер appExits перечитывает
            // appExitsCustom (иначе строки «pkg|c|uuid» потерялись бы).
            val mergedCustom = prefs.appExitsCustom.toMutableMap()
            (start.customExits.keys - now.customExits.keys).forEach { mergedCustom.remove(it) }
            (start.exits.keys - now.exits.keys).forEach { mergedCustom.remove(it) }
            now.customExits.forEach { (pkg, uuid) -> mergedCustom[pkg] = uuid }
            prefs.appExitsCustom = mergedCustom
            prefs.appExits = merged
        }
        syncListLinkedApps(updateUi = false)
        TunnelDebug.stage(
            "туннелирование (упрощённый экран): " + when (now.appsMode) {
                Prefs.APPS_ONLY -> "только выбранные приложения (${now.apps.size})"
                Prefs.APPS_EXCEPT -> "все приложения, кроме ${now.apps.size}"
                else -> "все приложения"
            } + " · " + prefs.routesModeName() +
                (if (now.exits.isNotEmpty()) " · выход по выбору: " + exitsSummary(now.exits) else "")
        )
        // Вкладка «Туннелирование» расширенного вида должна показывать то же самое: «Сохранить и
        // применить» записывает настройки с экрана, и старый вид затёр бы выбор из шторки. Её
        // слушатели на выставление кодом не реагируют (иначе была бы плашка «изменено»).
        runCatching {
            suppressSettingsReconnect = true
            binding.appsModeButton.text = appsModeLabels()[appsModePosition(now.appsMode)]
            rebuildAppsList()
            updateAppsState()
            binding.editTunnelSites.setText(now.sites)
            binding.editSecondDomains.setText(now.secondSites)
            binding.spinnerRoutes.setSelection(routeSpinnerPosition(now.routes))
            binding.switchBrowserSites.isChecked = now.browserSites
            buildListsChecks()
            binding.tunnelKindGroup.check(
                when (now.routes) {
                    3 -> R.id.btnKindSites
                    2 -> R.id.btnKindLists
                    else -> R.id.btnKindApps
                }
            )
            refreshRoutesState()
            updateSitesState()
            updateTunnelSummary()
        }.onFailure { t -> TunnelDebug.error("маршруты: вкладка не обновилась — " + SafeMode.describe(t)) }
        suppressSettingsReconnect = false
        applyWithRoutes(
            "туннелирование",
            upText = getString(R.string.tunneling_saved_reconnect),
            downText = getString(R.string.tunneling_saved),
            afterApply = afterApply,
        )
        updateSimple()
        return true
    }

    /**
     * Карточка «Туннелирование» упрощённого экрана: крупно — какие приложения, мелко — какие сайты.
     * Нажатие открывает шторку с теми же тремя разделами.
     */
    private fun renderTunnelCard() {
        val s = binding.simple
        val selected = prefs.appsSelected.size
        val value = when {
            prefs.appsMode == Prefs.APPS_ONLY && selected > 0 -> getString(R.string.simple_tun_apps_only, selected)
            prefs.appsMode == Prefs.APPS_EXCEPT && selected > 0 -> getString(R.string.simple_tun_apps_except, selected)
            else -> getString(R.string.simple_tun_apps_all)
        }
        val sitesCount = SiteList.parse(prefs.tunnelSites).total
        val browserSites = runCatching { prefs.browserSitesActive() }.getOrDefault(false)
        val sites = if (browserSites) getString(R.string.simple_tun_sites_browser) else when (prefs.routesMode) {
            2 -> getString(R.string.simple_tun_sites_lists)
            3 -> if (sitesCount > 0) getString(R.string.simple_tun_sites_mine, sitesCount)
            else getString(R.string.simple_tun_sites_all)
            else -> getString(R.string.simple_tun_sites_all)
        }
        val sub = sites + exitsCardNote()
        if (s.simpleTunnelValue.text.toString() != value) s.simpleTunnelValue.text = value
        if (s.simpleTunnelSub.text.toString() != sub) s.simpleTunnelSub.text = sub
    }

    // ------------------------------------------------ сброс по умолчанию (с 1.10.32)

    /** Идёт сброс: onPause не должен записать поля экрана обратно в очищенные настройки. */
    private var resetInProgress = false

    /** «Сбросить всё по умолчанию» — только после подтверждения: стирается и найденное подбором. */
    private fun confirmResetAll() {
        if (resetBusy()) return
        android.app.AlertDialog.Builder(this)
            .setTitle(R.string.reset_title)
            .setMessage(R.string.reset_message)
            .setPositiveButton(R.string.reset_ok) { _, _ ->
                runCatching { resetAll() }.onFailure { t ->
                    resetInProgress = false
                    TunnelDebug.error("сброс: " + SafeMode.describe(t))
                    banner(getString(R.string.banner_ui_error, SafeMode.describe(t)), error = true)
                }
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    /** Подбор, подключение или сборка идут — сбрасывать посреди них нельзя: говорим и не сбрасываем. */
    private fun resetBusy(): Boolean {
        val busy = engine.running || connecting || preparingRoutes || secondBusy
        if (busy) {
            banner(getString(R.string.reset_busy), error = true)
            toast(getString(R.string.reset_busy))
        }
        return busy
    }

    /**
     * Всё как после установки (так решил человек, 22.11): настройки — по умолчанию, свои списки
     * стёрты, найденные точки, очередь и резервные забыты, конфиг второго выхода удалён, туннель
     * выключен (как выключенный рукой — сам не включится). Остаются журнал и бекапы (перед сбросом
     * пишется свежий — «Восстановить» вернёт настройки), запасной ключ WARP (каждый подбор всё равно
     * берёт свежий, а без запасного при недоступном генераторе не подключиться вовсе) и скачанные
     * списки сайтов и серверов Proton (это кеш, а не настройки). Потом экран создаётся заново —
     * ровно как первый запуск: кнопка «Найти и подключить» подберёт точки.
     */
    private fun resetAll() {
        if (resetInProgress || resetBusy()) return
        resetInProgress = true
        TunnelDebug.stage("сброс по умолчанию: начинаю — всё как после установки")
        val backup = runCatching { Backup.save(this, getString(R.string.backup_note_reset)) }.getOrNull()
        val wasUp = tunnel.supported && (tunnel.isUp || tunnel.active)
        // Выключает человек: сервис запомнит это, и ни сеть, ни перезагрузка туннель не включат.
        if (wasUp) runCatching { tunnel.stopByUser() }
        binding.btnResetAll.isEnabled = false
        banner(getString(R.string.reset_running))
        val app = applicationContext
        Thread {
            if (wasUp) runCatching { tunnel.waitStopped(5000) }
            val errors = mutableListOf<String>()
            fun step(name: String, block: () -> Unit) {
                runCatching(block).onFailure { errors += "$name: ${it.message ?: it.javaClass.simpleName}" }
            }
            step("фоновый подбор") { Schedule.disable(app) }
            step("настройки") { prefs.clearAll() }
            step("обновления") { app.getSharedPreferences("warpscout_update", MODE_PRIVATE).edit().clear().commit() }
            step("точки") {
                ConfigShortlist.forget(app)
                CustomExitConfigs.saveAll(app, emptyList())
                TuningCache.forget(app)
                EndpointMemory.forgetAll(app)
                NoiseMemory.forgetAll(app)
                // Площадки выхода точек и отметки «искали выход за рубежом» (с 1.10.34).
                SiteMemory.forgetAll(app)
                // Ответы «Переключить» / «Оставить» про Telegram по сетям (с 1.10.36).
                TelegramChoiceMemory.forgetAll(app)
            }
            step("доступность") { Availability.forgetAll(app) }
            // Конфиг, которым плитка и автозапуск поднимают туннель (TunnelLastConfig сборки tunnel).
            step("конфиг туннеля") { File(app.filesDir, "tunnel-last.conf").delete() }
            step("файлы конфигов") {
                listOf("configs", "reports").forEach { dir -> File(app.filesDir, dir).listFiles()?.forEach { it.delete() } }
            }
            step("итог подбора") { engine.forgetResults() }
            // Снимок для сервиса — уже из пустых настроек (с переносами первого запуска).
            step("сервис") { ServiceSettingsStore.syncFromPrefs(app) }
            runOnUiThread {
                TunnelDebug.stage(
                    "сброс по умолчанию: готово" + (backup?.let { ", бекап ${it.name}" } ?: ", бекап не записан") +
                        (if (errors.isEmpty()) "" else " — не получилось: " + errors.joinToString("; "))
                )
                afterResetNote = getString(if (errors.isEmpty()) R.string.reset_done else R.string.reset_partly, errors.joinToString("; ").take(120))
                // Журнал подбора живёт в памяти процесса (переживает экран) — после сброса он пустой.
                runCatching { scanLog.setLength(0) }
                // Экран — заново, с настройками по умолчанию (как первый запуск после установки).
                runCatching { recreate() }.onFailure { t ->
                    resetInProgress = false
                    TunnelDebug.error("сброс: экран не пересоздался — " + SafeMode.describe(t))
                }
            }
        }.apply { isDaemon = true; name = "warpscout-reset" }.start()
    }

    // ------------------------------------------------ обновления (с 1.10.31)

    /**
     * «Проверить обновления»: последний релиз на GitHub. Есть новее (или свежая пересборка той же
     * версии) — спрашиваем, скачать ли; нет — так и говорим. Только по нажатию.
     *
     * С 1.10.40 нажатие во время проверки или загрузки говорит, что именно идёт — проверка, проценты,
     * «системная загрузка ждёт сеть» (см. UpdateFlow), — а не «Обновление уже скачивается» на всё: в
     * 1.10.38–1.10.39 так и висело, хотя ничего не происходило.
     */
    private fun checkForUpdate() {
        UpdateFlow.busyText(this)?.let { text ->
            updateNote(text)
            return
        }
        if (!UpdateFlow.beginCheck()) return
        updateNote(getString(R.string.update_checking))
        Thread {
            val result = runCatching {
                Updater.check(BuildConfig.VERSION_NAME, BuildConfig.BUILD_REV)
            }
            runOnUiThread {
                UpdateFlow.endCheck()
                if (isFinishing || isDestroyed) return@runOnUiThread
                runCatching {
                    result.onSuccess { r ->
                        when (r) {
                            is Updater.Check.Latest -> updateNote(getString(R.string.update_latest, r.version))
                            is Updater.Check.NoAsset ->
                                updateNote(getString(R.string.update_no_asset, r.tag, r.want), error = true)
                            is Updater.Check.Newer -> offerUpdate(
                                r.release,
                                getString(R.string.update_available_title, r.release.version),
                                getString(R.string.update_available_msg, BuildConfig.VERSION_NAME, sizeText(r.release.size))
                            )
                            is Updater.Check.Rebuild -> offerUpdate(
                                r.release,
                                getString(R.string.update_rebuild_title, r.release.version),
                                getString(R.string.update_rebuild_msg, BuildConfig.BUILD_REV, r.remoteRev, sizeText(r.release.size)),
                                rev = r.remoteRev
                            )
                        }
                    }.onFailure { t ->
                        TunnelDebug.stage("обновления: проверка не прошла — ${t.message ?: t.javaClass.simpleName}")
                        updateNote(getString(R.string.update_check_failed, t.message ?: t.javaClass.simpleName), error = true)
                    }
                }.onFailure { t -> TunnelDebug.error("обновления: " + SafeMode.describe(t)) }
            }
        }.apply { isDaemon = true; name = "warpscout-update-check" }.start()
    }

    /**
     * Итог проверки обновлений: плашкой и всплывающей строкой. Кнопка «Обновления» в расширенном
     * виде — в самом низу «Главной», а плашка — наверху: без всплывающей строки ответа на нажатие
     * не было бы видно.
     */
    private fun updateNote(text: String, error: Boolean = false) {
        banner(text, error)
        if (!simpleShown()) runCatching { Toast.makeText(this, text, Toast.LENGTH_SHORT).show() }
    }

    private fun sizeText(bytes: Long): String =
        if (bytes <= 0L) "APK" else String.format(java.util.Locale.US, "%.1f МБ", bytes / 1_048_576.0)

    /** Размеры совпадают; 0 — неизвестен (запасной путь без API, записи до 1.10.40) — тогда не сравниваем. */
    private fun sameSize(a: Long, b: Long): Boolean = a <= 0L || b <= 0L || a == b

    /**
     * [rev] — коммит свежей сборки той же версии (тег перенесён на доправку). Имя файла у неё прежнее, и
     * по одному имени скачанный раньше файл — это та сборка, что уже стоит: такой файл не предлагаем, а
     * качаем заново. Запомненная загрузка подходит, только если скачана для этого же коммита.
     */
    private fun offerUpdate(release: Updater.Release, title: String, message: String, rev: String? = null) {
        // Этот же файл WarpScout уже скачал сам (с 1.10.40) и он лежит в «Загрузках» — второй раз не качаем.
        directReadyName(release, rev)?.let { name ->
            TunnelDebug.stage("обновления: $name уже в «Загрузках» — ставится нажатием на файл")
            showUpdateReady(release, name)
            return
        }
        // Системная загрузка этого файла: скачана — показываем; идёт или стоит — следим за ней (встанет —
        // UpdateFlow скачает сам). До 1.10.40 здесь отвечало «Обновление уже скачивается» — и так на
        // каждое нажатие, пока загрузка ждала сеть или очередь (жалоба на 1.10.38).
        val sp = updatePrefs()
        val known = sp.getLong("dlId", -1L).takeIf {
            it >= 0L && sp.getString("dlName", null) == release.apkName && sameSize(sp.getLong("dlSize", 0L), release.size) &&
                (rev == null || sp.getString("dlRev", null) == rev)
        }
        val state = known?.let { id -> runCatching { Updater.query(this, id) }.getOrNull() }
        if (known != null && state?.status == android.app.DownloadManager.STATUS_SUCCESSFUL && Updater.fileExists(this, known)) {
            val name = state.name.ifBlank { release.apkName }
            TunnelDebug.stage("обновления: $name уже в «Загрузках» — ставится нажатием на файл")
            showUpdateReady(release, name)
            return
        }
        if (known != null && state != null && Build.VERSION.SDK_INT >= 29 &&
            state.status != android.app.DownloadManager.STATUS_SUCCESSFUL &&
            state.status != android.app.DownloadManager.STATUS_FAILED
        ) {
            if (!UpdateFlow.watch(this, known, release, rev)) UpdateFlow.busyText(this)?.let { updateNote(it) }
            return
        }
        android.app.AlertDialog.Builder(this)
            .setTitle(title)
            .setMessage(message)
            .setPositiveButton(R.string.update_download) { _, _ -> downloadUpdate(release, rev) }
            .setNegativeButton(R.string.update_later, null)
            .show()
    }

    /** Свой скачанный файл этой версии ещё лежит в «Загрузках» (с 1.10.40): его имя, иначе null. */
    private fun directReadyName(release: Updater.Release, rev: String?): String? = runCatching {
        val sp = updatePrefs()
        if (sp.getString("directFor", null) != release.apkName) return@runCatching null
        if (rev != null && sp.getString("directRev", null) != rev) return@runCatching null
        val size = sp.getLong("directSize", -1L)
        if (size <= 0L || !sameSize(size, release.size)) return@runCatching null
        val uri = Uri.parse(sp.getString("directUri", null) ?: return@runCatching null)
        if (Updater.storedSize(this, uri) != size) return@runCatching null
        sp.getString("directName", null)?.ifBlank { null } ?: release.apkName
    }.getOrNull()

    /**
     * Скачать: системной загрузкой (с 1.10.32) — в «Загрузки», с уведомлением «Загрузка завершена»; а
     * встанет — самим WarpScout, тоже в «Загрузки» (с 1.10.40, см. UpdateFlow). Ставит файл человек
     * нажатием — своего разрешения на установку у WarpScout нет (см. Updater). На Android 8–9
     * «Загрузкам» нужно разрешение на запись в память, которого у нас нет, — там качает браузер.
     */
    private fun downloadUpdate(release: Updater.Release, rev: String? = null) {
        UpdateFlow.busyText(this)?.let { text ->
            updateNote(text)
            return
        }
        if (Build.VERSION.SDK_INT < 29) {
            openUpdateInBrowser(release)
            return
        }
        if (!UpdateFlow.start(this, release, rev)) UpdateFlow.busyText(this)?.let { updateNote(it) }
    }

    private fun openUpdateInBrowser(release: Updater.Release) {
        runCatching { startActivity(Updater.browserIntent(release)) }
            .onSuccess { updateNote(getString(R.string.update_via_browser, release.apkName)) }
            .onFailure { t -> updateNote(getString(R.string.update_failed, t.message ?: t.javaClass.simpleName), error = true) }
    }

    // Что говорит загрузка обновления (UpdateFlow.Ui, с 1.10.40): она живёт дольше экрана и говорит тому,
    // что сейчас открыт.

    override fun onUpdateProgress(text: String) {
        if (uiReady()) banner(text)
    }

    override fun onUpdateNote(text: String, error: Boolean) {
        if (uiReady()) updateNote(text, error)
    }

    override fun onUpdateReady(release: Updater.Release, fileName: String) {
        if (uiReady() && !isFinishing && !isDestroyed) showUpdateReady(release, fileName)
    }

    override fun onUpdateFailed(release: Updater.Release, reason: String) {
        if (uiReady() && !isFinishing && !isDestroyed) showUpdateFailed(release, reason)
    }

    /** Скачано (и сверено): остаётся нажать на файл в «Загрузках» — Android спросит, поставить ли поверх. */
    private fun showUpdateReady(release: Updater.Release, fileName: String) {
        banner(getString(R.string.update_ready_banner, fileName))
        android.app.AlertDialog.Builder(this)
            .setTitle(getString(R.string.update_ready_title, release.version))
            .setMessage(getString(R.string.update_ready_msg, fileName))
            .setPositiveButton(R.string.update_open_downloads) { _, _ ->
                runCatching { startActivity(Updater.downloadsIntent()) }
                    .onFailure { updateNote(getString(R.string.update_open_failed, fileName), error = true) }
            }
            .setNegativeButton(R.string.update_later, null)
            .show()
    }

    /**
     * Не скачалось ни системной загрузкой, ни самим WarpScout (с 1.10.40): причина словами, подсказка,
     * если приложение сейчас ходит в сеть мимо туннеля, и «Скачать браузером» — по прямой ссылке релиза.
     */
    private fun showUpdateFailed(release: Updater.Release, reason: String) {
        banner(getString(R.string.update_failed, reason), error = true)
        val parts = ArrayList<String>()
        parts += reason.replaceFirstChar { it.uppercase() } + "."
        if (!Updater.defaultIsVpn(this)) parts += getString(R.string.update_failed_no_tunnel)
        parts += getString(R.string.update_failed_browser, release.apkName)
        android.app.AlertDialog.Builder(this)
            .setTitle(R.string.update_failed_title)
            .setMessage(parts.joinToString("\n\n"))
            .setPositiveButton(R.string.update_open_browser) { _, _ -> openUpdateInBrowser(release) }
            .setNegativeButton(R.string.update_later, null)
            .show()
    }

    private fun updatePrefs() = getSharedPreferences("warpscout_update", MODE_PRIVATE)

    /**
     * Один раз после обновления (с 1.10.40): убрать свои системные загрузки обновлений, которые так и
     * не скачались, — вместе с недокачанными файлами. В 1.10.38–1.10.39 вставшая загрузка висела в
     * очереди (и в шторке), а «Обновления» отвечали «уже скачивается»; человек ставит новую версию
     * браузером — и старая запись осталась бы висеть. Скачанные файлы не трогаем.
     */
    private fun cleanStaleUpdateDownloads() {
        val sp = updatePrefs()
        if (sp.getString("staleCheckedFor", null) == BuildConfig.VERSION_NAME) return
        sp.edit().putString("staleCheckedFor", BuildConfig.VERSION_NAME).apply()
        if (Build.VERSION.SDK_INT < 29 || UpdateFlow.phase != UpdateFlow.IDLE) return
        val app = applicationContext
        Thread {
            val n = runCatching { Updater.removeStale(app, keep = -1L) }.getOrDefault(0)
            if (n > 0) TunnelDebug.stage("обновления: убрал системные загрузки прошлых версий, которые так и не скачались: $n")
        }.apply { isDaemon = true; name = "warpscout-update-clean" }.start()
    }

    // ------------------------------------------------ тема оформления

    /** Светлая / тёмная / как в системе — для всего приложения, обоих видов экрана. */
    private fun applyThemeMode(mode: Int) {
        val night = when (mode) {
            Prefs.THEME_LIGHT -> AppCompatDelegate.MODE_NIGHT_NO
            Prefs.THEME_DARK -> AppCompatDelegate.MODE_NIGHT_YES
            else -> AppCompatDelegate.MODE_NIGHT_FOLLOW_SYSTEM
        }
        if (AppCompatDelegate.getDefaultNightMode() != night) AppCompatDelegate.setDefaultNightMode(night)
    }

    private fun themeButtonId(mode: Int): Int = when (mode) {
        Prefs.THEME_LIGHT -> R.id.btnThemeLight
        Prefs.THEME_DARK -> R.id.btnThemeDark
        else -> R.id.btnThemeSystem
    }

    private fun themeModeOf(buttonId: Int): Int = when (buttonId) {
        R.id.btnThemeLight -> Prefs.THEME_LIGHT
        R.id.btnThemeDark -> Prefs.THEME_DARK
        else -> Prefs.THEME_SYSTEM
    }

    /**
     * Переключатель темы в «Настройках». Смена темы пересоздаёт экран (так устроен Android) —
     * выбранная вкладка и подбор это переживают.
     */
    private fun setupThemeToggle() {
        binding.themeGroup.check(themeButtonId(prefs.themeMode))
        binding.themeGroup.addOnButtonCheckedListener { _, checkedId, isChecked ->
            if (!isChecked) return@addOnButtonCheckedListener
            val mode = themeModeOf(checkedId)
            if (mode == prefs.themeMode) return@addOnButtonCheckedListener
            prefs.themeMode = mode
            TunnelDebug.stage("тема оформления: " + getString(
                when (mode) {
                    Prefs.THEME_LIGHT -> R.string.theme_light
                    Prefs.THEME_DARK -> R.string.theme_dark
                    else -> R.string.theme_system
                }
            ).lowercase())
            applyThemeMode(mode)
        }
    }

    // ------------------------------------------------ дизайн (с 1.10.49-beta7; «Нежный» и «Стекло» — с beta8)

    /**
     * «Оформление» → «Язык» (с 1.10.52): Системный / Русский / English. Выбор применяет
     * [Lang.applyFromPrefs] — AppCompat сам пересоздаёт экран в новой локали; строки кода
     * (статусы, журнал) переводит [Lang.tr] в местах показа. Процесс туннеля узнаёт язык из
     * снимка настроек — поэтому после смены обновляем и его (pushToService через запись Prefs).
     */
    private fun setupLanguage() {
        val spinner = binding.root.findViewWithTag<android.widget.Spinner>("langSpinner") ?: return
        val langs = listOf(Prefs.LANG_SYSTEM, Prefs.LANG_RU, Prefs.LANG_EN)
        val names = listOf(R.string.lang_system, R.string.lang_ru, R.string.lang_en)
        spinner.adapter = ArrayAdapter(
            this, android.R.layout.simple_spinner_dropdown_item,
            names.map { getString(it) }
        )
        spinner.setSelection(langs.indexOf(prefs.appLanguage).coerceAtLeast(0), false)
        spinner.onItemSelectedListener = object : android.widget.AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: android.widget.AdapterView<*>?, view: View?, position: Int, id: Long) {
                val lang = langs.getOrNull(position) ?: return
                if (lang == prefs.appLanguage) return
                prefs.appLanguage = lang
                // Снимок для процесса туннеля: его уведомления и статусы пишутся на этом языке.
                runCatching { dev.warpscout.app.status.ServiceSettingsStore.syncFromPrefs(this@MainActivity) }
                if (lang == Prefs.LANG_EN) TunnelDebug.stage(getString(R.string.lang_changed))
                Lang.applyFromPrefs(this@MainActivity)
            }

            override fun onNothingSelected(parent: android.widget.AdapterView<*>?) {}
        }
    }

    private fun setupLanShare() {
        val open: (android.view.View) -> Unit = {
            startActivity(Intent(this, LanShareActivity::class.java))
        }
        binding.root.findViewById<android.view.View>(R.id.lanShareEntry)?.setOnClickListener(open)
        refreshLanShareEntry()
    }

    private fun refreshLanShareEntry() {
        val summary = binding.root.findViewById<android.widget.TextView>(R.id.lanShareEntrySummary)
        val enabled = prefs.lanProxyEnabled
        if (enabled) {
            val ports = listOfNotNull(
                if (prefs.lanProxySocksPort > 0) "SOCKS5 :${prefs.lanProxySocksPort}" else null,
                if (prefs.lanProxyHttpPort > 0) "HTTP :${prefs.lanProxyHttpPort}" else null,
            ).joinToString(" · ")
            summary?.text = getString(R.string.lan_share_entry_summary_on, ports)
        } else {
            summary?.setText(R.string.lan_share_entry_summary_off)
        }
    }

    /**
     * «Оформление» → «Дизайн» и «Цвет» (с 1.10.49-beta7; с 1.10.49-beta8 дизайнов четыре, а у «Нежного» и
     * «Стекла» ещё и цвет). Выбор сохраняется сразу, экран пересоздаётся чуть позже: тема окна задаётся
     * только при создании экрана. Туннель и подбор это переживают, открытая вкладка остаётся.
     */
    private fun setupDesignToggle() {
        val designs = listOf(
            Prefs.DESIGN_PREMIUM, Prefs.DESIGN_SOFT, Prefs.DESIGN_GLASS, Prefs.DESIGN_CLASSIC,
        )
        binding.designSpinner.adapter = ArrayAdapter(
            this, android.R.layout.simple_spinner_dropdown_item,
            designs.map { getString(Design.nameOf(it)) }
        )
        binding.designSpinner.setSelection(designs.indexOf(prefs.design).coerceAtLeast(0), false)
        renderTones(prefs.design)
        binding.designSpinner.onItemSelectedListener = object : android.widget.AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: android.widget.AdapterView<*>?, view: View?, position: Int, id: Long) {
                val design = designs.getOrNull(position) ?: return
                if (design == prefs.design) return
                prefs.design = design
                renderTones(design)
                TunnelDebug.stage("дизайн оформления: " + getString(Design.nameOf(design)).lowercase() + toneNote(design))
                restartForDesign()
            }

            override fun onNothingSelected(parent: android.widget.AdapterView<*>?) {}
        }
    }

    /** « · лаванда» — цвет дизайна для журнала; у дизайнов без выбора цвета пусто. */
    private fun toneNote(design: Int): String {
        val tones = Design.tones(design) ?: return ""
        return " · " + getString(tones[Design.toneIndex(prefs, design).coerceIn(0, tones.size - 1)].name).lowercase()
    }

    /** Пересоздать экран в новом дизайне или цвете — чуть позже, чтобы было видно, как выбор переключился. */
    private fun restartForDesign() {
        tunnelHandler.removeCallbacks(designRestart)
        tunnelHandler.postDelayed(designRestart, MODE_SWITCH_DELAY_MS)
    }

    private val designRestart = Runnable {
        // Запоминаем раскрытые разделы до recreate(): холодный вход открывает всё закрытым,
        // а смена темы/цвета — не вход (см. buildUi).
        designOpenKeep = runCatching { prefs.settingsOpen }.getOrNull()
        runCatching { if (!isFinishing && !isDestroyed) recreate() }.onFailure { t ->
            TunnelDebug.error("смена дизайна: экран не пересоздался — " + SafeMode.describe(t))
        }
    }

    /**
     * Кружки цветов дизайна [design] (с 1.10.49-beta8): у «Нежного» — шесть пастельных, у «Стекла» — пять
     * переливов двух неонов. У «Премиума» и «Классического» строки нет.
     */
    private fun renderTones(design: Int) {
        val tones = Design.tones(design)
        binding.toneBox.visibility = if (tones == null) View.GONE else View.VISIBLE
        val row = binding.toneRow
        row.removeAllViews()
        if (tones == null) return
        val current = Design.toneIndex(prefs, design).coerceIn(0, tones.size - 1)
        binding.textToneName.text = getString(tones[current].name)
        val ring = if (premium) look.onSurface else ContextCompat.getColor(this, R.color.colorOnSurface)
        val faint = android.graphics.Color.argb(40, android.graphics.Color.red(ring), android.graphics.Color.green(ring), android.graphics.Color.blue(ring))
        val size = dp(38f)
        tones.forEachIndexed { i, tone ->
            val selected = i == current
            val swatch = View(this)
            swatch.background = android.graphics.drawable.GradientDrawable().apply {
                shape = android.graphics.drawable.GradientDrawable.OVAL
                if (tone.swatch.size > 1) {
                    orientation = android.graphics.drawable.GradientDrawable.Orientation.TL_BR
                    colors = tone.swatch
                } else {
                    setColor(tone.swatch[0])
                }
                setStroke(dp(if (selected) 3f else 1f), if (selected) ring else faint)
            }
            if (selected) {
                ContextCompat.getDrawable(this, R.drawable.ic_tone_check)?.mutate()?.let { check ->
                    swatch.foreground = check
                    swatch.foregroundGravity = android.view.Gravity.CENTER
                }
            }
            swatch.contentDescription = getString(tone.name) + if (selected) ", " + getString(R.string.tone_selected) else ""
            swatch.isClickable = true
            swatch.isFocusable = true
            swatch.setOnClickListener { pickTone(design, i) }
            val lp = LinearLayout.LayoutParams(size, size)
            lp.marginEnd = dp(10f)
            row.addView(swatch, lp)
        }
    }

    /** Выбрали цвет: сохранить; если этот дизайн уже на экране — пересоздать экран в новом цвете. */
    private fun pickTone(design: Int, index: Int) {
        if (Design.toneIndex(prefs, design) == index) return
        when (design) {
            Prefs.DESIGN_SOFT -> prefs.softTone = index
            Prefs.DESIGN_GLASS -> prefs.glassTone = index
            else -> return
        }
        renderTones(design)
        val tones = Design.tones(design) ?: return
        TunnelDebug.stage("цвет оформления: " + getString(tones[index.coerceIn(0, tones.size - 1)].name).lowercase())
        if (prefs.design == design) restartForDesign()
    }

    private fun dp(v: Float): Int = (v * resources.displayMetrics.density + 0.5f).toInt()

    /** Цвет классической темы, заданный кодом, — в новом облике его оттенок того же назначения (см. [Design.lookColor]). */
    private fun col(res: Int): Int {
        val classic = ContextCompat.getColor(this, res)
        return if (premium) Design.lookColor(look, res, classic) else classic
    }

    /**
     * Новый облик («Премиум», с 1.10.49-beta8 — и «Нежный», «Стекло») — то, чего тема сама не меняет: фон
     * со свечением, крупнее кнопка и логотип, имя двумя цветами, карточка маршрута вместо строки «где мы»,
     * значки карточек, вкладок и разделов «Настроек» и «Обхода», кольцо на «Главной». Строка «где мы» и
     * «Точка входа» открывают «Маршрут» во всех дизайнах; остальное в классическом не трогаем — он
     * остаётся прежним.
     */
    private fun applyDesign() {
        val s = binding.simple
        val ripple = android.util.TypedValue()
        theme.resolveAttribute(android.R.attr.selectableItemBackground, ripple, true)
        s.simpleWhere.setOnClickListener { showRouteScreen() }
        s.simpleWhere.setBackgroundResource(ripple.resourceId)
        binding.textEndpointNow.setOnClickListener { showRouteScreen() }
        binding.textEndpointNow.setBackgroundResource(ripple.resourceId)
        s.simpleRouteCard.setOnClickListener { showRouteScreen() }
        binding.btnTunnel.visibility = if (premium) View.GONE else View.VISIBLE
        if (!premium) return

        val sp = android.util.TypedValue.COMPLEX_UNIT_SP
        val accent = look.accent
        Design.backdrop(this, designKind)?.let { bg ->
            binding.root.background = bg
            backdrop = bg as? GlowBackdrop
        }

        // Упрощённый экран.
        s.simpleOrbView.design = designKind
        val orb = if (resources.configuration.screenWidthDp >= 380) 300f else 264f
        s.simpleOrb.layoutParams = s.simpleOrb.layoutParams.apply { width = dp(orb); height = dp(orb) }
        s.simpleLogo.layoutParams = s.simpleLogo.layoutParams.apply { width = dp(44f); height = dp(44f) }
        s.simpleBrand.setTextSize(sp, 25f)
        s.simpleBrand.text = brandText(s.simpleBrand)
        if (designKind == Prefs.DESIGN_SOFT) {
            // «Нежный»: знак в белом кружке, как на макете.
            s.simpleLogo.background = android.graphics.drawable.GradientDrawable().apply {
                shape = android.graphics.drawable.GradientDrawable.OVAL
                setColor(if (look.dark) android.graphics.Color.argb(20, 255, 255, 255) else android.graphics.Color.argb(217, 255, 255, 255))
            }
            s.simpleLogo.setPadding(dp(5f), dp(5f), dp(5f), dp(5f))
        }
        s.simplePowerIcon.layoutParams = s.simplePowerIcon.layoutParams.apply { width = dp(56f); height = dp(56f) }
        s.simpleState.setTextSize(sp, 23f)
        s.simpleRate.setTextSize(sp, 14f)
        s.simpleWhere.visibility = View.GONE
        s.simpleRouteCard.visibility = View.VISIBLE
        s.simpleTunnelIcon.visibility = View.VISIBLE
        s.simpleBackupIcon.visibility = View.VISIBLE
        for (title in listOf(s.simpleTunnelTitle, s.simpleBackupTitle)) {
            title.isAllCaps = false
            title.setTextSize(sp, 14f)
        }
        s.simpleTunnelValue.setTextSize(sp, 18f)
        s.simpleBackupValue.setTextSize(sp, 18f)
        s.simpleTunnelChange.setTextSize(sp, 15f)
        s.simpleBackupChange.setTextSize(sp, 15f)
        ContextCompat.getDrawable(this, R.drawable.ic_pencil)?.mutate()?.let { pencil ->
            pencil.setBounds(0, 0, dp(18f), dp(18f))
            pencil.setTint(accent)
            s.simpleTunnelChange.setCompoundDrawablesRelative(pencil, null, null, null)
            s.simpleTunnelChange.compoundDrawablePadding = dp(8f)
        }
        s.simpleModeLine.visibility = View.VISIBLE
        s.simpleModeRow.alpha = 0.85f
        s.simpleModeSwitch.scaleX = 0.9f
        s.simpleModeSwitch.scaleY = 0.9f
        // Свечение фона — за кнопкой, и когда экран чуть прокручен.
        s.simpleOrb.addOnLayoutChangeListener { _, _, _, _, _, _, _, _, _ -> runCatching { placeGlow() } }
        s.root.setOnScrollChangeListener { _, _, _, _, _ -> runCatching { placeGlow() } }

        // Расширенный вид: знак в строке статуса, кольцо на «Главной», значки вкладок и разделов.
        binding.connLogo.visibility = View.VISIBLE
        binding.imageShield.visibility = View.GONE
        binding.advOrb.visibility = View.VISIBLE
        binding.advOrbView.design = designKind
        binding.advOrb.setOnClickListener { onSimpleOrbClick() }
        val route = ContextCompat.getDrawable(this, R.drawable.ic_route)?.mutate()?.apply {
            setBounds(0, 0, dp(24f), dp(24f))
            setTint(accent)
        }
        val chevron = ContextCompat.getDrawable(this, R.drawable.ic_chevron_right)?.mutate()?.apply {
            setBounds(0, 0, dp(20f), dp(20f))
            setTint(accent)
        }
        binding.textEndpointNow.setCompoundDrawablesRelative(route, null, chevron, null)
        binding.textEndpointNow.compoundDrawablePadding = dp(10f)
        binding.textEndpointNow.gravity = android.view.Gravity.CENTER_VERTICAL
        binding.textEndpointNow.setPadding(0, dp(6f), 0, dp(6f))
        runCatching { navIcons() }
        runCatching { settingsIcons(accent) }
    }

    /**
     * «Wily» цветом текста, «Scout» — цветом дизайна, как на макете: оранжевым в «Премиуме», оттенком в
     * «Нежном», переливом двух неоновых цветов в «Стекле».
     */
    private fun brandText(view: android.widget.TextView): CharSequence {
        val name = getString(R.string.simple_brand)
        val i = name.indexOf("Scout")
        if (i <= 0) return name
        val span: Any = if (designKind == Prefs.DESIGN_GLASS) {
            val paint = view.paint
            GradientSpan(paint.measureText(name, 0, i), paint.measureText(name), look.accent, look.partner)
        } else {
            android.text.style.ForegroundColorSpan(look.accent)
        }
        return android.text.SpannableString(name).apply {
            setSpan(span, i, name.length, android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
        }
    }

    /** Перелив двух цветов по буквам (имя в «Стекле»): градиент от [x0] до [x1] по строке. */
    private class GradientSpan(
        private val x0: Float,
        private val x1: Float,
        private val from: Int,
        private val to: Int,
    ) : android.text.style.CharacterStyle(), android.text.style.UpdateAppearance {
        override fun updateDrawState(tp: android.text.TextPaint) {
            tp.shader = android.graphics.LinearGradient(x0, 0f, x1, 0f, from, to, android.graphics.Shader.TileMode.CLAMP)
        }
    }

    /** Значки над подписями вкладок («Премиум»). Цвет значка меняет [showPage]. */
    private fun navIcons() {
        val icons = intArrayOf(
            R.drawable.ic_nav_home, R.drawable.ic_nav_scan, R.drawable.ic_nav_routes,
            R.drawable.ic_nav_bypass, R.drawable.ic_nav_settings, R.drawable.ic_nav_log
        )
        navButtons().forEachIndexed { i, b ->
            b.setIconResource(icons[i])
            b.iconGravity = com.google.android.material.button.MaterialButton.ICON_GRAVITY_TOP
            b.iconSize = dp(22f)
            b.iconPadding = dp(3f)
            b.setPadding(b.paddingLeft, dp(5f), b.paddingRight, dp(3f))
            b.layoutParams = b.layoutParams.apply { height = dp(62f) }
        }
        showPage(selectedTab)
    }

    /** Значки слева от заголовков разделов в «Настройках», «Обходе», «Подборе» и «Маршрутах» — в новом облике. */
    private fun settingsIcons(tint: Int) {
        val heads: List<Pair<LinearLayout?, Int>> = listOf(
            binding.groupConnHead to R.drawable.ic_set_conn,
            binding.groupAutoHead to R.drawable.ic_set_auto,
            binding.groupExportHead to R.drawable.ic_set_export,
            binding.groupBackupHead to R.drawable.ic_set_backup,
            binding.groupUpdatesHead to R.drawable.ic_update,
            binding.groupThemeHead to R.drawable.ic_set_theme,
            binding.groupResetHead to R.drawable.ic_set_reset,
            binding.root.findViewWithTag<LinearLayout>("groupAboutHead") to R.drawable.ic_set_about,
            binding.bypassAvailHead to R.drawable.ic_byp_avail,
            binding.bypassDpiHead to R.drawable.ic_byp_dpi,
            binding.bypassTgHead to R.drawable.ic_byp_tg,
            binding.root.findViewWithTag<LinearLayout>("endpointsAccordionHead") to R.drawable.ic_server,
            binding.checksAccordionHead to R.drawable.ic_byp_avail,
            binding.root.findViewWithTag<LinearLayout>("scanModeHead") to R.drawable.ic_rescan,
            binding.root.findViewWithTag<LinearLayout>("tunnelPanelHead") to R.drawable.ic_route,
            binding.root.findViewWithTag<LinearLayout>("routeAppsHead") to R.drawable.ic_cards,
            binding.root.findViewWithTag<LinearLayout>("sitesAccordionHead") to R.drawable.ic_route,
            binding.listsAccordionHead to R.drawable.ic_nav_routes,
            binding.bypassSecondHead to R.drawable.ic_server,
            binding.root.findViewById<LinearLayout>(R.id.lanShareEntry) to R.drawable.ic_set_lan,
            operaUi.operaHead to R.drawable.ic_server,
        )
        for ((head, icon) in heads) {
            if (head == null) continue
            val image = android.widget.ImageView(this)
            image.setImageResource(icon)
            image.imageTintList = android.content.res.ColorStateList.valueOf(tint)
            image.importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
            val lp = LinearLayout.LayoutParams(dp(22f), dp(22f))
            lp.marginEnd = dp(14f)
            head.addView(image, 0, lp)
        }
    }

    /** Свечение фона — за центром кнопки упрощённого экрана; в расширенном виде — спокойное, сверху. */
    private fun placeGlow() {
        val b = backdrop ?: return
        if (!simpleShown()) {
            b.calm = true
            return
        }
        val orb = binding.simple.simpleOrb
        if (orb.height <= 0) return
        val at = IntArray(2)
        val rootAt = IntArray(2)
        orb.getLocationInWindow(at)
        binding.root.getLocationInWindow(rootAt)
        b.calm = false
        b.glowY = (at[1] - rootAt[1]) + orb.height / 2f
    }

    /**
     * Кольцо на «Главной» расширенного вида («Премиум»): то же состояние, что у кнопки упрощённого
     * экрана, — подбор с заполнением, подключение, вспышка, «нет связи».
     */
    private fun updateAdvOrb() {
        if (!premium || !::binding.isInitialized) return
        val snap = runCatching { TunnelStatusBus.snapshot(this) }.getOrNull()
        val up = tunnel.supported && tunnel.isUp
        val phase = snap?.phase ?: TunnelStatus.PHASE_IDLE
        val held = !up && snap?.wanted == true
        val linkFresh = up && snap != null && snap.linkAt > 0L && snap.linkAt >= snap.startedAt
        val linkBad = linkFresh && snap?.linkWeb == TunnelStatus.LINK_FAIL
        val face = orbFace(snap, up, phase, held, linkBad)
        val wasTicking = lastOrbState == PowerOrbView.STATE_ON || lastOrbState == PowerOrbView.STATE_ERROR
        lastOrbState = face.state
        binding.advOrbView.setState(face.state)
        binding.advOrbView.setProgress(if (engine.running && scanFraction >= 0f) scanFraction else null)
        binding.advPower.imageTintList = android.content.res.ColorStateList.valueOf(powerTint(face.state))
        if (binding.advState.text.toString() != face.title) binding.advState.text = face.title
        if (binding.advTimer.text.toString() != face.sub) binding.advTimer.text = face.sub
        sizeOrbSub(binding.advTimer, face.sub, 16f, 12f)
        val timerVisibility = if (face.sub.isBlank()) View.GONE else View.VISIBLE
        if (binding.advTimer.visibility != timerVisibility) binding.advTimer.visibility = timerVisibility
        // Настройка второго выхода: строки под кнопкой, как при подборе, и «Отмена» на месте.
        if (protonSetupOn) renderProtonSetup()
        // Работает — часы на кольце идут каждую секунду (опрос сервиса реже — раз в 3 с).
        val ticking = face.state == PowerOrbView.STATE_ON || face.state == PowerOrbView.STATE_ERROR
        if (ticking && !wasTicking) startSimpleTick()
    }

    /** Значения в строке — цветом основного текста и жирным, как на макете («вход **188.114.97.6:890**»). */
    private fun emphasized(text: String, vararg values: String): CharSequence {
        val out = android.text.SpannableString(text)
        val color = look.onSurface
        for (v in values) {
            if (v.isBlank()) continue
            val i = text.indexOf(v)
            if (i < 0) continue
            out.setSpan(android.text.style.ForegroundColorSpan(color), i, i + v.length, android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            out.setSpan(android.text.style.StyleSpan(android.graphics.Typeface.BOLD), i, i + v.length, android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
        }
        return out
    }

    /** Карточка маршрута упрощённого экрана («Премиум»): то же, что строка «где мы», в две строки. */
    private fun renderRouteCard(state: Int, net: String, endpoint: String, country: String, second: String?, primaryProton: Boolean) {
        val s = binding.simple
        val line1: CharSequence
        val line2: CharSequence
        when {
            endpoint.isNotBlank() -> {
                line1 = emphasized(getString(R.string.simple_where, net, endpoint), endpoint)
                val parts = arrayListOf<String>()
                val values = arrayListOf<String>()
                if (primaryProton) {
                    val out = second?.takeIf { it.isNotBlank() }
                    parts += out?.let { getString(R.string.where_primary_proton, it) }
                        ?: getString(R.string.where_primary_proton_unknown)
                    out?.let { values += it }
                } else {
                    if (country.isNotBlank()) {
                        parts += getString(R.string.where_exit, country)
                        values += country
                    }
                    if (prefs.secondExitOn) second?.let {
                        parts += if (it.isBlank()) getString(R.string.where_second_plain) else getString(R.string.where_second, it)
                        if (it.isNotBlank()) values += it
                    }
                }
                line2 = if (parts.isEmpty()) getString(R.string.route_exit_pending)
                else emphasized(parts.joinToString(" · "), *values.toTypedArray())
            }
            engine.running -> {
                line1 = getString(R.string.route_line_scan, net)
                line2 = scanProgressText
            }
            state == PowerOrbView.STATE_CONNECTING -> {
                line1 = getString(R.string.route_line_connecting, net)
                line2 = getString(R.string.route_exit_pending)
            }
            else -> {
                line1 = getString(R.string.route_line_off, net)
                val last = prefs.lastEndpoint
                line2 = if (last.isBlank()) "" else emphasized(getString(R.string.route_last_point, last), last)
            }
        }
        if (s.simpleRouteLine1.text.toString() != line1.toString()) s.simpleRouteLine1.text = line1
        if (s.simpleRouteLine2.text.toString() != line2.toString()) s.simpleRouteLine2.text = line2
        s.simpleRouteLine2.visibility = if (line2.isEmpty()) View.GONE else View.VISIBLE
    }

    /** Открыть экран «Маршрут» (с 1.10.49-beta7). */
    private fun showRouteScreen() {
        runCatching {
            routeScreen?.dismiss()
            val screen = RouteScreen(
                this,
                onScan = {
                    showPage(TAB_START)
                    startScan(autoConnect = true, source = "экран «Маршрут»")
                },
                onToggleSecond = {
                    val next = !prefs.secondExitOn
                    binding.switchSecondExit.isChecked = next
                    prefs.secondExitOn = next
                    TunnelDebug.stage(
                        if (next) "второй выход: включён пользователем с экрана маршрутов"
                        else "второй выход: отключён пользователем с экрана маршрутов"
                    )
                    routeScreen?.dismiss()
                    updateSimple()
                    Toast.makeText(
                        this,
                        if (next) "Второй выход включён — настройки применены"
                        else "Второй выход отключён — настройки применены",
                        Toast.LENGTH_SHORT
                    ).show()
                },
                onGroupClick = { pkgs ->
                    routeScreen?.dismiss()
                    showAppsSheet(pkgs)
                }
            )
            routeScreen = screen
            screen.show(routeInfo())
        }.onFailure { t ->
            TunnelDebug.error("экран маршрута: " + SafeMode.describe(t))
            banner(getString(R.string.banner_ui_error, SafeMode.describe(t)), error = true)
        }
    }

    /** «Маршрут» открыт — показать свежее состояние (перерисует, только если оно поменялось). */
    private fun refreshRouteScreen() {
        val screen = routeScreen ?: return
        if (!screen.isShowing) return
        runCatching { screen.update(routeInfo()) }
    }

    /** Всё, что показывает «Маршрут», — теми же правилами, что строка «где мы» и карточка «Туннелирование». */
    private fun routeInfo(): RouteScreen.Info {
        val snap = runCatching { TunnelStatusBus.snapshot(this) }.getOrNull()
        val up = tunnel.supported && tunnel.isUp
        val phase = snap?.phase ?: TunnelStatus.PHASE_IDLE
        val linkFresh = up && snap != null && snap.linkAt > 0L && snap.linkAt >= snap.startedAt
        val linkOk = linkFresh && snap?.linkWeb == TunnelStatus.LINK_OK
        val linkBad = linkFresh && snap?.linkWeb == TunnelStatus.LINK_FAIL
        val waiting = !up && (snap?.wanted == true || phase == TunnelStatus.PHASE_STARTING ||
            phase == TunnelStatus.PHASE_RECONNECTING || phase == TunnelStatus.PHASE_NO_NETWORK)
        val mode = when {
            up -> RouteMapView.MODE_ON
            engine.running || connecting || waiting -> RouteMapView.MODE_CONNECTING
            else -> RouteMapView.MODE_OFF
        }
        val pal = Design.palette(this)
        val stateText: String
        val stateColor: Int
        when {
            engine.running -> { stateText = getString(R.string.simple_state_scanning); stateColor = pal.warn }
            up && linkBad -> { stateText = getString(R.string.simple_state_no_link); stateColor = pal.error }
            up -> { stateText = getString(R.string.simple_state_on); stateColor = ContextCompat.getColor(this, R.color.check_ok) }
            connecting -> { stateText = getString(R.string.simple_state_connecting); stateColor = pal.warn }
            waiting -> { stateText = getString(R.string.simple_state_waiting); stateColor = pal.warn }
            else -> { stateText = getString(R.string.simple_state_off); stateColor = pal.outline }
        }
        val kind = netKindNow()
        val net = when (kind) {
            "" -> "сеть"
            "мобильная" -> "мобильная сеть"
            else -> kind
        }
        val endpoint = if (up) TunnelDebug.endpoint.trim().ifBlank { snap?.endpoint.orEmpty() } else prefs.lastEndpoint
        val exitSummary = snap?.takeIf { linkOk }?.linkExit
        val place = if (linkOk) exitPlace(exitSummary) else ""
        val second = if (up) secondExitCountry(snap) else null
        val peer = snap?.secondPeer.orEmpty()
        val via = getString(
            when {
                prefs.primaryProton -> R.string.route_primary_proton_direct
                prefs.secondViaWarp -> R.string.route_second_note
                else -> R.string.route_second_direct
            }
        )
        val secondDetail = listOf(peer, via).filter { it.isNotBlank() }.joinToString(" · ")
        val groups = if (prefs.primaryProton) emptyList() else routeGroups()
        val mainExitPlace = if (prefs.primaryProton) second.orEmpty() else place
        val mainExitDetail = if (prefs.primaryProton) getString(R.string.route_primary_proton_direct) else exitSummary.orEmpty()
        val labels = HashMap<String, String>()
        groups.forEach { g -> g.pkgs.forEach { labels[it] = labelOfPackage(it) } }
        return RouteScreen.Info(
            secondEnabled = prefs.secondExitOn,
            mode = mode, stateText = stateText, stateColor = stateColor, net = net,
            endpoint = endpoint, entryNote = getString(R.string.route_entry_note), exitPlace = mainExitPlace,
            exitDetail = mainExitDetail, primaryProton = prefs.primaryProton,
            secondConfigured = prefs.secondExitOn && !prefs.primaryProton,
            second = if (prefs.primaryProton) null else second, secondDetail = secondDetail, groups = groups, labels = labels,
        )
    }

    /** Подписи приложений списком: пять первых и «ещё N». */
    private fun appNames(pkgs: List<String>): String {
        val head = pkgs.take(5).joinToString(", ") { labelOfPackage(it) }
        return if (pkgs.size > 5) getString(R.string.route_apps_more, head, pkgs.size - 5) else head
    }

    /** Что идёт к сайтам — как во второй строке карточки «Туннелирование». */
    private fun sitesNote(): String {
        val sitesCount = SiteList.parse(prefs.tunnelSites).total
        val browserSites = runCatching { prefs.browserSitesActive() }.getOrDefault(false)
        return if (browserSites) getString(R.string.simple_tun_sites_browser) else when (prefs.routesMode) {
            2 -> getString(R.string.simple_tun_sites_lists)
            3 -> if (sitesCount > 0) getString(R.string.simple_tun_sites_mine, sitesCount) else getString(R.string.simple_tun_sites_all)
            else -> getString(R.string.simple_tun_sites_all)
        }
    }

    /** Кто каким путём идёт: второй выход, WARP, напрямую — по режиму приложений и выходам в строках. */
    private fun routeGroups(): List<RouteScreen.Group> {
        val byLabel = compareBy<String> { labelOfPackage(it).lowercase() }
        val exits = prefs.appExitsActive()
        val second = exits.filterValues { it == AppExit.SECOND }.keys.sortedWith(byLabel)
        val opera = exits.filterValues { it == AppExit.OPERA }.keys.sortedWith(byLabel)
        val selected = prefs.appsSelected
        val out = ArrayList<RouteScreen.Group>()
        val sites = " · " + sitesNote()
        if (second.isNotEmpty()) {
            out += RouteScreen.Group(RouteScreen.KIND_SECOND, appNames(second), getString(R.string.route_sub_second, ""), second)
        }
        if (opera.isNotEmpty()) {
            out += RouteScreen.Group(RouteScreen.KIND_SECOND, appNames(opera), getString(R.string.route_sub_opera, prefs.operaRegion), opera)
        }
        when (prefs.appsMode) {
            Prefs.APPS_ONLY -> {
                val warp = selected.filter { it !in second && it !in opera }.sortedWith(byLabel)
                if (warp.isNotEmpty()) {
                    out += RouteScreen.Group(RouteScreen.KIND_WARP, appNames(warp), getString(R.string.route_sub_warp, sites), warp)
                }
                out += RouteScreen.Group(RouteScreen.KIND_DIRECT, getString(R.string.route_apps_rest), getString(R.string.route_apps_rest_sub), emptyList())
            }
            Prefs.APPS_EXCEPT -> {
                val except = selected.sortedWith(byLabel)
                val warp = exits.filterValues { it == AppExit.WARP }.keys.filter { it !in selected }.sortedWith(byLabel)
                val title = when {
                    except.isEmpty() && second.isEmpty() -> getString(R.string.route_apps_all)
                    except.isEmpty() -> getString(R.string.route_apps_all_rest)
                    else -> getString(R.string.route_apps_except, appNames(except))
                }
                out += RouteScreen.Group(RouteScreen.KIND_WARP, title, getString(R.string.route_sub_warp, sites), warp)
                if (except.isNotEmpty()) {
                    out += RouteScreen.Group(RouteScreen.KIND_DIRECT, appNames(except), getString(R.string.route_apps_rest_sub), except)
                }
            }
            else -> {
                val warp = exits.filterValues { it == AppExit.WARP }.keys.sortedWith(byLabel)
                val title = getString(if (second.isEmpty()) R.string.route_apps_all else R.string.route_apps_all_rest)
                out += RouteScreen.Group(RouteScreen.KIND_WARP, title, getString(R.string.route_sub_warp, sites), warp)
            }
        }
        return out
    }

    private fun toast(text: String) = Toast.makeText(this, Lang.tr(this, text), Toast.LENGTH_LONG).show()

    private fun askNotificationPermission() {
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            runCatching { requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 10) }
        }
    }

    private companion object {

        /**
         * Раскрытые разделы настроек, переживающие пересоздание ради дизайна/цвета (с 1.10.52.10).
         * Статикой, потому что recreate() убивает экземпляр: старое в [designRestart] кладётся,
         * новое в buildUi забирается. null — обычный вход, начинаем с закрытых разделов.
         */
        @Volatile
        private var designOpenKeep: Set<String>? = null
        /**
         * Журнал подбора и флаг «Остановить» живут дольше экрана: подбор идёт в своём потоке и
         * переживает пересоздание активности (поворот, смена темы, возврат в приложение).
         * Пишут и читают их только с главного потока.
         */
        val scanLog = StringBuilder()
        val scanCancelled = AtomicBoolean(false)

        /** Подбор запущен с «подключить после»: кнопка подключения в это время занята. */
        @Volatile
        var scanAutoConnect = false

        /** Экран, который сейчас на виду: туда идут строки и итог подбора, кто бы его ни запускал. */
        @Volatile
        var shown: MainActivity? = null

        /** Индекс выбранной вкладки переживает поворот экрана. */
        /** Сколько приложений рисуем сразу: остальные — через поиск (иначе экран «залипает»). */

        /**
         * Бекап из выбранного файла — не больше 8 МБ (с 1.10.40; с 1.10.43.1 в копии ещё точки, память и
         * списки — обычно сотни килобайт, файлы в неё берутся не больше чем на 4 МБ).
         */
        const val BACKUP_FILE_LIMIT = 8 * 1024 * 1024
        const val STATE_TAB = "warpscout.tab"

        /** Начальные экраны (с 1.10.44-beta6) переживают поворот: страница, отметки, ожидание туннеля. */
        const val STATE_WELCOME_PAGE = "warpscout.welcome.page"
        const val STATE_WELCOME_CHECKED = "warpscout.welcome.checked"
        const val STATE_WELCOME_MANUAL = "warpscout.welcome.manual"
        const val STATE_SECOND_SETUP = "warpscout.welcome.second"
        const val STATE_PROTON_AUTO_SETUP = "warpscout.proton.auto.until"
        const val STATE_PROTON_AUTO_REQUESTED = "warpscout.proton.auto.requested"
        const val STATE_PROTON_RENEW_WAIT = "warpscout.proton.renew.wait"

        /** Сколько экран автонастройки второго выхода держится, если Proton не ответил (beta4-10.36). */
        private const val SECOND_CONNECT_MAX_MS = 120_000L

        /**
         * На сколько вид кнопки растягивается в каждую сторону, пока идёт настройка второго выхода:
         * 30 dp — примерно на треть меньше прежних 44 (просьба 08.12 «слишком широкая»).
         */
        private const val PROTON_ORB_EXTRA_DP = 15

        /** Сколько «Настроить» второй выход ждёт подключения туннеля: первый подбор — минута-другая. */
        const val SECOND_SETUP_WAIT_MS = 15 * 60_000L
        const val PROTON_AUTO_WAIT_MS = 15 * 60_000L
        const val PROTON_AUTO_RETRY_MS = 24 * 60 * 60_000L

        /** Пауза между переездом ползунка «Расширенный режим» и сменой вида. */
        const val MODE_SWITCH_DELAY_MS = 280L

        /** Вкладки в порядке нижней панели (с 1.10.49-beta5 их шесть, см. setupNav). */
        const val TAB_START = 0
        const val TAB_SCAN = 1
        const val TAB_ROUTES = 2
        const val TAB_BYPASS = 3
        const val TAB_CONFIG = 4
        const val TAB_LOG = 5

        /** Разделы «Настроек» (ключи в Prefs.settingsOpen — не переименовывать). */
        const val GROUP_CONN = "conn"
        const val GROUP_EXPORT = "export"
        const val GROUP_BACKUP = "backup"
        const val GROUP_UPDATES = "updates"
        const val GROUP_THEME = "theme"
        const val GROUP_RESET = "reset"
        const val GROUP_ABOUT = "about"

        /** Список приложений в «Маршрутах» (с 1.10.49-beta6) — тот же Prefs.settingsOpen, не переименовывать. */
        const val GROUP_APPS_LIST = "apps_list"

        /** Раздел «Что идёт через туннель» на вкладке «Туннели» (с 1.10.51-beta4-10.19). */
        const val GROUP_TUNNEL_PANEL = "tunnel_panel"

        /** Разделы «Обхода» (с 1.10.49-beta8) — тот же Prefs.settingsOpen, не переименовывать. */
        const val GROUP_BYPASS_AVAIL = "bypass_avail"
        const val GROUP_BYPASS_DPI = "bypass_dpi"
        const val GROUP_BYPASS_TG = "bypass_tg"
        const val GROUP_BYPASS_AUTO = "auto"
        const val GROUP_ROUTES_SECOND_EXIT = "routes_second_exit"
        const val GROUP_ROUTES_OPERA = "routes_opera_exit"

        /** Что настраивается на вкладке «Туннелирование» и в шторке (с 1.10.31). */
        const val KIND_APPS = 0
        const val KIND_SITES = 1
        const val KIND_LISTS = 2

        /** Сколько держится панель «успех». */
        const val BANNER_MS = 8000L

        /** Что сказать после сброса по умолчанию — экрану, созданному заново (с 1.10.32). */
        @Volatile
        var afterResetNote: String? = null

        /** Страница загрузок аккаунта Proton: там «WireGuard configuration» (с 1.10.39). */
        const val PROTON_DOWNLOADS_URL = "https://account.protonvpn.com/downloads"

        /** Виды итога под кнопкой второго выхода: цвет точки (с 1.10.32). */
        const val RES_OK = 0
        const val RES_FAIL = 1
        const val RES_WARN = 2
        const val RES_INFO = 3
    }
}
