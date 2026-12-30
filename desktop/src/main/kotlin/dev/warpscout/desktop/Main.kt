package dev.warpscout.desktop

import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.graphics.painter.BitmapPainter
import androidx.compose.ui.graphics.toComposeImageBitmap
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.isCtrlPressed
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.type
import androidx.compose.ui.unit.DpSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Window
import androidx.compose.ui.window.WindowPosition
import androidx.compose.ui.window.application
import androidx.compose.ui.window.rememberWindowState
import kotlinx.coroutines.delay
import dev.warpscout.desktop.engine.DesktopController
import dev.warpscout.desktop.engine.CrashLog
import dev.warpscout.desktop.engine.SafeMode
import dev.warpscout.desktop.storage.DesktopPaths
import dev.warpscout.desktop.storage.DesktopStore
import dev.warpscout.desktop.tray.DesktopTray
import dev.warpscout.desktop.tunnel.ProcessCommandRunner
import dev.warpscout.desktop.tunnel.WindowsAutostart
import dev.warpscout.desktop.ui.DesktopApp
import kotlinx.coroutines.flow.collectLatest
import java.awt.Dimension
import java.awt.Frame
import java.awt.Toolkit
import java.io.File
import java.io.RandomAccessFile
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.channels.FileLock
import javax.imageio.ImageIO
import javax.swing.SwingUtilities

/**
 * Точка входа WilyScout Desktop (Windows / Linux).
 *
 * • Гарантирует один запущенный экземпляр: повторный запуск открывает уже работающее окно из трея
 *   (а привилегированный экземпляр автоматически перехватывает управление у непривилегированного).
 * • Поддерживает аргументы `--minimized`, `--autoconnect`, `--elevated-marker=<path>`.
 * • Подключает системный трей и корректно останавливает туннель при выходе.
 */
fun main(args: Array<String>) {
    // JNA распаковывает собственную нативную библиотеку в каталог на запись. По умолчанию это
    // `java.io.tmpdir` — при работающем от администратора процессе каталог во временных файлах
    // с чужими правами это готовый путь для подмены DLL. С 1.10.77 распаковываем строго в
    // каталог данных приложения; биндинги (wininet/advapi32/kernel32) — только из System32.
    runCatching {
        val nativeCache = File(
            System.getenv("APPDATA")?.takeIf { it.isNotBlank() } ?: System.getProperty("user.home"),
            "WilyScout/native"
        )
        nativeCache.mkdirs()
        System.setProperty("jna.tmpdir", nativeCache.absolutePath)
        System.setProperty("jna.boot.library.path", nativeCache.absolutePath)
    }
    if (WindowsAutostart.isWindows()) {
        // «C:\Windows\System32» первым: подмена wininet.dll/advapi32.dll рядом с exe не сработает.
        val system32 = File(System.getenv("SystemRoot") ?: "C:\\Windows", "System32")
        System.setProperty(
            "jna.library.path",
            listOf(system32.absolutePath, System.getenv("PATH").orEmpty()).joinToString(File.pathSeparator)
        )
    }

    // Отключаем кэширование DNS в JVM (по умолчанию 30 с), чтобы проверки сайтов и выходного IP
    // сразу после поднятия/переключения туннеля не получали устаревший/подменённый DNS провайдера.
    runCatching {
        java.security.Security.setProperty("networkaddress.cache.ttl", "0")
        java.security.Security.setProperty("networkaddress.cache.negative.ttl", "0")
    }

    val startMinimized = args.any { it.equals("--minimized", ignoreCase = true) }
    val autoConnect = args.any { it.equals("--autoconnect", ignoreCase = true) }
    val noAutoElevate = args.any { it.equals("--no-elevate", ignoreCase = true) }
    val elevatedMarkerPath = args.firstOrNull { it.startsWith("--elevated-marker=") }
        ?.substringAfter("--elevated-marker=")
        ?.takeIf { it.isNotBlank() }

    val isLinux = WindowsAutostart.isLinux()

    // Резервный автозапрос UAC на Windows при запуске без встроенного манифеста.
    if (!noAutoElevate && WindowsAutostart.isWindows()) {
        val elevated = runCatching { ProcessCommandRunner().isElevated() }.getOrDefault(true)
        if (!elevated) {
            val forwardArgs = args.toList() + "--no-elevate"
            if (WindowsAutostart.relaunchElevated(forwardArgs)) {
                kotlin.system.exitProcess(0)
            }
        }
    }

    // При перезапуске от администратора на Linux сначала убеждаемся, что GUI/X11 реально доступен,
    // и только потом пишем HANDOFF в маркер — иначе старый процесс останется жив и покажет ошибку.
    if (elevatedMarkerPath != null) {
        try {
            Toolkit.getDefaultToolkit()
        } catch (t: Throwable) {
            System.err.println("WilyScout GUI init failed: ${t.javaClass.simpleName}: ${t.message}")
            kotlin.system.exitProcess(2)
        }
        runCatching {
            val mf = File(elevatedMarkerPath)
            mf.writeText("HANDOFF\n", Charsets.UTF_8)
        }
    }

    val paths = DesktopPaths.resolveDefault()
    val singleInstance = SingleInstanceGuard(paths.lockFile)
    val currentElevated = runCatching { ProcessCommandRunner().isElevated() }.getOrDefault(false)

    val acquired = if (elevatedMarkerPath != null) {
        singleInstance.tryAcquireWithWait(timeoutMs = 6_000L)
    } else if (singleInstance.tryAcquire()) {
        true
    } else if (currentElevated) {
        // Пользователь запустил привилегированный экземпляр поверх старого (возможно без прав) —
        // просим старый экземпляр уступить управление и ждём освобождения замка.
        val yielded = singleInstance.requestTakeover()
        if (yielded) singleInstance.tryAcquireWithWait(timeoutMs = 4_000L) else false
    } else {
        false
    }

    if (elevatedMarkerPath != null) {
        runCatching { File(elevatedMarkerPath).delete() }
    }

    if (!acquired) {
        // Второй экземпляр: просим первый показать окно и выходим.
        singleInstance.notifyExistingInstance()
        return
    }

    // 1.10.78: перехват падений ставим ДО создания окна. Раньше падение при построении интерфейса
    // давало «приложение не запускается и в журнале пусто» — теперь причина остаётся в crashes.txt и
    // показывается окном при следующем запуске.
    CrashLog.install(paths.root)
    CrashLog.lastCrashHeadline()?.let { headline ->
        println("WilyScout: предыдущее падение — $headline")
    }

    val store = DesktopStore(paths)
    var trayRef: DesktopTray? = null
    lateinit var controller: DesktopController
    controller = DesktopController(
        store = store,
        autoConnectRequested = autoConnect,
        noAutoElevate = noAutoElevate,
        onTrayNotify = { title, message -> trayRef?.notify(title, message) },
        onRelaunchElevated = { extraArgs ->
            if (isLinux) {
                val marker = File(paths.root, "elevate-handoff-${ProcessHandle.current().pid()}.tmp")
                val outcome = WindowsAutostart.relaunchElevatedLinuxWithHandoff(extraArgs, marker)
                if (outcome.handoffReady) {
                    // Новый привилегированный экземпляр уже открыл X11 и ждёт замок —
                    // немедленно освобождаем lock, убираем трей и тихо выходим.
                    runCatching { singleInstance.release() }
                    runCatching { trayRef?.remove() }
                    runCatching { controller.shutdown(disconnectTunnel = false) }
                    kotlin.system.exitProcess(0)
                } else {
                    runCatching { marker.delete() }
                    outcome.errorMessage ?: "Не удалось перезапустить WilyScout с правами администратора."
                }
            } else {
                singleInstance.release()
                val launched = WindowsAutostart.relaunchElevated(extraArgs)
                if (launched) {
                    runCatching { trayRef?.remove() }
                    runCatching { controller.shutdown(disconnectTunnel = false) }
                    kotlin.system.exitProcess(0)
                } else {
                    // Пользователь отменил UAC — возвращаем замок экземпляра обратно.
                    singleInstance.tryAcquire()
                    "Запрос прав администратора отменён или недоступен. Запустите WilyScout.exe правой кнопкой → «От имени администратора»."
                }
            }
        },
        onExitForUpdate = {
            runCatching { trayRef?.remove() }
            runCatching { controller.shutdown(disconnectTunnel = true) }
            runCatching { singleInstance.release() }
            kotlin.system.exitProcess(0)
        }
    )

    Runtime.getRuntime().addShutdownHook(Thread {
        runCatching { trayRef?.remove() }
        runCatching { controller.shutdown() }
        runCatching { singleInstance.release() }
    })

    // 1.10.78: если вчерашнее падение случилось при построении интерфейса, сначала показываем отчёт —
    // иначе человек снова получит «не запускается» без причины. Кнопка «Продолжить» ведёт дальше.
    val previousCrash = runCatching { CrashLog.lastCrash() }.getOrNull()
    if (previousCrash != null) {
        SafeMode.show(
            report = "Прошлый запуск завершился ошибкой.\n\n$previousCrash\n\n" +
                "Если это повторяется, пришлите этот текст: по нему видно, на каком этапе всё ломается.",
            title = "WilyScout — прошлый запуск завершился ошибкой",
            onContinue = {
                CrashLog.clear()
                CrashLog.stage("после отчёта о прошлом падении")
            }
        )
    }
    CrashLog.stage("запуск интерфейса")

    try {
    application {
        var windowVisible by remember { mutableStateOf(!startMinimized) }
        var awtFrame by remember { mutableStateOf<Frame?>(null) }
        val initSettings = remember { controller.state.value.settings }
        val windowState = rememberWindowState(
            size = DpSize(
                initSettings.windowWidthDp.coerceIn(460, 1920).dp,
                initSettings.windowHeightDp.coerceIn(620, 1400).dp
            ),
            position = WindowPosition(Alignment.Center)
        )

        // Запоминаем размер окна с небольшим дебаунсом при перетаскивании краёв.
        LaunchedEffect(windowState.size) {
            delay(650L)
            val w = windowState.size.width.value.toInt()
            val h = windowState.size.height.value.toInt()
            if (w >= 460 && h >= 600) {
                controller.saveWindowSize(w, h)
            }
        }

        val exitAll = remember {
            {
                SwingUtilities.invokeLater {
                    runCatching { trayRef?.remove() }
                    runCatching { controller.shutdown() }
                    runCatching { singleInstance.release() }
                    exitApplication()
                }
            }
        }

        val showMainWindow = remember {
            {
                SwingUtilities.invokeLater {
                    windowState.isMinimized = false
                    windowVisible = true
                    awtFrame?.let { frame ->
                        if ((frame.extendedState and Frame.ICONIFIED) != 0) {
                            frame.extendedState = frame.extendedState and Frame.ICONIFIED.inv()
                        }
                        frame.isVisible = true
                        frame.toFront()
                        frame.requestFocus()
                        if (isLinux) {
                            // Обходим focus-stealing prevention в Cinnamon / Mutter, чтобы окно вышло поверх всех.
                            runCatching {
                                frame.isAlwaysOnTop = true
                                frame.isAlwaysOnTop = false
                            }
                        }
                    }
                }
            }
        }

        val hideToTray = remember {
            {
                SwingUtilities.invokeLater {
                    windowState.isMinimized = false
                    windowVisible = false
                }
            }
        }

        val toggleMainWindow = remember {
            {
                SwingUtilities.invokeLater {
                    val iconified = ((awtFrame?.extendedState ?: 0) and Frame.ICONIFIED) != 0
                    val currentlyShown = windowVisible && !windowState.isMinimized && !iconified
                    if (currentlyShown) hideToTray() else showMainWindow()
                }
            }
        }

        val trayAvailable = remember {
            val tray = DesktopTray(
                controller = controller,
                onToggleWindow = toggleMainWindow,
                onShowWindow = showMainWindow,
                onExit = exitAll
            )
            val ok = tray.install()
            if (ok) trayRef = tray
            ok
        }

        // Если запущен второй экземпляр — поднимаем окно; если привилегированный просит takeover — уступаем.
        LaunchedEffect(Unit) {
            singleInstance.startWakeListener(
                isCurrentElevated = currentElevated,
                onWake = showMainWindow,
                onTakeoverYield = {
                    runCatching { singleInstance.release() }
                    runCatching { trayRef?.remove() }
                    runCatching { controller.shutdown(disconnectTunnel = false) }
                    kotlin.system.exitProcess(0)
                }
            )
        }

        // Синхронизируем меню и цвет иконки трея с состоянием приложения.
        LaunchedEffect(controller) {
            controller.state.collectLatest { st ->
                trayRef?.update(st)
            }
        }

        val windowIcon = remember {
            runCatching {
                SingleInstanceGuard::class.java.getResourceAsStream("/icons/warpscout-icon.png")
                    ?.use { ImageIO.read(it)?.toComposeImageBitmap() }
                    ?.let { BitmapPainter(it) }
            }.getOrNull()
        }

        // Окно спрятано в трей или свёрнуто — анимации в нём не нужны: 0 % CPU в фоне.
        val windowOnScreen by produceState(true, windowVisible, awtFrame, windowState.isMinimized) {
            val frame = awtFrame
            if (frame == null) {
                value = windowVisible
                return@produceState
            }
            var iconified = (frame.extendedState and Frame.ICONIFIED) != 0
            val listener = object : java.awt.event.WindowAdapter() {
                override fun windowIconified(e: java.awt.event.WindowEvent) { iconified = true; value = false }
                override fun windowDeiconified(e: java.awt.event.WindowEvent) { iconified = false; value = windowVisible }
                override fun windowClosing(e: java.awt.event.WindowEvent) { iconified = true; value = false }
            }
            frame.addWindowListener(listener)
            value = windowVisible && !iconified && !windowState.isMinimized
            try {
                while (true) {
                    delay(400L)
                    val now = windowVisible && frame.isVisible && !iconified &&
                        (frame.extendedState and Frame.ICONIFIED) == 0 &&
                        !windowState.isMinimized
                    if (value != now) value = now
                }
            } finally {
                frame.removeWindowListener(listener)
            }
        }

        // Используем visible = windowVisible вместо условного удаления композиции Window:
        // на Linux (X11/Cinnamon/Mutter) это исключает повторное сворачивание и потерю состояния окна.
        Window(
            visible = windowVisible,
            onCloseRequest = {
                val minimizeToTray = controller.state.value.settings.minimizeToTrayOnClose && trayAvailable
                if (minimizeToTray) {
                    hideToTray()
                } else {
                    exitAll()
                }
            },
            state = windowState,
            title = "WilyScout",
            icon = windowIcon,
            resizable = true,
            onKeyEvent = { ev ->
                if (ev.type == KeyEventType.KeyDown && ev.isCtrlPressed) {
                    when (ev.key) {
                        Key.Equals, Key.NumPadAdd -> {
                            controller.adjustUiScale(+0.05f)
                            true
                        }
                        Key.Minus, Key.NumPadSubtract -> {
                            controller.adjustUiScale(-0.05f)
                            true
                        }
                        Key.Zero, Key.NumPad0 -> {
                            controller.setUiScale(1.0f)
                            true
                        }
                        else -> false
                    }
                } else {
                    false
                }
            }
        ) {
            LaunchedEffect(window) {
                awtFrame = window
                window.minimumSize = Dimension(460, 620)
            }
            LaunchedEffect(windowVisible) {
                if (windowVisible) {
                    windowState.isMinimized = false
                    if ((window.extendedState and Frame.ICONIFIED) != 0) {
                        window.extendedState = window.extendedState and Frame.ICONIFIED.inv()
                    }
                    window.toFront()
                    window.requestFocus()
                }
            }
            DesktopApp(
                controller = controller,
                trayAvailable = trayAvailable,
                onMinimizeToTray = hideToTray,
                windowVisible = windowOnScreen
            )
        }
    }
    } catch (t: Throwable) {
        // Интерфейс не построился. В журнал — коротко, на экран — причина целиком: без этого окно
        // просто исчезает, и «приложение не запускается» никак не проверить.
        val stage = CrashLog.lastOfThisRunStage.ifBlank { "построение интерфейса" }
        runCatching { controller.appendExternal("Падение при запуске ($stage): ${CrashLog.describe(t)}") }
        SafeMode.show(CrashLog.report(t, stage))
    }
}

/** Межпроцессный замок + локальный loopback-сигнал «покажи окно» / «уступи привилегированному». */
private class SingleInstanceGuard(private val lockFile: File) {
    private var channelLock: FileLock? = null
    private var raf: RandomAccessFile? = null
    private var server: ServerSocket? = null
    private val portFile: File get() = File(lockFile.parentFile, "instance.port")

    fun tryAcquire(): Boolean = runCatching {
        lockFile.parentFile?.mkdirs()
        val f = RandomAccessFile(lockFile, "rw")
        runCatching {
            lockFile.setReadable(true, false)
            lockFile.setWritable(true, false)
        }
        val lock = f.channel.tryLock() ?: run {
            f.close()
            return false
        }
        raf = f
        channelLock = lock
        true
    }.getOrDefault(false)

    fun tryAcquireWithWait(timeoutMs: Long): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (true) {
            if (tryAcquire()) return true
            if (System.currentTimeMillis() >= deadline) return false
            try {
                Thread.sleep(100)
            } catch (_: InterruptedException) {
                return false
            }
        }
    }

    fun startWakeListener(
        isCurrentElevated: Boolean,
        onWake: () -> Unit,
        onTakeoverYield: () -> Unit
    ) {
        val srv = runCatching { ServerSocket(0, 4, InetAddress.getLoopbackAddress()) }.getOrNull() ?: return
        server = srv
        runCatching {
            portFile.writeText(srv.localPort.toString())
            portFile.setReadable(true, false)
            portFile.setWritable(true, false)
        }
        Thread {
            while (!srv.isClosed) {
                runCatching {
                    srv.accept().use { sock ->
                        sock.soTimeout = 1000
                        val cmd = runCatching {
                            sock.getInputStream().bufferedReader(Charsets.UTF_8).readLine().orEmpty().trim()
                        }.getOrDefault("")
                        if (cmd == "TAKEOVER" && !isCurrentElevated) {
                            runCatching {
                                sock.getOutputStream().write("YIELDING\n".toByteArray(Charsets.UTF_8))
                                sock.getOutputStream().flush()
                            }
                            onTakeoverYield()
                        } else {
                            runCatching {
                                sock.getOutputStream().write("WOKEN\n".toByteArray(Charsets.UTF_8))
                                sock.getOutputStream().flush()
                            }
                            onWake()
                        }
                    }
                }
            }
        }.apply {
            name = "warpscout-wake"
            isDaemon = true
            start()
        }
    }

    fun requestTakeover(): Boolean {
        val port = runCatching { portFile.readText().trim().toInt() }.getOrNull() ?: return false
        return runCatching {
            Socket(InetAddress.getLoopbackAddress(), port).use { sock ->
                sock.soTimeout = 1500
                sock.getOutputStream().write("TAKEOVER\n".toByteArray(Charsets.UTF_8))
                sock.getOutputStream().flush()
                val resp = sock.getInputStream().bufferedReader(Charsets.UTF_8).readLine().orEmpty().trim()
                resp == "YIELDING"
            }
        }.getOrDefault(false)
    }

    fun notifyExistingInstance() {
        val port = runCatching { portFile.readText().trim().toInt() }.getOrNull() ?: return
        runCatching {
            Socket(InetAddress.getLoopbackAddress(), port).use { sock ->
                sock.soTimeout = 1000
                sock.getOutputStream().write("WAKE\n".toByteArray(Charsets.UTF_8))
                sock.getOutputStream().flush()
            }
        }
    }

    fun release() {
        runCatching { server?.close() }
        runCatching { channelLock?.release() }
        runCatching { raf?.close() }
        runCatching { portFile.delete() }
    }
}
