package dev.warpscout.desktop.tunnel

import com.sun.jna.Native
import com.sun.jna.Pointer
import com.sun.jna.ptr.IntByReference
import com.sun.jna.ptr.PointerByReference
import com.sun.jna.win32.StdCallLibrary
import java.io.File
import java.util.concurrent.TimeUnit

private interface Advapi32Elevation : StdCallLibrary {
    fun OpenProcessToken(
        processHandle: Pointer?,
        desiredAccess: Int,
        tokenHandle: PointerByReference
    ): Boolean

    fun GetTokenInformation(
        tokenHandle: Pointer?,
        tokenInformationClass: Int,
        tokenInformation: Pointer?,
        tokenInformationLength: Int,
        returnLength: IntByReference
    ): Boolean

    companion object {
        const val TOKEN_QUERY = 0x0008
        const val TOKEN_ELEVATION = 20
        val INSTANCE: Advapi32Elevation by lazy {
            Native.load("advapi32", Advapi32Elevation::class.java)
        }
    }
}

private interface Kernel32Elevation : StdCallLibrary {
    fun GetCurrentProcess(): Pointer?
    fun CloseHandle(handle: Pointer?): Boolean

    companion object {
        val INSTANCE: Kernel32Elevation by lazy {
            Native.load("kernel32", Kernel32Elevation::class.java)
        }
    }
}

data class CommandResult(
    val exitCode: Int,
    val stdout: String,
    val stderr: String,
    val timedOut: Boolean = false
) {
    val ok: Boolean get() = exitCode == 0 && !timedOut
    val combined: String get() = listOf(stdout, stderr).filter { it.isNotBlank() }.joinToString("\n").trim()
}

/** Абстракция запуска системных команд — нужна для модульного тестирования без Windows. */
interface CommandRunner {
    fun run(command: List<String>, timeoutMs: Long = 15_000L): CommandResult
    fun isElevated(): Boolean
    fun runElevated(executable: String, args: List<String>, timeoutMs: Long = 20_000L): CommandResult
}

class ProcessCommandRunner : CommandRunner {

    override fun run(command: List<String>, timeoutMs: Long): CommandResult {
        if (command.isEmpty()) return CommandResult(-1, "", "пустая команда")
        return try {
            val pb = ProcessBuilder(command)
            pb.redirectErrorStream(false)
            val proc = pb.start()
            val outFuture = StringBuilder()
            val errFuture = StringBuilder()
            val tOut = Thread {
                runCatching { proc.inputStream.bufferedReader(Charsets.UTF_8).use { outFuture.append(it.readText()) } }
            }.apply { isDaemon = true; start() }
            val tErr = Thread {
                runCatching { proc.errorStream.bufferedReader(Charsets.UTF_8).use { errFuture.append(it.readText()) } }
            }.apply { isDaemon = true; start() }

            val finished = proc.waitFor(timeoutMs, TimeUnit.MILLISECONDS)
            if (!finished) {
                proc.destroyForcibly()
                return CommandResult(-1, outFuture.toString(), "таймаут выполнения команды (${timeoutMs} мс)", timedOut = true)
            }
            tOut.join(1000)
            tErr.join(1000)
            CommandResult(proc.exitValue(), outFuture.toString().trim(), errFuture.toString().trim())
        } catch (e: Exception) {
            CommandResult(-1, "", "${e.javaClass.simpleName}: ${e.message}")
        }
    }

    override fun isElevated(): Boolean {
        val os = System.getProperty("os.name").orEmpty().lowercase()
        if ("win" !in os) {
            if (System.getProperty("user.name") == "root") return true
            if ("linux" in os) {
                val uid = run(listOf("id", "-u"), timeoutMs = 2000L)
                if (uid.ok && uid.stdout.trim() == "0") return true
                // Поддержка запуска без root с выданным CAP_NET_ADMIN (setcap cap_net_admin+ep).
                val hasNetAdmin = runCatching {
                    val capHex = File("/proc/self/status").readLines()
                        .firstOrNull { it.startsWith("CapEff:") }
                        ?.substringAfter(':')
                        ?.trim()
                        ?: return@runCatching false
                    val mask = capHex.toLongOrNull(16) ?: return@runCatching false
                    (mask and (1L shl 12)) != 0L
                }.getOrDefault(false)
                if (hasNetAdmin) return true
            }
            return false
        }
        // 1. Основная, мгновенная и 100% точная проверка через Win32 API:
        // OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY) + GetTokenInformation(TokenElevation).
        // В отличие от `net session`, не зависит от службы LanmanServer (Server) и локали Windows.
        isWindowsProcessElevatedViaWin32()?.let { return it }

        // 2. Резервный путь (если JNA недоступен): `fltmc` не требует службы Server, затем `net session`.
        if (run(listOf("cmd.exe", "/c", "fltmc >nul 2>&1"), timeoutMs = 4000L).ok) return true
        return run(listOf("cmd.exe", "/c", "net session >nul 2>&1"), timeoutMs = 4000L).ok
    }

    private fun isWindowsProcessElevatedViaWin32(): Boolean? = runCatching {
        val proc = Kernel32Elevation.INSTANCE.GetCurrentProcess() ?: return@runCatching null
        val hTokenRef = com.sun.jna.ptr.PointerByReference()
        if (!Advapi32Elevation.INSTANCE.OpenProcessToken(proc, Advapi32Elevation.TOKEN_QUERY, hTokenRef)) {
            return@runCatching null
        }
        val hToken = hTokenRef.value ?: return@runCatching null
        try {
            val buf = com.sun.jna.Memory(4L)
            buf.clear()
            val returnLen = com.sun.jna.ptr.IntByReference()
            val ok = Advapi32Elevation.INSTANCE.GetTokenInformation(
                hToken,
                Advapi32Elevation.TOKEN_ELEVATION,
                buf,
                4,
                returnLen
            )
            if (!ok) return@runCatching null
            buf.getInt(0L) != 0
        } finally {
            Kernel32Elevation.INSTANCE.CloseHandle(hToken)
        }
    }.getOrNull()

    override fun runElevated(executable: String, args: List<String>, timeoutMs: Long): CommandResult {
        if (isElevated()) {
            return run(listOf(executable) + args, timeoutMs)
        }
        val os = System.getProperty("os.name").orEmpty().lowercase()
        if ("win" !in os) {
            return CommandResult(-1, "", "требуются права администратора (root)")
        }
        // Безопасное экранирование аргументов для PowerShell Start-Process -Verb RunAs.
        val escapedExe = executable.replace("'", "''")
        val argListPs = if (args.isEmpty()) "@()" else {
            args.joinToString(", ", "@(", ")") { a -> "'${a.replace("'", "''")}'" }
        }
        val script = "\$p = Start-Process -FilePath '$escapedExe' -ArgumentList $argListPs -Verb RunAs -WindowStyle Hidden -Wait -PassThru; exit \$p.ExitCode"
        return run(
            listOf("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script),
            timeoutMs = timeoutMs
        )
    }
}

/** Управление автозапуском приложения в реестре Windows (HKCU — прав администратора не требует). */
object WindowsAutostart {
    private const val REG_KEY = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
    private const val VALUE_NAME = "WilyScout"
    private const val LEGACY_VALUE_NAME = "WarpScout"

    fun isWindows(): Boolean = "win" in System.getProperty("os.name").orEmpty().lowercase()
    fun isLinux(): Boolean = "linux" in System.getProperty("os.name").orEmpty().lowercase()

    fun setEnabled(enabled: Boolean, runner: CommandRunner = ProcessCommandRunner()): CommandResult {
        if (isLinux()) return setLinuxAutostart(enabled)
        if (!isWindows()) return CommandResult(0, "не Windows", "")
        return if (enabled) {
            val launchCmd = resolveLaunchCommand()
                ?: return CommandResult(-1, "", "не удалось определить путь к WilyScout.exe")
            // Удаляем старую запись WarpScout, чтобы не было двойного автозапуска после переименования.
            runner.run(listOf("reg.exe", "delete", REG_KEY, "/v", LEGACY_VALUE_NAME, "/f"), timeoutMs = 4000L)
            runner.run(
                listOf("reg.exe", "add", REG_KEY, "/v", VALUE_NAME, "/t", "REG_SZ", "/d", "\"$launchCmd\" --minimized", "/f"),
                timeoutMs = 5000L
            )
        } else {
            runner.run(listOf("reg.exe", "delete", REG_KEY, "/v", LEGACY_VALUE_NAME, "/f"), timeoutMs = 4000L)
            val res = runner.run(
                listOf("reg.exe", "delete", REG_KEY, "/v", VALUE_NAME, "/f"),
                timeoutMs = 5000L
            )
            // Если записи уже нет — это не ошибка.
            if (res.ok || "unable to find" in res.combined.lowercase() || "не удается найти" in res.combined.lowercase()) {
                CommandResult(0, "автозапуск отключён", "")
            } else res
        }
    }

    fun isEnabled(runner: CommandRunner = ProcessCommandRunner()): Boolean {
        if (isLinux()) return linuxAutostartFile().isFile
        if (!isWindows()) return false
        return runner.run(listOf("reg.exe", "query", REG_KEY, "/v", VALUE_NAME), timeoutMs = 4000L).ok ||
            runner.run(listOf("reg.exe", "query", REG_KEY, "/v", LEGACY_VALUE_NAME), timeoutMs = 4000L).ok
    }

    private fun linuxAutostartFile(): File {
        val home = System.getenv("WILY_USER_HOME")?.takeIf { it.isNotBlank() }
            ?: System.getProperty("user.home").orEmpty()
        return File(home, ".config/autostart/wilyscout.desktop")
    }

    private fun setLinuxAutostart(enabled: Boolean): CommandResult {
        val f = linuxAutostartFile()
        return runCatching {
            if (!enabled) {
                if (f.exists()) f.delete()
                CommandResult(0, "автозапуск Linux отключён", "")
            } else {
                val exe = resolveLaunchCommand()
                    ?: return CommandResult(-1, "", "не удалось определить путь к WilyScout")
                f.parentFile?.mkdirs()
                f.writeText(
                    """
                    [Desktop Entry]
                    Type=Application
                    Name=WilyScout
                    Comment=WilyScout Desktop — WARP, AmneziaWG & ByeDPI
                    Exec="$exe" --minimized
                    Terminal=false
                    X-GNOME-Autostart-enabled=true
                    """.trimIndent() + "\n",
                    Charsets.UTF_8
                )
                CommandResult(0, "автозапуск Linux включён (${f.absolutePath})", "")
            }
        }.getOrElse { e ->
            CommandResult(-1, "", "Ошибка автозапуска Linux: ${e.message}")
        }
    }

    internal fun resolveLaunchCommand(): String? {
        val jpackageApp = System.getProperty("jpackage.app-path")?.takeIf { it.isNotBlank() }
        if (jpackageApp != null && File(jpackageApp).exists()) return jpackageApp
        val cmd = ProcessHandle.current().info().command().orElse(null)
        if (cmd != null && (cmd.lowercase().endsWith("wilyscout.exe") || cmd.lowercase().endsWith("warpscout.exe") || cmd.lowercase().endsWith("/wilyscout")) && File(cmd).exists()) return cmd
        if (isLinux()) {
            // Если процесс запущен через встроенный runtime (lib/runtime/bin/java), находим соседний bin/WilyScout.
            val javaHome = System.getProperty("java.home")?.let { File(it) }
            val siblingApp = javaHome?.parentFile?.parentFile?.let { File(it, "bin/WilyScout") }
            if (siblingApp != null && siblingApp.isFile && siblingApp.canExecute()) {
                return siblingApp.absolutePath
            }
            val debApp = File("/opt/wilyscout/bin/WilyScout")
            if (debApp.isFile && debApp.canExecute()) return debApp.absolutePath
        }
        val cwd = System.getProperty("user.dir") ?: "."
        for (exeName in listOf("WilyScout.exe", "WarpScout.exe", "bin/WilyScout", "WilyScout")) {
            val localExe = File(cwd, exeName)
            if (localExe.exists()) return localExe.absolutePath
        }
        return cmd
    }

    /**
     * Перезапускает текущее приложение с повышенными правами (UAC на Windows, `pkexec` на Linux).
     * Возвращает `true`, если запуск нового процесса запрошен успешно.
     */
    fun relaunchElevated(extraArgs: List<String> = listOf("--autoconnect")): Boolean {
        if (isLinux()) return relaunchElevatedLinux(extraArgs)
        if (!isWindows()) return false
        val exe = resolveLaunchCommand() ?: return false
        if (!exe.lowercase().endsWith(".exe")) return false
        val escapedExe = exe.replace("'", "''")
        val argListPs = if (extraArgs.isEmpty()) "@()" else {
            extraArgs.joinToString(", ", "@(", ")") { a -> "'${a.replace("'", "''")}'" }
        }
        val script = "Start-Process -FilePath '$escapedExe' -ArgumentList $argListPs -Verb RunAs"
        return runCatching {
            val proc = ProcessBuilder(
                "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script
            ).start()
            proc.waitFor(10, TimeUnit.SECONDS) && proc.exitValue() == 0
        }.getOrDefault(false)
    }

    internal fun resolveLinuxXAuthority(
        env: Map<String, String> = System.getenv(),
        userHome: String? = null,
        fileExists: (String) -> Boolean = { File(it).isFile }
    ): String? {
        val fromEnv = env["XAUTHORITY"]?.takeIf { it.isNotBlank() && fileExists(it) }
        if (fromEnv != null) return fromEnv
        if (!userHome.isNullOrBlank()) {
            val candidate = "${userHome.trimEnd('/')}/.Xauthority"
            if (fileExists(candidate)) return candidate
        }
        return null
    }

    /**
     * Формирует команду `pkexec` для запуска GUI WilyScout от root на Linux:
     * - если установлен `.deb`-пакет с Polkit policy (`/opt/wilyscout/bin/wilyscout-root`), используем его
     *   (`org.freedesktop.policykit.exec.allow_gui=true`);
     * - иначе используем `pkexec env ... <exe>` с явным `DISPLAY` и `XAUTHORITY` (включая fallback `$HOME/.Xauthority`);
     * - НЕ передаём `DBUS_SESSION_BUS_ADDRESS` от обычного пользователя root-процессу (это ломает GTK/трей на Linux Mint).
     */
    internal fun buildLinuxElevationCommand(
        exe: String,
        extraArgs: List<String>,
        env: Map<String, String> = System.getenv(),
        userHome: String? = env["WILY_USER_HOME"]?.takeIf { it.isNotBlank() }
            ?: System.getProperty("user.home")?.takeIf { it.isNotBlank() },
        rootWrapperPath: String? = File(exe).parentFile
            ?.let { File(it, "wilyscout-root") }
            ?.takeIf { it.isFile && it.canExecute() }
            ?.absolutePath,
        fileExists: (String) -> Boolean = { File(it).isFile }
    ): List<String> {
        val display = env["DISPLAY"]?.takeIf { it.isNotBlank() }
        val wayland = env["WAYLAND_DISPLAY"]?.takeIf { it.isNotBlank() }
        val xauth = resolveLinuxXAuthority(env, userHome, fileExists)
        val xdgConfig = env["XDG_CONFIG_HOME"]?.takeIf { it.isNotBlank() }
            ?: userHome?.let { "${it.trimEnd('/')}/.config" }
        val xdgRuntime = if (display == null && wayland != null) env["XDG_RUNTIME_DIR"]?.takeIf { it.isNotBlank() } else null

        if (!rootWrapperPath.isNullOrBlank()) {
            val cmd = mutableListOf("pkexec", rootWrapperPath)
            if (!userHome.isNullOrBlank()) cmd += "--user-home=$userHome"
            if (display != null) cmd += "--display=$display"
            if (xauth != null) cmd += "--xauthority=$xauth"
            if (wayland != null) cmd += "--wayland-display=$wayland"
            if (xdgRuntime != null) cmd += "--xdg-runtime-dir=$xdgRuntime"
            cmd += extraArgs
            return cmd
        }

        val envPairs = ArrayList<String>()
        if (display != null) envPairs += "DISPLAY=$display"
        if (xauth != null) envPairs += "XAUTHORITY=$xauth"
        if (wayland != null) envPairs += "WAYLAND_DISPLAY=$wayland"
        if (xdgRuntime != null) envPairs += "XDG_RUNTIME_DIR=$xdgRuntime"
        if (!xdgConfig.isNullOrBlank()) envPairs += "XDG_CONFIG_HOME=$xdgConfig"
        if (!userHome.isNullOrBlank()) envPairs += "WILY_USER_HOME=$userHome"
        for (langKey in listOf("LANG", "LC_ALL")) {
            env[langKey]?.takeIf { it.isNotBlank() }?.let { envPairs += "$langKey=$it" }
        }
        return listOf("pkexec", "env") + envPairs + listOf(exe) + extraArgs
    }

    private fun grantLocalRootX11Access() {
        val display = System.getenv("DISPLAY")?.takeIf { it.isNotBlank() } ?: return
        runCatching {
            val pb = ProcessBuilder("xhost", "+SI:localuser:root")
            pb.environment()["DISPLAY"] = display
            val proc = pb.start()
            proc.waitFor(2, TimeUnit.SECONDS)
        }
    }

    data class LinuxElevationOutcome(
        val handoffReady: Boolean,
        val cancelled: Boolean = false,
        val errorMessage: String? = null
    )

    /**
     * Запускает повышенный экземпляр WilyScout через `pkexec` и ждёт реального подтверждения
     * запуска нового окна (`HANDOFF` в [markerFile]), не убивая родителя раньше времени.
     *
     * Почему это критично на Linux Mint / Ubuntu:
     * 1) `polkitd` проверяет сессию родительского процесса при показе диалога пароля — если родитель
     *    сразу сделал `exitProcess(0)`, Polkit отклоняет запрос;
     * 2) если пользователь нажал «Отмена» или X11 не пустил root-окно, старое окно остаётся живым
     *    и показывает точную причину вместо молчаливого исчезновения.
     */
    fun relaunchElevatedLinuxWithHandoff(
        extraArgs: List<String>,
        markerFile: File,
        timeoutMs: Long = 60_000L
    ): LinuxElevationOutcome {
        val exe = resolveLaunchCommand()
            ?: return LinuxElevationOutcome(false, errorMessage = "Не удалось определить путь к бинарнику WilyScout.")
        if (!File(exe).canExecute()) {
            return LinuxElevationOutcome(false, errorMessage = "Файл $exe не является исполняемым.")
        }

        // Разрешаем локальному root доступ к текущему X11 DISPLAY (безопаснее, чем xhost +).
        grantLocalRootX11Access()

        runCatching {
            markerFile.parentFile?.mkdirs()
            markerFile.writeText("", Charsets.UTF_8)
            markerFile.setReadable(true, false)
            markerFile.setWritable(true, false)
        }

        val fullArgs = extraArgs + "--elevated-marker=${markerFile.absolutePath}"
        val cmd = buildLinuxElevationCommand(exe, fullArgs)
        val proc = try {
            ProcessBuilder(cmd)
                .redirectErrorStream(true)
                .start()
        } catch (e: Exception) {
            return LinuxElevationOutcome(
                false,
                errorMessage = "Не удалось запустить pkexec (${e.message}). Запустите через терминал: sudo -E WILY_USER_HOME=\"\$HOME\" \"$exe\""
            )
        }

        val outputBuf = StringBuilder()
        Thread {
            runCatching {
                proc.inputStream.bufferedReader(Charsets.UTF_8).use { r ->
                    var line: String?
                    while (r.readLine().also { line = it } != null) {
                        synchronized(outputBuf) {
                            if (outputBuf.length < 4000) outputBuf.appendLine(line)
                        }
                    }
                }
            }
        }.apply { isDaemon = true; name = "wilyscout-pkexec-out"; start() }

        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            val markerText = runCatching { if (markerFile.isFile) markerFile.readText(Charsets.UTF_8) else "" }.getOrDefault("")
            if ("HANDOFF" in markerText) {
                return LinuxElevationOutcome(handoffReady = true)
            }
            if (!proc.isAlive) {
                val code = proc.exitValue()
                val out = synchronized(outputBuf) { outputBuf.toString().trim() }
                if (code == 126 || code == 127 && "dismissed" in out.lowercase()) {
                    return LinuxElevationOutcome(false, cancelled = true, errorMessage = "Запрос пароля администратора отменён.")
                }
                val detail = out.lines().takeLast(3).joinToString(" · ").take(260)
                return LinuxElevationOutcome(
                    false,
                    errorMessage = buildString {
                        append("Перезапуск от администратора завершился с кодом $code")
                        if (detail.isNotBlank()) append(": $detail")
                        append(". Можно запустить в терминале: sudo -E WILY_USER_HOME=\"\$HOME\" \"$exe\"")
                    }
                )
            }
            try {
                Thread.sleep(100)
            } catch (_: InterruptedException) {
                break
            }
        }
        return LinuxElevationOutcome(
            false,
            errorMessage = "Истекло время ожидания запуска WilyScout с правами администратора. Попробуйте из терминала: sudo -E WILY_USER_HOME=\"\$HOME\" \"$exe\""
        )
    }

    private fun relaunchElevatedLinux(extraArgs: List<String>): Boolean {
        val exe = resolveLaunchCommand() ?: return false
        if (!File(exe).canExecute()) return false
        grantLocalRootX11Access()
        val cmd = buildLinuxElevationCommand(exe, extraArgs)
        return runCatching {
            ProcessBuilder(cmd).start()
            true
        }.getOrDefault(false)
    }
}
