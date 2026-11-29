package dev.warpscout.desktop.tunnel

import java.io.File
import java.util.concurrent.TimeUnit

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
        // `net session` завершается с кодом 0 только в повышенном (Administrator) процессе.
        val res = run(listOf("cmd.exe", "/c", "net session >nul 2>&1"), timeoutMs = 4000L)
        return res.ok
    }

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

    private fun resolveLaunchCommand(): String? {
        val jpackageApp = System.getProperty("jpackage.app-path")?.takeIf { it.isNotBlank() }
        if (jpackageApp != null && File(jpackageApp).exists()) return jpackageApp
        val cmd = ProcessHandle.current().info().command().orElse(null)
        if (cmd != null && (cmd.lowercase().endsWith("wilyscout.exe") || cmd.lowercase().endsWith("warpscout.exe") || cmd.lowercase().endsWith("/wilyscout")) && File(cmd).exists()) return cmd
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

    private fun relaunchElevatedLinux(extraArgs: List<String>): Boolean {
        val exe = resolveLaunchCommand() ?: return false
        if (!File(exe).canExecute()) return false
        val envPairs = ArrayList<String>()
        for (k in listOf("DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "DBUS_SESSION_BUS_ADDRESS")) {
            val v = System.getenv(k)
            if (!v.isNullOrBlank()) envPairs += "$k=$v"
        }
        val userHome = System.getenv("WILY_USER_HOME")?.takeIf { it.isNotBlank() }
            ?: System.getProperty("user.home")?.takeIf { it.isNotBlank() }
        if (userHome != null) envPairs += "WILY_USER_HOME=$userHome"
        val cmd = listOf("pkexec", "env") + envPairs + listOf(exe) + extraArgs
        return runCatching {
            ProcessBuilder(cmd).start()
            true
        }.getOrDefault(false)
    }
}
