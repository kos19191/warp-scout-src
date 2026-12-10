package dev.warpscout.desktop.engine

import java.io.File
import java.io.PrintWriter
import java.io.StringWriter
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter

/**
 * Журнал падений (1.10.78, перенесено из Android-беты 1.10.52.9).
 *
 * Зачем: если исключение убивает поток интерфейса, окно исчезает **раньше**, чем что-либо успевает
 * записаться, — и человек видит «приложение не запускается», а в `warpscout.log` пусто. Это ровно
 * та жалоба, с которой всё началось: «не стартует на Windows 11, а журнала нет».
 *
 * Поэтому:
 *  • обработчик ставится на самом раннем этапе (до создания окна);
 *  • стектрейс пишется отдельным файлом `crashes.txt` (последние [KEEP] падений) — перезапись
 *    основного журнала или «очистить журнал» его не стирают;
 *  • при следующем запуске первая строка попадает в журнал, а отчёт целиком показывается
 *    аварийным окном **до** построения интерфейса.
 *
 * Цепочку прежнего обработчика вызываем дальше: приложение должно упасть штатно, а не притворяться
 * живым (как и в Android-версии).
 */
object CrashLog {

    private const val FILE = "crashes.txt"
    private const val KEEP = 3
    private const val MAX_STACK = 4000

    private val stamp = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")
        .withZone(ZoneId.systemDefault())

    @Volatile
    private var installed = false

    @Volatile
    private var file: File? = null

    @Volatile
    private var rootPath: String = ""

    /** Последнее падение этого запуска — его покажет аварийное окно, если интерфейс не построился. */
    @Volatile
    var lastOfThisRun: Throwable? = null
        private set

    @Volatile
    var lastOfThisRunStage: String = ""
        private set

    /** Поставить обработчик. [root] — каталог данных приложения (`DesktopPaths.root`). */
    fun install(root: File) {
        if (installed) return
        installed = true
        file = File(root, FILE)
        rootPath = root.absolutePath
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, error ->
            lastOfThisRun = error
            runCatching { write(thread, error) }
            // Порядок важен: сначала записали, потом падаем как обычно.
            if (previous != null) previous.uncaughtException(thread, error)
            else {
                runCatching { System.err.println("WilyScout: ${describe(error)}") }
                Runtime.getRuntime().halt(1)
            }
        }
    }

    /** Пометить этап, на котором строился интерфейс: попадёт в отчёт, если дальше упадёт. */
    fun stage(name: String) {
        lastOfThisRunStage = name
    }

    private fun write(thread: Thread, error: Throwable) {
        val target = file ?: return
        val stack = StringWriter().also { sw -> PrintWriter(sw).use { error.printStackTrace(it) } }.toString()
        val head = buildString {
            append("── ").append(stamp.format(Instant.now()))
            append(" · поток ").append(thread.name).append('\n')
            if (lastOfThisRunStage.isNotBlank()) append("этап: ").append(lastOfThisRunStage).append('\n')
            append(stack.take(MAX_STACK)).append('\n')
        }
        val old = runCatching { target.readText() }.getOrDefault("")
        // Свежие падения сверху, старые обрезаем: файл не должен расти сам по себе.
        val merged = ("── " + (head + old).split("── ").drop(1).take(KEEP).joinToString("── ")).trimEnd() + "\n"
        runCatching {
            target.parentFile?.mkdirs()
            val tmp = File(target.parentFile, "${target.name}.tmp")
            tmp.writeText(merged, Charsets.UTF_8)
            if (!tmp.renameTo(target)) {
                target.writeText(merged, Charsets.UTF_8)
                tmp.delete()
            }
        }
    }

    /** Последнее сохранённое падение (для журнала и кнопки «скопировать»), или null. */
    fun lastCrash(): String? =
        runCatching { file?.takeIf { it.isFile }?.readText()?.takeIf { it.isNotBlank() } }.getOrNull()

    /** Первая строка последнего падения — одна строка для журнала при запуске. */
    fun lastCrashHeadline(): String? = lastCrash()
        ?.lineSequence()
        ?.drop(1)
        ?.firstOrNull { it.isNotBlank() }
        ?.trim()

    /** Отчёт для человека: что случилось, где, чем это приложение было. */
    fun report(error: Throwable, stage: String): String = buildString {
        append("Этап: ").append(stage.ifBlank { "неизвестно" }).append('\n')
        append("Версия: ").append(dev.warpscout.desktop.update.BuildInfo.current.version).append('\n')
        append("Сборка: ").append(dev.warpscout.desktop.update.BuildInfo.current.buildTimeUtc).append('\n')
        append("Каталог данных: ").append(rootPath.ifBlank { "<неизвестен>" }).append('\n')
        append("Java: ").append(System.getProperty("java.version").orEmpty())
        append(" · ").append(System.getProperty("os.name").orEmpty())
        append(' ').append(System.getProperty("os.version").orEmpty())
        append(" (").append(System.getProperty("os.arch").orEmpty()).append(")\n\n")
        append(StringWriter().also { sw -> PrintWriter(sw).use { error.printStackTrace(it) } }.toString().take(6000))
    }

    /** Короткое описание ошибки для журнала: без стектрейса, но с типом и текстом. */
    fun describe(error: Throwable): String =
        error.javaClass.simpleName + (error.message?.let { ": " + it.take(300) } ?: "")

    fun clear() {
        runCatching { file?.delete() }
    }
}
