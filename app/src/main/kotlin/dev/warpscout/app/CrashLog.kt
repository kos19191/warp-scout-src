package dev.warpscout.app

import android.content.Context
import java.io.File
import java.io.PrintWriter
import java.io.StringWriter
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Журнал падений.
 *
 * Пользователь видит «приложение вылетело, журнал ничего не пишет» — и это правда: необработанное
 * исключение убивает процесс раньше, чем что-либо успевает записаться, а вместе с процессом
 * умирает и туннель (VpnService живёт в нём же). Отсюда два симптома сразу: «вылетает» и
 * «соединение отваливается».
 *
 * Поэтому ставим обработчик на самом раннем этапе: стектрейс пишется в файл (filesDir/crashes.txt,
 * последние три падения), и при следующем запуске первая строка попадает в журнал туннеля и в
 * «Скопировать журнал». Цепочку прежнего обработчика вызываем дальше — приложение должно упасть
 * штатно, а не притворяться живым.
 */
object CrashLog {

    private const val FILE = "crashes.txt"
    private const val KEEP = 3

    @Volatile
    private var installed = false

    fun install(context: Context) {
        if (installed) return
        installed = true
        val app = context.applicationContext
        // Запоминаем, когда начался этот запуск: по этой отметке потом понятно, падает приложение
        // сразу на старте (тогда причину надо показать до интерфейса) или упало позже.
        runCatching {
            app.getSharedPreferences("crashes", Context.MODE_PRIVATE).edit()
                .putLong("runStartedAt", System.currentTimeMillis()).apply()
        }
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        // Главный поток падает штатно (иначе интерфейс остался бы в неопределённом состоянии).
        // Ошибка в фоновом потоке — другое дело: она убивает процесс целиком, а вместе с ним туннель
        // и экран, из-за чего это выглядит как «приложение закрылось само» (beta4-10.22). Поэтому
        // такой поток просто останавливается: причина уходит в crashes.txt, в журнал и в плашку
        // следующего запуска, а человек продолжает работать.
        Thread.setDefaultUncaughtExceptionHandler { thread, error ->
            runCatching { write(app, thread, error) }
            val onMain = thread === android.os.Looper.getMainLooper()?.thread
            if (onMain) {
                previous?.uncaughtException(thread, error)
            } else {
                runCatching {
                    TunnelDebug.error(
                        "ошибка в фоновом потоке «${thread.name}» — поток остановлен, приложение работает",
                        describe(error)
                    )
                }
            }
        }
    }

    private fun write(context: Context, thread: Thread, error: Throwable) {
        val file = File(context.filesDir, FILE)
        val stack = StringWriter().also { sw -> PrintWriter(sw).use { error.printStackTrace(it) } }
            .toString()
        val head = StringBuilder()
            .append("── ").append(stamp()).append(" · поток ").append(thread.name).append('\n')
            .append(stack.take(4000)).append('\n')
        val old = runCatching { file.readText() }.getOrDefault("")
        // Свежие падения сверху, старые обрезаем: файл не должен расти сам по себе.
        val merged = (head.toString() + old).let { text ->
            val parts = text.split("── ")
            ("── " + parts.drop(1).take(KEEP).joinToString("── ")).trimEnd() + "\n"
        }
        runCatching {
            val now = System.currentTimeMillis()
            val sp = context.getSharedPreferences("crashes", Context.MODE_PRIVATE)
            val startedAt = sp.getLong("runStartedAt", 0L)
            sp.edit()
                .putString("last", head.toString())
                .putLong("lastAt", now)
                // Сколько прожил запуск до падения: «упало сразу» — отдельный, самый неприятный случай.
                .putLong("lastAgeMs", if (startedAt > 0L && now >= startedAt) now - startedAt else -1L)
                .putBoolean("shown", false)
                .apply()
            file.writeText(merged)
        }
        runCatching { TunnelDebug.error("падение: " + (error.message ?: error.javaClass.simpleName)) }
    }

    /** Последнее падение (для журнала при следующем запуске) или null, если падений не было. */
    fun lastCrash(context: Context): String? {
        val saved = runCatching {
            context.getSharedPreferences("crashes", Context.MODE_PRIVATE).getString("last", null)
        }.getOrNull()
        return saved?.takeIf { it.isNotBlank() }
    }

    /**
     * Падение, случившееся совсем недавно (по умолчанию — меньше трёх минут назад, и о нём ещё
     * не рассказывали). Нужно ровно для одного сценария: приложение падает при запуске, и тогда
     * человек не может открыть журнал, чтобы прислать причину. Такой отчёт показывается
     * аварийным экраном ДО построения интерфейса, и кнопка «Продолжить» ведёт дальше как обычно.
     *
     * Повторно один и тот же отчёт не показывается: отметка «рассказали» снимается при следующем
     * падении.
     *
     * С beta4-10.30 при запуске это не вызывается: отчёт на экран не выводится, причина пишется в
     * журнал (см. MainActivity.logCrashIfAny). Функция оставлена как готовая проверка «упало совсем
     * недавно» — ею можно пользоваться, если понадобится снова показать отчёт по нажатию.
     */
    fun recentCrash(
        context: Context,
        maxAgeMs: Long = 3 * 60 * 1000L,
        maxRunMs: Long = 20 * 1000L
    ): String? {
        val sp = runCatching {
            context.getSharedPreferences("crashes", Context.MODE_PRIVATE)
        }.getOrNull() ?: return null
        val text = sp.getString("last", null)?.takeIf { it.isNotBlank() } ?: return null
        if (sp.getBoolean("shown", false)) return null
        val at = sp.getLong("lastAt", 0L)
        if (at <= 0L || System.currentTimeMillis() - at > maxAgeMs) return null
        // Только «упало почти сразу после запуска»: иначе человека, который вернулся в приложение
        // через минуту после падения в фоне, встречала бы стена текста вместо обычного экрана.
        val age = sp.getLong("lastAgeMs", -1L)
        if (age < 0L || age > maxRunMs) return null
        runCatching { sp.edit().putBoolean("shown", true).apply() }
        return text
    }

    /**
     * Отметки запуска интерфейса — для случая, когда исключения **не было** (beta4-10.23).
     *
     * Самый неприятный вариант жалобы «приложение закрылось» — когда причина не исключение, а система:
     * энергосбережение Vivo, нехватка памяти, «остановить приложение». Тогда в `crashes.txt` пусто, и
     * человеку нечего прислать. Поэтому интерфейс оставляет отметку «работаю» и снимает её при
     * обычном закрытии: если следующего запуска отметка есть, а закрытия не было и падения тоже — значит
     * процесс оборвался снаружи, и об этом можно честно сказать и показать журнал.
     */
    fun markUiRunAlive(context: Context) {
        val sp = runCatching {
            context.getSharedPreferences("crashes", Context.MODE_PRIVATE)
        }.getOrNull() ?: return
        runCatching {
            sp.edit().putLong("uiRunStartedAt", System.currentTimeMillis()).putBoolean("uiRunClosed", false).apply()
        }
    }

    fun markUiRunClosed(context: Context) {
        val sp = runCatching {
            context.getSharedPreferences("crashes", Context.MODE_PRIVATE)
        }.getOrNull() ?: return
        runCatching { sp.edit().putBoolean("uiRunClosed", true).apply() }
    }

    /**
     * Прошлый запуск оборвался без исключения. Возвращает текст для отчёта и **сразу снимает отметку**:
     * один и тот же случай не должен встречать человека при каждом открытии.
     */
    fun silentShutdown(context: Context): String? {
        val sp = runCatching {
            context.getSharedPreferences("crashes", Context.MODE_PRIVATE)
        }.getOrNull() ?: return null
        val started = sp.getLong("uiRunStartedAt", 0L)
        if (started <= 0L) return null
        if (sp.getBoolean("uiRunClosed", true)) return null
        // Обычное падение важнее: о нём расскажем стеком, здесь же нужен только «тихий» случай.
        if (sp.getLong("lastAt", 0L) >= started) return null
        val lived = (System.currentTimeMillis() - started) / 1000
        runCatching { sp.edit().putLong("uiRunStartedAt", 0L).putBoolean("uiRunClosed", true).apply() }
        // Долгий запуск мог закончиться и штатным вытеснением из памяти — про такое не сообщаем.
        if (lived > 15 * 60) return null
        val tail = runCatching { TunnelDebug.dump() }.getOrDefault("").lines()
            .filter { it.isNotBlank() }.takeLast(60).joinToString("\n")
        return buildString {
            appendLine("WilyScout: прошлый запуск оборвался без ошибки в коде")
            appendLine("версия: ${BuildConfig.VERSION_NAME} (код ${BuildConfig.VERSION_CODE})")
            appendLine(
                "устройство: " + android.os.Build.MANUFACTURER + " " + android.os.Build.MODEL +
                    ", Android " + android.os.Build.VERSION.RELEASE +
                    " (API " + android.os.Build.VERSION.SDK_INT + ")"
            )
            appendLine("запуск: " + stamp(started) + ", прожил " + lived + " с, штатного закрытия не было")
            appendLine()
            appendLine(
                "Исключения в коде нет: приложение не падало, его закрыли снаружи — обычно так делает " +
                    "энергосбережение производителя, нехватка памяти или кнопка «остановить». " +
                    "Ниже — последние строки журнала на момент обрыва."
            )
            appendLine()
            if (tail.isNotBlank()) append(tail)
        }
    }

    /**
     * Отчёт об аварии для человека и для отправки: версия и устройство, причина со стеком и последние
     * строки журнала. Собирается целиком здесь, потому что показывать его можно и до построения
     * интерфейса (аварийный экран), и на главном экране — формат должен быть один (beta4-10.23).
     *
     * Журнал обрезан: в мессенджер уходит текст, а не файл, и первое сообщение не должно быть
     * простынёй на сотни строк. Самое важное — причина и шаги перед ней.
     */
    fun fullReport(context: Context): String? {
        val last = lastCrash(context) ?: return null
        val sp = runCatching {
            context.getSharedPreferences("crashes", Context.MODE_PRIVATE)
        }.getOrNull()
        val at = sp?.getLong("lastAt", 0L) ?: 0L
        val age = sp?.getLong("lastAgeMs", -1L) ?: -1L
        val tail = runCatching { TunnelDebug.dump() }.getOrDefault("").lines()
            .filter { it.isNotBlank() }
            .takeLast(60)
            .joinToString("\n")
        return buildString {
            appendLine("WilyScout: аварийное завершение")
            appendLine("версия: ${BuildConfig.VERSION_NAME} (код ${BuildConfig.VERSION_CODE})")
            appendLine(
                "устройство: " + android.os.Build.MANUFACTURER + " " + android.os.Build.MODEL +
                    ", Android " + android.os.Build.VERSION.RELEASE +
                    " (API " + android.os.Build.VERSION.SDK_INT + ")"
            )
            if (at > 0L) {
                append("когда: ").append(stamp(at))
                if (age >= 0L) append(", запуск прожил ").append(age / 1000).append(" с")
                appendLine()
            }
            appendLine()
            appendLine(last.trim())
            if (tail.isNotBlank()) {
                appendLine()
                appendLine("— журнал, последние строки —")
                append(tail)
            }
        }
    }

    /**
     * Показывали ли уже отчёт об этом падении автоматически (beta4-10.23). Один и тот же отчёт не
     * должен открываться при каждом запуске: показали один раз — дальше он доступен по плашке.
     */
    fun autoShownFor(context: Context): Boolean {
        val sp = runCatching {
            context.getSharedPreferences("crashes", Context.MODE_PRIVATE)
        }.getOrNull() ?: return true
        val at = sp.getLong("lastAt", 0L)
        return at > 0L && sp.getLong("autoShownFor", 0L) == at
    }

    fun markAutoShown(context: Context) {
        val sp = runCatching {
            context.getSharedPreferences("crashes", Context.MODE_PRIVATE)
        }.getOrNull() ?: return
        runCatching { sp.edit().putLong("autoShownFor", sp.getLong("lastAt", 0L)).apply() }
    }

    /** Отчёт целиком — попадает в «Скопировать журнал», чтобы не гадать по скриншоту. */
    fun report(context: Context): String {
        val saved = runCatching { File(context.filesDir, FILE).readText() }.getOrDefault("")
        return if (saved.isBlank()) "падений не зафиксировано" else saved
    }

    fun clear(context: Context) {
        runCatching { File(context.filesDir, FILE).delete() }
        runCatching { context.getSharedPreferences("crashes", Context.MODE_PRIVATE).edit().clear().apply() }
    }

    /** Короткое описание ошибки: класс и текст, без стека. */
    fun describe(error: Throwable): String =
        error.javaClass.name + (error.message?.let { ": " + it.take(190) } ?: "")

    private fun stamp(): String = stamp(System.currentTimeMillis())

    private fun stamp(millis: Long): String =
        SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date(millis))

    /**
     * Записать в тот же файл событие, которое не является падением (например, отказ startForeground).
     *
     * Дописываем в конец, а не «прочитать + перезаписать»: файл пишут оба процесса (интерфейс и
     * туннель), и перезапись одного стирала бы строку другого.
     */
    fun note(context: Context, text: String) {
        val app = context.applicationContext
        val file = File(app.filesDir, FILE)
        runCatching {
            java.io.FileOutputStream(file, true).use { out ->
                out.write(("── " + stamp() + " · " + text + "\n").toByteArray(Charsets.UTF_8))
            }
        }
    }

    /** Падения не должны переживать «очистить журнал» — иначе старое будет пугать вечно. */
    fun describe(context: Context): String {
        val text = report(context)
        return if (text.startsWith("падений")) text else "── падения ──\n" + text.take(3000)
    }
}
