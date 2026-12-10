package dev.warpscout.app

import android.content.Context
import androidx.appcompat.app.AppCompatDelegate
import androidx.core.os.LocaleListCompat

/**
 * Язык интерфейса (с 1.10.52): системный / русский / English.
 *
 * Как устроено. Строки ресурсов (`values-en`) система подставляет сама по локали приложения —
 * её задаёт [AppCompatDelegate.setApplicationLocales] (на Android 13+ это системная настройка
 * «язык приложения» и система сама её помнит; на прежних версиях локаль заново применяет
 * [applyFromPrefs] в начале `MainActivity.onCreate` — `android:autoStoreLocales` не используем:
 * CI собирает ресурсы android.jar, где этого атрибута ещё нет). Строки в коде (статусы туннеля,
 * строки журнала) локалью не покрываются: их переводит [tr]/[trJournal] по карте [EnStrings] в
 * месте показа.
 *
 * Почему перевод в месте показа, а не при записи: журнал разбирают советы ([TunnelTrouble.advise]
 * ищет русские фрагменты в тексте) и логика экрана, поэтому хранимый журнал остаётся на русском
 * всегда, а читается на выбранном языке. Заодно экспорт журнала присылает разработчику исходный
 * русский текст независимо от языка экрана.
 *
 * Процесс туннеля — отдельный: язык ему приезжает снимком [dev.warpscout.core.state.ServiceSettings]
 * (поле appLanguage), а не настройками SharedPreferences.
 */
object Lang {

    /** Применить язык из настроек. Вызывается при смене в настройках и подстраховочно при запуске. */
    fun applyFromPrefs(context: Context) {
        val want = when (runCatching { Prefs(context).appLanguage }.getOrDefault(Prefs.LANG_SYSTEM)) {
            Prefs.LANG_RU -> "ru"
            Prefs.LANG_EN -> "en"
            else -> ""
        }
        val have = runCatching { AppCompatDelegate.getApplicationLocales().toLanguageTags() }.getOrDefault("")
        if (have == want) return
        runCatching {
            AppCompatDelegate.setApplicationLocales(
                if (want.isEmpty()) LocaleListCompat.getEmptyLocaleList()
                else LocaleListCompat.forLanguageTags(want)
            )
        }
    }

    /** Английский ли сейчас эффективен в этом контексте (выбором или системной локалью). */
    fun isEnglish(context: Context): Boolean =
        context.resources.configuration.locales.get(0)?.language == "en"

    /**
     * Английский ли в процессе сервиса: поле снимка настроек решает первым, пустое («системный») —
     * значит, какая локаль у системы.
     */
    fun serviceEnglish(langField: String): Boolean = when (langField) {
        "en" -> true
        "ru" -> false
        else -> java.util.Locale.getDefault().language == "en"
    }

    /**
     * Перевод строки, собранной в коде (статус, тост), для показа на экране. Неизвестные карте
     * строки возвращаются как есть: лучше русский оригинал, чем пусто.
     */
    fun tr(context: Context, text: String): String =
        if (text.isEmpty() || !isEnglish(context)) text else EnStrings.of(text)

    /** То же для процесса сервиса: язык известен вызывающему (см. [serviceEnglish]). */
    fun trService(english: Boolean, text: String): String = if (english) EnStrings.of(text) else text

    /** Многострочный текст (журнал, дамп диагностики) — построчно через [trJournal]. */
    fun trBlock(context: Context, text: String): String {
        if (text.isEmpty() || !isEnglish(context)) return text
        return text.split('\n').joinToString("\n") { trJournal(it) }
    }

    /**
     * Одна строка журнала. Разбираем оформление [TunnelDebug] («12:00:01.234 → текст (+56 мс)»,
     * «✗ ошибка · подсказка: совет», «✓ …», «  подробность») и переводим только смысловую часть:
     * время, значок и отсчёт миллисекунд остаются как есть. Строку без оформления (журнал подбора)
     * переводим целиком.
     */
    fun trJournal(line: String): String {
        var rest = line
        var head = ""
        val timeMatch = TIME_PREFIX.find(rest)
        if (timeMatch != null) {
            head = timeMatch.value
            rest = rest.substring(timeMatch.range.last + 1)
        }
        val marker = when {
            rest.startsWith("→ ") -> "→ "
            rest.startsWith("✗ ") -> "✗ "
            rest.startsWith("✓ ") -> "✓ "
            rest.startsWith("  ") -> "  "
            else -> ""
        }
        if (marker.isNotEmpty()) rest = rest.substring(marker.length)
        var tail = ""
        TAIL_MS.find(rest)?.let { m ->
            tail = " (+" + m.groupValues[1] + " ms)"
            rest = rest.substring(0, m.range.first)
        }
        var hint: String? = null
        val hintIdx = rest.indexOf(HINT_SEP)
        if (hintIdx >= 0) {
            hint = rest.substring(hintIdx + HINT_SEP.length)
            rest = rest.substring(0, hintIdx)
        }
        val sb = StringBuilder(line.length + 16)
        sb.append(head).append(marker).append(EnStrings.of(rest))
        if (hint != null) sb.append(HINT_SEP_EN).append(EnStrings.of(hint))
        sb.append(tail)
        return sb.toString()
    }

    private val TIME_PREFIX = Regex("^\\d{2}:\\d{2}:\\d{2}\\.\\d{3} ")
    private val TAIL_MS = Regex(""" \(\+(\d+) мс\)$""")
    private const val HINT_SEP = " · подсказка: "
    private const val HINT_SEP_EN = " · hint: "
}
