package dev.warpscout.app

/**
 * Английские переводы строк, собранных в коде (с 1.10.52): статусы туннеля, строки журнала,
 * подсказки. Строки ресурсов сюда не входят — их переводит система по `values-en`.
 *
 * Два вида записей:
 *  - точные: «строка целиком» → перевод ([fillExact]);
 *  - шаблоны для строк с подстановками («точка $ep не ответила»): массив
 *    `[ru0, en0, ru1, en1, …, ruK, enK]` (всегда чётной длины), где ru-сегменты — неизменные
 *    части строки между переменными. Совпадение: строка начинается с ru0, затем по порядку
 *    содержит ru1…ruK; куски между ними — значения переменных — переносятся в перевод между
 *    en-сегментами. Если исходная строка кончается переменной, последняя пара — пустые строки
 *    («», «»), и хвост дописывается после enK.
 *
 * Неизвестная строка возвращается на русском: лучше честный оригинал, чем пустое место.
 */
object EnStrings {

    fun of(ru: String): String {
        if (ru.isEmpty()) return ru
        exact[ru]?.let { return it }
        val buckets = templateBuckets
        buckets[ru.take(PREFIX)]?.let { list ->
            for (t in list) matchOne(t, ru)?.let { return it }
        }
        // Шаблоны с коротким или пустым началом проверяем всегда.
        buckets[""]?.let { list ->
            for (t in list) matchOne(t, ru)?.let { return it }
        }
        return ru
    }

    /** Совпадение строки с шаблоном; null — не совпала. См. формат в шапке файла. */
    private fun matchOne(t: Array<String>, s: String): String? {
        if (!s.startsWith(t[0])) return null
        var pos = t[0].length
        val vars = ArrayList<String>((t.size / 2).coerceAtLeast(1))
        var i = 2
        while (i < t.size) {
            val seg = t[i]
            if (seg.isEmpty()) {
                // Последняя пара пустая: строка кончается переменной — забираем весь хвост.
                if (i == t.size - 2) {
                    vars += s.substring(pos)
                    pos = s.length
                }
                i += 2
                continue
            }
            val idx = s.indexOf(seg, pos)
            if (idx < 0) return null
            vars += s.substring(pos, idx)
            pos = idx + seg.length
            i += 2
        }
        if (pos < s.length) return null  // непредусмотренный хвост — не наш шаблон
        val sb = StringBuilder(s.length + 16)
        sb.append(t[1])
        var v = 0
        var j = 2
        while (j < t.size) {
            if (v < vars.size) sb.append(vars[v++])
            sb.append(t[j + 1])
            j += 2
        }
        if (v < vars.size) sb.append(vars[v])
        return sb.toString()
    }

    // Длина префикса-корзины для шаблонов; у шаблонов с более коротким началом — общая корзина "".
    private const val PREFIX = 6

    private val exact: Map<String, String> by lazy {
        HashMap<String, String>(4096).also { fillExact(it) }
    }

    private val templateBuckets: Map<String, List<Array<String>>> by lazy {
        val byPrefix = HashMap<String, MutableList<Array<String>>>()
        for (t in templates) {
            require(t.size % 2 == 0 && t.size >= 4) { "шаблон нечётной длины: ${t[0]}" }
            val key = if (t[0].length >= PREFIX) t[0].take(PREFIX) else ""
            byPrefix.getOrPut(key) { ArrayList() }.add(t)
        }
        byPrefix
    }

    private fun fillExact(m: MutableMap<String, String>) {
        // Точные строки (без подстановок) — наполняется переводом, см. fillExactN.
    }

    private val templates: List<Array<String>> = listOf(
        // Зонд раздачи (1.10.52).
        arrayOf(
            "зонд раздачи: не включился (", "tethering probe: failed to start (", ")", ")",
        ),
        arrayOf(
            "зонд раздачи: слушаю (", "tethering probe: listening (",
            "); интерфейсы: ", "); interfaces: ", "", "",
        ),
        arrayOf(
            "раздача: в туннеле пакет с чужим адресом ",
            "tethering: packet with a foreign source ",
            " — трафик устройств за точкой доступа ИДЁТ через туннель, прошивка заворачивает его сама",
            " — traffic of hotspot clients IS going through the tunnel; the firmware routes it itself",
            "", "",
        ),
        arrayOf(
            "раздача: чужих пакетов уже ", "tethering: foreign packets so far: ",
            " (последний от ", " (last from ", ")", ")",
        ),
        arrayOf(
            "зонд раздачи: чужих пакетов ", "tethering probe: foreign packets: ",
            " из ", " of ",
            " (режим «", " (mode «", "») — раздача шла через туннель", "») — tethering went through the tunnel",
        ),
        arrayOf(
            "зонд раздачи: чужих пакетов нет из ", "tethering probe: no foreign packets out of ",
            " (режим «", " (mode «",
            "») — если раздача была включена, прошивка отправляет её мимо туннеля",
            "») — if tethering was on, the firmware routes it past the tunnel",
        ),
    )
}
