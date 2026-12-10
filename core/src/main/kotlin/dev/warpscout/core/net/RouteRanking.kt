package dev.warpscout.core.net

import java.util.Locale

/**
 * Один замер маршрута в «Сравнении маршрутов» (с 1.10.51-beta4-10): скорость вниз/вверх
 * в килобитах в секунду, задержка (TTFB, мс) и пояснение, если замер не удался.
 */
data class RouteSample(
    val downloadKbps: Int? = null,
    val uploadKbps: Int? = null,
    val latencyMs: Int? = null,
    val note: String = "",
)

/**
 * Итог по одному маршруту: сам маршрут и его замеры. Скорости берутся медианой (так решил
 * человек 05.12: несколько проб на маршрут, случайные всплески не должны возить итог).
 */
class RouteScore(
    val key: String,
    val title: String,
    /** warp / direct / second / external — для подписи в таблице и журнале. */
    val kind: String,
    val samples: List<RouteSample> = emptyList(),
) {
    private fun median(values: List<Int>): Int? {
        if (values.isEmpty()) return null
        val sorted = values.sorted()
        val middle = sorted.size / 2
        return if (sorted.size % 2 == 1) sorted[middle] else (sorted[middle - 1] + sorted[middle]) / 2
    }

    val downloadKbps: Int? get() = median(samples.mapNotNull { it.downloadKbps?.takeIf { v -> v > 0 } })
    val uploadKbps: Int? get() = median(samples.mapNotNull { it.uploadKbps?.takeIf { v -> v > 0 } })
    val latencyMs: Int? get() = median(samples.mapNotNull { it.latencyMs?.takeIf { v -> v >= 0 } })
    val measured: Int get() = samples.count { it.downloadKbps != null }
    val total: Int get() = samples.size

    /** Первое пояснение (ошибка или примечание) — показываем, если замеров не было. */
    val note: String get() = samples.firstOrNull { it.note.isNotBlank() }?.note.orEmpty()

    val kindLabel: String
        get() = when (kind) {
            "warp" -> "WARP"
            "direct" -> "без VPN"
            "second" -> "2-й выход"
            "external" -> "сторонний VPN"
            else -> kind
        }
}

/**
 * Ранжирование проверенных маршрутов: выше — у кого медиана скорости загрузки больше; при равной
 * скорости — у кого меньше задержка; маршруты без единого замера уходят вниз.
 */
object RouteRanking {

    fun rank(scores: List<RouteScore>): List<RouteScore> = scores.sortedWith(
        compareByDescending<RouteScore> { it.downloadKbps ?: -1 }
            .thenBy { it.latencyMs ?: Int.MAX_VALUE }
            .thenByDescending { it.uploadKbps ?: -1 }
            .thenBy { it.title.lowercase(Locale.US) }
    )

    /** «12,4 Мбит/с» / «980 Кбит/с» / «—». */
    fun speed(value: Int?): String {
        if (value == null || value <= 0) return "—"
        return if (value >= 1000) String.format(Locale.US, "%.1f Мбит/с", value / 1000.0) else "$value Кбит/с"
    }

    fun latency(value: Int?): String = if (value == null) "—" else "$value мс"

    /**
     * Таблица итогов: место, маршрут, медиана загрузки, медиана отдачи, пинг и сколько проб зачтено.
     */
    fun table(scores: List<RouteScore>): List<String> {
        if (scores.isEmpty()) return listOf("Замеров нет.")
        val lines = ArrayList<String>()
        lines += "Место · маршрут · ↓ загрузка · ↑ отдача · пинг · пробы"
        rank(scores).forEachIndexed { index, score ->
            val name = "${score.title} (${score.kindLabel})"
            val probes = when {
                score.total == 0 -> "нет проб"
                score.measured == score.total -> "${score.total}/${score.total}"
                else -> "${score.measured}/${score.total} (с ошибками)"
            }
            lines += "${index + 1}. $name · ${speed(score.downloadKbps)} · ${speed(score.uploadKbps)} · " +
                "${latency(score.latencyMs)} · $probes" + if (score.measured == 0 && score.note.isNotBlank()) " — ${score.note}" else ""
        }
        val winner = rank(scores).firstOrNull { it.downloadKbps != null }
        if (winner != null) {
            lines += ""
            lines += "Быстрее всех: ${winner.title} — ${speed(winner.downloadKbps)}, пинг ${latency(winner.latencyMs)}."
        }
        return lines
    }

    /** Строка для журнала/выгрузки по одному замеру. */
    fun sampleLine(sample: RouteSample): String {
        if (sample.downloadKbps == null && sample.note.isNotBlank()) return sample.note
        return "↓ ${speed(sample.downloadKbps)}, ↑ ${speed(sample.uploadKbps)}, пинг ${latency(sample.latencyMs)}" +
            if (sample.note.isNotBlank()) " (${sample.note})" else ""
    }
}
