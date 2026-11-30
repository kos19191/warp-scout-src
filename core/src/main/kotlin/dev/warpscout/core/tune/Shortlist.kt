package dev.warpscout.core.tune

import dev.warpscout.core.model.Candidate

/**
 * Отбор тройки лучших кандидатов для быстрого переключения.
 *
 * Живые, реально работающие точки обязательны при любом приоритете; выбранная пользователем цель
 * управляет порядком среди них. Первым делом берём разные endpoint'ы, затем — другие профили шума.
 */
object Shortlist {

    /** Три — предел полезного: больше вариантов превращает быстрое переключение во второй список. */
    const val LIMIT = 3

    /** Годится ли кандидат в очередь (см. [Candidate.usable]). */
    fun usable(c: Candidate): Boolean = c.usable

    fun pick(
        candidates: List<Candidate>,
        limit: Int = LIMIT,
        priority: TuningPriority = TuningPriority.SPEED
    ): List<Candidate> {
        if (limit <= 0 || candidates.isEmpty()) return emptyList()
        // Мёртвых и «рукопожатие есть, данных нет» не предлагаем вовсе.
        val pool = candidates.filter { usable(it) }.sortedWith(rank(priority))

        val result = ArrayList<Candidate>(limit)
        val endpoints = HashSet<String>()
        for (c in pool) {
            if (result.size >= limit) break
            if (endpoints.add(c.config.endpoint.render())) result += c
        }
        if (result.size < limit) {
            val seen = result.mapTo(HashSet()) { key(it) }
            for (c in pool) {
                if (result.size >= limit) break
                if (seen.add(key(c))) result += c
            }
        }
        return result
    }

    /** Одинаковый режим ранжирования и в победителе подбора, и в очереди переключения. */
    private fun rank(priority: TuningPriority): Comparator<Candidate> =
        compareByDescending<Candidate> { it.resourcesTotal > 0 }
            .thenComparing(verifiedOrder(priority))

    /**
     * Среди кандидатов с результатами изнутри туннеля, ранжируем по выбранной цели. Наличие
     * проверенных результатов остаётся выше старых/непроверенных данных — факт важнее догадки.
     */
    fun verifiedOrder(priority: TuningPriority = TuningPriority.SPEED): Comparator<Candidate> {
        val byOpened = compareByDescending<Candidate> { opened(it) }
        val byExit = compareByDescending<Candidate> { dev.warpscout.core.net.ExitSite.rank(it.site) }
        val bySpeed = compareByDescending<Candidate> { dev.warpscout.core.net.SpeedTest.bucket(it.speedKbps) }
        val byStability = compareByDescending<Candidate> { it.stats.dataSustained }
            .thenByDescending { it.parts.junkSurvival }
            .thenByDescending { it.stats.dataReplies > 0 }
            .thenByDescending { it.stats.lossPct * -1.0 }
            .thenByDescending { it.stats.jitterMs?.let { jitter -> -jitter } ?: Double.NEGATIVE_INFINITY }
        val byScore = compareByDescending<Candidate> { it.score }
        return when (priority) {
            TuningPriority.SPEED -> bySpeed.thenComparing(byOpened).thenComparing(byScore)
            TuningPriority.ABROAD -> byExit.thenComparing(byOpened).thenComparing(bySpeed).thenComparing(byScore)
            TuningPriority.STABILITY -> byStability.thenComparing(byOpened).thenComparing(byScore)
        }
    }

    /** Заграница учитывается как ещё один открывшийся ресурс, но usability всё равно обязательна. */
    fun opened(c: Candidate): Int =
        if (c.resourcesTotal > 0 && dev.warpscout.core.net.ExitSite.isAbroad(c.site)) c.resourcesOk + 1 else c.resourcesOk

    private fun key(c: Candidate): String = c.config.endpoint.render() + "|" + c.config.junk.name
}
