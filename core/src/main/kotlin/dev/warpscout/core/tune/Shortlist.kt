package dev.warpscout.core.tune

import dev.warpscout.core.model.Candidate

/**
 * Отбор тройки лучших кандидатов для быстрого переключения.
 *
 * Нерабочие точки не попадают в список ни при каком приоритете; выбранная цель управляет только
 * порядком среди пригодных кандидатов. Сначала сохраняем разнообразие endpoint'ов, затем добираем
 * альтернативными профилями шума.
 */
object Shortlist {

    const val LIMIT = 3

    fun usable(c: Candidate): Boolean = c.usable

    fun pick(
        candidates: List<Candidate>,
        limit: Int = LIMIT,
        priority: TuningPriority = TuningPriority.LEGACY
    ): List<Candidate> {
        if (limit <= 0 || candidates.isEmpty()) return emptyList()
        val pool = candidates.filter { usable(it) }.sortedWith(rank(priority))
        val result = ArrayList<Candidate>(limit)
        val endpoints = HashSet<String>()
        for (candidate in pool) {
            if (result.size >= limit) break
            if (endpoints.add(candidate.config.endpoint.render())) result += candidate
        }
        if (result.size < limit) {
            val seen = result.mapTo(HashSet()) { key(it) }
            for (candidate in pool) {
                if (result.size >= limit) break
                if (seen.add(key(candidate))) result += candidate
            }
        }
        return result
    }

    private fun verifiedOk(c: Candidate): Boolean = c.resourcesTotal > 0 && c.resourcesOk > 0

    private fun verifiedFailed(c: Candidate): Boolean = c.resourcesTotal > 0 && c.resourcesOk == 0

    private fun rank(priority: TuningPriority): Comparator<Candidate> = when (priority) {
        TuningPriority.LEGACY -> compareByDescending<Candidate> { verifiedOk(it) }
            .thenByDescending { !verifiedFailed(it) }
            .thenByDescending { opened(it) }
            .thenByDescending { dev.warpscout.core.net.ExitSite.rank(it.site) }
            .thenByDescending { it.stats.dataReplies > 0 }
            .thenByDescending { dev.warpscout.core.net.SpeedTest.bucket(it.speedKbps) }
            .thenByDescending { it.score }
        else -> compareByDescending<Candidate> { verifiedOk(it) }
            .thenByDescending { !verifiedFailed(it) }
            .thenComparing(verifiedOrder(priority))
    }

    /** Одинаковый порядок используется в победителе подбора и в тройке переключения. */
    fun verifiedOrder(priority: TuningPriority = TuningPriority.LEGACY): Comparator<Candidate> {
        val byResources = compareByDescending<Candidate> { it.resourcesOk }
        val byOpened = compareByDescending<Candidate> { opened(it) }
        val byExit = compareByDescending<Candidate> { dev.warpscout.core.net.ExitSite.rank(it.site) }
        val bySpeed = compareByDescending<Candidate> { dev.warpscout.core.net.SpeedTest.bucket(it.speedKbps) }
        val byStability = compareByDescending<Candidate> { it.stats.dataSustained }
            .thenByDescending { it.parts.junkSurvival }
            .thenByDescending { it.stats.dataReplies > 0 }
            .thenByDescending { -it.stats.lossPct }
            .thenByDescending { it.stats.jitterMs?.let { jitter -> -jitter } ?: Double.NEGATIVE_INFINITY }
        val byScore = compareByDescending<Candidate> { it.score }
        return when (priority) {
            TuningPriority.LEGACY -> byOpened.thenComparing(byExit).thenComparing(bySpeed).thenComparing(byScore)
            TuningPriority.SPEED -> bySpeed.thenComparing(byOpened).thenComparing(byScore)
            TuningPriority.AVAILABILITY -> byResources.thenComparing(bySpeed).thenComparing(byScore)
            TuningPriority.ABROAD -> byOpened.thenComparing(byExit).thenComparing(bySpeed).thenComparing(byScore)
            TuningPriority.STABILITY -> byStability.thenComparing(byOpened).thenComparing(byScore)
        }
    }

    /** Зарубежный выход считается дополнительным ресурсом только после проверки работоспособности. */
    fun opened(candidate: Candidate): Int =
        if (candidate.resourcesTotal > 0 && dev.warpscout.core.net.ExitSite.isAbroad(candidate.site)) candidate.resourcesOk + 1
        else candidate.resourcesOk

    private fun key(candidate: Candidate): String =
        candidate.config.endpoint.render() + "|" + candidate.config.junk.name
}
