package dev.warpscout.core.tune

import dev.warpscout.core.model.EndpointStats
import dev.warpscout.core.model.ScoreParts
import dev.warpscout.core.model.Verdict

/**
 * Скоринг кандидатов. Специально простой и объяснимый: в отчёте видно, из чего сложился балл,
 * а веса можно крутить под себя. Max ≈ 1750.
 *
 *  • confirmed      — главный признак: WireGuard реально ответил на НАШ handshake (1000)
 *                     или прислал cookie (700, сервер жив, но под нагрузкой);
 *  • tls            — для MASQUE-портов подтверждённый TLS — тоже сильный сигнал (600);
 *  • latency        — лучший RTT;
 *  • stability      — доля потерянных попыток;
 *  • jitter         — разброс;
 *  • junk_survival  — handshake дошёл, даже когда перед ним летел мусор профиля (значит DPI его не режет);
 *  • resource_bonus — сколько целевых сайтов открылось через эту конфигурацию (когда проверяли туннелем);
 *  • penalty        — закрытый порт / не разрешился хост;
 *  • data_path      — после рукопожатия пришёл ответ через туннель (+300) или нет (−900). Минус
 *                     больше любого набора прочих плюсов: «рукопожатие есть, данных нет» не должно
 *                     обгонять точку, через которую данные идут (журнал 22.11: «вверх 5542, вниз 0»).
 *                     С 1.10.30 «данные пошли и встали» — тоже −900;
 *  • masking        — чистому WireGuard (без шума) −150, данным, которые идут и после первых секунд,
 *                     +200. Без этого «none» выигрывал на одном пинге: шума у него нет, значит и
 *                     рукопожатие на долю секунды быстрее. А на сети человека чистый WireGuard
 *                     замерзает через секунду, и работает только маскировка (журнал 22.11: с ней
 *                     туннель держался 12 часов, без неё не поднялся ни разу).
 *  • exit           — где выходит точка (с 1.10.34): за рубежом +200, в России −200, не узнали — 0.
 *                     Через российскую площадку Cloudflare трафик идёт под фильтры РКН (журнал
 *                     23.11: все точки вышли через Москву — медиа Telegram «через раз и рывками»).
 *                     Разница 400 больше разброса задержки и джиттера, но меньше провала данных:
 *                     точка без данных за рубежом всё равно хуже рабочей московской.
 */
data class Weights(
    val handshakeOk: Int = 1000,
    val cookieReply: Int = 700,
    val tlsOk: Int = 600,
    val silent: Int = 60,
    val latencyBands: List<Pair<Double, Int>> = listOf(
        25.0 to 300, 50.0 to 260, 80.0 to 210, 120.0 to 150, 200.0 to 90, 400.0 to 40, Double.MAX_VALUE to 10
    ),
    val stableBands: List<Pair<Double, Int>> = listOf(
        0.0 to 200, 20.0 to 150, 40.0 to 90, 70.0 to 40, Double.MAX_VALUE to 0
    ),
    val jitterBands: List<Pair<Double, Int>> = listOf(
        8.0 to 100, 20.0 to 70, 50.0 to 35, Double.MAX_VALUE to 10
    ),
    val junkSurvived: Int = 150,
    val junkBlocked: Int = 150,
    val closedPenalty: Int = 500,
    val dnsPenalty: Int = 800,
    val perResourceOk: Int = 60,
    val dataOk: Int = 300,
    val dataBlocked: Int = 900,
    val plainPenalty: Int = 150,
    val dataSustained: Int = 200,
    val exitAbroad: Int = 200,
    val exitRussia: Int = 200
) {
    /** Профили весов стратегии, не отменяющие базовые проверки работоспособности. */
    fun forPriority(priority: TuningPriority): Weights = when (priority) {
        TuningPriority.LEGACY -> this
        TuningPriority.SPEED -> copy(exitAbroad = 100, exitRussia = 100)
        TuningPriority.AVAILABILITY -> copy(perResourceOk = 220, exitAbroad = 160, exitRussia = 160)
        TuningPriority.ABROAD -> copy(
            latencyBands = latencyBands.map { (limit, score) -> limit to (score * 0.65).toInt() },
            exitAbroad = 750,
            exitRussia = 500
        )
        TuningPriority.STABILITY -> copy(
            latencyBands = latencyBands.map { (limit, score) -> limit to (score * 0.4).toInt() },
            stableBands = stableBands.map { (limit, score) -> limit to (score * 2).coerceAtMost(400) },
            jitterBands = jitterBands.map { (limit, score) -> limit to (score * 2).coerceAtMost(200) },
            junkSurvived = 650,
            junkBlocked = 350,
            plainPenalty = 350,
            dataSustained = 700,
            exitAbroad = 80,
            exitRussia = 80
        )
    }
}

object Scoring {

    private fun band(value: Double, bands: List<Pair<Double, Int>>): Int =
        bands.firstOrNull { value <= it.first }?.second ?: 0

    fun evaluate(
        stats: EndpointStats,
        junkSurvived: Boolean?,
        resourcesOk: Int = 0,
        resourcesTotal: Int = 0,
        weights: Weights = Weights(),
        /** Вариант без шума (чистый WireGuard): см. [Weights.plainPenalty]. */
        plain: Boolean = false,
        /** Площадка выхода («HEL», «DME»; null — не узнали): см. [Weights.exitAbroad]. */
        site: String? = null
    ): ScoreParts {
        val confirmed = when (stats.bestVerdict) {
            Verdict.HANDSHAKE_OK -> weights.handshakeOk
            Verdict.COOKIE_REPLY -> weights.cookieReply
            Verdict.TLS_OK -> weights.tlsOk
            Verdict.UDP_SILENT -> weights.silent
            else -> 0
        }
        val latency = stats.minRtt?.let { band(it, weights.latencyBands) } ?: 0
        val stability = band(stats.lossPct, weights.stableBands)
        val jitter = stats.jitterMs?.let { band(it, weights.jitterBands) } ?: 0
        val junk = when (junkSurvived) {
            true -> weights.junkSurvived
            false -> -weights.junkBlocked
            null -> 0
        }
        val resource = if (resourcesTotal > 0) resourcesOk * weights.perResourceOk else 0
        val penalty = when {
            stats.samples.all { it.verdict == Verdict.UDP_CLOSED } -> weights.closedPenalty
            stats.samples.any { it.verdict == Verdict.DNS_FAIL } -> weights.dnsPenalty
            else -> 0
        }
        // Данные после рукопожатия — главный признак «точка работает», а не только «сервер жив».
        // «Пошли и встали» (dataBlocked с 1.10.30 включает и это) — тот же нерабочий туннель.
        val data = when {
            stats.dataTried == 0 -> 0
            stats.dataBlocked -> -weights.dataBlocked
            else -> weights.dataOk
        }
        // Маскировка: при прочих равных вариант с шумом выше. Цена шума — один пакет перед каждым
        // рукопожатием (раз в две с половиной минуты), цена его отсутствия на сети с DPI — туннель,
        // который замерзает через секунду. Долгая проверка данных — самый сильный довод «за».
        val masking = (if (plain && stats.replies > 0) -weights.plainPenalty else 0) +
            (if (stats.dataSustained && !stats.dataBlocked) weights.dataSustained else 0)
        // Где выходит: только для точки, через которую идут данные, — иначе бонус за заграницу
        // поднимал бы мёртвую точку над рабочей.
        val exit = when {
            stats.replies == 0 || stats.dataBlocked -> 0
            dev.warpscout.core.net.ExitSite.isAbroad(site) -> weights.exitAbroad
            dev.warpscout.core.net.ExitSite.isRussian(site) -> -weights.exitRussia
            else -> 0
        }
        return ScoreParts(
            confirmed = maxOf(0, confirmed),
            latency = latency,
            stability = if (confirmed > 0) stability else stability / 2,
            jitter = jitter,
            junkSurvival = junk,
            resourceBonus = resource,
            penalty = penalty,
            dataPath = data,
            masking = masking,
            exit = exit
        )
    }
}
