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

    companion object {
        fun forPriority(priority: TunnelPriority): Weights = when (priority) {
        TunnelPriority.SPEED -> Weights(
            handshakeOk = 1000,
            cookieReply = 700,
            tlsOk = 600,
            silent = 60,
            latencyBands = listOf(
                20.0 to 350, 40.0 to 300, 60.0 to 250, 100.0 to 180, 150.0 to 120, 300.0 to 60, Double.MAX_VALUE to 20
            ),
            stableBands = listOf(
                0.0 to 150, 20.0 to 120, 40.0 to 80, 70.0 to 30, Double.MAX_VALUE to 0
            ),
            jitterBands = listOf(
                6.0 to 120, 15.0 to 90, 30.0 to 50, Double.MAX_VALUE to 10
            ),
            junkSurvived = 100,
            junkBlocked = 100,
            closedPenalty = 500,
            dnsPenalty = 800,
            perResourceOk = 60,
            dataOk = 250,
            dataBlocked = -800,
            plainPenalty = 100,
            dataSustained = 150,
            exitAbroad = 100,
            exitRussia = -100
        )
        TunnelPriority.ABROAD -> Weights(
            handshakeOk = 900,
            cookieReply = 600,
            tlsOk = 500,
            silent = 50,
            latencyBands = listOf(
                30.0 to 200, 60.0 to 180, 100.0 to 150, 150.0 to 120, 250.0 to 90, 500.0 to 50, Double.MAX_VALUE to 20
            ),
            stableBands = listOf(
                0.0 to 180, 20.0 to 140, 40.0 to 100, 70.0 to 50, Double.MAX_VALUE to 0
            ),
            jitterBands = listOf(
                8.0 to 90, 20.0 to 70, 50.0 to 40, Double.MAX_VALUE to 10
            ),
            junkSurvived = 120,
            junkBlocked = 120,
            closedPenalty = 400,
            dnsPenalty = 700,
            perResourceOk = 60,
            dataOk = 300,
            dataBlocked = -850,
            plainPenalty = 120,
            dataSustained = 180,
            exitAbroad = 400,
            exitRussia = -400
        )
        TunnelPriority.STABILITY -> Weights(
            handshakeOk = 800,
            cookieReply = 500,
            tlsOk = 400,
            silent = 40,
            latencyBands = listOf(
                40.0 to 150, 80.0 to 130, 120.0 to 110, 200.0 to 90, 350.0 to 60, 600.0 to 30, Double.MAX_VALUE to 10
            ),
            stableBands = listOf(
                0.0 to 250, 20.0 to 200, 40.0 to 150, 70.0 to 100, Double.MAX_VALUE to 0
            ),
            jitterBands = listOf(
                10.0 to 80, 25.0 to 60, 60.0 to 30, Double.MAX_VALUE to 5
            ),
            junkSurvived = 250,
            junkBlocked = 250,
            closedPenalty = 600,
            dnsPenalty = 900,
            perResourceOk = 60,
            dataOk = 350,
            dataBlocked = -950,
            plainPenalty = 200,
            dataSustained = 300,
            exitAbroad = 150,
            exitRussia = -150
        )
    }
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
