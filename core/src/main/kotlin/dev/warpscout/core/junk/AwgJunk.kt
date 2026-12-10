package dev.warpscout.core.junk

import dev.warpscout.core.model.AwgParams
import dev.warpscout.core.model.JunkProfile

/**
 * «Мусорные» параметры AWG — `Jc`, `Jmin`, `Jmax`. Именно их советуют поменять, когда WARP
 * перестаёт работать: после очередной волны блокировок (декабрь 2026) рабочими стали `16 / 40 / 70`
 * и `6 / 10 / 50` вместо прежних `4 / 40 / 70` (их отдаёт warp-generation).
 *
 * Раньше эти три числа были зашиты в профилях библиотеки: приложение перебирало только сами
 * мусорные пакеты (I1/I2), а Jc/Jmin/Jmax всегда оставались одинаковыми — и совет «замените
 * параметры» выполнить было нечем. Теперь они живут в настройках (с 1.10.51-beta4-10.4), уходят и
 * в туннель, и в экспорт, а «Подбор сервиса» умеет сам пробовать другие наборы, если на текущем
 * никто не ответил.
 */
object AwgJunk {

    /** Один набор: числа и подпись для интерфейса. */
    data class Set3(val id: String, val title: String, val jc: Int, val jmin: Int, val jmax: Int) {
        fun line(): String = "$jc / $jmin / $jmax"

        /** Как это выглядит в журнале: «Jc 16, Jmin 40, Jmax 70». */
        fun journal(): String = "Jc $jc, Jmin $jmin, Jmax $jmax"
    }

    /** То, что отдаёт warp-generation и что было зашито раньше. */
    val STANDARD = Set3("standard", "4 / 40 / 70", 4, 40, 70)

    /** Набор из совета «у кого отвалился варп» (декабрь 2026). */
    val WIDE = Set3("wide", "16 / 40 / 70", 16, 40, 70)

    /** Второй набор из того же совета. */
    val LIGHT = Set3("light", "6 / 10 / 50", 6, 10, 50)

    val all: List<Set3> = listOf(STANDARD, WIDE, LIGHT)

    /** Свои числа: 0 — без мусорных пакетов (чистый WireGuard). */
    fun of(jc: Int, jmin: Int, jmax: Int): Set3 =
        Set3("custom", "${jc.coerceIn(0, 128)} / ${jmin.coerceIn(0, 1280)} / ${jmax.coerceIn(0, 1280)}",
            jc.coerceIn(0, 128), jmin.coerceIn(0, 1280), jmax.coerceIn(0, 1280))

    fun byId(id: String): Set3? = all.firstOrNull { it.id == id }

    /** Наборы, отличные от заданного: их пробуем, когда на текущих никто не ответил. */
    fun others(jc: Int, jmin: Int, jmax: Int): List<Set3> =
        all.filter { it.jc != jc || it.jmin != jmin || it.jmax != jmax }

    /** Какой из известных наборов это, или null — свои числа. */
    fun matching(jc: Int, jmin: Int, jmax: Int): Set3? =
        all.firstOrNull { it.jc == jc && it.jmin == jmin && it.jmax == jmax }
}

/**
 * Тот же шум, но с другими «мусорными» параметрами AWG. Профиль «без шума» с `Jc = 0` — это чистый
 * WireGuard, его не трогаем: там мусорных пакетов нет вовсе.
 */
fun JunkProfile.withJunkSet(set: AwgJunk.Set3): JunkProfile =
    if (isEmpty && awg.jc == 0) this
    else copy(awg = awg.copy(jc = set.jc, jmin = set.jmin, jmax = set.jmax))

/** Те же параметры, но с подменёнными Jc/Jmin/Jmax (H1–H4 и S1–S4 остаются как были). */
fun AwgParams.withJunk(set: AwgJunk.Set3): AwgParams =
    copy(jc = set.jc, jmin = set.jmin, jmax = set.jmax)
