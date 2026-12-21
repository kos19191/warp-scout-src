package dev.warpscout.core.tunnel

/**
 * Какие рукава нужны сессии — выбор диспетчера tun (см. сборку листа рукавов в WarpVpnService).
 *
 * Раньше выбор жил только в сервисе: обычный WARP без второго/custom/Opera-выхода и без обхода
 * DPI давал пустой лист → `splitter == null` → строгая изоляция исключённых приложений не
 * создавалась вовсе, хотя переключатель был включён (проверке нужен диспетчер — таблица живёт
 * в нём). Теперь строгая изоляция — такая же причина завести диспетчер, как обход DPI, а сам
 * выбор — чистая функция, проверяемая самопроверкой.
 */
object SessionLanes {
    /** Рукавов нет, диспетчера нет: прямой путь пакетов, проверок в сессии не предполагается. */
    const val DIRECT = 0

    /** Один «основной» рукав: обход DPI и/или строгая изоляция исключённых приложений. */
    const val SINGLE = 1

    /** Основной Proton: второй рукав есть, но неготовый («Proton недоступен», придерживается). */
    const val PROTON = 2

    /** Второй/custom/Opera-выходы: полный набор рукавов диспетчера. */
    const val MULTI = 3

    /**
     * Режим листа рукавов. Порядок важен и совпадает с прежним `when` в сервисе: выходы —
     * прежде всего, затем основной Proton, затем обход DPI или строгая изоляция.
     *
     * @param secondaryExit есть второй, свой или Opera-выход (лист полный, включая их рукава)
     * @param primaryProton основной выбран Proton
     * @param dpiActive включён обход DPI в туннеле
     * @param strictWanted строгая изоляция исключённых приложений включена и возможна
     *   (см. [StrictIsolation.wanted]) — ей нужен диспетчер, иначе проверки в сессии нет
     */
    fun mode(
        secondaryExit: Boolean,
        primaryProton: Boolean,
        dpiActive: Boolean,
        strictWanted: Boolean,
    ): Int = when {
        secondaryExit -> MULTI
        primaryProton -> PROTON
        dpiActive || strictWanted -> SINGLE
        else -> DIRECT
    }

    /** Нужен ли диспетчер tun: любой режим, кроме [DIRECT]. */
    fun dispatcherNeeded(
        secondaryExit: Boolean,
        primaryProton: Boolean,
        dpiActive: Boolean,
        strictWanted: Boolean,
    ): Boolean = mode(secondaryExit, primaryProton, dpiActive, strictWanted) != DIRECT
}
