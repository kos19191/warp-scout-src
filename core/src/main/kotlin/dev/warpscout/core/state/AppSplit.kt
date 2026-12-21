package dev.warpscout.core.state

/**
 * Решение о захвате приложений для `VpnService.Builder` — чистая логика, вынесенная из
 * `WarpVpnService.applyAppSplit` ради самопроверки (см. :cli:selftest).
 *
 * Состав захвата определяется только режимом и списками пользователя ([ServiceSettings.APPS_*]):
 * какой выход основной (WARP, основной Proton, второй) — дело маршрута сервиса и на план не
 * влияет. Приложение со своим выходом всегда остаётся в туннеле; само приложение ([selfPkg])
 * не исключается и в режиме «только выбранные» входит в туннель ради проверок.
 *
 * «Исключённые» приложения уходят из туннеля на физическую сеть — это защита от попадания их
 * трафика в VPN-интерфейс, а не невидимость VPN для окружающих: сам туннель при этом продолжает
 * работать для остальных приложений.
 */
object AppSplit {

    /** Что должен сделать Builder: пустой список в [allowed] — ограничения нет. */
    data class Plan(
        /** Приложения, которых нужно включить в туннель (режим «только выбранные»). */
        val allowed: List<String>,
        /** Приложения, которых нужно не допускать в туннель (режим «кроме выбранных»). */
        val disallowed: List<String>,
    )

    /**
     * План захвата. Всегда чистый и детерминированный: одинаковые входы — одинаковый план,
     * независимо от состояния устройства (проверяется самопроверкой).
     *
     * @param mode один из [ServiceSettings.APPS_ALL] / [ServiceSettings.APPS_ONLY] / [ServiceSettings.APPS_EXCEPT]
     * @param selected выбранные пользователем приложения (могут содержать self — будет отфильтровано)
     * @param selfPkg пакет самого приложения (всегда в туннеле, никогда — в исключениях)
     * @param exitRulePkgs приложения со своим выходом (всегда в туннеле, в исключения не попадают)
     * @param companionPkgs «спутники» выбранных (в режиме «только выбранные» — вместе с ними)
     */
    fun plan(
        mode: Int,
        selected: Collection<String>,
        selfPkg: String,
        exitRulePkgs: Collection<String>,
        companionPkgs: Collection<String> = emptyList(),
    ): Plan {
        val sel = selected.filter { it != selfPkg }
        val exits = exitRulePkgs.filter { it != selfPkg }.toSet()
        return when (mode) {
            ServiceSettings.APPS_ONLY -> {
                if (sel.isEmpty()) Plan(emptyList(), emptyList())
                else {
                    val allowed = LinkedHashSet<String>()
                    sel.forEach { allowed.add(it) }
                    exits.filter { it !in allowed }.forEach { allowed.add(it) }
                    companionPkgs.filter { it != selfPkg && it !in allowed }.forEach { allowed.add(it) }
                    allowed.add(selfPkg)
                    Plan(allowed.toList(), emptyList())
                }
            }

            ServiceSettings.APPS_EXCEPT -> Plan(emptyList(), sel.filter { it !in exits })

            else -> Plan(emptyList(), emptyList())
        }
    }
}
