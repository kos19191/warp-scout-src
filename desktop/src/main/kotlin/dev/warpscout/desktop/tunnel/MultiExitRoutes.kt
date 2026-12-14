package dev.warpscout.desktop.tunnel

import dev.warpscout.core.tunnel.ExitRouter

/**
 * Несколько своих выходов одновременно (1.10.81).
 *
 * Зачем. До 1.10.81 на все списки был **один** «Второй выход»: он либо есть, либо нет. Владелец
 * написал: «нужна возможность для разных списков/доменов задавать разные выходы» — Telegram через
 * один сервер, ChatGPT через другой, остальное через WARP. Один сервер этого не умеет: у него один
 * exit-IP, и сервисы видят одну страну.
 *
 * Как устроено. Каждый выход — отдельный WireGuard/AmneziaWG-туннель ([ExitSlot.confText]) со
 * своим списком адресов ([ExitSlot.cidrsCsv]) и своим номером ([ExitSlot.index], 1..15). Таблица
 * [ExitRouter] хранит «адрес → номер выхода», а маршрутизация выбирает самый длинный совпавший
 * префикс: /32 конкретного сервера сильнее /16 списка.
 *
 * Инварианты, за которые отвечает этот файл (и которые проверяются тестами):
 *  • номера выходов уникальны и не меняются при удалении соседей — иначе маршруты «переехали» бы на
 *    чужой сервер;
 *  • один и тот же конфиг не занимает два номера;
 *  • адрес самого сервера выхода вырезается из его же таблицы — иначе UDP к серверу уходил бы в него
 *    же (петля), это та же ловушка, что и в одиночном Втором выходе;
 *  • выход без конфига или без единого адреса в маршруты не попадает;
 *  • приоритет при пересечении списков — по порядку в интерфейсе (меньший номер сильнее).
 */
object MultiExitRoutes {

    /** Предел числа выходов: в заголовке таблицы номер выхода — маленькое число, 15 достаточно. */
    const val MAX_EXITS = 15

    /** Предел адресов на один выход: столько же, сколько у одиночного Второго выхода. */
    const val MAX_CIDRS = 3000

    /**
     * Итог сборки маршрутов: таблица для ядра и понятные причины, почему какой-то выход не попал.
     * Причины показываются в интерфейсе — молча «не работает» здесь недопустимо.
     */
    data class Plan(
        val byExit: Map<Int, List<String>>,
        val skipped: List<Skip>
    ) {
        val routedExits: List<Int> get() = byExit.keys.sorted()
        val totalCidrs: Int get() = byExit.values.sumOf { it.size }
        fun router(): ExitRouter = ExitRouter.of(byExit)
    }

    /** Почему выход не в маршрутах. */
    data class Skip(val index: Int, val name: String, val reason: String)

    /**
     * Собирает таблицу из списка выходов.
     *
     * @param exits выходы в порядке интерфейса (номер уже назначен)
     * @param serverIps адреса серверов выходов, которые уже известны (обычно резолвятся отдельно);
     *   для неизвестных передавайте пустой список — тогда вырезать нечего
     */
    fun plan(
        exits: List<ExitSlot>,
        ipv6: Boolean = false,
        serverIps: Map<Int, List<String>> = emptyMap()
    ): Plan {
        val byExit = LinkedHashMap<Int, List<String>>()
        val skipped = ArrayList<Skip>()
        val usedConfigs = HashSet<String>()
        val usedNumbers = HashSet<Int>()

        for (slot in exits.sortedBy { it.index }) {
            val name = slot.name.ifBlank { "Выход ${slot.index}" }
            when {
                slot.index !in 1..MAX_EXITS -> {
                    skipped += Skip(slot.index, name, "номер выхода вне диапазона 1..$MAX_EXITS")
                    continue
                }
                !usedNumbers.add(slot.index) -> {
                    skipped += Skip(slot.index, name, "номер ${slot.index} уже занят другим выходом")
                    continue
                }
                slot.confText.isBlank() -> {
                    skipped += Skip(slot.index, name, "нет конфига сервера")
                    continue
                }
                !usedConfigs.add(slot.confText.trim()) -> {
                    skipped += Skip(slot.index, name, "тот же сервер уже используется другим выходом")
                    continue
                }
            }
            val clean = sanitize(slot.cidrsCsv, ipv6, serverIps[slot.index].orEmpty())
            if (clean.isEmpty()) {
                skipped += Skip(slot.index, name, "нет адресов: соберите списки для этого выхода")
                continue
            }
            byExit[slot.index] = clean.take(MAX_CIDRS)
        }
        return Plan(byExit, skipped)
    }

    /**
     * Приводит список адресов выхода в вид, безопасный для маршрутизации:
     *  • выбрасывает мусор и (если IPv6 не включён) все IPv6-адреса;
     *  • вырезает адреса самого сервера этого выхода, сохраняя остальную часть подсети.
     */
    fun sanitize(cidrsCsv: String, ipv6: Boolean = false, serverIps: List<String> = emptyList()): List<String> {
        val raw = ExitRouter.parse(cidrsCsv)
            .filter { ipv6 || ':' !in it }
            .filter { '/' in it }
        if (raw.isEmpty()) return emptyList()
        if (serverIps.isEmpty()) return raw.distinct()
        val withoutServer = runCatching {
            ExitRouter.parse(CidrMath.excludeIpv4(raw.joinToString(", "), serverIps))
        }.getOrDefault(raw)
        return withoutServer.distinct()
    }

    /**
     * Свободный номер для нового выхода: первый не занятый. Номера не переиспользуем «по порядку
     * соседей» — только первый свободный, чтобы удаление второго не сдвинуло третий.
     */
    fun nextIndex(existing: Collection<Int>): Int? {
        val used = existing.toSet()
        return (1..MAX_EXITS).firstOrNull { it !in used }
    }

    /** Строка для журнала: «Выход 2 (Telegram): 184 подсети». */
    fun describe(plan: Plan, names: Map<Int, String> = emptyMap()): String {
        if (plan.byExit.isEmpty()) return "выходы не настроены — весь трафик через WARP"
        val parts = plan.routedExits.map { idx ->
            val name = names[idx]?.takeIf { it.isNotBlank() } ?: "Выход $idx"
            "$name: ${plan.byExit[idx]?.size ?: 0} подсетей"
        }
        return parts.joinToString(" · ")
    }
}

/**
 * Один свой выход: номер, имя, конфиг сервера и адреса, которые через него идут.
 *
 * Хранится в настройках приложения ([dev.warpscout.desktop.storage.OwnConfig] для конфигов и
 * отдельный список выходов — сам выход ссылается на конфиг по id).
 */
data class ExitSlot(
    val index: Int,
    /** Имя профиля из «своих конфигов» — то, что видит владелец. */
    val name: String = "",
    /** Текст `.conf` (или развёрнутый ключ Amnezia). */
    val confText: String = "",
    /** Собранные адреса для этого выхода (CIDR через запятую). */
    val cidrsCsv: String = "",
    /** Готовые списки категорий, из которых собраны адреса — чтобы пересобирать при обновлении. */
    val listIds: List<String> = emptyList(),
    /** Свои домены и подсети, добавленные вручную. */
    val customSites: String = "",
    /** Подключать ли этот выход при старте туннеля. */
    val enabled: Boolean = true,
    /** Собранные адреса в последний раз — когда. */
    val builtAtMs: Long = 0L
)
