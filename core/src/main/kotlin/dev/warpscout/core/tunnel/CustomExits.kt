package dev.warpscout.core.tunnel

/**
 * Свои выходы (1.10.52.13): «это приложение — целиком через мой профиль WireGuard/AmneziaWG».
 *
 * Человек добавляет свои конфиги в «Мои конфиги» и назначает их приложениям (длинное нажатие на
 * приложение → «Выход…»). Назначение хранится парой «пакет → uuid профиля» ([AppExit.decodeCustom]/
 * [AppExit.encodeCustom]) — не номером профиля в списке: uuid не съезжает при удалении других
 * профилей. Подъёмом занимается сервис: на каждого уникального профиля из назначений поднимается
 * свой туннель (своя очередь [PacketQueueIn] в [TunDispatcher], рукав = 2 + слот), а таблица
 * [AppExitTable] получает правила [AppExit.ruleForSlot].
 *
 * Лимит [MAX_ACTIVE] держим осознанно низким: каждый активный свой выход — это постоянный поток +
 * data plane (поток чтения, keepalive'ы, NAT-таблица), и на телефоне счёт идёт на батарею и память.
 * Назначать профиль можно скольким угодно приложениям — лимит только на число *разных* активных
 * профилей. Выше лимита назначения сохраняются, но поднимаются первые [MAX_ACTIVE] — об этом
 * сервис пишет в журнал, а интерфейс показывает у назначенного выхода «не активен».
 */
object CustomExitSlots {
    const val MAX_ACTIVE = 3
}

/**
 * Раскладка назначений по активным слотам.
 *
 * Вход: [assigned] — «пакет → uuid» (из настроек), [knownIds] — профили, которые сейчас есть
 * в «Моих конфигах» (удалённый профиль поднимать нечем), [limit] — максимум активных выходов.
 * Порядок слотов детерминирован: uuid по алфавиту — чтобы одна и та же раскладка давала один и тот
 * же набор рукавов при перезапуске туннеля (журнал и правила в потоке тогда сопоставимы).
 */
class CustomExitPlan private constructor(
    /** uuid профиля → слот (0-based; рукав диспетчера = 2 + слот). */
    val slotById: Map<String, Int>,
    /** Имена профилей в порядке слотов — для журнала и таблицы приложений. */
    val names: List<String>,
    /** Пакеты, чей профиль удалён из «Моих конфигов» — они пойдут через основной выход. */
    val orphaned: Set<String>,
    /** Пакеты, чей профиль есть, но не влез в лимит активных выходов (тоже через основной). */
    val overflowed: Set<String>,
) {
    /** Активных выходов. */
    val size: Int get() = slotById.size

    companion object {
        fun of(
            assigned: Map<String, String>,
            knownIds: Set<String>,
            limit: Int = CustomExitSlots.MAX_ACTIVE,
            nameOf: (String) -> String,
        ): CustomExitPlan {
            val wanted = LinkedHashSet<String>()
            val orphaned = LinkedHashSet<String>()
            for ((pkg, uuid) in assigned) {
                if (uuid in knownIds) wanted += uuid else orphaned += pkg
            }
            val sorted = wanted.sorted()
            val active = sorted.take(limit.coerceAtLeast(0))
            val inactive = sorted.drop(limit.coerceAtLeast(0)).toSet()
            val overflowed = assigned.filterValues { it in inactive }.keys.toSet()
            val slotById = LinkedHashMap<String, Int>()
            active.forEachIndexed { i, uuid -> slotById[uuid] = i }
            return CustomExitPlan(slotById, active.map(nameOf), orphaned, overflowed)
        }
    }
}
