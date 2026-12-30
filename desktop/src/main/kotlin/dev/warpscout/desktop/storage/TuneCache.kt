package dev.warpscout.desktop.storage

import dev.warpscout.core.config.WgConf
import dev.warpscout.core.model.Endpoint
import dev.warpscout.core.model.JunkProfile
import dev.warpscout.core.tune.CachedStart

/**
 * Правила быстрого старта подбора (1.10.78, перенесено из Android-беты 1.10.52.9).
 *
 * Зачем это отдельно от [DesktopSettings]: раньше быстрый старт брал `lastTuneEndpoint` из настроек
 * **безусловно** — ни срока, ни привязки к сети. Отсюда два тихих сценария:
 *  • точка проверялась месяц назад, адреса давно сменились, подбор всё равно начинал с неё;
 *  • точка найдена на домашнем Wi-Fi, а приложение открыли в мобильной сети/на другом провайдере —
 *    там она не работает, но «быстрый старт» честно пробовал именно её.
 *
 * Android решает это иначе и правильнее: кеш живёт сутки и только для того же вида сети. Здесь то же
 * самое, только вид сети — [NetworkIdentity.key] (Wi-Fi + SSID + шлюз), который уже используется для
 * запоминания стратегий ByeDPI. Кеш ничего не «назначает»: точка всё равно проходит настоящий
 * handshake и проверки, поэтому устаревший кеш не может протащить нерабочий конфиг — он лишь
 * избавляет от полного скана, когда и так всё работает.
 */
object TuneCache {

    /**
     * Дольше суток держать бессмысленно: адреса и блокировки за это время меняются (как в Android).
     * Точка старше — не ошибка, просто «не подсказка»: пусть идёт обычный полный подбор.
     */
    const val MAX_AGE_MS = 24L * 60 * 60 * 1000

    /** Топ-3 живут неделю: это замена «если текущая точка перестала работать», а не архив. */
    const val SHORTLIST_MAX_AGE_MS = 7L * 24 * 60 * 60 * 1000

    /**
     * Точка для быстрого старта или null.
     *
     * @param settings настройки, в которых лежит последний подбор
     * @param networkKey сеть **сейчас** (`NetworkIdentity.key`); null — сеть определить не удалось
     * @param nowMs текущее время (параметром — чтобы правило проверялось тестом без ожидания)
     * @param profiles профили шума текущего подбора: кеш не должен ссылаться на несуществующий
     */
    fun cachedStart(
        settings: DesktopSettings,
        networkKey: String?,
        profiles: List<JunkProfile> = emptyList(),
        nowMs: Long = System.currentTimeMillis()
    ): CachedStart? {
        val endpoint = settings.lastTuneEndpoint.trim()
        if (endpoint.isBlank()) return null
        if (settings.lastTuneAtMs <= 0L) return null
        if (nowMs - settings.lastTuneAtMs > MAX_AGE_MS) return null
        // Сеть неизвестна (нет шлюза, экзотическое подключение) — не гадаем и не подсказываем:
        // полный подбор в таком случае всё равно единственный честный вариант.
        if (networkKey.isNullOrBlank()) return null
        // Пустая метка = настройки до 1.10.78. Раньше кеш работал всегда, но теперь нет данных, к какой
        // сети он относился, — значит и подсказывать нечего.
        if (settings.lastTuneNetwork.isBlank()) return null
        if (settings.lastTuneNetwork != networkKey) return null
        if (settings.lastTuneJunk.isNotBlank() && profiles.isNotEmpty() &&
            profiles.none { it.name == settings.lastTuneJunk }
        ) {
            return null
        }
        val parsed = runCatching { parseEndpoint(endpoint) }.getOrNull() ?: return null
        return CachedStart(parsed, settings.lastTuneJunk)
    }

    /**
     * Почему кеш не подошёл — для журнала. Возвращает пустую строку, если подошёл (или кеша нет
     * вовсе: тогда объяснять нечего, идёт обычный подбор).
     */
    fun skipReason(
        settings: DesktopSettings,
        networkKey: String?,
        nowMs: Long = System.currentTimeMillis()
    ): String {
        if (settings.lastTuneEndpoint.isBlank()) return ""
        if (settings.lastTuneAtMs <= 0L) return ""
        val ageMs = nowMs - settings.lastTuneAtMs
        if (ageMs > MAX_AGE_MS) {
            val hours = ageMs / (60L * 60L * 1000L)
            return "прошлая точка проверялась ${hours} ч назад (больше суток назад) — начинаю полный подбор"
        }
        if (networkKey.isNullOrBlank()) return "сеть определить не удалось — быстрый старт пропускаю"
        if (settings.lastTuneNetwork.isBlank()) return ""
        if (settings.lastTuneNetwork != networkKey) {
            return "прошлая точка проверялась на другой сети — быстрый старт для неё здесь не подходит"
        }
        return ""
    }

    /**
     * `host:port` из настроек → точка. Разбор — тем же парсером, что и в ядре: свой разбор уже
     * разошёлся бы с ним на IPv6 и на «хост без порта» (`162.159.192.1` → порт 2408 по умолчанию).
     */
    fun parseEndpoint(text: String): Endpoint = WgConf.parseEndpoint(text)

    /** Живая ли запись топ-3: неделя — предел, как в Android. */
    fun shortlistEntryAlive(checkedAtMs: Long, nowMs: Long = System.currentTimeMillis()): Boolean {
        if (checkedAtMs <= 0L) return true // старые записи без отметки времени не выкидываем
        return nowMs - checkedAtMs <= SHORTLIST_MAX_AGE_MS
    }
}
