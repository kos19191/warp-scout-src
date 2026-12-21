package dev.warpscout.core.tunnel

import dev.warpscout.core.state.ServiceSettings

/**
 * Строгая изоляция исключённых приложений (переключатель в настройках, по умолчанию выключен).
 *
 * Зачем. Обычный `addDisallowedApplication`/`addAllowedApplication` — ядерные правила по uid:
 * пакеты исключённого приложения не должны попадать в tun. Но ядерный список ставится один раз
 * при подъёме туннеля по uid, а uid на Android пересоздаются (переустановка, обновление), правила
 * могут отставать от реальности. Эта проверка — второй, пакетный контроль на том же месте, где
 * диспетчер уже спрашивает систему о владельце соединения
 * (`ConnectivityManager.getConnectionOwnerUid`, Android 10+): соединение, чей владелец не входит
 * в разрешённый список (или входит в список исключений), блокируется.
 *
 * Что это НЕ гарантирует (и не должно объявляться как гарантия):
 *  • это не «невидимость VPN» — пакеты в tun видит только наш сервис, но факт наличия VPN
 *    системные API отдают всем приложениям;
 *  • проверка работает только там, где система называет владельца (Android 10+ и живой сокет):
 *    если владелец неизвестен — пакет пропускается (политика UNKNOWN = ALLOW), иначе ломались бы
 *    короткие соединения и системный трафик;
 *  • решение принимается на уровне uid: приложения с общим uid неразличимы — как и в самих
 *    ядерных правилах;
 *  • ICMP и другие протоколы вне TCP/UDP без владельца не спрашиваются и проходят как раньше.
 *
 * Политика по режимам ([ServiceSettings.appsMode]):
 *  • APPS_EXCEPT («все, кроме выбранных»): uid, чей пакет входит в [excluded] → DROP;
 *  • APPS_ONLY («только выбранные»): uid, чей пакет не входит в [allowed] → DROP
 *    (пакет из списка исключений здесь не нужен — в туннель по конфигу не должен попасть никто);
 *  • APPS_ALL: объект не создаётся — исключений нет, проверка не нужна.
 */
class StrictIsolation(
    /** [ServiceSettings.APPS_ONLY] или [ServiceSettings.APPS_EXCEPT]. */
    val mode: Int,
    /** Режим «только выбранные»: пакеты, разрешённые в туннеле (результат [AppSplit.plan]). */
    val allowed: Set<String>,
    /** Режим «кроме выбранных»: пакеты, которые не должны попадать в туннель ([AppSplit.plan]). */
    val excluded: Set<String>,
) {
    enum class Verdict {
        /** Владелец разрешён — пакет идёт обычным порядком. */
        ALLOW,

        /** Владелец из списка исключений (или вне списка в режиме «только выбранные») — блок. */
        DROP,

        /** Система не назвала владельца — пропускаем (см. политику в докстринге). */
        UNKNOWN,
    }

    /**
     * Вердикт по соединению.
     *
     * @param ownerUid uid владельца из `getConnectionOwnerUid`; меньше нуля — система не ответила.
     * @param packagesOf uid → пакеты этого uid (у общих uid их несколько); null — неизвестно.
     */
    fun verdict(ownerUid: Int, packagesOf: (Int) -> Array<String>?): Verdict {
        if (ownerUid < 0) return Verdict.UNKNOWN
        val pkgs = try {
            packagesOf(ownerUid)
        } catch (_: Exception) {
            null
        }
        if (pkgs == null || pkgs.isEmpty()) return Verdict.UNKNOWN
        return when (mode) {
            ServiceSettings.APPS_EXCEPT ->
                if (pkgs.any { it in excluded }) Verdict.DROP else Verdict.ALLOW
            ServiceSettings.APPS_ONLY ->
                if (pkgs.any { it in allowed }) Verdict.ALLOW else Verdict.DROP
            else -> Verdict.ALLOW
        }
    }

    /** Короткая строка для журнала: режим и размеры списков (без имён пакетов). */
    fun describe(): String = when (mode) {
        ServiceSettings.APPS_ONLY -> "только выбранные: ${allowed.size} пакетов"
        ServiceSettings.APPS_EXCEPT -> "кроме выбранных: ${excluded.size} пакетов"
        else -> "режим без исключений"
    }

    companion object {
        /**
         * Нужна ли таблица выхода в этой сессии РАДИ ОДНОЙ строгой изоляции — независимо от того,
         * есть ли второй/custom/Opera-выходы (обычный WARP) или включён основной Proton.
         *
         * Это та самая причина, которой раньше не было в шлюзе `buildAppExits`: переключатель
         * мог быть включён, но таблица не создавалась и проверки не было. Единственное место,
         * где считается «проверка возможна» до построения плана; сам план — в `AppSplit.plan`
         * (пустой план — объект не создаётся, см. `buildAppExits`).
         *
         * @param strictEnabled настройка `ServiceSettings.strictIsolation`
         * @param appsMode режим захвата: при [ServiceSettings.APPS_ALL] исключений нет — нечего проверять
         * @param sdkInt версия Android: владелец соединения система называет с Android 10 (API 29)
         */
        fun wanted(strictEnabled: Boolean, appsMode: Int, sdkInt: Int): Boolean =
            strictEnabled && appsMode != ServiceSettings.APPS_ALL && sdkInt >= 29
    }
}
