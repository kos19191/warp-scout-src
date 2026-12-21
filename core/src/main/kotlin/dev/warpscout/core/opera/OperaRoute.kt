package dev.warpscout.core.opera

import dev.warpscout.core.state.TunnelStatus

/**
 * Маршрут Opera VPN: код фактически активного выхода и решения ручной проверки.
 *
 * Зачем отдельно. Ползунок «Подключаться к Opera через WARP» — это ЖЕЛАЕМАЯ настройка, а живая
 * сессия может ещё работать по старому маршруту (настройки применяются при переподключении).
 * Раньше интерфейс показывал в состоянии активной сессии подпись из НАСТРОЙКИ — старое работающее
 * соединение выглядело как подтверждение новой настройки. Теперь сервис пишет в снимок код
 * фактически использованного маршрута ([TunnelStatus.operaVia]), а интерфейс по [needsReconnect]
 * честно говорит, что маршрут не переподключён.
 *
 * Коды — машинные ([TunnelStatus.OPERA_VIA_*]): тексты для человека живут в ресурсах и журнале,
 * чтобы состояние не зависело от языка интерфейса.
 */
object OperaRoute {

    /** Действие ручной проверки (см. `WarpVpnService.handleOperaCheck`). */
    enum class CheckAction {
        /** Через WARP, а основного туннеля нет — честная ошибка, не тихое прямое подключение. */
        FAIL_TUNNEL_DOWN,

        /** Live-поток того же режима прямо сейчас подключается — не дублируем, только разбудить. */
        REUSE_RUNNING,

        /** Новая проверка: смена ползунка/региона либо прошлая попытка уже не «подключается». */
        START_NEW,
    }

    /** Код маршрута по настройкам (для «желаемого») или по факту (для «активного»). */
    fun code(viaWarp: Boolean, upstreamProxyConfigured: Boolean): Int = when {
        viaWarp -> TunnelStatus.OPERA_VIA_WARP
        upstreamProxyConfigured -> TunnelStatus.OPERA_VIA_PROXY
        else -> TunnelStatus.OPERA_VIA_DIRECT
    }

    /** WARP-семейство: основной рукав WARP или автоматический второй выход — не прямое подключение. */
    fun isWarpFamily(code: Int): Boolean =
        code == TunnelStatus.OPERA_VIA_WARP || code == TunnelStatus.OPERA_VIA_SECOND

    /**
     * Активный маршрут не совпадает с настройкой: живая сессия по старому маршруту не
     * подтверждает новую настройку — нужно переподключение (или «Проверка» заново).
     * Исключение — WARP ↔ второй выход: это один и тот же туннель (второй выход внутри режима
     * «через WARP»), переподключения не требуется. Неизвестный активный маршрут (снимок старой
     * версии, проверка не ставила код) — ложной тревоги не поднимаем.
     */
    fun needsReconnect(desired: Int, active: Int): Boolean {
        if (desired == TunnelStatus.OPERA_VIA_UNKNOWN || active == TunnelStatus.OPERA_VIA_UNKNOWN) return false
        if (desired == active) return false
        if (isWarpFamily(desired) && isWarpFamily(active)) return false
        return true
    }

    /**
     * Что делать ручной проверке (порядок условий — как в оригинальном `handleOperaCheck`;
     * wake-блок живого потока — отдельно, через [shouldWakeLive]):
     *  1. режим «через WARP» без поднятого основного туннеля — [CheckAction.FAIL_TUNNEL_DOWN]:
     *     честная ошибка, без тихого прямого подключения;
     *  2. тот же режим при живом туннеле — [CheckAction.REUSE_RUNNING]: повтор не нужен,
     *     live-поток докрутит сессию сам (включая ретраи прошлой неудачной попытки);
     *  3. иначе — новая проверка ([CheckAction.START_NEW]): прямой режим (туннель не обязателен),
     *     смена ползунка или региона — старая сессия никогда не подтверждение новой настройки.
     */
    fun decideCheck(viaWarp: Boolean, tunnelUp: Boolean, sameParams: Boolean): CheckAction = when {
        viaWarp && !tunnelUp -> CheckAction.FAIL_TUNNEL_DOWN
        viaWarp && sameParams -> CheckAction.REUSE_RUNNING
        else -> CheckAction.START_NEW
    }

    /** Live-поток подключается к тем же параметрам, но ещё не готов — его надо разбудить. */
    fun shouldWakeLive(hasWorker: Boolean, liveReady: Boolean, sameParams: Boolean): Boolean =
        hasWorker && !liveReady && sameParams
}
