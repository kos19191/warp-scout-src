package dev.warpscout.app

import android.app.Activity
import dev.warpscout.core.model.WarpConfig
import dev.warpscout.core.tune.TunnelVerifier

/**
 * Мост к собственному туннелю. В сборке `scout` реализации нет (возвращается
 * [UnsupportedTunnelController]) — там конфигурация передаётся в AmneziaVPN.
 * В сборке `tunnel` работает [VpnTunnelController] поверх VpnService.
 */
interface TunnelController {
    companion object {
        const val REQUEST_VPN = 4211
    }

    val supported: Boolean
    val isUp: Boolean
    val status: String

    /** true — если разрешение на VPN уже выдано и туннель можно поднимать. */
    fun ensurePermission(activity: Activity): Boolean

    fun start(config: WarpConfig): Boolean
    fun stop()

    /**
     * Сервис держит туннель: он поднят, поднимается, переподключается или ждёт повтора. Пока это
     * так, кнопка предлагает «Выключить» — иначе туннель, который ждёт повтора, выключить было
     * нечем: кнопка звала «Включить», а сервис продолжал переподключаться сам.
     */
    val active: Boolean get() = isUp

    /** Свой туннель только что выключали или он в процессе закрытия (окно освобождения tun0 в ОС). */
    val recentlyClosing: Boolean get() = false

    /**
     * Выключить по просьбе человека. В отличие от [stop] (его зовут и перебор точек, и подбор
     * перед замерами) это решение «больше не включать самому»: переподключения и фоновый подбор
     * после него молчат, пока человек сам не нажмёт «Включить».
     */
    fun stopByUser() = stop()

    /**
     * Поднять и дождаться реального handshake. Возвращает true только если туннель действительно
     * работает — «сервис запущен» и «туннель поднят» это разные вещи, и врать про второе нельзя.
     * [waitMs] — сколько ждём; причина отказа потом читается в [lastError] и [debugDump].
     */
    fun startAndAwait(config: WarpConfig, waitMs: Int = 20000): Boolean = start(config)

    /**
     * То же, но с отменой: [isCancelled] спрашивается всё время ожидания, и при `true` ожидание
     * обрывается сразу, а не по истечении [waitMs]. Туннель гасит тот, кто отменил.
     *
     * [requestedAt] — когда человек начал подключение. Если после этого туннель выключили вручную
     * (плитка, «Отключить» в уведомлении), сервис такой старт пропустит: он опоздал.
     */
    fun startAndAwait(config: WarpConfig, waitMs: Int, requestedAt: Long, isCancelled: () -> Boolean): Boolean =
        startAndAwait(config, waitMs)

    // MASQUE H2/TCP выключен в beta4-10.44: объявления в интерфейсе больше нет. Пустое
    // объявление оставлять нельзя — иначе любой новый код снова позовёт путь, которого нет.
//    /**
//     * Поднять резервный Cloudflare MASQUE H2/TCP напрямую (когда UDP-подбор или перебор точек не
//     * дал рабочего результата, а включён учёт белых списков). Возвращает true после подтверждения
//     * двустороннего IP-трафика.
//     */
//    fun startMasqueAndAwait(
//        allowedIps: String,
//        dns: List<String>,
//        mtu: Int,
//        waitMs: Int = 15000,
//        requestedAt: Long = 0L,
//        isCancelled: () -> Boolean = { false },
//    ): Boolean = false

    /** Верификация доступности ресурсов из-под туннеля; null — если туннеля нет. */
    fun verifier(): TunnelVerifier? = null

    /** Последняя понятная причина отказа, если она была. */
    fun lastError(): String? = null

    /** Журнал этапов туннеля — то, что просят прислать в issue. */
    fun debugDump(): String = ""

    /**
     * Ждём, пока прошлая сессия действительно завершится. Без этого переподключение (смена точки,
     * изменение настроек, «Отключить» + «Подключить») упирается в «уже поднимается»: сервис
     * асинхронный, и старый подъём ещё жив.
     */
    fun waitStopped(timeoutMs: Int): Boolean = true

    /**
     * Проверить точку, не трогая работающий туннель: одна-две инициации handshake с отдельного
     * сокета в процессе сервиса. Возвращает `TunnelStatus.PROBE_*` или -1 — ответа не дождались
     * (сервис занят или туннеля нет), тогда переключаемся как обычно.
     */
    fun probe(endpoint: String, timeoutMs: Int): Int = -1

    /**
     * Попросить сервис проверить связь через туннель (запрос к Cloudflare и к Telegram). Итог
     * приходит в снимке состояния: `linkWeb`, `linkTg`, `linkMs`.
     */
    fun requestLinkCheck() {}

    /**
     * Попросить сервис замерить скорость через туннель полной загрузкой (до 10 МБ / 6 с). Итог
     * приходит в снимке состояния: `speedState`, `speedKbps`, `speedPingMs`.
     */
    fun requestSpeedTest() {}

    /** Обновить текущее foreground-уведомление после изменения его значка в настройках. */
    fun refreshNotification() {}

    /** Адреса второго выхода обновились: сервис меняет таблицу на лету, не переподключаясь. */
    fun reloadSecondRoutes() {}

    /**
     * План обхода DPI (новая «Проверить DPI») или его переключатель поменялись (с 1.10.49-beta3): сервис
     * меняет план на лету, а если обхода в сессии не было — переподключается, чтобы его включить.
     */
    fun reloadDpi() {}

    /**
     * Ответ на вопрос «пустить Telegram через второй выход?» с экрана (с 1.10.36): [switch] —
     * «Переключить», иначе «Оставить». Обычно отвечают кнопкой уведомления; экран спрашивает сам,
     * только если уведомления выключены.
     */
    fun answerTelegram(switch: Boolean) {}

    /** Применить настройки локального LAN/Wi-Fi прокси на лету (без перезапуска туннеля). */
    fun reloadLanProxy() {}

    /** Сбросить счётчики подключённых устройств LAN-прокси в оперативной памяти. */
    fun resetLanProxyStats() {}

    /** Проверить подключение к выходу Opera VPN (через WARP или напрямую по текущей настройке). */
    fun requestOperaCheck() {}
}

class UnsupportedTunnelController : TunnelController {
    override val supported: Boolean get() = false
    override val isUp: Boolean get() = false
    override val status: String get() = "Туннеля в этой сборке нет"
    override fun ensurePermission(activity: Activity): Boolean = false
    override fun start(config: WarpConfig): Boolean = false
    override fun startAndAwait(config: WarpConfig, waitMs: Int): Boolean = false
    override fun stop() {}
    override fun lastError(): String? = "в этой сборке туннеля нет: собирай flavor tunnel"
}
