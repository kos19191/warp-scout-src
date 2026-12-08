package dev.warpscout.app.tunnel

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import dev.warpscout.app.ConfigShortlist
import dev.warpscout.app.EndpointMemory
import dev.warpscout.app.NoiseMemory
import dev.warpscout.app.R
import dev.warpscout.app.SiteMemory
import dev.warpscout.app.TelegramChoiceMemory
import dev.warpscout.app.TunnelDebug
import dev.warpscout.core.config.SplitRoutes
import dev.warpscout.core.config.WgConf
import dev.warpscout.core.crypto.Crypto
import dev.warpscout.core.dpi.DpiPlan
import dev.warpscout.core.dpi.DpiRelay
import dev.warpscout.core.dpi.DpiServices
import dev.warpscout.core.dpi.DpiTrick
import dev.warpscout.core.junk.JunkLibrary
import dev.warpscout.core.junk.SelfstealSniPool
import dev.warpscout.core.lists.AllowLists
import dev.warpscout.core.lists.AppServices
import dev.warpscout.core.lists.ProtonFree
import dev.warpscout.core.model.AddrFamily
import dev.warpscout.core.model.Endpoint
import dev.warpscout.core.model.JunkChunk
import dev.warpscout.core.model.JunkProfile
import dev.warpscout.core.model.Verdict
import dev.warpscout.core.model.WarpConfig
import dev.warpscout.core.net.EndpointPool
import dev.warpscout.core.net.EndpointSpec
import dev.warpscout.core.net.ExitSite
import dev.warpscout.core.net.NetSettings
import dev.warpscout.core.net.TcpSocketFactory
import dev.warpscout.core.net.SpeedTest
import dev.warpscout.core.net.TelegramChoice
import dev.warpscout.core.net.TelegramMedia
import dev.warpscout.core.net.UdpSocketFactory
import dev.warpscout.core.net.WarpDefaults
import dev.warpscout.core.net.WgProber
import dev.warpscout.core.state.ServiceSettings
import dev.warpscout.core.state.TunnelStatus
import dev.warpscout.core.tune.NoiseBook
import dev.warpscout.core.tunnel.DataGate
import dev.warpscout.core.tunnel.DataPlane
import dev.warpscout.core.tunnel.ExitRouter
import dev.warpscout.core.tunnel.PacketQueueIn
import dev.warpscout.core.tunnel.SharedPacketOut
import dev.warpscout.core.tunnel.TunDispatcher
import dev.warpscout.core.tunnel.SocketUdpChannel
import dev.warpscout.core.tunnel.TcpChannel
import dev.warpscout.core.tunnel.AppExit
import dev.warpscout.core.tunnel.AppExitTable
import dev.warpscout.core.tunnel.AppAuto
import dev.warpscout.core.tunnel.MasqueTransport
import dev.warpscout.core.tunnel.AwgChannel
import dev.warpscout.core.tunnel.ExitNat
import dev.warpscout.core.tunnel.InnerUdpChannel
import dev.warpscout.core.tunnel.NatPacketIn
import dev.warpscout.core.tunnel.NatPacketOut
import dev.warpscout.core.tunnel.PacketMath
import dev.warpscout.core.tunnel.TapPacketOut
import dev.warpscout.core.tunnel.TcpGuard
import dev.warpscout.core.tunnel.SecondRetry
import dev.warpscout.core.tunnel.UdpChannel
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

object WarpVpnServiceCompanion {
    /** Живой экземпляр сервиса в этом процессе (см. onCreate). */
    @Volatile
    internal var live: WarpVpnService? = null

    /**
     * Соединения приложений через tun (с 1.10.50-beta1, см. TcpGuard): один на процесс — соединения
     * переживают и переподключение, и новый экземпляр сервиса.
     */
    internal val tcpGuard = TcpGuard()

    /** Сеть, на которой туннель последний раз поднялся (Network.networkHandle; 0 — не поднимался). */
    @Volatile
    internal var lastUpNetHandle = 0L

    /** Сколько держать прежний tun, если новый так и не поднялся (см. parkTun). */
    internal const val PARK_MAX_MS = 20_000L

    /** Подбор сервиса не даёт телефону уснуть не дольше этого (см. startRescue). */
    internal const val RESCUE_WAKE_MS = 120_000L

    /** Сколько соединений за раз спрашиваем у системы, чьи они (по ~1 мс каждое). */
    internal const val MAX_RESET_LOOKUPS = 64

    /** Сбросы по ходу сессии — в журнал не больше стольких. */
    internal const val REACTIVE_SAY_LIMIT = 5

    const val ACTION_START = "dev.warpscout.app.tunnel.START"
    const val ACTION_STOP = "dev.warpscout.app.tunnel.STOP"

    /** Проверить точку рядом с работающим туннелем (см. handleProbe). */
    const val ACTION_PROBE = "dev.warpscout.app.tunnel.PROBE"

    /** Проверить связь через туннель (см. handleCheckRequest). */
    const val ACTION_CHECK = "dev.warpscout.app.tunnel.CHECK"

    /** Тихая ночная диагностика Wi-Fi в beta 1.10.50-beta2. */
    const val ACTION_WIFI_DIAGNOSTIC = "dev.warpscout.app.tunnel.WIFI_DIAGNOSTIC"

    /** Поднять последнюю рабочую конфигурацию: после загрузки и обновления (см. TunnelAutoStart). */
    const val ACTION_AUTOSTART = "dev.warpscout.app.tunnel.AUTOSTART"

    /** Замерить скорость через туннель полной загрузкой (см. handleSpeedRequest). */
    const val ACTION_SPEED = "dev.warpscout.app.tunnel.SPEED"

    /** Адреса второго выхода обновились: сменить таблицу на лету (см. handleSecondRoutes). */
    const val ACTION_SECOND_ROUTES = "dev.warpscout.app.tunnel.SECOND_ROUTES"

    /** План обхода DPI или его переключатель поменялись (с 1.10.49-beta3, см. handleDpiReload). */
    const val ACTION_DPI_RELOAD = "dev.warpscout.app.tunnel.DPI_RELOAD"

    /** Ответ на вопрос про Telegram (с 1.10.36, см. handleTelegramAnswer): «Переключить» / «Оставить». */
    const val ACTION_TG_SWITCH = "dev.warpscout.app.tunnel.TG_SWITCH"
    const val ACTION_TG_STAY = "dev.warpscout.app.tunnel.TG_STAY"

    /** Сеть, о которой задан вопрос про Telegram. */
    const val EXTRA_NET = "net"

    /** Старт для проверки в подборе: без автозамера скорости (подбор мерит сам). */
    const val EXTRA_QUIET = "quiet"

    /** Внутренний код «адрес замера вне туннеля» для SpeedTest.Result.state. */
    internal const val SPEED_BYPASS_CODE = 99
    const val EXTRA_CONF = "conf"
    const val EXTRA_ENDPOINT = "endpoint"
    const val EXTRA_PROBE_ID = "probeId"
    const val EXTRA_REASON = "reason"

    /** STOP по просьбе человека: после него автоматика туннель не включает. */
    const val EXTRA_BY_USER = "byUser"

    /**
     * Когда человек начал подключение (мс). Если туннель после этого выключили вручную, старт
     * опоздал и пропускается — см. onStartCommand.
     */
    const val EXTRA_REQUESTED_AT = "requestedAt"
    internal const val CHANNEL = "warpscout.tunnel.quiet"
    internal const val LEGACY_CHANNEL = "warpscout.tunnel"
    internal const val NOTIF_ID = 4200

    /** Уведомление с вопросом про Telegram (с 1.10.36): своё, не туннельное. */
    internal const val NOTIF_ASK_ID = 4201

    /** Уведомление «Telegram закреплён за WARP, а медиа не грузится» (с 1.10.44-beta1). */
    internal const val NOTIF_TG_NOTE_ID = 4202

    /** Не чаще раза в 6 часов — об одном и том же. */
    internal const val TG_PINNED_WARN_GAP_MS = 6 * 60 * 60_000L

    /** Страны второго выхода, далёкие от серверов Telegram в Амстердаме (с 1.10.44-beta1). */
    internal val TG_FAR_COUNTRIES = setOf("US", "CA", "MX", "JP", "SG")

    /** Пометка проверки связи «ответ пришёл, но не через WARP» — по ней узнаём «трафик мимо туннеля». */
    internal const val BYPASS_WARP_NOTE = "ответ пришёл мимо WARP"

    /** Ночная диагностика: первые 10 минут после подъёма, затем раз в полчаса. */
    internal const val WIFI_DIAGNOSTIC_FIRST_MS = 10 * 60_000L
    internal const val WIFI_DIAGNOSTIC_INTERVAL_MS = 30 * 60_000L
    internal const val WIFI_DIAGNOSTIC_WAKE_MS = 45_000L
    internal const val WIFI_DIAGNOSTIC_BYTES = 128 * 1024
    internal const val WIFI_DIAGNOSTIC_REQUEST = 4203

    /** «Трафик мимо туннеля» переподнимаем не чаще раза в 15 минут (с 1.10.44-beta1). */
    internal const val BYPASS_HEAL_GAP_MS = 15 * 60_000L

    /** Замер после подъёма не повторяем, если на той же точке и сети он был так недавно и прошёл (с 1.10.44-beta1). */
    internal const val UP_SPEED_GAP_MS = 10 * 60_000L

    fun start(context: Context, config: WarpConfig, requestedAt: Long = 0L, quiet: Boolean = false) =
        startWithText(context, WgConf.render(config), requestedAt, quiet)

    /**
     * Запуск готовым текстом конфига. Нужен плитке быстрых настроек: она не собирает конфиг
     * заново, а берёт последний использованный ([Prefs.lastConfigText]) — то есть ровно то,
     * что в последний раз реально работало.
     */
    fun startWithText(context: Context, text: String, requestedAt: Long = 0L, quiet: Boolean = false) {
        // Новая попытка: результат прежней не должен влиять на неё. Без этого интерфейс
        // успевал прочитать старое «туннель работает» или «сдался» из предыдущего снимка и
        // делал вывод по устаревшим данным. Здесь это покрывает все пути запуска: кнопку,
        // плитку, верификацию из-под туннеля и перебор точек.
        TunnelState.forgetAttempt()
        val intent = Intent(context, WarpVpnService::class.java).apply {
            action = ACTION_START
            putExtra(EXTRA_CONF, text)
            if (requestedAt > 0L) putExtra(EXTRA_REQUESTED_AT, requestedAt)
            if (quiet) putExtra(EXTRA_QUIET, true)
        }
        // startForegroundService из фона на Android 12+ может быть запрещён
        // (ForegroundServiceStartNotAllowedException). Тогда пробуем обычный startService:
        // он тоже поднимет сервис, а startForeground мы вызываем сами в onStartCommand.
        val first = runCatching { context.startForegroundService(intent) }
        if (first.isFailure) {
            val why = first.exceptionOrNull()
            TunnelState.status = "сервис не запустился: ${why?.message}"
            TunnelDebug.error("сервис не запустился: ${why?.javaClass?.simpleName} ${why?.message}")
            dev.warpscout.app.CrashLog.note(
                context, "startForegroundService отказал: ${why?.javaClass?.simpleName}: ${why?.message}"
            )
            runCatching { context.startService(intent) }
                .onFailure { TunnelState.status = "сервис не запустился: ${it.message}" }
        }
    }

    /**
     * Попросить проверить точку рядом с работающим туннелем. Обычный startService: зовёт его
     * открытый экран, и требования «уведомление за 5 с» у такой команды нет.
     */
    fun probe(context: Context, endpoint: String, id: Long): Boolean = runCatching {
        context.startService(
            Intent(context, WarpVpnService::class.java).apply {
                action = ACTION_PROBE
                putExtra(EXTRA_ENDPOINT, endpoint)
                putExtra(EXTRA_PROBE_ID, id)
            }
        )
        true
    }.getOrDefault(false)

    /** Попросить проверить связь через туннель (итог придёт в снимке состояния). */
    fun requestLinkCheck(context: Context) {
        runCatching {
            context.startService(Intent(context, WarpVpnService::class.java).apply { action = ACTION_CHECK })
        }
    }

    /** Попросить полный замер скорости через туннель (итог придёт в снимке состояния). */
    fun requestSpeedTest(context: Context) {
        runCatching {
            context.startService(Intent(context, WarpVpnService::class.java).apply { action = ACTION_SPEED })
        }
    }

    /** Сообщить сервису, что адреса второго выхода обновились (см. handleSecondRoutes). */
    fun reloadSecondRoutes(context: Context) {
        runCatching {
            context.startService(Intent(context, WarpVpnService::class.java).apply { action = ACTION_SECOND_ROUTES })
        }
    }

    /** Сообщить сервису, что план обхода DPI или его переключатель поменялись (см. handleDpiReload). */
    fun reloadDpi(context: Context) {
        runCatching {
            context.startService(Intent(context, WarpVpnService::class.java).apply { action = ACTION_DPI_RELOAD })
        }
    }

    /** Ответ на вопрос про Telegram с экрана (уведомления выключены — см. MainActivity.maybeAskTelegram). */
    fun answerTelegram(context: Context, switch: Boolean) {
        runCatching {
            context.startService(Intent(context, WarpVpnService::class.java).apply {
                action = if (switch) ACTION_TG_SWITCH else ACTION_TG_STAY
            })
        }
    }

    /**
     * Автоподъём (загрузка телефона, обновление приложения). Решение «поднимать ли» сервис
     * перепроверяет сам: выключенный вручную туннель не включится и отсюда.
     */
    fun autoStart(context: Context, reason: String) {
        val intent = Intent(context, WarpVpnService::class.java).apply {
            action = ACTION_AUTOSTART
            putExtra(EXTRA_REASON, reason)
        }
        val first = runCatching { context.startForegroundService(intent) }
        if (first.isFailure) {
            val why = first.exceptionOrNull()
            TunnelDebug.error("автоподъём: сервис не запустился: ${why?.javaClass?.simpleName} ${why?.message}")
        }
    }

    /** Сервис сдался (ошибка/таймаут) — ждать больше нечего. */
    fun gaveUp(): Boolean = TunnelState.gaveUp

    /** Причина, по которой сдался. */
    fun failureReason(): String? = TunnelState.error

    fun stop(context: Context, byUser: Boolean = false) {
        runCatching {
            context.startService(
                Intent(context, WarpVpnService::class.java).apply {
                    action = ACTION_STOP
                    putExtra(EXTRA_BY_USER, byUser)
                }
            )
        }
    }

    /** Ждём, пока сервис реально освободится: следующий старт иначе упрётся в «уже поднимается». */
    fun waitDown(timeoutMs: Int): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (!TunnelState.busy) return true
            Thread.sleep(50)
        }
        return !TunnelState.busy
    }

    /**
     * Поднять и дождаться handshake (для проверки ресурсов из-под туннеля). [isCancelled] —
     * «Остановить подбор»: ожидание прерывается сразу, а не по истечении всего окна.
     */
    fun startAndWait(
        context: Context,
        config: WarpConfig,
        timeoutMs: Int,
        isCancelled: () -> Boolean = { false }
    ): Boolean {
        start(context, config, quiet = true)
        val deadline = System.currentTimeMillis() + timeoutMs.coerceAtLeast(2000)
        while (System.currentTimeMillis() < deadline && !isCancelled()) {
            if (TunnelState.up) return true
            Thread.sleep(200)
        }
        stop(context)
        return false
    }

}
