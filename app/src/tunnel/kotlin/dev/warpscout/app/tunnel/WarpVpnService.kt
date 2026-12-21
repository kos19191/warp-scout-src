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
import dev.warpscout.app.CustomExitConfigs
import dev.warpscout.app.EndpointMemory
import dev.warpscout.app.Lang
import dev.warpscout.app.NoiseMemory
import dev.warpscout.app.NetworkDiagnostics
import dev.warpscout.app.R
import dev.warpscout.app.SiteMemory
import dev.warpscout.app.TelegramChoiceMemory
import dev.warpscout.app.TunnelLaneComparisonBridge
import dev.warpscout.app.TunnelDebug
import dev.warpscout.app.Prefs
import dev.warpscout.app.KeyVault
import dev.warpscout.core.config.SplitRoutes
import dev.warpscout.core.config.WgConf
import dev.warpscout.core.crypto.Crypto
import dev.warpscout.core.dpi.DpiPlan
import dev.warpscout.core.dpi.DpiRelay
import dev.warpscout.core.proxy.ProxyLink
import dev.warpscout.core.dpi.DpiServices
import dev.warpscout.core.dpi.DpiTrick
import dev.warpscout.core.junk.AwgJunk
import dev.warpscout.core.junk.JunkLibrary
import dev.warpscout.core.junk.withJunkSet
import dev.warpscout.core.lists.AllowLists
import dev.warpscout.core.lists.AppServices
import dev.warpscout.core.lists.ProtonFree
import dev.warpscout.core.model.AddrFamily
import dev.warpscout.core.model.Endpoint
import dev.warpscout.core.model.JunkChunk
import dev.warpscout.core.model.JunkProfile
import dev.warpscout.core.model.Verdict
import dev.warpscout.core.model.WarpAccount
import dev.warpscout.core.model.WarpConfig
import dev.warpscout.core.net.EndpointPool
import dev.warpscout.core.net.EndpointSpec
import dev.warpscout.core.net.ExitSite
import dev.warpscout.core.net.NetSettings
import dev.warpscout.core.keys.KeySource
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
import dev.warpscout.core.tunnel.TetherProbe
import dev.warpscout.core.tunnel.TunDispatcher
import dev.warpscout.core.tunnel.SocketUdpChannel
import dev.warpscout.core.tunnel.AppExit
import dev.warpscout.core.tunnel.AppExitTable
import dev.warpscout.core.tunnel.AppAuto
import dev.warpscout.core.tunnel.AwgChannel
import dev.warpscout.core.tunnel.CustomExitPlan
import dev.warpscout.core.tunnel.CustomExitSlots
import dev.warpscout.core.tunnel.ExitNat
import dev.warpscout.core.tunnel.InnerUdpChannel
import dev.warpscout.core.tunnel.NatPacketIn
import dev.warpscout.core.tunnel.NatPacketOut
import dev.warpscout.core.tunnel.PacketMath
import dev.warpscout.core.tunnel.TapPacketOut
import dev.warpscout.core.tunnel.TcpGuard
import dev.warpscout.core.tunnel.SecondRetry
import dev.warpscout.core.tunnel.StrictIsolation
import dev.warpscout.core.tunnel.UdpChannel
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * Собственный туннель: VpnService + data plane из `:core` (handshake AWG, transport-пакеты,
 * keepalive, счётчики). Чужой бэкенд не нужен: AWG отличается от WireGuard только мусором перед
 * инициацией, а его отправляет тот же [DataPlane].
 *
 * С 1.10.27 есть в обеих сборках: код и манифест туннеля общие (см. app/build.gradle.kts).
 */
class WarpVpnService : VpnService() {

    /**
     * Сервис живёт в отдельном процессе, и всё, что в прежней однопроцессной сборке делал интерфейс,
     * здесь надо подключать заново.
     *
     * Это не формальность: без [TunnelStatusPublisher] процесс сервиса не писал ни снимка состояния,
     * ни уведомления о нём — интерфейс не видел ровно ничего. Снаружи это выглядело так: «точка
     * 1/5, через 5 секунд handshake не завершился (этап: )», все точки подряд, подключиться
     * невозможно, хотя туннель при этом мог подниматься. Три строки ниже — не прогресс ради
     * прогресса, а условие работоспособности.
     */
    override fun onCreate() {
        super.onCreate()
        runCatching { dev.warpscout.app.CrashLog.install(this) }
        runCatching { dev.warpscout.app.TunnelDebug.attach(this) }
        // Пульс процесса туннеля (beta4-10.26): если сервис закроют снаружи, в журнале останутся
        // последние секунды — память, потоки и стек главного потока, если он завис. Ровно то, чего
        // не хватало по ночному выключению: «работало и пропало» без единой строки.
        runCatching {
            dev.warpscout.app.LifeBeat.tag = "сервис"
            // Раз в полминуты, а не в две: сервис работает всю ночь, и журнал не должен состоять
            // из одних пульсов — последних тридцати секунд для разбора хватает. Отметка главного
            // потока при таком шаге идёт раз в 7,5 с, а не раз в секунду (beta4-10.33).
            dev.warpscout.app.LifeBeat.start(this, intervalMs = 30_000L)
        }
        // «Выключил сам» помнит снимок, а не память процесса. Новый процесс сервиса (после
        // остановки, обновления, убийства системой) иначе первым же снимком стёр бы эту отметку —
        // и фоновый подбор решил бы, что туннель можно включать.
        //
        // Читаем ДО запуска публикации: публикатор сразу пишет снимок нового процесса (всё по
        // нулям), и чтение после него могло увидеть уже этот пустой снимок — отметка «выключил
        // сам» терялась. По этому же снимку автоподъём решает, был ли туннель включён.
        runCatching {
            dev.warpscout.app.status.TunnelStatusBus.read(this)?.let { previous ->
                bootSnapshot = previous
                if (previous.stoppedByUser) TunnelState.stoppedByUser = true
                if (previous.stoppedByUserAt > TunnelState.stoppedByUserAt) {
                    TunnelState.stoppedByUserAt = previous.stoppedByUserAt
                }
            }
        }
        runCatching { TunnelStatusPublisher.start(this) }
        // Первая строка журнала: по ней видно, что процесс сервиса вообще запустился.
        runCatching {
            // Сборка — в той же строке: мелкие доправки пересобирают ту же версию поверх, и по
            // журналу иначе не понять, стоит ли уже свежая сборка.
            dev.warpscout.app.TunnelDebug.stage(
                "сервис запущен, процесс ${android.os.Process.myPid()}, сборка " +
                    "${dev.warpscout.app.BuildConfig.VERSION_NAME} · ${dev.warpscout.app.BuildConfig.BUILD_REV}"
            )
        }
        if (TunnelState.status.isBlank()) {
            TunnelState.phase = dev.warpscout.core.state.TunnelStatus.PHASE_STARTING
            TunnelState.status = getString(R.string.notif_starting)
        }
        TunnelStatusPublisher.request(urgent = true)
        // В процессе живёт ровно один экземпляр сервиса. Новый система создаёт только после
        // onDestroy прежнего — значит, если прежний ещё «жив», про него забыли все, кроме него
        // самого. Такой экземпляр закрываем: в журнале 6-й диагностики их было до трёх сразу, и на
        // каждую смену сети каждый поднимал свой туннель на том же ключе.
        val previous = live
        live = this
        if (previous != null && previous !== this && !previous.destroyed) {
            runCatching {
                dev.warpscout.app.TunnelDebug.stage(
                    "в процессе остался прежний экземпляр сервиса ${System.identityHashCode(previous)} — закрываю его"
                )
            }
            Thread({ runCatching { previous.retire() } }, "warpscout-retire").apply { isDaemon = true }.start()
        }
    }

    /**
     * Снимок, оставшийся от прошлого процесса сервиса (прочитан в onCreate до первой публикации).
     * По нему перезапуск системой и «Постоянный VPN» решают, был ли туннель включён.
     */
    @Volatile
    private var bootSnapshot: dev.warpscout.core.state.TunnelStatus? = null

    private var plane: DataPlane? = null
    // MASQUE TCP выключен в beta4-10.44 (см. закомментированные startMasqueDataPath и
    // scheduleMasqueFallback ниже): отдельного CONNECT-IP data plane и паузы повтора больше нет.
    /** Второй выход (другой сервер): свой data plane и сокет, если включён. */
    private var plane2: DataPlane? = null
    /** Сколько раз туннель переподнимался сам: переподключения — главный подозреваемый в расходе. */
    private val reconnects = java.util.concurrent.atomic.AtomicInteger(0)
    /** Отметка процессорного времени: по разнице видно, сколько стоила работа туннеля. */
    @Volatile
    private var cpuMarkMs: Long = android.os.Process.getElapsedCpuTime()

    /** Заряд на прошлую строку статистики: по нему видно расход за интервал. */
    @Volatile
    private var batteryMark = -1

    /** Число переподключений на прошлую строку статистики. */
    @Volatile
    private var reconnectMark = 0

    // ---------------------------------------------------------------- модем и энергия
    // «LTE быстро съедает батарею» — вопрос, на который нельзя ответить, глядя только на процент
    // заряда: непонятно, тратится он на наш туннель, на другие приложения или на сам модем,
    // который в плохой сети просыпается и перестраивается. Поэтому в строку статистики добавляем
    // ровно те цифры, по которым это различимо:
    //   ток          — сколько телефон берёт из батареи прямо сейчас (мА, минус = разряд);
    //   израсходовано— сколько мА·ч ушло за интервал (по счётчику заряда, если он есть);
    //   модем        — сколько байт и пакетов реально прошло через мобильный интерфейс;
    //   смен сети    — сколько раз менялась сеть (для модема это дорогое событие);
    //   перестройки  — сколько раз система сообщала об изменении параметров сети
    //                  (полоса, качество): на LTE это след того, что модем переключается.

    /** Отметка счётчика заряда (микроампер-часы) на прошлую строку статистики. */
    @Volatile
    private var chargeMark = -1L

    /** Байты и пакеты через мобильный интерфейс на прошлую строку статистики. */
    @Volatile
    private var modemBytesMark = -1L
    @Volatile
    private var modemPacketsMark = -1L

    /** Сколько раз менялась сеть и её параметры (накопительно). */
    private val netChanges = java.util.concurrent.atomic.AtomicInteger(0)
    private val capsChanges = java.util.concurrent.atomic.AtomicInteger(0)
    @Volatile
    private var netChangesMark = 0
    @Volatile
    private var capsChangesMark = 0

    /** Отметки процессорного времени по потокам: разница между строками статистики. */
    private val threadCpuMarks = java.util.concurrent.ConcurrentHashMap<String, Long>()

    /**
     * Цифры для строки статистики: процессорное время за интервал и число переподключений.
     * Без них «батарея садится» — это разговор о догадках; с ними видно, виноват горячий путь
     * (много cpu при малом трафике) или переподключения (много попыток за час).
     */
    private fun vitalsLine(): String {
        val now = android.os.Process.getElapsedCpuTime()
        val delta = (now - cpuMarkMs).coerceAtLeast(0L)
        cpuMarkMs = now
        // Переподключения — тоже за интервал: накопленное число за час само по себе ничего не
        // объясняет, а вот «5 переподключений за 5 минут» — это уже диагноз.
        val recon = reconnects.get()
        val reconDelta = recon - reconnectMark
        reconnectMark = recon
        val base = "cpu ${delta / 1000} с за интервал, переподключений $reconDelta"
        // Какая сеть была в эти минуты и горел ли экран: на мобильной сети каждое пробуждение
        // модема стоит несравнимо дороже, чем на Wi-Fi, и без этих двух слов журнал не объясняет,
        // почему один и тот же час стоит по-разному.
        val radio = tunnelRadio
        val env = "сеть ${netKind()}${if (radio.isEmpty()) "" else "·$radio"}, экран ${if (isScreenOn()) "вкл" else "выкл"}" +
            batteryText().let { if (it.isEmpty()) "" else ", $it" } +
            energyText().let { if (it.isEmpty()) "" else ", $it" }
        val threads = threadCpuLine()
        // Кто ушёл во второй выход по правилу приложения за интервал (с 1.10.44-beta1): по этой части
        // строки видно, ходит ли TikTok через второй выход на самом деле и сколько.
        val usage = runCatching { dispatcher?.appExits?.secondUsageText(sinceLast = true).orEmpty() }.getOrDefault("")
        // Обход DPI в туннеле (с 1.10.49-beta3): сколько соединений шло напрямую с приёмом — с начала сессии.
        val dpi = runCatching {
            (dispatcher?.tap as? DpiRelay)?.let { r ->
                if (r.opened.get() == 0L) "" else "обход DPI: напрямую ${r.viaDirect.get()}, через туннель ${r.viaTunnel.get() + r.fallbacks.get()}, сейчас ${r.active}"
            }.orEmpty()
        }.getOrDefault("")
        val tail = (if (threads.isBlank()) "" else ", $threads") + (if (usage.isBlank()) "" else ", во второй выход (вверх): $usage") +
            (if (dpi.isBlank()) "" else ", $dpi")
        // Тихий подбор для Wi-Fi проверяем здесь: строка статистики пишется раз в ~5 минут и при
        // погашенном экране. Сама проверка — в своём потоке: этот поток — таймер data plane.
        if (screenOffAt > 0L && !quietScanRunning) {
            Thread({
                runCatching { maybeQuietScan() }
                // Поиск выхода за рубежом (с 1.10.34) — если тихий подбор не начался.
                if (!quietScanRunning) runCatching { maybeAbroadSearch() }
            }, "warpscout-quiet-check").apply { isDaemon = true }.start()
        }
        return "$base, $env$tail"
    }

    /** Вид активной сети одним словом — для строки статистики. */
    private fun netKind(): String = runCatching {
        val cm = getSystemService(android.net.ConnectivityManager::class.java)
            ?: return@runCatching "неизвестно"
        val caps = cm.getNetworkCapabilities(cm.activeNetwork ?: return@runCatching "нет сети")
            ?: return@runCatching "неизвестно"
        when {
            caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
            caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR) -> "мобильная"
            caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_ETHERNET) -> "Ethernet"
            else -> "другая"
        }
    }.getOrDefault("неизвестно")

    /**
     * Заряд и его изменение за интервал.
     *
     * Это связывает журнал с той самой кривой расхода, на которую смотрит человек: видно не «cpu 12 с»,
     * а «заряд 74% (−2% за 5 мин)» — и сразу понятно, потратились эти два процента на туннель или
     * на что-то ещё. Значение берём из системного «липкого» сообщения о батарее: оно всегда есть,
     * отдельный приёмник регистрировать не нужно, расход нулевой.
     */
    private fun batteryText(): String = runCatching {
        val sticky = registerReceiver(
            null,
            android.content.IntentFilter(android.content.Intent.ACTION_BATTERY_CHANGED)
        )
        val level = sticky?.getIntExtra(android.os.BatteryManager.EXTRA_LEVEL, -1) ?: -1
        val scale = sticky?.getIntExtra(android.os.BatteryManager.EXTRA_SCALE, 100) ?: 100
        if (level < 0 || scale <= 0) return@runCatching ""
        val pct = level * 100 / scale
        val prev = batteryMark
        batteryMark = pct
        if (prev < 0) "заряд $pct%" else {
            val diff = pct - prev
            "заряд $pct% (${if (diff > 0) "+" else ""}$diff% за интервал)"
        }
    }.getOrDefault("")

    /**
     * Энергетика и модем за интервал.
     *
     * Зачем это в журнале. Пока в строке статистики был только процент заряда, разговор
     * «LTE быстро есть батарею, может, приложение ни при чём» упирался в догадки. Теперь видно:
     *   • «ток 380 мА, израсходовано 32 мА·ч, модем 3.1 МБ» — телефон реально жжёт, и через
     *     модем шли мегабайты: виноват трафик (наш или чужой — видно по «вверх/вниз» туннеля);
     *   • «ток 380 мА, израсходовано 32 мА·ч, модем 40 КБ, перестройки 12» — трафика нет, а
     *     модем дёргается: это сеть и модем, а не туннель;
     *   • «ток 90 мА, модем 0 Б» — туннель в простое почти ничего не стоит.
     *
     * Ничего секретного не читаем: только счётчики батареи и сетевых интерфейсов, которые
     * система и так показывает в настройках. Прав на это не требуется; если прошивка закрывает
     * `/sys`, остаются системные API и цифры просто будут чуть грубее.
     */
    private fun energyText(): String {
        val parts = StringBuilder()
        val ma = currentMa()
        if (ma != 0) parts.append("ток ${kotlin.math.abs(ma)} мА${if (ma < 0) " разряд" else " заряд"}")
        runCatching { chargeText() }.getOrNull()?.let {
            if (it.isNotEmpty()) {
                if (parts.isNotEmpty()) parts.append(", ")
                parts.append(it)
            }
        }
        runCatching { modemText() }.getOrNull()?.let {
            if (it.isNotEmpty()) {
                if (parts.isNotEmpty()) parts.append(", ")
                parts.append(it)
            }
        }
        val nc = netChanges.get()
        val dc = nc - netChangesMark
        netChangesMark = nc
        val cc = capsChanges.get()
        val dcc = cc - capsChangesMark
        capsChangesMark = cc
        if (parts.isNotEmpty()) parts.append(", ")
        parts.append("смен сети $dc, перестроек $dcc")
        return parts.toString()
    }

    /** Ток батареи в мА (минус — разряд). Система отдаёт микроамперы, часть прошивок — милли. */
    private fun currentMa(): Int {
        val raw = runCatching {
            val bm = getSystemService(android.content.Context.BATTERY_SERVICE) as? android.os.BatteryManager
            bm?.getIntProperty(android.os.BatteryManager.BATTERY_PROPERTY_CURRENT_NOW) ?: 0
        }.getOrDefault(0)
        val value = if (raw != 0 && raw != Int.MIN_VALUE) raw else sysfsLong("current_now")?.toInt() ?: 0
        if (value == 0) return 0
        val ma = if (kotlin.math.abs(value) > 10_000) value / 1000 else value
        return ma.coerceIn(-20_000, 20_000)
    }

    /** Сколько мА·ч ушло с прошлой строки статистики — по счётчику заряда, если он есть. */
    private fun chargeText(): String {
        val now = chargeMicroAh()
        if (now <= 0) return ""
        val prev = chargeMark
        chargeMark = now
        if (prev <= 0 || now > prev) return ""
        return "израсходовано ${(prev - now) / 1000} мА·ч"
    }

    private fun chargeMicroAh(): Long {
        val v = runCatching {
            val bm = getSystemService(android.content.Context.BATTERY_SERVICE) as? android.os.BatteryManager
            bm?.getIntProperty(android.os.BatteryManager.BATTERY_PROPERTY_CHARGE_COUNTER) ?: 0
        }.getOrDefault(0)
        if (v > 0) return v.toLong()
        return sysfsLong("charge_counter") ?: -1L
    }

    /** Байты и пакеты, прошедшие через мобильный интерфейс, с прошлой строки статистики. */
    private fun modemText(): String {
        val counters = modemCounters()
        val bytesNow = counters?.first ?: mobileTrafficTotal()
        if (bytesNow < 0) return ""
        val prevBytes = modemBytesMark
        modemBytesMark = bytesNow
        if (prevBytes < 0 || bytesNow < prevBytes) return ""
        // Мобильный интерфейс сменился (rmnet_data0 → rmnet_data1), и сумма счётчиков прыгнула: за
        // пять минут через модем 2 ГБ не проходят — это не трафик, строку пропускаем.
        if (bytesNow - prevBytes > 2L * 1024 * 1024 * 1024) {
            modemPacketsMark = counters?.second ?: -1L
            return ""
        }
        val text = StringBuilder("модем ${humanBytes(bytesNow - prevBytes)}")
        val packetsNow = counters?.second ?: -1L
        if (packetsNow >= 0) {
            val prevPackets = modemPacketsMark
            modemPacketsMark = packetsNow
            if (prevPackets >= 0 && packetsNow >= prevPackets) {
                text.append("/${packetsNow - prevPackets} пакетов")
            }
        }
        return text.toString()
    }

    /**
     * Счётчики мобильных интерфейсов из `/sys`. Это единственное место, где видно работу самого
     * модема: сколько байт и пакетов он реально передал, независимо от того, кто их породил —
     * наш туннель, чужое приложение или служебный трафик сети.
     */
    private fun modemCounters(): Pair<Long, Long>? = runCatching {
        val dirs = java.io.File("/sys/class/net").listFiles() ?: return@runCatching null
        var bytes = 0L
        var packets = 0L
        var seen = 0
        for (d in dirs) {
            val name = d.name
            val mobile = name.startsWith("rmnet") || name.startsWith("ccmni") ||
                name.startsWith("pdp") || name.startsWith("wwan") || name.startsWith("v4-rmnet")
            if (!mobile) continue
            val rx = readLong(java.io.File(d, "statistics/rx_bytes"))
            val tx = readLong(java.io.File(d, "statistics/tx_bytes"))
            val rp = readLong(java.io.File(d, "statistics/rx_packets"))
            val tp = readLong(java.io.File(d, "statistics/tx_packets"))
            if (rx == null && tx == null && rp == null && tp == null) continue
            seen++
            bytes += (rx ?: 0L) + (tx ?: 0L)
            packets += (rp ?: 0L) + (tp ?: 0L)
        }
        if (seen == 0) null else bytes to packets
    }.getOrNull()

    private fun readLong(f: java.io.File): Long? = runCatching {
        if (!f.canRead()) null else f.readText().trim().toLong()
    }.getOrNull()

    private fun sysfsLong(name: String): Long? = runCatching {
        java.io.File("/sys/class/power_supply/battery/$name").readText().trim().toLong()
    }.getOrNull()

    /** Запасной вариант, если `/sys` закрыт: системные счётчики мобильного трафика. */
    private fun mobileTrafficTotal(): Long {
        val rx = android.net.TrafficStats.getMobileRxBytes()
        val tx = android.net.TrafficStats.getMobileTxBytes()
        if (rx < 0 || tx < 0) return -1
        return rx + tx
    }

    private fun humanBytes(b: Long): String = when {
        b < 1024L -> "$b Б"
        b < 1024L * 1024 -> "${b / 1024} КБ"
        b < 1024L * 1024 * 1024 -> String.format(java.util.Locale.US, "%.1f МБ", b / 1048576.0)
        else -> String.format(java.util.Locale.US, "%.2f ГБ", b / 1073741824.0)
    }

    /** Экран включён? Читается из того же места, что и для keepalive. */
    private fun isScreenOn(): Boolean = runCatching {
        (getSystemService(android.content.Context.POWER_SERVICE) as android.os.PowerManager).isInteractive
    }.getOrDefault(true)

    /**
     * Процессорное время **по потокам** за интервал — чтобы следующий разбор журнала не начинался
     * с догадок. «cpu 377 с» говорит, что виноват процесс, но не кто внутри него: читатель сокета,
     * пересылка, таймеры или публикация состояния. Здесь видно имя потока и его вклад.
     *
     * Тики `/proc` считаются сотыми долями секунды (USER_HZ = 100 на Android), поэтому 1 тик = 10 мс.
     */
    private fun threadCpuLine(): String {
        val ticks = readThreadCpu() ?: return ""
        val parts = StringBuilder()
        for ((key, total) in ticks) {
            val prev = threadCpuMarks[key] ?: total
            threadCpuMarks[key] = total
            val name = key.substringAfter('|', key)
            val deltaMs = (total - prev) * 10
            if (deltaMs >= 1_000) parts.append(name).append(' ').append(deltaMs / 1000).append(" с; ")
        }
        return if (parts.isEmpty()) "" else "потоки: ${parts.toString().trimEnd(' ', ';')}"
    }

    /** Имя потока → суммарное процессорное время в тиках. null — /proc недоступен. */
    private fun readThreadCpu(): Map<String, Long>? {
        val files = java.io.File("/proc/self/task").listFiles() ?: return null
        val out = HashMap<String, Long>()
        for (task in files) {
            val stat = runCatching { java.io.File(task, "stat").readText() }.getOrNull() ?: continue
            // Второе поле (имя потока) может содержать пробелы, поэтому режем по последней скобке:
            // дальше идут ровные поля, и utime/stime — 11-е и 12-е из них.
            val tail = stat.substringAfterLast(')').trim().split(' ')
            val utime = tail.getOrNull(11)?.toLongOrNull() ?: continue
            val stime = tail.getOrNull(12)?.toLongOrNull() ?: 0L
            val name = runCatching { java.io.File(task, "comm").readText().trim() }.getOrNull().orEmpty()
            // Ключ — номер потока, а не имя. Ядро отдаёт `comm` обрезанным до 15 символов, и три
            // потока «warpscout-tunnel-in/-out/-timers» превращались в один ключ: цифры в строке
            // статистики перезаписывали друг друга и показывали разницу между разными потоками.
            if (name.isNotEmpty()) out["${task.name}|$name"] = utime + stime
        }
        return out
    }
    private var worker2: Thread? = null
    private var secondSocket: DatagramSocket? = null
    /** Разделитель пакетов между выходами: tun читает только он. */
    private var dispatcher: TunDispatcher? = null

    private val lanProxyLock = Any()
    @Volatile
    private var lanProxyServer: dev.warpscout.core.lan.LanProxyServer? = null
    /** Маршруты tun этой сессии (после excludeLan) — их проверяет строгий режим LAN-прокси. */
    @Volatile
    private var lanRoutesCache: dev.warpscout.core.tunnel.ExitRouter? = null

    /**
     * Свои выходы приложений этой сессии (с 1.10.52.13, см. CustomExitPlan): слот → data plane,
     * поток и канал-внутри-WARP. Сокет напрямую держит сам data plane (его канал закрывает).
     * Под замком [life]; живут ровно эту сессию туннеля.
     */
    private val customPlanes = HashMap<Int, DataPlane>()
    private var xraySession: dev.warpscout.app.XrayRuntime.Session? = null
    private val customWorkers = HashMap<Int, Thread>()
    private val customInner = HashMap<Int, InnerUdpChannel>()

    /** Выход Opera VPN этой сессии (1.10.51.2-opera-draft): под замком [life]. */
    private var operaRelay: dev.warpscout.core.opera.OperaTcpRelay? = null
    private var operaWorker: Thread? = null
    private val operaWake = Object()
    private val operaCheckGen = java.util.concurrent.atomic.AtomicLong(0L)
    private val operaControlSockets = java.util.concurrent.ConcurrentHashMap.newKeySet<Socket>()
    private val operaSessions = java.util.concurrent.ConcurrentHashMap<String, dev.warpscout.core.opera.OperaSession>()
    @Volatile
    private var operaForeignSession: dev.warpscout.core.opera.OperaSession? = null
    private val operaCachedApiIps = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()
    private val operaCacheLoaded = java.util.concurrent.atomic.AtomicBoolean(false)
    private val operaCacheLock = Any()
    private val operaPrewarmStarted = java.util.concurrent.atomic.AtomicBoolean(false)
    private val operaPrewarmCooldownUntil = java.util.concurrent.ConcurrentHashMap<String, Long>()
    private val opera502ByLogin = java.util.concurrent.ConcurrentHashMap<String, java.util.concurrent.ConcurrentHashMap<String, Long>>()
    private val operaLiveReady = java.util.concurrent.atomic.AtomicBoolean(false)
    @Volatile
    private var operaLiveRegion: String = ""
    @Volatile
    private var operaLiveViaWarp: Boolean = true
    @Volatile
    private var operaLivePeerLabel: String = ""
    @Volatile
    private var operaDirectApiTrickId: String? = null
    @Volatile
    private var operaDirectProxyProfileId: String? = null
    private val operaDirectApiByNet = java.util.concurrent.ConcurrentHashMap<String, String>()
    private val operaDirectProxyByNet = java.util.concurrent.ConcurrentHashMap<String, String>()
    @Volatile
    private var operaWarpApiTrickId: String? = null
    @Volatile
    private var operaWarpProfileId: String? = null
    @Volatile
    private var operaWarpSecondSite: String = ""
    @Volatile
    private var operaFullTunnel: Boolean = true
    @Volatile
    private var operaRoutesCache: ExitRouter? = null

    /**
     * Диспетчер со вторым выходом. С 1.10.49-beta3 диспетчер бывает и с одним выходом — ради обхода DPI
     * (см. dpiSetup); всё, что про второй выход (Telegram, автовыбор, адреса), смотрит только сюда.
     */
    private val secondDispatcher: TunDispatcher? get() = dispatcher?.takeIf { it.multiLane }

    /**
     * Прежний tun на время переподключения (с 1.10.50-beta1, см. parkTun). Под замком [life].
     *
     * Раньше переподключение закрывало tun до того, как откроется новый, и Android на эти 0,2–3 с снимал
     * VPN: приложения видели «сеть пропала — появилась», и Telegram успевал открыть соединения напрямую
     * через оператора, которые потом уходили в новый туннель с чужим адресом и молчали (журнал 26.11,
     * 21:15: tun закрыт в 21:15:44.5, новый — в 21:15:47.9). Теперь прежний tun живёт, пока не открыт новый:
     * Android передаёт маршруты новому интерфейсу на месте, сеть VPN для приложений не пропадает.
     */
    private var parkedTun: ParcelFileDescriptor? = null
    private var parkedAt = 0L

    /** Номер сессии TcpGuard для этого tun (см. TcpGuard.sessionBegin). Под замком [life]. */
    private var guardSession = 0L

    /**
     * Зонд раздачи этой сессии (с 1.10.52, бета) и его хук в TcpGuard: [TetherProbe] смотрит,
     * попадает ли в tun трафик устройств за точкой доступа. Итог пишется в журнал при закрытии
     * сессии (см. closeAll). Под замком [life].
     */
    private var tetherProbe: TetherProbe? = null
    private var tetherProbeHook: ((ByteArray, Int, Int) -> Unit)? = null

    /** Ожидание повтора второго выхода (см. waitSecondRetry): включённый экран будит его раньше. */
    private val secondRetryLock = Object()
    private var secondRetryKick = false

    /** Не повторять уведомление о недоступном Proton до успешного восстановления второго выхода. */
    @Volatile
    private var protonDownNotified = false

    private var tun: ParcelFileDescriptor? = null
    private var worker: Thread? = null
    private var udpSocket: DatagramSocket? = null
    private val stopped = java.util.concurrent.atomic.AtomicBoolean(false)

    /**
     * Номер попытки подъёма. Поток подъёма, который начался до «Отключить», обязан увидеть, что
     * его эпоха устарела, и выйти, не трогая tun/сокет/plane: иначе он закрывал бы файловые
     * дескрипторы уже следующей сессии — ровно то, из-за чего «после выключения больше не включается».
     */
    private val epoch = java.util.concurrent.atomic.AtomicInteger(0)

    /**
     * Экземпляр закрыт системой (onDestroy) — с этого момента он не имеет права ничего поднимать.
     *
     * Без этого флага в процессе копились «призраки». Поток подъёма, начавшийся до onDestroy,
     * доходил до startVpn уже после него: заново регистрировал слежение за сетью и поднимал tun.
     * Система проверяет только UID, поэтому tun выдавала, а сам сервис создавала заново через
     * привязку («сервис запущен» сразу после «tun получен» — в журнале так 11 раз). Старый
     * экземпляр жил дальше сам по себе, и на смену сети отвечали уже несколько туннелей сразу.
     */
    @Volatile
    private var destroyed = false

    /**
     * Туннель нужен: был старт, и не было ни «Отключить», ни окончательного отказа. Вся
     * автоматика (смена сети, медленный повтор, ожидание сети, включённый экран) работает только
     * при нём — иначе она поднимала бы туннель, который никто не просил.
     */
    @Volatile
    private var wanted = false

    /**
     * Замок владения ресурсами попытки: tun, сокеты, data plane. Закрытие (closeAll) и «вступление
     * во владение» в startVpn идут под ним, поэтому между проверкой «попытка ещё наша» и
     * присваиванием не может вклиниться ни onDestroy, ни «Отключить», ни новая попытка.
     */
    private val life = Any()

    /**
     * Поколение отложенного ожидания: медленный повтор или ожидание сети. Каждое новое ожидание,
     * новый старт, удачный подъём и остановка увеличивают его, и прежнее ожидание тихо гаснет.
     * Раньше каждый вызов заводил свой поток: к 23:14 «медленный повтор 2…5 из 12» шли пачкой, и
     * каждый заводил ещё один.
     */
    private val waitGen = java.util.concurrent.atomic.AtomicInteger(0)

    /** Эпоха plane, уже сообщившего о своей смерти: второй и следующие отчёты не нужны. */
    private val fatalEpoch = java.util.concurrent.atomic.AtomicInteger(-1)

    /**
     * Точки, промолчавшие в текущем цикле перебора. Мёртвыми их записываем, только когда в этом же
     * цикле поднялась другая точка: молчание само по себе ничего не доказывает — так же молчит и
     * пропавшая сеть (в журнале 18:14 шесть точек подряд за 18 с).
     */
    private val cycleSilent = java.util.Collections.synchronizedList(ArrayList<String>())
    /** Причины отказов точек этого цикла (1.10.52.13): по ним диагностика «сеть режет UDP». */
    private val cycleReasons = java.util.Collections.synchronizedList(ArrayList<String>())
    /** Адрес:порт каждой отказавшей точки цикла (1.10.52.13): общий порт — тоже подсказка о UDP. */
    private val cyclePorts = java.util.Collections.synchronizedList(ArrayList<Int>())

    /** Какие точки уже пробовали в этом цикле — для честной строки «не ответила ни одна из N». */
    private val cycleTried = java.util.Collections.synchronizedSet(LinkedHashSet<String>())

    /** В этом цикле уже переключались на запасной профиль шума (до полного подбора). */
    @Volatile
    private var cycleSwitchedNoise = false

    /** Приёмник «экран включён»: когда туннель лежит и ждёт паузы, это повод попробовать сразу. */
    private var screenReceiver: android.content.BroadcastReceiver? = null

    @Volatile
    private var lastScreenRetryAt = 0L

    /** Идёт подъём или уже работает — второй запуск (плитка, кнопка, шторка) игнорируем. */
    @Volatile
    private var starting = false

    /** Текст конфига, которым поднят туннель: по нему же переподнимаем после смены сети. */
    @Volatile
    private var lastConfigText: String? = null
    @Volatile
    private var lastStartId: Int = 0

    /**
     * Слежение за «настоящей» сетью (без VPN). Раньше это жило в MainActivity — и в фоне, когда
     * экран погашен или активити уничтожена, не работало вовсе: переключение Wi-Fi ↔ мобильные
     * оставляло мёртвый UDP-сокет, туннель молчал, а замочек в шторке продолжал висеть.
     * Теперь наблюдатель живёт в сервисе — он существует всё время работы туннеля.
     */
    private var netCallback: android.net.ConnectivityManager.NetworkCallback? = null

    /** Сеть, через которую поднимали туннель: с ней сравниваем, чтобы не перезапускаться зря. */
    @Volatile
    private var baselineNetwork: android.net.Network? = null

    /** Сеть менялась — значит, туннель нужно переподнять, даже если новой сети пока нет. */
    @Volatile
    private var networkChanged = false

    @Volatile
    private var lastNetRestartAt: Long = 0L

    /** Сколько раз подряд не удалось переподнять туннель после смены сети (максимум 3). */
    @Volatile
    private var netRestartAttempts: Int = 0

    /** Идёт переподъём после смены сети: в этом режиме сервис не снимает себя при неудаче. */
    @Volatile
    private var autoRebind: Boolean = false

    /**
     * Текущий старт пришёл не из перебора в интерфейсе (плитка, автоподъём, возврат после подбора):
     * за него следующую точку берёт сам сервис (см. superviseStart). Перебор в интерфейсе шлёт
     * отметку начала подключения и меняет точки сам — тогда сервис при отказе снимает себя, как раньше.
     */
    @Volatile
    private var selfDrivenStart: Boolean = false

    /** Сеть поменялась повторно, пока шла пауза — перезапустимся сразу после неё. */
    @Volatile
    private var netRestartPending: Boolean = false

    /**
     * Времена автоматических переподъёмов. Ограничение нужно, чтобы «мёртвая» сеть не превратилась
     * в бесконечный цикл handshake'ов: за ночь такой цикл и радио, и процессор держит занятыми
     * (в статистике батареи это потом выглядит как «приложения нет, а батарея села»).
     */
    private val autoRestartTimes = ArrayDeque<Long>()

    /** Не больше стольких автоперезапусков за окно [AUTO_RESTART_WINDOW_MS]. */
    private val AUTO_RESTART_LIMIT = 6
    private val AUTO_RESTART_WINDOW_MS = 10 * 60_000L

    /**
     * Медленный режим после серии неудач: попытка раз в 5 минут, всего до часа.
     *
     * Компромисс между «сдались навсегда» (человек не знает, что остался без туннеля) и
     * «долбим сеть бесконечно» (батарея). 12 попыток по три пакета — это меньше, чем одно
     * обновление ленты, а шанс подняться самому после смены соты или возврата сети есть.
     */
    private val SLOW_RETRY_EVERY_MS = 5 * 60_000L
    private val SLOW_RETRY_LIMIT = 12

    /**
     * Сколько ждём тишины после события сети, прежде чем перезапускаться.
     *
     * Переключение Wi-Fi ↔ LTE приходит пачкой из трёх-четырёх событий, и склеить их надо — но не
     * четырьмя секундами, как было раньше: событие «сеть появилась» внутри паузы отодвигало старт
     * на всю паузу, и переподключение занимало 5–8 секунд вместо одной. 700 мс хватает, чтобы не
     * перезапуститься дважды и не потерять ни одного события.
     */
    private val NET_QUIET_MS = 700L

    /** Исходы ожидания попытки: поднялся / провалился / не дождались. */
    private val ATTEMPT_UP = 1
    private val ATTEMPT_FAILED = 0
    private val ATTEMPT_TIMEOUT = -1

    /**
     * Сколько раз подряд меняли точку входа, так и не подняв туннель.
     *
     * Считать надо отдельно от [netRestartAttempts]: смена точки — это не «ещё одна попытка того
     * же», а новая информация (эта точка мертва). Но и бесконечно бегать по кругу нельзя: если
     * сеть не пропускает WARP вообще, каждая точка будет молчать, и перебор съест батарею.
     */
    private var rotationsSinceUp = 0
    private val MAX_ROTATIONS = 6

    /** Переход на другую точку получает свежий бюджет быстрых попыток, иначе сработает «10 мин». */
    @Volatile
    private var forceFastRetry = false

    /**
     * Порядок перебора точек на текущий цикл переподключения и позиция в нём.
     *
     * Не просто очередь из настроек: первой идёт текущая точка, второй — та, что работала на
     * такой же сети (см. [EndpointMemory]). Адреса WARP не универсальны: на Wi-Fi живёт один,
     * на мобильной — другой, и без этого порядка сервис каждый раз тратил попытку на «чужую».
     */
    private var failoverOrder: List<String> = emptyList()
    private var failoverPos = -1

    /** Вид сети, на которой мы поднимались: Wi-Fi / мобильная / Ethernet. Для памяти точек. */
    @Volatile
    private var lastNetKind: String = ""

    /**
     * Тип мобильной связи сети туннеля: «LTE», «H+», «H»… (с 1.10.40, см. NetIdentity.radioOf); пусто —
     * Wi-Fi или неизвестно. Меняется и без смены сети: телефон переходит LTE → H+ на той же сети.
     */
    @Volatile
    private var tunnelRadio: String = ""

    /** Пояснения про медленную связь, уже написанные на этом типе связи (чтобы не на каждом подъёме). */
    private val slowRadioSaid = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()

    /** Уже ждём возвращения сети, чтобы поднять туннель самой (см. [scheduleRevive]). */
    @Volatile
    private var reviving = false

    /** Сколько медленных попыток уже сделано (сбрасывается при успехе). */
    @Volatile
    private var slowRetries = 0

    /** Вид сети, под который построен [failoverOrder]: другая сеть — повод построить его заново. */
    private var failoverNet: String = ""

    // ── дозор: пробы соседних точек, пока туннель работает ─────────────────────
    //
    // Зачем. Очередь перебора собирается при подключении и дальше не обновляется. Если точка из
    // неё успела умереть, при аварии сервис тратит на неё целую попытку — в журнале это «порт
    // закрыт (ICMP port unreachable)» или «сервер молчит» и 12–20 секунд без интернета. Дозор
    // узнаёт заранее: живую точку ставит в перебор сразу за текущей, мёртвую — в конец.
    //
    // Почему сессия не страдает. Проба — одна инициация handshake с отдельного UDP-сокета,
    // выведенного из туннеля через protect(). Транспортных пакетов проба не шлёт, а сервер
    // WireGuard переходит на новую сессию только по первому такому пакету — текущая остаётся
    // текущей. Если сервер всё же перенёс наш адрес на сокет пробы, его сразу возвращает
    // внеочередной keepalive (DataPlane.keepaliveNow). И страховка: если сессия оборвётся вскоре
    // после пробы, дозор выключается до перезапуска сервиса (см. [sentryBanned]).

    /** Период обхода. Радио и так просыпается на keepalive каждые 60–120 с — это капля. */
    private val SENTRY_EVERY_MS = 12 * 60_000L

    /** Первый обход — не сразу: в первые минуты после подъёма приложения переподключаются сами. */
    private val SENTRY_FIRST_MS = 3 * 60_000L

    /** Сколько считать точку живой после удачной пробы. */
    private val SENTRY_FRESH_MS = 30 * 60_000L

    /** Сколько помнить, что точка мертва; потом она снова «неизвестна» и идёт в свою очередь. */
    private val SENTRY_DEAD_MS = 60 * 60_000L

    /** Итог обхода: проверять нечего / что-то узнали / одни ошибки сокета. */
    private val SENTRY_IDLE = 0
    private val SENTRY_INFO = 1
    private val SENTRY_ERRORS = 2

    @Volatile
    private var sentryThread: Thread? = null

    /** Пробы этой сессии упираются в ошибки сокета — дозор молчит до следующего подъёма. */
    @Volatile
    private var sentryOff = false

    /** Сессия оборвалась вскоре после пробы — дозор выключен до перезапуска сервиса. */
    @Volatile
    private var sentryBanned = false

    /** Когда ушла последняя проба: по ней видно, не совпала ли с ней смерть сессии. */
    @Volatile
    private var lastSentryProbeAt = 0L

    /** Позиция «второй» пробы: по кругу, чтобы со временем проверить всю очередь. */
    private var sentryPos = 0

    /** Что дозор знает о точке: когда отвечала, сколько раз подряд не ответила и когда. */
    private data class SentryMark(val okAt: Long = 0L, val fails: Int = 0, val failAt: Long = 0L)

    /** Ключ — «вид сети|адрес:порт»: точка, живая на Wi-Fi, может молчать на мобильной. */
    private val sentryMarks = java.util.concurrent.ConcurrentHashMap<String, SentryMark>()

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // Проверка точки и проверка связи приходят обычным startService от открытого экрана, а не
        // startForegroundService: требования «покажи уведомление за 5 с» у них нет. Обрабатываем
        // их раньше всего остального — иначе уведомление на миг сменилось бы на «Поднимаю туннель…»
        // у работающего туннеля.
        if (intent?.action == ACTION_REFRESH_NOTIFICATION) {
            if (plane == null && !starting && !TunnelState.wanted) {
                runCatching { stopSelf(startId) }
                return START_NOT_STICKY
            }
            postNotificationNow(TunnelState.status)
            return START_STICKY
        }
        if (intent?.action == ACTION_PROBE) {
            handleProbe(intent, startId)
            return START_NOT_STICKY
        }
        if (intent?.action == ACTION_CHECK) {
            handleCheckRequest(startId)
            return START_NOT_STICKY
        }
        if (intent?.action == ACTION_WIFI_DIAGNOSTIC) {
            handleWifiDiagnostic(startId)
            return START_NOT_STICKY
        }
        if (intent?.action == ACTION_SPEED) {
            handleSpeedRequest(startId)
            return START_NOT_STICKY
        }
        if (intent?.action == ACTION_TUNNEL_LANE_SPEED_COMPARISON) {
            handlePinnedSpeedComparison(
                intent.getStringExtra(EXTRA_SPEED_COMPARISON_ID).orEmpty(),
                intent.getIntExtra(EXTRA_SPEED_COMPARISON_LANE, -1),
                startId,
            )
            return START_NOT_STICKY
        }
        if (intent?.action == ACTION_SECOND_ROUTES) {
            handleSecondRoutes(startId)
            return START_NOT_STICKY
        }
        if (intent?.action == ACTION_DPI_RELOAD) {
            handleDpiReload(startId)
            return START_NOT_STICKY
        }
        if (intent?.action == ACTION_LAN_PROXY_RELOAD) {
            handleLanProxyReload(startId)
            return START_NOT_STICKY
        }
        if (intent?.action == ACTION_LAN_PROXY_RESET) {
            handleLanProxyReset(startId)
            return START_NOT_STICKY
        }
        if (intent?.action == ACTION_OPERA_CHECK) {
            handleOperaCheck(startId)
            return START_NOT_STICKY
        }
        // Ответ на вопрос про Telegram (с 1.10.36): кнопка уведомления или окно на экране. Приходит
        // обычным startService, как проверки выше: туннель не трогаем и не поднимаем.
        if (intent?.action == ACTION_TG_SWITCH || intent?.action == ACTION_TG_STAY) {
            handleTelegramAnswer(intent, startId)
            return START_NOT_STICKY
        }
        // ГЛАВНОЕ ПРАВИЛО ANDROID: после startForegroundService() сервис обязан вызвать
        // startForeground() примерно за 5 секунд, иначе процесс убивают с
        // ForegroundServiceDidNotStartInTimeException — без записи в журнал, и туннель умирает
        // вместе с процессом. Поэтому объявляем себя foreground САМЫМ ПЕРВЫМ действием, до любых
        // проверок и ветвлений: раньше это происходило в потоке подъёма (после создания сокета)
        // или только в одной из ветвей — и на переподключениях пяти секунд не хватало.
        val foregroundOk = runCatching { postNotificationNow(getString(R.string.notif_starting)) }.isSuccess
        if (!foregroundOk) {
            val why = TunnelState.status
            TunnelDebug.error("startForeground не удался: $why")
            dev.warpscout.app.CrashLog.note(this, "startForeground отказал: $why")
        }

        // Остановка обрабатывается ПОСЛЕ перехода в foreground — иначе получается дыра: если
        // система успела получить startForegroundService() и следом STOP, требование «покажи
        // уведомление» осталось бы невыполненным, и она убила бы процесс приложения
        // (ForegroundServiceDidNotStartInTimeException) — со стороны это выглядит как «вылетает
        // при переключении вкладки».
        if (intent?.action == ACTION_STOP) {
            // «Выключить» нажал человек (кнопка, плитка, «Отключить» в уведомлении) — запоминаем:
            // после этого ничто не включает туннель само. Остановки перебора точек и подбора
            // приходят без этой отметки: за ними сразу следует новый старт.
            if (intent?.getBooleanExtra(EXTRA_BY_USER, false) == true) {
                // Повторное «Выключить» по уже выключенному (перебор точек в интерфейсе страхуется
                // им после отмены) в журнал вторую одинаковую строку не пишет.
                val already = TunnelState.stoppedByUser && !TunnelState.wanted && !TunnelState.up && !TunnelState.busy
                TunnelState.stoppedByUser = true
                TunnelState.stoppedByUserAt = System.currentTimeMillis()
                // Вопрос про Telegram касается работающего туннеля (с 1.10.36).
                clearTelegramAsk()
                if (!already) {
                    TunnelDebug.stage("туннель выключен вручную — сам больше не включаю, пока не нажмёшь «Включить»")
                }
            }
            shutdown()
            // Останавливаемся только если после «Отключить» ничего не пришло. Раньше здесь был
            // stopSelf() без номера — он отменял и «Подключить», присланный сразу следом (перебор
            // точек шлёт «Отключить» и тут же «Подключить» после каждой неудачной точки). Экземпляр
            // получал команду старта, а следом onDestroy, и поток подъёма поднимал туннель уже в
            // закрытом экземпляре — так рождались «призраки». stopSelf(startId) система игнорирует,
            // если после этой команды уже пришла другая.
            runCatching { stopSelf(startId) }
            return START_NOT_STICKY
        }

        // Старт из перебора точек, а туннель уже после начала подключения выключили вручную
        // (плитка, «Отключить» в уведомлении): старт разминулся с выключением и опоздал. Раньше он
        // проходил и снимал отметку «выключил сам» — туннель включался вопреки человеку.
        val requestedAt = intent?.getLongExtra(EXTRA_REQUESTED_AT, 0L) ?: 0L
        if (intent?.action == ACTION_START && requestedAt > 0L && TunnelState.stoppedByUserAt >= requestedAt) {
            TunnelDebug.stage("старт пропущен: туннель выключили вручную уже после начала подключения")
            if (plane == null && !starting) runCatching { stopSelf(startId) }
            return START_NOT_STICKY
        }

        // «Занят» — только если подъём идёт сейчас или plane действительно работает. Раньше
        // хватало plane != null: после неудачного переподъёма мёртвый plane оставался в поле, и
        // следующее «Подключить» получало «уже поднимается или работает» — в журнале 18:44:38
        // первая точка перебора сгорела так впустую, а плитка в этом состоянии не делала ничего.
        // MASQUE TCP в приложении больше нет (beta4-10.44): второго вида data plane не бывает.
        val planeRunning = plane != null && worker?.isAlive == true
        if ((starting && plane == null) || planeRunning) {
            // Повторное нажатие «Подключить» (кнопка, плитка быстрых настроек) не должно
            // поднимать второй туннель поверх первого — только напомнить, что уже работаем.
            // Работающий туннель «поднимающимся» не называем: раньше второе нажатие плитки
            // меняло «поднят» на «поднимается», и так оставалось до следующего события.
            if (!TunnelState.up) {
                TunnelState.phase = dev.warpscout.core.state.TunnelStatus.PHASE_STARTING
                TunnelState.status = "туннель уже поднимается или работает"
                postNotification(TunnelState.status)
            }
            return START_REDELIVER_INTENT
        }
        // Повторная доставка старта: система убила процесс с работающим туннелем и перезапустила
        // сервис с той же командой. Точка в ней может быть давно мёртвой (сервис мог сменить её
        // сам), поэтому поднимаем последнюю рабочую конфигурацию. Выключенный руками — не трогаем.
        val redelivered = (flags and START_FLAG_REDELIVERY) != 0
        if (redelivered && TunnelState.stoppedByUser) {
            TunnelDebug.stage("система перезапустила сервис, но туннель выключен вручную — сам не включаю")
            TunnelState.phase = dev.warpscout.core.state.TunnelStatus.PHASE_IDLE
            stopSelf(startId)
            return START_NOT_STICKY
        }
        val lastWorking = if (redelivered) TunnelLastConfig.load(this) else null
        if (lastWorking != null) {
            TunnelDebug.stage(
                "система перезапустила сервис — поднимаю последнюю рабочую конфигурацию (${endpointOf(lastWorking) ?: "точка не указана"})"
            )
        }
        val explicit = lastWorking ?: intent?.getStringExtra(EXTRA_CONF)?.takeIf { it.isNotBlank() }
        // Без конфига приходят перезапуск системой (null), «Постоянный VPN» из настроек Android и
        // автоподъём после загрузки/обновления. Раньше всё это кончалось «нет конфигурации —
        // запуск пропущен», и туннель не возвращался. Теперь поднимаем последнюю рабочую
        // конфигурацию — если туннель был включён и человек его не выключал (см. autoStartText).
        val text = explicit ?: autoStartText(intent)
        if (text.isNullOrBlank()) {
            if (explicit == null && intent?.action != ACTION_START) {
                // Автоподъём отказался сам и объяснил почему в журнале: это не сбой, а решение
                // (выключен вручную, не был включён, нет рабочей конфигурации).
                TunnelState.phase = dev.warpscout.core.state.TunnelStatus.PHASE_IDLE
                TunnelState.status = "туннель не включён"
            } else {
                TunnelState.phase = dev.warpscout.core.state.TunnelStatus.PHASE_FAILED
                TunnelState.status = "нет конфигурации — запуск пропущен"
            }
            stopSelf(startId)
            return START_NOT_STICKY
        }
        if (plane != null || tun != null) {
            // Прошлая попытка кончилась, но её plane и tun остались на месте: освобождаем их сами.
            TunnelDebug.stage("прошлая попытка закончилась, но не освободила туннель — освобождаю")
            epoch.incrementAndGet()
            // Сразу будет новый подъём: tun отложим до нового (с 1.10.50-beta1, см. parkTun).
            closeAll(handover = true)
        }
        // Новая команда подъёма — новое состояние перебора (beta4-10.44).
        //
        // Журнал Samsung SM-N985F, 07.12, 17:55:39–17:56:18: подбор поднял только что проверенную
        // 8.34.70.10:891 (данные шли, 96 мс), а через четыре секунды сервис уже стучался в
        // резервную 188.114.96.8:854, потом в 162.159.192.7:864 и 8.39.125.10:7152 — по 2,6 с на
        // каждую, «сервер молчит». Туннеля не было 34 секунды, и Telegram в это время отвалился.
        // Причина: очередь перебора осталась от прошлого подключения, и её позиция указывала не на
        // ту точку, которую дали сейчас. Чистим очередь на каждом старте — она строится заново от
        // точки этого конфига (rebuildFailoverOrder), а не от прежней.
        val prevEndpoint = currentEndpointLine()
        failoverOrder = emptyList()
        failoverPos = -1
        lastConfigText = text
        val startEndpoint = currentEndpointLine()
        if (!prevEndpoint.isNullOrBlank() && !startEndpoint.isNullOrBlank() && prevEndpoint != startEndpoint) {
            TunnelDebug.stage("точка сменилась: $prevEndpoint → $startEndpoint (так решило приложение)")
        }
        lastStartId = startId
        // Проверочный подъём подбора (см. startAndWait): ему не нужен автозамер скорости — он
        // мерит сам, и два замера разом мешали бы друг другу.
        quietSession = explicit != null && intent?.getBooleanExtra(EXTRA_QUIET, false) == true
        // Подключение по кнопке/плитке — не автопереподъём: при неудаче сервис снимает себя, как
        // и раньше, иначе следующее ручное нажатие упрётся в «уже поднимается». Исключение —
        // старт без перебора в интерфейсе: мёртвую точку там меняет сам сервис (см. superviseStart).
        autoRebind = false
        val selfDriven = !quietSession && (requestedAt <= 0L || redelivered)
        selfDrivenStart = selfDriven
        netRestartAttempts = 0
        // Ручной старт — новый отсчёт: отложенные повторы отменяются, счётчики циклов — с нуля.
        wanted = true
        TunnelState.wanted = true
        // Проверочный подъём подбора (quiet) — не решение человека включить туннель: отметку
        // «выключил вручную» он не снимает. С 1.10.30 проверка доступности через туннель при
        // подборе включена у всех, и без этого подбор при выключенном туннеле стирал бы отметку.
        if (!quietSession) TunnelState.stoppedByUser = false
        cancelWaits()
        slowRetries = 0
        cycleSilent.clear()
        cycleTried.clear()
        cycleReasons.clear()
        cyclePorts.clear()
        cycleSwitchedNoise = false
        // Номер на момент команды: если до запуска потока успели нажать «Отключить», подниматься
        // нельзя — иначе «Отключить», нажатое сразу после «Подключить», не срабатывало бы.
        val bootEpoch = epoch.get()
        // Раньше здесь был startVpn(text) напрямую, и onStartCommand блокировался на 12 с, ожидая
        // handshake. Главный поток сервиса — он же главный поток приложения: UI в это время висел,
        // и выглядело это ровно как «туннель запускается, потом без ошибок ничего не происходит».
        Thread({
            if (epoch.get() == bootEpoch && wanted && !destroyed) {
                startVpnSafely(text, startId)
                if (selfDriven) superviseStart()
            }
        }, "warpscout-vpn-boot").apply { isDaemon = true }.start()
        return START_REDELIVER_INTENT
    }

    override fun onDestroy() {
        runCatching { dev.warpscout.app.LifeBeat.stop() }
        dev.warpscout.app.LifeBeat.tag = ""
        // Флаг — первым: всё, что этот экземпляр ещё делает в фоне (подъём, переподъём, медленный
        // повтор, ожидание сети), увидит его и остановится, а не поднимет туннель «без хозяина».
        destroyed = true
        wanted = false
        cancelWifiDiagnostic()
        stopLanProxy()
        shutdown()
        if (live === this) live = null
        super.onDestroy()
    }

    /**
     * Система отозвала VPN: включили другой VPN или сняли разрешение в настройках. Раньше это
     * проходило молча — туннель просто исчезал, и в журнале не было ни строки. Теперь причина
     * остаётся в журнале, а сервис закрывается аккуратно.
     *
     * С 1.10.52.12 журнал различает, КТО отозвал. Системное согласие на VPN — выданное нам —
     * снимается только в настройках системы: если `VpnService.prepare` по-прежнему отвечает
     * null, разрешение у нас не отбирали, значит слот перехватил другой VPN-клиент (или туннель
     * выключен кнопкой в настройках системы) — тогда журнал называет установленные VPN-приложения
     * по имени (их видно благодаря <queries> в манифесте). Иначе разрешение снято в настройках.
     * Интерфейс чужого туннеля здесь нарочно не ищем: на Android 11+ ownerUid скрыт, и свой же
     * умирающий tun0 был бы принят за чужой.
     */
    override fun onRevoke() {
        runCatching {
            val consentOurs = runCatching { VpnService.prepare(this) == null }.getOrDefault(true)
            if (consentOurs) {
                TunnelDebug.error(
                    "система отозвала VPN: разрешение осталось за нами — слот перехвачен извне",
                    "нажми «Подключить» — туннель вернётся; повторяется — проверь автоподключение и «Постоянную VPN» у других VPN-приложений",
                )
                val names = vpnAppsOnDevice()
                TunnelDebug.stage(
                    if (names.isNotEmpty()) "VPN-приложения на телефоне: ${names.joinToString(", ")}"
                    else "других VPN-приложений не видно — возможно, VPN выключен кнопкой в настройках системы"
                )
            } else {
                TunnelDebug.error(
                    "система отозвала VPN: разрешение VPN у приложения снято в настройках системы",
                    "при следующем подключении Android спросит разрешение снова",
                )
            }
        }
        shutdown()
        super.onRevoke()
    }

    /**
     * Имена VPN-приложений на телефоне, кроме нас самих (сервисы с действием
     * `android.net.VpnService`; видимость даёт <queries> в манифесте — это не разрешение).
     * Нужно при отзыве VPN, чтобы журнал назвал возможных виновников по имени.
     */
    private fun vpnAppsOnDevice(): List<String> {
        val seen = LinkedHashSet<String>()
        val out = ArrayList<String>()
        runCatching { packageManager.queryIntentServices(Intent("android.net.VpnService"), 0) }
            .getOrDefault(emptyList()).forEach { info ->
                val pkg = runCatching { info.serviceInfo?.packageName }.getOrNull() ?: return@forEach
                if (pkg == packageName || !seen.add(pkg)) return@forEach
                out += runCatching {
                    packageManager.getApplicationLabel(packageManager.getApplicationInfo(pkg, 0)).toString()
                }.getOrDefault(pkg)
            }
        return out.sortedBy { it.lowercase() }
    }

    /**
     * Закрыть экземпляр, о котором система уже забыла (см. onCreate). Общее состояние не трогаем:
     * оно принадлежит новому экземпляру, который в эту минуту поднимается.
     */
    private fun retire() {
        destroyed = true
        wanted = false
        epoch.incrementAndGet()
        stopped.set(true)
        cancelWaits()
        unwatchNetwork()
        closeAll()
    }

    /**
     * [startVpn] под присмотром (с 1.10.42). Исключение в потоке подъёма роняло весь процесс туннеля:
     * журнал 24.11, 08:23:22 — «Socket is closed» при переподъёме после смены сети, и туннель лежал,
     * пока система не перезапустит сервис. Теперь сбой — строка в журнале и запись в «падениях» (без
     * падения), а переподнимает туннель обычная логика: ожидание попытки, перебор точек, медленный режим.
     */
    private fun startVpnSafely(text: String, startId: Int) {
        try {
            startVpn(text, startId)
        } catch (e: Exception) {
            starting = false
            TunnelState.busy = false
            runCatching {
                TunnelDebug.error(
                    "подъём сорвался: ${e.javaClass.simpleName}: ${e.message?.take(160).orEmpty()}",
                    "туннель переподнимется сам; если повторяется — пришли журнал"
                )
            }
            runCatching {
                val stack = java.io.StringWriter()
                    .also { sw -> java.io.PrintWriter(sw).use { e.printStackTrace(it) } }
                    .toString()
                dev.warpscout.app.CrashLog.note(
                    this,
                    "сбой подъёма без падения · поток ${Thread.currentThread().name}\n${stack.take(2500)}"
                )
            }
        }
    }

    private fun startVpn(text: String, startId: Int) {
        // Закрытый системой экземпляр не поднимает ничего (см. [destroyed]).
        if (destroyed) {
            TunnelDebug.stage("подъём отменён: этот экземпляр сервиса уже закрыт системой")
            return
        }
        val myEpoch = epoch.incrementAndGet()
        fun alive() = myEpoch == epoch.get() && !stopped.get() && !destroyed
        // Выход из устаревшей попытки обязан снять свои флаги, иначе сервис навсегда останется
        // «занятым»: следующий старт получит «уже поднимается» и не сделает ничего. Именно это
        // выглядело как «немного работает, потом больше не подключается».
        fun abandon() {
            if (myEpoch == epoch.get() && !stopped.get()) {
                starting = false
                TunnelState.busy = false
            }
        }
        // Остатки прошлой попытки (plane, сокет, tun) закрываем до новой. startVpn не должен
        // поднимать второй data plane рядом с первым: в журнале 23:14:01 два переподъёма подряд
        // оставили в одном экземпляре два plane (эпохи 73 и 74), и первый, никому не нужный, ещё
        // долго слал свои rekey на том же ключе.
        if (plane != null || tun != null || udpSocket != null) closeAll(handover = true)
        starting = true
        // Экземпляр сервиса переиспользуется: без сброса флага «остановлен» второй подъём после
        // «Отключить» жил бы с чужим состоянием (watchdog и статусы считали бы себя остановленными).
        stopped.set(false)
        TunnelState.busy = true
        TunnelState.up = false
        TunnelState.error = null
        TunnelState.gaveUp = false
        TunnelState.phase = dev.warpscout.core.state.TunnelStatus.PHASE_STARTING
        // MASQUE TCP выключен (beta4-10.44): конфига с маркером транспорта больше не бывает,
        // поэтому и веток по маркеру нет — держать в коде путь, которого не существует, незачем.
        TunnelState.startedAt = System.currentTimeMillis()
        // Итог проверки связи и замер скорости — про прошлую сессию; у новой их ещё нет.
        TunnelState.clearLink()
        TunnelState.clearSpeed()
        TunnelState.dataCheckAt = 0L
        freezeStreak = 0
        TunnelDebug.reset()
        createChannel()
        postNotification(getString(R.string.notif_starting))

        watchNetwork()
        // Экземпляр и эпоха в журнале: по ним видно, один подъём идёт или два параллельно (второй
        // экземпляр сервиса — это двойные рукопожатия и двойной расход, а не «просто лог»).
        TunnelDebug.stage("подъём: экземпляр ${System.identityHashCode(this)}, эпоха $myEpoch")
        TunnelDebug.stage("конфиг получен (${text.toByteArray().size} байт)")
        val parsed = runCatching { WgConf.toWarpConfig("WARP", text) }.getOrNull()
        if (parsed == null) {
            fail("конфиг не разбирается: нет PrivateKey или PublicKey", startId, myEpoch)
            return
        }
        // Маршруты — нынешние из «Туннелирования» (с 1.10.33), а не те, что лежат в конфиге: точки
        // из подбора и конфиг для автоподъёма несли маршруты своего времени. Журнал 23.11:
        // «переключение из топа» и подъём после обновления шли с 56 маршрутами «всё, кроме
        // российских сетей», хотя выбраны были списки. Проверочный подъём подбора (quiet) не
        // трогаем: он проверяет ровно тот конфиг, что ему дали, — и замер скорости смотрит на его
        // маршруты (см. VpnTunnelVerifier).
        val withRoutes = if (quietSession) null else routesFromSettings(parsed)
        val routedCfg = withRoutes?.first ?: parsed
        val routedText = withRoutes?.second ?: text
        if (withRoutes != null && myEpoch == epoch.get()) lastConfigText = routedText
        // Шум под эту сеть (с 1.10.30): если на ней шум конфига замерзает (см. NoiseMemory), та же
        // точка поднимается с маской, которая здесь работает. Конфиг, который потом сохранится для
        // перезагрузки и пойдёт в перебор, — уже с новым шумом.
        val noiseFix = noiseForNetwork(routedCfg)
        val cfg = noiseFix?.first ?: routedCfg
        val runText = noiseFix?.second ?: routedText
        if (noiseFix != null && myEpoch == epoch.get()) lastConfigText = runText
        TunnelState.endpoint = cfg.endpoint.render()
        TunnelDebug.stage(
            "сервер ${cfg.endpoint.render()}, шум ${JunkLibrary.nameOf(cfg.junk)}, " +
                "мусор ${cfg.junk.awg.jc}/${cfg.junk.awg.jmin}/${cfg.junk.awg.jmax}, MTU ${cfg.mtu}"
        )

        val socket = try {
            // soTimeout = 1500: ровно столько ждём один ответ handshake; attempts в NetSettings умножает это.
            DatagramSocket(null).apply { reuseAddress = true; soTimeout = 1500 }
        } catch (e: Exception) {
            fail("сокет: ${e.javaClass.simpleName} ${e.message}", startId, myEpoch)
            return
        }
        // Без protect() пакеты туннеля попадут в сам туннель — трафик замкнётся по кругу.
        val protected = runCatching { protect(socket) }.getOrDefault(false)
        if (!protected) {
            runCatching { socket.close() }
            // Чаще всего у приложения нет разрешения на VPN: после переустановки его дают заново, а
            // восстановление копии или автозапуск поднимают сервис раньше (журнал 23.11, 19:35).
            val noPermission = runCatching { android.net.VpnService.prepare(this) != null }.getOrDefault(false)
            fail(
                if (noPermission) "нет разрешения на VPN (после переустановки его дают заново) — нажми «Подключить»"
                else "protect() отказал — туннель не поднят во избежание петли",
                startId, myEpoch
            )
            return
        }
        runCatching { socket.connect(InetSocketAddress(cfg.endpoint.host, cfg.endpoint.port)) }
            .onFailure { runCatching { socket.close() }; fail("connect(): ${it.message}", startId, myEpoch); return }
        TunnelDebug.stage("UDP-сокет создан и защищён")
        // Точка отсчёта для слежения за сетью — сеть, через которую пойдёт этот сокет. Раньше
        // после каждого переподъёма сервис забывал её и первую же новую сеть принимал за «свою»:
        // в журнале 20:06:35 «сеть туннеля: мобильная 204» вместо переподключения, и ещё 13 с
        // пакеты уходили в пропавший Wi-Fi, пока сокет не ответил ENETUNREACH.
        underlyingNetwork()?.let { net ->
            if (net != baselineNetwork) TunnelDebug.stage("сеть туннеля: ${describeNetwork(net)}")
            baselineNetwork = net
            rememberNetKind(net)
            updateRadio(net)
        }
        if (!alive()) {
            // Пока поднимались, пользователь нажал «Отключить» (или пошла следующая попытка).
            runCatching { socket.close() }
            abandon()
            return
        }

        // Второй выход: другой сервер для выбранных подсетей (страна/провайдер на выбор).
        // Внутри WARP выбрать регион нельзя, поэтому «регион для сайта» = второй туннель рядом.
        // С 1.10.31 серверов второго выхода может быть несколько (автопоиск Proton Free): начинаем с
        // первого по порядку, дальше перебирает поток второго выхода (см. ниже).
        val secondList = secondCandidates(secondConfig())
        val secondCfg = secondList.firstOrNull()?.second
        // Telegram «Само» начинает через штатный маршрут; аварийная проверка медиа может увести
        // новые соединения на второй выход только если WARP не загрузил данные, а второй выход смог.
        // Ручное правило Telegram («Всегда WARP» или «Второй выход») имеет приоритет над автоматикой.
        val primaryProton = serviceSettings().primaryProton
        val exitRules = if (primaryProton) emptyMap() else appExitRules()
        // Свои выходы приложений (с 1.10.52.13): активные профили этой сессии — по назначениям
        // «пакет → uuid» из настроек и «Моим конфигам». В режиме основного Proton их нет, как и
        // прочего разделения (весь трафик — один выход).
        val settingsNow = serviceSettings()
        val customExits: List<CustomExit> = if (primaryProton || quietSession) emptyList()
        else runCatching { customExitTargets(settingsNow) }.getOrDefault(emptyList())
        val assignedCustom = AppExit.decodeAllCustom(settingsNow.appExitsCustom)
        if (!quietSession && assignedCustom.isNotEmpty() && Build.VERSION.SDK_INT < 29 &&
            assignedCustom.keys.any { it != AppExit.ALL_PACKAGES }) {
            runCatching { socket.close() }
            fail("Для выбора выхода отдельным приложениям нужен Android 10 или новее", startId, myEpoch)
            return
        }
        if (!quietSession && assignedCustom.values.any { id -> customExits.none { it.id == id } }) {
            runCatching { socket.close() }
            fail("Назначенный выход недоступен: проверь профиль и режим туннеля", startId, myEpoch)
            return
        }
        if (customExits.isNotEmpty()) {
            TunnelDebug.stage(
                "свои выходы приложений: ${customExits.joinToString(", ") { "«${it.name}»" }} — поднимаю вместе с туннелем"
            )
        }
        val operaApps: List<String> = if (primaryProton || quietSession) emptyList()
        else operaAppsNow(settingsNow)
        if (operaApps.isNotEmpty()) {
            val viaLabel = if (settingsNow.operaViaWarp) "через WARP" else "напрямую"
            TunnelDebug.stage(
                "Opera VPN: назначено ${operaApps.size} прил. (регион ${settingsNow.operaRegion}, $viaLabel; только TCP, строгий режим без возврата в WARP)"
            )
        }
        tgFixed = telegramFixed(exitRules)
        val tgWanted = when (tgFixed) {
            AppExit.SECOND -> secondCfg != null && !quietSession
            AppExit.WARP, AppExit.AUTO -> false
            else -> false
        }
        val tunRoutes = runCatching { ExitRouter.of(SplitRoutes.prefixesOf(cfg.allowedIps)) }.getOrNull()
        val router = if (primaryProton) {
            ExitRouter.of(listOf("0.0.0.0/0", "::/0"))
        } else {
            secondCfg?.let { ExitRouter.of(secondExitCidrs(tgWanted, tunRoutes)) }
                ?.takeIf { !it.isEmpty } ?: ExitRouter.EMPTY
        }
        val multiExit = (primaryProton || secondCfg != null) && !router.isEmpty
        tgViaSecond = multiExit && tgWanted
        TunnelState.tgSecond = tgViaSecond
        appAutoUidRules = emptyMap()
        siteSaid = ""
        operaWarpSecondSite = ""
        tgFarSaid = false
        // Говорим и про выключенный второй выход: иначе «две цепочки рукопожатий в журнале»
        // невозможно объяснить, не заглядывая в настройки.
        TunnelDebug.stage(if (multiExit) "второй выход включён" else "второй выход выключен")
        if (tgViaSecond && tgFixed == AppExit.SECOND) {
            TunnelDebug.stage("Telegram — через второй выход: так выбрано в «Маршрутах» (автоматика не применяется)")
        } else if (tgFixed == AppExit.WARP && multiExit) {
            TunnelDebug.stage("Telegram — всегда через WARP: так выбрано в «Маршрутах», второй выход для него выключен, вопросов не задаю")
        } else if (tgFixed == AppExit.SECOND && !quietSession) {
            TunnelDebug.stage("Telegram: выбран «Второй выход», но второго выхода в этой сессии нет — Telegram идёт через WARP")
        }

        val builder = builderFor(cfg)
        val operaExtraCidrs = if (operaApps.isNotEmpty() && settingsNow.operaViaWarp && !isFullTunnel(cfg) && !primaryProton) {
            loadCachedOperaCidrs()
        } else {
            emptyList()
        }
        operaFullTunnel = isFullTunnel(cfg)
        operaRoutesCache = if (operaFullTunnel) null else runCatching {
            ExitRouter.of(SplitRoutes.prefixesOf(cfg.allowedIps) + operaExtraCidrs)
        }.getOrNull()
        if (operaApps.isNotEmpty() && settingsNow.operaViaWarp && !isFullTunnel(cfg) && !primaryProton) {
            operaExtraCidrs.forEach { cidr ->
                val host = cidr.substringBefore('/').trim()
                val bits = cidr.substringAfter('/', "").trim().toIntOrNull()
                if (host.isNotEmpty() && bits != null) runCatching { builder.addRoute(host, bits) }
            }
            TunnelDebug.stage(
                "Opera VPN: включены частичные маршруты — для полной работы через WARP выберите " +
                    "«Весь трафик» или «Только выбранные приложения»" +
                    (if (operaExtraCidrs.isNotEmpty()) " (добавлено ${operaExtraCidrs.size} сохранённых адресов Opera)" else "")
            )
        }
        if (multiExit && !isFullTunnel(cfg) && !primaryProton) {
            // В split-режиме подсети второго выхода должны попадать в tun, иначе они уйдут мимо.
            // При «весь трафик» они и так в tun: тысячи лишних маршрутов не добавляем (с 1.10.31
            // адресов второго выхода стало много — сайты из списков «заблокировано для РФ»).
            router.cidrs.forEach { cidr ->
                val host = cidr.substringBefore('/').trim()
                val bits = cidr.substringAfter('/', "").trim().toIntOrNull()
                if (host.isNotEmpty() && bits != null) runCatching { builder.addRoute(host, bits) }
            }
        }
        if (multiExit) {
            TunnelDebug.stage("второй выход: ${router.size} подсетей, сервер ${secondCfg?.endpoint?.render()}")
        }

        val pfd = try {
            builder.establish()
        } catch (e: Exception) {
            runCatching { socket.close() }
            fail("tun: ${e.javaClass.simpleName} ${e.message?.take(140)}", startId, myEpoch)
            return
        }
        if (pfd == null) {
            runCatching { socket.close() }
            fail("VpnService не выдал tun (обычно уже работает другой VPN)", startId, myEpoch)
            return
        }
        // Во владение tun и сокетом вступаем под тем же замком, под которым их закрывают: иначе
        // закрытие (onDestroy, «Отключить», новая попытка) могло пройти между проверкой и
        // присваиванием, и tun этой попытки остался бы работать без хозяина.
        val owned = synchronized(life) {
            if (alive()) {
                tun = pfd
                udpSocket = socket
                true
            } else {
                false
            }
        }
        if (!owned) {
            // tun уже выдан, но эта попытка устарела: закрываем, иначе интерфейс останется чужим.
            runCatching { pfd.close() }
            runCatching { socket.close() }
            abandon()
            return
        }
        // Новый tun открыт — Android уже перевёл маршруты на него (на месте, сеть VPN та же): прежний
        // больше не нужен (с 1.10.50-beta1, см. parkTun).
        closeParkedTun()
        val routes = SplitRoutes.prefixesOf(cfg.allowedIps)
        TunnelDebug.stage(
            "tun получен: ${routes.size} маршрутов (${if (isFullTunnel(cfg)) "весь трафик" else "раздельные"}), чтение по poll"
        )

        val handshake = CountDownLatch(1)

        // Со вторым выходом tun читает диспетчер, а каждый data plane читает свою очередь.
        // Без второго выхода — ровно прежнее поведение (прямые потоки), регрессии быть не должно.
        // С 1.10.31 второй выход по умолчанию идёт внутри WARP (см. planSecondExit), тогда своего
        // сокета у него нет: его датаграммы уходят пакетами в основной туннель.
        val secondPlan = if (multiExit && secondCfg != null) planSecondExit(cfg, secondCfg) else null
        val secondSock = if (secondPlan != null && !secondPlan.inner && secondCfg != null) {
            openSecondSocket(secondCfg, secondPlan.remote)
        } else {
            null
        }
        val secondReady = secondPlan != null && (secondPlan.inner || secondSock != null)
        // Экрану — честно: второй выход в этой сессии поднимается, не поднялся или не включён.
        TunnelState.second = when {
            !multiExit -> TunnelStatus.SECOND_OFF
            secondReady -> TunnelStatus.SECOND_STARTING
            else -> TunnelStatus.SECOND_FAILED
        }
        // Чтение и запись tun — через TcpGuard (с 1.10.50-beta1): он видит соединения приложений и после
        // переподключения сбрасывает зависшие (см. resetStaleConnections).
        val rawIn = tcpGuard.In(FileInputStream(pfd.fileDescriptor))
        // Ожидание данных в tun — poll() по его дескриптору вместо паузы 20 мс между пустыми
        // чтениями (см. DataPlane.tunReady и waitTunReadable).
        val tunFd = pfd.fileDescriptor
        val tunWait: (Long) -> Boolean = tunWaiter(tunFd)
        val rawOut = tcpGuard.Out(FileOutputStream(pfd.fileDescriptor))
        // Обход DPI в туннеле (с 1.10.49-beta3): YouTube, X и (с beta4) Discord напрямую с приёмом, если
        // «Проверить DPI» на этой сети нашла, что приём помогает, или человек выбрал стратегию сам. Ему нужен диспетчер tun — и без второго выхода (с одним
        // выходом). Обходить нечего — ровно прежний путь.
        val dpiOn = if (quietSession || primaryProton) null else runCatching { dpiSetup(exitRules, operaApps.toSet()) }
            .onFailure { TunnelDebug.problem("обход DPI: не включился (${it.javaClass.simpleName}: ${it.message?.take(80)})") }
            .getOrNull()
        val operaLane: PacketQueueIn? = if (operaApps.isNotEmpty() && !primaryProton && !quietSession) {
            PacketQueueIn("Opera VPN").apply { paused = true }
        } else {
            null
        }
        var operaLaneIndex = -1
        // Какие рукава нужны — единым решением (см. SessionLanes): раньше обычный WARP без второго
        // выхода давал пустой лист (splitter == null), и строгая изоляция исключённых приложений
        // при нём не создавалась — переключатель включён, а проверки в сессии нет. Строгая
        // изоляция теперь такая же причина завести диспетчер, как обход DPI.
        val strictWanted = dev.warpscout.core.tunnel.StrictIsolation.wanted(
            settingsNow.strictIsolation, settingsNow.appsMode, Build.VERSION.SDK_INT,
        )
        val laneMode = dev.warpscout.core.tunnel.SessionLanes.mode(
            secondaryExit = secondReady || customExits.isNotEmpty() || operaLane != null,
            primaryProton = primaryProton,
            dpiActive = dpiOn != null,
            strictWanted = strictWanted,
        )
        val lanes = when (laneMode) {
            // Очереди своих выходов — за вторым (рукав = 2 + слот, см. AppExit.customSlot).
            // Очередь Opera VPN — после своих выходов, стартует на паузе (fail-closed до проверки CONNECT).
            dev.warpscout.core.tunnel.SessionLanes.MULTI -> buildList {
                add(PacketQueueIn("основной"))
                add(if (secondReady) PacketQueueIn("второй") else PacketQueueIn("второго нет").apply { paused = true })
                customExits.sortedBy { it.slot }.forEach { add(it.lane) }
                if (operaLane != null) {
                    operaLaneIndex = size
                    add(operaLane)
                }
            }
            dev.warpscout.core.tunnel.SessionLanes.PROTON -> listOf(
                PacketQueueIn("основной"),
                PacketQueueIn("Proton недоступен").apply { paused = true }
            )
            // Один «основной» рукав: обход DPI и/или строгая изоляция — проверке нужен диспетчер.
            dev.warpscout.core.tunnel.SessionLanes.SINGLE -> listOf(PacketQueueIn("основной"))
            else -> emptyList()
        }
        if (primaryProton && !secondReady) {
            TunnelDebug.error("основной Proton не поднялся — трафик не переключаю на WARP")
        }
        val tunOut: OutputStream = if (lanes.isEmpty()) rawOut else SharedPacketOut(rawOut)
        val tunIn: InputStream = if (lanes.isEmpty()) rawIn else lanes[0]
        // Новая сессия: всё, что было до неё, — «прежние» соединения. Сбросы — в этот tun; проверочный
        // подъём подбора только следит.
        tcpGuard.onReactive = { f -> noteReactiveReset(f) }
        reactiveSaid.set(0)
        val guardId = tcpGuard.sessionBegin({ pkt -> tunOut.write(pkt, 0, pkt.size) }, resetting = !quietSession)
        val guardMine = synchronized(life) {
            if (tun === pfd) {
                guardSession = guardId
                true
            } else {
                false
            }
        }
        // Сессию уже закрыли, пока мы её начинали: писать сбросы в её tun нельзя.
        if (!guardMine) tcpGuard.sessionEnd(guardId)
        // Зонд раздачи (1.10.52, бета): каждый пакет из tun проходит мимо зонда; чужой источник
        // (не адрес самого tun) значит, что прошивка завернула в туннель трафик устройства за
        // точкой доступа. Свои адреса — те же, что выставлены в builderFor выше.
        runCatching {
            val probeV6 = cfg.account.ipv6?.takeIf { cfg.enableIpv6Address && it.isNotBlank() }
                ?: "fd00:5753:636f:7574::1/128".takeIf { primaryProton }
            val probe = TetherProbe(
                cfg.account.ipv4.substringBefore('/'),
                probeV6?.substringBefore('/'),
                isFullTunnel(cfg),
            ) { line -> TunnelDebug.stage(line) }
            val hook: (ByteArray, Int, Int) -> Unit = { b, o, l -> probe.observe(b, o, l) }
            // Под тем же замком, под которым сессию закрывают: поздняя попытка хук не ставит.
            synchronized(life) {
                if (tun === pfd) {
                    tetherProbe = probe
                    tetherProbeHook = hook
                    tcpGuard.packetProbe = hook
                }
            }
            TunnelDebug.stage(
                "зонд раздачи: слушаю (${if (isFullTunnel(cfg)) "весь трафик" else "раздельные маршруты"}); " +
                    "интерфейсы: ${TetherProbe.interfacesLine()}"
            )
        }.onFailure { TunnelDebug.problem("зонд раздачи: не включился (${it.javaClass.simpleName})") }
        // Второй выход внутри WARP: его датаграммы — обычные пакеты основного туннеля (к адресу
        // своего сервера), а ответы сервера основной туннель отдаёт ему, а не в tun.
        val innerChannel = if (secondReady && secondPlan?.inner == true && secondPlan.local4 != null &&
            secondPlan.remote4 != null && secondCfg != null
        ) {
            InnerUdpChannel(
                inject = { packet -> lanes[0].offer(packet) },
                localIp = secondPlan.local4,
                remoteIp = secondPlan.remote4,
                remotePort = secondCfg.endpoint.port,
                maxPacket = cfg.mtu.coerceIn(576, 1420),
            )
        } else {
            null
        }
        // Ответы своего сервера забирает текущий канал второго выхода: при автопоиске Proton (с
        // 1.10.31) сервер меняется на ходу, а с ним — и канал. С 1.10.52.13 этим же краном пользуются
        // свои выходы приложений: у каждого свой InnerUdpChannel (порт свой — разбор по нему).
        val innerRef = java.util.concurrent.atomic.AtomicReference<InnerUdpChannel?>(innerChannel)
        val primaryOut: OutputStream = if (innerChannel != null || customExits.isNotEmpty()) {
            TapPacketOut(tunOut) { packet, len ->
                (innerRef.get()?.accept(packet, len) ?: false) ||
                    run {
                        val custom = customInnerRef.get()
                        if (custom.isEmpty()) false
                        else custom.values.any { runCatching { it.accept(packet, len) }.getOrDefault(false) }
                    }
            }
        } else {
            tunOut
        }
        val splitter = if (lanes.isNotEmpty()) {
            TunDispatcher(rawIn, router, lanes, tunReady = tunWait) { line -> TunnelDebug.stage(line) }
        } else {
            null
        }
        if (splitter != null) {
            splitter.secondFailClosed = primaryProton
            // Обычная причина держать таблицу выхода — второй/custom/Opera-выход (и не при основном
            // Proton). Строгая изоляция — независимая причина (см. StrictIsolation.wanted): раньше
            // шлюз её не знал — переключатель мог быть включён, а таблица не создавалась и проверки
            // не было: ни при обычном WARP без второго выхода, ни при основном Proton.
            val wantNormal = (secondReady || customExits.isNotEmpty() || operaLaneIndex > 0) && !primaryProton
            val wantStrict = strictWanted
            var strictTable: AppExitTable? = null
            var strictFailed = false
            if (wantNormal) {
                // Выход по приложениям (с 1.10.39): правило приложения перекрывает решение по адресу.
                // Свои выходы (с 1.10.52.13): пакет → слот активного профиля (рукав = 2 + слот).
                // Opera VPN (1.10.51.2-opera-draft): отдельный строгий рукав [operaLaneIndex].
                val customRules = HashMap<String, Int>()
                val customNames = ArrayList<String>()
                customExits.sortedBy { it.slot }.forEach { exit ->
                    while (customNames.size <= exit.slot) customNames += "свой выход"
                    customNames[exit.slot] = exit.name
                }
                val assigned = AppExit.decodeAllCustom(settingsNow.appExitsCustom)
                customExits.forEach { exit ->
                    assigned.forEach { (pkg, uuid) -> if (uuid == exit.id) customRules[pkg] = exit.slot }
                }
                val table = runCatching {
                    buildAppExits(
                        exitRules,
                        auto = !quietSession && secondReady && serviceSettings().appAuto,
                        customRules = customRules,
                        customNames = customNames,
                        operaApps = operaApps,
                        operaLane = operaLaneIndex,
                    )
                }
                    .onFailure {
                        strictFailed = wantStrict
                        TunnelDebug.stage("выход по приложениям: не включился (${it.javaClass.simpleName}) — у всех «Само»")
                    }
                    .getOrNull()
                splitter.appExits = table
                strictTable = table
            } else {
                if (!primaryProton && exitRules.values.any { it == AppExit.SECOND } && !quietSession) {
                    // Диспетчер только ради обхода DPI: второго выхода нет — как и без диспетчера, всё через WARP
                    // (таблицы выхода нет, и «только второй выход» ничего не придерживает).
                    TunnelDebug.stage("выход по приложениям: второго выхода в этой сессии нет — приложения с «Второй выход» идут через WARP")
                }
                if (wantStrict) {
                    // Таблица ради одной строгой изоляции: правил и адресных ограничений в ней нет,
                    // для остальных пакетов она прозрачна (decide возвращает base) — маршрутность
                    // сессии не меняется, меняется только то, что соединения исключённых проверяются.
                    val table = runCatching {
                        buildAppExits(emptyMap(), isolationOnly = true)
                    }
                        .onFailure {
                            strictFailed = true
                            TunnelDebug.stage("строгая изоляция исключённых приложений: не включилась (${it.javaClass.simpleName}) — соединения не проверяются")
                        }
                        .getOrNull()
                    splitter.appExits = table
                    strictTable = table
                }
            }
            // Что фактически стоит в диспетчере — на экран («работает» / «не запущена» / OFF).
            TunnelState.setStrictState(
                when {
                    strictFailed -> TunnelStatus.STRICT_NOT_RUN
                    strictTable != null && strictTable.hasIsolation -> TunnelStatus.STRICT_OK
                    else -> TunnelStatus.STRICT_OFF
                }
            )
            if (dpiOn != null) {
                splitter.tap = runCatching { buildDpiRelay(dpiOn, tunOut, splitter, cfg.mtu, secondV6 = secondPlan?.nat?.v6 == true) }
                    .onFailure { TunnelDebug.problem("обход DPI: не включился (${it.javaClass.simpleName}: ${it.message?.take(80)})") }
                    .getOrNull()
            }
            this.dispatcher = splitter
            Thread(splitter, "warpscout-tun-split").apply { isDaemon = true; priority = Thread.NORM_PRIORITY + 2; start() }
        } else if (exitRules.values.any { it == AppExit.SECOND } && !quietSession) {
            // Честно: «Второй выход» выбран, а второго выхода в этой сессии нет (решил человек 23.11:
            // такие приложения идут через WARP, а не остаются без интернета).
            TunnelDebug.stage("выход по приложениям: второго выхода в этой сессии нет — приложения с «Второй выход» идут через WARP")
        }

        // Канал — до data plane и под присмотром (с 1.10.42). С той минуты, как сокет стал «нашим»
        // (udpSocket = socket выше), его может закрыть closeAll() другого потока: новая смена сети,
        // «Отключить». Настройка закрытого сокета бросает «Socket is closed», и раньше это роняло
        // весь процесс туннеля (журнал 24.11, 08:23:22, поток warpscout-net-restart). Теперь
        // сменённая попытка молча уступает следующей, а несменённая честно сообщает об отказе.
        val udpChannel = try {
            SocketUdpChannel(socket, cfg.endpoint, 0)
        } catch (e: Exception) {
            synchronized(life) {
                if (tun === pfd) tun = null
                if (udpSocket === socket) udpSocket = null
                if (splitter != null && dispatcher === splitter) dispatcher = null
            }
            runCatching { splitter?.stop() }
            runCatching { secondSock?.close() }
            runCatching { socket.close() }
            runCatching { pfd.close() }
            if (alive()) {
                fail("сокет закрылся во время подъёма (${e.javaClass.simpleName}: ${e.message?.take(80).orEmpty()})", startId, myEpoch)
            } else {
                TunnelDebug.stage("подъём уступил следующей попытке: сокет уже закрыт")
                abandon()
            }
            return
        }
        val primaryIn = if (secondPlan != null && !secondPlan.nat.v6) {
            DnsAaaaFilterIn(tunIn, tunOut) { host ->
                host == "chatgpt.com" || host.endsWith(".chatgpt.com") ||
                    host == "openai.com" || host.endsWith(".openai.com") ||
                    host == "oaistatic.com" || host.endsWith(".oaistatic.com") ||
                    host == "oaiusercontent.com" || host.endsWith(".oaiusercontent.com") ||
                    host == "claude.ai" || host.endsWith(".claude.ai") ||
                    host == "anthropic.com" || host.endsWith(".anthropic.com") ||
                    host == "gemini.google.com" || host == "perplexity.ai" || host.endsWith(".perplexity.ai") ||
                    host == "grok.com" || host.endsWith(".grok.com") ||
                    host == "x.ai" || host.endsWith(".x.ai") ||
                    host == "notion.so" || host.endsWith(".notion.so") ||
                    host == "canva.com" || host.endsWith(".canva.com") ||
                    host == "figma.com" || host.endsWith(".figma.com") ||
                    host == "cursor.com" || host.endsWith(".cursor.com") ||
                    host == "copilot.microsoft.com"
            }
        } else tunIn
        val plane = DataPlane(
            // Таймаут приёма 0 — ждать пакет бесконечно. Было 1500 мс: в тишине поток просыпался
            // 40 раз в минуту только чтобы посмотреть на часы, и процесс не уходил в глубокий сон.
            // Остановка и смена сети будят его закрытием сокета, а не таймаутом.
            udp = udpChannel,
            tunInput = primaryIn,
            tunOutput = primaryOut,
            config = cfg,
            // Пять инициаций с интервалом 400 мс: первая же обычно отвечает за доли секунды,
            // а если датаграмм потерялся — следующая уходит не через 1.5 с, а почти сразу.
            // На медленной связи (H+, H — с 1.10.40) — через 600 мс и ждём ещё 3 с после последней:
            // 5,4 с вместо 2,6 (столько же, сколько у второго выхода внутри WARP).
            settings = if (slowRadio()) {
                noteSlowRadio("рукопожатие жду до 5,4 с, а не 2,6")
                NetSettings(attempts = 5, timeoutMs = 3000, retryEveryMs = 600, junkPacketsBeforeHandshake = 1)
            } else {
                NetSettings(attempts = 5, timeoutMs = 1000, retryEveryMs = 400, junkPacketsBeforeHandshake = 1)
            },
            // Экран решает, как часто будить радио: с погашенным экраном и без трафика keepalive
            // уходит реже. Сам сервис про экран ничего не решает — только сообщает состояние.
            screenOn = {
                runCatching {
                    (getSystemService(Context.POWER_SERVICE) as PowerManager).isInteractive
                }.getOrDefault(true)
            },
            // Цифры расхода — в строку статистики журнала.
            vitals = { vitalsLine() },
            // Мало пакетов без ответа — не повод рвать, но повод проверить связь по-настоящему:
            // так ловится «подключено, а Telegram не работает», когда приложение шлёт редко.
            onSuspect = { reason ->
                if (myEpoch == epoch.get() && !destroyed) {
                    val sinceCheck = System.currentTimeMillis() - lastLinkCheckAt
                    if (sinceCheck >= LINK_SUSPECT_GAP_MS) {
                        startLinkCheck(myEpoch, "подозрение: $reason", 0L, reconnectOnFail = true)
                    }
                }
            },
            // Читает tun сам data plane — ему и ждать данных. Со вторым выходом tun читает
            // диспетчер (ему передано то же ожидание), а plane читает свою очередь.
            tunReady = if (lanes.isEmpty()) tunWait else null,
            // Сокет перестал отправлять — сеть ушла без уведомления от системы. Переподнимаем.
            onFatal = fatal@{ reason ->
                // Отчёт о смерти принимаем только от текущего plane и только один раз. DataPlane шлёт
                // его на каждые пять неудачных отправок: в журнале 20:06:48 «сокет не отправляет
                // пакеты» пришёл четыре раза за 200 мс, и каждый следующий заводил ещё один
                // переподъём поверх уже идущего.
                if (myEpoch != epoch.get() || destroyed) return@fatal
                if (fatalEpoch.getAndSet(myEpoch) == myEpoch) return@fatal
                // Дозор — гость в чужой сессии: если она оборвалась вскоре после его пробы, считаем
                // это его виной и выключаем до перезапуска сервиса. Дозор можно потерять, подключение — нет.
                // Но не тогда, когда виновата сеть: «сокет не отправляет пакеты» (ENETUNREACH) — это
                // ушедший Wi-Fi, а не проба. В журнале 20:06:48 дозор выключили именно так — зря.
                val sinceProbe = System.currentTimeMillis() - lastSentryProbeAt
                val networkFault = reason.contains("сокет не отправляет") || !hasUsableNetwork()
                if (lastSentryProbeAt > 0 && sinceProbe < 30_000 && !sentryBanned && !networkFault) {
                    sentryBanned = true
                    TunnelDebug.stage("дозор выключен: сессия оборвалась через ${sinceProbe / 1000} с после пробы")
                }
                // Сессия умерла (нет ответов/rekey не проходит) — говорим об этом прямо, а не
                // «после смены сети»: сеть могла и не меняться.
                restartAfterNetworkChange(reason, R.string.status_reconnect_silent)
            },
            // Подъём — по событию, а не по тексту журнала: правка формулировки в ядре раньше
            // молча лишала сервис сигнала «туннель работает».
            //
            // С 1.10.29 рукопожатие — ещё не «работает». Журнал 22.11 16:33: точка 188.114.97.1:500
            // отвечала на рукопожатие за 200 мс, а данных назад не шло ни байта («вверх 5542,
            // вниз 0»), и экран всё это время писал «Туннель работает». Теперь «работает», память
            // точки и дозор — только после ответа через туннель (см. [dataGate]).
            onTunnelUp = {
                handshake.countDown()
                // Рукопожатие есть — отложенные повторы и ожидание сети больше не нужны.
                cancelWaits()
            },
            log = { line ->
                // Статистика расхода — для журнала, в уведомлении ей не место.
                if (!line.startsWith(dev.warpscout.core.tunnel.DataPlane.STATS_PREFIX)) {
                    TunnelState.status = line
                }
                when {
                    // Пересогласование сессии — штатное событие раз в две минуты, но именно его
                    // отсутствие раньше выглядело как «туннель есть, интернета нет».
                    // «rekey не удался» и «rekey не проходит» — не успех: раньше они шли с галочкой.
                    line.startsWith("rekey не") -> TunnelDebug.stage(line)
                    line.startsWith("rekey") || line.contains("cookie") -> {
                        TunnelDebug.ok(line)
                    }
                    line.startsWith("попытка") -> {
                        TunnelDebug.noteAttempt(line)
                    }
                    // Сводку с числом инициаций и причиной даёт fail() ниже — эта строка ядра
                    // только фиксирует этап, иначе на один отказ в журнале приходится три ошибки.
                    line.startsWith("handshake не прошёл —") -> TunnelDebug.stage(line)
                    line.contains("не прошёл") -> TunnelDebug.error(line, "endpoint молчит или ключи не подошли")
                    else -> TunnelDebug.stage(line)
                }
                TunnelDebug.bytesUp = planeBytesUp()
            }
        )
        val planeThread = Thread {
            val ok = runCatching { plane.run() }.getOrDefault(false)
            // Пока этот data plane работал, попытку могли уже заменить следующей (перебор точек,
            // «Отключить → Подключить», смена сети). Тогда всё, что ниже, — не новость о живом
            // туннеле, а эхо прошлого: без этой проверки старая сессия снимала up/phase у новой и
            // могла её же и погасить через stopSelf — ровно то, что видно в журнале как «туннель
            // закрыт» сразу после успешного подъёма на другой точке.
            if (myEpoch != epoch.get()) {
                TunnelDebug.stage("старая сессия освободилась (эпоха $myEpoch) — не трогаю текущую")
                return@Thread
            }
            TunnelDebug.bytesUp = plane.bytesUp
            TunnelDebug.bytesDown = plane.bytesDown
            TunnelState.up = false
            TunnelState.phase = dev.warpscout.core.state.TunnelStatus.PHASE_IDLE
            when {
                stopped.get() -> TunnelState.status = "туннель остановлен"
                !ok -> {
                    val why = plane.failureReason ?: "endpoint молчит"
                    // Резерва MASQUE больше нет (beta4-10.44): сессия не подтвердилась — сразу
                    // причина и следующая точка перебора.
                    fail(
                        if (plane.handshakeOk) "туннель закрылся во время работы"
                        else "handshake не прошёл (инициаций: ${plane.attemptCount}): $why",
                        startId,
                        myEpoch
                    )
                }
                else -> {
                    TunnelState.status = "туннель закрыт (пира не стало)"
                    TunnelDebug.stage("туннель закрыт: прошло ${plane.bytesUp} байт вверх, ${plane.bytesDown} вниз")
                    // Сессия кончилась сама, а туннель по-прежнему нужен: это обрыв, а не повод
                    // выключиться насовсем. Раньше сервис здесь снимал себя — и больше не подключался.
                    if (wanted && !destroyed) {
                        restartAfterNetworkChange("сессия закрылась сама", R.string.status_reconnect_silent)
                    } else {
                        stopSelfSafely(startId)
                    }
                }
            }
        }.apply { isDaemon = true; name = "warpscout-vpn" }
        val committed = synchronized(life) {
            if (alive()) {
                this.plane = plane
                worker = planeThread
                planeThread.start()
                true
            } else {
                false
            }
        }
        if (!committed) {
            // Пока собирали data plane, попытку закрыли или сменили. Всё созданное здесь — наше, и
            // закрыть его должны мы: closeAll() другого потока этих объектов уже не увидит.
            runCatching { plane.stop() }
            synchronized(life) {
                if (tun === pfd) tun = null
                if (udpSocket === socket) udpSocket = null
                if (splitter != null && dispatcher === splitter) dispatcher = null
            }
            runCatching { splitter?.stop() }
            runCatching { secondSock?.close() }
            runCatching { socket.close() }
            runCatching { pfd.close() }
            abandon()
            return
        }

        // Второй выход запускаем сразу после основного: он независим (своя сессия, свой rekey),
        // и его падение не должно ронять туннель — трафик просто продолжит идти через WARP.
        //
        // С 1.10.31 серверов может быть несколько (автопоиск Proton Free): не ответил или сессия
        // умерла — берётся следующий. Очередь второго выхода на время смены не закрывается, и сайты
        // не уходят в WARP. Один сервер (свой конфиг) — как раньше, только с одним повтором.
        val lane2 = lanes.getOrNull(1)
        if (lane2 != null && secondCfg != null && secondPlan != null && (innerChannel != null || secondSock != null)) {
            val inner = innerChannel != null

            // Повторный круг после «серверы не ответили» (с 1.10.50-beta1, см. SecondRetry); 0 — первый.
            val retryRound = java.util.concurrent.atomic.AtomicInteger(0)

            // Data plane одного сервера. Канал до него — внутри WARP или свой сокет; поверх —
            // AmneziaWG, если в конфиге свои типы пакетов (H1–H4) или добавки (S1–S4).
            fun buildSecond(plan: SecondPlan, candCfg: WarpConfig, label: String, base: UdpChannel): DataPlane {
                val udp2: UdpChannel = plan.awg?.let { params ->
                    AwgChannel(base, params, plan.localPublic, plan.peerPublic)
                } ?: base
                val nat = plan.nat
                var self: DataPlane? = null
                val dp = DataPlane(
                    udp = udp2,
                    // Адрес отправителя — из второго конфига: сервер принимает только тот адрес, что
                    // сам выдал. Пакет IPv6 при сервере без IPv6 не теряется молча — приложению сразу
                    // уходит отказ, и оно повторяет по IPv4. Читаем через «вид» очереди: остановка
                    // этого сервера не закрывает саму очередь (см. PacketQueueIn.view).
                    tunInput = NatPacketIn(lane2.view(), nat, plan.mss) { reject ->
                        runCatching { tunOut.write(reject, 0, reject.size) }
                    },
                    tunOutput = NatPacketOut(tunOut, nat, plan.mss),
                    config = candCfg,
                    // Внутри WARP ответ идёт дольше (через Cloudflare до своего сервера): попыток больше.
                    settings = if (inner) {
                        NetSettings(attempts = 5, timeoutMs = 2000, retryEveryMs = 800, junkPacketsBeforeHandshake = 1)
                    } else {
                        NetSettings(attempts = 3, timeoutMs = 1000, retryEveryMs = 500, junkPacketsBeforeHandshake = 1)
                    },
                    // Сессия умерла (rekey не проходит, ответов нет) — останавливаем её: перебор
                    // возьмёт этот же сервер ещё раз или следующий. Раньше она числилась «поднятой»
                    // до переподключения всего туннеля, а сайты второго выхода не открывались.
                    // Сервер принял рукопожатие, а данных не пропускает — следующий через 15 с, а не 45
                    // (с 1.10.44-beta3; журнал 24.11, 14:47: NL-FREE#125 молчал на 392 пакета).
                    freshStall = true,
                    onFatal = { reason ->
                        TunnelDebug.stage("второй выход ($label): $reason")
                        runCatching { self?.stop() }
                    },
                    log = { line ->
                        when {
                            line.contains("туннель поднят") -> {
                                TunnelDebug.ok("второй выход поднят: $label")
                                // Повторная попытка удалась — очередь снова принимает пакеты (с 1.10.50-beta1).
                                lane2.paused = false
                                if (protonDownNotified) {
                                    protonDownNotified = false
                                    clearProtonDownNotice()
                                }
                                val rounds = retryRound.getAndSet(0)
                                if (rounds > 0) {
                                    TunnelDebug.stage("второй выход снова работает: $label (с $rounds-го повтора) — его сайты и приложения снова идут через него")
                                }
                                if (myEpoch == epoch.get()) {
                                    TunnelState.second = TunnelStatus.SECOND_UP
                                    lanProxyServer?.emitStatus(force = true)
                                    runCatching { syncAppAutoRules() }
                                }
                            }
                            line.contains("не прошёл") || line.contains("невозможен") ->
                                // С 1.10.26 метка времени в инициации — стандартная TAI64N. Свой сервер
                                // помнит самую большую метку от прошлых версий (она была записана не тем
                                // порядком байт) и, пока не перезапущен, новые инициации считает повтором.
                                TunnelDebug.error(
                                    "второй выход ($label): $line",
                                    if (secondList.size > 1) "беру следующий сервер"
                                    else "проверь второй конфиг и его endpoint; если сервер перестал отвечать сразу после " +
                                        "обновления до 1.10.26 — перезапусти на нём WireGuard/AmneziaWG"
                                )
                            else -> TunnelDebug.stage("второй: $line")
                        }
                    }
                )
                self = dp
                return dp
            }

            // Сколько неудач подряд терпим: при списке серверов — до восьми разных, при своём
            // конфиге — две попытки.
            val maxFails = if (secondList.size > 1) minOf(secondList.size, 8) else 2
            val secondThread = Thread {
                // Внутри WARP второму выходу нужен работающий основной туннель: его инициации
                // идут через WARP. Пока WARP не ответил, они пропали бы впустую.
                if (inner) {
                    // Ждём кусками и бросаем, как только попытку сменили (с 1.10.42). При переборе точек
                    // каждая сменённая попытка раньше ждала свои 30 с и потом писала «основной туннель
                    // не поднялся» — уже после «туннель поднят» следующей (журнал 24.11, 09:46:31 и
                    // 09:46:36), и по журналу выходило, будто второй выход сломан.
                    val waitUntil = System.currentTimeMillis() + 30_000L
                    var primaryUp = false
                    while (!primaryUp && alive() && System.currentTimeMillis() < waitUntil) {
                        primaryUp = try {
                            handshake.await(500, TimeUnit.MILLISECONDS)
                        } catch (e: InterruptedException) {
                            break
                        }
                    }
                    if (!primaryUp || !alive()) {
                        runCatching { lane2.close() }
                        // Сменённой попытке сказать нечего: второй выход поднимет следующая.
                        if (alive()) {
                            TunnelDebug.stage("второй выход не запущен: основной туннель не поднялся")
                            TunnelState.second = TunnelStatus.SECOND_FAILED
                        }
                        return@Thread
                    }
                }
                var index = 0
                var fails = 0
                var attempt = 0
                var totalUp = 0L
                var totalDown = 0L
                while (alive()) {
                    val (peerName, candCfg) = secondList[index % secondList.size]
                    val label = peerName.ifBlank { candCfg.endpoint.render() }
                    // Первая попытка — на том, что уже подготовлено; дальше канал каждый раз новый:
                    // остановленный data plane свой канал закрыл.
                    val plan: SecondPlan?
                    val base: UdpChannel?
                    if (attempt == 0) {
                        plan = secondPlan
                        // Сокет могли закрыть, пока шёл подъём (новая смена сети): тогда канала нет, и
                        // это обычная неудача сервера, а не падение процесса (с 1.10.42).
                        base = innerChannel ?: secondSock?.let { sock ->
                            runCatching { SocketUdpChannel(sock, candCfg.endpoint, 0) }.getOrNull()
                        }
                    } else {
                        plan = planSecondExit(cfg, candCfg)?.takeIf { !inner || (it.local4 != null && it.remote4 != null) }
                        base = when {
                            plan == null -> null
                            inner -> InnerUdpChannel(
                                inject = { packet -> lanes[0].offer(packet) },
                                localIp = plan.local4!!,
                                remoteIp = plan.remote4!!,
                                remotePort = candCfg.endpoint.port,
                                maxPacket = cfg.mtu.coerceIn(576, 1420),
                            ).also { innerRef.set(it) }
                            else -> openSecondSocket(candCfg, plan.remote)?.let { sock ->
                                val old = synchronized(life) {
                                    val prev = secondSocket
                                    secondSocket = sock
                                    prev
                                }
                                runCatching { old?.close() }
                                runCatching { SocketUdpChannel(sock, candCfg.endpoint, 0) }.getOrNull()
                            }
                        }
                    }
                    attempt++
                    var lived = 0L
                    var wasUp = false
                    var noData = false
                    if (plan != null && base != null) {
                        val dp = buildSecond(plan, candCfg, label, base)
                        val owns = synchronized(life) {
                            if (alive()) {
                                plane2 = dp
                                true
                            } else {
                                false
                            }
                        }
                        if (!owns) {
                            runCatching { dp.stop() }
                            break
                        }
                        TunnelState.secondPeer = peerName
                        val startedAt = System.currentTimeMillis()
                        runCatching { dp.run() }
                        lived = System.currentTimeMillis() - startedAt
                        wasUp = dp.handshakeOk
                        noData = dp.freshDead
                        totalUp += dp.bytesUp
                        totalDown += dp.bytesDown
                    }
                    if (!alive()) break
                    // Проработал хотя бы минуту — сервер живой, сессия просто кончилась: тот же сервер
                    // ещё раз. Не ответил или умер сразу — следующий.
                    if (wasUp && lived >= 60_000L) {
                        fails = 0
                    } else {
                        fails++
                        index++
                    }
                    if (fails >= maxFails) {
                        // Все серверы не ответили (с 1.10.50-beta1). Раньше второй выход сдавался до
                        // переподключения туннеля (журнал 26.11: 72 минуты), хотя виноват бывал минутный сбой
                        // самого WARP. Теперь повторяем сами — через 1, 2, 5, 10 мин, дальше раз в 15; пока
                        // ждём, очередь на паузе: сайты второго выхода идут через WARP, «только второй выход» ждёт.
                        lane2.paused = true
                        TunnelState.second = TunnelStatus.SECOND_FAILED
                        runCatching { syncAppAutoRules() }
                        if (ProtonFree.isProton(serviceSettings().secondConf) && !protonDownNotified) {
                            protonDownNotified = true
                            postProtonDownNotice()
                        }
                        val round = retryRound.incrementAndGet()
                        val delay = SecondRetry.delayMs(round)
                        TunnelDebug.stage(
                            if (round == 1) "второй выход: серверы не ответили — ${secondDownNote(exitRules)}; повторю сам через ${SecondRetry.text(delay)}"
                            else "второй выход: серверы снова не ответили (повтор ${round - 1}) — следующий через ${SecondRetry.text(delay)}"
                        )
                        if (!waitSecondRetry(delay) || !alive()) break
                        fails = 0
                        val retryWith = secondList[index % secondList.size]
                        TunnelState.second = TunnelStatus.SECOND_STARTING
                        TunnelDebug.stage("второй выход: пробую снова (повтор $round) — начинаю с ${retryWith.first.ifBlank { retryWith.second.endpoint.render() }}")
                        continue
                    }
                    TunnelState.second = TunnelStatus.SECOND_STARTING
                    val next = secondList[index % secondList.size]
                    val nextLabel = next.first.ifBlank { next.second.endpoint.render() }
                    TunnelDebug.stage(
                        when {
                            noData -> "второй выход: $label не пропускает данные — подключаю $nextLabel"
                            wasUp -> "второй выход: сессия на $label закончилась — подключаю $nextLabel"
                            else -> "второй выход: $label не ответил — пробую $nextLabel"
                        }
                    )
                    try {
                        Thread.sleep(if (wasUp && !noData) 2_000L else 500L)
                    } catch (e: InterruptedException) {
                        break
                    }
                }
                // Очередь закрываем: диспетчер увидит это и вернёт подсети в основной туннель.
                runCatching { lane2.close() }
                if (alive()) {
                    TunnelState.second = TunnelStatus.SECOND_FAILED
                    runCatching { syncAppAutoRules() }
                }
                TunnelDebug.stage("второй выход остановлен: прошло $totalUp вверх / $totalDown вниз")
            }.apply { isDaemon = true; name = "warpscout-vpn-2" }
            val ownsSecond = synchronized(life) {
                if (alive()) {
                    secondSocket = secondSock
                    worker2 = secondThread
                    secondThread.start()
                    true
                } else {
                    false
                }
            }
            if (!ownsSecond) {
                runCatching { lane2.close() }
                runCatching { secondSock?.close() }
            }
        } else {
            runCatching { secondSock?.close() }
        }

        // Свои выходы приложений (с 1.10.52.13): каждый — свой поток и data plane поверх своей
        // очереди (см. runCustomExit). Падают и поднимаются сами, основной туннель не роняют.
        if (customExits.isNotEmpty()) {
            val realityLinks = customExits.filter { dev.warpscout.app.XrayLinks.isXrayLink(it.cfgText) }
                .associate { it.id to it.cfgText }
            val xray = if (realityLinks.isEmpty()) null else synchronized(life) {
                if (!alive()) null else runCatching {
                    dev.warpscout.app.XrayRuntime.start(realityLinks) { fd -> protect(fd) }
                        .also { xraySession = it }
                }.onFailure { TunnelDebug.error("Xray не запустился — резервный выход недоступен") }.getOrNull()
            }
            val customThreads = customExits.map { exit ->
                Thread({
                    val px = exit.proxy
                    val wg = exit.cfg
                    when {
                        // Этап 2: прокси-профиль — TCP-рукав (см. runProxyExit), WG не поднимается.
                        px != null -> runProxyExit(exit, px, tunOut) { alive() }
                        dev.warpscout.app.XrayLinks.isXrayLink(exit.cfgText) -> {
                            val endpoint = xray?.endpoints?.get(exit.id)
                            if (endpoint != null) runXrayExit(exit, endpoint, tunOut) { alive() }
                        }
                        wg != null -> runCustomExit(
                            exit, cfg, tunOut,
                            inject = { packet -> lanes[0].offer(packet) },
                            handshake = handshake,
                            alive = { alive() },
                        )
                    }
                }, "warpscout-exit-${exit.slot}").apply { isDaemon = true }
            }
            val ownsCustom = synchronized(life) {
                if (alive()) {
                    customExits.zip(customThreads).forEach { (exit, t) -> customWorkers[exit.slot] = t }
                    customThreads.forEach { it.start() }
                    true
                } else {
                    false
                }
            }
            if (!ownsCustom) customExits.forEach { runCatching { it.lane.close() } }
        }

        // Отдельный выход Opera VPN (1.10.51.2-opera-draft): стартует только если есть назначенные
        // приложения; пока CONNECT-проверка не прошла, очередь [operaLane] стоит на паузе (fail-closed).
        if (operaLane != null && splitter != null) {
            val fullTun = isFullTunnel(cfg)
            val operaRoutes = if (fullTun) null else runCatching {
                ExitRouter.of(SplitRoutes.prefixesOf(cfg.allowedIps) + operaExtraCidrs)
            }.getOrNull()
            val tOpera = Thread({
                runOperaExit(
                    lane = operaLane,
                    tunOut = tunOut,
                    splitter = splitter,
                    region = settingsNow.operaRegion,
                    viaWarp = settingsNow.operaViaWarp,
                    fullTunnel = fullTun,
                    tunRoutes = operaRoutes,
                    handshake = handshake,
                    tunMtu = cfg.mtu.coerceIn(576, 1420),
                    alive = { alive() },
                )
            }, "warpscout-opera").apply { isDaemon = true }
            val ownsOpera = synchronized(life) {
                if (alive()) {
                    operaWorker = tOpera
                    tOpera.start()
                    true
                } else {
                    false
                }
            }
            if (!ownsOpera) runCatching { operaLane.close() }
        } else if (!quietSession) {
            TunnelState.setOpera(TunnelStatus.OPERA_OFF, "", "", via = TunnelStatus.OPERA_VIA_UNKNOWN)
        }

        // Handshake ждём НЕ здесь (мы и так на отдельном потоке, а главному потоку делать нечего):
        // ждёт [dev.warpscout.app.VpnTunnelController.startAndAwait], опрашивая TunnelState.
        // Тут только страховка: если за 25 с туннель не поднялся — сами себя снимаем и объясняем почему.
        Thread {
            val waited = runCatching { handshake.await(25, TimeUnit.SECONDS) }.getOrDefault(false)
            // Попытку уже сменили — её сторожу сказать нечего. Раньше он всё равно писал
            // «устаревшая попытка: таймаут…» — по строке на каждую точку перебора.
            if (!waited && myEpoch == epoch.get() && !stopped.get() && !TunnelState.up) {
                fail("таймаут: за 25 с handshake не завершился", startId, myEpoch)
            } else if (waited && dataGate(cfg, runText, startId, myEpoch)) {
                // Данные ходят. Через полторы секунды после подъёма (приложения как раз начинают
                // переподключаться) проверяем ещё и настоящим запросом через маршруты телефона;
                // два провала подряд — точка не годится, переходим на следующую. Проверка идёт в
                // своём потоке, поэтому запускается раньше слежения за трафиком (оно ждёт до 8 с).
                startLinkCheck(myEpoch, "после подъёма", 1_500L, reconnectOnFail = true, autoSpeed = true)
                if (!quietSession && serviceSettings().lanProxyEnabled) {
                    syncLanProxyAsync("после подъёма")
                }
                watchTraffic(startId, myEpoch)
            }
        }.apply { isDaemon = true; name = "warpscout-vpn-watch"; start() }
    }

    // 
    // MASQUE TCP выключен в beta4-10.44 и закомментирован целиком.
    // 
    // Почему: резерв не работал ни на одной проверенной сети. Журнал 06.12, 17:01 — TCP до
    // consumer-masque.cloudflareclient.com встаёт за 78 мс, дальше тишина на всех восьми адресах;
    // журнал 07.12 (Samsung) — «резерв MASQUE отключён: сеть режет TLS до Cloudflare». Пока путь
    // существовал, он стоил человеку до 25 секунд ожидания на каждой неудаче, а интерфейс отвечал
    // «уже подключаюсь». Оставлено закомментированным, а не удалённым: если Cloudflare вернёт
    // рабочий CONNECT-IP, код можно вернуть.
    // 
//    /**
//     * Native MASQUE branch: Android TUN carries raw IP packets, so it must bypass DataPlane/WG
//     * crypto entirely. A CONNECT 200 only authenticates the stream; TunnelState becomes UP only
//     * after at least one packet has gone out and one valid IP packet has come back.
//     */
//    private fun startMasqueDataPath(
//        cfg: WarpConfig,
//        startId: Int,
//        myEpoch: Int,
//        alive: () -> Boolean,
//        abandon: () -> Unit
//    ) {
//        val builder = builderFor(cfg)
//        val pfd = try {
//            builder.establish()
//        } catch (e: Exception) {
//            fail("MASQUE TUN: ${e.javaClass.simpleName}: ${e.message?.take(120)}", startId, myEpoch)
//            return
//        }
//        if (pfd == null) {
//            fail("MASQUE TUN не выдан Android", startId, myEpoch)
//            return
//        }
//        val owned = synchronized(life) {
//            if (alive()) {
//                tun = pfd
//                udpSocket = null
//                true
//            } else false
//        }
//        if (!owned) {
//            runCatching { pfd.close() }
//            abandon()
//            return
//        }
//        closeParkedTun()
//        val account = cfg.account
//        val endpoints = buildList {
//            if (cfg.endpoint.port == 443 && cfg.endpoint.host.matches(Regex("162\\.159\\.(198|199)\\.\\d+"))) add(cfg.endpoint)
//            for (subnet in listOf("162.159.198.", "162.159.199.")) {
//                for (host in 1..10) add(Endpoint("$subnet$host", 443))
//            }
//        // Три адреса вместо восьми: каждый шаг установки теперь ограничен 8 секундами (см.
//        // MasqueH2Channel), и восемь попыток означали бы больше минуты ожидания впустую.
//        }.distinct().take(2)
//        // Проба TLS (beta4-10.14): журнал 17:01 показал, что TCP до Cloudflare проходит, а дальше
//        // 8 секунд тишины — и было непонятно, сеть режет рукопожатие по SNI или ломается наш клиент.
//        // Две короткие пробы по 5 с отвечают на это до основных попыток.
//        runCatching { diagnosticsTlsProbe(endpoints.firstOrNull()?.host ?: cfg.endpoint.host) }
//        var channel: MasqueH2Channel? = null
//        var lastError = "no MASQUE endpoint responded"
//        for (endpoint in endpoints) {
//            if (!alive()) break
//            TunnelDebug.stage("MASQUE H2/TCP: connecting to $endpoint with pinned peer key")
//            val attempt = runCatching {
//                // protectedTcp(), а не голый Socket(): без дескриптора protect() возвращает false и
//                // весь резерв «падал» ещё до соединения (см. protectedTcp).
//                MasqueH2Channel(endpoint, account, createProtectedSocket = { protectedTcp() }) { line ->
//                    TunnelDebug.stage(line)
//                }
//            }
//            if (attempt.isSuccess) {
//                channel = attempt.getOrNull()
//                if (channel != null) {
//                    TunnelState.endpoint = endpoint.render()
//                    break
//                }
//            } else {
//                val raw = attempt.exceptionOrNull()?.message?.take(140) ?: lastError
//                lastError = if (raw.contains("Canceled", ignoreCase = true) || raw.contains("cancel", ignoreCase = true)) {
//                    "за 8 с не дошёл до ответа CONNECT-IP (этап выше в журнале: TCP / TLS / CONNECT)"
//                } else raw
//                TunnelDebug.stage("MASQUE endpoint $endpoint failed: $lastError")
//                // protect() — свойство всего приложения, а не адреса: перебирать остальные семь
//                // бессмысленно, и восемь одинаковых строк только прячут причину (beta4-10.12).
//                if (lastError.contains("protect", ignoreCase = true)) {
//                    val noPermission = runCatching {
//                        android.net.VpnService.prepare(this@WarpVpnService) != null
//                    }.getOrDefault(false)
//                    lastError = if (noPermission) {
//                        "нет разрешения на VPN (после переустановки его дают заново) — нажми «Подключить»"
//                    } else {
//                        "protect() отказал — сокет не удалось вывести из туннеля"
//                    }
//                    TunnelDebug.error("MASQUE H2/TCP: $lastError")
//                    break
//                }
//            }
//        }
//        val connected = channel
//        if (connected == null) {
//            synchronized(life) { if (tun === pfd) tun = null }
//            runCatching { pfd.close() }
//            fail("Cloudflare MASQUE H2/TCP не подключился: $lastError", startId, myEpoch)
//            return
//        }
//
//        val tunFd = pfd.fileDescriptor
//        val rawIn = FileInputStream(tunFd)
//        val rawOut = FileOutputStream(tunFd)
//        val plane = MasqueDataPlane(
//            channel = connected,
//            tunInput = rawIn,
//            tunOutput = rawOut,
//            tunReady = tunWaiter(tunFd),
//            onTunnelUp = {
//                if (myEpoch == epoch.get() && !destroyed) {
//                    TunnelState.up = true
//                    TunnelState.phase = TunnelStatus.PHASE_UP
//                    TunnelState.status = "туннель работает · Cloudflare MASQUE H2/TCP"
//                    TunnelState.error = null
//                    TunnelState.busy = false
//                    TunnelState.dataCheckAt = 0L
//                    starting = false
//                    TunnelDebug.ok("Cloudflare MASQUE: двусторонний IP-трафик подтверждён")
//                    TunnelStatusPublisher.request(urgent = true)
//                    postNotification(TunnelState.status)
//                }
//            },
//            onFatal = { reason -> TunnelDebug.error(reason) },
//            probeIpv4 = cfg.account.ipv4,
//            log = { line -> TunnelDebug.stage(line) }
//        )
//        val thread = Thread({
//            val ok = runCatching { plane.run() }.getOrElse {
//                TunnelDebug.error("MASQUE data path: ${it.javaClass.simpleName}: ${it.message?.take(120)}")
//                false
//            }
//            if (myEpoch != epoch.get()) return@Thread
//            val wasUp = plane.tunnelUp
//            TunnelState.up = false
//            TunnelState.dataCheckAt = 0L
//            TunnelState.phase = TunnelStatus.PHASE_IDLE
//            TunnelState.busy = false
//            starting = false
//            if (!stopped.get() && wanted && !destroyed) {
//                masqueRetryAfterMs = System.currentTimeMillis() + MASQUE_RETRY_COOLDOWN_MS
//                if (!wasUp && !autoRebind && !selfDrivenStart) {
//                    fail(
//                        if (ok) "MASQUE CONNECT-IP закрылся до подтверждения трафика"
//                        else "MASQUE H2/TCP не подтвердил двусторонний IP-трафик",
//                        startId,
//                        myEpoch
//                    )
//                } else {
//                    restartAfterNetworkChange(
//                        if (ok) "MASQUE CONNECT-IP stream closed" else "MASQUE CONNECT-IP failed",
//                        R.string.status_reconnect_silent
//                    )
//                }
//            }
//        }, "warpscout-masque-h2").apply { isDaemon = true }
//        val committed = synchronized(life) {
//            if (alive()) {
//                masquePlane = plane
//                worker = thread
//                thread.start()
//                true
//            } else false
//        }
//        if (!committed) {
//            plane.stop()
//            synchronized(life) { if (tun === pfd) tun = null }
//            runCatching { pfd.close() }
//            abandon()
//            return
//        }
//        TunnelState.status = "MASQUE H2/TCP подключён; проверяю двусторонний IP-трафик"
//        TunnelState.endpoint = connectedEndpointLabel(TunnelState.endpoint)
//        TunnelState.dataCheckAt = System.currentTimeMillis()
//        TunnelStatusPublisher.request(urgent = true)
//        TunnelDebug.stage("MASQUE H2/TCP готов; отправлена DNS-проба, трафик маршрутизируется через TUN")
//        postNotification(TunnelState.status)
//        Thread({
//            try { Thread.sleep(MASQUE_FIRST_TRAFFIC_TIMEOUT_MS) } catch (_: InterruptedException) { return@Thread }
//            if (myEpoch == epoch.get() && !plane.tunnelUp && !stopped.get()) {
//                plane.fail("MASQUE H2: no bidirectional IP traffic within ${MASQUE_FIRST_TRAFFIC_TIMEOUT_MS / 1000}s")
//            }
//        }, "warpscout-masque-traffic-timeout").apply { isDaemon = true; start() }
//    }
//
//    private fun scheduleMasqueFallback(cfg: WarpConfig, startId: Int, myEpoch: Int): Boolean {
//        if (!MASQUE_FALLBACK_E2E_VALIDATED) {
//            TunnelDebug.stage("резерв MASQUE отключён: сеть режет TLS до Cloudflare — работаю обычным путём")
//            return false
//        }
//        val settings = serviceSettings()
//        if (quietSession || !isWarpPeer(cfg) || settings.primaryProton) return false
//        val whitelistOn = settings.considerWhitelist ||
//            runCatching { Prefs(this).considerWhitelist }.getOrDefault(false)
//        if (!whitelistOn) {
//            TunnelDebug.stage("MASQUE H2/TCP резерв не запускаю: переключатель «Учитывать MASQUE TCP при подборе» выключен")
//            return false
//        }
//        if (System.currentTimeMillis() < masqueRetryAfterMs) {
//            TunnelDebug.stage("MASQUE резерв временно на паузе после недавнего отказа")
//            return false
//        }
//        if (!masqueFallbackAttempting.compareAndSet(false, true)) return true
//        // Сразу продлеваем окно ожидания startAndAwait, пока поток резерва поднимает TCP/HTTP2.
//        TunnelState.dataCheckAt = System.currentTimeMillis()
//        TunnelState.status = "UDP не прошёл — переключаюсь на MASQUE H2/TCP…"
//        TunnelStatusPublisher.request(urgent = true)
//        Thread({
//            try {
//                if (myEpoch != epoch.get() || stopped.get() || destroyed) return@Thread
//                TunnelDebug.stage("UDP/WireGuard не подтвердил рабочую сессию; учёт MASQUE TCP включён — готовлю MASQUE H2/TCP резерв")
//                val vault = KeyVault(this)
//                val store = vault.masqueAccountStore()
//                val account = runCatching {
//                    MasqueKeySource(store = store, mirrors = emptyList()).account { TunnelDebug.stage(it) }
//                }.getOrElse {
//                    // Профиль ещё не регистрировался (или был сброшен): пробуем зарегистрировать его на лету.
//                    TunnelDebug.stage("MASQUE: локальный профиль не найден — регистрирую устройство Cloudflare")
//                    val raw = MasqueAccountProvisioner(applicationContext).registerAndEnroll { stage ->
//                        TunnelDebug.stage("MASQUE registration: $stage")
//                    }
//                    val parsed = KeySource.parseAccount(raw, "Cloudflare official registration")
//                        ?: throw IllegalStateException("Cloudflare returned an invalid MASQUE profile")
//                    if (!MasqueKeySource.validMasqueKeys(parsed)) {
//                        throw IllegalStateException("Cloudflare returned invalid MASQUE key material")
//                    }
//                    store.save(raw)
//                    parsed
//                }
//                if (!MasqueKeySource.validMasqueKeys(account)) throw IllegalStateException("MASQUE account keys are invalid")
//                if (myEpoch != epoch.get() || stopped.get() || destroyed) return@Thread
//                val endpointHost = account.masqueEndpoint ?: "162.159.198.2"
//                TunnelDebug.stage(
//                    if (account.masqueEndpoint != null) "MASQUE: Cloudflare enrollment endpoint $endpointHost:443"
//                    else "MASQUE: enrollment has no IPv4 peer endpoint; using fallback 162.159.198.2:443"
//                )
//                val masqueText = buildMasqueConfigText(
//                    account = account,
//                    allowedIps = cfg.allowedIps,
//                    dns = cfg.dns,
//                    mtu = cfg.mtu,
//                    extraComments = cfg.comments
//                )
//                TunnelDebug.stage("MASQUE credentials ready; retrying with direct CONNECT-IP (not WireGuard-over-TCP)")
//                startVpn(masqueText, startId)
//            } catch (e: Exception) {
//                masqueRetryAfterMs = System.currentTimeMillis() + MASQUE_RETRY_COOLDOWN_MS
//                TunnelState.dataCheckAt = 0L
//                TunnelDebug.error("MASQUE reserve unavailable: ${e.javaClass.simpleName}: ${e.message?.take(180)}")
//                if (myEpoch == epoch.get() && !stopped.get() && !destroyed) {
//                    fail("UDP tunnel failed and MASQUE reserve unavailable", startId, myEpoch)
//                }
//            } finally {
//                masqueFallbackAttempting.set(false)
//            }
//        }, "warpscout-masque-fallback").apply { isDaemon = true; start() }
//        return true
//    }
//
    private fun connectedEndpointLabel(value: String): String = value.ifBlank { "WARP" }

    // ------------------------------------------------------------ проверка данных после рукопожатия

    /**
     * Рукопожатие прошло — идут ли данные, и не встают ли они через секунду? DNS-запросы внутри
     * сессии (мимо маршрутов телефона, см. DataPlane.sendDataProbe) по расписанию [DataGate]: две
     * ранние пробы и две поздние, окно 4 с. Любой пакет приложений вниз — тоже ответ.
     *
     * С 1.10.30 рабочим туннель считается, только если данные идут и через полторы секунды: сеть
     * человека пропускала рукопожатие и первые 60–200 байт, а дальше молчала (журнал 22.11,
     * 19:04:45 «данные идут: ответ за 82 мс» → через 28 с «нет ответа»), и сервис полчаса
     * объявлял «подключено» точкам, через которые ничего не шло.
     *
     * Итог записывается в память шума этой сети (см. NoiseMemory): «пошли и встали» без шума — и
     * следующая попытка пойдёт с маской. Точку без шума мёртвой не считаем: с маской она может
     * работать (та же 188.114.97.1:500 с tls-fixed держалась 12 часов).
     *
     * @return true — данные идут, туннель объявлен рабочим.
     */
    private fun dataGate(cfg: WarpConfig, text: String, startId: Int, myEpoch: Int): Boolean {
        val p = plane ?: return false
        fun current() = myEpoch == epoch.get() && !stopped.get() && !destroyed
        if (!current()) return false
        val began = System.currentTimeMillis()
        TunnelState.dataCheckAt = began
        TunnelState.status = "рукопожатие есть — проверяю, идут ли данные"
        val slow = slowRadio()
        val gate = if (slow) DataGate.forSlowNetwork() else DataGate()
        try {
            while (current()) {
                when (gate.step(System.currentTimeMillis() - began, p.probeReplies, p.bytesDown)) {
                    DataGate.Step.SEND_PROBE -> p.sendDataProbe()
                    DataGate.Step.WAIT -> Thread.sleep(40)
                    DataGate.Step.DONE -> break
                }
            }
        } catch (e: InterruptedException) {
            return false
        } finally {
            if (TunnelState.dataCheckAt == began) TunnelState.dataCheckAt = 0L
        }
        if (!current()) return false
        val verdict = gate.verdict ?: return false
        val ep = cfg.endpoint.render()
        val noise = JunkLibrary.nameOf(cfg.junk)
        val plain = cfg.junk.isEmpty
        val warp = isWarpPeer(cfg)
        val net = memoryNetKind()
        val kind = when (verdict) {
            DataGate.Verdict.FLOWING -> NoiseBook.WORKED
            DataGate.Verdict.FROZEN -> NoiseBook.FROZE
            DataGate.Verdict.NO_DATA -> NoiseBook.NO_DATA
        }
        // Свой сервер AmneziaWG в память шума не пишем: менять шум сами мы умеем только для WARP.
        // На медленной связи (с 1.10.40) — только «работал»: «встал» на H/H+ — чаще радио и очередь
        // в соте, чем фильтр, а память у мобильной сети общая с LTE: шум потом обходили бы и там.
        val blameNoise = warp && (!slow || verdict == DataGate.Verdict.FLOWING)
        if (blameNoise) runCatching { NoiseMemory.note(this, net, noise, kind, ep) }
        if (verdict == DataGate.Verdict.FLOWING) {
            val ms = p.probeReplyMs.takeIf { it >= 0L } ?: gate.firstMs.coerceAtLeast(0L)
            TunnelDebug.ok(
                if (p.probeReplies > 0) "данные идут: первый ответ через туннель за $ms мс, поздний тоже пришёл"
                else "данные идут: приложения получают ответы"
            )
            markTunnelUp(cfg, text, myEpoch)
            return true
        }
        val label = if (plain) "без шума" else "шум $noise"
        val reason = if (verdict == DataGate.Verdict.FROZEN) {
            "данные не идут через $ep ($label): пошли и встали — первый ответ за ${gate.firstMs} мс, " +
                "а через полторы секунды тишина"
        } else {
            "данные не идут через $ep ($label): рукопожатие есть, а за ${gate.windowMs / 1000.0} с " +
                "ни ответа через туннель, ни одного пакета вниз"
        }
        if (slow) noteSlowRadio("остановку данных шуму и точке не приписываю — пробую дальше")
        if (blameNoise) {
            val next = runCatching {
                NoiseMemory.replacement(this, net, noise, JunkLibrary.serviceOrder().map { it.name })
            }.getOrNull()
            if (next != null) TunnelDebug.stage("на этой сети шум $noise замерзает — следующая попытка с шумом $next")
        }
        // Точку — в мёртвые для этой сети и из памяти «работала здесь», но только с маской: без шума
        // виноват скорее сам чистый WireGuard, а не точка. На медленной связи — нет (см. выше).
        if (!plain && !slow) markDataDead(ep)
        // Резерва MASQUE больше нет (beta4-10.44): если UDP-туннель не подтвердил данные, честно
        // говорим причину и уходим на следующую точку перебора — без ожидания TCP, которого нет.
        fail(reason, startId, myEpoch)
        return false
    }

    /**
     * Записать в память шума этой сети итог для туннеля, который работает сейчас (текст —
     * [lastConfigText]). [onlyPlain] — только если он без шума. Свой сервер AmneziaWG не пишем.
     */
    private fun noteRunningNoise(kind: Char, onlyPlain: Boolean) {
        // На медленной связи (с 1.10.40) замерзание шуму не приписываем — см. dataGate.
        if (kind != NoiseBook.WORKED && slowRadio()) {
            noteSlowRadio("остановку данных шуму не приписываю")
            return
        }
        runCatching {
            val text = lastConfigText ?: return@runCatching
            val cfg = WgConf.toWarpConfig("WARP", text) ?: return@runCatching
            if (!isWarpPeer(cfg)) return@runCatching
            if (onlyPlain && !cfg.junk.isEmpty) return@runCatching
            val noise = JunkLibrary.nameOf(cfg.junk)
            NoiseMemory.note(this, memoryNetKind(), noise, kind, cfg.endpoint.render())
            if (kind != NoiseBook.WORKED) {
                val next = NoiseMemory.replacement(this, memoryNetKind(), noise, JunkLibrary.serviceOrder().map { it.name })
                if (next != null) TunnelDebug.stage("на этой сети шум $noise замерзает — следующий подъём с шумом $next")
            }
        }
    }

    /** Пир — Cloudflare WARP (а не свой сервер WireGuard/AmneziaWG). */
    private fun isWarpPeer(cfg: WarpConfig): Boolean =
        cfg.account.peerPublicB64.trim() == WarpDefaults.WARP_PEER_PUBLIC

    /**
     * Маршруты из снимка настроек вместо маршрутов конфига (с 1.10.33). null — менять нечего:
     * старый снимок без routesConfigured или маршруты уже совпадают. Пустой список в новом снимке
     * намеренный (например, браузеру пока нечего направлять в туннель). Строка «маршруты: …» — при
     * каждом подъёме: по ней в журнале видно, в каком режиме поднялся туннель.
     */
    private fun routesFromSettings(cfg: WarpConfig): Pair<WarpConfig, String>? = runCatching {
        val s = serviceSettings()
        if (!s.routesConfigured) return@runCatching null
        val wanted = SplitRoutes.prefixesOf(s.routes)
        if (s.routesNote.isNotBlank()) TunnelDebug.stage("маршруты: ${s.routesNote}")
        val had = SplitRoutes.prefixesOf(cfg.allowedIps)
        if (wanted == had) return@runCatching null
        val next = cfg.copy(allowedIps = wanted.joinToString(", "))
        TunnelDebug.stage("маршруты — нынешние из «Маршрутов» (${wanted.size}), а не из сохранённого конфига (${had.size})")
        next to WgConf.render(next)
    }.getOrNull()

    /**
     * Шум под текущую сеть: если шум конфига здесь замерзает (см. NoiseMemory), — конфиг с маской,
     * которая здесь работала или идёт следующей по [JunkLibrary.serviceOrder]. null — менять не нужно.
     *
     * Только для WARP: у своего сервера AmneziaWG шум — часть договорённости с сервером. H1–H4,
     * S1–S4 и прочие ключи AWG остаются как были: меняются только мусорные пакеты перед рукопожатием.
     */
    private fun noiseForNetwork(cfg: WarpConfig): Pair<WarpConfig, String>? = runCatching {
        if (!isWarpPeer(cfg)) return@runCatching null
        val net = memoryNetKind()
        if (net.isBlank()) return@runCatching null
        val current = JunkLibrary.nameOf(cfg.junk)
        val pick = NoiseMemory.replacement(this, net, current, JunkLibrary.serviceOrder().map { it.name })
            ?: return@runCatching null
        val lib = JunkLibrary.byName(pick) ?: return@runCatching null
        val old = cfg.junk.awg
        // Jc/Jmin/Jmax — из настроек (beta4-10.4): их меняют, когда WARP перестаёт работать, и смена
        // шума не должна возвращать прежние числа.
        val settings = serviceSettings()
        val awg = lib.awg.copy(
            jc = settings.junkJc, jmin = settings.junkJmin, jmax = settings.junkJmax,
            h1 = old.h1, h2 = old.h2, h3 = old.h3, h4 = old.h4,
            s1 = old.s1, s2 = old.s2, s3 = old.s3, s4 = old.s4,
            extra = old.extra
        )
        val next = cfg.copy(junk = lib.copy(awg = awg))
        val text = WgConf.render(next)
        TunnelDebug.stage("на этой сети шум $current замерзает — подключаюсь к ${cfg.endpoint.render()} с шумом ${lib.name}")
        next to text
    }.getOrNull()

    /**
     * Туннель работает: данные через него идут. Всё, что раньше делалось сразу после рукопожатия, —
     * здесь: статус, память точки, сохранённый конфиг для перезагрузки, уведомление, дозор.
     */
    private fun markTunnelUp(cfg: WarpConfig, text: String, myEpoch: Int) {
        TunnelState.up = true
        TunnelState.phase = dev.warpscout.core.state.TunnelStatus.PHASE_UP
        // Туннель поднят — цикл перебора закончен, следующая авария начнёт новый. Раньше
        // счётчик сбрасывался только при переподъёме самим сервисом: после ручного
        // «Подключить» он оставался исчерпанным, и сервис больше не менял точку сам.
        rotationsSinceUp = 0
        // Проверочный подъём подбора (quiet) — ещё не выбор точки (с 1.10.34). Журнал 23.11: такие
        // подъёмы записывались как «работающая точка», и после подбора туннель пошёл на
        // 8.39.214.6:928 (через неё данные не шли, 0/8), а не на победителя 8.34.70.3:8854.
        if (!quietSession) {
            // Память «на такой сети работает такая точка»: следующая смена сети начнётся
            // сразу с неё, без неудачной попытки на адресе из другой сети.
            runCatching {
                EndpointMemory.remember(this, memoryNetKind(), cfg.endpoint.render())
            }
            // Ровно этот текст и поднимется после перезагрузки, обновления или перезапуска
            // системой: точка в нём та, что работает сейчас (см. TunnelLastConfig).
            runCatching { TunnelLastConfig.save(this, text) }
        }
        TunnelDebug.ok(
            "туннель поднят: ${cfg.endpoint.render()}" +
                if (quietSession) " (проверка подбора — точку не запоминаю)" else ""
        )
        TunnelState.status = getString(R.string.notif_active, cfg.endpoint.render())
        postNotification(getString(R.string.notif_active, cfg.endpoint.render()))
        if (!quietSession) scheduleWifiDiagnostic(WIFI_DIAGNOSTIC_FIRST_MS)
        // Прежние соединения приложений: после смены сети — сбросить все, иначе — зависшие (с 1.10.50-beta1).
        if (!quietSession) resetStaleConnections(myEpoch)
        // Тихая проверка соседних точек: сессию не трогает, очередь держит свежей. Проверке подбора
        // она не нужна — её сессия живёт секунды.
        if (!quietSession) startSentry(cfg, myEpoch)
    }

    // ------------------------------------------------ зависшие соединения после переподключения (с 1.10.50-beta1)

    /**
     * Туннель поднялся: прежние соединения приложений сбрасываем (см. TcpGuard), чтобы приложения сразу
     * открыли новые через новую сессию, а не ждали своего таймаута. Сеть сменилась (другая сим-карта,
     * Wi-Fi ↔ мобильная) — сбрасываем все, кроме идущих через второй выход (его сервер тот же, и соединения
     * через него переживают переподключение WARP). Сеть та же — только те, что к подъёму ждали ответа.
     */
    private fun resetStaleConnections(myEpoch: Int) {
        val handle = baselineNetwork?.networkHandle ?: 0L
        val prev = lastUpNetHandle
        if (handle != 0L) lastUpNetHandle = handle
        val netChanged = prev != 0L && handle != 0L && handle != prev
        Thread({
            try {
                val stale = tcpGuard.staleFlows(all = netChanged)
                if (stale.isEmpty() || myEpoch != epoch.get()) return@Thread
                // Владельцев узнаём до сброса: после него соединения у системы уже нет.
                val owners = stale.take(MAX_RESET_LOOKUPS).associateWith { ownerUidOf(it) }
                val keep = if (netChanged) stale.filter { viaSecondExit(it, owners[it] ?: -1) } else emptyList()
                val list = if (keep.isEmpty()) stale else stale.filter { it !in keep }
                if (list.isEmpty()) return@Thread
                val n = tcpGuard.reset(list)
                if (n <= 0) return@Thread
                val who = appCounts(list.mapNotNull { owners[it] })
                TunnelDebug.stage(
                    (if (netChanged) "сеть сменилась — сбросил прежние соединения приложений" else "после переподключения сбросил зависшие соединения") +
                        " ($n${if (who.isNotEmpty()) ": $who" else ""}): приложения сразу откроют новые через новую сессию, а не будут ждать таймаута" +
                        (if (keep.isNotEmpty()) "; через второй выход — оставил ${keep.size}" else "")
                )
            } catch (e: Throwable) {
                runCatching { TunnelDebug.stage("сброс прежних соединений не удался: ${e.javaClass.simpleName}") }
            }
        }, "warpscout-tcp-reset").apply { isDaemon = true }.start()
    }

    /** Сброшенных по ходу сессии — в журнал первые несколько, дальше только счёт. */
    private val reactiveSaid = java.util.concurrent.atomic.AtomicInteger(0)

    /** Прежнее соединение молчало после переподключения — TcpGuard сейчас его сбросит (зовётся до сброса). */
    private fun noteReactiveReset(f: TcpGuard.Flow) {
        val n = reactiveSaid.incrementAndGet()
        if (n > REACTIVE_SAY_LIMIT) return
        val uid = ownerUidOf(f)
        val name = if (uid >= 0) appCounts(listOf(uid)).substringBefore(" ×") else ""
        TunnelDebug.stage(
            "соединение ${if (name.isNotEmpty()) "$name " else ""}(${f.describe()}) молчит после переподключения " +
                "${tcpGuard.staleMs / 1000} с, а туннель работает — сбросил, приложение откроет новое" +
                (if (n == REACTIVE_SAY_LIMIT) "; дальше такие сбросы не пишу по одному" else "")
        )
    }

    /** Чьё соединение (uid); −1 — система не сказала (Android до 10 или соединения уже нет). */
    private fun ownerUidOf(f: TcpGuard.Flow): Int {
        if (Build.VERSION.SDK_INT < 29) return -1
        val cm = getSystemService(android.net.ConnectivityManager::class.java) ?: return -1
        return runCatching { cm.getConnectionOwnerUid(android.system.OsConstants.IPPROTO_TCP, f.appAddress, f.srvAddress) }
            .getOrDefault(-1)
    }

    /** «Telegram ×5, Instagram ×2» — по uid владельцев. */
    private fun appCounts(uids: List<Int>): String {
        if (uids.isEmpty()) return ""
        val counts = LinkedHashMap<String, Int>()
        for (uid in uids) {
            if (uid < 0) continue
            val name = runCatching {
                val pkg = packageManager.getPackagesForUid(uid)?.firstOrNull() ?: return@runCatching null
                @Suppress("DEPRECATION")
                packageManager.getApplicationLabel(packageManager.getApplicationInfo(pkg, 0)).toString()
            }.getOrNull() ?: continue
            counts[name] = (counts[name] ?: 0) + 1
        }
        return counts.entries.sortedByDescending { it.value }.take(5)
            .joinToString(", ") { (name, c) -> if (c > 1) "$name ×$c" else name }
    }

    /**
     * Соединение идёт через второй выход: приложение с «Второй выход», или адрес из списков второго
     * выхода у приложения с «Само». Всегда WARP — нет. IPv6 во второй выход не ходит.
     */
    private fun viaSecondExit(f: TcpGuard.Flow, uid: Int): Boolean {
        val d = secondDispatcher ?: return false
        val rule = if (uid >= 0) d.appExits?.manualRuleOf(uid) ?: AppExit.AUTO else AppExit.AUTO
        return when (rule) {
            AppExit.SECOND -> true
            AppExit.WARP -> false
            else -> !f.v6 && d.router.route(f.srv) == 1
        }
    }

    /**
     * Точка пропускает рукопожатие, но не данные. Для перебора на этой сети она мертва (как «порт
     * закрыт»), а запись «на этой сети работала она» стираем: иначе каждый переподъём начинался бы
     * с неё (журнал 22.11: три переподключения подряд на 188.114.97.1:500 и ни одного на следующую).
     */
    private fun markDataDead(endpoint: String) {
        if (endpoint.isBlank()) return
        sentryMarkDead(endpoint)
        runCatching { EndpointMemory.forget(this, memoryNetKind(), endpoint) }
    }

    /** Причина отказа — «рукопожатие есть, данных нет» или «пошли и встали» (см. [dataGate]). */
    private fun isDataDead(reason: String?): Boolean = reason.orEmpty().contains("данные не идут")

    /**
     * Отказ был без шума (чистый WireGuard): точку за него мёртвой не считаем — следующая попытка
     * пойдёт с маской, и с ней точка может работать.
     */
    private fun isPlainNoise(reason: String?): Boolean = reason.orEmpty().contains("(без шума)")

    /**
     * «Туннель поднят, а интернета нет» — отдельный диагноз: if up, но счётчики нулевые, значит
     * маршруты не совпали (split-tunnel) или пира не шлёт трафик. Молча это оставлять нельзя.
     */
    private fun watchTraffic(startId: Int, myEpoch: Int) {
        val deadline = System.currentTimeMillis() + 8000
        while (System.currentTimeMillis() < deadline && !stopped.get() && myEpoch == epoch.get()) {
            val p = plane
            // «Трафик пошёл» — только когда что-то пришло ВНИЗ. Раньше хватало байт вверх, и в
            // журнале стояло «✓ трафик пошёл: вверх 5542, вниз 0 байт» — галочка при мёртвой точке.
            if (p != null && p.bytesDown > 0) {
                TunnelDebug.ok("трафик пошёл: вверх ${p.bytesUp}, вниз ${p.bytesDown} байт")
                TunnelDebug.bytesUp = p.bytesUp
                TunnelDebug.bytesDown = p.bytesDown
                return
            }
            Thread.sleep(500)
        }
        if (!stopped.get() && TunnelState.up && myEpoch == epoch.get()) {
            val p = plane ?: return
            TunnelDebug.bytesUp = p.bytesUp
            TunnelDebug.bytesDown = p.bytesDown
            if (p.bytesUp == 0L && p.bytesDown == 0L) {
                TunnelDebug.error(
                    "туннель поднят, но ноль пакетов за 8 с",
                    "проверь AllowedIPs: в split-tunnel через WARP идут только перечисленные сети"
                )
                postNotification(getString(R.string.notif_no_traffic))
            } else if (p.bytesDown == 0L) {
                // Сама точка проверена ответом через туннель (см. dataGate), а приложениям за 8 с
                // ничего не пришло: решит проверка связи — она уже идёт.
                TunnelDebug.stage("приложения отправили ${p.bytesUp} байт, ответов им пока нет — жду проверку связи")
            }
        }
    }

    // ------------------------------------------------------------ проверка связи
    //
    // «Подключено» раньше значило «handshake прошёл». Этого мало: в журнале 00:58–01:21 handshake
    // проходил каждый раз, а данные назад не шли («трафик пошёл: вверх 4768, вниз 0 байт»), и
    // экран всё это время показывал «подключено». Сторож «сессия молчит» ловит такое только при
    // 50 пакетах за 45 с, а Telegram, потерявший связь, столько не шлёт. Поэтому теперь после
    // подъёма, по подозрению из data plane и при открытии экрана сервис проверяет связь настоящим
    // запросом через туннель: Cloudflare по IP (заодно видно, через WARP ли ушёл запрос, и откуда
    // виден выход) и TCP-соединение с сервером Telegram. Два провала подряд — переподключение.

    /**
     * Когда последний раз проверяли связь. По подозрению проверяем не чаще раза в
     * [LINK_SUSPECT_GAP_MS]: приложение может часами слать пакеты в никуда, и будить радио
     * проверкой на каждый такой поток незачем.
     *
     * 45 секунд, а не 2 минуты (с 1.10.52.10): в журнале 10.12 фоновая проверка (медиа Telegram)
     * пробежала незадолго до обрыва и заглушила сторож на всё окно — туннель без данных ждал
     * двух неудачных rekey (~90 с вместо ~30 с). Проверка — два мелких запроса через туннель,
     * раз в 45 с подозрения это копейки рядом с «интернета нет полторы минуты».
     */
    @Volatile
    private var lastLinkCheckAt = 0L
    private val LINK_SUSPECT_GAP_MS = 45_000L

    /** Когда последний раз переподнимали туннель из-за «трафик идёт мимо» (с 1.10.44-beta1). */
    @Volatile
    private var bypassHealAt = 0L

    /** Последний удачный замер после подъёма: когда, на какой точке и сети (с 1.10.44-beta1, см. UP_SPEED_GAP_MS). */
    @Volatile
    private var upSpeedAt = 0L

    @Volatile
    private var upSpeedKey = ""

    /** Проверка уже идёт — вторую параллельно не запускаем. */
    private val linkCheckBusy = java.util.concurrent.atomic.AtomicBoolean(false)

    /** Серверы Telegram (DC2 и DC1, порт 443): для проверки хватает TCP-соединения. */
    private val TELEGRAM_DCS = listOf("149.154.167.51", "149.154.175.53")

    /** Итог одной проверки связи. */
    private data class LinkResult(
        val web: Int,
        val webMs: Int,
        val exit: String,
        val tg: Int,
        val tgMs: Int,
        val webNote: String,
    )

    private fun linkAlive(myEpoch: Int): Boolean =
        myEpoch == epoch.get() && !stopped.get() && !destroyed && TunnelState.up

    /**
     * Проверить связь в своём потоке. [reconnectOnFail] — если и повторная проверка не получила
     * ответа, сессия мертва: переподнимаем туннель тем же путём, что и после обрыва (с его
     * лимитами — бесконечного цикла переподключений не будет).
     */
    private fun probeVkUrl(urlStr: String): String {
        val t0 = System.currentTimeMillis()
        return runCatching {
            val conn = (java.net.URL(urlStr).openConnection() as java.net.HttpURLConnection).apply {
                instanceFollowRedirects = false
                connectTimeout = 4000
                readTimeout = 4000
                requestMethod = "HEAD"
            }
            try {
                val code = conn.responseCode
                val ms = System.currentTimeMillis() - t0
                "HTTP $code за $ms мс"
            } finally {
                conn.disconnect()
            }
        }.getOrElse { e ->
            val ms = System.currentTimeMillis() - t0
            "✗ ${e.javaClass.simpleName}: ${e.message ?: "ошибка"} ($ms мс)"
        }
    }

    private fun startLinkCheck(
        myEpoch: Int,
        reason: String,
        delayMs: Long,
        reconnectOnFail: Boolean,
        autoSpeed: Boolean = false,
    ) {
        if (!linkCheckBusy.compareAndSet(false, true)) return
        val thread = Thread({
            try {
                if (delayMs > 0L) Thread.sleep(delayMs)
                if (!linkAlive(myEpoch)) return@Thread
                var result = runLinkCheck()
                if (result.web == TunnelStatus.LINK_FAIL && linkAlive(myEpoch)) {
                    // Одна потеря — ещё не диагноз: первый запрос после подъёма иногда ждёт
                    // маршрута. Повторяем через 4 секунды (на медленной связи — через 6) и только потом решаем.
                    Thread.sleep(if (slowRadio()) 6_000L else 4_000L)
                    if (!linkAlive(myEpoch)) return@Thread
                    result = runLinkCheck()
                }
                if (!linkAlive(myEpoch)) return@Thread
                TunnelState.setLink(System.currentTimeMillis(), result.web, result.webMs, result.tg, result.tgMs, result.exit)
                reportLink(reason, result)
                // Трафик идёт мимо туннеля (с 1.10.44-beta1). Журнал 24.11, 13:38–13:41: после подбора туннель
                // «работал» (rekey проходили), а проверка трижды писала «ответ пришёл мимо WARP» и «Telegram не
                // отвечает» — три минуты всё шло мимо, пока человек не нажал «Сохранить и применить».
                // Переподнимаем сами, не чаще раза в 15 минут — по кругу не пойдём.
                if (!quietSession && wanted && linkAlive(myEpoch) && result.web == TunnelStatus.LINK_BYPASS &&
                    result.webNote == BYPASS_WARP_NOTE && result.tg == TunnelStatus.LINK_FAIL
                ) {
                    val now = System.currentTimeMillis()
                    if (bypassHealAt <= 0L || now - bypassHealAt !in 0 until BYPASS_HEAL_GAP_MS) {
                        bypassHealAt = now
                        restartAfterNetworkChange(
                            "трафик идёт мимо туннеля (ответ пришёл мимо WARP, Telegram не отвечает)",
                            R.string.status_reconnect_silent
                        )
                        return@Thread
                    }
                    TunnelDebug.stage("трафик снова мимо туннеля — переподнимал меньше 15 минут назад, жду")
                }
                // Площадка выхода (с 1.10.34): в память — по ней перебор ставит выход за рубежом
                // раньше московского. Она также входит в состояние проверки медиа Telegram.
                val site = if (result.web == TunnelStatus.LINK_OK) ExitSite.fromSummary(result.exit) else ""
                if (site.isNotEmpty()) {
                    TunnelState.endpoint.takeIf { it.isNotBlank() }?.let { ep ->
                        runCatching { SiteMemory.note(this, memoryNetKind(), ep, site, live = !quietSession) }
                    }
                    if (!quietSession) {
                        runCatching { applyTelegramRoute(site) }
                        // Строка в журнал — когда площадка сменилась, а не на каждую проверку связи
                        // (она идёт при каждом открытии экрана).
                        if (site != siteSaid) {
                            siteSaid = site
                            if (ExitSite.isRussian(site)) {
                                TunnelDebug.stage(
                                    "выход WARP через ${ExitSite.describe(site)}: там медиа Telegram и часть сайтов режут фильтры" +
                                        (if (tgViaSecond) " — Telegram идёт через второй выход" else "")
                                )
                            }
                        }
                    }
                }
                if (!quietSession && result.web == TunnelStatus.LINK_OK && linkAlive(myEpoch) && tgMediaDue(site)) {
                    runCatching { checkTelegramMedia(myEpoch, site) }
                }
                // Аварийная проверка выхода для приложений «Само» — в своём потоке.
                if (!quietSession && result.web == TunnelStatus.LINK_OK && linkAlive(myEpoch)) {
                    runCatching { appAutoAfterLink(myEpoch, site) }
                }
                if (!quietSession && reason == "открыт экран" && linkAlive(myEpoch)) {
                    runCatching {
                        val vkMain = probeVkUrl("https://vk.ru/")
                        val vkApi = probeVkUrl("https://api.vk.com/method/utils.getServerTime")
                        TunnelDebug.stage("диагностика VK: vk.ru — $vkMain; api.vk.com — $vkApi")
                    }
                }
                if (!linkAlive(myEpoch)) return@Thread
                val settings = serviceSettings()
                if (result.web == TunnelStatus.LINK_FAIL && reconnectOnFail && wanted && linkAlive(myEpoch) && quietSession) {
                    // Проверочный подъём подбора точку не меняет: «связи нет» — это и есть ответ
                    // проверки, а переключение подменило бы проверяемую точку другой (с 1.10.30).
                    TunnelDebug.stage("проверка в подборе: связи через точку нет — точку не меняю, это итог проверки")
                } else if (result.web == TunnelStatus.LINK_FAIL && reconnectOnFail && wanted && linkAlive(myEpoch)) {
                    if (settings.linkReconnect) {
                        switchAfterDeadLink()
                    } else {
                        TunnelDebug.stage("переподключение по проверке связи выключено в настройках — туннель не трогаю")
                    }
                } else if (result.web != TunnelStatus.LINK_FAIL && autoSpeed && settings.speedAuto && !quietSession) {
                    // Связь есть — заодно проверим, что данные не встают через пару десятков
                    // килобайт («заморозка»), и покажем примерную скорость. На медленной связи (с
                    // 1.10.40) — нет: полмегабайта на 0,3–1 Мбит/с — это 5–15 с занятого канала ровно
                    // тогда, когда приложения переподключаются, а «встал» там чаще радио, чем фильтр.
                    if (slowRadio()) {
                        noteSlowRadio("замер скорости после подъёма пропускаю — он занял бы весь канал")
                    } else if (upSpeedRecent()) {
                        // С 1.10.44-beta1: журнал 24.11 — 44 замера по 512 КБ за 4 часа, почти все после
                        // переподъёмов из-за смены сети, ровно когда Telegram и остальные переподключаются.
                        TunnelDebug.stage(
                            "замер скорости после подъёма пропускаю: на этой точке и сети он прошёл " +
                                "${(System.currentTimeMillis() - upSpeedAt) / 60_000} мин назад"
                        )
                    } else {
                        startSpeedTest(myEpoch, "после подъёма", full = false, delayMs = 400L)
                    }
                }
            } catch (e: InterruptedException) {
                // штатная остановка вместе с сервисом
            } catch (e: Throwable) {
                runCatching {
                    TunnelDebug.stage("проверка связи не удалась: ${e.javaClass.simpleName} ${e.message.orEmpty().take(80)}")
                }
            } finally {
                linkCheckBusy.set(false)
            }
        }, "warpscout-link")
        thread.isDaemon = true
        thread.priority = Thread.MIN_PRIORITY
        thread.start()
    }

    /**
     * Одна проверка. Сокеты обычные (без protect), то есть идут через сам туннель. Если адрес не
     * входит в маршруты туннеля (раздельные маршруты, «только выбранные приложения»), проверка про
     * туннель ничего не скажет — так и помечаем, а не объявляем туннель мёртвым.
     */
    private fun runLinkCheck(): LinkResult {
        lastLinkCheckAt = System.currentTimeMillis()
        // Маршруты tun вместе с адресами DNS (с 1.10.35, см. tunRoutesOf).
        val routes = currentRoutes()
        // С 1.10.28 сам WarpScout входит в туннель и в режиме «только выбранные» (см.
        // applyAppSplit) — мимо идут только адреса вне маршрутов.
        fun routed(ip: String): Boolean = routedIp(routes, ip)

        var web = TunnelStatus.LINK_FAIL
        var webMs = -1
        var exit = ""
        var webNote = ""
        if (!routed("1.1.1.1")) {
            web = TunnelStatus.LINK_BYPASS
            webNote = "адрес проверки не в маршрутах туннеля"
        } else {
            val t0 = android.os.SystemClock.elapsedRealtime()
            // На медленной связи (H+, H — с 1.10.40) ответ под нагрузкой идёт секундами: ждём 10 с, а не 5.
            val slow = slowRadio()
            val body = runCatching { httpGetSmall(dev.warpscout.core.net.CfTrace.URL_BY_IP, if (slow) 10_000 else 5_000) }
            val trace = dev.warpscout.core.net.CfTrace.parse(body.getOrNull())
            if (trace != null) {
                webMs = (android.os.SystemClock.elapsedRealtime() - t0).toInt()
                exit = trace.summary()
                web = if (trace.viaWarp) TunnelStatus.LINK_OK else TunnelStatus.LINK_BYPASS
                if (!trace.viaWarp) webNote = BYPASS_WARP_NOTE
            } else {
                webNote = body.exceptionOrNull()
                    ?.let { "${it.javaClass.simpleName}: ${it.message.orEmpty().take(60)}" }
                    ?: "ответ не похож на Cloudflare"
            }
        }

        var tg = TunnelStatus.LINK_FAIL
        var tgMs = -1
        val tgRouted = TELEGRAM_DCS.filter { routed(it) }
        if (tgRouted.isEmpty()) {
            tg = TunnelStatus.LINK_BYPASS
        } else {
            for (host in tgRouted) {
                val t0 = android.os.SystemClock.elapsedRealtime()
                val ok = runCatching {
                    java.net.Socket().use { sock -> sock.connect(InetSocketAddress(host, 443), if (slowRadio()) 6_000 else 3_000) }
                }.isSuccess
                if (ok) {
                    tg = TunnelStatus.LINK_OK
                    tgMs = (android.os.SystemClock.elapsedRealtime() - t0).toInt()
                    break
                }
            }
        }
        return LinkResult(web, webMs, exit, tg, tgMs, webNote)
    }

    // ------------------------------------------------------------ Telegram при выходе через Россию
    //
    // Telegram «Само» остаётся на штатном выходе, пока короткая проба медиа не подтверждает отказ
    // через WARP. Если та же проба проходит через второй выход — новые соединения переключаются туда;
    // после восстановления медиа через WARP новые соединения возвращаются. Скорость сама по себе
    // не меняет маршрут, а уже открытые соединения не переносятся.

    /** Telegram сейчас идёт через второй выход: подсети Telegram — в таблице второго выхода. */
    @Volatile
    private var tgViaSecond = false

    /**
     * Выбор человека для Telegram в его строке «Туннелирования» (с 1.10.39): AppExit.AUTO — как
     * раньше (Москва и вопрос), WARP — всегда через WARP, SECOND — всегда через второй выход. Выбран —
     * не спрашиваем и сами не переключаем: 23.11 Telegram застрял на втором выходе без медиа, и
     * вернуть его можно было, только выключив второй выход.
     */
    @Volatile
    private var tgFixed = AppExit.AUTO

    /** Выход по приложениям из настроек (с 1.10.39): пакет → «Всегда WARP» / «Второй выход». */
    private fun appExitRules(): Map<String, Int> =
        runCatching { AppExit.decodeAll(serviceSettings().appExits) }.getOrDefault(emptyMap())

    /** Выбор для Telegram: одинаковый у всех клиентов Telegram с правилом — он, иначе «Само». */
    private fun telegramFixed(rules: Map<String, Int>): Int {
        val chosen = rules.filterKeys { AppServices.serviceOf(it)?.title == "Telegram" }.values.toSet()
        return if (chosen.size == 1) chosen.first() else AppExit.AUTO
    }

    private data class CachedAppInfo(val uid: Int, val label: String, val at: Long)

    /** Кэш UID и названий приложений (TTL 10 мин): убирает 0,4–1,0 с IPC к PackageManager на каждом переподключении. */
    private val appInfoCache = java.util.concurrent.ConcurrentHashMap<String, CachedAppInfo>()
    private val APP_INFO_CACHE_TTL_MS = 10 * 60_000L

    private fun resolveAppInfo(pkg: String): CachedAppInfo? {
        val now = System.currentTimeMillis()
        val cached = appInfoCache[pkg]
        if (cached != null && now - cached.at in 0 until APP_INFO_CACHE_TTL_MS) {
            return if (cached.uid >= 0) cached else null
        }
        val info = runCatching {
            @Suppress("DEPRECATION")
            packageManager.getApplicationInfo(pkg, 0)
        }.getOrNull()
        if (info == null) {
            appInfoCache[pkg] = CachedAppInfo(-1, pkg, now)
            return null
        }
        val label = runCatching { packageManager.getApplicationLabel(info).toString() }.getOrDefault(pkg)
        val entry = CachedAppInfo(info.uid, label, now)
        appInfoCache[pkg] = entry
        return entry
    }

    /**
     * Таблица выхода по приложениям на эту сессию (см. AppExitTable): пакеты → uid установленных
     * приложений. Android 10+ сообщает владельца через ConnectivityManager.getConnectionOwnerUid;
     * если владелец неизвестен, адресный второй выход безопасно не применяется. [auto] означает
     * автоматический failover: таблица нужна даже без ручных правил.
     *
     * Свои выходы приложений (с 1.10.52.13): [customRules] — пакет → слот активного своего выхода
     * (0-based; рукав диспетчера = 2 + слот). Такое правило строгое: при лежащем профиле приложение
     * ждёт, а не сваливается в WARP с чужим регионом.
     */
    private fun buildAppExits(
        rules: Map<String, Int>,
        auto: Boolean = false,
        customRules: Map<String, Int> = emptyMap(),
        customNames: List<String> = emptyList(),
        operaApps: List<String> = emptyList(),
        operaLane: Int = -1,
        /**
         * Строим таблицу РАДИ ОДНОЙ строгой изоляции (шлюз `StrictIsolation.wanted` — обычный WARP
         * без второго/custom/Opera-выхода или основной Proton): правил нет, адресные ограничения
         * не применяются, для остальных пакетов таблица прозрачна.
         */
        isolationOnly: Boolean = false,
    ): AppExitTable? {
        val settings = serviceSettings()
        // Сам WilyScout — в адресной области (beta4-10.31): проверку второго выхода
        // (chatgpt.com/cdn-cgi/trace) делает он сам, а адресный выход применялся только к браузерам
        // и приложениям списков. Из-за этого проверка всегда уходила через WARP и честно писала
        // «ушло через WARP — свой сервер его не принял», хотя второй выход работал (журнал 07.12).
        // В isolationOnly адресные ограничения не читаем: их и так не было, пока таблицы не было.
        val addressScopedPackages = if (isolationOnly) emptyList()
            else (settings.addressScopedApps + packageName).distinct()
        val restrictAddressRouting = if (isolationOnly) false else settings.addressScopedRouting
        // Строгая изоляция исключённых приложений (см. StrictIsolation; переключатель, по умолчанию
        // выкл). План считаем тем же, что addAllowed/addDisallowed в applyAppSplit, — ядерные правила
        // и пакетный контроль должны говорить об одном и том же. Android < 10 владельца система не
        // называет — объект не создаётся, проверка не работает и не притворяется, что работает.
        val isolation: StrictIsolation? = if (
            dev.warpscout.core.tunnel.StrictIsolation.wanted(settings.strictIsolation, settings.appsMode, Build.VERSION.SDK_INT)
        ) {
            val sel = settings.appsSelected.filter { it != packageName }
            val exitPkgs = appExitRules().keys + operaAppsNow(settings)
            val joined = runCatching {
                dev.warpscout.core.lists.AppServices.companionsFor(sel + operaAppsNow(settings))
            }.getOrDefault(emptyList())
            val plan = dev.warpscout.core.state.AppSplit.plan(
                settings.appsMode, sel, packageName, exitPkgs, joined.map { it.companion.pkg },
            )
            // Пустой план — ядерные правила ничего не исключают (например, «только выбранные» со
            // пустым списком — идут все, см. applyAppSplit) — и проверке нечего блокировать.
            if (settings.appsMode == ServiceSettings.APPS_ONLY) {
                plan.allowed.toSet().takeIf { it.isNotEmpty() }?.let {
                    StrictIsolation(settings.appsMode, it, emptySet())
                }
            } else {
                plan.disallowed.toSet().takeIf { it.isNotEmpty() }?.let {
                    StrictIsolation(settings.appsMode, emptySet(), it)
                }
            }
        } else {
            null
        }
        // isolationOnly: единственный смысл этой таблицы — проверка; план пуст (режим без
        // исключений, ничего не выбрано) — строить нечего, таблицы нет (как и до включения).
        if (isolationOnly && isolation == null) return null
        if (rules.isEmpty() && customRules.isEmpty() && operaApps.isEmpty() && !auto && addressScopedPackages.isEmpty() && !restrictAddressRouting && isolation == null) return null
        // «Весь трафик через выбранный выход» (этап 1): ключ «*» в правилах — умолчание для всех
        // приложений без своего правила (и для пакетов без владельца). Строгость — по типу выхода.
        // Владелец соединения умолчанию не нужен, поэтому работает и на Android < 10.
        val defaultRule: Int = customRules[AppExit.ALL_PACKAGES]?.let { AppExit.ruleForSlot(it) }
            ?: rules[AppExit.ALL_PACKAGES]?.takeIf { it == AppExit.WARP || it == AppExit.SECOND }
            ?: AppExit.AUTO
        if (defaultRule != AppExit.AUTO) {
            val what = when {
                AppExit.isCustom(defaultRule) -> "«" + (customNames.getOrNull(AppExit.customSlot(defaultRule)) ?: "свой выход") + "»"
                defaultRule == AppExit.SECOND -> "второй выход"
                else -> "WARP"
            }
            TunnelDebug.stage(
                "выход по приложениям: весь трафик — через $what (так выбрано); отдельные правила приложений сильнее"
            )
        }
        val cm = getSystemService(android.net.ConnectivityManager::class.java)
        if (cm == null) {
            TunnelDebug.stage("выходы приложений: Android не предоставил владельца соединения; адресный второй выход выключен безопасно")
            return AppExitTable(
                emptyMap(),
                owner = { _, _, _ -> -1 },
                addressScopedUids = emptySet(),
                restrictAddressRouting = restrictAddressRouting,
                customNames = customNames,
                defaultRule = defaultRule,
                isolation = isolation,
                packagesOf = { uid -> runCatching { packageManager.getPackagesForUid(uid) }.getOrNull() },
                isolationOnly = isolationOnly,
                onStrictUnavailable = { runCatching { TunnelState.setStrictState(TunnelStatus.STRICT_UNAVAILABLE) } },
            )
        }
        if (Build.VERSION.SDK_INT < 29 && (rules.isNotEmpty() || customRules.isNotEmpty() || operaApps.isNotEmpty() || auto)) {
            TunnelDebug.stage(
                if (rules.isEmpty()) "автовыбор выхода: нужен Android 10 или новее — выключен"
                else "выход по приложениям: нужен Android 10 или новее — ручные правила недоступны"
            )
        }
        val byUid = HashMap<Int, Int>()
        val names = HashMap<Int, String>()
        val missing = ArrayList<String>()
        val addressScopedUids = LinkedHashSet<Int>()
        addressScopedPackages.forEach { pkg ->
            val info = resolveAppInfo(pkg) ?: return@forEach
            addressScopedUids += info.uid
            names.putIfAbsent(info.uid, info.label)
        }
        // Строгой изоляции нужны названия пакетов обоих списков — в журнале блокировка подписана
        // именем приложения, а не «uid 10123».
        if (isolation != null) {
            (isolation.allowed + isolation.excluded).forEach { pkg ->
                val info = resolveAppInfo(pkg) ?: return@forEach
                names.putIfAbsent(info.uid, info.label)
            }
            if (!auto) {
                TunnelDebug.stage(
                    "строгая изоляция исключённых приложений: включена (${isolation.describe()}) — " +
                        "каждое новое соединение проверяется по владельцу; неизвестный владелец пропускается"
                )
            }
        }
        // «Только второй выход» (с 1.10.44-beta1): TikTok с выходом «Второй выход» при упавшем втором
        // выходе не уходит в WARP — см. AppServices.strictSecond.
        val strict = HashSet<Int>()
        rules.forEach { (pkg, rule) ->
            if (pkg == AppExit.ALL_PACKAGES) return@forEach
            val info = resolveAppInfo(pkg)
            if (info == null) {
                missing += pkg
                return@forEach
            }
            byUid[info.uid] = AppExit.stronger(byUid[info.uid] ?: AppExit.AUTO, rule)
            names[info.uid] = info.label
            if (rule == AppExit.SECOND && dev.warpscout.core.lists.AppServices.strictSecond(pkg)) strict += info.uid
        }
        // Свои выходы приложений (с 1.10.52.13): пакет → слот активного профиля. Правило строгое
        // всегда (иначе при лежащем профиле приложение молча ушло бы в WARP с чужим регионом).
        if (Build.VERSION.SDK_INT >= 29 && operaLane > 0) {
            operaApps.forEach { pkg ->
                val info = resolveAppInfo(pkg)
                if (info == null) {
                    missing += pkg
                    return@forEach
                }
                byUid[info.uid] = AppExit.stronger(byUid[info.uid] ?: AppExit.AUTO, AppExit.OPERA)
                names[info.uid] = info.label
                val companions = runCatching {
                    dev.warpscout.core.lists.AppServices.serviceOf(pkg)?.companions.orEmpty()
                }.getOrDefault(emptyList())
                companions.forEach comp@{ c ->
                    val ci = resolveAppInfo(c.pkg) ?: return@comp
                    byUid[ci.uid] = AppExit.stronger(byUid[ci.uid] ?: AppExit.AUTO, AppExit.OPERA)
                    names.putIfAbsent(ci.uid, c.title)
                }
            }
        }
        customRules.forEach { (pkg, slot) ->
            if (pkg == AppExit.ALL_PACKAGES) return@forEach
            val info = resolveAppInfo(pkg) ?: return@forEach
            byUid[info.uid] = AppExit.stronger(byUid[info.uid] ?: AppExit.AUTO, AppExit.ruleForSlot(slot))
            names[info.uid] = info.label
        }
        // «Весь трафик через выбранный выход» — блок defaultRule выше (перед запросом cm).
        // Спутники получают правило своего сервиса (beta4-10.31). Gemini на Android — оболочка:
        // запросы к Google и проверку страны делает приложение Google, и в туннель оно попадает
        // (см. applyAppSplit). Правила у него не было — проверка страны уходила через WARP, где выход
        // российский, и Gemini отвечал «Эта страна не поддерживается» (журнал 07.12, 15:03).
        rules.forEach rules@{ (pkg, rule) ->
            val companions = runCatching {
                dev.warpscout.core.lists.AppServices.serviceOf(pkg)?.companions.orEmpty()
            }.getOrDefault(emptyList())
            companions.forEach comp@{ c ->
                val info = resolveAppInfo(c.pkg) ?: return@comp
                byUid[info.uid] = AppExit.stronger(byUid[info.uid] ?: AppExit.AUTO, rule)
                names.putIfAbsent(info.uid, c.title)
            }
        }
        if (byUid.isEmpty() && !auto && addressScopedUids.isEmpty() && !restrictAddressRouting && defaultRule == AppExit.AUTO && isolation == null) {
            TunnelDebug.stage("выход по приложениям: выбранных приложений нет на телефоне (${missing.joinToString(", ")})")
            return null
        }
        if (byUid.isNotEmpty()) {
            TunnelDebug.stage(
                "выход по приложениям: " + byUid.entries.joinToString(", ") { (uid, rule) ->
                    "${names[uid]} — " + when {
                        rule == AppExit.OPERA -> "Opera VPN"
                        AppExit.isCustom(rule) -> "«" + (customNames.getOrNull(AppExit.customSlot(rule)) ?: "свой выход") + "»"
                        rule == AppExit.SECOND -> "второй выход"
                        else -> "WARP"
                    }
                } + (if (missing.isNotEmpty()) "; нет на телефоне: ${missing.joinToString(", ")}" else "")
            )
        }
        if (strict.isNotEmpty()) {
            TunnelDebug.stage(
                "выход по приложениям: ${strict.mapNotNull { names[it] }.sorted().joinToString(", ")} — только через второй " +
                    "выход: если он ляжет, приложение подождёт его, а через WARP не пойдёт (TikTok запоминает регион по адресу)"
            )
        }
        return AppExitTable(
            byUid,
            owner = { proto, local, remote ->
                if (Build.VERSION.SDK_INT >= 29) cm.getConnectionOwnerUid(proto, local, remote) else -1
            },
            names = names,
            log = { line -> TunnelDebug.stage(line) },
            strict = strict,
            addressScopedUids = addressScopedUids,
            restrictAddressRouting = restrictAddressRouting,
            customNames = customNames,
            operaLane = operaLane,
            defaultRule = defaultRule,
            isolation = isolation,
            packagesOf = { uid -> runCatching { packageManager.getPackagesForUid(uid) }.getOrNull() },
            isolationOnly = isolationOnly,
            onStrictUnavailable = { runCatching { TunnelState.setStrictState(TunnelStatus.STRICT_UNAVAILABLE) } },
        )
    }

    // ------------------------------------------------ автоматический failover выхода для приложений
    // Для приложений «Само» сервис проверяет доступность сервиса через WARP и второй выход и уходит
    // на второй только при отказе WARP. Решение применяется новым соединениям; пробы закреплены за
    // выходом через TunDispatcher.pin, чтобы не менять маршрут существующих соединений. Telegram
    // проверяется отдельно по загрузке медиа.

    /** Идёт замер — второй не запускаем. */
    private val appAutoBusy = java.util.concurrent.atomic.AtomicBoolean(false)

    /** Последний замер: когда, на какой сети и площадке выхода, и что решили (сервис → AppExit). */
    @Volatile
    private var appAutoAt = 0L

    @Volatile
    private var appAutoNet = ""

    @Volatile
    private var appAutoSite = ""

    @Volatile
    private var appAutoChoice: Map<String, Int> = emptyMap()

    /** Площадка выхода из последней удачной проверки связи — для замеров по таймеру. */
    @Volatile
    private var appAutoLastSite = ""

    /** Сессия, для которой уже идёт таймер замеров (-1 — ни для какой). */
    @Volatile
    private var appAutoTimerEpoch = -1

    /** Доступность проверяется каждые 5 минут; таймер смотрит чаще, чтобы не пропустить срок. */
    private val APP_AUTO_TICK_MS = 60_000L
    private val APP_AUTO_SETTLE_MS = 15_000L

    /**
     * Приложения под автовыбором: сервис → (uid → название). Только те, что идут через туннель, с
     * выходом «Само» и с замером (см. AppAuto.covers): при «только выбранные» — выбранные, иначе —
     * известные пакеты сервисов, которые стоят на телефоне.
     */
    private fun appAutoTargets(settings: ServiceSettings): Map<String, Map<Int, String>> {
        val manual = AppExit.decodeAll(settings.appExits).keys + operaAppsNow(settings)
        val pkgs: Collection<String> = when (settings.appsMode) {
            ServiceSettings.APPS_ONLY -> settings.appsSelected
            else -> AppServices.SERVICES.flatMap { it.packages }
                .filter { settings.appsMode != ServiceSettings.APPS_EXCEPT || it !in settings.appsSelected }
        }
        val out = LinkedHashMap<String, LinkedHashMap<Int, String>>()
        for (pkg in pkgs) {
            if (pkg in manual) continue
            val service = AppServices.serviceOf(pkg) ?: continue
            if (!AppAuto.covers(service.title)) continue
            val info = resolveAppInfo(pkg) ?: continue
            out.getOrPut(service.title) { LinkedHashMap() }[info.uid] = info.label
        }
        return out
    }

    /** Автоправила сервисов из AppAuto (без Telegram — он объединяется в [syncAppAutoRules]). */
    @Volatile
    private var appAutoUidRules: Map<Int, Int> = emptyMap()

    /** UID установленных клиентов Telegram в текущей области туннелирования (с 1.10.51-beta4-4). */
    private fun telegramUids(): Set<Int> {
        val settings = serviceSettings()
        val pkgs: Collection<String> = when (settings.appsMode) {
            ServiceSettings.APPS_ONLY -> settings.appsSelected.filter { AppServices.serviceOf(it)?.title == "Telegram" }
            else -> AppServices.SERVICES.firstOrNull { it.title == "Telegram" }?.packages.orEmpty()
        }
        val uids = LinkedHashSet<Int>()
        for (pkg in pkgs) {
            if (settings.appsMode == ServiceSettings.APPS_EXCEPT && pkg in settings.appsSelected) continue
            val info = resolveAppInfo(pkg) ?: continue
            uids += info.uid
        }
        return uids
    }

    /**
     * Обновить объединённые автоправила таблицы этой сессии: решения AppAuto + аварийный переход
     * Telegram ([tgViaSecond]). Без этого при `restrictAddressRouting = true` пакеты Telegram на
     * адреса второго выхода заворачивались обратно в WARP (с 1.10.51-beta4-4).
     */
    private fun syncAppAutoRules(table: AppExitTable? = dispatcher?.appExits) {
        val t = table ?: return
        val secondUp = secondDispatcher != null && TunnelState.second == TunnelStatus.SECOND_UP
        if (!secondUp) {
            t.setAuto(emptyMap())
            return
        }
        val merged = HashMap<Int, Int>(appAutoUidRules)
        if (tgViaSecond && tgFixed == AppExit.AUTO) {
            telegramUids().forEach { uid -> merged[uid] = AppExit.SECOND }
        }
        t.setAuto(merged)
    }

    /** Решения → автоправила таблицы этой сессии: uid приложений сервиса → «Второй выход». */
    private fun applyAppAuto(targets: Map<String, Map<Int, String>>, choice: Map<String, Int>) {
        val rules = HashMap<Int, Int>()
        choice.forEach { (service, exit) ->
            if (exit == AppExit.SECOND) targets[service]?.keys?.forEach { uid -> rules[uid] = AppExit.SECOND }
        }
        appAutoUidRules = rules
        syncAppAutoRules(dispatcher?.appExits)
    }

    /** Итог для экрана — в файл: экран живёт в другом процессе. null — стереть. */
    private fun saveAppAutoStatus(status: AppAuto.Status?) {
        runCatching {
            val target = File(filesDir, AppAuto.STATUS_FILE)
            if (status == null) {
                target.delete()
                return@runCatching
            }
            val text = status.encode()
            val tmp = File(filesDir, AppAuto.STATUS_FILE + ".tmp")
            tmp.writeText(text)
            if (!tmp.renameTo(target)) {
                target.writeText(text)
                tmp.delete()
            }
        }
    }

    /**
     * После проверки связи или по таймеру. Та же сеть и площадка, решение свежее — оставить его;
     * срок истёк — снова проверить здоровье сервисов и при необходимости сменить выход.
     */
    private fun appAutoAfterLink(myEpoch: Int, site: String) {
        val settings = serviceSettings()
        if (site.isNotEmpty()) appAutoLastSite = site
        val d = secondDispatcher
        val currentTable = d?.appExits
        val strictWantedNow = dev.warpscout.core.tunnel.StrictIsolation.wanted(
            settings.strictIsolation, settings.appsMode, Build.VERSION.SDK_INT,
        )
        if (settings.appAuto && d != null && Build.VERSION.SDK_INT >= 29 &&
            (currentTable == null || currentTable.isolationOnly)
        ) {
            // Включили, когда туннель уже шёл (а ручных правил нет): таблицы выхода по приложениям в
            // этой сессии нет — ставим её сейчас, на лету; без автоправил она ничего не меняет.
            // Таблицу «ради одной строгой изоляции» (isolationOnly) заменяем полной: автоправила
            // важнее, изоляция в полной таблице считается так же (см. buildAppExits); при отказе
            // прежнюю таблицу не выбрасываем — иначе проверка молча пропала бы.
            var rebuildFailed = false
            val table = runCatching { buildAppExits(appExitRules(), auto = true) }
                .onFailure {
                    rebuildFailed = true
                    TunnelDebug.stage("автовыбор выхода: таблица не построилась (${it.javaClass.simpleName}) — остаётся прежняя")
                }
                .getOrNull()
            if (table != null) d.appExits = table
            val effective = table ?: d.appExits
            TunnelState.setStrictState(
                when {
                    effective?.hasIsolation == true -> TunnelStatus.STRICT_OK
                    rebuildFailed && strictWantedNow -> TunnelStatus.STRICT_NOT_RUN
                    else -> TunnelStatus.STRICT_OFF
                }
            )
        }
        val table = d?.appExits
        if (!settings.appAuto) {
            if (table != null && appAutoUidRules.isNotEmpty()) {
                appAutoUidRules = emptyMap()
                syncAppAutoRules(table)
                TunnelDebug.stage("автовыбор выхода выключен — приложения снова идут как «Само»; идущие соединения доживают прежним путём")
            }
            if (appAutoAt > 0L || appAutoChoice.isNotEmpty()) {
                appAutoAt = 0L
                appAutoChoice = emptyMap()
                saveAppAutoStatus(null)
            }
            return
        }
        ensureAppAutoTimer(myEpoch)
        if (TunnelState.second != TunnelStatus.SECOND_UP && table != null && (appAutoUidRules.isNotEmpty() || table.autoRules().isNotEmpty())) {
            // Второй выход лёг — новые соединения сразу через WARP (иначе ждали бы следующего замера),
            // а когда поднимется — замер заново.
            appAutoUidRules = emptyMap()
            syncAppAutoRules(table)
            appAutoAt = 0L
            appAutoChoice = emptyMap()
            saveAppAutoStatus(null)
            TunnelDebug.stage("автовыбор выхода: второй выход не поднят — приложения снова идут через WARP; замерю, когда поднимется")
        }
        val net = memoryNetKind()
        val fresh = appAutoAt > 0L && net == appAutoNet && site == appAutoSite &&
            System.currentTimeMillis() - appAutoAt in 0 until AppAuto.GAP_MS
        if (fresh) {
            // Новая сессия (переподключение) — таблица новая и пустая: решение ставим сразу.
            if (table != null && appAutoUidRules.isEmpty() && appAutoChoice.values.any { it == AppExit.SECOND }) {
                applyAppAuto(appAutoTargets(settings), appAutoChoice)
            }
            return
        }
        // При выключенном экране не будим модем и второй выход ради фоновых HTTPS-проб:
        // свежий замер запустится, когда экран включится.
        if (!isScreenOn()) return
        if (!appAutoBusy.compareAndSet(false, true)) return
        Thread({
            try {
                if (appAutoQuiet(myEpoch)) runAppAuto(myEpoch, site, net)
            } catch (e: InterruptedException) {
                // штатная остановка вместе с сервисом
            } catch (e: Throwable) {
                runCatching { TunnelDebug.stage("автовыбор выхода: замер не удался (${e.javaClass.simpleName} ${e.message.orEmpty().take(60)})") }
            } finally {
                appAutoBusy.set(false)
            }
        }, "warpscout-app-exit").apply { isDaemon = true; priority = Thread.MIN_PRIORITY }.start()
    }

    /** Перед короткими пробами ждём завершения проверки связи и замера скорости. */
    private fun appAutoQuiet(myEpoch: Int): Boolean {
        Thread.sleep(APP_AUTO_SETTLE_MS)
        val until = System.currentTimeMillis() + 90_000L
        while ((linkCheckBusy.get() || speedBusy.get()) && System.currentTimeMillis() < until) {
            if (!linkAlive(myEpoch)) return false
            Thread.sleep(1_000L)
        }
        return linkAlive(myEpoch) && serviceSettings().appAuto
    }

    /**
     * Таймер сессии: проверка связи идёт после подъёма и по запросу; каждые 5 минут проверяем
     * доступность сервисов, пока туннель работает. Кончается с сессией или выключением второго выхода.
     */
    private fun ensureAppAutoTimer(myEpoch: Int) {
        if (appAutoTimerEpoch == myEpoch) return
        appAutoTimerEpoch = myEpoch
        Thread({
            try {
                while (true) {
                    Thread.sleep(APP_AUTO_TICK_MS)
                    if (myEpoch != epoch.get() || stopped.get() || destroyed) break
                    if (!serviceSettings().appAuto) break
                    if (!linkAlive(myEpoch) || TunnelState.linkWeb != TunnelStatus.LINK_OK) continue
                    // Ночью с погашенным экраном не гоняем фоновые проверки медиа и сайтов каждые 5 мин.
                    if (!isScreenOn()) continue
                    if (serviceSettings().tgSecond && tgFixed == AppExit.AUTO && tgMediaDue(appAutoLastSite)) {
                        startLinkCheck(myEpoch, "автопроверка медиа Telegram", 0L, reconnectOnFail = false)
                    } else {
                        runCatching { appAutoAfterLink(myEpoch, appAutoLastSite) }
                    }
                }
            } catch (e: InterruptedException) {
                // штатная остановка вместе с сервисом
            } finally {
                if (appAutoTimerEpoch == myEpoch) appAutoTimerEpoch = -1
            }
        }, "warpscout-app-exit-timer").apply { isDaemon = true; priority = Thread.MIN_PRIORITY }.start()
    }

    /** Один замер сервиса через выход [lane] (0 — WARP, 1 — второй выход): своё соединение, закреплённое за выходом. */
    private fun probeVia(d: TunDispatcher, probe: AppAuto.Probe, lane: Int, routes: ExitRouter?): AppAuto.Measure {
        val pinned = ArrayList<Triple<Int, String, Int>>()
        try {
            return AppAuto.fetch(
                probe,
                resolve = { host -> java.net.InetAddress.getAllByName(host).mapNotNull { it.hostAddress } },
                inTunnel = { ip -> routedIp(routes, ip) },
                opener = AppAuto.tlsOpener { localPort, ip, port ->
                    d.pin(localPort, ip, port, lane)
                    pinned += Triple(localPort, ip, port)
                },
                maxBytes = AppAuto.PROBE_BYTES,
                maxMs = AppAuto.PROBE_MAX_MS,
                readTimeoutMs = AppAuto.READ_MS,
            ).copy(kbps = -1)
        } finally {
            pinned.forEach { (localPort, ip, port) -> d.unpin(localPort, ip, port) }
        }
    }

    /**
     * Замер: каждый сервис — через WARP и через второй выход, решение (AppAuto.decide), автоправила,
     * итог в файл и в журнал. Туннель переподнялся посреди — бросаем: замер был не про эту сессию.
     */
    private fun runAppAuto(myEpoch: Int, site: String, net: String) {
        val settings = serviceSettings()
        val label = secondLabel()
        // [settled] — итог на 30 минут (дальше мерить незачем); нет — попробовать при следующей
        // проверке связи: второй выход мог ещё подниматься.
        fun finish(status: AppAuto.Status, choice: Map<String, Int>, settled: Boolean = true) {
            if (settled) {
                appAutoAt = status.at
                appAutoNet = net
                appAutoSite = site
                appAutoChoice = choice
            }
            saveAppAutoStatus(status)
        }
        val now = System.currentTimeMillis()
        val d = secondDispatcher
        val table = d?.appExits
        if (d == null || TunnelState.second != TunnelStatus.SECOND_UP) {
            finish(
                AppAuto.Status(now, site, label, emptyList(), "второй выход сейчас не поднят (или выключен) — автовыбору не из чего выбирать"),
                emptyMap(), settled = false
            )
            return
        }
        if (table == null) {
            val old = Build.VERSION.SDK_INT < 29
            finish(
                AppAuto.Status(
                    now, site, label, emptyList(),
                    if (old) "выход по приложениям работает с Android 10 — автовыбор выключен"
                    else "выход по приложениям в этой сессии не включился — включится со следующего подключения"
                ),
                emptyMap(), settled = old
            )
            return
        }
        if (table.disabled) {
            finish(AppAuto.Status(now, site, label, emptyList(), "Android не называет владельцев соединений — автовыбор не работает"), emptyMap())
            return
        }
        val targets = appAutoTargets(settings)
        if (targets.isEmpty()) {
            appAutoUidRules = emptyMap()
            syncAppAutoRules(table)
            finish(
                AppAuto.Status(
                    now, site, label, emptyList(),
                    "нет приложений с выходом «Само», для которых есть замер (" + AppAuto.PROBES.joinToString(", ") { it.service } + ")"
                ),
                emptyMap()
            )
            return
        }
        val routes = currentRoutes()
        val rows = ArrayList<AppAuto.Row>()
        val choice = LinkedHashMap<String, Int>()
        for (service in targets.keys) {
            val probe = AppAuto.probeFor(service) ?: continue
            if (!linkAlive(myEpoch) || dispatcher !== d) return
            val warp = probeVia(d, probe, 0, routes)
            if (!linkAlive(myEpoch) || dispatcher !== d) return
            var second = probeVia(d, probe, 1, routes)
            if (!linkAlive(myEpoch) || dispatcher !== d) return
            // После долгого простоя первый TLS-запрос через второй выход может попасть на холодный
            // rekey второго выхода и получить SSLHandshakeException connection closed — даём один повтор.
            if (!second.ok && !second.unknown && TunnelState.second == TunnelStatus.SECOND_UP) {
                runCatching { Thread.sleep(600L) }
                if (!linkAlive(myEpoch) || dispatcher !== d) return
                second = probeVia(d, probe, 1, routes)
                if (!linkAlive(myEpoch) || dispatcher !== d) return
            }
            // Второй выход упал посреди замера — пакеты шли через WARP, замер не про него.
            if (TunnelState.second != TunnelStatus.SECOND_UP) {
                second = second.copy(unknown = true, note = "второй выход упал во время замера")
            }
            val exit = AppAuto.decide(warp, second, appAutoChoice[service] ?: AppExit.AUTO)
            choice[service] = exit
            rows += AppAuto.Row(service, exit, warp, second, AppAuto.why(warp, second, exit))
        }
        val before = appAutoChoice
        applyAppAuto(targets, choice)
        finish(AppAuto.Status(System.currentTimeMillis(), site, label, rows), choice)
        TunnelDebug.stage(
            "автовыбор выхода: " + rows.joinToString("; ") { r ->
                "${r.service} — WARP ${AppAuto.describe(r.warp)}, второй выход ${AppAuto.describe(r.second)} → ${AppAuto.exitName(r.exit)}"
            }
        )
        rows.forEach { r ->
            if (r.exit == (before[r.service] ?: AppExit.AUTO)) return@forEach
            val apps = targets[r.service]?.values?.joinToString(", ").orEmpty().ifBlank { r.service }
            TunnelDebug.stage(
                if (r.exit == AppExit.SECOND) "автовыбор выхода: $apps — через $label (${r.why}); туда идут новые соединения, идущие не рвутся"
                else "автовыбор выхода: $apps — снова как «Само», через WARP (${r.why})"
            )
        }
    }

    /** Площадка, о которой в этой сессии уже написали в журнал. */
    @Volatile
    private var siteSaid = ""

    /** Когда и на какой площадке последний раз проверяли медиа Telegram. */
    @Volatile
    private var tgMediaCheckedAt = 0L

    @Volatile
    private var tgMediaCheckedSite = ""

    /** При «Само» проверяем доступность медиа раз в 2 минуты (с 1.10.52.10; было 5): иначе после начала резки фильтром переход на второй выход затягивался на 5+ минут. */
    private val TG_MEDIA_GAP_MS = 2 * 60_000L
    private val TG_AUTO_PROBE_BYTES = 64 * 1024

    /** Повтор сравнения Telegram, когда второй выход не загрузил вовсе: через 1 мин, потом через 2 (с 1.10.52.10; было 3 и 6). */
    private val TG_RECHECK_MS = 1 * 60_000L
    private val TG_RECHECK_MAX = 2

    /** Таблицу второго выхода меняют несколько потоков (замер, ответ, обновление адресов) — по очереди. */
    private val routerLock = Any()

    /** Сеть, о которой задан вопрос (ответ с экрана приходит без сети). */
    @Volatile
    private var tgAskNet = ""

    /**
     * Подсети второго выхода из настроек плюс, если [withTelegram], подсети Telegram — те, что и так
     * идут в туннель по маршрутам [routes] (null — весь трафик). Выбор в «Туннелировании» не меняем:
     * если Telegram идёт мимо туннеля, площадка WARP его не касается.
     */
    private fun secondExitCidrs(withTelegram: Boolean, routes: ExitRouter? = currentRoutes()): List<String> {
        val base = ExitRouter.parse(serviceSettings().secondCidrs)
        if (!withTelegram) return base
        val tg = TelegramMedia.NETS_V4.filter { routedIp(routes, it.substringBefore('/')) }
        return (base + tg).distinct()
    }

    /** Таблица второго выхода сейчас: адреса из настроек и Telegram (если переключён). */
    private fun telegramRouter(): ExitRouter = ExitRouter.of(secondExitCidrs(tgViaSecond))

    /**
     * Переключить Telegram на второй выход или вернуть через WARP — на лету, как при обновлении
     * адресов второго выхода (handleSecondRoutes): туннель не переподключается. [line] — в журнал.
     * false — второго выхода в этой сессии нет или Telegram уже идёт так.
     */
    private fun setTelegramViaSecond(want: Boolean, line: String): Boolean {
        val splitter = secondDispatcher ?: return false
        synchronized(routerLock) {
            if (want == tgViaSecond) return false
            tgViaSecond = want
            splitter.router = telegramRouter()
        }
        runCatching { syncAppAutoRules(splitter.appExits) }
        TunnelState.tgSecond = want
        TunnelDebug.stage(line)
        return true
    }

    /** После смены конфигурации второго выхода возвращаем Telegram на штатный путь, если его отключили. */
    private fun applyTelegramRoute(site: String) {
        if (ExitSite.isAbroad(site) && TunnelState.tgAskAt > 0L) clearTelegramAsk()
        if (tgFixed != AppExit.AUTO || !tgViaSecond || serviceSettings().tgSecond) return
        if (setTelegramViaSecond(false, "Telegram: второй выход отключён — возвращаю на штатный маршрут")) {
            tgMediaCheckedAt = 0L
        }
    }

    /**
     * Пора ли проверять медиа Telegram: давно не проверяли или сменилась площадка. При погашенном
     * экране — нет: Telegram сейчас никто не смотрит, а трафик и радио это стоит.
     */
    private fun tgMediaDue(site: String): Boolean {
        if (!isScreenOn()) return false
        // Пробы короткие (64 КБ) и нужны для failover, поэтому выполняем их и на медленной сети.
        val now = System.currentTimeMillis()
        if (tgMediaCheckedAt <= 0L) return true
        if (site.isNotEmpty() && site != tgMediaCheckedSite) return true
        return now - tgMediaCheckedAt !in 0 until TG_MEDIA_GAP_MS
    }

    /** Проверка медиа Telegram: вывод — в снимок и журнал; при подтверждённом отказе WARP проверяем второй путь. */
    private fun checkTelegramMedia(myEpoch: Int, site: String) {
        val routes = currentRoutes()
        val tgRouted = TelegramMedia.NETS_V4.any { cidr -> routedIp(routes, cidr.substringBefore('/')) }
        if (!tgRouted) return
        tgMediaCheckedAt = System.currentTimeMillis()
        tgMediaCheckedSite = site
        val secondUp = secondDispatcher != null && TunnelState.second == TunnelStatus.SECOND_UP
        if (tgViaSecond && secondUp && tgFixed == AppExit.AUTO) {
            checkBothWays(myEpoch, site)
            return
        }
        if (tgFixed != AppExit.AUTO) {
            // Выбрано вручную (с 1.10.39): проверяем путь, которым Telegram идёт, — без сравнения и вопросов.
            val r = runTelegramMedia()
            if (!linkAlive(myEpoch)) return
            TunnelState.setTgMedia(System.currentTimeMillis(), r.verdict, r.kbps)
            val via = when {
                tgViaSecond && secondUp -> " (через ${secondLabel()} — так выбрано)"
                tgViaSecond -> " (выбран второй выход, но он сейчас не поднят — через WARP)"
                else -> " (через WARP — так выбрано)"
            }
            reportTelegramMedia(r, via, site)
            // Telegram закреплён за WARP, WARP выходит через Россию, медиа не грузится (с 1.10.44-beta1):
            // журнал 24.11, 13:41 — так и было, а в журнале стояла обычная строка. Говорим уведомлением.
            if (tgFixed == AppExit.WARP && ExitSite.isRussian(site) && TelegramChoice.poor(r.verdict)) {
                runCatching { warnTelegramPinnedWarp(site, r) }
            }
            if (tgViaSecond && secondUp) runCatching { noteTelegramFar() }
            return
        }
        val r = runTelegramMedia()
        if (!linkAlive(myEpoch)) return
        TunnelState.setTgMedia(System.currentTimeMillis(), r.verdict, r.kbps)
        reportTelegramMedia(r, if (tgViaSecond) " (Telegram переключён на второй выход, но он сейчас не поднят)" else "", site)
        // Через WARP отказ, зависание или тяжёлое торможение (< 500 Кбит/с / рывки) — сравниваем со вторым выходом.
        if (!tgViaSecond && TelegramChoice.shouldCompare(r.verdict, r.kbps, r.maxGapMs)) {
            runCatching { compareWithSecond(myEpoch, site, r) }
                .onFailure { TunnelDebug.stage("Telegram: сравнить со вторым выходом не вышло (${it.javaClass.simpleName})") }
        }
    }

    /** Строка о проверке медиа в журнал: «тормозит» — ошибкой, с подсказкой, что делать. */
    private fun reportTelegramMedia(r: TelegramMedia.Fetch, via: String, site: String) {
        val line = "проверка Telegram: " + TelegramMedia.describe(r.verdict, r.kbps, r.maxGapMs) + via +
            (if (r.note.isNotBlank()) " — ${r.note}" else "")
        when (r.verdict) {
            TelegramMedia.OK -> TunnelDebug.ok(line)
            TelegramMedia.SLOW, TelegramMedia.STALL -> TunnelDebug.error(line, tgMediaHint(site, r))
            // «Не грузится» при Telegram, закреплённом за WARP с выходом через Россию (с 1.10.44-beta1), —
            // тоже ошибка с подсказкой: само приложение Telegram оттуда не уведёт. И через площадку за
            // рубежом (с 1.10.50-beta1; журнал 26.11 — Франкфурт): раньше это была обычная строка.
            TelegramMedia.FAIL ->
                if ((tgFixed == AppExit.WARP && ExitSite.isRussian(site)) || (!tgViaSecond && ExitSite.isAbroad(site))) {
                    TunnelDebug.error(line, tgMediaHint(site, r))
                } else {
                    TunnelDebug.stage(line)
                }
            else -> TunnelDebug.stage(line)
        }
    }

    /** Когда последний раз предупреждали «Telegram закреплён за WARP, а медиа не грузится» (с 1.10.44-beta1). */
    @Volatile
    private var tgPinnedWarnAt = 0L

    /** Про далёкую страну второго выхода для Telegram — один раз за сессию (с 1.10.44-beta1). */
    @Volatile
    private var tgFarSaid = false

    /**
     * Telegram закреплён за WARP («Туннелирование», строка Telegram), а WARP выходит через Россию, и
     * медиа не грузится: уведомление раз в 6 часов. Сам выход не меняем — его выбрал человек.
     */
    private fun warnTelegramPinnedWarp(site: String, r: TelegramMedia.Fetch) {
        val now = System.currentTimeMillis()
        if (tgPinnedWarnAt > 0L && now - tgPinnedWarnAt in 0 until TG_PINNED_WARN_GAP_MS) return
        tgPinnedWarnAt = now
        val city = ExitSite.cityAcc(site).ifBlank { "Россию" }
        val result = TelegramChoice.short(r.verdict, r.kbps)
        TunnelDebug.stage("Telegram закреплён за WARP, а выход WARP — через $city: медиа $result — предупреждаю уведомлением")
        postTelegramNote(getString(R.string.tg_pinned_title), getString(R.string.tg_pinned_text, city, result))
    }

    /**
     * Telegram идёт через второй выход в далёкой стране (США, Канада, Мексика, Япония, Сингапур): серверы
     * Telegram у российских номеров — в Амстердаме (медиа — cdn4.telesco.pe, 149.154.164–167), и путь
     * Москва → Америка → Амстердам в разы длиннее, чем через Нидерланды. Журнал 24.11: второй выход США,
     * медиа 1,5–2,1 Мбит/с. Строка в журнал — раз за сессию; страну выбирает человек.
     */
    private fun noteTelegramFar() {
        if (tgFarSaid || !tgViaSecond) return
        val name = TunnelState.secondPeer
        val code = if (name.isBlank()) "" else ProtonFree.codeOf(name, "")
        if (code !in TG_FAR_COUNTRIES) return
        tgFarSaid = true
        TunnelDebug.stage(
            "Telegram идёт через ${secondLabel()}: его серверы — в Амстердаме, и путь Москва → " +
                "${dev.warpscout.app.SecondProton.countryName(this, code)} → Амстердам в разы длиннее; для Telegram страна " +
                "второго выхода «Нидерланды» (или «Любая — ближние первыми») обычно в 2–3 раза быстрее"
        )
    }

    /** Уведомление о Telegram без кнопок (с 1.10.44-beta1): канал вопросов, своё место — вопрос не затирается. */
    private fun postTelegramNote(title: String, text: String) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            notifyManager().createNotificationChannel(
                NotificationChannel(
                    TelegramChoiceMemory.ASK_CHANNEL, getString(R.string.tg_ask_channel), NotificationManager.IMPORTANCE_DEFAULT
                ).apply {
                    setSound(null, null)
                    enableVibration(false)
                }
            )
        }
        val open = android.app.PendingIntent.getActivity(
            this, 0,
            Intent(this, dev.warpscout.app.MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            android.app.PendingIntent.FLAG_UPDATE_CURRENT or android.app.PendingIntent.FLAG_IMMUTABLE
        )
        val n = NotificationCompat.Builder(this, TelegramChoiceMemory.ASK_CHANNEL)
            .setContentTitle(uiText(title))
            .setContentText(uiText(text))
            .setStyle(NotificationCompat.BigTextStyle().bigText(uiText(text)))
            .setSmallIcon(R.drawable.ic_stat_wilyscout)
            .setPriority(NotificationCompat.PRIORITY_DEFAULT)
            .setOnlyAlertOnce(true)
            .setAutoCancel(true)
            .setTimeoutAfter(TG_PINNED_WARN_GAP_MS)
            .setContentIntent(open)
            .build()
        runCatching { notifyManager().notify(NOTIF_TG_NOTE_ID, n) }
    }

    /** Уведомить один раз, когда перебор серверов Proton не дал подключения; повторы продолжаются. */
    private fun postProtonDownNotice() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            notifyManager().createNotificationChannel(
                NotificationChannel(
                    TelegramChoiceMemory.ASK_CHANNEL, getString(R.string.tg_ask_channel), NotificationManager.IMPORTANCE_DEFAULT
                ).apply {
                    setSound(null, null)
                    enableVibration(false)
                }
            )
        }
        val open = android.app.PendingIntent.getActivity(
            this, 4204,
            Intent(this, dev.warpscout.app.MainActivity::class.java)
                .setAction(dev.warpscout.app.ACTION_PROTON_RENEW)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP),
            android.app.PendingIntent.FLAG_UPDATE_CURRENT or android.app.PendingIntent.FLAG_IMMUTABLE
        )
        val text = getString(R.string.proton_down_text)
        val notice = NotificationCompat.Builder(this, TelegramChoiceMemory.ASK_CHANNEL)
            .setContentTitle(getString(R.string.proton_down_title))
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setSmallIcon(R.drawable.ic_stat_wilyscout)
            .setPriority(NotificationCompat.PRIORITY_DEFAULT)
            .setOnlyAlertOnce(true)
            .setAutoCancel(true)
            .setContentIntent(open)
            .addAction(0, getString(R.string.proton_down_action), open)
            .build()
        runCatching { notifyManager().notify(NOTIF_PROTON_DOWN_ID, notice) }
            .onFailure { TunnelDebug.stage("Proton: уведомление о недоступности не показалось (${it.javaClass.simpleName})") }
    }

    /** Убрать предупреждение после восстановления связи с Proton. */
    private fun clearProtonDownNotice() {
        runCatching { notifyManager().cancel(NOTIF_PROTON_DOWN_ID) }
    }

    /** Строка о замере для сравнения: «проверка Telegram через Москву (для сравнения): …». */
    private fun reportCompare(r: TelegramMedia.Fetch, via: String) {
        TunnelDebug.stage(
            "проверка Telegram через $via (для сравнения): " + TelegramMedia.describe(r.verdict, r.kbps, r.maxGapMs) +
                (if (r.note.isNotBlank()) " — ${r.note}" else "")
        )
    }

    /**
     * Telegram идёт через второй выход: проверяем оба пути. Возвращаем новые соединения на WARP,
     * когда медиа через WARP снова в порядке или второй выход больше не даёт выигрыша (без пинг-понга);
     * живые соединения не переносим.
     */
    private fun checkBothWays(myEpoch: Int, site: String) {
        val label = secondLabel()
        val second = runTelegramMedia()
        if (!linkAlive(myEpoch)) return
        TunnelState.setTgMedia(System.currentTimeMillis(), second.verdict, second.kbps)
        reportTelegramMedia(second, " (через $label)", site)
        runCatching { noteTelegramFar() }
        val warp = probeTelegram(viaSecond = false)
        if (!linkAlive(myEpoch) || !tgViaSecond) return
        val city = ExitSite.cityAcc(site).ifBlank { "WARP" }
        reportCompare(warp, city)
        if (TelegramChoice.shouldReturnToWarp(warp.verdict, warp.kbps, warp.maxGapMs, second.verdict, second.kbps)) {
            val moved = setTelegramViaSecond(
                false,
                "Telegram: медиа снова открывается через WARP ($city) — возвращаю на штатный выход; живые соединения не переезжают"
            )
            if (moved) TunnelState.setTgMedia(System.currentTimeMillis(), warp.verdict, warp.kbps)
        }
    }

    /**
     * Если медиа не загрузилось, зависло или сильно тормозит (< 500 Кбит/с / рывки) через WARP,
     * проверяем тот же ресурс через второй выход (закреплённым соединением через TunDispatcher.pin).
     * Переключаем новые соединения, когда второй выход реально помогает; возвращаемся на WARP после
     * восстановления медиа через него.
     */
    private fun compareWithSecond(myEpoch: Int, site: String, moscow: TelegramMedia.Fetch) {
        if (tgFixed != AppExit.AUTO) return
        if (!serviceSettings().tgSecond) return
        if (secondDispatcher == null || TunnelState.second != TunnelStatus.SECOND_UP) return
        val label = secondLabel()
        val second = probeTelegram(viaSecond = true)
        if (!linkAlive(myEpoch) || tgViaSecond) return
        reportCompare(second, label)
        val secondWorks = second.verdict == TelegramMedia.OK || second.verdict == TelegramMedia.SLOW
        if (!TelegramChoice.shouldFailover(moscow.verdict, moscow.kbps, moscow.maxGapMs, second.verdict, second.kbps)) {
            if (!secondWorks) {
                scheduleTelegramRecheck("Telegram: через WARP ${TelegramChoice.short(moscow.verdict, moscow.kbps)}, " +
                    "через $label ${TelegramChoice.short(second.verdict, second.kbps)} — второй выход пока не подтвердил работу")
            } else {
                tgRecheckCount = 0
                TunnelDebug.stage(
                    "Telegram: через WARP ${TelegramChoice.short(moscow.verdict, moscow.kbps)}, " +
                        "через $label ${TelegramChoice.short(second.verdict, second.kbps)} — второй выход не лучше, оставляю штатный маршрут"
                )
            }
            return
        }
        tgRecheckCount = 0
        val reason = if (moscow.verdict == TelegramMedia.SLOW) {
            "медиа через WARP сильно тормозит (${TelegramChoice.short(moscow.verdict, moscow.kbps)}), " +
                "второй выход быстрее ($label: ${TelegramChoice.short(second.verdict, second.kbps)})"
        } else {
            "медиа через WARP не отвечает, второй выход загрузил данные ($label)"
        }
        val moved = setTelegramViaSecond(
            true,
            "Telegram: $reason — автоматически переключаю новые соединения"
        )
        if (moved) TunnelState.setTgMedia(System.currentTimeMillis(), second.verdict, second.kbps)
    }

    /** Сколько раз подряд сравнение Telegram откладывали из-за неработающего второго выхода (с 1.10.44-beta3). */
    @Volatile
    private var tgRecheckCount = 0

    /**
     * Сравнить Telegram со вторым выходом ещё раз — через 1 мин, потом через 2 (с 1.10.52.10;
     * было 3 и 6): второй выход к тому времени обычно уже на другом сервере, а ждать три минуты
     * с неработающими медиа — долго (журнал 10.12: переход занял 5+ минут). Дальше — как обычно,
     * раз в 30 мин. Повтор идёт через проверку связи: она сама решит, нужно ли ещё (экран,
     * медленная связь, Telegram уже переключён).
     */
    private fun scheduleTelegramRecheck(line: String) {
        if (tgRecheckCount >= TG_RECHECK_MAX) {
            TunnelDebug.stage("$line; следующая проверка — как обычно, через 30 мин")
            return
        }
        tgRecheckCount++
        val delay = TG_RECHECK_MS * tgRecheckCount
        TunnelDebug.stage("$line — сравню ещё раз через ${delay / 60_000} мин")
        Thread {
            try {
                Thread.sleep(delay)
            } catch (e: InterruptedException) {
                return@Thread
            }
            if (!wanted || tgViaSecond) return@Thread
            // Проверка медиа — при ближайшей проверке связи; сейчас — если туннель тот же и жив. Площадку за
            // рубежом сравниваем раз за сессию — повтор её разрешает (с 1.10.50-beta1).
            tgMediaCheckedAt = 0L
            val now = epoch.get()
            if (linkAlive(now)) startLinkCheck(now, "повторное сравнение Telegram", 0L, reconnectOnFail = false)
        }.apply { isDaemon = true; name = "warpscout-tg-recheck" }.start()
    }

    /**
     * Что идёт куда, пока второй выход не работает (с 1.10.50-beta1): сайты и приложения с «Второй выход» —
     * через WARP (решил человек 23.11), а «только второй выход» (TikTok) — ждёт, через WARP не идёт.
     */
    private fun secondDownNote(rules: Map<String, Int>): String {
        val second = rules.filter { it.value == AppExit.SECOND }.keys
        val strict = second.filter { AppServices.strictSecond(it) }.toSet()
        fun label(pkg: String): String? = runCatching {
            @Suppress("DEPRECATION")
            packageManager.getApplicationLabel(packageManager.getApplicationInfo(pkg, 0)).toString()
        }.getOrNull()
        val loose = second.filter { it !in strict }.mapNotNull { label(it) }.distinct().sorted()
        val waiting = strict.mapNotNull { label(it) }.distinct().sorted()
        val parts = mutableListOf("сайты второго выхода идут через WARP")
        if (loose.isNotEmpty()) parts += "${loose.joinToString(", ")} — тоже через WARP"
        if (waiting.isNotEmpty()) parts += "${waiting.joinToString(", ")} ждёт второй выход (через WARP не пускаю)"
        return parts.joinToString("; ")
    }

    /** Поток второго выхода ждёт повтора (см. waitSecondRetry). */
    @Volatile
    private var secondWaiting = false

    @Volatile
    private var secondKickAt = 0L

    /**
     * Пауза перед повтором второго выхода: [ms] или пока не разбудят (включённый экран). false — поток
     * прервали (сессия кончилась).
     */
    private fun waitSecondRetry(ms: Long): Boolean {
        val until = System.currentTimeMillis() + ms
        secondWaiting = true
        try {
            synchronized(secondRetryLock) {
                secondRetryKick = false
                while (!secondRetryKick) {
                    val left = until - System.currentTimeMillis()
                    if (left <= 0L) break
                    try {
                        secondRetryLock.wait(left)
                    } catch (e: InterruptedException) {
                        return false
                    }
                }
                secondRetryKick = false
            }
        } finally {
            secondWaiting = false
        }
        return true
    }

    /** Повторить второй выход сейчас, если он ждёт (не чаще раза в минуту). */
    private fun kickSecondRetry(): Boolean {
        if (!secondWaiting) return false
        val now = System.currentTimeMillis()
        if (now - secondKickAt < 60_000L) return false
        secondKickAt = now
        synchronized(secondRetryLock) {
            secondRetryKick = true
            secondRetryLock.notifyAll()
        }
        return true
    }

    /** «второй выход (Нидерланды)» — страна по имени сервера Proton; свой сервер — просто «второй выход». */
    private fun secondLabel(): String {
        val name = TunnelState.secondPeer
        val code = if (name.isBlank()) "" else ProtonFree.codeOf(name, "")
        val known = code.length == 2 && code.all { it in 'A'..'Z' }
        return if (known) {
            getString(R.string.tg_second_country, dev.warpscout.app.SecondProton.countryName(this, code))
        } else {
            getString(R.string.tg_second_plain)
        }
    }

    /**
     * Задать вопрос: уведомление с цифрами и кнопками «Переключить» / «Оставить». Канал свой,
     * обычной важности: канал туннеля самый тихий, в нём вопрос никто бы не увидел. Ответа нет —
     * три часа не спрашиваем снова (TelegramChoice.ASKED), уведомление уходит само через то же время.
     */
    private fun askTelegramSwitch(net: String, site: String, moscow: TelegramMedia.Fetch, second: TelegramMedia.Fetch, label: String) {
        val city = ExitSite.cityAcc(site)
        val text = getString(
            R.string.tg_ask_text,
            city, TelegramChoice.short(moscow.verdict, moscow.kbps),
            label, TelegramChoice.short(second.verdict, second.kbps)
        )
        TelegramChoiceMemory.note(this, net, TelegramChoice.ASKED)
        tgAskNet = net
        TunnelState.setTgAsk(System.currentTimeMillis(), text)
        runCatching { postTelegramAsk(net, getString(R.string.tg_ask_title, city), text) }
            .onFailure { TunnelDebug.stage("Telegram: уведомление с вопросом не показалось (${it.javaClass.simpleName}) — спрошу на экране") }
    }

    private fun postTelegramAsk(net: String, title: String, text: String) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            notifyManager().createNotificationChannel(
                NotificationChannel(
                    TelegramChoiceMemory.ASK_CHANNEL, getString(R.string.tg_ask_channel), NotificationManager.IMPORTANCE_DEFAULT
                ).apply {
                    // Видно в строке состояния, но без звука и вибрации: вопрос не срочный.
                    setSound(null, null)
                    enableVibration(false)
                }
            )
        }
        fun answer(act: String, code: Int) = android.app.PendingIntent.getService(
            this, code,
            Intent(this, WarpVpnService::class.java).apply {
                action = act
                putExtra(EXTRA_NET, net)
            },
            android.app.PendingIntent.FLAG_UPDATE_CURRENT or android.app.PendingIntent.FLAG_IMMUTABLE
        )
        val open = android.app.PendingIntent.getActivity(
            this, 0,
            Intent(this, dev.warpscout.app.MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            android.app.PendingIntent.FLAG_UPDATE_CURRENT or android.app.PendingIntent.FLAG_IMMUTABLE
        )
        val n = NotificationCompat.Builder(this, TelegramChoiceMemory.ASK_CHANNEL)
            .setContentTitle(uiText(title))
            .setContentText(uiText(text))
            .setStyle(NotificationCompat.BigTextStyle().bigText(uiText(text)))
            // Лиса в щите, как у уведомлений подбора: пустой значок туннеля здесь не годится.
            .setSmallIcon(R.drawable.ic_stat_wilyscout)
            .setPriority(NotificationCompat.PRIORITY_DEFAULT)
            .setOnlyAlertOnce(true)
            .setAutoCancel(true)
            .setTimeoutAfter(TelegramChoice.ASK_GAP_MS)
            .setContentIntent(open)
            .addAction(0, getString(R.string.tg_ask_switch), answer(ACTION_TG_SWITCH, 21))
            .addAction(0, getString(R.string.tg_ask_stay), answer(ACTION_TG_STAY, 22))
            .build()
        notifyManager().notify(NOTIF_ASK_ID, n)
    }

    /** Снять вопрос: уведомление и отметку в снимке (ответили, выход ушёл за рубеж, туннель выключили). */
    private fun clearTelegramAsk() {
        runCatching { notifyManager().cancel(NOTIF_ASK_ID) }
        if (TunnelState.tgAskAt != 0L || TunnelState.tgAsk.isNotEmpty()) TunnelState.setTgAsk(0L, "")
    }

    /**
     * Ответ на вопрос: запомнить на сутки для сети, о которой спрашивали; «Переключить» на той же
     * сети при работающем туннеле — сразу переключить Telegram (на лету).
     */
    private fun handleTelegramAnswer(intent: Intent, startId: Int) {
        val switch = intent.action == ACTION_TG_SWITCH
        val net = intent.getStringExtra(EXTRA_NET).orEmpty().ifBlank { tgAskNet }.ifBlank { memoryNetKind() }
        runCatching { TelegramChoiceMemory.note(this, net, if (switch) TelegramChoice.SECOND else TelegramChoice.STAY) }
        clearTelegramAsk()
        val running = plane != null && worker?.isAlive == true && TunnelState.up
        val here = running && net == memoryNetKind()
        when {
            tgFixed != AppExit.AUTO -> TunnelDebug.stage(
                "Telegram: ответ запомнен, но выход Telegram выбран в «Маршрутах» — по нему и идёт"
            )
            !switch -> TunnelDebug.stage("Telegram: ответ «Оставить» — идёт через выход WARP, сутки на этой сети не спрашиваю")
            !here -> TunnelDebug.stage("Telegram: ответ «Переключить» запомнен на сутки для этой сети — переключу, когда туннель будет на ней")
            else -> {
                // Площадка — та, через которую медиа проверяли (с 1.10.50-beta1 бывает и зарубежная).
                val city = ExitSite.cityAcc(tgMediaCheckedSite)
                val moved = setTelegramViaSecond(
                    true,
                    "Telegram: ответ «Переключить» — Telegram через ${secondLabel()} (на сутки для этой сети; " +
                        "станет медленнее, чем через ${city.ifBlank { "WARP" }}, — верну через WARP)"
                )
                if (!moved && !tgViaSecond) {
                    TunnelDebug.stage("Telegram: ответ «Переключить» запомнен — второго выхода в этой сессии нет, переключу при следующем подключении")
                }
            }
        }
        if (!running) idleStop(startId)
    }

    /** Подсказка об автоматическом failover Telegram; фиксированный выбор остаётся ручным. */
    private fun tgMediaHint(site: String, r: TelegramMedia.Fetch? = null): String {
        if (tgFixed == AppExit.WARP) {
            return "Telegram закреплён за WARP в «Маршрутах» — автоматический переход включается выбором «Само»"
        }
        if (tgFixed == AppExit.SECOND) {
            return "Telegram закреплён за вторым выходом в «Маршрутах» — автоматический возврат включается выбором «Само»"
        }
        val city = ExitSite.cityAcc(site).ifBlank { "WARP" }
        if (tgViaSecond && TunnelState.second == TunnelStatus.SECOND_UP) {
            return "Сейчас Telegram через второй выход; проверяю WARP через $city и верну новые соединения, когда медиа снова заработает"
        }
        if (r != null && !TelegramChoice.shouldCompare(r.verdict, r.kbps, r.maxGapMs)) {
            return "Telegram через WARP ($city) медленнее обычного, но выше порога переключения (${TelegramChoice.SEVERE_SLOW_KBPS} Кбит/с) — оставляю на WARP"
        }
        if (secondConfig() == null) return "Telegram через WARP ($city) плохо загружает медиа; настройте второй выход для автоматического перехода"
        if (TunnelState.second != TunnelStatus.SECOND_UP) return "Telegram через WARP ($city) плохо загружает медиа; второй выход ещё не поднят"
        return "Telegram через WARP ($city) плохо загружает медиа — проверяю второй выход и автоматически переключу новые соединения, если он быстрее"
    }

    /**
     * Загрузка начала APK Telegram с telegram.org через конкретный выход [lane] (0 — WARP, 1 — второй
     * выход): каждый TCP-сокет закрепляется через [TunDispatcher.pin] до connect(), поэтому проба
     * гарантированно идёт нужным путём и не зависит от `restrictAddressRouting` (с 1.10.51-beta4-4).
     */
    private fun runTelegramMediaPinned(
        lane: Int,
        maxBytes: Int,
        url: String = TelegramMedia.preferredUrl() ?: TelegramMedia.PROBE_URL
    ): TelegramMedia.Fetch {
        val d = dispatcher
        if (d == null || secondDispatcher == null) {
            return TelegramMedia.fetch(
                url = url,
                resolve = { host -> java.net.InetAddress.getAllByName(host).mapNotNull { it.hostAddress } },
                maxBytes = maxBytes
            )
        }
        val pinned = ArrayList<Triple<Int, String, Int>>()
        try {
            return TelegramMedia.fetch(
                url = url,
                resolve = { host -> java.net.InetAddress.getAllByName(host).mapNotNull { it.hostAddress } },
                connector = TelegramMedia.tlsConnector { localPort, ip, port ->
                    d.pin(localPort, ip, port, lane)
                    pinned += Triple(localPort, ip, port)
                },
                maxBytes = maxBytes
            )
        } finally {
            pinned.forEach { (localPort, ip, port) -> d.unpin(localPort, ip, port) }
        }
    }

    /**
     * Загрузка начала APK Telegram с telegram.org через текущий активный путь Telegram (WARP или
     * второй выход, если Telegram сейчас переключён туда).
     */
    private fun runTelegramMedia(maxBytes: Int = TG_AUTO_PROBE_BYTES): TelegramMedia.Fetch {
        val lane = if (tgViaSecond && secondDispatcher != null && TunnelState.second == TunnelStatus.SECOND_UP) 1 else 0
        // Сначала адрес, который в прошлый раз отдал байты (обычно cdn4.telesco.pe): telegram.org
        // из России часто не открывается вовсе, и проверка «медиа не проходит» была про сайт, а не
        // про медиа (журнал 06.12). Не вышло — проверяем обычный адрес.
        val cached = TelegramMedia.preferredUrl()
        if (cached != null) {
            val quick = runTelegramMediaPinned(lane = lane, maxBytes = maxBytes, url = cached)
            if (quick.verdict != TelegramMedia.FAIL) return quick
        }
        return runTelegramMediaPinned(lane = lane, maxBytes = maxBytes, url = TelegramMedia.PROBE_URL)
    }

    /** Cloudflare trace напрямую по выбранной физической сети: показывает, использует ли WARP сам роутер. */
    private fun cloudflareTraceOnNetwork(network: android.net.Network): dev.warpscout.core.net.CfTrace? = runCatching {
        val connection = network.openConnection(java.net.URL("https://www.cloudflare.com/cdn-cgi/trace"))
            as? javax.net.ssl.HttpsURLConnection ?: return@runCatching null
        connection.connectTimeout = 5_000
        connection.readTimeout = 5_000
        connection.useCaches = false
        try {
            val body = connection.inputStream.bufferedReader().use { reader ->
                val out = StringBuilder()
                val buf = CharArray(1024)
                while (out.length < 8_192) {
                    val n = reader.read(buf, 0, minOf(buf.size, 8_192 - out.length))
                    if (n <= 0) break
                    out.append(buf, 0, n)
                }
                out.toString()
            }
            dev.warpscout.core.net.CfTrace.parse(body)
        } finally {
            connection.disconnect()
        }
    }.getOrNull()

    /** Та же медиа-проба, но через физическую сеть Wi-Fi, мимо VPN-интерфейса WilyScout. */
    private fun runTelegramMediaOnNetwork(
        network: android.net.Network,
        maxBytes: Int
    ): TelegramMedia.Fetch = TelegramMedia.fetch(
        resolve = { host -> network.getAllByName(host).mapNotNull { it.hostAddress } },
        accept = { ip -> TelegramMedia.isTelegramIp(ip) || TelegramMedia.isSingBoxFakeIp(ip) },
        connector = TelegramMedia.Connector { ip, host, port, timeoutMs ->
            val raw = network.socketFactory.createSocket()
            try {
                raw.connect(InetSocketAddress(ip, port), timeoutMs)
                raw.soTimeout = timeoutMs
                val ssl = (javax.net.ssl.SSLSocketFactory.getDefault() as javax.net.ssl.SSLSocketFactory)
                    .createSocket(raw, host, port, true) as javax.net.ssl.SSLSocket
                val params = ssl.sslParameters
                params.serverNames = listOf(javax.net.ssl.SNIHostName(host))
                params.endpointIdentificationAlgorithm = "HTTPS"
                ssl.sslParameters = params
                ssl.startHandshake()
                if (!TelegramMedia.certMatches(ssl.session, host)) {
                    ssl.close()
                    throw javax.net.ssl.SSLPeerUnverifiedException("сертификат не для $host")
                }
                ssl
            } catch (e: Exception) {
                runCatching { raw.close() }
                throw e
            }
        },
        maxBytes = maxBytes
    )

    /**
     * Та же загрузка через конкретный выход: [viaSecond] — через второй выход (lane 1), иначе — через
     * WARP (lane 0). Идёт закреплённым сокетом ([runTelegramMediaPinned]), не трогая общие маршруты
     * и обходя `restrictAddressRouting` (с 1.10.51-beta4-4).
     */
    private fun probeTelegram(
        viaSecond: Boolean,
        maxBytes: Int = TG_AUTO_PROBE_BYTES
    ): TelegramMedia.Fetch {
        if (secondDispatcher == null) return runTelegramMedia(maxBytes)
        return runTelegramMediaPinned(lane = if (viaSecond) 1 else 0, maxBytes = maxBytes)
    }

    /** GET с коротким телом (trace — пара сотен байт). Без кешей и перенаправлений. */
    private fun httpGetSmall(url: String, timeoutMs: Int): String {
        val conn = java.net.URL(url).openConnection() as java.net.HttpURLConnection
        try {
            conn.connectTimeout = timeoutMs
            conn.readTimeout = timeoutMs
            conn.useCaches = false
            conn.instanceFollowRedirects = false
            conn.setRequestProperty("Cache-Control", "no-cache")
            conn.setRequestProperty("Connection", "close")
            val code = conn.responseCode
            if (code !in 200..299) throw java.io.IOException("HTTP $code")
            return conn.inputStream.use { input ->
                val buf = ByteArray(4096)
                var total = 0
                while (total < buf.size) {
                    val n = input.read(buf, total, buf.size - total)
                    if (n <= 0) break
                    total += n
                }
                String(buf, 0, total, Charsets.UTF_8)
            }
        } finally {
            runCatching { conn.disconnect() }
        }
    }

    /**
     * В бете 1.10.50-beta2/3 — ночной снимок только на Wi-Fi. Android не может увидеть из телефона,
     * какой VPN или правила стоят в роутере; фиксируем доступный факт: сеть/шлюз, прямой Cloudflare trace,
     * FakeIP DNS и загрузку медиа Telegram через роутер, WARP и второй выход. Пробы не меняют маршрут
     * Telegram и ограничены 128 КБ на каждый путь; sing-box FakeIP принимается только в прямой пробе.
     */
    private val wifiDiagnosticBusy = java.util.concurrent.atomic.AtomicBoolean(false)

    private fun wifiDiagnosticAllowed(): Boolean =
        dev.warpscout.app.BuildConfig.BETA && !quietSession &&
            dev.warpscout.app.NetIdentity.kindPart(memoryNetKind()) == dev.warpscout.app.NetIdentity.WIFI &&
            batteryAllowsDiagnostic()

    /**
     * Тихая ночная диагностика — только когда телефон не на последнем издыхании (с 1.10.51-beta4-10.9).
     * Журнал 06.12: за ночь она просыпалась 12 раз, каждый раз 45 с держала процессор и качала 3×128 КБ
     * (в том числе пробу мимо туннеля) — на 6% заряда это заметно, а пользы при 10% батареи никакой.
     */
    private fun batteryAllowsDiagnostic(): Boolean {
        val bm = getSystemService(android.content.Context.BATTERY_SERVICE) as? android.os.BatteryManager
            ?: return true
        if (runCatching { bm.isCharging }.getOrDefault(false)) return true
        val level = runCatching {
            bm.getIntProperty(android.os.BatteryManager.BATTERY_PROPERTY_CAPACITY)
        }.getOrDefault(-1)
        return level < 0 || level >= 25
    }

    private fun wifiDiagnosticPendingIntent(): android.app.PendingIntent? = runCatching {
        android.app.PendingIntent.getService(
            this,
            WIFI_DIAGNOSTIC_REQUEST,
            Intent(this, WarpVpnService::class.java).apply { action = ACTION_WIFI_DIAGNOSTIC },
            android.app.PendingIntent.FLAG_UPDATE_CURRENT or android.app.PendingIntent.FLAG_IMMUTABLE
        )
    }.getOrNull()

    private fun cancelWifiDiagnostic() {
        val alarm = getSystemService(android.content.Context.ALARM_SERVICE) as? android.app.AlarmManager ?: return
        wifiDiagnosticPendingIntent()?.let { runCatching { alarm.cancel(it) } }
    }

    private fun scheduleWifiDiagnostic(delayMs: Long = WIFI_DIAGNOSTIC_INTERVAL_MS) {
        if (!wifiDiagnosticAllowed() || !wanted || !TunnelState.up) {
            cancelWifiDiagnostic()
            return
        }
        val alarm = getSystemService(android.content.Context.ALARM_SERVICE) as? android.app.AlarmManager ?: return
        val pending = wifiDiagnosticPendingIntent() ?: return
        runCatching {
            alarm.setAndAllowWhileIdle(
                android.app.AlarmManager.ELAPSED_REALTIME_WAKEUP,
                android.os.SystemClock.elapsedRealtime() + delayMs,
                pending
            )
        }.onFailure { TunnelDebug.stage("диагностика Wi-Fi: не удалось поставить ночную проверку (${it.javaClass.simpleName})") }
    }

    private fun handleWifiDiagnostic(startId: Int) {
        if (plane == null || worker?.isAlive != true || !TunnelState.up || !wanted || !wifiDiagnosticAllowed()) {
            cancelWifiDiagnostic()
            idleStop(startId)
            return
        }
        // Пока человек пользуется телефоном, достаточно штатных проверок при открытии экрана.
        if (isScreenOn() || linkCheckBusy.get() || !wifiDiagnosticBusy.compareAndSet(false, true)) {
            scheduleWifiDiagnostic()
            return
        }
        val wake = runCatching {
            (getSystemService(android.content.Context.POWER_SERVICE) as android.os.PowerManager)
                .newWakeLock(android.os.PowerManager.PARTIAL_WAKE_LOCK, "WilyScout:WifiDiagnostic")
                .apply { setReferenceCounted(false); acquire(WIFI_DIAGNOSTIC_WAKE_MS) }
        }.getOrNull()
        val myEpoch = epoch.get()
        Thread({
            try {
                if (!linkAlive(myEpoch)) return@Thread
                val network = memoryNetKind()
                TunnelDebug.stage(
                    "ночная диагностика Wi-Fi: сеть «$network», экран выключен, WARP-точка ${TunnelState.endpoint.ifBlank { "?" }}; " +
                        "роутерный VPN с телефона не виден напрямую"
                )
                val link = runLinkCheck()
                if (!linkAlive(myEpoch)) return@Thread
                val cloudflare = when (link.web) {
                    TunnelStatus.LINK_OK -> "Cloudflare: warp=on${if (link.exit.isNotBlank()) ", ${link.exit}" else ""}"
                    TunnelStatus.LINK_BYPASS -> "Cloudflare: warp=off${if (link.exit.isNotBlank()) ", ${link.exit}" else ""}"
                    else -> "Cloudflare trace: нет ответа (${link.webNote})"
                }
                val telegramTcp = when (link.tg) {
                    TunnelStatus.LINK_OK -> "Telegram TCP ✓ ${link.tgMs} мс"
                    TunnelStatus.LINK_BYPASS -> "Telegram TCP — вне маршрутов WilyScout"
                    else -> "Telegram TCP ✗ не отвечает"
                }
                TunnelDebug.stage("ночная диагностика пути: $cloudflare; $telegramTcp")
                // Сначала проверяем сам путь роутера, привязав сокет к физической Wi-Fi-сети и
                // обойдя VPN WilyScout. Это отделяет неисправность Podkop/роутера от проблем WARP.
                val underlay = baselineNetwork
                if (underlay != null) {
                    val routerTelegramIp = runCatching {
                        underlay.getAllByName("telegram.org").mapNotNull { it.hostAddress }
                            .firstOrNull { ':' !in it }
                    }.getOrNull()
                    val routerDnsText = when {
                        routerTelegramIp == null -> "DNS telegram.org через Wi-Fi-роутер: IPv4 не получен"
                        dev.warpscout.core.net.TelegramMedia.isSingBoxFakeIp(routerTelegramIp) ->
                            "DNS telegram.org через Wi-Fi-роутер: $routerTelegramIp (FakeIP sing-box/Podkop; проверяю с TLS-именем telegram.org)"
                        else -> "DNS telegram.org через Wi-Fi-роутер: $routerTelegramIp"
                    }
                    TunnelDebug.stage(routerDnsText)
                    val routerTrace = cloudflareTraceOnNetwork(underlay)
                    val routerWarp = when {
                        routerTrace == null -> "роутерный Cloudflare trace: не ответил или ответ не распознан"
                        else -> "роутерный Cloudflare trace: warp=${routerTrace.warp.ifBlank { "неизвестно" }}" +
                            (if (routerTrace.summary().isNotBlank()) ", ${routerTrace.summary()}" else "")
                    }
                    TunnelDebug.stage(routerWarp)
                    val router = runTelegramMediaOnNetwork(underlay, WIFI_DIAGNOSTIC_BYTES)
                    if (!linkAlive(myEpoch)) return@Thread
                    reportCompare(router, "Wi-Fi-роутер (в обход VPN WilyScout)")
                } else {
                    TunnelDebug.stage("ночная диагностика Telegram: физическая Wi-Fi-сеть недоступна для отдельной пробы")
                }
                // Даже если Telegram исключён из маршрутов WilyScout, проба полезна: покажет,
                // что отвечает на обычном пути этой Wi-Fi. Сравнение не меняет настройки.
                val warp = probeTelegram(viaSecond = false, maxBytes = WIFI_DIAGNOSTIC_BYTES)
                if (!linkAlive(myEpoch)) return@Thread
                reportCompare(warp, "WARP (ночная диагностика; маршрут не меняю)")
                if (secondDispatcher != null && TunnelState.second == TunnelStatus.SECOND_UP) {
                    val second = probeTelegram(viaSecond = true, maxBytes = WIFI_DIAGNOSTIC_BYTES)
                    if (!linkAlive(myEpoch)) return@Thread
                    reportCompare(second, "${secondLabel()} (ночная диагностика; маршрут не меняю)")
                } else {
                    TunnelDebug.stage("ночная диагностика Telegram: второй выход не поднят — сравнение пропущено")
                }
            } catch (e: InterruptedException) {
                // Сервис завершён.
            } catch (e: Throwable) {
                TunnelDebug.stage("ночная диагностика Wi-Fi не удалась: ${e.javaClass.simpleName} ${e.message.orEmpty().take(80)}")
            } finally {
                runCatching { if (wake?.isHeld == true) wake.release() }
                wifiDiagnosticBusy.set(false)
                scheduleWifiDiagnostic()
            }
        }, "warpscout-wifi-diagnostic").apply { isDaemon = true; priority = Thread.MIN_PRIORITY }.start()
    }

    /** Строка в журнал: что проверили и что из этого следует. */
    private fun reportLink(reason: String, r: LinkResult) {
        val web = when (r.web) {
            TunnelStatus.LINK_OK -> "интернет ✓ ${r.webMs} мс" + (if (r.exit.isNotBlank()) ", выход ${r.exit}" else "")
            TunnelStatus.LINK_BYPASS -> "интернет — мимо туннеля" + (if (r.webNote.isNotBlank()) " (${r.webNote})" else "")
            else -> "интернет ✗ нет ответа" + (if (r.webNote.isNotBlank()) " (${r.webNote})" else "")
        }
        val tg = when (r.tg) {
            // Это соединение с сервером Telegram, а не загрузка медиа (журнал 23.11: «Telegram ✓» при
            // медиа «рывками»). Медиа проверяет отдельная загрузка — строка «проверка Telegram: …».
            TunnelStatus.LINK_OK -> "Telegram: соединение ✓ ${r.tgMs} мс"
            TunnelStatus.LINK_BYPASS -> "Telegram — мимо туннеля"
            else -> "Telegram ✗ сервер не отвечает"
        }
        val line = "проверка связи ($reason): $web; $tg"
        when {
            r.web == TunnelStatus.LINK_FAIL ->
                TunnelDebug.error(line, "туннель поднят, но данные через него не ходят — переподключаю")
            // Интернет через туннель есть, а Telegram молчит: туннель тут ни при чём, рвать его незачем.
            r.tg == TunnelStatus.LINK_FAIL && r.web == TunnelStatus.LINK_OK ->
                TunnelDebug.stage("$line — интернет через туннель есть, не отвечает именно Telegram")
            else -> TunnelDebug.ok(line)
        }
    }

    /** Экран попросил проверить связь (открыли приложение). */
    private fun handleCheckRequest(startId: Int) {
        val running = plane != null && worker?.isAlive == true && TunnelState.up
        if (!running) {
            idleStop(startId)
            return
        }
        // Экран открывают часто — радио проверкой будим не чаще раза в 30 секунд.
        if (System.currentTimeMillis() - lastLinkCheckAt < 30_000L) return
        startLinkCheck(epoch.get(), "открыт экран", 0L, reconnectOnFail = true)
    }

    /**
     * Остановиться после служебной команды (проба, проверка), только если сервису и правда нечего
     * делать. Просто stopSelf(startId) здесь нельзя: сервис мог ждать медленного повтора или сети
     * (туннель нужен, но сейчас лежит) — служебная команда не должна это ожидание обрывать.
     */
    private fun idleStop(startId: Int) {
        if (!wanted && plane == null && !starting) runCatching { stopSelf(startId) }
    }

    // ------------------------------------------------------------ скорость через туннель
    //
    // Проверка связи отвечает на «ходят ли данные», но не на «сколько». А главное — она не видит
    // «заморозку»: оператор пропускает начало соединения и останавливает его после 16–20 КБ (так
    // режут Cloudflare в части российских сетей). Короткий trace проходит, экран честно пишет
    // «подключено», а видео стоит. Загрузка в сотни килобайт с проверкой, что тело дочитано до
    // конца, видит и это, и реальную скорость. Мерим обычным сокетом — то есть через сам туннель.

    /** Замер уже идёт — второй параллельно не запускаем. */
    private val speedBusy = java.util.concurrent.atomic.AtomicBoolean(false)

    /** Сколько автозамеров подряд «замёрзли» в этой сессии. */
    @Volatile
    private var freezeStreak = 0

    /** Подъём для проверки в подборе: автозамера не будет (см. EXTRA_QUIET). */
    @Volatile
    private var quietSession = false

    /** Адрес IPv4 в маршрутах туннеля (null — маршрутов не знаем, считаем «весь трафик»). */
    private fun routedIp(routes: ExitRouter?, ip: String): Boolean {
        if (routes == null) return true
        val bytes = runCatching { ip.split('.').map { it.toInt().toByte() }.toByteArray() }.getOrNull() ?: return false
        return bytes.size == 4 && routes.route(bytes) == 1
    }

    private fun currentRoutes(): ExitRouter? = lastConfigText
        ?.let { text -> runCatching { WgConf.toWarpConfig("WARP", text) }.getOrNull() }
        ?.let { cfg -> tunRoutesOf(cfg) }

    /**
     * Маршруты tun так, как их ставит [builderFor] (с 1.10.35): маршруты конфига плюс адреса DNS при
     * раздельных маршрутах. Раньше проверки смотрели только маршруты конфига: при «сайтах из списков»
     * адрес 1.1.1.1 в туннеле был (DNS идёт через туннель), а проверка связи писала «интернет — мимо
     * туннеля» и не видела, через какой город выходит WARP (журнал 23.11, 08:41–09:26).
     */
    private fun tunRoutesOf(cfg: WarpConfig): ExitRouter? = runCatching {
        ExitRouter.of(SplitRoutes.prefixesOf(tunRouteText(cfg, log = false)))
    }.getOrNull()

    /**
     * Маршруты tun строкой: маршруты конфига, а при раздельных — ещё адреса DNS (с 1.10.35) и сети
     * GitHub (с 1.10.40, [AllowLists.GITHUB_NETS]). Сети GitHub — ради обновлений WarpScout: без них при
     * «сайтах из списков» обновление качалось мимо туннеля, напрямую через оператора, где GitHub бывает
     * недоступен, — системная загрузка вставала, а приложение отвечало «уже скачивается» (жалоба на
     * 1.10.38). Системная загрузка Android берёт сеть приложения, которое её поставило (так в AOSP), —
     * туннель, если WarpScout в нём; но маршрута к GitHub в туннеле не было, и она шла мимо. Если на
     * каком-то телефоне она идёт мимо туннеля всегда — через 30 с без байта WarpScout качает сам, уже
     * через туннель (см. UpdateFlow).
     * [log] — писать ли в журнал (при подъёме — да, при проверках — нет); [v6] — у tun есть адрес IPv6
     * (без него IPv6-маршруты не ставятся, и в журнале их не считаем).
     */
    private fun tunRouteText(cfg: WarpConfig, log: Boolean, v6: Boolean = true): String {
        // Раздельные маршруты: адреса DNS — тоже в туннель (см. SplitRoutes.withDns). Иначе запросы
        // имён шли мимо туннеля, и подменённый оператором ответ уводил «сайт из списка» на чужой
        // адрес — маршрут к настоящему адресу уже не помогал.
        val withDns = if (runCatching { serviceSettings().dnsInTunnel }.getOrDefault(true)) {
            runCatching { SplitRoutes.withDns(cfg.allowedIps, cfg.dns) }.getOrDefault(cfg.allowedIps)
        } else {
            cfg.allowedIps
        }
        if (log && withDns != cfg.allowedIps) {
            val added = SplitRoutes.prefixesOf(withDns).size - SplitRoutes.prefixesOf(cfg.allowedIps).size
            TunnelDebug.stage("DNS через туннель: +$added маршрута к ${cfg.dns.joinToString(", ")}")
        }
        // При «весь трафик» добавлять нечего: GitHub и так в туннеле (SplitRoutes.withExtra это учитывает).
        val withGithub = runCatching { SplitRoutes.withExtra(withDns, AllowLists.GITHUB_NETS) }.getOrDefault(withDns)
        if (log && withGithub != withDns) {
            val had = SplitRoutes.prefixesOf(withDns).toHashSet()
            val added = SplitRoutes.prefixesOf(withGithub).count { it !in had && (v6 || !it.contains(':')) }
            if (added > 0) {
                TunnelDebug.stage("обновления WilyScout: сети GitHub в маршрутах туннеля (+$added) — обновление и списки сайтов качаются через туннель")
            }
        }
        return withGithub
    }

    /**
     * Замер в своём потоке. [full] — по нажатию (до 10 МБ / 6 с), иначе короткий (полмегабайта).
     * Короткий, «замёрзший» дважды подряд, — повод сменить точку (если это не выключено).
     */
    /** Точка и сеть — для «замер после подъёма недавно прошёл» (с 1.10.44-beta1). */
    private fun speedKey(): String = "${TunnelState.endpoint}|${memoryNetKind()}"

    /** Удачный замер после подъёма был меньше [UP_SPEED_GAP_MS] назад на той же точке и сети. */
    private fun upSpeedRecent(): Boolean {
        val at = upSpeedAt
        if (at <= 0L) return false
        val age = System.currentTimeMillis() - at
        return age in 0 until UP_SPEED_GAP_MS && upSpeedKey == speedKey()
    }

    private fun startSpeedTest(myEpoch: Int, reason: String, full: Boolean, delayMs: Long) {
        if (!speedBusy.compareAndSet(false, true)) return
        val thread = Thread({
            try {
                if (delayMs > 0L) Thread.sleep(delayMs)
                if (!linkAlive(myEpoch)) return@Thread
                TunnelState.setSpeedRunning(System.currentTimeMillis())
                var r = runSpeedTest(full)
                if (!full && r.state == SpeedTest.FROZEN && linkAlive(myEpoch)) {
                    // Одна остановка — ещё не диагноз (мог дёрнуться радиоканал): повтор через 5 с.
                    TunnelDebug.stage("замер скорости: ${r.note} — повторю через 5 с")
                    Thread.sleep(5_000L)
                    if (!linkAlive(myEpoch)) return@Thread
                    r = runSpeedTest(false)
                }
                if (!linkAlive(myEpoch)) return@Thread
                val state = when (r.state) {
                    SpeedTest.OK -> TunnelStatus.SPEED_OK
                    SpeedTest.FROZEN -> TunnelStatus.SPEED_FROZEN
                    SPEED_BYPASS_CODE -> TunnelStatus.SPEED_BYPASS
                    else -> TunnelStatus.SPEED_FAIL
                }
                TunnelState.setSpeed(System.currentTimeMillis(), state, r.kbps, r.ttfbMs, r.bytes, full)
                reportSpeed(reason, r, full)
                // Удачный замер после подъёма — на 10 минут хватит той же точке на той же сети (с 1.10.44-beta1).
                if (!full && reason == "после подъёма") {
                    if (state == TunnelStatus.SPEED_OK) {
                        upSpeedAt = System.currentTimeMillis()
                        upSpeedKey = speedKey()
                    } else {
                        upSpeedAt = 0L
                    }
                }
                if (state == TunnelStatus.SPEED_FROZEN && !full) {
                    freezeStreak += 1
                    val settings = serviceSettings()
                    if (settings.freezeReconnect && wanted && linkAlive(myEpoch)) {
                        switchAfterFreeze(r.note)
                    } else if (!settings.freezeReconnect) {
                        TunnelDebug.stage("смена точки при «заморозке» выключена в настройках — туннель не трогаю")
                    }
                } else if (state == TunnelStatus.SPEED_OK) {
                    freezeStreak = 0
                }
            } catch (e: InterruptedException) {
                // штатная остановка вместе с сервисом
            } catch (e: Throwable) {
                runCatching {
                    TunnelDebug.stage("замер скорости не удался: ${e.javaClass.simpleName} ${e.message.orEmpty().take(80)}")
                }
            } finally {
                if (TunnelState.speedRunningSince != 0L) TunnelState.setSpeedRunning(0L)
                speedBusy.set(false)
            }
        }, "warpscout-speed")
        thread.isDaemon = true
        thread.priority = Thread.MIN_PRIORITY
        thread.start()
    }

    /**
     * Одна загрузка через туннель плюс пинг (время TCP-соединения с 1.1.1.1:443 — один круг через
     * туннель). Пинг кладём в `ttfbMs` результата: экрану нужны два числа, а не заголовки HTTP.
     */
    private fun runSpeedTest(full: Boolean): SpeedTest.Result {
        val routes = currentRoutes()
        // Адрес замера (Cloudflare) должен идти через туннель. В раздельном режиме он может быть
        // вне маршрутов — тогда мерили бы обычный интернет и выдавали его за туннель.
        val speedIp = runCatching {
            java.net.InetAddress.getAllByName("speed.cloudflare.com")
                .filterIsInstance<java.net.Inet4Address>()
                .firstOrNull()?.hostAddress
        }.getOrNull()
        if (routes != null && speedIp != null && !routedIp(routes, speedIp)) {
            return SpeedTest.Result(SPEED_BYPASS_CODE, 0L, 0L, -1, note = "адрес замера не в маршрутах туннеля")
        }
        val ping = if (routedIp(routes, "1.1.1.1")) SpeedTest.tcpPing("1.1.1.1", 443, 3_000) else -1
        val bytes = if (full) SpeedTest.FULL_BYTES else SpeedTest.AUTO_BYTES
        val maxMs = if (full) SpeedTest.FULL_MS else 8_000L
        val r = SpeedTest.run(SpeedTest.cloudflareUrl(bytes), bytes, maxMs, stallMs = 4_000)
        return r.copy(ttfbMs = ping)
    }

    private fun reportSpeed(reason: String, r: SpeedTest.Result, full: Boolean) {
        val kind = if (full) "полный" else "короткий"
        val ping = if (r.ttfbMs >= 0) ", пинг ${r.ttfbMs} мс" else ""
        val line = "замер скорости ($reason, $kind): " + when (r.state) {
            SpeedTest.OK -> "${SpeedTest.human(r.kbps)} — ${r.bytes / 1024} КБ за ${r.ms} мс$ping"
            SpeedTest.FROZEN -> "загрузка встала: ${r.note}$ping"
            SPEED_BYPASS_CODE -> "не мерил — ${r.note}"
            else -> "не получилось: ${r.note}$ping"
        }
        when (r.state) {
            SpeedTest.FROZEN -> TunnelDebug.error(line, "похоже на «заморозку»: данные идут первые килобайты и встают")
            SpeedTest.OK -> TunnelDebug.ok(line)
            else -> TunnelDebug.stage(line)
        }
    }

    /**
     * Загрузка через туннель встала дважды подряд — точка «замерзает». Переходим на следующую из
     * перебора этой сети (резервная — первой). Не на что переходить — переподключаемся к той же:
     * новое соединение с другого порта иногда снимает «заморозку».
     */
    private fun switchAfterFreeze(why: String) {
        val oldPoint = currentEndpointLine().orEmpty()
        // Точку, на которой встала загрузка, на этой сети пока обходим (как дважды молчавшую).
        if (oldPoint.isNotEmpty()) sentryMarkDead(oldPoint)
        // И шум — в память сети (с 1.10.30): без шума одной заморозки хватает, чтобы следующий
        // подъём пошёл с маской; маске — двух разных точек (см. NoiseBook.frozen).
        noteRunningNoise(NoiseBook.FROZE, onlyPlain = false)
        failoverOrder = emptyList()
        rebuildFailoverOrder()
        val next = nextFailoverEndpoint()
        if (next != null && next.first != oldPoint) {
            lastConfigText = next.second
            // Чтобы переподъём не вернул «работавшую на этой сети» — ту самую замёрзшую точку.
            rotationsSinceUp += 1
            forceFastRetry = true
            TunnelDebug.stage("$oldPoint: загрузка встала ($why) — перехожу на ${next.first}")
            restartAfterNetworkChange("загрузка через туннель встала — переход на ${next.first}", R.string.status_reconnect_frozen)
        } else {
            TunnelDebug.stage("$oldPoint: загрузка встала ($why), других точек нет — переподключаюсь к ней же")
            restartAfterNetworkChange("загрузка через туннель встала", R.string.status_reconnect_frozen)
        }
    }

    /**
     * Проверка связи дважды не получила ответа через туннель: точка перестала пропускать данные.
     * Переходим на следующую из очереди этой сети. Раньше переподключались к той же точке (журнал
     * 22.11: 16:33:31, 16:34:00, 16:34:29 — три раза подряд 188.114.97.1:500), и до следующей
     * точки дело не доходило.
     */
    private fun switchAfterDeadLink() {
        val custom = AppExit.decodeAllCustom(serviceSettings().appExitsCustom)
        if (custom.containsKey(AppExit.ALL_PACKAGES) || custom.containsKey(packageName)) {
            TunnelDebug.stage("проверка связи могла пройти через резервный выход: точку WARP автоматически не меняю; проверьте резервную точку")
            return
        }
        val oldPoint = currentEndpointLine().orEmpty()
        // Не в «мёртвые» сразу: ответа нет и тогда, когда пропала вся сеть. Точка — кандидат в
        // мёртвые; мёртвой она станет, если поднимется следующая (см. commitCycleMarks).
        if (oldPoint.isNotEmpty()) {
            cycleTried.add(oldPoint)
            cycleSilent.add(oldPoint)
            cycleReasons.add("данные не идут")
            oldPoint.substringAfterLast(':').toIntOrNull()?.let { cyclePorts.add(it) }
        }
        // Без шума «поднялся, а через полминуты тишина» — почерк DPI против WireGuard (журнал 22.11,
        // 19:04–19:10, шесть точек подряд): следующий подъём пойдёт с маской. С маской так же
        // выглядит и пропажа сети, поэтому её шум здесь не судим.
        noteRunningNoise(NoiseBook.FROZE, onlyPlain = true)
        failoverOrder = emptyList()
        rebuildFailoverOrder()
        val next = nextFailoverEndpoint()
        if (next != null && next.first != oldPoint) {
            lastConfigText = next.second
            // Чтобы переподъём не вернул «работавшую на этой сети» — ту самую точку без ответа.
            rotationsSinceUp += 1
            forceFastRetry = true
            TunnelDebug.stage("$oldPoint: через туннель нет ответа — перехожу на ${next.first}")
            restartAfterNetworkChange(
                "проверка связи: через туннель нет ответа — переход на ${next.first}",
                R.string.status_reconnect_silent
            )
        } else {
            TunnelDebug.stage("$oldPoint: через туннель нет ответа, других точек нет — переподключаюсь к ней же")
            restartAfterNetworkChange("проверка связи: через туннель нет ответа", R.string.status_reconnect_silent)
        }
    }

    /** Экран попросил замерить скорость (нажатие на «Скорость»). */
    /**
     * Адреса сайтов второго выхода обновились (раз в сутки, см. SecondRoutes в интерфейсе) —
     * меняем таблицу на лету, не переподключая туннель. Если второй выход сейчас не работает,
     * новые адреса просто подхватит следующее подключение.
     */
    private fun handleSecondRoutes(startId: Int) {
        val splitter = secondDispatcher
        val running = plane != null && worker?.isAlive == true && TunnelState.up
        if (!running) {
            idleStop(startId)
            return
        }
        if (splitter == null) {
            TunnelDebug.stage("адреса второго выхода обновлены — применятся при следующем подключении")
            return
        }
        // Через telegramRouter: Telegram (если переключён) и идущий замер остаются в таблице.
        val router = runCatching {
            synchronized(routerLock) { telegramRouter().also { if (!it.isEmpty) splitter.router = it } }
        }.getOrNull()
        if (router == null || router.isEmpty) return
        val split = lastConfigText?.let { text -> runCatching { WgConf.toWarpConfig("WARP", text) }.getOrNull() }
            ?.let { !isFullTunnel(it) } ?: false
        TunnelDebug.stage(
            "второй выход: адреса обновлены на лету — ${router.size} подсетей" +
                if (split) " (новые адреса вне маршрутов туннеля заработают после переподключения)" else ""
        )
    }

    // ------------------------------------------------------------ обход DPI в туннеле (с 1.10.49-beta3)
    // YouTube и X — напрямую через провайдера с приёмом ByeDPI, а не через WARP: соединения их приложений
    // к :443 туннель принимает сам (DpiRelay) и по имени сайта в первом сообщении TLS решает, куда их
    // вести. План — из «Проверить DPI» этой сети; напрямую не открылось — то же соединение через туннель.

    /** Обход на эту сессию: план сети, приложения (uid → сервис) и правила выхода по uid. */
    private class DpiSetup(
        val plan: DpiPlan,
        val apps: Map<Int, DpiRelay.App>,
        val network: String,
        val warpUids: Set<Int>,
        /** У сети есть IPv6 наружу (с 1.10.50-beta1): нет — соединения по IPv6 обход не разбирает. */
        val directV6: Boolean = true,
    )

    /**
     * План обхода для текущей сети; выключен — пустой. С 1.10.49-beta4 — с выбором человека: общая
     * стратегия («по проверке сети» — план из «Проверить DPI» этой сети), выбор по сервисам и своя
     * строка ByeDPI.
     */
    private fun dpiPlanNow(settings: ServiceSettings = serviceSettings()): Pair<DpiPlan, String> {
        val net = dev.warpscout.app.NetIdentity.currentKey(this)
        if (!settings.dpiBypass) return DpiPlan.EMPTY to net
        val custom = DpiTrick.custom(settings.dpiCustom)
        val auto = DpiPlan.forNetwork(settings.dpiPlans, net, custom)
        return DpiPlan.effective(auto, settings.dpiStrategy, DpiPlan.parseOverrides(settings.dpiOverrides), custom) to net
    }

    /** Человек выбрал стратегию сам (не «по проверке сети») — общую или для какого-то сервиса. */
    private fun dpiChosen(settings: ServiceSettings): Boolean =
        settings.dpiStrategy != DpiPlan.AUTO || DpiPlan.parseOverrides(settings.dpiOverrides).values.any { it != DpiPlan.AUTO }

    /**
     * Нужен ли обход в этой сессии. null — нет: выключен, Android старше 10 (владельца соединения система
     * называет с 10-го), на этой сети проверка не нашла, что обходить, или нужных приложений нет.
     */
    private fun dpiSetup(exitRules: Map<String, Int>, operaApps: Set<String> = emptySet()): DpiSetup? {
        val settings = serviceSettings()
        val (plan, net) = dpiPlanNow(settings)
        val label = dev.warpscout.app.DpiCheck.labelOf(this, net)
        if (!settings.dpiBypass) {
            if (settings.dpiPlans.isNotEmpty()) TunnelDebug.stage("обход DPI: выключен в настройках — YouTube, X и Discord идут как раньше")
            return null
        }
        if (plan.isEmpty) {
            if (settings.dpiPlans.isNotEmpty() || dpiChosen(settings)) {
                TunnelDebug.stage(
                    "обход DPI: для сети «$label» плана нет (" +
                        (if (dpiChosen(settings)) "выбрано «не обходить» или своя стратегия не задана" else "проверки не было или обходить нечего") +
                        ") — всё как раньше"
                )
            }
            return null
        }
        if (Build.VERSION.SDK_INT < 29) {
            TunnelDebug.stage("обход DPI: нужен Android 10 или новее — выключен")
            return null
        }
        // Приложения всех сервисов, а не только из плана: план меняется на лету (новая проверка).
        val apps = HashMap<Int, DpiRelay.App>()
        val names = ArrayList<String>()
        val outside = ArrayList<String>()
        val second = ArrayList<String>()
        val selected = settings.appsSelected.toSet()
        for (svc in DpiServices.ALL) {
            val covered = plan.coversService(svc.id)
            for (pkg in svc.packages) {
                if (pkg == packageName) continue
                val info = runCatching {
                    @Suppress("DEPRECATION")
                    packageManager.getApplicationInfo(pkg, 0)
                }.getOrNull() ?: continue
                val title = runCatching { packageManager.getApplicationLabel(info).toString() }.getOrDefault(pkg)
                if (exitRules[pkg] == AppExit.SECOND || pkg in operaApps) {
                    if (covered) second += title
                    continue
                }
                val inTunnel = when (settings.appsMode) {
                    ServiceSettings.APPS_ONLY -> selected.isEmpty() || pkg in selected || pkg in exitRules.keys
                    ServiceSettings.APPS_EXCEPT -> pkg !in selected || pkg in exitRules.keys
                    else -> true
                }
                if (!inTunnel) {
                    if (covered) outside += title
                    continue
                }
                apps[info.uid] = DpiRelay.App(title, svc.id)
                if (covered) names += title
            }
        }
        if (outside.isNotEmpty()) {
            TunnelDebug.stage("обход DPI: ${outside.joinToString(", ")} — мимо туннеля (не отмечены в «Приложениях»), обход их не видит")
        }
        if (second.isNotEmpty()) {
            TunnelDebug.stage("обход DPI: ${second.joinToString(", ")} — «Второй выход», не трогаю")
        }
        if (names.isEmpty()) {
            TunnelDebug.stage("обход DPI: на сети «$label» план есть (${plan.describe()}), но приложений для него в туннеле нет")
            return null
        }
        val warpUids = HashSet<Int>()
        exitRules.forEach { (pkg, rule) ->
            if (rule != AppExit.WARP) return@forEach
            runCatching {
                @Suppress("DEPRECATION")
                packageManager.getApplicationInfo(pkg, 0).uid
            }.getOrNull()?.let { warpUids += it }
        }
        val directV6 = networkHasIpv6(underlyingNetwork())
        TunnelDebug.stage(
            "обход DPI: сеть «$label» — ${plan.describe()}: напрямую через провайдера, мимо WARP; приложения: " +
                "${names.joinToString(", ")}. Их QUIC закрываю — перейдут на TCP; другие сайты этих приложений и " +
                "всё, что напрямую не откроется, — через туннель, как раньше" +
                (if (!directV6) ". IPv6 у сети нет — соединения по IPv6 не разбираю, они идут через туннель" else "")
        )
        return DpiSetup(plan, apps, net, warpUids, directV6)
    }

    /**
     * У сети есть IPv6 наружу: глобальный адрес и маршрут по умолчанию по IPv6 (с 1.10.50-beta1). Нужно
     * обходу DPI: без IPv6 соединение по IPv6 напрямую не откроется (журнал 26.11, Tele2: «нет маршрута до
     * сервера» к адресам Google — 43 раза за день), и разбирать его незачем. Не узнали — считаем, что есть:
     * обход сам выключит IPv6 при первом «нет маршрута».
     */
    private fun networkHasIpv6(net: android.net.Network?): Boolean = runCatching {
        if (net == null) return@runCatching true
        val lp = getSystemService(android.net.ConnectivityManager::class.java)?.getLinkProperties(net)
            ?: return@runCatching true
        val addr = lp.linkAddresses.any { la ->
            val a = la.address
            a is java.net.Inet6Address && !a.isLinkLocalAddress && !a.isLoopbackAddress && !a.isSiteLocalAddress &&
                (a.address[0].toInt() and 0xFE) != 0xFC
        }
        val route = lp.routes.any { r -> r.isDefaultRoute && r.destination.address is java.net.Inet6Address }
        addr && route
    }.getOrDefault(true)

    /** Свой конец TCP для обхода: сокеты мимо туннеля — с protect(), через туннель — обычные. */
    private fun buildDpiRelay(setup: DpiSetup, out: OutputStream, splitter: TunDispatcher, mtu: Int, secondV6: Boolean = false): DpiRelay {
        val cm = getSystemService(android.net.ConnectivityManager::class.java)
        val direct = object : DpiRelay.Connector {
            override fun connect(address: InetAddress, port: Int, timeoutMs: Int, uid: Int, bound: (Int) -> Unit): Socket {
                val s = protectedTcp()
                try {
                    s.connect(InetSocketAddress(address, port), timeoutMs)
                    return s
                } catch (e: Exception) {
                    runCatching { s.close() }
                    throw e
                }
            }
        }
        val tunnel = object : DpiRelay.Connector {
            override fun connect(address: InetAddress, port: Int, timeoutMs: Int, uid: Int, bound: (Int) -> Unit): Socket {
                val s = Socket()
                try {
                    s.tcpNoDelay = true
                    // Свой порт — до подключения: диспетчер не должен разобрать наш же SYN, а со вторым
                    // выходом соединение закрепляется за выходом приложения («Всегда WARP» — WARP).
                    s.bind(InetSocketAddress(0))
                    bound(s.localPort)
                    // Закрепляем и IPv6 (с 1.10.50-beta1): без этого соединение YouTube по IPv6 уходило по
                    // адресу во второй выход, а у Proton IPv6 нет. «Всегда WARP» — WARP; IPv6 при втором
                    // выходе без IPv6 — тоже WARP.
                    if (splitter.multiLane) {
                        val lane = when {
                            uid in setup.warpUids -> 0
                            address !is Inet4Address && !secondV6 -> 0
                            else -> splitter.router.route(address.address)
                        }
                        splitter.pinAddr(s.localPort, address, port, lane)
                    }
                    s.connect(InetSocketAddress(address, port), timeoutMs)
                    return s
                } catch (e: Exception) {
                    runCatching { s.close() }
                    throw e
                }
            }

            override fun release(localPort: Int, address: InetAddress, port: Int) {
                if (splitter.multiLane) splitter.unpinAddr(localPort, address, port)
            }
        }
        return DpiRelay(
            tunOut = { p -> out.write(p, 0, p.size) },
            owner = { proto, local, remote ->
                if (Build.VERSION.SDK_INT >= 29 && cm != null) cm.getConnectionOwnerUid(proto, local, remote) else -1
            },
            apps = setup.apps,
            plan = setup.plan,
            direct = direct,
            tunnel = tunnel,
            ttl = dev.warpscout.app.DpiCheck.AndroidTtl,
            mtu = mtu.coerceIn(576, 1420),
            log = { line -> TunnelDebug.stage(line) },
            // Фейк (с 1.10.49-beta4): только если в плане есть приём с фейком и Android 9+.
            fake = dev.warpscout.app.DpiCheck.fakeSender(this),
            directV6 = setup.directV6,
        )
    }

    /**
     * План обхода или переключатель поменялись (новая «Проверить DPI», переключатель на экране). Обход в
     * сессии есть — план меняется на лету, для новых соединений. Нет, а план появился — переподключаемся:
     * обходу нужен диспетчер tun, и поставить его можно только при подъёме.
     */
    private fun handleDpiReload(startId: Int) {
        val running = plane != null && worker?.isAlive == true && TunnelState.up
        if (!running) {
            idleStop(startId)
            return
        }
        val relay = dispatcher?.tap as? DpiRelay
        val (plan, net) = dpiPlanNow()
        if (relay != null) {
            if (relay.plan != plan) {
                relay.plan = plan
                TunnelDebug.stage(
                    if (plan.isEmpty) "обход DPI: выключен — новые соединения YouTube, X и Discord идут через туннель"
                    else "обход DPI: план обновлён на лету — ${plan.describe()}"
                )
            }
            return
        }
        if (plan.isEmpty || quietSession) return
        TunnelDebug.stage(
            "обход DPI: для сети «${dev.warpscout.app.DpiCheck.labelOf(this, net)}» появился план (${plan.describe()}) — " +
                "переподключаюсь, чтобы включить"
        )
        restartAfterNetworkChange("включаю обход DPI", R.string.status_reconnect_silent)
    }

    private fun handleSpeedRequest(startId: Int) {
        val running = plane != null && worker?.isAlive == true && TunnelState.up
        if (!running) {
            idleStop(startId)
            return
        }
        startSpeedTest(epoch.get(), "по нажатию", full = true, delayMs = 0L)
    }

    private val secondExitComparisonBusy = java.util.concurrent.atomic.AtomicBoolean(false)

    /** A comparable Cloudflare sample whose sockets are pinned to the second-exit lane. */
    private fun handlePinnedSpeedComparison(requestId: String, lane: Int, startId: Int) {
        if (requestId.isBlank()) return
        val d = dispatcher
        val running = plane != null && worker?.isAlive == true && TunnelState.up
        val laneReady = lane == 0 || (lane == 1 && d?.multiLane == true && TunnelState.second == TunnelStatus.SECOND_UP)
        if (!running || d == null || !laneReady) {
            publishTunnelLaneComparison(requestId, lane, NetworkDiagnostics.SpeedComparisonResult(
                lines = listOf(if (lane == 1) "Второй выход не поднят в этой сессии; замер не выполнен." else "Туннель WilyScout не поднят; замер не выполнен."),
                downloadKbps = null, downloadBytes = 0L, downloadMs = 0L, downloadTtfbMs = -1,
                uploadKbps = null, uploadBytes = 0, uploadMs = 0L, uploadHttpStatus = null,
            ))
            if (!running) idleStop(startId)
            return
        }
        if (linkCheckBusy.get() || speedBusy.get() || !secondExitComparisonBusy.compareAndSet(false, true)) {
            publishTunnelLaneComparison(requestId, lane, NetworkDiagnostics.SpeedComparisonResult(
                lines = listOf("Замер не запущен: сейчас выполняется другая проверка туннеля. Повтори этап после её окончания."),
                downloadKbps = null, downloadBytes = 0L, downloadMs = 0L, downloadTtfbMs = -1,
                uploadKbps = null, uploadBytes = 0, uploadMs = 0L, uploadHttpStatus = null,
            ))
            return
        }
        val myEpoch = epoch.get()
        Thread({
            try {
                if (!linkAlive(myEpoch) || dispatcher !== d || (lane == 1 && TunnelState.second != TunnelStatus.SECOND_UP)) {
                    throw IllegalStateException("выбранный туннель изменился перед началом теста")
                }
                val result = runPinnedTunnelCloudflareSample(d, lane)
                if (!linkAlive(myEpoch) || dispatcher !== d || (lane == 1 && TunnelState.second != TunnelStatus.SECOND_UP)) {
                    throw IllegalStateException("туннель изменился во время теста; результат не сравнивается")
                }
                publishTunnelLaneComparison(requestId, lane, result)
            } catch (t: Throwable) {
                publishTunnelLaneComparison(requestId, lane, NetworkDiagnostics.SpeedComparisonResult(
                    lines = listOf("Замер второго выхода не завершён: ${t.javaClass.simpleName} ${t.message.orEmpty().take(120)}"),
                    downloadKbps = null, downloadBytes = 0L, downloadMs = 0L, downloadTtfbMs = -1,
                    uploadKbps = null, uploadBytes = 0, uploadMs = 0L, uploadHttpStatus = null,
                ))
            } finally {
                secondExitComparisonBusy.set(false)
            }
        }, "warpscout-second-exit-comparison").apply { isDaemon = true }.start()
    }

    private fun runPinnedTunnelCloudflareSample(d: TunDispatcher, lane: Int): NetworkDiagnostics.SpeedComparisonResult {
        val pinned = java.util.concurrent.CopyOnWriteArrayList<Triple<Int, String, Int>>()
        val opener = AppAuto.tlsOpener { localPort, ip, port ->
            d.pin(localPort, ip, port, lane)
            pinned += Triple(localPort, ip, port)
        }
        return NetworkDiagnostics.speedComparisonReport(
            progress = { TunnelDebug.stage("сравнение: проба Cloudflare закреплена за ${if (lane == 1) "вторым выходом" else "WARP"} — $it") },
            opener = opener,
            releaseConnections = {
                pinned.forEach { (localPort, ip, port) -> d.unpin(localPort, ip, port) }
                pinned.clear()
            },
        )
    }

    private fun publishTunnelLaneComparison(requestId: String, lane: Int, result: NetworkDiagnostics.SpeedComparisonResult) {
        val data = org.json.JSONObject()
            .put("requestId", requestId)
            .put("lane", lane)
            .put("lines", org.json.JSONArray(result.lines))
            .put("downloadKbps", result.downloadKbps ?: -1)
            .put("downloadBytes", result.downloadBytes)
            .put("downloadMs", result.downloadMs)
            .put("downloadTtfbMs", result.downloadTtfbMs)
            .put("uploadKbps", result.uploadKbps ?: -1)
            .put("uploadBytes", result.uploadBytes)
            .put("uploadMs", result.uploadMs)
            .put("uploadHttpStatus", result.uploadHttpStatus ?: -1)
        runCatching { TunnelLaneComparisonBridge.write(this, requestId, data) }
            .onFailure { t -> TunnelDebug.problem("Сравнение: не удалось передать итог из процесса VPN: ${t.javaClass.simpleName} ${t.message.orEmpty().take(100)}") }
        val routeName = if (lane == 1) "второй выход" else "WilyScout / WARP"
        result.lines.forEach { TunnelDebug.note("Сравнение маршрутов — $routeName: $it") }
    }

    // ------------------------------------------------------------ проба точки по просьбе экрана

    /**
     * Проверить точку, не трогая работающий туннель: та же проба, что у дозора (своим ключом, с
     * отдельного защищённого сокета, с внеочередным keepalive после). Ответ — в снимок состояния
     * (`TunnelStatus.probe`) с номером запроса.
     */
    private fun handleProbe(intent: Intent, startId: Int) {
        val id = intent.getLongExtra(EXTRA_PROBE_ID, 0L)
        val line = intent.getStringExtra(EXTRA_ENDPOINT).orEmpty().trim()
        val target = parseEndpoint(line)
        val cfg = lastConfigText?.let { text -> runCatching { WgConf.toWarpConfig("WARP", text) }.getOrNull() }
        val peer = cfg?.let { c -> runCatching { Crypto.unBase64(c.account.peerPublicB64) }.getOrNull() }
            ?.takeIf { it.size == 32 }
        val running = plane != null && worker?.isAlive == true && TunnelState.up
        if (target == null || cfg == null || peer == null || !running) {
            TunnelState.probe = "$id|$line|${TunnelStatus.PROBE_NONE}|-1"
            idleStop(startId)
            return
        }
        val myEpoch = epoch.get()
        val thread = Thread({
            val prober = WgProber(
                NetSettings(
                    attempts = 1,
                    timeoutMs = 1500,
                    betweenAttemptsMs = 0,
                    junkPacketsBeforeHandshake = 1,
                    udpFactory = protectedUdp()
                )
            )
            val (verdict, rtt) = runCatching { sentryProbe(prober, target, cfg, peer) }
                .getOrDefault(Verdict.ERROR to null)
            val code = when (verdict) {
                Verdict.HANDSHAKE_OK, Verdict.COOKIE_REPLY -> TunnelStatus.PROBE_OK
                Verdict.UDP_CLOSED -> TunnelStatus.PROBE_CLOSED
                Verdict.UDP_SILENT -> TunnelStatus.PROBE_SILENT
                else -> TunnelStatus.PROBE_NONE
            }
            // Итог — и в метки дозора: точка, проверенная по просьбе, тоже «проверена».
            if (myEpoch == epoch.get()) noteProbeResult(line, code)
            TunnelDebug.stage(
                "проверка точки перед переключением: $line " + when (code) {
                    TunnelStatus.PROBE_OK -> "✓ отвечает" + (rtt?.let { " за ${it.toLong()} мс" } ?: "")
                    TunnelStatus.PROBE_CLOSED -> "✗ порт закрыт — текущий туннель не трогаю"
                    TunnelStatus.PROBE_SILENT -> "✗ молчит — текущий туннель не трогаю"
                    else -> "? проверить не вышло (${verdict.name.lowercase()})"
                }
            )
            TunnelState.probe = "$id|$line|$code|${rtt?.toLong() ?: -1}"
        }, "warpscout-probe")
        thread.isDaemon = true
        thread.start()
    }

    /** Итог пробы по просьбе экрана — в метки дозора, как итог его собственного обхода. */
    private fun noteProbeResult(line: String, code: Int) {
        val key = "${memoryNetKind()}|$line"
        val before = sentryMarks[key] ?: SentryMark()
        val now = System.currentTimeMillis()
        when (code) {
            TunnelStatus.PROBE_OK -> sentryMarks[key] = SentryMark(okAt = now)
            TunnelStatus.PROBE_CLOSED -> sentryMarks[key] = SentryMark(okAt = before.okAt, fails = 2, failAt = now)
            TunnelStatus.PROBE_SILENT ->
                sentryMarks[key] = SentryMark(okAt = before.okAt, fails = before.fails + 1, failAt = now)
            else -> return
        }
        publishMarks()
    }

    /**
     * Метки дозора текущей сети — в снимок: интерфейс показывает их в списке лучших и в выборе
     * резервной точки, чтобы человек видел «молчит с 12:53» до нажатия, а не после.
     */
    private fun publishMarks() {
        val prefix = "${memoryNetKind()}|"
        TunnelState.marks = sentryMarks.entries
            .filter { it.key.startsWith(prefix) }
            .sortedBy { it.key }
            .joinToString(";") { (key, m) -> "${key.removePrefix(prefix)}|${m.okAt}|${m.fails}|${m.failAt}" }
    }

    // ------------------------------------------------------------ автоподъём

    /**
     * Текст для запуска без конфига: перезапуск системой (null), «Постоянный VPN» из настроек
     * Android, автоподъём после загрузки или обновления. null — поднимать не надо (или нечего).
     *
     * Для загрузки/обновления ручная остановка преодолевается только отдельной настройкой.
     * Для «Постоянного VPN» отдельной проверки «был ли включён» нет — его включил сам человек
     * в настройках системы, поэтому дополнительная настройка на него не распространяется.
     */
    private fun autoStartText(intent: Intent?): String? {
        val action = intent?.action
        val why = when {
            intent == null -> "система перезапустила сервис"
            action == VpnService.SERVICE_INTERFACE -> "постоянный VPN (настройки Android)"
            action == ACTION_AUTOSTART -> intent?.getStringExtra(EXTRA_REASON) ?: "автоподъём"
            else -> return null
        }
        val settings = runCatching { serviceSettings() }
            .getOrDefault(dev.warpscout.core.state.ServiceSettings())
        val previous = bootSnapshot
        val wasOn = previous == null || previous.wanted || previous.up
        if (action == ACTION_AUTOSTART) {
            if (!settings.shouldAutoStart(wasOn = wasOn, stoppedByUser = TunnelState.stoppedByUser)) {
                if (TunnelState.stoppedByUser) {
                    TunnelDebug.stage("$why: туннель выключен вручную — сам не включаю, пока не разрешён запуск после ручного выключения")
                } else if (!settings.autoStart) {
                    TunnelDebug.stage("$why: автоподъём выключен в настройках — сам не включаю")
                } else {
                    TunnelDebug.stage("$why: туннель перед этим не был включён — не поднимаю")
                }
                return null
            }
        } else if (TunnelState.stoppedByUser) {
            TunnelDebug.stage("$why: туннель выключен вручную — сам не включаю, пока не нажмёшь «Включить»")
            return null
        }
        if (action != VpnService.SERVICE_INTERFACE && !wasOn &&
            !(action == ACTION_AUTOSTART && TunnelState.stoppedByUser && settings.autoStartAfterManualStop)) {
            TunnelDebug.stage("$why: туннель перед этим не был включён — не поднимаю")
            return null
        }
        // Файл пишет только удачный подъём; до первого такого (сразу после обновления) берём то,
        // чем туннель поднимался по кнопке. Процесс сервиса здесь свежий — настройки он читает с диска.
        val saved = TunnelLastConfig.load(this)
            ?: runCatching { dev.warpscout.app.Prefs(this).lastConfigText }.getOrNull()?.takeIf { it.contains("PrivateKey") }
        if (saved.isNullOrBlank()) {
            TunnelDebug.stage("$why: рабочей конфигурации ещё нет — открой приложение и нажми «Включить»")
            return null
        }
        TunnelDebug.stage("$why — поднимаю последнюю рабочую конфигурацию (${endpointOf(saved) ?: "точка не указана"})")
        return saved
    }

    // ------------------------------------------------------------ ожидание данных в tun

    /**
     * Создаёт переиспользуемый poll-ожидатель для одного дескриптора tun (один читающий поток):
     * StructPollfd и массив из одного элемента выделяются один раз на сессию, а не на каждое пустое чтение.
     */
    private fun tunWaiter(tunFd: java.io.FileDescriptor): (Long) -> Boolean {
        val pollFd = android.system.StructPollfd().apply {
            fd = tunFd
            events = android.system.OsConstants.POLLIN.toShort()
        }
        val pollArr = arrayOf(pollFd)
        return { ms ->
            try {
                pollFd.revents = 0
                android.system.Os.poll(pollArr, ms.coerceIn(1L, 60_000L).toInt()) > 0 &&
                    (pollFd.revents.toInt() and android.system.OsConstants.POLLIN) != 0
            } catch (e: android.system.ErrnoException) {
                false
            } catch (e: Exception) {
                false
            }
        }
    }

    /**
     * Настройки для подъёма туннеля. Читаются из файла-снимка, а не из SharedPreferences: у
     * каждого процесса своя копия настроек в памяти, и сервис мог бы поднимать туннель по
     * устаревшим значениям («поменял в настройках — туннель не заметил»).
     */
    private fun serviceSettings(): dev.warpscout.core.state.ServiceSettings =
        dev.warpscout.app.status.ServiceSettingsStore.read(this)
            ?: dev.warpscout.core.state.ServiceSettings()

    /**
     * Английский ли язык интерфейса для уведомлений и статусов (с 1.10.52): читаем из снимка
     * настроек с кешем на минуту — постNotification зовётся на каждый чих, а файл настроек
     * перечитывать на каждый вызов ради смены языка незачем.
     */
    @Volatile
    private var langCheckedAt = 0L

    @Volatile
    private var langEnglish = false

    private fun notifEnglish(): Boolean {
        val now = System.currentTimeMillis()
        if (now - langCheckedAt > 60_000L) {
            langCheckedAt = now
            langEnglish = Lang.serviceEnglish(
                runCatching { serviceSettings().appLanguage }.getOrDefault("")
            )
        }
        return langEnglish
    }

    /** Перевод строки уведомления/статуса, собранной кодом (с 1.10.52). */
    private fun uiText(text: String): String = Lang.trService(notifEnglish(), text)

    /**
     * Серверы второго выхода по порядку (с 1.10.31). Proton Free — список из настроек: ключ клиента
     * тот же, меняются ключ и адрес сервера (см. ProtonFree). Иначе — один сервер из конфига.
     * Имя пустое — свой сервер из конфига.
     */
    private fun secondCandidates(base: WarpConfig?): List<Pair<String, WarpConfig>> {
        if (base == null) return emptyList()
        val peers = serviceSettings().secondPeers.mapNotNull { ProtonFree.decode(it) }
        val list = peers.mapNotNull { srv ->
            runCatching {
                srv.name to base.copy(
                    endpoint = Endpoint(srv.ip, srv.port),
                    account = base.account.copy(peerPublicB64 = srv.publicKey),
                )
            }.getOrNull()
        }
        if (list.isNotEmpty()) {
            TunnelDebug.stage("второй выход: Proton Free, автопоиск — ${list.size} серверов, первый ${list.first().first}")
        }
        return list.ifEmpty { listOf("" to base) }
    }

    /** Конфиг второго выхода (null — выключен или пустой). */
    private fun secondConfig(): WarpConfig? {
        val settings = serviceSettings()
        if (!settings.secondExitOn) return null
        val text = settings.secondConf
        if (text.isBlank()) return null
        return runCatching { WgConf.toWarpConfig("второй выход", text) }.getOrNull()
    }

    // ------------------------------------------------------------ свои выходы приложений (1.10.52.13)
    //
    // Приложение целиком через свой профиль из «Моих конфигов» (назначение: длинное нажатие на
    // приложение → «Выход…»). На каждый уникальный назначенный профиль — свой туннель (data plane,
    // поток, очередь в диспетчере); сервер у профиля один, перебора, как у Proton Free, нет.
    // Туннель внутри WARP (провайдер видит только WARP); IPv6-адрес у сервера есть — обёртки нет,
    // она собирается IPv4, и тогда подключение напрямую с защищённого сокета. Выход строгий:
    // пока профиль лежит, его приложения ждут, а не сваливаются в WARP (диспетчер придерживает).

    /** Подхватить ответы серверов своих выходов из основного потока (см. TapPacketOut ниже). */
    private val customInnerRef = java.util.concurrent.atomic.AtomicReference<Map<Int, InnerUdpChannel>>(emptyMap())

    /** Один активный свой выход сессии: слот, профиль, разобранный конфиг и очередь диспетчера. */
    private class CustomExit(
        val slot: Int,
        val id: String,
        val name: String,
        val cfgText: String,
        /** WireGuard/AmneziaWG-профиль; null — это TCP-прокси ([proxy]). */
        val cfg: WarpConfig?,
        /** Прокси-профиль vless://trojan:// (этап 2); null — это WG ([cfg]). */
        val proxy: dev.warpscout.core.proxy.ProxyLink.Config?,
        val lane: PacketQueueIn,
    )

    /**
     * Активные свои выходы на эту сессию (читаются один раз при подъёме): слот → профиль.
     * Профиль, который не разобрался, в список не попадает — его приложения идут через основной
     * выход (в журнал — строка про это). Порядок слотов детерминирован (см. CustomExitPlan).
     */
    private fun customExitTargets(settings: ServiceSettings): List<CustomExit> {
        val assigned = AppExit.decodeAllCustom(settings.appExitsCustom)
        if (assigned.isEmpty()) return emptyList()
        val entries = runCatching { CustomExitConfigs.load(this) }.getOrDefault(emptyList())
        if (entries.isEmpty()) {
            TunnelDebug.stage(
                "свои выходы: назначены ${assigned.size} прил., а «Мои конфиги» пусты — приложения идут через основной выход"
            )
            return emptyList()
        }
        val plan = CustomExitPlan.of(
            assigned,
            entries.map { it.id }.toSet(),
        ) { id -> entries.firstOrNull { it.id == id }?.name ?: "свой выход" }
        if (plan.orphaned.isNotEmpty()) {
            TunnelDebug.stage(
                "свои выходы: профили удалены из «Моих конфигов» у ${plan.orphaned.size} прил. — они идут через основной выход"
            )
        }
        if (plan.overflowed.isNotEmpty()) {
            TunnelDebug.stage(
                "свои выходы: активных не больше ${CustomExitSlots.MAX_ACTIVE} — у ${plan.overflowed.size} прил. " +
                    "профиль не влез (назначение сохранено; поднимется, если освободится место): " +
                    plan.overflowed.sorted().joinToString(", ")
            )
        }
        return plan.slotById.entries.sortedBy { it.value }.mapNotNull { (id, slot) ->
            val entry = entries.firstOrNull { it.id == id } ?: return@mapNotNull null
            // REALITY is handled by Xray, not the limited built-in proxy parser.
            if (dev.warpscout.app.XrayLinks.isXrayLink(entry.config)) {
                return@mapNotNull CustomExit(slot, entry.id, entry.name, entry.config, null, null,
                    PacketQueueIn("свой: ${entry.name}").apply { paused = true })
            }
            // Этап 2: прокси-ссылка (vless://trojan://) — свой выход через TCP-рукав, WG не нужен.
            if (ProxyLink.looksLike(entry.config)) {
                when (val r = ProxyLink.parse(entry.config)) {
                    is ProxyLink.Result.Ok -> {
                        TunnelDebug.stage("свой выход «${entry.name}»: TCP-прокси ${r.cfg.describe()}")
                        return@mapNotNull CustomExit(slot, entry.id, entry.name, entry.config, null, r.cfg, PacketQueueIn("свой: ${entry.name}"))
                    }
                    is ProxyLink.Result.Bad -> {
                        TunnelDebug.error(
                            "свой выход «${entry.name}»: ${r.why} — его приложения идут через основной выход",
                            "проверь ссылку в «Моих конфигах»"
                        )
                        return@mapNotNull null
                    }
                }
            }
            val cfg = runCatching { WgConf.toWarpConfig(entry.name, entry.config) }.getOrNull()
            if (cfg == null) {
                TunnelDebug.error(
                    "свой выход «${entry.name}»: конфиг не разбирается — его приложения идут через основной выход",
                    "проверь конфиг в «Моих конфигах»"
                )
                return@mapNotNull null
            }
            CustomExit(slot, entry.id, entry.name, entry.config, cfg, null, PacketQueueIn("свой: ${entry.name}"))
        }
    }

    /** Один запуск своего выхода: канал, data plane и поток оживления с повторами (см. SecondRetry). */
    private fun runCustomExit(
        exit: CustomExit,
        cfg: WarpConfig,
        tunOut: OutputStream,
        inject: (ByteArray) -> Unit,
        handshake: CountDownLatch,
        alive: () -> Boolean,
    ) {
        val label = exit.name
        val lane = exit.lane
        // Сюда попадаем только с WG-профилем (прокси уходят в runProxyExit).
        val exitCfg = exit.cfg ?: return
        var totalUp = 0L
        var totalDown = 0L
        var attempt = 0
        var round = 0
        while (alive()) {
            val plan = planExit(cfg, exitCfg, exit.cfgText, viaWarp = true, "выход «$label»")
            if (plan == null) {
                // Конфиг не читается — повторять бессмысленно: очередь на паузе до конца сессии,
                // приложения ждут (строгий выход). Строка про это — из planExit.
                lane.paused = true
                return
            }
            val base: UdpChannel? = if (plan.inner && plan.local4 != null && plan.remote4 != null) {
                // Внутри WARP: ждём его рукопожатия, иначе инициации уйдут впустую.
                val waitUntil = System.currentTimeMillis() + 30_000L
                var primaryUp = false
                while (!primaryUp && alive() && System.currentTimeMillis() < waitUntil) {
                    primaryUp = try {
                        handshake.await(500, TimeUnit.MILLISECONDS)
                    } catch (e: InterruptedException) {
                        break
                    }
                }
                if (!primaryUp || !alive()) {
                    if (alive()) TunnelDebug.stage("выход «$label» не запущен: основной туннель не поднялся")
                    return
                }
                InnerUdpChannel(
                    inject = inject,
                    localIp = plan.local4,
                    remoteIp = plan.remote4,
                    remotePort = exitCfg.endpoint.port,
                    maxPacket = cfg.mtu.coerceIn(576, 1420),
                ).also { ch ->
                    synchronized(life) { customInner[exit.slot] = ch }
                    customInnerRef.set(HashMap(customInner))
                }
            } else {
                openSecondSocket(exitCfg, plan.remote)?.let { sock ->
                    runCatching { SocketUdpChannel(sock, exitCfg.endpoint, 0) }.getOrNull()
                }
            }
            if (base == null) {
                // Канал не открылся (сеть?): повтор через растущую паузу.
                attempt++
                round++
                lane.paused = true
                val delay = SecondRetry.delayMs(round)
                TunnelDebug.stage("выход «$label»: канал не открылся — повторю через ${SecondRetry.text(delay)}")
                if (!waitSecondRetry(delay) || !alive()) return
                continue
            }
            val udp: UdpChannel = plan.awg?.let { params ->
                AwgChannel(base, params, plan.localPublic, plan.peerPublic)
            } ?: base
            var self: DataPlane? = null
            val dp = DataPlane(
                udp = udp,
                tunInput = NatPacketIn(lane.view(), plan.nat, plan.mss) { reject ->
                    runCatching { tunOut.write(reject, 0, reject.size) }
                },
                tunOutput = NatPacketOut(tunOut, plan.nat, plan.mss),
                config = exitCfg,
                settings = if (plan.inner) {
                    NetSettings(attempts = 5, timeoutMs = 2000, retryEveryMs = 800, junkPacketsBeforeHandshake = 1)
                } else {
                    NetSettings(attempts = 3, timeoutMs = 1000, retryEveryMs = 500, junkPacketsBeforeHandshake = 1)
                },
                freshStall = true,
                onFatal = { reason ->
                    TunnelDebug.stage("выход «$label»: $reason")
                    runCatching { self?.stop() }
                },
                log = { line ->
                    when {
                        line.contains("туннель поднят") -> {
                            lane.paused = false
                            val rounds = round
                            round = 0
                            if (rounds > 0) {
                                TunnelDebug.ok("выход «$label» снова работает (с $rounds-го повтора) — его приложения идут через него")
                            } else {
                                TunnelDebug.ok("выход «$label» поднят")
                            }
                        }
                        line.contains("не прошёл") || line.contains("невозможен") ->
                            TunnelDebug.error(
                                "выход «$label»: $line",
                                "проверь конфиг и его endpoint; если сервер перестал отвечать сразу после обновления — " +
                                    "перезапусти на нём WireGuard/AmneziaWG"
                            )
                        else -> TunnelDebug.stage("«$label»: $line")
                    }
                }
            )
            self = dp
            val owns = synchronized(life) {
                if (alive()) {
                    customPlanes[exit.slot] = dp
                    true
                } else {
                    false
                }
            }
            if (!owns) {
                runCatching { dp.stop() }
                return
            }
            val startedAt = System.currentTimeMillis()
            runCatching { dp.run() }
            val lived = System.currentTimeMillis() - startedAt
            totalUp += dp.bytesUp
            totalDown += dp.bytesDown
            synchronized(life) {
                if (customPlanes[exit.slot] === dp) customPlanes.remove(exit.slot)
                customInner.remove(exit.slot)?.let { customInnerRef.set(HashMap(customInner)) }
            }
            if (!alive()) break
            attempt++
            // Проработал минуту — сервер живой, сессия просто кончилась: поднимаем снова сразу.
            // Не ответил или умер сразу — пауза по кругу (см. SecondRetry), очередь на паузе.
            if (dp.handshakeOk && !dp.freshDead && lived >= 60_000L) {
                round = 0
                TunnelDebug.stage("выход «$label»: сессия закончилась — поднимаю снова")
                continue
            }
            lane.paused = true
            round++
            val delay = SecondRetry.delayMs(round)
            TunnelDebug.stage(
                if (dp.handshakeOk) "выход «$label»: сервер не пропускает данные — повторю через ${SecondRetry.text(delay)}"
                else "выход «$label»: сервер не ответил — повторю через ${SecondRetry.text(delay)}"
            )
            if (!waitSecondRetry(delay) || !alive()) break
        }
        runCatching { lane.close() }
        if (totalUp > 0 || totalDown > 0) {
            TunnelDebug.stage("выход «$label» остановлен: прошло $totalUp вверх / $totalDown вниз")
        }
    }

    // ---------------------------------------------------------------- свои выходы через TCP-прокси (этап 2)

    /** Активные TCP-рукава сессии: слот → relay (чтобы остановить вместе с туннелем). */
    private val customRelays = HashMap<Int, dev.warpscout.core.tunnel.TcpExitRelay>()

    /**
     * Свой выход через прокси (vless://trojan://, этап 2): пакеты очереди слота терминирует свой
     * конец TCP ([TcpExitRelay]), байты идут через TLS к серверу прокси с заголовком протокола.
     * UDP в таком выходе не ходит (DNS рукав переводит в DNS-по-TCP, остальное честно закрывает).
     * Выход строгий, как WG-свой: пока очередь жива, диспетчер ничего не возвращает в WARP;
     * мёртвый сервер виден по сбросам соединений, а не по молчаливому переезду.
     */
    private fun runXrayExit(
        exit: CustomExit,
        endpoint: dev.warpscout.app.XrayRuntime.Endpoint,
        tunOut: OutputStream,
        alive: () -> Boolean,
    ) = runProxyExit(exit, null, tunOut, endpoint, alive)

    private fun runProxyExit(
        exit: CustomExit,
        px: dev.warpscout.core.proxy.ProxyLink.Config?,
        tunOut: OutputStream,
        endpoint: dev.warpscout.app.XrayRuntime.Endpoint? = null,
        alive: () -> Boolean,
    ) {
        val label = exit.name
        val lane = exit.lane
        val relay = dev.warpscout.core.tunnel.TcpExitRelay(
            tunOut = { packet -> runCatching { tunOut.write(packet, 0, packet.size) } },
            connector = dev.warpscout.core.tunnel.TcpExitRelay.ConnectorFn { dst, port, timeoutMs ->
                if (endpoint != null) {
                    val sock = dev.warpscout.core.proxy.LocalSocks.connect(endpoint.port, endpoint.username,
                        endpoint.password, dst, port, timeoutMs)
                    SocketDuplex(sock, vless = false)
                } else openProxyStream(requireNotNull(px), dst, port, timeoutMs)
            },
            name = "выход «$label»",
            log = { line -> TunnelDebug.stage(line) },
        )
        val owns = synchronized(life) {
            if (alive()) {
                customRelays[exit.slot] = relay
                true
            } else false
        }
        if (!owns) {
            runCatching { relay.stop() }
            return
        }
        lane.paused = false
        TunnelDebug.ok(
            "выход «$label» настроен: ${px?.describe() ?: "Xray"} (доступность сервера не проверена; UDP не ходит — DNS идёт по TCP)"
        )
        try {
            val view = lane.view()
            val buf = ByteArray(64 * 1024)
            while (alive()) {
                val n = try {
                    view.read(buf)
                } catch (e: InterruptedException) {
                    break
                } catch (e: Exception) {
                    break
                }
                if (n <= 0) break
                // Копия: буфер читателя один на все пакеты, а рукав разбирает пакет синхронно,
                // но DNS уходит в свой поток — ему нужна своя копия.
                relay.take(buf.copyOf(n), n)
            }
        } finally {
            synchronized(life) { customRelays.remove(exit.slot) }
            runCatching { relay.stop() }
            val line = relay.summary()
            TunnelDebug.stage(line)
        }
    }

    /**
     * Поток к [dst]:[port] через прокси [px]: защищённый от петли сокет (protect) к серверу,
     * TLS (проверка сертификата, если не allowInsecure), заголовок VLESS/Trojan с адресом
     * назначения — и дальше чистые байты приложения.
     */
    private fun openProxyStream(
        px: dev.warpscout.core.proxy.ProxyLink.Config,
        dst: ByteArray,
        port: Int,
        timeoutMs: Int,
    ): dev.warpscout.core.tunnel.TcpExitRelay.Duplex {
        val raw = protectedTcp()
        raw.soTimeout = timeoutMs
        raw.connect(java.net.InetSocketAddress(px.host, px.port), timeoutMs)
        val sock = if (px.tls) proxyTls(raw, px) else raw
        val header = when (px.proto) {
            dev.warpscout.core.proxy.ProxyLink.Proto.VLESS ->
                dev.warpscout.core.proxy.ProxyProto.vlessRequest(px.secret, dst, port)
            dev.warpscout.core.proxy.ProxyLink.Proto.TROJAN ->
                dev.warpscout.core.proxy.ProxyProto.trojanRequest(px.secret, dst, port)
        }
        val out = sock.getOutputStream()
        out.write(header)
        out.flush()
        // TLS-прозрачные ответы читаем блокирующе, без таймаута: тишину разбирает рукав (idle).
        sock.soTimeout = 0
        return SocketDuplex(sock, vless = px.proto == dev.warpscout.core.proxy.ProxyLink.Proto.VLESS)
    }

    /** TLS поверх подключённого сокета: SNI/проверка имени — по sni из ссылки (или по хосту). */
    private fun proxyTls(raw: java.net.Socket, px: dev.warpscout.core.proxy.ProxyLink.Config): javax.net.ssl.SSLSocket {
        val name = px.sni.ifBlank { px.host }
        val factory = if (px.insecure) {
            trustAllSocketFactory()
        } else {
            javax.net.ssl.SSLSocketFactory.getDefault() as javax.net.ssl.SSLSocketFactory
        }
        val tls = factory.createSocket(raw, name, px.port, true) as javax.net.ssl.SSLSocket
        if (!px.insecure) {
            val params = tls.sslParameters
            params.endpointIdentificationAlgorithm = "HTTPS"
            tls.sslParameters = params
        }
        tls.startHandshake()
        return tls
    }

    /** «allowInsecure=1»: сервер с самоподписанным сертификатом — проверку выключаем явно. */
    private fun trustAllSocketFactory(): javax.net.ssl.SSLSocketFactory {
        val trustAll = object : javax.net.ssl.X509TrustManager {
            override fun checkClientTrusted(chain: Array<java.security.cert.X509Certificate>, authType: String) {}
            override fun checkServerTrusted(chain: Array<java.security.cert.X509Certificate>, authType: String) {}
            override fun getAcceptedIssuers(): Array<java.security.cert.X509Certificate> = arrayOf()
        }
        val ctx = javax.net.ssl.SSLContext.getInstance("TLS")
        ctx.init(null, arrayOf<javax.net.ssl.TrustManager>(trustAll), java.security.SecureRandom())
        return ctx.socketFactory
    }

    /** Поток рукава поверх сокета прокси: у VLESS с первого чтения снимается заголовок ответа. */
    private class SocketDuplex(
        private val sock: java.net.Socket,
        private val vless: Boolean,
    ) : dev.warpscout.core.tunnel.TcpExitRelay.Duplex {
        private var headerDone = !vless

        override fun readTimeout(ms: Int) {
            // Таймаут одного чтения — им пользуется DNS-по-TCP: молчащий сервер не должен
            // держать поток вечно (в журнале — рост числа потоков при неподдающемся выходе).
            runCatching { sock.soTimeout = ms.coerceAtLeast(0) }
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (!headerDone) {
                val ok = dev.warpscout.core.proxy.ProxyProto.skipVlessResponse { buf ->
                    var got = 0
                    while (got < buf.size) {
                        val n = sock.getInputStream().read(buf, got, buf.size - got)
                        if (n < 0) return@skipVlessResponse false
                        got += n
                    }
                    true
                }
                if (!ok) return -1
                headerDone = true
            }
            return sock.getInputStream().read(b, off, len)
        }

        override fun write(b: ByteArray, off: Int, len: Int) {
            sock.getOutputStream().write(b, off, len)
            sock.getOutputStream().flush()
        }

        override fun close() = runCatching { sock.close() }.let { }
    }

    private class SecondPlan(
        val inner: Boolean,
        val remote: java.net.InetAddress?,
        val local4: ByteArray?,
        val remote4: ByteArray?,
        val nat: ExitNat,
        val awg: AwgChannel.Params?,
        val localPublic: ByteArray,
        val peerPublic: ByteArray,
        val mss: Int,
    )

    private fun planSecondExit(cfg: WarpConfig, second: WarpConfig): SecondPlan? {
        val settings = serviceSettings()
        return planExit(cfg, second, settings.secondConf, settings.secondViaWarp, "второй выход")
    }

    /**
     * Как поднимать выход поверх основного туннеля (второй выход с 1.10.31; свои выходы приложений
     * с 1.10.52.13 — для них [confText] и [label] свои, из профиля из «Моих конфигов»).
     *
     * [inner] — внутри основного туннеля (WARP): провайдер видит только WARP. [nat] — подмена
     * адреса отправителя на адрес из конфига выхода (без неё обычный сервер WireGuard молча
     * отбрасывал наши пакеты: у них был адрес WARP). [awg] — параметры AmneziaWG, если сервер их ждёт.
     * [mss] — предел сегмента TCP для туннеля в туннеле (0 — не урезать).
     */
    private fun planExit(cfg: WarpConfig, exit: WarpConfig, confText: String, viaWarp: Boolean, label: String): SecondPlan? {
        val localPublic = runCatching { Crypto.publicOf(Crypto.unBase64(exit.account.privateB64)) }.getOrNull()
        val peerPublic = runCatching { Crypto.unBase64(exit.account.peerPublicB64) }.getOrNull()
        if (localPublic == null || peerPublic == null || localPublic.size != 32 || peerPublic.size != 32) {
            TunnelDebug.error("$label: ключи конфига не читаются", "трафик идёт через WARP")
            return null
        }
        val remote = resolveOutside(exit.endpoint.host)
        if (remote == null) {
            TunnelDebug.error(
                "$label: адрес сервера ${exit.endpoint.host} не найден",
                "трафик идёт через WARP; проверь Endpoint в конфиге"
            )
            return null
        }
        val tun6 = cfg.account.ipv6?.takeIf { cfg.enableIpv6Address && it.isNotBlank() }
        val nat = ExitNat.of(cfg.account.ipv4, tun6, confText)
        val awg = AwgChannel.paramsOf(confText)
        val local4 = PacketMath.addrOf(cfg.account.ipv4)
        val remote4 = remote.address.takeIf { it.size == 4 }
        // Внутри WARP — только к IPv4-адресу сервера (пакеты-обёртки собираются IPv4).
        val inner = viaWarp && local4 != null && remote4 != null
        if (viaWarp && !inner) {
            TunnelDebug.stage("$label: у сервера нет IPv4-адреса — подключаюсь напрямую, не через WARP")
        }
        // Обёртка внутри WARP: 20 (IPv4) + 8 (UDP) + 32 (WireGuard) + добавка S4; и ещё 60 на
        // заголовки IPv6 + TCP — так сегмент влезает в MTU основного туннеля без дробления.
        val mss = if (inner) (cfg.mtu.coerceIn(576, 1420) - 28 - 32 - (awg?.s4 ?: 0) - 60).coerceAtLeast(536) else 0
        TunnelDebug.stage(
            "$label: " + (if (inner) "через WARP" else "напрямую") +
                " к ${remote.hostAddress}:${exit.endpoint.port}" +
                (if (nat.v4) ", адрес отправителя — из конфига" else ", адреса IPv4 в конфиге нет") +
                (if (tun6 != null && !nat.v6) ", IPv6 у сервера нет — сайты пойдут по IPv4" else "") +
                (awg?.let { ", ${it.describe()}" } ?: "")
        )
        return SecondPlan(inner, remote, local4, remote4, nat, awg, localPublic, peerPublic, mss)
    }

    /**
     * Адрес сервера второго выхода по имени — через настоящую сеть, мимо своего же туннеля: пока
     * туннель поднимается, запрос имени через него ушёл бы в никуда.
     */
    private fun resolveOutside(host: String): java.net.InetAddress? {
        PacketMath.addrOf(host)?.let { bytes -> return runCatching { java.net.InetAddress.getByAddress(bytes) }.getOrNull() }
        val cm = getSystemService(android.net.ConnectivityManager::class.java)
        val networks = runCatching {
            cm?.allNetworks.orEmpty().filter { n ->
                val caps = cm?.getNetworkCapabilities(n) ?: return@filter false
                caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                    !caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN)
            }
        }.getOrDefault(emptyList())
        val ordered = listOfNotNull(underlyingNetwork()) + networks
        for (n in ordered.distinct()) {
            val all = runCatching { n.getAllByName(host).toList() }.getOrNull().orEmpty()
            (all.firstOrNull { it.address.size == 4 } ?: all.firstOrNull())?.let { return it }
        }
        return runCatching { java.net.InetAddress.getAllByName(host).toList() }.getOrNull().orEmpty()
            .let { all -> all.firstOrNull { it.address.size == 4 } ?: all.firstOrNull() }
    }

    /**
     * TCP-сокет, выведенный из туннеля. Дескриптор создаётся настройкой **до** protect(): у голого
     * `Socket()` нативного дескриптора ещё нет (fd = −1), и `VpnService.protect()` с таким fd
     * возвращает false. Ровно на этом ломался резерв MASQUE — журнал 06.12, 15:32 и 15:58:
     * `MASQUE endpoint 162.159.198.2:443 failed: VpnService.protect(Socket) failed` на всех восьми
     * адресах, по 20 мс на каждый, без единого TCP-соединения (beta4-10.12).
     */
    private fun protectedTcp(): Socket {
        val socket = Socket()
        // Настройка создаёт дескриптор сокета: без него protect() защищать нечего (см. buildDpiRelay).
        socket.tcpNoDelay = true
        if (!runCatching { protect(socket) }.getOrDefault(false)) {
            runCatching { socket.close() }
            throw java.io.IOException("protect() отказал")
        }
        return socket
    }

    // Проба TLS до адреса MASQUE, рукопожатие для неё и доверяющий всему проверяющий
    // сертификаты — часть выключенного резерва (beta4-10.44). Оставлены закомментированными:
    // если Cloudflare вернёт рабочий CONNECT-IP, пробу надо будет вернуть вместе с ним.
//    /**
//     * Проба TLS до адреса MASQUE (beta4-10.14). Сертификат в пробе не проверяется — важен сам факт
//     * ответа Cloudflare на ClientHello с конкретным SNI: так видно, режет ли сеть рукопожатие по SNI
//     * (`consumer-masque.cloudflareclient.com`) или дело в нашем клиенте.
//     */
//    private fun diagnosticsTlsProbe(host: String) {
//        val snis = listOf("consumer-masque.cloudflareclient.com", "cloudflare.com")
//        for (sni in snis) {
//            val started = android.os.SystemClock.elapsedRealtime()
//            val result = runCatching { tlsHandshakeProbe(host, sni) }
//            val ms = android.os.SystemClock.elapsedRealtime() - started
//            val text = result.fold(
//                onSuccess = { proto -> "OK, $proto" },
//                onFailure = { e ->
//                    val tail = e.message?.let { ": " + it.take(60) }.orEmpty()
//                    "нет рукопожатия — ${e.javaClass.simpleName}$tail"
//                }
//            )
//            TunnelDebug.stage("MASQUE-проверка TLS $host:443 · SNI $sni — $text ($ms мс)")
//        }
//    }
//
//    private fun tlsHandshakeProbe(host: String, sni: String): String {
//        val raw = protectedTcp()
//        try {
//            raw.connect(InetSocketAddress(host, 443), 5_000)
//            // Рукопожатие тоже ограничено: иначе молчащая сеть держит пробу бесконечно.
//            raw.soTimeout = 5_000
//            val ctx = javax.net.ssl.SSLContext.getInstance("TLS")
//            ctx.init(null, arrayOf(trustAllForProbe), java.security.SecureRandom())
//            val ssl = ctx.socketFactory.createSocket(raw, sni, 443, true) as javax.net.ssl.SSLSocket
//            ssl.sslParameters = ssl.sslParameters.apply {
//                serverNames = listOf(javax.net.ssl.SNIHostName(sni))
//                applicationProtocols = arrayOf("h2", "http/1.1")
//            }
//            ssl.startHandshake()
//            val proto = ssl.session.protocol
//            runCatching { ssl.close() }
//            return proto
//        } finally {
//            runCatching { raw.close() }
//        }
//    }
//
//    /** Доверяет любому сертификату: используется только диагностической пробой выше. */
//    private val trustAllForProbe = object : javax.net.ssl.X509TrustManager {
//        override fun checkClientTrusted(chain: Array<out java.security.cert.X509Certificate>, authType: String) = Unit
//        override fun checkServerTrusted(chain: Array<out java.security.cert.X509Certificate>, authType: String) = Unit
//        override fun getAcceptedIssuers(): Array<java.security.cert.X509Certificate> = emptyArray()
//    }
//
    /** Отдельный защищённый сокет для второго выхода: свой protect() обязателен, иначе петля. */
    private fun openSecondSocket(cfg: WarpConfig, remote: java.net.InetAddress?): DatagramSocket? {
        val socket = runCatching {
            DatagramSocket(null).apply { reuseAddress = true; soTimeout = 1500 }
        }.getOrNull() ?: return null
        if (!runCatching { protect(socket) }.getOrDefault(false)) {
            runCatching { socket.close() }
            TunnelDebug.error("второй выход: protect() отказал", "второй туннель не поднят, трафик идёт через WARP")
            return null
        }
        val connected = runCatching {
            socket.connect(
                if (remote != null) InetSocketAddress(remote, cfg.endpoint.port)
                else InetSocketAddress(cfg.endpoint.host, cfg.endpoint.port)
            )
        }.isSuccess
        if (!connected) {
            runCatching { socket.close() }
            TunnelDebug.error("второй выход: connect() не удался", "проверь endpoint второго конфига")
            return null
        }
        return socket
    }

    private fun isFullTunnel(cfg: WarpConfig): Boolean =
        SplitRoutes.prefixesOf(cfg.allowedIps).any { it == "0.0.0.0/0" || it == "::/0" }

    private fun planeBytesUp(): Long = plane?.bytesUp ?: 0L

    /** Единственная точка «мы сдались»: статус + журнал + аккуратная остановка. */
    private fun fail(reason: String, startId: Int, myEpoch: Int = -1) {
        // Попытку могли уже заменить следующей (перебор точек, повторное нажатие, смена сети).
        // Тогда её отказ — не новость о текущем туннеле: без этой проверки старая попытка
        // объявляла «сдался» и снимала сервис, пока новый подъём ещё шёл. Именно так выглядело
        // «ни одна точка не поднялась», хотя следующая поднималась через секунду.
        if (myEpoch >= 0 && myEpoch != epoch.get()) {
            TunnelDebug.stage("устаревшая попытка: $reason — текущую не трогаю")
            return
        }
        // Закрытому экземпляру сдаваться не от чего: общее состояние уже принадлежит другому.
        if (destroyed) return
        // Старт без перебора в интерфейсе (плитка, автоподъём): мёртвую точку меняет сам сервис
        // (см. superviseStart) — снять себя здесь значило оставить туннель лежать до нажатия.
        if (autoRebind || (selfDrivenStart && isSilentPoint(reason))) {
            // После смены сети сервис не снимаем: сеть может появиться снова, а пользователь —
            // не нажать «Подключить». Просто честно говорим, что не вышло.
            starting = false
            TunnelState.busy = false
            TunnelState.up = false
            TunnelState.phase = dev.warpscout.core.state.TunnelStatus.PHASE_FAILED
            TunnelState.status = reason
            TunnelState.error = reason
            TunnelDebug.error(reason)
            postNotification(reason)
            return
        }
        starting = false
        TunnelState.busy = false
        TunnelState.phase = dev.warpscout.core.state.TunnelStatus.PHASE_FAILED
        TunnelState.status = reason
        TunnelState.error = reason
        TunnelState.gaveUp = true
        TunnelDebug.error(reason)
        runCatching { TunnelStatusPublisher.flush() }
        runCatching {
            TunnelDebug.writeToFile(File(filesDir, "tunnel-debug.log"))
        }
        // Попытка кончилась — освобождаем её сами, не дожидаясь onDestroy: если следом уже пришло
        // новое «Подключить», onDestroy не будет вовсе, и мёртвый plane упёр бы новый старт в
        // «уже поднимается». Новая эпоха гасит сторожа этой попытки.
        wanted = false
        TunnelState.wanted = false
        epoch.incrementAndGet()
        closeAll()
        stopSelfSafely(startId)
    }

    /**
     * Остановиться, только если после команды [startId] ничего не пришло. stopSelf() без номера
     * отменял и «Подключить», пришедшее следом, — см. обработку ACTION_STOP.
     */
    private fun stopSelfSafely(startId: Int = -1) {
        runCatching { if (startId > 0) stopSelf(startId) else stopSelf() }
    }

    private fun builderFor(cfg: WarpConfig): Builder {
        val builder = Builder()
            .setSession("WilyScout")
            .setMtu(cfg.mtu.coerceIn(576, 1420))
            // setBlocking — это НЕ «запретить трафик мимо маршрутов» (так ошибочно было написано
            // здесь раньше), а режим дескриптора tun: блокирующее чтение или нет. Дескриптор
            // всегда неблокирующий, а ждать пакетов помогает poll() (см. waitTunReadable): поток
            // спит до пакета и гарантированно выходит при остановке. Раньше пустое чтение в
            // раздельном режиме значило «поспать 20 мс и снова» — 50 пробуждений в секунду.
            .setBlocking(false)
        runCatching { builder.setMetered(false) }   // иначе часть телефонов режет фоновый трафик в туннеле
        runCatching { builder.addAddress(cfg.account.ipv4.substringBefore('/'), 32) }
        val primaryProton = serviceSettings().primaryProton
        // В Proton-primary нужен IPv6 default route даже если в WARP-конфиге IPv6 выключен:
        // ULA остаётся только локальным адресом tun, а маршрутизируемые пакеты идут в Proton NAT.
        val v6 = cfg.account.ipv6?.takeIf { cfg.enableIpv6Address && it.isNotBlank() }
            ?: "fd00:5753:636f:7574::1/128".takeIf { primaryProton }
        if (v6 != null) runCatching { builder.addAddress(v6.substringBefore('/'), 128) }
        cfg.dns.forEach { if (it.isNotBlank()) runCatching { builder.addDnsServer(it.trim()) } }
        // Основной Proton — полный захват tun; обычный WARP — маршруты из настроек и DNS/GitHub.
        val routeText = if (primaryProton) "0.0.0.0/0, ::/0" else tunRouteText(cfg, log = true, v6 = v6 != null)
        val rawRoutes = routeText.split(',').map { it.trim() }.filter { it.contains('/') }
        val hasDefault = rawRoutes.any { it == "0.0.0.0/0" || it == "::/0" || it == "0:0:0:0:0:0:0:0/0" }
        // Исключаем локальные и hotspot-подсети (RFC 1918, link-local, loopback, ULA) из default-маршрута,
        // сохраняя DNS туннеля: иначе ответы LAN-прокси (SYN-ACK на swlan0/ap0/wlan0) заворачиваются
        // обратно в tun0, так как процесс WilyScout включён в VPN. Для строгого режима LAN-прокси
        // запоминаем итоговую таблицу маршрутов.
        val routes = if (hasDefault) {
            TunnelDebug.stage("маршруты: локальные/hotspot подсети исключены из tun (сохранены DNS туннеля)")
            SplitRoutes.excludeLan(rawRoutes, keepHosts = cfg.dns, allowV6 = v6 != null)
        } else {
            rawRoutes
        }
        lanRoutesCache = runCatching { dev.warpscout.core.tunnel.ExitRouter.of(routes) }.getOrNull()
        routes.forEach { cidr ->
            // IPv6-маршрут без IPv6-адреса на интерфейсе — чёрная дыра (пакеты уходят в tun и
            // пропадают). Проверено на живом запросе: с таким маршрутом Telegram и браузер
            // «открывались наполовину». Поэтому v6-маршруты добавляем только с адресом.
            if (cidr.contains(':') && v6 == null) return@forEach
            val parts = cidr.split('/')
            val bits = parts[1].trim().toIntOrNull() ?: return@forEach
            runCatching { builder.addRoute(parts[0].trim(), bits) }
        }
        applyAppSplit(builder)
        return builder
    }

    /**
     * Разделение по приложениям. Amnezia делает то же самое: в режиме «только выбранные»
     * в туннель попадают лишь отмеченные пакеты, в режиме «всё, кроме выбранных» — наоборот.
     *
     * Пустой список не должен означать «ничего не туннелировать»: если пользователь выбрал
     * «только выбранные», но ничего не отметил, честнее пустить всё и сказать об этом в журнале,
     * чем оставить телефон без интернета и без объяснений.
     */
    private fun applyAppSplit(builder: Builder) {
        val settings = serviceSettings()
        // Основной Proton меняет маршрут (весь трафик — напрямую в Proton), но не состав захвата:
        // «кроме выбранных» / «только выбранные» действуют и при нём. Раньше здесь был ранний
        // return — исключения молча отключались, и исключённые приложения попадали в туннель.
        if (settings.primaryProton) {
            TunnelDebug.stage("приложения: основной Proton — маршрут всего телефона; разбивка по приложениям применяется как обычно")
        }
        val selected = settings.appsSelected.filter { it != packageName }
        when (settings.appsMode) {
            dev.warpscout.core.state.ServiceSettings.APPS_ONLY -> {
                if (selected.isEmpty()) {
                    TunnelDebug.stage("приложения: режим «только выбранные», но список пуст — идут все")
                } else {
                    // Спутники выбранных (с 1.10.37, см. AppServices.companionsFor): Gemini на Android —
                    // оболочка, запросы к Google и проверку страны делает приложение Google. Без него
                    // в туннеле Gemini писал «Эта страна не поддерживается» (23.11): запросы шли мимо
                    // туннеля, с российского адреса оператора. Нет на телефоне — так и говорим.
                    val joined = runCatching { AppServices.companionsFor(selected + operaAppsNow(settings)) }.getOrDefault(emptyList())
                    val plan = dev.warpscout.core.state.AppSplit.plan(
                        settings.appsMode,
                        selected,
                        packageName,
                        // Приложения, назначенные на Opera, тоже идут через туннель (рукав Opera внутри него).
                        appExitRules().keys + operaAppsNow(settings),
                        joined.map { it.companion.pkg },
                    )
                    val failed = HashSet<String>()
                    plan.allowed.forEach { pkg ->
                        runCatching { builder.addAllowedApplication(pkg) }.onFailure {
                            failed.add(pkg)
                            TunnelDebug.stage("приложения: не удалось добавить $pkg в VPN — приложение недоступно в этом профиле или системе")
                        }
                    }
                    // Приложения со своим выходом (с 1.10.39) идут через туннель, даже если галочку с
                    // них сняли в другом режиме: выбранный выход значит «через туннель».
                    val selSet = selected.toSet()
                    val companionPkgs = joined.map { it.companion.pkg }.toSet()
                    val addedExit = plan.allowed.filter {
                        it !in selSet && it !in companionPkgs && it != packageName && it !in failed
                    }
                    if (addedExit.isNotEmpty()) {
                        TunnelDebug.stage("приложения: со своим выходом — ещё ${addedExit.size} (${addedExit.joinToString(", ")})")
                    }
                    val added = joined.filter { it.companion.pkg !in failed }
                    val absent = joined.filter { it.companion.pkg in failed }
                    // Сам WarpScout — тоже в туннель: иначе проверка связи и замер скорости шли
                    // мимо него и показывали скорость обычного интернета, а не туннеля, через
                    // который идут выбранные приложения (список plan.allowed включает его).
                    TunnelDebug.stage(
                        "приложения: только выбранные (${selected.size}) и сам WilyScout — для проверок" +
                            added.joinToString("") { "; с ними приложение ${it.companion.title} — внутри него работает ${it.service}" }
                    )
                    absent.forEach {
                        TunnelDebug.stage(
                            "приложения: ${it.service} работает внутри приложения ${it.companion.title}, а его нет на " +
                                "телефоне (или оно выключено) — ${it.service} может не открыться"
                        )
                    }
                }
            }

            dev.warpscout.core.state.ServiceSettings.APPS_EXCEPT -> {
                // Приложение со своим выходом (с 1.10.39) из туннеля не исключаем — план считает это.
                val plan = dev.warpscout.core.state.AppSplit.plan(
                    settings.appsMode, selected, packageName,
                    // Как и со своими выходами: приложения Opera из туннеля не исключаем — рукав внутри него.
                    appExitRules().keys + operaAppsNow(settings),
                )
                if (plan.disallowed.isEmpty()) {
                    TunnelDebug.stage("приложения: все через туннель (исключений нет)")
                } else {
                    // Отказ addDisallowedApplication раньше глотался молча: приложение оставалось
                    // в туннеле, хотя человек видел его «исключённым». Теперь отказ виден в журнале.
                    var failedCount = 0
                    plan.disallowed.forEach { pkg ->
                        runCatching { builder.addDisallowedApplication(pkg) }.onFailure {
                            failedCount++
                            TunnelDebug.stage("приложения: не удалось исключить $pkg из VPN — приложение недоступно в этом профиле; оно осталось в туннеле")
                        }
                    }
                    TunnelDebug.stage(
                        "приложения: все, кроме выбранных (${plan.disallowed.size})" +
                            if (failedCount > 0) " — не исключено: $failedCount (см. строки выше)" else ""
                    )
                }
            }

            else -> TunnelDebug.stage("приложения: все через туннель")
        }
    }

    private fun postNotification(text: String) {
        // Закрытый экземпляр уведомлений не публикует: иначе в шторке оставалось «туннель поднят»
        // от сервиса, которого уже нет.
        if (destroyed) return
        // Текст собран кодом на русском — в шторку уходит на языке интерфейса (с 1.10.52).
        val shown = uiText(text)
        // startForeground обязаны быть вызваны в течение ~5 с после startForegroundService, а теперь
        // весь путь у нас на worker-потоке — поэтому просто кидаем задачу на главный (он свободен).
        if (Thread.currentThread() !== mainLooperThread) {
            android.os.Handler(android.os.Looper.getMainLooper()).post { postNotificationNow(shown) }
            return
        }
        postNotificationNow(shown)
    }

    private val mainLooperThread: Thread get() = android.os.Looper.getMainLooper().thread

    private fun postNotificationNow(text: String) {
        if (destroyed) return
        createChannel()
        val open = android.app.PendingIntent.getActivity(
            this, 0,
            Intent(this, dev.warpscout.app.MainActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            android.app.PendingIntent.FLAG_UPDATE_CURRENT or android.app.PendingIntent.FLAG_IMMUTABLE
        )
        val stopPi = android.app.PendingIntent.getService(
            this, 1,
            Intent(this, WarpVpnService::class.java).apply {
                action = ACTION_STOP
                putExtra(EXTRA_BY_USER, true)
            },
            android.app.PendingIntent.FLAG_UPDATE_CURRENT or android.app.PendingIntent.FLAG_IMMUTABLE
        )
        val showStatusIcon = dev.warpscout.app.status.ServiceSettingsStore.read(this)?.showStatusIcon == true
        val notificationChannel = if (showStatusIcon) STATUS_ICON_CHANNEL else CHANNEL
        val n = NotificationCompat.Builder(this, notificationChannel)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(text)
            // По выбору пользователя: пустая иконка сохраняет прежнее поведение, иначе показываем
            // монохромный значок WilyScout рядом с часами (системный VPN-маркер Android остаётся).
            .setSmallIcon(if (showStatusIcon) R.drawable.ic_stat_wilyscout else R.drawable.ic_stat_blank)
            .setOngoing(true)
            .setSilent(true)
            .setShowWhen(false)
            .setPriority(if (showStatusIcon) NotificationCompat.PRIORITY_LOW else NotificationCompat.PRIORITY_MIN)
            .setVisibility(NotificationCompat.VISIBILITY_SECRET)
            .setContentIntent(open)
            .addAction(0, getString(R.string.notif_stop), stopPi)
            .build()
        // Тип сервиса — specialUse (см. манифест): «vpn» приложению недоступен. На 34+
        // тип передаём явно, иначе летит MissingForegroundServiceTypeException.
        val started = if (Build.VERSION.SDK_INT >= 34) {
            runCatching { startForeground(NOTIF_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE) }
                .recoverCatching { startForeground(NOTIF_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC) }
                .recoverCatching { startForeground(NOTIF_ID, n) }
        } else {
            runCatching { startForeground(NOTIF_ID, n) }
        }
        if (started.isFailure) {
            // Причина должна остаться в файле: система убьёт процесс через 5 секунд, и без этой
            // записи в журнале не будет ничего (именно так и выглядело «вылет без логов»).
            val why = started.exceptionOrNull()?.let { "${it.javaClass.simpleName}: ${it.message}" } ?: "неизвестно"
            TunnelState.status = "startForeground отказал: $why"
            dev.warpscout.app.CrashLog.note(this, "startForeground отказал: $why")
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            runCatching { notifyManager().notify(NOTIF_ID, n) }
        }
        refreshTile()
    }

    /** Плитка быстрых настроек показывает не своё «я», а реальное состояние сервиса. */
    private fun refreshTile() = runCatching {
        android.service.quicksettings.TileService.requestListeningState(
            this, android.content.ComponentName(this, TunnelTileService::class.java)
        )
    }

    private fun createChannel() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val mgr = notifyManager()
        // Важность канала нельзя понизить после создания — поэтому новый id и удаление старого.
        // IMPORTANCE_MIN: уведомление сворачивается в самый низ шторки и молчит.
        mgr.createNotificationChannel(
            NotificationChannel(CHANNEL, getString(R.string.notif_channel), NotificationManager.IMPORTANCE_MIN).apply {
                setShowBadge(false)
                enableVibration(false)
                setSound(null, null)
                lockscreenVisibility = Notification.VISIBILITY_SECRET
            }
        )
        // IMPORTANCE_MIN не показывает уведомление в строке состояния. Отдельный тихий LOW-канал
        // включается только по выбору человека; обычный канал и его прежнее поведение не меняем.
        mgr.createNotificationChannel(
            NotificationChannel(STATUS_ICON_CHANNEL, getString(R.string.notif_channel_icon), NotificationManager.IMPORTANCE_LOW).apply {
                setShowBadge(false)
                enableVibration(false)
                setSound(null, null)
                lockscreenVisibility = Notification.VISIBILITY_SECRET
            }
        )
        runCatching { mgr.deleteNotificationChannel(LEGACY_CHANNEL) }
    }

    private fun notifyManager(): NotificationManager =
        getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager

    private fun handleLanProxyReload(startId: Int) {
        val running = !destroyed && plane != null && worker?.isAlive == true && TunnelState.up
        if (!running) {
            Thread({ stopLanProxy() }, "warpscout-lan-stop").apply { isDaemon = true; start() }
            idleStop(startId)
            return
        }
        syncLanProxyAsync("из настроек")
    }

    private fun handleLanProxyReset(startId: Int) {
        val srv = lanProxyServer
        if (srv != null && srv.isRunning) {
            Thread({ srv.resetStats() }, "warpscout-lan-reset").apply { isDaemon = true; start() }
            return
        }
        val running = !destroyed && plane != null && worker?.isAlive == true && TunnelState.up
        if (!running) {
            Thread({ dev.warpscout.app.status.LanProxyStatusStore.clear(this) }, "warpscout-lan-clear").apply {
                isDaemon = true
                start()
            }
            idleStop(startId)
        }
    }

    private fun syncLanProxyAsync(reason: String) {
        Thread({ syncLanProxy(reason) }, "warpscout-lan-sync").apply { isDaemon = true; start() }
    }

    private fun syncLanProxy(reason: String) {
        val settings = serviceSettings()
        val tunnelUp = !destroyed && plane != null && worker?.isAlive == true && TunnelState.up
        if (!tunnelUp || !settings.lanProxyEnabled) {
            stopLanProxy()
            return
        }
        val cfg = settings.toLanProxyConfig()
        if (!cfg.hasAnyListener) {
            stopLanProxy()
            dev.warpscout.app.status.LanProxyStatusStore.write(
                this,
                dev.warpscout.core.lan.LanProxyStatus(
                    running = false,
                    error = "Не задан ни один порт",
                    updatedAtMs = System.currentTimeMillis(),
                ),
            )
            return
        }
        val router = runCatching {
            dev.warpscout.core.lan.LanDomainRouter.fromConfig(
                store = dev.warpscout.core.lists.FileListStore(java.io.File(filesDir, "allowlists")),
                blockIds = settings.lanBlockIds,
                directIds = settings.lanDirectIds,
                secondIds = settings.lanSecondIds,
                tunnelSites = settings.lanTunnelSites,
                secondSites = settings.lanSecondDomains,
            )
        }.getOrElse { dev.warpscout.core.lan.LanDomainRouter() }

        synchronized(lanProxyLock) {
            val stillUp = !destroyed && plane != null && worker?.isAlive == true && TunnelState.up
            if (!stillUp) {
                stopLanProxyLocked()
                return
            }
            val cur = lanProxyServer
            if (cur != null && cur.isRunning &&
                cur.boundSocksPort == cfg.socksPort &&
                cur.boundHttpPort == cfg.httpPort
            ) {
                cur.updateConfig(cfg, router)
                TunnelDebug.stage("LAN-прокси: настройки обновлены на лету ($reason)")
                return
            }
            stopLanProxyLocked()
            val srv = dev.warpscout.core.lan.LanProxyServer(
                initialConfig = cfg,
                initialRouter = router,
                dialer = { host, port, decision, activeCfg, timeoutMs, isAlive ->
                    dialLanUpstream(host, port, decision, activeCfg, timeoutMs, isAlive)
                },
                env = {
                    val d = dispatcher
                    val s = serviceSettings()
                    dev.warpscout.core.lan.LanProxyServer.EnvSnapshot(
                        fullTunnel = s.primaryProton ||
                            s.routes.split(',').any { it.trim() == "0.0.0.0/0" },
                        operaReady = false,
                        secondReady = d?.multiLane == true && TunnelState.second == TunnelStatus.SECOND_UP,
                    )
                },
                onStatus = { st -> dev.warpscout.app.status.LanProxyStatusStore.write(this, st) },
                log = { msg -> runCatching { TunnelDebug.stage(msg) } },
                protectClient = { s -> runCatching { protect(s) }.getOrDefault(false) },
            )
            if (srv.start()) {
                lanProxyServer = srv
            } else {
                dev.warpscout.app.status.LanProxyStatusStore.write(this, srv.snapshot())
            }
        }
    }

    private fun stopLanProxy() {
        synchronized(lanProxyLock) {
            stopLanProxyLocked()
        }
    }

    private fun stopLanProxyLocked() {
        val cur = lanProxyServer
        lanProxyServer = null
        runCatching { cur?.stop() }
        dev.warpscout.app.status.LanProxyStatusStore.clear(this)
    }

    private fun resolveLanHost(host: String): java.net.InetAddress {
        val clean = host.trim().removePrefix("[").removeSuffix("]")
        if (dev.warpscout.core.lan.LanDomainRouter.parseIpLiteral(clean) != null) {
            return java.net.InetAddress.getByName(clean)
        }
        val all = java.net.InetAddress.getAllByName(clean)
        return all.firstOrNull { it is java.net.Inet4Address } ?: all.first()
    }

    private fun dialLanUpstream(
        host: String,
        port: Int,
        decision: dev.warpscout.core.lan.LanDomainRouter.Decision,
        cfg: dev.warpscout.core.lan.LanProxyConfig,
        timeoutMs: Int,
        isAlive: () -> Boolean,
    ): dev.warpscout.core.lan.LanProxyServer.Upstream {
        val s = serviceSettings()
        return when (decision) {
            dev.warpscout.core.lan.LanDomainRouter.Decision.DIRECT -> {
                val addr = resolveLanHost(host)
                val sock = protectedTcp()
                try {
                    sock.connect(java.net.InetSocketAddress(addr, port), timeoutMs)
                    dev.warpscout.core.lan.LanProxyServer.wrapSocket(sock)
                } catch (t: Throwable) {
                    runCatching { sock.close() }
                    throw t
                }
            }
            dev.warpscout.core.lan.LanDomainRouter.Decision.OPERA -> {
                // Opera VPN в этой бета-сборке не подключается: выход «Opera» в LAN-прокси недоступен.
                throw java.io.IOException("Opera VPN не поддерживается в этой сборке")
            }
            dev.warpscout.core.lan.LanDomainRouter.Decision.WARP,
            dev.warpscout.core.lan.LanDomainRouter.Decision.SECOND -> {
                val lane = if (decision == dev.warpscout.core.lan.LanDomainRouter.Decision.SECOND) 1 else 0
                val d = dispatcher
                if (lane == 1 && (d?.multiLane != true || TunnelState.second != TunnelStatus.SECOND_UP)) {
                    throw java.io.IOException("Второй выход не поднят")
                }
                val addr = resolveLanHost(host)
                if (cfg.strictTunnel && !s.primaryProton && lanRoutesCache?.route(addr.address) != 1) {
                    throw java.io.IOException("Адрес вне маршрутов tun (строгий режим)")
                }
                val sock = java.net.Socket()
                sock.tcpNoDelay = true
                var lp = -1
                try {
                    sock.bind(java.net.InetSocketAddress(0))
                    lp = sock.localPort
                    if (d != null) d.pinAddr(lp, addr, port, lane)
                    sock.connect(java.net.InetSocketAddress(addr, port), timeoutMs)
                    dev.warpscout.core.lan.LanProxyServer.wrapSocket(sock) {
                        if (d != null && lp > 0) d.unpinAddr(lp, addr, port)
                    }
                } catch (t: Throwable) {
                    if (d != null && lp > 0) runCatching { d.unpinAddr(lp, addr, port) }
                    runCatching { sock.close() }
                    throw t
                }
            }
        }
    }

    private fun shutdown() {
        // Эпоха растёт первой: любой поток подъёма сразу становится недействительным.
        epoch.incrementAndGet()
        TunnelState.busy = false
        // Без раннего выхода «уже остановлен». Раньше второй вызов (onDestroy после «Отключить»
        // или во время переподъёма, когда флаг уже поднят) выходил сразу — и слежение за сетью
        // оставалось зарегистрированным навсегда: закрытый экземпляр продолжал отвечать на каждую
        // смену сети своим туннелем. Всё ниже можно повторять сколько угодно раз.
        stopped.set(true)
        wanted = false
        TunnelState.wanted = false
        cancelWaits()
        starting = false
        autoRebind = false
        netRestartAttempts = 0
        TunnelState.up = false
        TunnelState.phase = dev.warpscout.core.state.TunnelStatus.PHASE_IDLE
        TunnelState.status = "туннель остановлен"
        unwatchNetwork()
        closeAll()
        runCatching { stopLanProxy() }
        runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
        // Процесс может умереть сразу после stopSelf — состояние должно быть записано уже сейчас.
        runCatching { TunnelStatusPublisher.flush() }
    }

    /**
     * Закрыть сокеты, tun и оба data plane — без решения «останавливаемся навсегда».
     *
     * Поля забираем под замком [life] (под ним же startVpn вступает во владение), а закрываем уже
     * вне его: join потоков может занять до полутора секунд, держать замок всё это время незачем.
     *
     * [handover] (с 1.10.50-beta1) — сразу будет новая попытка: tun не закрываем, а откладываем до нового
     * (см. parkTun), чтобы сеть VPN для приложений не пропадала на время переподключения.
     */
    // ------------------------------------------------ отдельный выход Opera VPN (1.10.51.2-opera-draft)

    private fun operaAppsNow(settings: dev.warpscout.core.state.ServiceSettings): List<String> {
        if (settings.primaryProton || !settings.operaEnabled || Build.VERSION.SDK_INT < 29) return emptyList()
        return settings.operaApps.map { it.trim() }.filter { it.isNotEmpty() && it != packageName }.distinct().sorted()
    }

    private fun wakeOpera() {
        synchronized(operaWake) { operaWake.notifyAll() }
    }

    private fun waitOpera(ms: Long, alive: () -> Boolean) {
        val until = System.currentTimeMillis() + ms
        synchronized(operaWake) {
            while (alive() && !Thread.currentThread().isInterrupted) {
                val rem = until - System.currentTimeMillis()
                if (rem <= 0L) break
                try {
                    operaWake.wait(minOf(rem, 5_000L))
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    break
                }
            }
        }
    }

    private class OperaDirectProfile(val id: String, val sniOverride: String?, val trick: DpiTrick)

    private class OperaDirectChoice(
        val session: dev.warpscout.core.opera.OperaSession,
        val probe: dev.warpscout.core.opera.OperaProbeResult,
        val profile: OperaDirectProfile,
        val effectiveRegion: String,
        val viaProxyLabel: String = "",
        val upstreamProxy: dev.warpscout.core.opera.OperaUpstreamProxy? = null,
        val liveProxies: List<dev.warpscout.core.opera.OperaProxy> = emptyList(),
    )

    private class OperaWarpSessionResult(
        val session: dev.warpscout.core.opera.OperaSession,
        val usedLane: Int,
        val usedApiTrick: DpiTrick?,
    )

    private class OperaWarpChoice(
        val session: dev.warpscout.core.opera.OperaSession,
        val probe: dev.warpscout.core.opera.OperaProbeResult,
        val lane: Int,
        val profile: OperaDirectProfile,
        val apiTrick: DpiTrick?,
        val viaLabel: String = "",
    )

    private class OperaTcpProbeResult(
        val rtts: LinkedHashMap<Pair<String, Int>, Int>,
        private val sockets: java.util.concurrent.ConcurrentHashMap<Pair<String, Int>, java.util.concurrent.atomic.AtomicReference<Pair<Socket, Long>?>>,
        private val parentBucket: MutableSet<Socket>?,
        private val closed: java.util.concurrent.atomic.AtomicBoolean = java.util.concurrent.atomic.AtomicBoolean(false),
    ) {
        fun claim(ep: Pair<String, Int>, maxAgeMs: Long = 15_000L): Socket? {
            if (closed.get()) return null
            val entry = sockets.remove(ep)?.getAndSet(null) ?: return null
            val s = entry.first
            parentBucket?.remove(s)
            if (maxAgeMs > 0L && System.currentTimeMillis() - entry.second > maxAgeMs) {
                runCatching { s.close() }
                return null
            }
            return s
        }

        fun closeUnused() {
            closed.set(true)
            val it = sockets.entries.iterator()
            while (it.hasNext()) {
                val entry = it.next().value.getAndSet(null)
                it.remove()
                if (entry != null) {
                    parentBucket?.remove(entry.first)
                    runCatching { entry.first.close() }
                }
            }
        }
    }

    private val operaCheckSockets = java.util.concurrent.ConcurrentHashMap.newKeySet<Socket>()

    private fun recordOpera502(login: String?, ip: String, port: Int) {
        val key = login?.takeIf { it.isNotEmpty() } ?: return
        val m = opera502ByLogin.computeIfAbsent(key) { java.util.concurrent.ConcurrentHashMap() }
        m["$ip:$port"] = System.currentTimeMillis() + 30L * 60L * 1000L
    }

    private fun clearOpera502(login: String?, ip: String, port: Int) {
        val key = login?.takeIf { it.isNotEmpty() } ?: return
        opera502ByLogin[key]?.remove("$ip:$port")
    }

    private fun recentOpera502Set(login: String?): Set<String> {
        val key = login?.takeIf { it.isNotEmpty() } ?: return emptySet()
        val m = opera502ByLogin[key] ?: return emptySet()
        val now = System.currentTimeMillis()
        val out = HashSet<String>()
        val it = m.entries.iterator()
        while (it.hasNext()) {
            val e = it.next()
            if (now < e.value) out.add(e.key) else it.remove()
        }
        return out
    }

    private fun isLowTtlOperaTrick(t: DpiTrick): Boolean =
        t.strategy.defTtl > 0 || t.id.contains("disorder") || t.id.contains("chop") || t.id.contains("fake")

    private fun operaCacheFile(): java.io.File = java.io.File(filesDir, "opera-cache.json")

    private fun operaNetKey(): String = runCatching {
        memoryNetKind().trim().take(48)
    }.getOrDefault("")

    private fun currentDirectApiTrickId(): String? {
        val net = operaNetKey()
        return (if (net.isNotEmpty()) operaDirectApiByNet[net] else null) ?: operaDirectApiTrickId
    }

    private fun currentDirectProxyProfileId(): String? {
        val net = operaNetKey()
        return (if (net.isNotEmpty()) operaDirectProxyByNet[net] else null) ?: operaDirectProxyProfileId
    }

    private fun rememberDirectApiTrick(id: String) {
        val clean = id.trim().take(64)
        if (clean.isEmpty()) return
        val net = operaNetKey()
        val prevGlobal = operaDirectApiTrickId
        val prevNet = if (net.isNotEmpty()) operaDirectApiByNet[net] else null
        operaDirectApiTrickId = clean
        if (net.isNotEmpty()) {
            if (operaDirectApiByNet.size >= 16 && !operaDirectApiByNet.containsKey(net)) {
                operaDirectApiByNet.keys.firstOrNull()?.let { operaDirectApiByNet.remove(it) }
            }
            operaDirectApiByNet[net] = clean
        }
        if (prevGlobal != clean || (net.isNotEmpty() && prevNet != clean)) {
            persistOperaCache()
        }
    }

    private fun rememberDirectProxyProfile(id: String) {
        val clean = id.trim().take(64)
        if (clean.isEmpty()) return
        val net = operaNetKey()
        val prevGlobal = operaDirectProxyProfileId
        val prevNet = if (net.isNotEmpty()) operaDirectProxyByNet[net] else null
        operaDirectProxyProfileId = clean
        if (net.isNotEmpty()) {
            if (operaDirectProxyByNet.size >= 16 && !operaDirectProxyByNet.containsKey(net)) {
                operaDirectProxyByNet.keys.firstOrNull()?.let { operaDirectProxyByNet.remove(it) }
            }
            operaDirectProxyByNet[net] = clean
        }
        if (prevGlobal != clean || (net.isNotEmpty() && prevNet != clean)) {
            persistOperaCache()
        }
    }

    private fun rememberWarpProfile(id: String?) {
        val clean = id?.trim()?.take(64)?.takeIf { it.isNotEmpty() }
        if (operaWarpProfileId != clean) {
            operaWarpProfileId = clean
            persistOperaCache()
        }
    }

    private fun rememberWarpApiTrick(id: String?) {
        val clean = id?.trim()?.take(64)?.takeIf { it.isNotEmpty() }
        if (operaWarpApiTrickId != clean) {
            operaWarpApiTrickId = clean
            persistOperaCache()
        }
    }

    private fun resolveDpiTrickById(id: String?): DpiTrick? {
        val clean = id?.trim().orEmpty()
        if (clean.isEmpty()) return null
        return DpiTrick.byId(clean) ?: userOperaDpiTrick()?.takeIf { it.id == clean }
    }

    private fun ensureOperaCacheLoaded() {
        if (!operaCacheLoaded.compareAndSet(false, true)) return
        synchronized(operaCacheLock) {
            runCatching {
                val f = operaCacheFile()
                if (!f.exists() || f.length() <= 0L || f.length() > 512 * 1024L) return@runCatching
                val obj = dev.warpscout.core.json.parseJson(f.readText(Charsets.UTF_8)) as? dev.warpscout.core.json.JsonVal.Obj
                    ?: return@runCatching
                val sessions = obj.obj("sessions")?.fields.orEmpty()
                for ((k, v) in sessions) {
                    val so = v as? dev.warpscout.core.json.JsonVal.Obj ?: continue
                    val parsed = dev.warpscout.core.opera.OperaSession.fromJsonObj(so) ?: continue
                    if (parsed.proxies.isNotEmpty()) {
                        operaSessions.putIfAbsent(dev.warpscout.core.opera.OperaApi.normalizeRegion(k), parsed)
                    }
                }
                val apiIps = obj.arr("apiIps")?.items.orEmpty()
                for (item in apiIps) {
                    val ip = (item as? dev.warpscout.core.json.JsonVal.Str)?.v?.trim().orEmpty()
                    if (ip.count { it == '.' } == 3 && ip.all { it in '0'..'9' || it == '.' }) {
                        operaCachedApiIps.add(ip)
                    }
                }
                obj.str("directApiTrick")?.trim()?.takeIf { it.isNotEmpty() && it.length <= 64 }?.let {
                    if (operaDirectApiTrickId == null) operaDirectApiTrickId = it
                }
                obj.str("directProxyProfile")?.trim()?.takeIf { it.isNotEmpty() && it.length <= 64 }?.let {
                    if (operaDirectProxyProfileId == null) operaDirectProxyProfileId = it
                }
                obj.str("warpApiTrick")?.trim()?.takeIf { it.isNotEmpty() && it.length <= 64 }?.let {
                    if (operaWarpApiTrickId == null) operaWarpApiTrickId = it
                }
                obj.str("warpProfile")?.trim()?.takeIf { it.isNotEmpty() && it.length <= 64 }?.let {
                    if (operaWarpProfileId == null) operaWarpProfileId = it
                }
                obj.obj("foreignSession")?.let { fs ->
                    dev.warpscout.core.opera.OperaSession.fromJsonObj(fs)?.let {
                        if (operaForeignSession == null) operaForeignSession = it
                    }
                }
                for ((k, v) in obj.obj("directApiByNet")?.fields.orEmpty()) {
                    val s = (v as? dev.warpscout.core.json.JsonVal.Str)?.v?.trim().orEmpty()
                    if (k.isNotEmpty() && k.length <= 48 && s.isNotEmpty() && s.length <= 64 && operaDirectApiByNet.size < 16) {
                        operaDirectApiByNet.putIfAbsent(k, s)
                    }
                }
                for ((k, v) in obj.obj("directProxyByNet")?.fields.orEmpty()) {
                    val s = (v as? dev.warpscout.core.json.JsonVal.Str)?.v?.trim().orEmpty()
                    if (k.isNotEmpty() && k.length <= 48 && s.isNotEmpty() && s.length <= 64 && operaDirectProxyByNet.size < 16) {
                        operaDirectProxyByNet.putIfAbsent(k, s)
                    }
                }
            }
        }
    }

    private fun persistOperaCache() {
        synchronized(operaCacheLock) {
            runCatching {
                val sessMap = LinkedHashMap<String, dev.warpscout.core.json.JsonVal>()
                for ((reg, sess) in operaSessions) {
                    sessMap[reg] = sess.toJsonObj()
                }
                val fields = LinkedHashMap<String, dev.warpscout.core.json.JsonVal>()
                fields["v"] = dev.warpscout.core.json.JsonVal.num(1)
                fields["sessions"] = dev.warpscout.core.json.JsonVal.obj(sessMap)
                operaForeignSession?.let { fields["foreignSession"] = it.toJsonObj() }
                fields["apiIps"] = dev.warpscout.core.json.JsonVal.arr(
                    operaCachedApiIps.sorted().take(24).map { dev.warpscout.core.json.JsonVal.str(it) },
                )
                operaDirectApiTrickId?.let { fields["directApiTrick"] = dev.warpscout.core.json.JsonVal.str(it) }
                operaDirectProxyProfileId?.let { fields["directProxyProfile"] = dev.warpscout.core.json.JsonVal.str(it) }
                operaWarpApiTrickId?.let { fields["warpApiTrick"] = dev.warpscout.core.json.JsonVal.str(it) }
                operaWarpProfileId?.let { fields["warpProfile"] = dev.warpscout.core.json.JsonVal.str(it) }
                if (operaDirectApiByNet.isNotEmpty()) {
                    val m = LinkedHashMap<String, dev.warpscout.core.json.JsonVal>()
                    for ((k, v) in operaDirectApiByNet.entries.take(16)) m[k] = dev.warpscout.core.json.JsonVal.str(v)
                    fields["directApiByNet"] = dev.warpscout.core.json.JsonVal.obj(m)
                }
                if (operaDirectProxyByNet.isNotEmpty()) {
                    val m = LinkedHashMap<String, dev.warpscout.core.json.JsonVal>()
                    for ((k, v) in operaDirectProxyByNet.entries.take(16)) m[k] = dev.warpscout.core.json.JsonVal.str(v)
                    fields["directProxyByNet"] = dev.warpscout.core.json.JsonVal.obj(m)
                }
                val root = dev.warpscout.core.json.JsonVal.obj(fields).render()
                val target = operaCacheFile()
                val tmp = java.io.File(target.parentFile, target.name + ".tmp")
                tmp.writeText(root, Charsets.UTF_8)
                runCatching {
                    tmp.setReadable(false, false)
                    tmp.setReadable(true, true)
                    tmp.setWritable(false, false)
                    tmp.setWritable(true, true)
                }
                if (!tmp.renameTo(target)) {
                    target.writeText(root, Charsets.UTF_8)
                    runCatching {
                        target.setReadable(false, false)
                        target.setReadable(true, true)
                    }
                    runCatching { tmp.delete() }
                }
            }
        }
    }

    private fun getCachedOperaSession(region: String): dev.warpscout.core.opera.OperaSession? {
        ensureOperaCacheLoaded()
        return operaSessions[dev.warpscout.core.opera.OperaApi.normalizeRegion(region)]
    }

    private fun putCachedOperaSession(session: dev.warpscout.core.opera.OperaSession): dev.warpscout.core.opera.OperaSession {
        ensureOperaCacheLoaded()
        val reg = dev.warpscout.core.opera.OperaApi.normalizeRegion(session.region)
        val prev = operaSessions[reg]
        val map = LinkedHashMap<String, dev.warpscout.core.opera.OperaProxy>()
        for (p in session.proxies) {
            if (map.size < 12) map.putIfAbsent("${p.ip}:${p.port}", p)
        }
        if (prev != null) {
            for (p in prev.proxies) {
                if (map.size < 12) map.putIfAbsent("${p.ip}:${p.port}", p)
            }
        }
        val stored = session.copy(region = reg, proxies = ArrayList(map.values))
        operaSessions[reg] = stored
        persistOperaCache()
        return stored
    }

    private fun prewarmOtherOperaRegionsAsync(
        baseSession: dev.warpscout.core.opera.OperaSession,
        dialer: dev.warpscout.core.opera.OperaDialer,
        foreignLane: Boolean = false,
    ) {
        ensureOperaCacheLoaded()
        val now = System.currentTimeMillis()
        val needed = dev.warpscout.core.opera.OperaApi.REGIONS.filter { reg ->
            val until = operaPrewarmCooldownUntil[reg] ?: 0L
            if (now < until) return@filter false
            val c = operaSessions[reg]
            if (reg == baseSession.region) {
                (c?.proxies?.size ?: 0) < 4
            } else {
                c == null || c.proxies.size < 4 || now - c.refreshedAtMs > 60L * 60L * 1000L
            }
        }
        val curForeign = operaForeignSession
        val foreignCooldown = operaPrewarmCooldownUntil["_foreign"] ?: 0L
        val needForeign = foreignLane && now >= foreignCooldown &&
            (curForeign == null || now - curForeign.refreshedAtMs > 3L * 60L * 60L * 1000L)
        if (needed.isEmpty() && !needForeign) return
        if (!operaPrewarmStarted.compareAndSet(false, true)) return
        // Ставим отсутствующие регионы раньше, текущий регион — последним.
        val ordered = needed.sortedBy { reg ->
            val sz = operaSessions[reg]?.proxies?.size ?: 0
            (if (reg == baseSession.region) 100 else 0) + sz
        }
        Thread({
            try {
                val api = dev.warpscout.core.opera.OperaApi(dialer = dialer, timeoutMs = 8_000, log = {})
                if (needForeign) {
                    runCatching { Thread.sleep(1_200L) }
                    val fRes = runCatching { api.connect(baseSession.region, attempts = 1, discoverRepeat = 2) }
                    val f = fRes.getOrNull()
                    if (f != null) {
                        operaForeignSession = f
                        operaPrewarmCooldownUntil.remove("_foreign")
                        persistOperaCache()
                        val geo = f.passwordCountryHint()
                        val geoTag = if (geo.isNotEmpty()) "geo=$geo, " else ""
                        TunnelDebug.stage("Opera VPN: запасная зарубежная сессия сохранена ($geoTag${f.region}:${f.proxies.size})")
                    } else {
                        operaPrewarmCooldownUntil["_foreign"] = System.currentTimeMillis() + 10L * 60L * 1000L
                    }
                }
                val updated = LinkedHashMap<String, Int>()
                val failed = LinkedHashMap<String, String>()
                val rateLimited = HashSet<String>()
                fun tryOne(reg: String, pauseMs: Long): Boolean {
                    runCatching { Thread.sleep(pauseMs) }
                    return try {
                        val list = api.discoverRegion(baseSession, reg, repeat = 3)
                        if (list.isNotEmpty()) {
                            // Для текущего региона оставляем проверенный прокси впереди запасных IP.
                            val combined = if (reg == baseSession.region) baseSession.proxies + list else list
                            val stored = putCachedOperaSession(baseSession.copy(region = reg, proxies = combined))
                            saveCachedOperaCidrs(stored.proxies.map { it.ip })
                            operaPrewarmCooldownUntil.remove(reg)
                            updated[reg] = stored.proxies.size
                            failed.remove(reg)
                            true
                        } else {
                            failed[reg] = "пусто"
                            false
                        }
                    } catch (e: Exception) {
                        val tag = compactDirectErr(e)
                        failed[reg] = tag
                        if (e is dev.warpscout.core.opera.OperaApiException && e.code == 801L) {
                            rateLimited.add(reg)
                            if (operaSessions[reg]?.proxies?.isNotEmpty() == true) {
                                operaPrewarmCooldownUntil[reg] = System.currentTimeMillis() + 10L * 60L * 1000L
                            }
                        }
                        false
                    }
                }
                val retry = ArrayList<String>()
                for (reg in ordered) {
                    if (!tryOne(reg, 1_800L) && reg !in rateLimited) retry.add(reg)
                }
                if (retry.isNotEmpty()) {
                    for (reg in retry) {
                        tryOne(reg, 4_000L)
                    }
                }
                if (updated.isNotEmpty() || failed.isNotEmpty()) {
                    val parts = ArrayList<String>()
                    for ((reg, cnt) in updated) parts.add("$reg:$cnt")
                    for ((reg, err) in failed) parts.add("$reg:нет($err)")
                    TunnelDebug.stage("Opera VPN: запасные IP регионов на диске (${parts.joinToString(", ")})")
                }
            } finally {
                operaPrewarmStarted.set(false)
            }
        }, "warpscout-opera-prewarm").apply { isDaemon = true; start() }
    }

    private fun closeSocketSet(set: MutableSet<Socket>) {
        val it = set.iterator()
        while (it.hasNext()) {
            val s = it.next()
            it.remove()
            runCatching { s.close() }
        }
    }

    private fun cancelOperaCheck(): Long {
        val gen = operaCheckGen.incrementAndGet()
        closeSocketSet(operaCheckSockets)
        return gen
    }

    private fun cancelOperaControl(): Long {
        val gen = cancelOperaCheck()
        closeSocketSet(operaControlSockets)
        return gen
    }

    private fun openDirectRawSocket(vpnActive: Boolean): Socket =
        if (vpnActive) protectedTcp() else Socket().apply { tcpNoDelay = true }

    private fun probeOperaTcpWithSockets(
        endpoints: List<Pair<String, Int>>,
        vpnActive: () -> Boolean,
        timeoutMs: Int,
        alive: () -> Boolean,
        keepOpen: Boolean = false,
        maxKept: Int = 4,
        socketBucket: MutableSet<Socket>? = null,
    ): OperaTcpProbeResult {
        val uniq = endpoints.distinct()
        val out = LinkedHashMap<Pair<String, Int>, Int>()
        val kept = java.util.concurrent.ConcurrentHashMap<Pair<String, Int>, java.util.concurrent.atomic.AtomicReference<Pair<Socket, Long>?>>()
        val closedFlag = java.util.concurrent.atomic.AtomicBoolean(false)
        if (uniq.isEmpty() || !alive()) return OperaTcpProbeResult(out, kept, socketBucket, closedFlag)
        val rtts = java.util.concurrent.ConcurrentHashMap<Pair<String, Int>, Int>()
        val inFlight = java.util.concurrent.ConcurrentHashMap.newKeySet<Socket>()
        val keptCount = java.util.concurrent.atomic.AtomicInteger(0)
        val launchSeq = java.util.concurrent.atomic.AtomicInteger(0)
        val threads = minOf(uniq.size, 10)
        val exec = java.util.concurrent.Executors.newFixedThreadPool(threads) { r ->
            Thread(r, "warpscout-opera-tcp").apply { isDaemon = true }
        }
        val latch = CountDownLatch(uniq.size)
        val isVpn = vpnActive()
        for (ep in uniq) {
            exec.execute {
                var s: Socket? = null
                var handedOff = false
                try {
                    val launchIdx = launchSeq.getAndIncrement()
                    if (launchIdx in 1 until threads) {
                        runCatching { Thread.sleep(launchIdx * 25L) }
                    }
                    if (!alive()) return@execute
                    val sock = openDirectRawSocket(isVpn)
                    s = sock
                    inFlight.add(sock)
                    socketBucket?.add(sock)
                    val t0 = System.nanoTime()
                    sock.connect(InetSocketAddress(ep.first, ep.second), timeoutMs)
                    val ms = ((System.nanoTime() - t0) / 1_000_000L).toInt().coerceAtLeast(1)
                    val openedAtMs = System.currentTimeMillis()
                    rtts[ep] = ms
                    if (keepOpen && alive() && !closedFlag.get() && keptCount.incrementAndGet() <= maxKept) {
                        inFlight.remove(sock)
                        val prev = kept.putIfAbsent(ep, java.util.concurrent.atomic.AtomicReference(sock to openedAtMs))
                        if (prev == null && alive() && !closedFlag.get()) {
                            handedOff = true
                        } else if (prev == null) {
                            kept.remove(ep)?.getAndSet(null)
                        }
                    }
                } catch (_: Throwable) {
                    // Unreachable / timed out.
                } finally {
                    val sock = s
                    if (sock != null) {
                        inFlight.remove(sock)
                        if (!handedOff) {
                            socketBucket?.remove(sock)
                            runCatching { sock.close() }
                        }
                    }
                    latch.countDown()
                }
            }
        }
        val rounds = ((uniq.size + threads - 1) / threads).coerceIn(1, 3)
        val deadline = System.currentTimeMillis() + minOf(timeoutMs.toLong() * rounds + 700L, 6_500L)
        while (latch.count > 0L && alive() && System.currentTimeMillis() < deadline) {
            try {
                latch.await(100L, TimeUnit.MILLISECONDS)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                break
            }
        }
        for (sock in inFlight) {
            socketBucket?.remove(sock)
            runCatching { sock.close() }
        }
        inFlight.clear()
        exec.shutdownNow()
        for ((ep, ms) in rtts.entries.sortedBy { it.value }) {
            out[ep] = ms
        }
        val res = OperaTcpProbeResult(out, kept, socketBucket, closedFlag)
        if (!alive()) res.closeUnused()
        return res
    }

    private class RaceOutcome<T, R>(
        val winner: Pair<T, R>?,
        val errors: List<Pair<T, Exception>>,
        val abortedBy: Exception? = null,
    )

    private fun <T, R> raceOperaBatch(
        items: List<T>,
        timeoutMs: Int,
        alive: () -> Boolean,
        shouldAbortBatch: (Exception) -> Boolean = { false },
        staggerMs: Long = 0L,
        action: (T, MutableSet<Socket>) -> R,
    ): RaceOutcome<T, R> {
        if (items.isEmpty() || !alive()) return RaceOutcome(null, emptyList())
        val winner = java.util.concurrent.atomic.AtomicReference<Pair<T, R>?>(null)
        val aborted = java.util.concurrent.atomic.AtomicReference<Exception?>(null)
        val errors = java.util.concurrent.ConcurrentHashMap<Int, Pair<T, Exception>>()
        val buckets = Array(items.size) { java.util.concurrent.ConcurrentHashMap.newKeySet<Socket>() }
        val done = CountDownLatch(1)
        val remaining = java.util.concurrent.atomic.AtomicInteger(items.size)
        val exec = java.util.concurrent.Executors.newFixedThreadPool(items.size) { r ->
            Thread(r, "warpscout-opera-race").apply { isDaemon = true }
        }
        for ((idx, item) in items.withIndex()) {
            exec.execute {
                val myBucket = buckets[idx]
                try {
                    if (staggerMs > 0L && idx > 0) {
                        val until = System.currentTimeMillis() + staggerMs * idx
                        while (true) {
                            if (!alive() || winner.get() != null || aborted.get() != null) return@execute
                            val rem = until - System.currentTimeMillis()
                            if (rem <= 0L) break
                            try {
                                Thread.sleep(minOf(40L, rem))
                            } catch (_: InterruptedException) {
                                Thread.currentThread().interrupt()
                                return@execute
                            }
                        }
                    }
                    if (!alive() || winner.get() != null || aborted.get() != null) return@execute
                    val res = action(item, myBucket)
                    if (winner.compareAndSet(null, item to res)) {
                        for (j in buckets.indices) if (j != idx) closeSocketSet(buckets[j])
                        done.countDown()
                    }
                } catch (e: Exception) {
                    if (winner.get() == null) {
                        errors[idx] = item to e
                        if (shouldAbortBatch(e) && aborted.compareAndSet(null, e)) {
                            for (j in buckets.indices) if (j != idx) closeSocketSet(buckets[j])
                            done.countDown()
                        }
                    }
                } finally {
                    closeSocketSet(myBucket)
                    if (remaining.decrementAndGet() == 0) done.countDown()
                }
            }
        }
        val deadline = System.currentTimeMillis() + timeoutMs + staggerMs * items.size + 2_500L
        while (done.count > 0L && alive() && System.currentTimeMillis() < deadline) {
            try {
                done.await(100L, TimeUnit.MILLISECONDS)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                break
            }
        }
        for (b in buckets) closeSocketSet(b)
        exec.shutdownNow()
        val orderedErrors = errors.entries.sortedBy { it.key }.map { it.value }
        return RaceOutcome(winner.get(), orderedErrors, aborted.get())
    }

    private fun userOperaDpiTrick(): DpiTrick? {
        val s = serviceSettings()
        if (!s.dpiBypass) return null
        return when (s.dpiStrategy) {
            dev.warpscout.core.dpi.DpiPlan.AUTO, dev.warpscout.core.dpi.DpiPlan.OFF -> null
            DpiTrick.CUSTOM_ID -> DpiTrick.custom(s.dpiCustom)
            else -> DpiTrick.byId(s.dpiStrategy)
        }?.takeIf { !it.strategy.isPlain }
    }

    private fun operaDirectApiTricks(): List<DpiTrick> {
        val all = ArrayList<DpiTrick>(12)
        val cachedId = currentDirectApiTrickId()
        val userTrick = userOperaDpiTrick()
        val pool = listOfNotNull(
            userTrick,
            DpiTrick.TLSREC,
            DpiTrick.DISORDER_TLSREC,
            DpiTrick.CHOP,
            DpiTrick.SPLIT,
            DpiTrick.SPLIT_DISORDER,
            DpiTrick.TLSREC_OOB,
            DpiTrick.FAKE3,
            DpiTrick.FAKE5,
            DpiTrick.FAKE8,
            DpiTrick.PLAIN,
        )
        if (cachedId != null) {
            pool.firstOrNull { it.id == cachedId }?.let { all.add(it) }
        }
        for (t in pool) {
            if (all.none { it.id == t.id }) all.add(t)
        }
        return all
    }

    private fun operaDirectProxyProfiles(customSni: String): List<OperaDirectProfile> {
        // Все профили сохраняют строгую проверку цепочки X.509 и имени *.sec-tunnel.com;
        // меняется только внешний SNI / разрез первого ClientHello (как в opera-proxy).
        val out = ArrayList<OperaDirectProfile>(38)
        fun add(p: OperaDirectProfile) {
            if (out.none { it.id == p.id }) out.add(p)
        }
        val cleanCustom = customSni.trim().removePrefix("https://").removePrefix("http://").substringBefore('/').trim()
        if (cleanCustom.isNotEmpty() && dev.warpscout.core.opera.OperaTls.isValidHostname(cleanCustom)) {
            add(OperaDirectProfile("sni:$cleanCustom", cleanCustom, DpiTrick.PLAIN))
            add(OperaDirectProfile("sni:$cleanCustom+chop", cleanCustom, DpiTrick.CHOP))
            add(OperaDirectProfile("sni:$cleanCustom+tlsrec", cleanCustom, DpiTrick.TLSREC))
            add(OperaDirectProfile("sni:$cleanCustom+disorder", cleanCustom, DpiTrick.DISORDER_TLSREC))
        }
        val base = ArrayList<OperaDirectProfile>(34)
        // Сначала чистые fakeSNI и tlsrec без TTL-трюков (быстрее и не шлют TTL=1 в роутер/ТСПУ).
        base.add(OperaDirectProfile("sni:ya.ru", "ya.ru", DpiTrick.PLAIN))
        base.add(OperaDirectProfile("sni:max.ru", "max.ru", DpiTrick.PLAIN))
        base.add(OperaDirectProfile("nosni", "", DpiTrick.PLAIN))
        base.add(OperaDirectProfile("sni:vk.com", "vk.com", DpiTrick.PLAIN))
        base.add(OperaDirectProfile("sni:ya.ru+tlsrec", "ya.ru", DpiTrick.TLSREC))
        base.add(OperaDirectProfile("sni:max.ru+tlsrec", "max.ru", DpiTrick.TLSREC))
        base.add(OperaDirectProfile("nosni+tlsrec", "", DpiTrick.TLSREC))
        base.add(OperaDirectProfile("sni:vk.com+tlsrec", "vk.com", DpiTrick.TLSREC))
        base.add(OperaDirectProfile("sni:ya.ru+chop", "ya.ru", DpiTrick.CHOP))
        base.add(OperaDirectProfile("sni:max.ru+chop", "max.ru", DpiTrick.CHOP))
        base.add(OperaDirectProfile("nosni+chop", "", DpiTrick.CHOP))
        base.add(OperaDirectProfile("sni:vk.com+chop", "vk.com", DpiTrick.CHOP))
        base.add(OperaDirectProfile("sni:ya.ru+disorder", "ya.ru", DpiTrick.DISORDER_TLSREC))
        base.add(OperaDirectProfile("nosni+disorder", "", DpiTrick.DISORDER_TLSREC))
        base.add(OperaDirectProfile("disorder+tlsrec", null, DpiTrick.DISORDER_TLSREC))
        base.add(OperaDirectProfile("sni:ya.ru+fake5", "ya.ru", DpiTrick.FAKE5))
        base.add(OperaDirectProfile("nosni+fake5", "", DpiTrick.FAKE5))
        // Дополнительные домены из белых списков.
        for (sni in listOf("gosuslugi.ru", "yastatic.net", "ok.ru", "ozon.ru", "2gis.ru", "userapi.com")) {
            base.add(OperaDirectProfile("sni:$sni", sni, DpiTrick.PLAIN))
        }
        // Чистый DPI-обход с реальным SNI (*.sec-tunnel.com).
        userOperaDpiTrick()?.let { base.add(OperaDirectProfile("user:${it.id}", null, it)) }
        base.add(OperaDirectProfile("chop", null, DpiTrick.CHOP))
        base.add(OperaDirectProfile("tlsrec", null, DpiTrick.TLSREC))
        base.add(OperaDirectProfile("disorder+tlsrec", null, DpiTrick.DISORDER_TLSREC))
        base.add(OperaDirectProfile("split", null, DpiTrick.SPLIT))
        base.add(OperaDirectProfile("split+disorder", null, DpiTrick.SPLIT_DISORDER))
        base.add(OperaDirectProfile("tlsrec+oob", null, DpiTrick.TLSREC_OOB))
        base.add(OperaDirectProfile("fake3", null, DpiTrick.FAKE3))
        base.add(OperaDirectProfile("fake5", null, DpiTrick.FAKE5))
        base.add(OperaDirectProfile("fake8", null, DpiTrick.FAKE8))
        base.add(OperaDirectProfile("plain", null, DpiTrick.PLAIN))

        val cachedId = currentDirectProxyProfileId()
        if (cleanCustom.isEmpty() && cachedId != null) {
            val cachedProf = base.firstOrNull { it.id == cachedId }
            if (cachedProf != null) {
                if (isLowTtlOperaTrick(cachedProf.trick)) {
                    // Не закрепляем disorder/chop/fake поверх быстрых plain-профилей: проверяем ya.ru/max.ru первыми.
                    base.firstOrNull { it.id == "sni:ya.ru" }?.let { add(it) }
                    base.firstOrNull { it.id == "sni:max.ru" }?.let { add(it) }
                }
                add(cachedProf)
            }
        }
        for (p in base) add(p)
        return out
    }

    private fun operaWarpApiTricks(): List<DpiTrick> {
        // Внутри WARP сначала идут приёмы без подмены TTL (работают в WireGuard без лишних потерь).
        val pool = listOf(
            DpiTrick.TLSREC,
            DpiTrick.SPLIT,
            DpiTrick.CHOP,
            DpiTrick.DISORDER_TLSREC,
            DpiTrick.SPLIT_DISORDER,
            DpiTrick.TLSREC_OOB,
        )
        val out = ArrayList<DpiTrick>(pool.size)
        val cached = operaWarpApiTrickId
        if (cached != null) {
            pool.firstOrNull { it.id == cached }?.let { out.add(it) }
        }
        for (t in pool) if (out.none { it.id == t.id }) out.add(t)
        return out
    }

    private fun operaWarpBypassProfiles(customSni: String): List<OperaDirectProfile> {
        val out = ArrayList<OperaDirectProfile>(18)
        fun add(p: OperaDirectProfile) {
            if (out.none { it.id == p.id }) out.add(p)
        }
        val cleanCustom = customSni.trim().removePrefix("https://").removePrefix("http://").substringBefore('/').trim()
        if (cleanCustom.isNotEmpty() && dev.warpscout.core.opera.OperaTls.isValidHostname(cleanCustom)) {
            add(OperaDirectProfile("sni:$cleanCustom", cleanCustom, DpiTrick.PLAIN))
            add(OperaDirectProfile("sni:$cleanCustom+tlsrec", cleanCustom, DpiTrick.TLSREC))
            add(OperaDirectProfile("sni:$cleanCustom+chop", cleanCustom, DpiTrick.CHOP))
        }
        val base = listOf(
            OperaDirectProfile("sni:ya.ru", "ya.ru", DpiTrick.PLAIN),
            OperaDirectProfile("sni:max.ru", "max.ru", DpiTrick.PLAIN),
            OperaDirectProfile("nosni", "", DpiTrick.PLAIN),
            OperaDirectProfile("sni:vk.com", "vk.com", DpiTrick.PLAIN),
            OperaDirectProfile("sni:ya.ru+tlsrec", "ya.ru", DpiTrick.TLSREC),
            OperaDirectProfile("sni:max.ru+tlsrec", "max.ru", DpiTrick.TLSREC),
            OperaDirectProfile("nosni+tlsrec", "", DpiTrick.TLSREC),
            OperaDirectProfile("tlsrec", null, DpiTrick.TLSREC),
            OperaDirectProfile("split", null, DpiTrick.SPLIT),
            OperaDirectProfile("sni:ya.ru+chop", "ya.ru", DpiTrick.CHOP),
            OperaDirectProfile("sni:max.ru+chop", "max.ru", DpiTrick.CHOP),
            OperaDirectProfile("nosni+chop", "", DpiTrick.CHOP),
            OperaDirectProfile("chop", null, DpiTrick.CHOP),
            OperaDirectProfile("disorder+tlsrec", null, DpiTrick.DISORDER_TLSREC),
        )
        val cached = operaWarpProfileId
        if (cleanCustom.isEmpty() && cached != null && cached != "plain") {
            base.firstOrNull { it.id == cached }?.let { add(it) }
        }
        for (p in base) add(p)
        return out
    }

    private fun compactDirectErr(e: Exception): String {
        when (e) {
            is dev.warpscout.core.opera.OperaConnectException -> return "HTTP-${e.statusCode}"
            is dev.warpscout.core.opera.OperaAuthException -> return "407"
            is dev.warpscout.core.opera.OperaApiException -> return "API-${e.code}"
        }
        val m = shortOperaError(e, maxLen = 100).lowercase(java.util.Locale.US)
        return when {
            "failed to connect" in m || "connect timed out" in m || "enetunreach" in m || "ehostunreach" in m || "network is unreachable" in m -> "tcp-drop"
            "timed out" in m || "timeout" in m -> "timeout"
            "reset by peer" in m || "econnreset" in m -> "RST"
            "refused" in m || "econnrefused" in m -> "refused"
            "closed" in m || "eof" in m -> "EOF"
            "trust anchor" in m || "cert" in m || "handshake" in m || "ssl" in m -> "TLS"
            "801" in m -> "API-801"
            "407" in m -> "407"
            else -> shortOperaError(e, maxLen = 36)
        }
    }

    private fun formatOperaProfileBreakdown(
        entries: List<Pair<String, String>>,
        unsupported: List<String> = emptyList(),
    ): String {
        if (entries.isEmpty() && unsupported.isEmpty()) return "нет ответа"
        val counts = LinkedHashMap<String, Int>()
        for ((_, err) in entries) counts[err] = (counts[err] ?: 0) + 1
        val header = counts.entries.joinToString(", ") { "${it.key}=${it.value}" }
        val detail = entries.joinToString(", ") { "${it.first}:${it.second}" }
        val unsup = if (unsupported.isNotEmpty()) "; неподд.: ${unsupported.distinct().joinToString(",")}" else ""
        return if (entries.size > 3 && header.isNotEmpty()) "$header | $detail$unsup" else "$detail$unsup"
    }

    private fun isWarpRussianExit(): Boolean = ExitSite.isRussian(siteSaid)

    private fun canUseSecondExitForOpera(splitter: TunDispatcher?): Boolean =
        splitter != null && splitter.multiLane && TunnelState.second == TunnelStatus.SECOND_UP

    private fun isOutsideTunnelRoutes(e: Throwable): Boolean =
        e.message?.contains("вне маршрутов туннеля") == true

    private fun obtainWarpOperaSession(
        region: String,
        cachedSession: dev.warpscout.core.opera.OperaSession?,
        allowCachedRefresh: Boolean,
        splitter: TunDispatcher?,
        fullTunnel: Boolean,
        tunRoutes: ExitRouter?,
        vpnActive: () -> Boolean,
        socketBucket: MutableSet<Socket>,
        preferredLane: Int = 0,
        alive: () -> Boolean,
    ): OperaWarpSessionResult {
        val reg = dev.warpscout.core.opera.OperaApi.normalizeRegion(region)
        fun curSite(): String = siteSaid
        fun ruExitNow(): Boolean = isWarpRussianExit()
        fun siteNoteNow(): String = if (ruExitNow()) " (${ExitSite.describe(curSite())})" else ""
        fun hasSecondNow(): Boolean = canUseSecondExitForOpera(splitter)
        val base = cachedSession?.takeIf { allowCachedRefresh && it.region == reg }

        fun callApi(
            dialer: dev.warpscout.core.opera.OperaDialer,
            apiHost: String,
            timeoutMs: Int,
            attempts: Int,
            logLines: Boolean,
        ): dev.warpscout.core.opera.OperaSession {
            val api = dev.warpscout.core.opera.OperaApi(
                dialer = dialer,
                apiHost = apiHost,
                timeoutMs = timeoutMs,
                log = { if (logLines && alive()) TunnelDebug.stage(it) },
            )
            return if (base != null) {
                api.refreshOrConnect(base, reg, attempts = attempts, discoverRepeat = 3, isAlive = alive)
            } else {
                api.connect(reg, attempts = attempts, retryDelayMs = 800L, discoverRepeat = 3, isAlive = alive)
            }
        }

        fun trySecondLane(): OperaWarpSessionResult? {
            if (!hasSecondNow() || !alive()) return null
            return try {
                val d = operaDialer(
                    viaWarp = true,
                    splitter = splitter,
                    fullTunnel = fullTunnel,
                    tunRoutes = tunRoutes,
                    vpnActive = vpnActive,
                    socketBucket = socketBucket,
                    lane = 1,
                )
                val got = callApi(d, dev.warpscout.core.opera.OperaApi.API_HOST, timeoutMs = 10_000, attempts = 2, logLines = true)
                OperaWarpSessionResult(got, usedLane = 1, usedApiTrick = null)
            } catch (e: Exception) {
                if (isOutsideTunnelRoutes(e)) throw e
                TunnelDebug.stage("Opera VPN: API через ${secondLabel()} не ответил (${shortOperaError(e, 100)})")
                null
            }
        }

        if (preferredLane == 1 && hasSecondNow()) {
            trySecondLane()?.let { return it }
        }

        var lastErr: Exception? = null
        var sawApi801 = false

        // 1. Если WARP выходит в РФ и уже есть запомненный DPI-приём для API — проверим его сразу.
        val rememberedTrick = if (ruExitNow()) resolveDpiTrickById(operaWarpApiTrickId)?.takeIf { !it.strategy.isPlain } else null
        if (rememberedTrick != null && alive()) {
            try {
                val d = operaDialer(
                    viaWarp = true,
                    splitter = splitter,
                    fullTunnel = fullTunnel,
                    tunRoutes = tunRoutes,
                    vpnActive = vpnActive,
                    trick = rememberedTrick,
                    socketBucket = socketBucket,
                    lane = 0,
                )
                val got = callApi(d, dev.warpscout.core.opera.OperaApi.API_HOST, timeoutMs = 5_000, attempts = 1, logLines = false)
                return OperaWarpSessionResult(got, usedLane = 0, usedApiTrick = rememberedTrick)
            } catch (e: Exception) {
                if (isOutsideTunnelRoutes(e)) throw e
                if (e is dev.warpscout.core.opera.OperaApiException && e.code == 801L) sawApi801 = true
                lastErr = e
            }
        }

        // 2. Обычный TLS через WARP (рукав 0).
        if (!sawApi801 && alive()) {
            val ruPlain = ruExitNow()
            try {
                val d = operaDialer(
                    viaWarp = true,
                    splitter = splitter,
                    fullTunnel = fullTunnel,
                    tunRoutes = tunRoutes,
                    vpnActive = vpnActive,
                    socketBucket = socketBucket,
                    lane = 0,
                )
                val got = callApi(
                    d,
                    dev.warpscout.core.opera.OperaApi.API_HOST,
                    timeoutMs = if (ruPlain) 5_000 else 12_000,
                    attempts = if (ruPlain) 1 else 2,
                    logLines = !ruPlain,
                )
                if (!ruExitNow()) rememberWarpApiTrick(null)
                return OperaWarpSessionResult(got, usedLane = 0, usedApiTrick = null)
            } catch (e: Exception) {
                if (isOutsideTunnelRoutes(e)) throw e
                if (e is dev.warpscout.core.opera.OperaApiException && e.code == 801L) sawApi801 = true
                lastErr = e
            }
        }

        // 3. Обход DPI для API внутри WARP (если выход через РФ / обычный TLS не прошёл).
        if (!sawApi801 && alive()) {
            TunnelDebug.stage("Opera VPN (через WARP${siteNoteNow()}): API не ответил (${lastErr?.let { shortOperaError(it, 90) } ?: "таймаут"}) — пробую обход DPI внутри WARP")
            val tricks = operaWarpApiTricks().filter { it.id != rememberedTrick?.id }
            val apiErrs = ArrayList<Pair<String, String>>()
            val apiUnsup = ArrayList<String>()
            for (apiHost in dev.warpscout.core.opera.OperaApi.ALT_API_HOSTS) {
                for (batch in tricks.chunked(3)) {
                    if (!alive()) throw java.io.IOException("отменено")
                    val outcome = raceOperaBatch(
                        items = batch,
                        timeoutMs = 5_000,
                        alive = alive,
                        shouldAbortBatch = { it is dev.warpscout.core.opera.OperaApiException && it.code == 801L },
                        staggerMs = 80L,
                    ) { trick, bkt ->
                        val d = operaDialer(
                            viaWarp = true,
                            splitter = splitter,
                            fullTunnel = fullTunnel,
                            tunRoutes = tunRoutes,
                            vpnActive = vpnActive,
                            trick = trick,
                            socketBucket = bkt,
                            lane = 0,
                        )
                        callApi(d, apiHost, timeoutMs = 5_000, attempts = 1, logLines = false)
                    }
                    val win = outcome.winner
                    if (win != null) {
                        rememberWarpApiTrick(win.first.id)
                        TunnelDebug.stage("Opera VPN (через WARP${siteNoteNow()}): API $apiHost ответил (${win.first.id}, серверов: ${win.second.proxies.size})")
                        return OperaWarpSessionResult(win.second, usedLane = 0, usedApiTrick = win.first)
                    }
                    if (outcome.abortedBy is dev.warpscout.core.opera.OperaApiException) {
                        sawApi801 = true
                        lastErr = outcome.abortedBy
                        break
                    }
                    for ((t, e) in outcome.errors) {
                        if (e is dev.warpscout.core.dpi.TrickSender.Unsupported) apiUnsup.add(t.id)
                        else apiErrs.add(t.id to compactDirectErr(e))
                    }
                }
                if (sawApi801 || hasSecondNow()) break
            }
            if (apiErrs.isNotEmpty()) {
                TunnelDebug.stage("Opera VPN (через WARP${siteNoteNow()}): API с обходом DPI не ответил (${formatOperaProfileBreakdown(apiErrs, apiUnsup)})")
            }
        }

        // 4. Запасной путь через второй выход (Proton/WG, рукав 1), если он поднят.
        if (preferredLane != 1 && hasSecondNow() && alive()) {
            TunnelDebug.stage("Opera VPN: WARP${siteNoteNow()} не пускает к API — пробую через ${secondLabel()}")
            trySecondLane()?.let { return it }
        }

        throw lastErr ?: java.io.IOException("API Opera через WARP${siteNoteNow()} не ответил")
    }

    private fun obtainWarpOperaSessionAndProxy(
        region: String,
        cachedSession: dev.warpscout.core.opera.OperaSession?,
        forceRefresh: Boolean,
        splitter: TunDispatcher?,
        fullTunnel: Boolean,
        tunRoutes: ExitRouter?,
        vpnActive: () -> Boolean,
        socketBucket: MutableSet<Socket>,
        alive: () -> Boolean,
    ): OperaWarpChoice {
        ensureOperaCacheLoaded()
        val reg = dev.warpscout.core.opera.OperaApi.normalizeRegion(region)
        fun curSite(): String = siteSaid
        fun ruExitNow(): Boolean = isWarpRussianExit()
        fun siteNoteNow(): String = if (ruExitNow()) " (${ExitSite.describe(curSite())})" else ""
        fun hasSecondNow(): Boolean = canUseSecondExitForOpera(splitter)
        fun preferSecondNow(): Boolean {
            val s = curSite()
            return ExitSite.isRussian(s) && hasSecondNow() && s.isNotEmpty() && operaWarpSecondSite == s && operaWarpProfileId == null
        }
        val customSni = serviceSettings().operaFakeSni.trim()
        val plainProfile = OperaDirectProfile("plain", null, DpiTrick.PLAIN)
        val now = System.currentTimeMillis()
        val freshCutoff = dev.warpscout.core.opera.OperaApi.REFRESH_INTERVAL_MS - 300_000L

        var usedCache = false
        var apiLane = 0
        var apiTrick: DpiTrick? = null
        var session: dev.warpscout.core.opera.OperaSession = if (
            !forceRefresh &&
            cachedSession != null &&
            cachedSession.region == reg &&
            cachedSession.proxies.isNotEmpty() &&
            now - cachedSession.refreshedAtMs < freshCutoff
        ) {
            usedCache = true
            cachedSession
        } else {
            val prefLane = if (preferSecondNow()) 1 else 0
            try {
                val res = obtainWarpOperaSession(
                    region = reg,
                    cachedSession = cachedSession,
                    allowCachedRefresh = !forceRefresh,
                    splitter = splitter,
                    fullTunnel = fullTunnel,
                    tunRoutes = tunRoutes,
                    vpnActive = vpnActive,
                    socketBucket = socketBucket,
                    preferredLane = prefLane,
                    alive = alive,
                )
                apiLane = res.usedLane
                apiTrick = res.usedApiTrick
                putCachedOperaSession(res.session)
            } catch (e: Exception) {
                if (isOutsideTunnelRoutes(e) || cachedSession == null || cachedSession.proxies.isEmpty()) throw e
                TunnelDebug.stage("Opera VPN (через WARP${siteNoteNow()}): API не ответил (${shortOperaError(e, 90)}), проверяю сохранённые IP (${cachedSession.proxies.size})")
                usedCache = true
                cachedSession
            }
        }
        saveCachedOperaCidrs(session.proxies.map { it.ip })

        fun probeSecondLane(cur: dev.warpscout.core.opera.OperaSession): OperaWarpChoice? {
            if (!hasSecondNow() || !alive()) return null
            val lbl = secondLabel()
            val d = operaDialer(
                viaWarp = true,
                splitter = splitter,
                fullTunnel = fullTunnel,
                tunRoutes = tunRoutes,
                vpnActive = vpnActive,
                socketBucket = socketBucket,
                lane = 1,
                isAlive = alive,
            )
            return try {
                val p = dev.warpscout.core.opera.OperaProxyClient.probeFirstWorking(
                    session = cur,
                    dialer = d,
                    maxCandidates = 4,
                    timeoutMs = 10_000,
                    log = { if (alive()) TunnelDebug.stage(it) },
                    isAlive = alive,
                )
                val s = curSite()
                if (ExitSite.isRussian(s) && s.isNotEmpty()) operaWarpSecondSite = s
                OperaWarpChoice(cur, p, lane = 1, profile = plainProfile, apiTrick = null, viaLabel = lbl)
            } catch (_: dev.warpscout.core.opera.OperaAuthException) {
                if (!alive()) return null
                TunnelDebug.stage("Opera VPN: учётные данные устарели (407) — регистрирую заново через $lbl")
                val freshApi = dev.warpscout.core.opera.OperaApi(dialer = d, timeoutMs = 10_000, log = { if (alive()) TunnelDebug.stage(it) })
                val fresh = putCachedOperaSession(freshApi.connect(reg, attempts = 2, discoverRepeat = 3, isAlive = alive))
                saveCachedOperaCidrs(fresh.proxies.map { it.ip })
                val p = dev.warpscout.core.opera.OperaProxyClient.probeFirstWorking(
                    session = fresh,
                    dialer = d,
                    maxCandidates = 4,
                    timeoutMs = 10_000,
                    log = { if (alive()) TunnelDebug.stage(it) },
                    isAlive = alive,
                )
                val s = curSite()
                if (ExitSite.isRussian(s) && s.isNotEmpty()) operaWarpSecondSite = s
                OperaWarpChoice(fresh, p, lane = 1, profile = plainProfile, apiTrick = null, viaLabel = lbl)
            } catch (e: Exception) {
                if (!alive() || isOutsideTunnelRoutes(e)) {
                    if (isOutsideTunnelRoutes(e)) throw e
                    return null
                }
                TunnelDebug.stage("Opera VPN: через $lbl прокси не ответил (${shortOperaError(e, 110)})")
                null
            }
        }

        fun sessionSecondKey(s: dev.warpscout.core.opera.OperaSession): String =
            "${s.login}:${s.password}:${s.proxies.firstOrNull()?.endpointLabel().orEmpty()}"

        // Если в этой сессии WARP уже выходил в РФ и обход SNI/DPI не помог, сразу пробуем второй выход.
        if (preferSecondNow()) {
            TunnelDebug.stage("Opera VPN: WARP${siteNoteNow()} ранее резал Opera — пробую через ${secondLabel()}")
            probeSecondLane(session)?.let { return it }
            operaWarpSecondSite = ""
        }

        val bypassProfiles = operaWarpBypassProfiles(customSni)
        val testedProxyKeys = HashSet<String>()
        var authRetried = false
        var refreshedAfterFail = !usedCache
        var triedSecondSessionKey = ""
        var lastBypassBreakdown = ""
        var lastPlainErr: Exception? = null

        while (true) {
            val active = session
            val candidates = active.proxies.filter { "${it.ip}:${it.port}" !in testedProxyKeys }
            if (candidates.isEmpty()) break

            // 1. Если WARP в РФ и запомнен рабочий обход прокси — пробуем его первым на быстром тайм-ауте.
            val savedId = if (ruExitNow()) operaWarpProfileId else null
            val savedProf = if (savedId != null && savedId != "plain") bypassProfiles.firstOrNull { it.id == savedId } else null
            if (savedProf != null && alive()) {
                val first = candidates.first()
                try {
                    val d = operaDialer(
                        viaWarp = true,
                        splitter = splitter,
                        fullTunnel = fullTunnel,
                        tunRoutes = tunRoutes,
                        vpnActive = vpnActive,
                        trick = savedProf.trick,
                        socketBucket = socketBucket,
                        lane = 0,
                    )
                    val p = dev.warpscout.core.opera.OperaProxyClient.probe(
                        proxy = first,
                        session = active,
                        dialer = d,
                        timeoutMs = 5_000,
                        sniOverride = savedProf.sniOverride,
                    )
                    operaWarpSecondSite = ""
                    return OperaWarpChoice(active, p, lane = 0, profile = savedProf, apiTrick = apiTrick)
                } catch (_: dev.warpscout.core.opera.OperaAuthException) {
                    if (!authRetried && alive()) {
                        authRetried = true
                        refreshedAfterFail = true
                        val res = obtainWarpOperaSession(reg, active, allowCachedRefresh = false, splitter, fullTunnel, tunRoutes, vpnActive, socketBucket, preferredLane = 0, alive = alive)
                        session = putCachedOperaSession(res.session)
                        apiLane = res.usedLane
                        apiTrick = res.usedApiTrick
                        testedProxyKeys.clear()
                        continue
                    }
                } catch (e: Exception) {
                    if (isOutsideTunnelRoutes(e)) throw e
                }
            }

            // 2. Обычный TLS через WARP (рукав 0). Если API уже пришлось брать через второй выход в РФ — не тратим 5 с на plain.
            var plainAuth407 = false
            var plainSawTransportErr = false
            var plainSawConnectErr = false
            val ruBeforePlain = ruExitNow()
            if (alive() && !(apiLane == 1 && ruBeforePlain && hasSecondNow())) {
                val plainDialer = operaDialer(
                    viaWarp = true,
                    splitter = splitter,
                    fullTunnel = fullTunnel,
                    tunRoutes = tunRoutes,
                    vpnActive = vpnActive,
                    socketBucket = socketBucket,
                    lane = 0,
                    isAlive = alive,
                )
                try {
                    val plainSession = active.copy(proxies = candidates)
                    val p = dev.warpscout.core.opera.OperaProxyClient.probeFirstWorking(
                        session = plainSession,
                        dialer = plainDialer,
                        maxCandidates = if (ruBeforePlain) 1 else 4,
                        timeoutMs = if (ruBeforePlain) 5_000 else 8_000,
                        log = { if (alive()) TunnelDebug.stage(it) },
                        isAlive = alive,
                        shouldStopAfterFailure = { idx, err ->
                            idx >= 0 && ruExitNow() && err !is dev.warpscout.core.opera.OperaConnectException
                        },
                        onCandidateError = { _, err ->
                            if (err is dev.warpscout.core.opera.OperaConnectException) plainSawConnectErr = true
                            else plainSawTransportErr = true
                        },
                    )
                    if (!ruExitNow()) rememberWarpProfile(null)
                    operaWarpSecondSite = ""
                    return OperaWarpChoice(active, p, lane = 0, profile = plainProfile, apiTrick = apiTrick)
                } catch (_: dev.warpscout.core.opera.OperaAuthException) {
                    plainAuth407 = true
                } catch (e: Exception) {
                    if (!alive()) throw java.io.IOException("отменено")
                    if (isOutsideTunnelRoutes(e)) throw e
                    lastPlainErr = e
                }
            }
            if (!alive()) throw java.io.IOException("отменено")

            if (plainAuth407) {
                if (!authRetried && alive()) {
                    authRetried = true
                    refreshedAfterFail = true
                    TunnelDebug.stage("Opera VPN: учётные данные устарели (407) — регистрирую заново")
                    val res = obtainWarpOperaSession(reg, active, allowCachedRefresh = false, splitter, fullTunnel, tunRoutes, vpnActive, socketBucket, preferredLane = apiLane, alive = alive)
                    session = putCachedOperaSession(res.session)
                    apiLane = res.usedLane
                    apiTrick = res.usedApiTrick
                    testedProxyKeys.clear()
                    continue
                }
                throw java.io.IOException("прокси Opera отклонил авторизацию (407)")
            }

            if (!alive()) throw java.io.IOException("отменено")
            // 3. Обход SNI/DPI внутри WARP (рукав 0). При РФ-выходе и готовом втором выходе делаем короткий прогон (6 профилей на 1 IP),
            // чтобы не терять ~35 с перед быстрым переключением на второй выход.
            // Если все ошибки были HTTP CONNECT (например 502) — TLS уже прошёл, обход SNI не нужен.
            val ruStep3 = ruExitNow()
            val secStep3 = hasSecondNow()
            val quickBypass = apiLane == 1 && ruStep3 && secStep3
            val fastBypass = ruStep3 && secStep3 && !quickBypass
            val errNote = lastPlainErr?.let { shortOperaError(it, 110) } ?: "API недоступен через WARP"
            val plainConnectOnly = plainSawConnectErr && !plainSawTransportErr &&
                (lastPlainErr as? dev.warpscout.core.opera.OperaConnectException)?.statusCode != 421
            val errs = ArrayList<Pair<String, String>>()
            val unsup = ArrayList<String>()
            var bypassAuth407 = false
            var loggedConnectErr = false
            val maxProxies = if (quickBypass || fastBypass) 1 else 2
            val bypassCandidates = if (plainConnectOnly) {
                TunnelDebug.stage("Opera VPN (через WARP${siteNoteNow()}): прокси прошли TLS, но отклонили CONNECT ($errNote) — обход SNI не нужен")
                for (pr in candidates.take(4)) testedProxyKeys.add("${pr.ip}:${pr.port}")
                emptyList()
            } else {
                TunnelDebug.stage("Opera VPN (через WARP${siteNoteNow()}): обычный TLS не прошёл ($errNote) — пробую обход SNI/DPI внутри WARP")
                candidates.take(maxProxies)
            }
            for ((idx, proxy) in bypassCandidates.withIndex()) {
                if (!alive()) throw java.io.IOException("отменено")
                if (idx > 0 && ruExitNow() && hasSecondNow()) break
                testedProxyKeys.add("${proxy.ip}:${proxy.port}")
                val profs = when {
                    quickBypass -> bypassProfiles.take(3)
                    fastBypass -> bypassProfiles.take(6)
                    idx == 0 -> bypassProfiles
                    else -> bypassProfiles.take(6)
                }
                for (batch in profs.chunked(3)) {
                    if (!alive()) throw java.io.IOException("отменено")
                    val outcome = raceOperaBatch(
                        items = batch,
                        timeoutMs = 4_800,
                        alive = alive,
                        shouldAbortBatch = { it is dev.warpscout.core.opera.OperaAuthException },
                        staggerMs = 80L,
                    ) { prof, bkt ->
                        val d = operaDialer(
                            viaWarp = true,
                            splitter = splitter,
                            fullTunnel = fullTunnel,
                            tunRoutes = tunRoutes,
                            vpnActive = vpnActive,
                            trick = prof.trick,
                            socketBucket = bkt,
                            lane = 0,
                            isAlive = alive,
                        )
                        dev.warpscout.core.opera.OperaProxyClient.probe(
                            proxy = proxy,
                            session = active,
                            dialer = d,
                            timeoutMs = 4_800,
                            sniOverride = prof.sniOverride,
                            isAlive = alive,
                        )
                    }
                    val win = outcome.winner
                    if (win != null) {
                        rememberWarpProfile(win.first.id)
                        operaWarpSecondSite = ""
                        return OperaWarpChoice(active, win.second, lane = 0, profile = win.first, apiTrick = apiTrick)
                    }
                    if (outcome.abortedBy is dev.warpscout.core.opera.OperaAuthException) {
                        bypassAuth407 = true
                        break
                    }
                    for ((p, e) in outcome.errors) {
                        if (!loggedConnectErr && e is dev.warpscout.core.opera.OperaConnectException) {
                            loggedConnectErr = true
                            TunnelDebug.stage("Opera VPN (через WARP${siteNoteNow()}): ${proxy.endpointLabel()} прошёл TLS (${p.id}), но отклонил CONNECT: ${shortOperaError(e, 160)}")
                        }
                        if (idx == 0) {
                            if (e is dev.warpscout.core.dpi.TrickSender.Unsupported) unsup.add(p.id)
                            else errs.add(p.id to compactDirectErr(e))
                        }
                    }
                }
                if (bypassAuth407) break
            }

            if (bypassAuth407 && !authRetried && alive()) {
                authRetried = true
                refreshedAfterFail = true
                TunnelDebug.stage("Opera VPN: учётные данные устарели (407) — регистрирую заново")
                val res = obtainWarpOperaSession(reg, active, allowCachedRefresh = false, splitter, fullTunnel, tunRoutes, vpnActive, socketBucket, preferredLane = apiLane, alive = alive)
                session = putCachedOperaSession(res.session)
                apiLane = res.usedLane
                apiTrick = res.usedApiTrick
                testedProxyKeys.clear()
                continue
            }

            if (!alive()) throw java.io.IOException("отменено")
            if (errs.isNotEmpty() || unsup.isNotEmpty()) {
                lastBypassBreakdown = formatOperaProfileBreakdown(errs, unsup)
                TunnelDebug.stage("Opera VPN (через WARP${siteNoteNow()}): обход SNI/DPI внутри WARP не помог ($lastBypassBreakdown)")
            }

            // 4. Если WARP выходит в РФ и второй выход уже поднят — сразу пробуем второй выход до обновления API через РФ-WARP.
            if (ruExitNow() && hasSecondNow() && alive()) {
                val sk = sessionSecondKey(session)
                if (sk != triedSecondSessionKey) {
                    triedSecondSessionKey = sk
                    TunnelDebug.stage("Opera VPN: WARP${siteNoteNow()} режет Opera — пробую через ${secondLabel()}")
                    probeSecondLane(session)?.let {
                        if (operaWarpProfileId != null) rememberWarpProfile(null)
                        return it
                    }
                }
            }

            // Если сессия была из кэша — принудительно обновляем список IP (discover) и проверяем новые.
            if (!refreshedAfterFail && alive()) {
                refreshedAfterFail = true
                TunnelDebug.stage("Opera VPN (через WARP${siteNoteNow()}): кэшированный IP не ответил — обновляю список серверов")
                val prefApiLane = if (ruExitNow() && hasSecondNow()) 1 else 0
                val freshRes = runCatching {
                    obtainWarpOperaSession(reg, active, allowCachedRefresh = true, splitter, fullTunnel, tunRoutes, vpnActive, socketBucket, preferredLane = prefApiLane, alive = alive)
                }.getOrNull()
                if (freshRes != null) {
                    session = putCachedOperaSession(freshRes.session)
                    apiLane = freshRes.usedLane
                    apiTrick = freshRes.usedApiTrick
                    saveCachedOperaCidrs(session.proxies.map { it.ip })
                    // Если даже API ушёл через второй выход — сразу пробуем второй выход без повторного круга по WARP.
                    if (apiLane == 1 && hasSecondNow()) break
                    val hasNew = session.proxies.any { "${it.ip}:${it.port}" !in testedProxyKeys }
                    if (hasNew) continue
                }
            }
            break
        }

        // 5. Запасной путь через второй выход (Proton/WG, рукав 1), если он поднят.
        if (hasSecondNow() && alive()) {
            val sk = sessionSecondKey(session)
            if (sk != triedSecondSessionKey) {
                triedSecondSessionKey = sk
                TunnelDebug.stage("Opera VPN: WARP${siteNoteNow()} режет Opera — пробую через ${secondLabel()}")
                probeSecondLane(session)?.let {
                    if (ruExitNow() && operaWarpProfileId != null) rememberWarpProfile(null)
                    return it
                }
            }
        }

        val ruFinal = ruExitNow()
        val secFinal = hasSecondNow()
        val detail = lastBypassBreakdown.ifEmpty { lastPlainErr?.let { shortOperaError(it, 180) } ?: "нет ответа" }
        val hint = if (ruFinal && !secFinal) {
            " — смените точку WARP на зарубежную, включите второй выход или попробуйте «напрямую»"
        } else if (ruFinal) {
            " — выход WARP в РФ и второй выход не пропустили Opera"
        } else {
            ""
        }
        throw java.io.IOException("через WARP${siteNoteNow()} серверы Opera не ответили ($detail)$hint")
    }

    private fun obtainDirectOperaSessionAndProxy(
        region: String,
        cachedSession: dev.warpscout.core.opera.OperaSession?,
        forceRefresh: Boolean,
        splitter: TunDispatcher?,
        fullTunnel: Boolean,
        tunRoutes: ExitRouter?,
        vpnActive: () -> Boolean,
        socketBucket: MutableSet<Socket>,
        alive: () -> Boolean,
    ): OperaDirectChoice {
        ensureOperaCacheLoaded()
        val reg = dev.warpscout.core.opera.OperaApi.normalizeRegion(region)
        val settings = serviceSettings()
        val customSni = settings.operaFakeSni.trim()
        val rawProxy = settings.operaUpstreamProxy.trim()
        val upstreamProxy = if (rawProxy.isNotEmpty()) {
            dev.warpscout.core.opera.OperaUpstreamProxy.parse(rawProxy)
                ?: throw java.io.IOException("неверный формат внешнего прокси — укажите socks5://хост:порт или http://хост:порт")
        } else {
            null
        }
        val now = System.currentTimeMillis()
        val freshCutoff = dev.warpscout.core.opera.OperaApi.REFRESH_INTERVAL_MS - 300_000L

        // Режим через внешний прокси (ByeDPI 127.0.0.1:1080 или релей с «белым» IP).
        if (upstreamProxy != null) {
            val label = upstreamProxy.redactedLabel()
            TunnelDebug.stage("Opera VPN: подключаюсь напрямую через внешний прокси $label ($reg)")
            val pDialer = operaDialer(
                viaWarp = false,
                splitter = splitter,
                fullTunnel = fullTunnel,
                tunRoutes = tunRoutes,
                vpnActive = vpnActive,
                socketBucket = socketBucket,
                upstreamProxy = upstreamProxy,
            )
            var session: dev.warpscout.core.opera.OperaSession? = cachedSession?.takeIf {
                !forceRefresh && it.region == reg && it.proxies.isNotEmpty() && now - it.refreshedAtMs < freshCutoff
            }
            val api = dev.warpscout.core.opera.OperaApi(dialer = pDialer, timeoutMs = 8_000, log = { if (alive()) TunnelDebug.stage(it) })
            if (session == null) {
                session = putCachedOperaSession(api.refreshOrConnect(cachedSession, reg, attempts = 2, discoverRepeat = 3, isAlive = alive))
            }
            val sniCandidates = buildList {
                if (customSni.isNotEmpty() && dev.warpscout.core.opera.OperaTls.isValidHostname(customSni)) {
                    add(OperaDirectProfile("sni:$customSni", customSni, DpiTrick.PLAIN))
                }
                add(OperaDirectProfile("plain", null, DpiTrick.PLAIN))
                add(OperaDirectProfile("nosni", "", DpiTrick.PLAIN))
            }
            var lastErr: Exception? = null
            var retried = false
            while (true) {
                val active = session!!
                for (prof in sniCandidates) {
                    if (!alive()) throw java.io.IOException("отменено")
                    try {
                        val probe = dev.warpscout.core.opera.OperaProxyClient.probeFirstWorking(
                            session = active,
                            dialer = pDialer,
                            maxCandidates = 3,
                            timeoutMs = 8_000,
                            sniOverride = prof.sniOverride,
                            log = { if (alive()) TunnelDebug.stage(it) },
                            isAlive = alive,
                        )
                        return OperaDirectChoice(active, probe, prof, reg, viaProxyLabel = label, upstreamProxy = upstreamProxy)
                    } catch (_: dev.warpscout.core.opera.OperaAuthException) {
                        if (!retried && alive()) {
                            retried = true
                            session = putCachedOperaSession(api.connect(reg, attempts = 2, discoverRepeat = 3, isAlive = alive))
                            lastErr = null
                            break
                        }
                        throw java.io.IOException("прокси Opera отклонил авторизацию (407)")
                    } catch (e: Exception) {
                        lastErr = e
                    }
                }
                if (lastErr == null && retried) continue
                throw java.io.IOException("через $label не удалось подключиться к Opera (${lastErr?.let { shortOperaError(it, 150) } ?: "нет ответа"})")
            }
        }

        var lastFetchedRawEndpoints: Set<Pair<String, Int>> = emptySet()

        // Честный прямой режим (без «через WARP»): здесь никогда не было и больше не будет
        // запасного пути через WARP — ни для API и списка серверов, ни для прокси. Если API
        // напрямую не ответил, берём сохранённый список с диска (см. ветку allowStaleFallback
        // ниже — это явно пишется в журнал) либо падаем с понятной ошибкой.

        fun fetchSession(
            allowCachedRefresh: Boolean,
            targetRegion: String,
            allowStaleFallback: Boolean,
            discoverOtherRegions: Boolean = false,
        ): dev.warpscout.core.opera.OperaSession {
            lastFetchedRawEndpoints = emptySet()
            // Шаг 1: резолвим IPv4 API (api2.sec-tunnel.com; запасной api.sec-tunnel.com — только если api2 пуст)
            // и добавляем кэш с диска (GeoDNS может давать разные /24).
            val apiTargets = ArrayList<Pair<String, Inet4Address>>()
            val seenIp = HashSet<String>()
            for (apiHost in dev.warpscout.core.opera.OperaApi.ALT_API_HOSTS) {
                val addrs = resolveOperaHosts(apiHost, direct = true, vpnActive = vpnActive())
                for (a in addrs) {
                    val txt = a.hostAddress.orEmpty()
                    if (txt.isNotEmpty() && seenIp.add(txt)) {
                        apiTargets.add(apiHost to a)
                    }
                }
                if (apiTargets.isNotEmpty()) break
            }
            for (ip in operaCachedApiIps) {
                if (seenIp.add(ip)) {
                    val a = runCatching { InetAddress.getByName(ip) as? Inet4Address }.getOrNull() ?: continue
                    apiTargets.add(dev.warpscout.core.opera.OperaApi.API_HOST to a)
                }
            }
            val apiEndpoints = apiTargets.map { it.second.hostAddress!! to 443 }
            val apiTcp = probeOperaTcpWithSockets(
                endpoints = apiEndpoints,
                vpnActive = vpnActive,
                timeoutMs = 2_500,
                alive = alive,
                keepOpen = true,
                maxKept = 2,
                socketBucket = socketBucket,
            )
            var lastApiSummary = if (apiEndpoints.isEmpty()) "DNS не разрешил API" else "все IP API молчат по TCP"
            var sawApi801 = false
            var reachableCount = 0
            try {
                val reachableApi = apiTcp.rtts.entries.mapNotNull { (ep, rtt) ->
                    val pair = apiTargets.firstOrNull { it.second.hostAddress == ep.first } ?: return@mapNotNull null
                    Triple(pair.first, pair.second, rtt)
                }
                reachableCount = reachableApi.size
                val deadApi = apiEndpoints.filter { it !in apiTcp.rtts }.map { it.first }
                val okStr = reachableApi.joinToString(", ") { "${it.second.hostAddress} ${it.third} мс" }.ifEmpty { "нет" }
                val deadStr = if (deadApi.isNotEmpty()) "; молчат: ${deadApi.take(6).joinToString(", ")}" else ""
                if (alive()) TunnelDebug.stage("Opera VPN (напрямую): API TCP ${reachableApi.size}/${apiEndpoints.size} ($okStr$deadStr)")

                val tricks = operaDirectApiTricks()
                val rememberedApiId = currentDirectApiTrickId()
                val batches = ArrayList<List<DpiTrick>>()
                if (rememberedApiId != null && tricks.isNotEmpty()) {
                    batches.add(listOf(tricks.first()))
                    batches.addAll(tricks.drop(1).chunked(3))
                } else {
                    batches.addAll(tricks.chunked(3))
                }

                for ((apiHost, apiAddr, _) in reachableApi.take(2)) {
                    if (!alive()) throw java.io.IOException("отменено")
                    val apiIp = apiAddr.hostAddress!!
                    val errNotes = ArrayList<Pair<String, String>>()
                    val unsupNotes = ArrayList<String>()
                    for (batch in batches) {
                        if (!alive()) throw java.io.IOException("отменено")
                        val outcome = raceOperaBatch(
                            items = batch,
                            timeoutMs = 4_500,
                            alive = alive,
                            shouldAbortBatch = { it is dev.warpscout.core.opera.OperaApiException && it.code == 801L },
                            staggerMs = 80L,
                        ) { trick, bkt ->
                            val d = operaDialer(
                                viaWarp = false,
                                splitter = splitter,
                                fullTunnel = fullTunnel,
                                tunRoutes = tunRoutes,
                                vpnActive = vpnActive,
                                trick = trick,
                                socketBucket = bkt,
                                fixedAddr = apiAddr,
                                preOpened = { apiTcp.claim(apiIp to 443) },
                                isAlive = alive,
                            )
                            val api = dev.warpscout.core.opera.OperaApi(dialer = d, apiHost = apiHost, timeoutMs = 4_500, log = {})
                            val base = getCachedOperaSession(targetRegion) ?: cachedSession?.takeIf { it.region == targetRegion }
                            if (allowCachedRefresh && base != null) {
                                api.refreshOrConnect(base, targetRegion, attempts = 1, discoverRepeat = 3, isAlive = alive)
                            } else {
                                api.connect(targetRegion, attempts = 1, retryDelayMs = 300L, discoverRepeat = 3, isAlive = alive)
                            }
                        }
                        val win = outcome.winner
                        if (win != null) {
                            rememberDirectApiTrick(win.first.id)
                            val rawEps = LinkedHashSet<Pair<String, Int>>()
                            fun addRaw(list: List<dev.warpscout.core.opera.OperaProxy>) {
                                for (p in list) {
                                    for (pt in p.allPorts.ifEmpty { listOf(p.port) }) rawEps.add(p.ip to pt)
                                }
                            }
                            addRaw(win.second.proxies)
                            val stored = putCachedOperaSession(win.second)
                            val ipSample = win.second.proxies.take(6).joinToString(", ") { it.ip }
                            val ipPart = if (ipSample.isNotEmpty()) " [$ipSample]" else ""
                            val geo = win.second.passwordCountryHint()
                            val geoPart = if (geo.isNotEmpty()) ", geo=$geo" else ""
                            val extraParts = ArrayList<String>()
                            if (discoverOtherRegions && alive()) {
                                val extraDialer = operaDialer(
                                    viaWarp = false,
                                    splitter = splitter,
                                    fullTunnel = fullTunnel,
                                    tunRoutes = tunRoutes,
                                    vpnActive = vpnActive,
                                    trick = win.first,
                                    socketBucket = socketBucket,
                                    fixedAddr = apiAddr,
                                    isAlive = alive,
                                )
                                val extraApi = dev.warpscout.core.opera.OperaApi(dialer = extraDialer, apiHost = apiHost, timeoutMs = 4_500, log = {})
                                for (otherReg in dev.warpscout.core.opera.OperaApi.REGIONS) {
                                    if (otherReg == targetRegion || !alive()) continue
                                    runCatching { Thread.sleep(350L) }
                                    if (!alive()) break
                                    try {
                                        val list = extraApi.discoverRegion(win.second, otherReg, repeat = 1)
                                        if (list.isNotEmpty()) {
                                            addRaw(list)
                                            putCachedOperaSession(win.second.copy(region = otherReg, proxies = list))
                                            saveCachedOperaCidrs(list.map { it.ip })
                                            extraParts.add("$otherReg:[${list.take(4).joinToString(", ") { it.ip }}]")
                                        }
                                    } catch (e: Exception) {
                                        if (e is dev.warpscout.core.opera.OperaApiException && e.code == 801L) break
                                    }
                                }
                            }
                            lastFetchedRawEndpoints = rawEps
                            val extraNote = if (extraParts.isNotEmpty()) "; также ${extraParts.joinToString(", ")}" else ""
                            if (alive()) {
                                TunnelDebug.stage("Opera VPN (напрямую): API $apiHost ($apiIp) ответил (${win.first.id}$geoPart, серверов: ${win.second.proxies.size}$ipPart, в кэше: ${stored.proxies.size}$extraNote)")
                            }
                            return stored
                        }
                        if (outcome.abortedBy is dev.warpscout.core.opera.OperaApiException) {
                            sawApi801 = true
                            errNotes.add("api" to "API-801")
                            break
                        }
                        for ((t, e) in outcome.errors) {
                            if (e is dev.warpscout.core.dpi.TrickSender.Unsupported) unsupNotes.add(t.id)
                            else errNotes.add(t.id to compactDirectErr(e))
                        }
                    }
                    if (errNotes.isNotEmpty() || unsupNotes.isNotEmpty()) {
                        lastApiSummary = "$apiIp: ${formatOperaProfileBreakdown(errNotes, unsupNotes)}"
                    }
                    if (sawApi801) break
                }
            } finally {
                apiTcp.closeUnused()
            }

            if (!alive()) throw java.io.IOException("отменено")

            if (allowStaleFallback) {
                val stale = cachedSession?.takeIf { it.proxies.isNotEmpty() }
                    ?: getCachedOperaSession(targetRegion)?.takeIf { it.proxies.isNotEmpty() }
                    ?: operaSessions.values.firstOrNull { it.proxies.isNotEmpty() }
                if (stale != null) {
                    TunnelDebug.stage(
                        "Opera VPN (напрямую): API не ответил ($lastApiSummary) — использую сохранённый список серверов с диска " +
                            "(${stale.region}: ${stale.proxies.size}; новый список через прямой API не получен)"
                    )
                    return stale
                }
            }
            val hint = if (reachableCount == 0) {
                "блокировка по IP на сети"
            } else if (sawApi801) {
                "временный лимит API Opera (801), повторите через минуту"
            } else {
                "DPI режет TLS к API"
            }
            throw java.io.IOException("API Opera напрямую не ответил ($lastApiSummary; $hint) — включите WARP или укажите внешний прокси")
        }

        var fetchedFreshThisRun = false
        var session: dev.warpscout.core.opera.OperaSession? = cachedSession?.takeIf {
            !forceRefresh && it.region == reg && it.proxies.isNotEmpty() && now - it.refreshedAtMs < freshCutoff
        }
        if (session == null) {
            fetchedFreshThisRun = true
            session = fetchSession(
                allowCachedRefresh = !forceRefresh,
                targetRegion = reg,
                allowStaleFallback = true,
                discoverOtherRegions = true,
            )
        }
        saveCachedOperaCidrs(session.proxies.map { it.ip })

        fun expandEndpoints(s: dev.warpscout.core.opera.OperaSession): List<dev.warpscout.core.opera.OperaProxy> {
            val out = LinkedHashMap<String, dev.warpscout.core.opera.OperaProxy>()
            for (p in s.proxies) {
                for (port in p.allPorts.ifEmpty { listOf(p.port) }) {
                    val wp = p.withPort(port)
                    out.putIfAbsent("${wp.ip}:${wp.port}", wp)
                }
            }
            return ArrayList(out.values)
        }

        val testedEndpoints = HashSet<Pair<String, Int>>()
        val tlsDeadEndpoints = HashSet<Pair<String, Int>>()
        val connectErrEndpoints = LinkedHashSet<Pair<String, Int>>()
        var foreignTriedAndFailed = false
        var bestTlsErr: java.io.IOException? = null
        var bestConnectErr: java.io.IOException? = null
        var prevConnectErr: java.io.IOException? = null
        var sawConnectErr: dev.warpscout.core.opera.OperaConnectException? = null
        var lastWorkingTlsProfileId: String? = null
        var freshRetestAfterConnectErr = false
        var firstSeenEp = ""
        var authRetried = false
        var effectiveRegion = reg
        var sweepStartMs = System.currentTimeMillis()
        var tcpSweepRetried = false

        fun reopenFreshEndpoints(hasConnect: Boolean) {
            testedEndpoints.removeAll(lastFetchedRawEndpoints)
            if (hasConnect) {
                connectErrEndpoints.firstOrNull { it !in tlsDeadEndpoints }?.let { testedEndpoints.remove(it) }
            }
            testedEndpoints.addAll(tlsDeadEndpoints)
            tcpSweepRetried = false
        }

        fun tryPlainProfile(
            proxy: dev.warpscout.core.opera.OperaProxy,
            sess: dev.warpscout.core.opera.OperaSession,
            winProf: OperaDirectProfile,
            winProbe: dev.warpscout.core.opera.OperaProbeResult,
        ): Pair<OperaDirectProfile, dev.warpscout.core.opera.OperaProbeResult> {
            if (!alive() || winProf.sniOverride == null || !isLowTtlOperaTrick(winProf.trick)) {
                return winProf to winProbe
            }
            val plainId = if (winProf.sniOverride.isEmpty()) "nosni" else "sni:${winProf.sniOverride}"
            val plainProf = OperaDirectProfile(plainId, winProf.sniOverride, DpiTrick.PLAIN)
            for (attempt in 0 until 2) {
                if (!alive()) break
                try {
                    val d = operaDialer(
                        viaWarp = false,
                        splitter = splitter,
                        fullTunnel = fullTunnel,
                        tunRoutes = tunRoutes,
                        vpnActive = vpnActive,
                        trick = DpiTrick.PLAIN,
                        socketBucket = socketBucket,
                        isAlive = alive,
                    )
                    val p = dev.warpscout.core.opera.OperaProxyClient.probe(
                        proxy = proxy,
                        session = sess,
                        dialer = d,
                        timeoutMs = 3_200,
                        sniOverride = plainProf.sniOverride,
                        isAlive = alive,
                    )
                    TunnelDebug.stage("Opera VPN (напрямую): понижаю ${winProf.id} -> ${plainProf.id} (без TTL-трюков)")
                    return plainProf to p
                } catch (e: Exception) {
                    if (!alive() || !dev.warpscout.core.opera.OperaUpstreamPool.isTransientTcpConnectError(e)) break
                    runCatching { Thread.sleep(120L) }
                }
            }
            return winProf to winProbe
        }

        fun buildLiveProxies(
            winner: dev.warpscout.core.opera.OperaProxy,
            finalSession: dev.warpscout.core.opera.OperaSession,
            tcpRtts: Map<Pair<String, Int>, Int>,
        ): List<dev.warpscout.core.opera.OperaProxy> {
            val bad502 = recentOpera502Set(finalSession.login)
            val others = finalSession.proxies.filter { p ->
                (p.ip != winner.ip || p.port != winner.port) &&
                    "${p.ip}:${p.port}" !in bad502 &&
                    (p.ip to p.port) !in tlsDeadEndpoints
            }
            val reach = others.filter { (it.ip to it.port) in tcpRtts }
                .sortedBy { tcpRtts[it.ip to it.port] ?: Int.MAX_VALUE }
            val rest = others.filter { (it.ip to it.port) !in tcpRtts }
            return listOf(winner) + reach + rest
        }

        while (true) {
            val active = session!!
            val primaryReg = if (freshRetestAfterConnectErr) active.region else reg
            // Собираем все непроверенные IP по ВСЕМ регионам (приоритетный регион — первый) и проверяем их одним параллельным TCP-залпом.
            val regionOrder = buildList {
                add(primaryReg)
                if (reg != primaryReg) add(reg)
                for (r in dev.warpscout.core.opera.OperaApi.REGIONS) if (r != primaryReg && r != reg) add(r)
            }
            val allCandidates = ArrayList<Triple<String, dev.warpscout.core.opera.OperaSession, dev.warpscout.core.opera.OperaProxy>>()
            val seenEp = HashSet<Pair<String, Int>>(testedEndpoints)
            for (r in regionOrder) {
                val cs = if (r == active.region) active else getCachedOperaSession(r) ?: continue
                for (p in expandEndpoints(cs)) {
                    val key = p.ip to p.port
                    if (seenEp.add(key)) {
                        allCandidates.add(Triple(r, cs, p))
                    }
                }
            }
            if (firstSeenEp.isEmpty()) {
                firstSeenEp = allCandidates.firstOrNull()?.third?.endpointLabel() ?: reg
            }
            if (allCandidates.isEmpty()) {
                if (!fetchedFreshThisRun && alive()) {
                    fetchedFreshThisRun = true
                    val hasConnect = sawConnectErr != null
                    val target = if (hasConnect) effectiveRegion else reg
                    TunnelDebug.stage("Opera VPN (напрямую): кэшированные IP $target исчерпаны — запрашиваю свежий список через API")
                    val fresh = runCatching {
                        fetchSession(allowCachedRefresh = !hasConnect, targetRegion = target, allowStaleFallback = false, discoverOtherRegions = true)
                    }.getOrNull()
                    if (fresh != null) {
                        if (hasConnect) {
                            prevConnectErr = bestConnectErr
                            bestConnectErr = null
                            bestTlsErr = null
                            sawConnectErr = null
                            freshRetestAfterConnectErr = true
                            sweepStartMs = System.currentTimeMillis()
                        }
                        reopenFreshEndpoints(hasConnect)
                        session = fresh
                        saveCachedOperaCidrs(fresh.proxies.map { it.ip })
                        continue
                    }
                }
                (bestConnectErr ?: prevConnectErr ?: bestTlsErr)?.let { throw it }
                throw java.io.IOException("все IP Opera молчат по TCP (0/${testedEndpoints.size}, напр. $firstSeenEp) — блокировка по IP на сети; используйте «через WARP» или внешний прокси")
            }

            val tcpRes = probeOperaTcpWithSockets(
                endpoints = allCandidates.map { it.third.ip to it.third.port },
                vpnActive = vpnActive,
                timeoutMs = 2_000,
                alive = alive,
                keepOpen = true,
                maxKept = 6,
                socketBucket = socketBucket,
            )
            for (c in allCandidates) testedEndpoints.add(c.third.ip to c.third.port)

            try {
                if (!alive()) throw java.io.IOException("отменено")
                val primaryCands = allCandidates.filter { it.first == primaryReg }
                val primaryReachable = tcpRes.rtts.entries.mapNotNull { (ep, rtt) ->
                    val hit = primaryCands.firstOrNull { it.third.ip == ep.first && it.third.port == ep.second } ?: return@mapNotNull null
                    Triple(hit.first, hit.third, rtt)
                }
                val fallbackReachable = tcpRes.rtts.entries.mapNotNull { (ep, rtt) ->
                    val hit = allCandidates.firstOrNull { it.first != primaryReg && it.third.ip == ep.first && it.third.port == ep.second } ?: return@mapNotNull null
                    Triple(hit.first, hit.third, rtt)
                }
                val deadSample = allCandidates
                    .filter { (it.third.ip to it.third.port) !in tcpRes.rtts }
                    .map { it.third.endpointLabel() }
                    .take(8)
                    .joinToString(", ")

                if (primaryReachable.isEmpty() && fallbackReachable.isEmpty()) {
                    if (!tcpSweepRetried && alive()) {
                        tcpSweepRetried = true
                        for (c in allCandidates) testedEndpoints.remove(c.third.ip to c.third.port)
                        TunnelDebug.stage("Opera VPN (напрямую): TCP-проверка 0/${allCandidates.size} — повторяю через 0.6 с")
                        runCatching { Thread.sleep(600L) }
                        if (alive()) continue
                    }
                    TunnelDebug.stage("Opera VPN (напрямую): TCP-проверка 0/${allCandidates.size} доступны (молчат: $deadSample)")
                    if (!fetchedFreshThisRun && alive()) {
                        fetchedFreshThisRun = true
                        TunnelDebug.stage("Opera VPN (напрямую): кэшированные IP молчат — пробую получить свежие через API")
                        val fresh = runCatching {
                            fetchSession(allowCachedRefresh = true, targetRegion = primaryReg, allowStaleFallback = false, discoverOtherRegions = true)
                        }.getOrNull()
                        if (fresh != null) {
                            reopenFreshEndpoints(hasConnect = false)
                            session = fresh
                            saveCachedOperaCidrs(fresh.proxies.map { it.ip })
                            continue
                        }
                    }
                    (bestConnectErr ?: prevConnectErr ?: bestTlsErr)?.let { throw it }
                    throw java.io.IOException("все IP Opera молчат по TCP (0/${testedEndpoints.size}, напр. $firstSeenEp) — блокировка по IP на сети; используйте «через WARP» или внешний прокси")
                }

                val reachableRaw = if (primaryReachable.isNotEmpty()) {
                    effectiveRegion = primaryReg
                    val okStr = primaryReachable.joinToString(", ") { "${it.second.endpointLabel()} ${it.third} мс" }
                    val fbStr = if (fallbackReachable.isNotEmpty()) {
                        val fbList = fallbackReachable.take(4).joinToString(", ") { "${it.first}:${it.second.endpointLabel()} ${it.third} мс" }
                        "; запасные (${fallbackReachable.size}): $fbList"
                    } else ""
                    val deadStr = if (deadSample.isNotEmpty()) "; молчат: $deadSample" else ""
                    TunnelDebug.stage("Opera VPN (напрямую): TCP-проверка $primaryReg ${primaryReachable.size}/${primaryCands.size} (всего ${allCandidates.size}: $okStr$fbStr$deadStr)")
                    primaryReachable + fallbackReachable
                } else {
                    effectiveRegion = fallbackReachable.first().first
                    val okStr = fallbackReachable.joinToString(", ") { "${it.second.endpointLabel()} ${it.third} мс" }
                    val deadStr = if (deadSample.isNotEmpty()) "; молчат: $deadSample" else ""
                    TunnelDebug.stage("Opera VPN (напрямую): $primaryReg молчит по TCP (0/${primaryCands.size}), запасной $effectiveRegion ответил ($okStr$deadStr)")
                    fallbackReachable
                }
                // Свежие IP, только что выданные API, пробуем раньше ранее давших HTTP 502 (вкл. кэш 502 для текущего токена).
                val known502 = recentOpera502Set(active.login)
                fun isBad502(p: dev.warpscout.core.opera.OperaProxy): Boolean =
                    (p.ip to p.port) in connectErrEndpoints || "${p.ip}:${p.port}" in known502
                val reachable = if (lastFetchedRawEndpoints.isNotEmpty() || connectErrEndpoints.isNotEmpty() || known502.isNotEmpty()) {
                    val freshFirst = reachableRaw.filter { (it.second.ip to it.second.port) in lastFetchedRawEndpoints && !isBad502(it.second) }
                    val other = reachableRaw.filter { (it.second.ip to it.second.port) !in lastFetchedRawEndpoints && !isBad502(it.second) }
                    val prev502 = reachableRaw.filter { isBad502(it.second) }
                    freshFirst + other + prev502
                } else {
                    reachableRaw
                }

                // Шаг 3: на доступных по TCP прокси перебираем профили SNI + DPI (строгая проверка TLS сохраняется).
                val profiles = operaDirectProxyProfiles(customSni)
                val prioritizeFirst = customSni.isNotEmpty() || currentDirectProxyProfileId() != null
                val seenSubnets = HashSet<String>()
                var sawAuth407 = false
                val maxIps = 6
                val cappedReachable = reachable.take(maxIps)

                for ((ipIdx, item) in cappedReachable.withIndex()) {
                    if (!alive()) throw java.io.IOException("отменено")
                    val (proxyReg, proxy, _) = item
                    val elapsed = System.currentTimeMillis() - sweepStartMs
                    if (ipIdx > 0 && elapsed > 80_000L) break
                    val subnet = proxy.ip.substringBeforeLast('.', proxy.ip)
                    val isNewSubnet = seenSubnets.add(subnet)
                    val baseProfiles = when {
                        freshRetestAfterConnectErr -> profiles.take(10)
                        ipIdx == 0 || (isNewSubnet && elapsed < 40_000L) -> profiles
                        else -> profiles.take(12)
                    }
                    val profilesForIp = lastWorkingTlsProfileId?.let { wid ->
                        val hit = profiles.firstOrNull { it.id == wid }
                        if (hit != null && baseProfiles.firstOrNull()?.id != wid) {
                            listOf(hit) + baseProfiles.filter { it.id != wid }
                        } else {
                            baseProfiles
                        }
                    } ?: baseProfiles
                    val regBase = getCachedOperaSession(proxyReg) ?: active
                    val workingSession = regBase.copy(
                        region = proxyReg,
                        email = active.email,
                        subscriberPassword = active.subscriberPassword,
                        deviceHash = active.deviceHash,
                        assignedDeviceId = active.assignedDeviceId,
                        login = active.login,
                        password = active.password,
                    )

                    val ipErrs = ArrayList<Pair<String, String>>(profilesForIp.size)
                    val ipUnsup = ArrayList<String>()
                    var ipConnectErr: dev.warpscout.core.opera.OperaConnectException? = null
                    var ipConnectProf: OperaDirectProfile? = null
                    val ipStartMs = System.currentTimeMillis()
                    var ipTimeouts = 0
                    var ipTcpDrops = 0
                    var earlyAborted = false
                    var cursor = 0
                    var batchSize = 3
                    var usedSingleFirst = false
                    while (cursor < profilesForIp.size) {
                        if (!alive()) throw java.io.IOException("отменено")
                        val take = if (!usedSingleFirst && ((prioritizeFirst && ipIdx == 0) || lastWorkingTlsProfileId != null)) {
                            usedSingleFirst = true
                            1
                        } else {
                            batchSize
                        }
                        val batch = profilesForIp.subList(cursor, minOf(cursor + take, profilesForIp.size))
                        cursor += batch.size
                        val outcome = raceOperaBatch(
                            items = batch,
                            timeoutMs = 4_500,
                            alive = alive,
                            shouldAbortBatch = {
                                it is dev.warpscout.core.opera.OperaAuthException ||
                                    (it is dev.warpscout.core.opera.OperaConnectException && it.statusCode != 421)
                            },
                            staggerMs = 80L,
                        ) { profile, bkt ->
                            val d = operaDialer(
                                viaWarp = false,
                                splitter = splitter,
                                fullTunnel = fullTunnel,
                                tunRoutes = tunRoutes,
                                vpnActive = vpnActive,
                                trick = profile.trick,
                                socketBucket = bkt,
                                preOpened = { tcpRes.claim(proxy.ip to proxy.port) },
                                isAlive = alive,
                            )
                            dev.warpscout.core.opera.OperaProxyClient.probe(
                                proxy = proxy,
                                session = workingSession,
                                dialer = d,
                                timeoutMs = 4_500,
                                sniOverride = profile.sniOverride,
                                isAlive = alive,
                            )
                        }
                        val win = outcome.winner
                        if (win != null) {
                            val (finalProf, finalProbe) = tryPlainProfile(proxy, workingSession, win.first, win.second)
                            rememberDirectProxyProfile(finalProf.id)
                            clearOpera502(workingSession.login, proxy.ip, proxy.port)
                            val ordered = listOf(proxy) + workingSession.proxies.filter { it.ip != proxy.ip || it.port != proxy.port }
                            val finalSession = putCachedOperaSession(workingSession.copy(region = proxyReg, proxies = ordered))
                            val live = buildLiveProxies(proxy, finalSession, tcpRes.rtts)
                            return OperaDirectChoice(finalSession, finalProbe, finalProf, proxyReg, liveProxies = live)
                        }
                        if (outcome.abortedBy is dev.warpscout.core.opera.OperaAuthException ||
                            outcome.errors.any { it.second is dev.warpscout.core.opera.OperaAuthException }
                        ) {
                            sawAuth407 = true
                            break
                        }
                        var tcpDrops = 0
                        var batchConnect: Pair<OperaDirectProfile, dev.warpscout.core.opera.OperaConnectException>? = null
                        for ((prof, e) in outcome.errors) {
                            if (e is dev.warpscout.core.dpi.TrickSender.Unsupported) {
                                ipUnsup.add(prof.id)
                            } else {
                                if (batchConnect == null && e is dev.warpscout.core.opera.OperaConnectException) {
                                    batchConnect = prof to e
                                }
                                val tag = compactDirectErr(e)
                                if (tag == "tcp-drop") {
                                    tcpDrops++
                                    ipTcpDrops++
                                } else if (tag == "timeout") {
                                    ipTimeouts++
                                }
                                ipErrs.add(prof.id to tag)
                            }
                        }
                        if (batchConnect != null) {
                            val (cProf, ce) = batchConnect
                            lastWorkingTlsProfileId = cProf.id
                            if (ipConnectErr == null) {
                                ipConnectErr = ce
                                ipConnectProf = cProf
                            }
                            // TLS и обход DPI уже сработали — не тратим десятки секунд на остальные профили этого же IP.
                            if (ce.statusCode != 421) break
                        }
                        // Если 14–16 разных профилей (вкл. SNI-перебор и disorder) или ≥26 с дали только timeout/tcp-drop
                        // без единого ответа TLS/HTTP — адрес почти наверняка режется целиком по IP:443.
                        if (ipConnectErr == null && cursor < profilesForIp.size && ipErrs.size >= 14 &&
                            (ipErrs.size >= 16 || System.currentTimeMillis() - ipStartMs >= 26_000L) &&
                            ipTimeouts >= 4 && ipTimeouts + ipTcpDrops == ipErrs.size
                        ) {
                            earlyAborted = true
                            break
                        }
                        // Если на одном IP 2+ из 3 соединений упали на TCP SYN — снижаем залп до 2.
                        if (batch.size >= 3 && tcpDrops >= 2) {
                            batchSize = 2
                        }
                    }
                    if (!alive()) throw java.io.IOException("отменено")
                    if (sawAuth407) {
                        effectiveRegion = proxyReg
                        break
                    }
                    val ce = ipConnectErr
                    if (ce != null) {
                        connectErrEndpoints.add(proxy.ip to proxy.port)
                        if (ce.statusCode == 502) recordOpera502(workingSession.login, proxy.ip, proxy.port)
                        if (sawConnectErr == null) sawConnectErr = ce
                        val cProf = ipConnectProf
                        var foreignNote = ""
                        if (ce.statusCode == 502 && !foreignTriedAndFailed && cProf != null && alive()) {
                            val f = operaForeignSession?.takeIf {
                                it.login.isNotEmpty() && it.password.isNotEmpty() &&
                                    it.login != workingSession.login &&
                                    System.currentTimeMillis() - it.refreshedAtMs < dev.warpscout.core.opera.OperaApi.REFRESH_INTERVAL_MS
                            }
                            if (f != null) {
                                val fGeo = f.passwordCountryHint()
                                val fGeoPrefix = if (fGeo.isNotEmpty()) "geo=$fGeo, " else ""
                                val fSess = workingSession.copy(
                                    email = f.email,
                                    subscriberPassword = f.subscriberPassword,
                                    deviceHash = f.deviceHash,
                                    assignedDeviceId = f.assignedDeviceId,
                                    login = f.login,
                                    password = f.password,
                                    refreshedAtMs = f.refreshedAtMs,
                                )
                                try {
                                    val fd = operaDialer(
                                        viaWarp = false,
                                        splitter = splitter,
                                        fullTunnel = fullTunnel,
                                        tunRoutes = tunRoutes,
                                        vpnActive = vpnActive,
                                        trick = cProf.trick,
                                        socketBucket = socketBucket,
                                        isAlive = alive,
                                    )
                                    val fProbe = dev.warpscout.core.opera.OperaProxyClient.probe(
                                        proxy = proxy,
                                        session = fSess,
                                        dialer = fd,
                                        timeoutMs = 4_500,
                                        sniOverride = cProf.sniOverride,
                                        isAlive = alive,
                                    )
                                    val (finalProf, finalProbe) = tryPlainProfile(proxy, fSess, cProf, fProbe)
                                    rememberDirectProxyProfile(finalProf.id)
                                    clearOpera502(fSess.login, proxy.ip, proxy.port)
                                    TunnelDebug.stage("Opera VPN (напрямую): ${proxy.endpointLabel()} прошёл с зарубежной сессией ($fGeoPrefix${finalProf.id})")
                                    val ordered = listOf(proxy) + fSess.proxies.filter { it.ip != proxy.ip || it.port != proxy.port }
                                    val finalSession = putCachedOperaSession(fSess.copy(region = proxyReg, proxies = ordered))
                                    val live = buildLiveProxies(proxy, finalSession, tcpRes.rtts)
                                    return OperaDirectChoice(finalSession, finalProbe, finalProf, proxyReg, liveProxies = live)
                                } catch (fe: dev.warpscout.core.opera.OperaConnectException) {
                                    if (!alive()) throw java.io.IOException("отменено")
                                    if (fe.statusCode == 502) recordOpera502(fSess.login, proxy.ip, proxy.port)
                                    foreignTriedAndFailed = true
                                    val fGeoParen = if (fGeo.isNotEmpty()) " (geo=$fGeo)" else ""
                                    foreignNote = "; с зарубежной сессией$fGeoParen тоже HTTP ${fe.statusCode}"
                                } catch (_: Exception) {
                                    if (!alive()) throw java.io.IOException("отменено")
                                }
                            }
                        }
                        val msg = shortOperaError(ce, 160)
                        val profLbl = cProf?.id ?: "?"
                        val geo = workingSession.passwordCountryHint()
                        val geoTag = if (geo.isNotEmpty()) ", geo=$geo" else ""
                        val nextHint = if (ipIdx + 1 < cappedReachable.size) " — перехожу к следующему IP" else ""
                        TunnelDebug.stage("Opera VPN (напрямую): ${proxy.endpointLabel()} прошёл TLS ($profLbl$geoTag), но прокси отклонил CONNECT: $msg$foreignNote$nextHint")
                        if (bestConnectErr == null) {
                            bestConnectErr = java.io.IOException("прокси ${proxy.endpointLabel()} прошёл TLS ($profLbl$geoTag), но ответил HTTP ${ce.statusCode} ($msg$foreignNote) — используйте «через WARP» или внешний прокси")
                        }
                    } else {
                        if (ipErrs.size >= 12) tlsDeadEndpoints.add(proxy.ip to proxy.port)
                        val breakdown = formatOperaProfileBreakdown(ipErrs, ipUnsup)
                        val abortNote = if (earlyAborted) "; ранний выход — IP:443 режется целиком" else ""
                        TunnelDebug.stage("Opera VPN (напрямую): ${proxy.endpointLabel()} открыл TCP, но $cursor/${profilesForIp.size} профилей TLS/SNI/DPI не прошли ($breakdown$abortNote)")
                        if (bestTlsErr == null) {
                            bestTlsErr = java.io.IOException("прокси ${proxy.endpointLabel()} отвечает по TCP, но TLS/SNI режется ($breakdown) — используйте «через WARP» или внешний прокси")
                        }
                    }
                }

                if (sawAuth407 && !authRetried && alive()) {
                    authRetried = true
                    fetchedFreshThisRun = true
                    testedEndpoints.clear()
                    testedEndpoints.addAll(tlsDeadEndpoints)
                    bestTlsErr = null
                    prevConnectErr = bestConnectErr
                    bestConnectErr = null
                    sawConnectErr = null
                    sweepStartMs = System.currentTimeMillis()
                    TunnelDebug.stage("Opera VPN (напрямую): учётные данные устарели (407) — обновляю")
                    session = fetchSession(allowCachedRefresh = false, targetRegion = effectiveRegion, allowStaleFallback = false, discoverOtherRegions = true)
                    saveCachedOperaCidrs(session!!.proxies.map { it.ip })
                    continue
                }
            } finally {
                tcpRes.closeUnused()
            }

            if (!fetchedFreshThisRun && alive()) {
                fetchedFreshThisRun = true
                val ce = sawConnectErr
                if (ce != null) {
                    TunnelDebug.stage("Opera VPN (напрямую): прокси прошли TLS, но отклонили CONNECT (HTTP ${ce.statusCode}) — регистрирую свежую сессию напрямую через API ($effectiveRegion)")
                    val fresh = runCatching {
                        fetchSession(allowCachedRefresh = false, targetRegion = effectiveRegion, allowStaleFallback = false, discoverOtherRegions = true)
                    }.getOrNull()
                    if (fresh != null) {
                        prevConnectErr = bestConnectErr
                        bestConnectErr = null
                        bestTlsErr = null
                        sawConnectErr = null
                        freshRetestAfterConnectErr = true
                        reopenFreshEndpoints(hasConnect = true)
                        sweepStartMs = System.currentTimeMillis()
                        session = fresh
                        saveCachedOperaCidrs(fresh.proxies.map { it.ip })
                        continue
                    }
                } else {
                    TunnelDebug.stage("Opera VPN (напрямую): текущие кэшированные IP не прошли TLS — пробую получить свежие через API")
                    val fresh = runCatching {
                        fetchSession(allowCachedRefresh = true, targetRegion = primaryReg, allowStaleFallback = false, discoverOtherRegions = true)
                    }.getOrNull()
                    if (fresh != null) {
                        reopenFreshEndpoints(hasConnect = false)
                        session = fresh
                        saveCachedOperaCidrs(fresh.proxies.map { it.ip })
                        continue
                    }
                }
            }

            throw bestConnectErr ?: prevConnectErr ?: bestTlsErr ?: java.io.IOException("все IP Opera молчат по TCP (0/${testedEndpoints.size}, напр. $firstSeenEp) — блокировка по IP на сети; используйте «через WARP» или внешний прокси")
        }
    }

    private fun runOperaExit(
        lane: PacketQueueIn,
        tunOut: OutputStream,
        splitter: TunDispatcher,
        region: String,
        viaWarp: Boolean,
        fullTunnel: Boolean,
        tunRoutes: ExitRouter?,
        handshake: CountDownLatch,
        tunMtu: Int = 1280,
        alive: () -> Boolean,
    ) {
        cancelOperaControl()
        ensureOperaCacheLoaded()
        operaLiveReady.set(false)
        operaLiveRegion = region
        operaLiveViaWarp = viaWarp
        operaLivePeerLabel = ""
        // Предварительный код маршрута для состояния STARTING; факт (UP) уточняется ниже по choice.
        val liveViaProvisional = dev.warpscout.core.opera.OperaRoute.code(
            viaWarp = viaWarp,
            upstreamProxyConfigured = serviceSettings().operaUpstreamProxy.isNotBlank(),
        )
        val authRefreshNeeded = java.util.concurrent.atomic.AtomicBoolean(false)
        val vpnActiveFn: () -> Boolean = { synchronized(life) { tun != null } }
        val dataDialer = operaDialer(viaWarp, splitter, fullTunnel, tunRoutes, vpnActive = vpnActiveFn)
        val dialBudgetMs = if (viaWarp) 12_000 else 14_000
        lateinit var relay: dev.warpscout.core.opera.OperaTcpRelay
        lateinit var pool: dev.warpscout.core.opera.OperaUpstreamPool
        pool = dev.warpscout.core.opera.OperaUpstreamPool(
            dialer = dataDialer,
            connectTimeoutMs = dialBudgetMs,
            failThreshold = 5,
            onAuthExpired = {
                authRefreshNeeded.set(true)
                wakeOpera()
            },
            onAllFailed = {
                operaLiveReady.set(false)
                operaLivePeerLabel = ""
                lane.paused = true
                runCatching { relay.resetFlows() }
                TunnelState.setOpera(
                    TunnelStatus.OPERA_FAILED, "", "серверы не отвечают",
                    via = TunnelStatus.OPERA_VIA_UNKNOWN,
                )
                wakeOpera()
            },
            log = { if (alive()) TunnelDebug.stage(it) },
            onProxy502 = { s, p -> recordOpera502(s.login, p.ip, p.port) },
        )
        relay = dev.warpscout.core.opera.OperaTcpRelay(
            tunOut = tunOut,
            isReady = { !lane.paused && pool.isReady() },
            openTunnel = { host, port, timeoutMs -> pool.openTunnel(host, port, timeoutMs) },
            connectTimeoutMs = dialBudgetMs,
            maxFlows = if (viaWarp) 96 else 64,
            allowBareIpv6 = false,
            log = { if (alive()) TunnelDebug.stage(it) },
            mtu = tunMtu,
            openTunnelEx = { host, port, timeoutMs, flowAlive -> pool.openTunnel(host, port, timeoutMs, isAlive = flowAlive) },
        )
        fun applyDialPolicy(directPacing: Boolean) {
            if (directPacing) {
                // Прямой режим: ограничиваем залп TCP SYN и повторяем короткий connect (2.2 с),
                // чтобы всплески Chrome/Telegram не упирались в ENETUNREACH / SYN-лимит сети на 77.111.244.0/22.
                pool.setDialPolicy(
                    maxConcurrentDials = 4,
                    minDialGapMs = 70L,
                    maxDialGapMs = 220L,
                    connectAttempts = 4,
                    tcpConnectTimeoutMs = 2_200,
                    failBurstWindowMs = 1_500L,
                    maxTcpWraps = 1,
                    onRetry = { relay.dialRetries.incrementAndGet() },
                )
            } else {
                pool.setDialPolicy()
            }
        }
        val laneView = lane.view()
        val rxThread = Thread({ relay.runLoop(laneView) }, "warpscout-opera-rx").apply { isDaemon = true }
        val registered = synchronized(life) {
            if (alive()) {
                operaRelay = relay
                true
            } else {
                false
            }
        }
        if (!registered) {
            runCatching { laneView.close() }
            runCatching { relay.stop() }
            return
        }
        rxThread.start()

        val backoffs = longArrayOf(3_000L, 6_000L, 15_000L, 30_000L, 60_000L, 180_000L)
        var failCount = 0
        try {
            TunnelState.setOpera(TunnelStatus.OPERA_STARTING, "", "", via = liveViaProvisional)
            if (viaWarp) {
                while (alive() && !Thread.currentThread().isInterrupted) {
                    val ready = try {
                        handshake.await(500L, TimeUnit.MILLISECONDS)
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                        return
                    }
                    if (ready) break
                }
                if (!alive()) return
            }

            while (alive() && !Thread.currentThread().isInterrupted) {
                try {
                    if (TunnelState.opera != TunnelStatus.OPERA_UP) {
                        TunnelState.setOpera(TunnelStatus.OPERA_STARTING, "", "", via = liveViaProvisional)
                    }
                    val cached = getCachedOperaSession(region)
                    val session: dev.warpscout.core.opera.OperaSession
                    val probe: dev.warpscout.core.opera.OperaProbeResult
                    val effectiveRegion: String
                    val modeTag: String
                    var viaCode: Int = liveViaProvisional
                    var activeWarpLane = 0
                    var activeWarpProfile = OperaDirectProfile("plain", null, DpiTrick.PLAIN)
                    var prewarmDialer: dev.warpscout.core.opera.OperaDialer? = null
                    var liveProxies: List<dev.warpscout.core.opera.OperaProxy> = emptyList()
                    if (viaWarp) {
                        val choice = obtainWarpOperaSessionAndProxy(
                            region = region,
                            cachedSession = cached,
                            forceRefresh = authRefreshNeeded.get() || failCount > 0,
                            splitter = splitter,
                            fullTunnel = fullTunnel,
                            tunRoutes = tunRoutes,
                            vpnActive = vpnActiveFn,
                            socketBucket = operaControlSockets,
                            alive = alive,
                        )
                        session = choice.session
                        probe = choice.probe
                        effectiveRegion = session.region
                        activeWarpLane = choice.lane
                        activeWarpProfile = choice.profile
                        val chosenDataDialer = operaDialer(
                            viaWarp = true,
                            splitter = splitter,
                            fullTunnel = fullTunnel,
                            tunRoutes = tunRoutes,
                            vpnActive = vpnActiveFn,
                            trick = if (choice.lane == 0) choice.profile.trick else null,
                            lane = choice.lane,
                        )
                        pool.setTransport(chosenDataDialer, if (choice.lane == 0) choice.profile.sniOverride else null)
                        applyDialPolicy(directPacing = false)
                        prewarmDialer = operaDialer(
                            viaWarp = true,
                            splitter = splitter,
                            fullTunnel = fullTunnel,
                            tunRoutes = tunRoutes,
                            vpnActive = vpnActiveFn,
                            trick = if (choice.lane == 0) choice.apiTrick else null,
                            lane = choice.lane,
                        )
                        modeTag = when {
                            choice.lane == 1 && choice.viaLabel.isNotEmpty() -> ", через ${choice.viaLabel}"
                            choice.lane == 1 -> ", через второй выход"
                            choice.profile.id != "plain" -> ", через WARP · ${choice.profile.id}"
                            else -> ""
                        }
                        // Фактический маршрут живой сессии — в снимок состояния (см. OperaRoute).
                        viaCode = if (choice.lane == 1) TunnelStatus.OPERA_VIA_SECOND else TunnelStatus.OPERA_VIA_WARP
                    } else {
                        val choice = obtainDirectOperaSessionAndProxy(
                            region = region,
                            cachedSession = cached,
                            forceRefresh = authRefreshNeeded.get(),
                            splitter = splitter,
                            fullTunnel = fullTunnel,
                            tunRoutes = tunRoutes,
                            vpnActive = vpnActiveFn,
                            socketBucket = operaControlSockets,
                            alive = alive,
                        )
                        session = choice.session
                        probe = choice.probe
                        effectiveRegion = choice.effectiveRegion
                        liveProxies = choice.liveProxies
                        val chosenDataDialer = operaDialer(
                            viaWarp = false,
                            splitter = splitter,
                            fullTunnel = fullTunnel,
                            tunRoutes = tunRoutes,
                            vpnActive = vpnActiveFn,
                            trick = if (choice.upstreamProxy == null) choice.profile.trick else null,
                            upstreamProxy = choice.upstreamProxy,
                        )
                        pool.setTransport(chosenDataDialer, choice.profile.sniOverride)
                        applyDialPolicy(directPacing = choice.upstreamProxy == null)
                        prewarmDialer = if (choice.upstreamProxy != null) {
                            chosenDataDialer
                        } else {
                            operaDialer(
                                viaWarp = false,
                                splitter = splitter,
                                fullTunnel = fullTunnel,
                                tunRoutes = tunRoutes,
                                vpnActive = vpnActiveFn,
                                trick = resolveDpiTrickById(currentDirectApiTrickId()),
                            )
                        }
                        modeTag = if (choice.viaProxyLabel.isNotEmpty()) {
                            ", через ${choice.viaProxyLabel} · ${choice.profile.id}"
                        } else {
                            ", напрямую · ${choice.profile.id}"
                        }
                        viaCode = if (choice.viaProxyLabel.isNotEmpty()) TunnelStatus.OPERA_VIA_PROXY else TunnelStatus.OPERA_VIA_DIRECT
                    }

                    val storedSession = putCachedOperaSession(session)
                    if (prewarmDialer != null) {
                        prewarmOtherOperaRegionsAsync(storedSession, prewarmDialer, foreignLane = viaWarp && activeWarpLane == 1)
                    }
                    authRefreshNeeded.set(false)
                    failCount = 0
                    val poolSession = if (liveProxies.isNotEmpty()) {
                        storedSession.copy(proxies = liveProxies)
                    } else {
                        storedSession
                    }
                    val idx = poolSession.proxies.indexOfFirst { it.ip == probe.proxy.ip && it.port == probe.proxy.port }.coerceAtLeast(0)
                    pool.setSession(poolSession, idx)
                    lane.paused = false
                    val baseLabel = probe.label(effectiveRegion)
                    val peerLabel = if (effectiveRegion != region) "$baseLabel (вместо $region)" else baseLabel
                    operaLivePeerLabel = peerLabel
                    operaLiveReady.set(true)
                    TunnelState.setOpera(TunnelStatus.OPERA_UP, peerLabel, "", via = viaCode)
                    val poolNote = if (!viaWarp) ", пул ${poolSession.proxies.size}" else ""
                    TunnelDebug.ok("Opera VPN: работает ($peerLabel$modeTag, ${probe.proxy.tlsServerName} / ${probe.proxy.ip}$poolNote)")

                    // Держим сессию, периодически (~4 ч) обновляя пароль без обрыва активных потоков.
                    var activeSession = storedSession
                    while (alive() && !Thread.currentThread().isInterrupted && pool.isReady() && !authRefreshNeeded.get()) {
                        val age = System.currentTimeMillis() - activeSession.refreshedAtMs
                        if (age >= dev.warpscout.core.opera.OperaApi.REFRESH_INTERVAL_MS) {
                            try {
                                val next = if (viaWarp) {
                                    val res = obtainWarpOperaSession(
                                        region = effectiveRegion,
                                        cachedSession = activeSession,
                                        allowCachedRefresh = true,
                                        splitter = splitter,
                                        fullTunnel = fullTunnel,
                                        tunRoutes = tunRoutes,
                                        vpnActive = vpnActiveFn,
                                        socketBucket = operaControlSockets,
                                        preferredLane = activeWarpLane,
                                        alive = alive,
                                    )
                                    if (res.usedLane != activeWarpLane) {
                                        activeWarpLane = res.usedLane
                                        if (res.usedLane == 1) {
                                            activeWarpProfile = OperaDirectProfile("plain", null, DpiTrick.PLAIN)
                                        }
                                        val nd = operaDialer(
                                            viaWarp = true,
                                            splitter = splitter,
                                            fullTunnel = fullTunnel,
                                            tunRoutes = tunRoutes,
                                            vpnActive = vpnActiveFn,
                                            trick = if (activeWarpLane == 0) activeWarpProfile.trick else null,
                                            lane = activeWarpLane,
                                        )
                                        pool.setTransport(nd, if (activeWarpLane == 0) activeWarpProfile.sniOverride else null)
                                    }
                                    res.session
                                } else {
                                    val c = obtainDirectOperaSessionAndProxy(
                                        region = effectiveRegion,
                                        cachedSession = activeSession,
                                        forceRefresh = true,
                                        splitter = splitter,
                                        fullTunnel = fullTunnel,
                                        tunRoutes = tunRoutes,
                                        vpnActive = vpnActiveFn,
                                        socketBucket = operaControlSockets,
                                        alive = alive,
                                    )
                                    val nd = operaDialer(
                                        viaWarp = false,
                                        splitter = splitter,
                                        fullTunnel = fullTunnel,
                                        tunRoutes = tunRoutes,
                                        vpnActive = vpnActiveFn,
                                        trick = if (c.upstreamProxy == null) c.profile.trick else null,
                                        upstreamProxy = c.upstreamProxy,
                                    )
                                    pool.setTransport(nd, c.profile.sniOverride)
                                    applyDialPolicy(directPacing = c.upstreamProxy == null)
                                    if (c.liveProxies.isNotEmpty()) c.session.copy(proxies = c.liveProxies) else c.session
                                }
                                val storedNext = putCachedOperaSession(next)
                                activeSession = storedNext
                                saveCachedOperaCidrs(storedNext.proxies.map { it.ip })
                                pool.setSession(if (!viaWarp && next.proxies.isNotEmpty()) storedNext.copy(proxies = next.proxies) else storedNext, 0)
                                TunnelDebug.stage("Opera VPN: пароль прокси обновлён (${storedNext.proxies.size} серверов)")
                            } catch (e: Exception) {
                                TunnelDebug.problem("Opera VPN: не удалось планово обновить пароль (${shortOperaError(e)})")
                                waitOpera(60_000L, alive)
                            }
                            continue
                        }
                        val waitMs = minOf(60_000L, dev.warpscout.core.opera.OperaApi.REFRESH_INTERVAL_MS - age)
                        synchronized(operaWake) {
                            if (alive() && pool.isReady() && !authRefreshNeeded.get()) {
                                try {
                                    operaWake.wait(waitMs.coerceAtLeast(1_000L))
                                } catch (_: InterruptedException) {
                                    Thread.currentThread().interrupt()
                                    return
                                }
                            }
                        }
                    }

                    if (!alive()) break
                    if (authRefreshNeeded.get()) {
                        // Немедленное обновление после 407: пробуем без паузы, при сбое — пауза и повтор.
                        try {
                            val next = if (viaWarp) {
                                val res = obtainWarpOperaSession(
                                    region = effectiveRegion,
                                    cachedSession = activeSession,
                                    allowCachedRefresh = true,
                                    splitter = splitter,
                                    fullTunnel = fullTunnel,
                                    tunRoutes = tunRoutes,
                                    vpnActive = vpnActiveFn,
                                    socketBucket = operaControlSockets,
                                    preferredLane = activeWarpLane,
                                    alive = alive,
                                )
                                if (res.usedLane != activeWarpLane) {
                                    activeWarpLane = res.usedLane
                                    if (res.usedLane == 1) {
                                        activeWarpProfile = OperaDirectProfile("plain", null, DpiTrick.PLAIN)
                                    }
                                    val nd = operaDialer(
                                        viaWarp = true,
                                        splitter = splitter,
                                        fullTunnel = fullTunnel,
                                        tunRoutes = tunRoutes,
                                        vpnActive = vpnActiveFn,
                                        trick = if (activeWarpLane == 0) activeWarpProfile.trick else null,
                                        lane = activeWarpLane,
                                    )
                                    pool.setTransport(nd, if (activeWarpLane == 0) activeWarpProfile.sniOverride else null)
                                }
                                res.session
                            } else {
                                val c = obtainDirectOperaSessionAndProxy(
                                    region = effectiveRegion,
                                    cachedSession = activeSession,
                                    forceRefresh = true,
                                    splitter = splitter,
                                    fullTunnel = fullTunnel,
                                    tunRoutes = tunRoutes,
                                    vpnActive = vpnActiveFn,
                                    socketBucket = operaControlSockets,
                                    alive = alive,
                                )
                                val nd = operaDialer(
                                    viaWarp = false,
                                    splitter = splitter,
                                    fullTunnel = fullTunnel,
                                    tunRoutes = tunRoutes,
                                    vpnActive = vpnActiveFn,
                                    trick = if (c.upstreamProxy == null) c.profile.trick else null,
                                    upstreamProxy = c.upstreamProxy,
                                )
                                pool.setTransport(nd, c.profile.sniOverride)
                                applyDialPolicy(directPacing = c.upstreamProxy == null)
                                if (c.liveProxies.isNotEmpty()) c.session.copy(proxies = c.liveProxies) else c.session
                            }
                            val storedNext = putCachedOperaSession(next)
                            saveCachedOperaCidrs(storedNext.proxies.map { it.ip })
                            pool.setSession(if (!viaWarp && next.proxies.isNotEmpty()) storedNext.copy(proxies = next.proxies) else storedNext, 0)
                            authRefreshNeeded.set(false)
                            TunnelDebug.ok("Opera VPN: пароль обновлён после 407")
                            continue
                        } catch (e: Exception) {
                            TunnelDebug.problem("Opera VPN: обновление после 407 не удалось (${shortOperaError(e)})")
                            operaLiveReady.set(false)
                            operaLivePeerLabel = ""
                            lane.paused = true
                            pool.setSession(null)
                            relay.resetFlows()
                            TunnelState.setOpera(
                                TunnelStatus.OPERA_FAILED, "", shortOperaError(e),
                                via = TunnelStatus.OPERA_VIA_UNKNOWN,
                            )
                        }
                    }
                    if (!pool.isReady()) {
                        failCount++
                        val delay = backoffs[(failCount - 1).coerceIn(0, backoffs.lastIndex)]
                        waitOpera(delay, alive)
                    }
                } catch (e: Exception) {
                    if (!alive()) break
                    operaLiveReady.set(false)
                    operaLivePeerLabel = ""
                    lane.paused = true
                    pool.setSession(null)
                    relay.resetFlows()
                    val reasonUi = shortOperaError(e, maxLen = 140)
                    val reasonLog = shortOperaError(e, maxLen = 700)
                    TunnelState.setOpera(
                        TunnelStatus.OPERA_FAILED, "", reasonUi,
                        via = TunnelStatus.OPERA_VIA_UNKNOWN,
                    )
                    TunnelDebug.problem("Opera VPN: $reasonLog — трафик назначенных приложений придержан (в WARP не идёт)")
                    failCount++
                    val delay = backoffs[(failCount - 1).coerceIn(0, backoffs.lastIndex)]
                    waitOpera(delay, alive)
                }
            }
        } finally {
            operaLiveReady.set(false)
            operaLivePeerLabel = ""
            lane.paused = true
            pool.setSession(null)
            runCatching { laneView.close() }
            runCatching { relay.stop() }
            runCatching { rxThread.interrupt() }
            synchronized(life) { if (operaRelay === relay) operaRelay = null }
        }
    }

    private fun handleOperaCheck(startId: Int) {
        val settings = serviceSettings()
        val region = settings.operaRegion
        val viaWarp = settings.operaViaWarp
        val tunnelUp = plane != null && worker?.isAlive == true && TunnelState.up
        val hasWorker = synchronized(life) { operaWorker?.isAlive == true }
        val liveReady = hasWorker && operaLiveReady.get()
        val sameAsLive = region == operaLiveRegion && viaWarp == operaLiveViaWarp
        // Решения — в OperaRoute (покрыты самопроверкой): live-поток того же режима разбуживаем
        // и не дублируем; смена ползунка/региона всегда запускает новую проверку — старая рабочая
        // сессия не подтверждение новой настройки; режим «через WARP» без туннеля — честная ошибка.
        if (dev.warpscout.core.opera.OperaRoute.shouldWakeLive(hasWorker, liveReady, sameAsLive)) {
            wakeOpera()
        }
        when (dev.warpscout.core.opera.OperaRoute.decideCheck(
            viaWarp = viaWarp,
            tunnelUp = tunnelUp,
            sameParams = sameAsLive,
        )) {
            dev.warpscout.core.opera.OperaRoute.CheckAction.REUSE_RUNNING -> {
                TunnelDebug.stage("проверка Opera VPN: подключение ($region, ${if (viaWarp) "через WARP" else "напрямую"}) уже идёт")
                return
            }
            dev.warpscout.core.opera.OperaRoute.CheckAction.FAIL_TUNNEL_DOWN -> {
                val livePeer = if (liveReady && !sameAsLive) operaLivePeerLabel else ""
                TunnelState.setOpera(
                    TunnelStatus.OPERA_FAILED,
                    livePeer,
                    "включите основной туннель (или отключите «через WARP»)",
                    via = if (liveReady) null else TunnelStatus.OPERA_VIA_UNKNOWN,
                )
                TunnelDebug.stage("проверка Opera VPN: основной туннель выключен — включите туннель или снимите «через WARP»")
                idleStop(startId)
                return
            }
            dev.warpscout.core.opera.OperaRoute.CheckAction.START_NEW -> Unit
        }
        val gen = cancelOperaCheck()
        val isCurrent: () -> Boolean = { operaCheckGen.get() == gen }
        Thread({
            try {
                if (!isCurrent()) return@Thread
                val netLabel = runCatching { (underlyingNetwork() ?: findNonVpnNetwork())?.let { describeNetwork(it) } }.getOrNull().orEmpty()
                val netPart = if (netLabel.isNotEmpty()) ", сеть: $netLabel" else ""
                TunnelDebug.stage("проверка Opera VPN: запускаю ($region, ${if (viaWarp) "через WARP" else "напрямую"}$netPart)")
                ensureOperaCacheLoaded()
                TunnelState.setOpera(TunnelStatus.OPERA_STARTING, "", "")
                val disp = synchronized(life) { dispatcher }
                val vpnActiveFn: () -> Boolean = { synchronized(life) { tun != null } }
                val session: dev.warpscout.core.opera.OperaSession
                val probe: dev.warpscout.core.opera.OperaProbeResult
                val effectiveRegion: String
                val modeTag: String
                val prewarmDialer: dev.warpscout.core.opera.OperaDialer
                var prewarmForeign = false
                var viaCode: Int = TunnelStatus.OPERA_VIA_UNKNOWN
                if (viaWarp) {
                    val choice = obtainWarpOperaSessionAndProxy(
                        region = region,
                        cachedSession = getCachedOperaSession(region),
                        forceRefresh = true,
                        splitter = disp,
                        fullTunnel = operaFullTunnel,
                        tunRoutes = operaRoutesCache,
                        vpnActive = vpnActiveFn,
                        socketBucket = operaCheckSockets,
                        alive = isCurrent,
                    )
                    session = choice.session
                    probe = choice.probe
                    effectiveRegion = session.region
                    prewarmDialer = operaDialer(
                        viaWarp = true,
                        splitter = disp,
                        fullTunnel = operaFullTunnel,
                        tunRoutes = operaRoutesCache,
                        vpnActive = vpnActiveFn,
                        trick = if (choice.lane == 0) choice.apiTrick else null,
                        lane = choice.lane,
                    )
                    prewarmForeign = choice.lane == 1
                    modeTag = when {
                        choice.lane == 1 && choice.viaLabel.isNotEmpty() -> ", через ${choice.viaLabel}"
                        choice.lane == 1 -> ", через второй выход"
                        choice.profile.id != "plain" -> ", через WARP · ${choice.profile.id}"
                        else -> ""
                    }
                    // Фактический маршрут этой проверки — в снимок состояния (см. OperaRoute).
                    viaCode = if (choice.lane == 1) TunnelStatus.OPERA_VIA_SECOND else TunnelStatus.OPERA_VIA_WARP
                } else {
                    val choice = obtainDirectOperaSessionAndProxy(
                        region = region,
                        cachedSession = getCachedOperaSession(region),
                        forceRefresh = false,
                        splitter = disp,
                        fullTunnel = operaFullTunnel,
                        tunRoutes = operaRoutesCache,
                        vpnActive = vpnActiveFn,
                        socketBucket = operaCheckSockets,
                        alive = isCurrent,
                    )
                    session = choice.session
                    probe = choice.probe
                    effectiveRegion = choice.effectiveRegion
                    prewarmDialer = operaDialer(
                        viaWarp = false,
                        splitter = disp,
                        fullTunnel = operaFullTunnel,
                        tunRoutes = operaRoutesCache,
                        vpnActive = vpnActiveFn,
                        trick = if (choice.upstreamProxy == null) resolveDpiTrickById(currentDirectApiTrickId()) else null,
                        upstreamProxy = choice.upstreamProxy,
                    )
                    modeTag = if (choice.viaProxyLabel.isNotEmpty()) {
                        ", через ${choice.viaProxyLabel} · ${choice.profile.id}"
                    } else {
                        ", напрямую · ${choice.profile.id}"
                    }
                    viaCode = if (choice.viaProxyLabel.isNotEmpty()) TunnelStatus.OPERA_VIA_PROXY else TunnelStatus.OPERA_VIA_DIRECT
                }
                if (!isCurrent()) return@Thread
                val storedSession = putCachedOperaSession(session)
                prewarmOtherOperaRegionsAsync(storedSession, prewarmDialer, foreignLane = prewarmForeign)
                val baseLabel = probe.label(effectiveRegion)
                val label = if (effectiveRegion != region) "$baseLabel (вместо $region)" else baseLabel
                if (sameAsLive && hasWorker && operaLiveReady.get()) {
                    operaLivePeerLabel = label
                }
                // Живой выход работает — его маршрут в снимке главнее результата ручной проверки:
                // UI не должен выдать проверку нового режима за активный маршрут.
                TunnelState.setOpera(
                    TunnelStatus.OPERA_UP,
                    label,
                    "",
                    via = if (hasWorker && operaLiveReady.get()) null else viaCode,
                )
                TunnelDebug.ok("проверка Opera VPN: работает ($label$modeTag, ${probe.proxy.tlsServerName} / ${probe.proxy.ip})")
                if (hasWorker && !operaLiveReady.get() && sameAsLive) {
                    wakeOpera()
                }
            } catch (e: Exception) {
                if (!isCurrent()) return@Thread
                val reasonUi = shortOperaError(e, maxLen = 140)
                val reasonLog = shortOperaError(e, maxLen = 700)
                val liveNow = synchronized(life) { operaWorker?.isAlive == true } && operaLiveReady.get()
                val livePeer = if (liveNow && !sameAsLive) operaLivePeerLabel else ""
                val liveNote = if (livePeer.isNotEmpty()) {
                    " (рабочий выход $livePeer ${if (operaLiveViaWarp) "через WARP" else "напрямую"} продолжает работать)"
                } else ""
                // Проверка упала: активного маршрута нет (через живой выход — его код не трогаем).
                TunnelState.setOpera(
                    TunnelStatus.OPERA_FAILED,
                    livePeer,
                    reasonUi,
                    via = if (liveNow) null else TunnelStatus.OPERA_VIA_UNKNOWN,
                )
                TunnelDebug.problem("проверка Opera VPN: $reasonLog$liveNote")
            } finally {
                val stillRunning = plane != null && worker?.isAlive == true && (TunnelState.up || TunnelState.busy || TunnelState.wanted)
                if (!stillRunning && isCurrent()) idleStop(startId)
            }
        }, "warpscout-opera-check").apply { isDaemon = true; start() }
    }

    private fun operaDialer(
        viaWarp: Boolean,
        splitter: TunDispatcher?,
        fullTunnel: Boolean,
        tunRoutes: ExitRouter?,
        vpnActive: () -> Boolean,
        trick: DpiTrick? = null,
        socketBucket: MutableSet<Socket>? = null,
        fixedAddr: InetAddress? = null,
        upstreamProxy: dev.warpscout.core.opera.OperaUpstreamProxy? = null,
        lane: Int = 0,
        preOpened: (() -> Socket?)? = null,
        isAlive: (() -> Boolean)? = null,
    ): dev.warpscout.core.opera.OperaDialer = dev.warpscout.core.opera.OperaDialer { host, port, timeoutMs ->
        fun checkAliveOrClose(sock: Socket? = null) {
            if (isAlive != null && !isAlive()) {
                if (sock != null) {
                    socketBucket?.remove(sock)
                    runCatching { sock.close() }
                }
                throw java.io.IOException("отменено")
            }
        }
        checkAliveOrClose()
        if (!viaWarp && upstreamProxy != null) {
            val pAddr = resolveOperaHost(upstreamProxy.host, direct = true, vpnActive = vpnActive())
            val s = openDirectRawSocket(vpnActive())
            socketBucket?.add(s)
            checkAliveOrClose(s)
            try {
                s.connect(InetSocketAddress(pAddr, upstreamProxy.port), timeoutMs)
                upstreamProxy.handshake(s, host, port, timeoutMs)
                s.soTimeout = 0
                return@OperaDialer dev.warpscout.core.opera.OperaDialedSocket(s) {
                    socketBucket?.remove(s)
                }
            } catch (e: java.io.IOException) {
                socketBucket?.remove(s)
                runCatching { s.close() }
                throw e
            }
        }
        val addr = fixedAddr ?: resolveOperaHost(host, direct = !viaWarp, vpnActive = vpnActive())
        val ipText = addr.hostAddress.orEmpty()
        if (viaWarp) {
            // Режим «через WARP» не имеет запасного выхода наружу мимо туннеля: если адрес не
            // покрыт маршрутами (или маршрутов вовсе нет при раздельном режиме) — честная ошибка,
            // а не молчаливое прямое подключение сокетом.
            if (!fullTunnel && (tunRoutes == null || tunRoutes.route(addr.address) != 1)) {
                if (isPublicOperaIp(addr)) saveCachedOperaCidrs(listOfNotNull(addr.hostAddress))
                throw java.io.IOException("адрес Opera вне маршрутов туннеля — включите «Весь трафик» / «Только выбранные» или переподключите")
            }
            val s = Socket()
            s.tcpNoDelay = true
            socketBucket?.add(s)
            checkAliveOrClose(s)
            s.bind(InetSocketAddress(0))
            val localPort = s.localPort
            val pinned = splitter != null && splitter.multiLane
            if (pinned) splitter!!.pinAddr(localPort, addr, port, lane)
            try {
                s.connect(InetSocketAddress(addr, port), timeoutMs)
                val outSock = if (trick != null && !trick.strategy.isPlain) {
                    dev.warpscout.core.opera.OperaTls.wrapFirstClientHello(
                        raw = s,
                        trick = trick,
                        ttl = dev.warpscout.app.DpiCheck.AndroidTtl,
                        fake = null,
                    )
                } else {
                    s
                }
                dev.warpscout.core.opera.OperaDialedSocket(outSock) {
                    socketBucket?.remove(s)
                    if (outSock !== s) runCatching { s.close() }
                    if (pinned) splitter!!.unpinAddr(localPort, addr, port)
                }
            } catch (e: java.io.IOException) {
                socketBucket?.remove(s)
                runCatching { s.close() }
                if (pinned) runCatching { splitter!!.unpinAddr(localPort, addr, port) }
                throw e
            }
        } else {
            val claimed = preOpened?.invoke()
            val reuse = claimed?.takeIf {
                !it.isClosed && it.isConnected && !it.isInputShutdown && !it.isOutputShutdown &&
                    it.inetAddress?.hostAddress == ipText && it.port == port
            }
            if (claimed != null && reuse == null) runCatching { claimed.close() }
            val s = reuse ?: openDirectRawSocket(vpnActive())
            if (reuse != null) runCatching { s.tcpNoDelay = true }
            socketBucket?.add(s)
            checkAliveOrClose(s)
            try {
                if (reuse == null) {
                    try {
                        s.connect(InetSocketAddress(addr, port), timeoutMs)
                    } catch (ce: java.net.SocketTimeoutException) {
                        val cm = ce.message?.trim().orEmpty()
                        val tagged = if (cm.contains("failed to connect", ignoreCase = true) || cm.contains("connect timed out", ignoreCase = true)) {
                            cm
                        } else {
                            "failed to connect: ${cm.ifEmpty { "timeout" }}"
                        }
                        throw java.net.SocketTimeoutException(tagged).apply { initCause(ce) }
                    }
                }
                val outSock = if (trick != null && !trick.strategy.isPlain) {
                    dev.warpscout.core.opera.OperaTls.wrapFirstClientHello(
                        raw = s,
                        trick = trick,
                        ttl = dev.warpscout.app.DpiCheck.AndroidTtl,
                        fake = dev.warpscout.app.DpiCheck.fakeSender(this),
                    )
                } else {
                    s
                }
                dev.warpscout.core.opera.OperaDialedSocket(outSock) {
                    socketBucket?.remove(s)
                    if (outSock !== s) runCatching { s.close() }
                }
            } catch (e: java.io.IOException) {
                socketBucket?.remove(s)
                runCatching { s.close() }
                val m = e.message?.trim().orEmpty()
                if (ipText.isNotEmpty() && !m.contains(ipText)) {
                    if (e is java.net.SocketTimeoutException) {
                        throw java.net.SocketTimeoutException("($ipText:$port) ${m.ifEmpty { "timeout" }}").apply { initCause(e) }
                    }
                    throw java.io.IOException("($ipText:$port) ${m.ifEmpty { e.javaClass.simpleName }}", e)
                }
                throw e
            }
        }
    }

    private fun isPublicOperaIp(addr: InetAddress): Boolean =
        !addr.isAnyLocalAddress && !addr.isLoopbackAddress && !addr.isSiteLocalAddress && !addr.isLinkLocalAddress

    private fun resolveOperaHost(host: String, direct: Boolean, vpnActive: Boolean = false): InetAddress {
        val clean = host.trim()
        // Числовой IPv4/IPv6 литерал не требует DNS-запроса (поддерживает и 127.0.0.1 для ByeDPI).
        if (clean.contains(':') || clean.all { it in '0'..'9' || it == '.' }) {
            return InetAddress.getByName(clean)
        }
        val many = resolveOperaHosts(clean, direct = direct, vpnActive = vpnActive)
        if (many.isNotEmpty()) return many.first()
        val raw = if (direct && !vpnActive) {
            findNonVpnNetwork()?.let { runCatching { it.getAllByName(clean) }.getOrNull() }
                ?: runCatching { InetAddress.getAllByName(clean) }.getOrNull()
        } else {
            runCatching { InetAddress.getAllByName(clean) }.getOrNull()
        }
        val picked = raw?.firstOrNull { it is Inet4Address } ?: raw?.firstOrNull()
            ?: throw java.net.UnknownHostException(clean)
        if (isPublicOperaIp(picked)) {
            picked.hostAddress?.let { saveCachedOperaCidrs(listOf(it)) }
        }
        return picked
    }

    private fun resolveOperaHosts(host: String, direct: Boolean, vpnActive: Boolean = false): List<Inet4Address> {
        val clean = host.trim()
        val out = LinkedHashMap<String, Inet4Address>()
        fun addAll(items: Iterable<InetAddress>?) {
            if (items == null) return
            for (a in items) {
                if (a is Inet4Address && isPublicOperaIp(a)) {
                    val txt = a.hostAddress ?: continue
                    out.putIfAbsent(txt, a)
                }
            }
        }
        if (clean.all { it in '0'..'9' || it == '.' }) {
            runCatching { InetAddress.getByName(clean) }.getOrNull()?.let { addAll(listOf(it)) }
            return ArrayList(out.values)
        }
        if (direct && !vpnActive) {
            val nonVpn = findNonVpnNetwork()
            // DoH в приоритете: защищает от DNS-подмены провайдера на сторонние публичные IP-заглушки
            // и не тратит время на системный DNS, если DoH уже вернул рабочие IPv4.
            addAll(resolveOperaDohAll(clean, nonVpn))
            if (out.isEmpty() && nonVpn != null) {
                addAll(runCatching { nonVpn.getAllByName(clean) }.getOrNull()?.asIterable())
            }
            if (out.isEmpty()) {
                addAll(runCatching { InetAddress.getAllByName(clean) }.getOrNull()?.asIterable())
            }
        } else {
            // Когда туннель WARP активен, системный резолвер идёт через Cloudflare DNS внутри туннеля.
            addAll(runCatching { InetAddress.getAllByName(clean) }.getOrNull()?.asIterable())
            if (direct) {
                addAll(findNonVpnNetwork()?.let { runCatching { it.getAllByName(clean) }.getOrNull()?.asIterable() })
            }
        }
        if (out.isNotEmpty()) {
            saveCachedOperaCidrs(out.keys.toList())
            if (clean in dev.warpscout.core.opera.OperaApi.ALT_API_HOSTS) {
                var added = false
                for (ip in out.keys) if (operaCachedApiIps.add(ip)) added = true
                if (added) persistOperaCache()
            }
        }
        return ArrayList(out.values)
    }

    private fun resolveOperaDohAll(host: String, nonVpn: android.net.Network?): List<Inet4Address> {
        val enc = runCatching { java.net.URLEncoder.encode(host, "UTF-8") }.getOrNull() ?: return emptyList()
        val urls = listOf(
            "https://1.1.1.1/dns-query?name=$enc&type=A",
            "https://1.0.0.1/dns-query?name=$enc&type=A",
            "https://8.8.8.8/resolve?name=$enc&type=A",
            "https://dns.quad9.net:5053/dns-query?name=$enc&type=A",
            "https://dns.adguard-dns.com/resolve?name=$enc&type=A",
        )
        val winner = java.util.concurrent.atomic.AtomicReference<List<Inet4Address>?>(null)
        val conns = java.util.concurrent.ConcurrentHashMap.newKeySet<java.net.HttpURLConnection>()
        val done = CountDownLatch(1)
        val remaining = java.util.concurrent.atomic.AtomicInteger(urls.size)
        val exec = java.util.concurrent.Executors.newFixedThreadPool(urls.size) { r ->
            Thread(r, "warpscout-opera-doh").apply { isDaemon = true }
        }
        try {
            for (u in urls) {
                exec.execute {
                    var c: java.net.HttpURLConnection? = null
                    try {
                        if (winner.get() != null) return@execute
                        val url = java.net.URL(u)
                        val conn = if (nonVpn != null) nonVpn.openConnection(url) else url.openConnection()
                        val hc = conn as java.net.HttpURLConnection
                        c = hc
                        conns.add(hc)
                        hc.connectTimeout = 2_000
                        hc.readTimeout = 2_000
                        hc.setRequestProperty("Accept", "application/dns-json")
                        if (hc.responseCode != 200) return@execute
                        val body = hc.inputStream.bufferedReader().use { it.readText() }
                        val obj = dev.warpscout.core.json.parseJson(body) as? dev.warpscout.core.json.JsonVal.Obj
                            ?: return@execute
                        val list = ArrayList<Inet4Address>()
                        for (a in obj.arr("Answer")?.items.orEmpty()) {
                            val ao = a as? dev.warpscout.core.json.JsonVal.Obj ?: continue
                            val t = ao.num("type")?.toInt()
                            if (t != null && t != 1) continue
                            val data = ao.str("data")?.trim().orEmpty()
                            if (data.isEmpty() || !data.all { it in '0'..'9' || it == '.' }) continue
                            val ip = InetAddress.getByName(data) as? Inet4Address ?: continue
                            if (isPublicOperaIp(ip)) list.add(ip)
                        }
                        if (list.isNotEmpty() && winner.compareAndSet(null, list)) {
                            done.countDown()
                        }
                    } catch (_: Throwable) {
                        // Ignore failing/blocked DoH resolver.
                    } finally {
                        c?.let {
                            conns.remove(it)
                            runCatching { it.disconnect() }
                        }
                        if (remaining.decrementAndGet() == 0) done.countDown()
                    }
                }
            }
            val deadline = System.currentTimeMillis() + 2_400L
            while (done.count > 0L && !Thread.currentThread().isInterrupted && System.currentTimeMillis() < deadline) {
                try {
                    done.await(100L, TimeUnit.MILLISECONDS)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    break
                }
            }
        } finally {
            for (hc in conns) {
                conns.remove(hc)
                runCatching { hc.disconnect() }
            }
            exec.shutdownNow()
        }
        return winner.get().orEmpty()
    }

    private fun findNonVpnNetwork(): android.net.Network? = runCatching {
        val cm = getSystemService(android.net.ConnectivityManager::class.java) ?: return@runCatching null
        @Suppress("DEPRECATION")
        val all = cm.allNetworks
        var fallback: android.net.Network? = null
        for (net in all) {
            val caps = cm.getNetworkCapabilities(net) ?: continue
            if (!caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
            if (!caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) continue
            if (caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_VALIDATED)) return@runCatching net
            if (fallback == null) fallback = net
        }
        fallback
    }.getOrNull()

    private fun operaRoutesFile(): java.io.File = java.io.File(filesDir, "opera-routes.txt")

    private fun loadCachedOperaCidrs(): List<String> = runCatching {
        val f = operaRoutesFile()
        if (!f.exists()) return@runCatching emptyList()
        f.readLines()
            .map { it.trim() }
            .filter { it.isNotEmpty() && it.contains('/') }
            .distinct()
            .take(36)
    }.getOrDefault(emptyList())

    private fun saveCachedOperaCidrs(ips: List<String>) {
        runCatching {
            val incoming = ips.mapNotNull { raw ->
                val ip = raw.trim().substringBefore('%')
                when {
                    ip.contains(':') && ip.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' || it == ':' } -> "$ip/128"
                    ip.count { it == '.' } == 3 && ip.all { it in '0'..'9' || it == '.' } -> "$ip/32"
                    else -> null
                }
            }
            if (incoming.isEmpty()) return
            val merged = (incoming + loadCachedOperaCidrs()).distinct().take(36)
            val f = operaRoutesFile()
            val tmp = java.io.File(filesDir, "opera-routes.txt.tmp")
            tmp.writeText(merged.joinToString("\n"))
            if (!tmp.renameTo(f)) {
                f.writeText(merged.joinToString("\n"))
                tmp.delete()
            }
        }
    }

    private fun shortOperaError(e: Throwable, maxLen: Int = 140): String {
        val msg = e.message?.trim().orEmpty()
        return when {
            msg.isEmpty() -> e.javaClass.simpleName
            msg.length > maxLen -> msg.take(maxLen) + "…"
            else -> msg
        }
    }

    private fun closeAll(handover: Boolean = false) {
        // Сессии нет — и строгой изоляции в ней нет (экран увидит OFF и напишет «применится
        // при подключении», пока переключатель включён).
        runCatching { TunnelState.setStrictState(TunnelStatus.STRICT_OFF) }
        runCatching { sentryThread?.interrupt() }
        sentryThread = null
        sentryOff = false
        var d: TunDispatcher? = null
        var p2: DataPlane? = null
        var s2: DatagramSocket? = null
        var w2: Thread? = null
        var cp: List<DataPlane> = emptyList()
        var cw: List<Thread> = emptyList()
        var cr: List<dev.warpscout.core.tunnel.TcpExitRelay> = emptyList()
        var oldXray: dev.warpscout.app.XrayRuntime.Session? = null
        var opRelay: dev.warpscout.core.opera.OperaTcpRelay? = null
        var opWorker: Thread? = null
        var p: DataPlane? = null
        var w: Thread? = null
        var s: DatagramSocket? = null
        var t: ParcelFileDescriptor? = null
        var g = 0L
        var probe: TetherProbe? = null
        synchronized(life) {
            g = guardSession
            guardSession = 0L
            probe = tetherProbe
            tetherProbe = null
            val hook = tetherProbeHook
            tetherProbeHook = null
            if (hook != null && tcpGuard.packetProbe === hook) tcpGuard.packetProbe = null
            d = dispatcher
            dispatcher = null
            p2 = plane2
            plane2 = null
            s2 = secondSocket
            secondSocket = null
            w2 = worker2
            worker2 = null
            cp = customPlanes.values.toList()
            customPlanes.clear()
            cr = customRelays.values.toList()
            customRelays.clear()
            oldXray = xraySession
            xraySession = null
            cw = customWorkers.values.toList()
            customWorkers.clear()
            customInner.clear()
            customInnerRef.set(emptyMap())
            opRelay = operaRelay
            operaRelay = null
            opWorker = operaWorker
            operaWorker = null
            p = plane
            plane = null
            w = worker
            worker = null
            s = udpSocket
            udpSocket = null
            t = tun
            tun = null
        }
        runCatching { d?.stop() }
        // Зонд раздачи (1.10.52): итог сессии — был ли в туннеле чужой трафик (точка доступа).
        // Без чужих пакетов строка не нужна: их отсутствие читается по строке «зонд раздачи: слушаю».
        probe?.let { if (it.foreign > 0) runCatching { TunnelDebug.stage(it.summary()) } }
        // Обход DPI в туннеле (с 1.10.49-beta3): итог сессии — сколько напрямую, сколько через туннель.
        (d?.tap as? DpiRelay)?.let { relay ->
            if (relay.opened.get() > 0 || relay.quicBlocked.get() > 0) runCatching { TunnelDebug.stage(relay.summary()) }
        }
        // Сколько стоил выход по приложениям в этой сессии (с 1.10.39) — строка в журнал.
        d?.appExits?.let { table -> if (table.lookups > 0) runCatching { TunnelDebug.stage(table.summary()) } }
        // Пакеты строгих выходов («только второй выход», свои выходы, Opera VPN), придержанные при сбое.
        d?.let { disp ->
            if (disp.strictHeld > 0) {
                runCatching {
                    TunnelDebug.stage("строгий выход не работал — пакетов придержано: ${disp.strictHeld} (в WARP не пускал)")
                }
            }
        }
        // Диспетчера нет — Telegram через второй выход больше не идёт (с 1.10.34).
        if (tgViaSecond) {
            tgViaSecond = false
            TunnelState.tgSecond = false
        }
        appAutoUidRules = emptyMap()
        runCatching { p2?.stop() }
        runCatching { s2?.close() }
        if (p2 != null || w2 != null) {
            TunnelState.second = TunnelStatus.SECOND_OFF
            TunnelState.secondPeer = ""
        }
        // Свои выходы приложений (с 1.10.52.13): гасим их потоки и плоскости вместе с сессией.
        cp.forEach { runCatching { it.stop() } }
        // TCP-рукава прокси-выходов (этап 2) — тоже: их соединениям приложениям уйдёт сброс.
        cr.forEach { runCatching { it.stop() } }
        oldXray?.let { session -> runCatching { dev.warpscout.app.XrayRuntime.stop(session) } }
        // Поток второго выхода может ждать повтора (см. waitSecondRetry) — будим, чтобы вышел.
        // Ту же паузу используют и свои выходы.
        w2?.let { if (it !== Thread.currentThread()) runCatching { it.interrupt(); it.join(500) } }
        cw.forEach { t2 -> if (t2 !== Thread.currentThread()) runCatching { t2.interrupt(); t2.join(500) } }
        // Выход Opera VPN: останавливаем релей и поток вместе с сессией, логируем итог.
        opRelay?.let { r ->
            if (r.opened.get() > 0 || r.quicBlocked.get() > 0 || r.udpDropped.get() > 0 || r.blockedNotReady.get() > 0) {
                runCatching { TunnelDebug.stage(r.summary()) }
            }
            runCatching { r.stop() }
        }
        cancelOperaControl()
        wakeOpera()
        opWorker?.let { tw -> if (tw !== Thread.currentThread()) runCatching { tw.interrupt(); tw.join(500) } }
        if (TunnelState.opera != TunnelStatus.OPERA_OFF) {
            TunnelState.setOpera(TunnelStatus.OPERA_OFF, "", "", via = TunnelStatus.OPERA_VIA_UNKNOWN)
        }
        runCatching { p?.stop() }
        // Поток закрыт → читающий его цикл выйдет сам; join только из чужого потока.
        w?.let { if (it !== Thread.currentThread()) runCatching { it.join(1000) } }
        runCatching { s?.close() }
        // Сбросы соединений писать больше некуда — до следующей сессии (а уже начатую новую не трогаем).
        if (g != 0L) tcpGuard.sessionEnd(g)
        val old = t
        if (handover) {
            // Отложенный раньше (у прерванной попытки своего tun не было) остаётся ждать нового.
            if (old != null) parkTun(old)
        } else {
            runCatching { old?.close() }
            closeParkedTun()
        }
    }

    /**
     * Отложить закрытие tun до нового (с 1.10.50-beta1). Новый tun с теми же приложениями Android
     * принимает «на месте»: сеть VPN та же, маршруты переходят на новый интерфейс, приложения не видят
     * обрыва и не уходят напрямую. Новый так и не открылся за [PARK_MAX_MS] — закрываем прежний, как
     * раньше. Ещё более старый отложенный (несколько попыток подряд) закрываем сразу.
     */
    private fun parkTun(t: ParcelFileDescriptor) {
        val now = System.currentTimeMillis()
        val older = synchronized(life) {
            val prev = parkedTun
            parkedTun = t
            parkedAt = now
            prev
        }
        if (older != null && older !== t) runCatching { older.close() }
        Thread({
            try {
                Thread.sleep(PARK_MAX_MS)
            } catch (e: InterruptedException) {
                return@Thread
            }
            val stale = synchronized(life) {
                if (parkedTun === t && parkedAt == now) {
                    parkedTun = null
                    t
                } else {
                    null
                }
            }
            if (stale != null) {
                runCatching { stale.close() }
                runCatching { TunnelDebug.stage("новый tun за ${PARK_MAX_MS / 1000} с не открылся — прежний закрыт, VPN снят до подъёма") }
            }
        }, "warpscout-tun-park").apply { isDaemon = true }.start()
    }

    /** Закрыть отложенный tun: новый уже открыт или туннель выключается насовсем. */
    private fun closeParkedTun() {
        val t = synchronized(life) {
            val prev = parkedTun
            parkedTun = null
            prev
        }
        runCatching { t?.close() }
    }

    // ------------------------------------------------------------ смена сети

    /**
     * Следим за сетью, у которой нет флага VPN (то есть за настоящей: Wi-Fi или мобильной).
     *
     * `registerDefaultNetworkCallback` здесь не годится: при поднятом туннеле «сеть по умолчанию» —
     * это сам туннель, и смена Wi-Fi ↔ LTE его не трогает. Поэтому просим сеть с
     * `NET_CAPABILITY_NOT_VPN` и сравниваем с той, на которой поднимались.
     */
    private fun watchNetwork() {
        watchScreen()
        if (netCallback != null || destroyed) return
        val cm = runCatching { getSystemService(android.net.ConnectivityManager::class.java) }.getOrNull()
            ?: return
        val request = runCatching {
            android.net.NetworkRequest.Builder()
                .addCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
        }.getOrNull() ?: return
        val cb = object : android.net.ConnectivityManager.NetworkCallback() {
            override fun onCapabilitiesChanged(
                network: android.net.Network,
                caps: android.net.NetworkCapabilities,
            ) {
                if (destroyed) {
                    dropStrayCallback(this)
                    return
                }
                // Модем перестроился: сменилась полоса, качество, набор возможностей. Считаем —
                // частые перестройки на LTE и есть та работа, которая греет модем в кармане.
                capsChanges.incrementAndGet()
                val kind = runCatching { dev.warpscout.app.NetIdentity.keyOf(this@WarpVpnService, network, caps) }
                    .getOrDefault(kindOf(caps))
                if (kind.isNotEmpty()) lastNetKind = kind
                // Тип связи сети туннеля (с 1.10.40): LTE → H+ → H бывает и без смены сети — тогда в
                // журнале видно, когда именно связь стала медленной.
                if (network == baselineNetwork) updateRadio(network, announce = true)
            }

            override fun onAvailable(network: android.net.Network) {
                // Закрытый экземпляр на смену сети не отвечает: его слежение снимается само.
                if (destroyed) {
                    dropStrayCallback(this)
                    return
                }
                netChanges.incrementAndGet()
                rememberNetKind(network)
                val base = baselineNetwork
                if (base == null) {
                    baselineNetwork = network
                    updateRadio(network)
                    TunnelDebug.stage("сеть туннеля: ${describeNetwork(network)}")
                    if (networkChanged) {
                        // Сети не было (или сменилась, пока её не было) — поднимаем заново.
                        restartAfterNetworkChange("сеть появилась: ${describeNetwork(network)}")
                    }
                    return
                }
                if (network == base) return
                baselineNetwork = network
                updateRadio(network)
                networkChanged = true
                restartAfterNetworkChange("новая сеть: ${describeNetwork(network)}")
            }

            override fun onLost(network: android.net.Network) {
                if (destroyed) {
                    dropStrayCallback(this)
                    return
                }
                netChanges.incrementAndGet()
                if (network != baselineNetwork) return
                baselineNetwork = null
                networkChanged = true
                TunnelState.up = false
                TunnelState.phase = dev.warpscout.core.state.TunnelStatus.PHASE_NO_NETWORK
                TunnelState.status = "сеть пропала — жду новую"
                postNotification(TunnelState.status)
                TunnelDebug.stage("сеть пропала (${describeNetwork(network)}): старый UDP-сокет мёртв")
                // Другая сеть уже есть (мобильные данные держатся рядом с Wi-Fi) — события «новая
                // сеть» не будет: она появилась раньше. Переподнимаемся сразу, а не ждём, пока
                // старый сокет упрётся в ENETUNREACH: с погашенным экраном это минуты.
                if (hasUsableNetwork()) {
                    restartAfterNetworkChange("сеть пропала (${describeNetwork(network)}), есть другая")
                }
                // Если новая сеть не появится, tun нельзя оставлять: приложения будут отправлять
                // трафик в туннель, из которого ничего не выходит (чёрная дыра, «интернета нет»).
                Thread({
                    runCatching { Thread.sleep(45_000) }
                    if (stopped.get() || destroyed || !wanted) return@Thread
                    // Сеть спрашиваем у системы, а не у своего поля baselineNetwork: переподъём
                    // это поле обнуляет и не восстанавливает (watchNetwork() второй раз не
                    // регистрируется, onAvailable больше не приходит). Из-за этого сторож снимал
                    // только что поднятый туннель через 45 секунд после потери Wi-Fi — в журнале
                    // человек видел «подключился и сразу потерял сеть», хотя LTE работал всё время.
                    if (TunnelState.up || hasUsableNetwork()) return@Thread
                    TunnelDebug.stage("45 секунд без сети — снимаю туннель, чтобы трафик не уходил в пустоту")
                    TunnelState.phase = dev.warpscout.core.state.TunnelStatus.PHASE_NO_NETWORK
                    TunnelState.status = "нет сети — туннель снят"
                    postNotification(TunnelState.status)
                    epoch.incrementAndGet()
                    stopped.set(true)
                    starting = false
                    TunnelState.up = false
                    TunnelState.busy = false
                    closeAll()
                    stopped.set(false)
                    // Сами себя выключили — сами и включаемся: раз в 15 секунд смотрим, не
                    // появилась ли сеть. Раньше надеялись только на событие от системы, а если
                    // сеть не менялась (LTE был всё время), события не было — и приложение стояло
                    // выключенным, пока человек не зайдёт и не нажмёт «Подключить».
                    scheduleRevive()
                }, "warpscout-net-watchdog").apply { isDaemon = true }.start()
            }
        }
        // Регистрация — под замком и с повторной проверкой: если onDestroy успел пройти, пока
        // собирали запрос, закрытый экземпляр не должен начать следить за сетью заново.
        var skipped = false
        val ok = synchronized(life) {
            if (destroyed || netCallback != null) {
                skipped = true
                false
            } else {
                val registered = runCatching { cm.registerNetworkCallback(request, cb) }.isSuccess
                if (registered) netCallback = cb
                registered
            }
        }
        if (!ok && !skipped) TunnelDebug.stage("не удалось следить за сетью: нет разрешения?")
    }

    private fun unwatchNetwork() {
        unwatchScreen()
        val cb = synchronized(life) {
            val current = netCallback
            netCallback = null
            current
        } ?: return
        runCatching {
            getSystemService(android.net.ConnectivityManager::class.java)?.unregisterNetworkCallback(cb)
        }
    }

    /** Слежение, оставшееся от закрытого экземпляра, снимает себя при первом же событии. */
    private fun dropStrayCallback(cb: android.net.ConnectivityManager.NetworkCallback) {
        runCatching {
            getSystemService(android.net.ConnectivityManager::class.java)?.unregisterNetworkCallback(cb)
        }
    }

    /**
     * Включённый экран — повод не ждать паузы медленного повтора.
     *
     * Паузы между повторами (Thread.sleep) в глубоком сне не идут: в журнале страховочные 25 с
     * растягивались до десяти минут. Человек включает экран, видит, что туннеля нет, а повтор
     * наступит только через несколько минут бодрствования. Поэтому при включении экрана, если
     * туннель лежит и ждёт, пробуем сразу — не чаще раза в 30 секунд.
     */
    private fun watchScreen() {
        val receiver = object : android.content.BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) {
                when (intent?.action) {
                    Intent.ACTION_SCREEN_ON -> {
                        screenOffAt = 0L
                        onScreenOn()
                    }
                    // С 1.10.31 — и выключение: по нему считается «телефон не используется» для
                    // тихого подбора Wi-Fi (см. maybeQuietScan).
                    Intent.ACTION_SCREEN_OFF -> screenOffAt = System.currentTimeMillis()
                }
            }
        }
        synchronized(life) {
            if (!destroyed && screenReceiver == null) {
                // SCREEN_ON/OFF — системные защищённые сообщения: флаг экспорта для них не нужен.
                val registered = runCatching {
                    registerReceiver(
                        receiver,
                        android.content.IntentFilter().apply {
                            addAction(Intent.ACTION_SCREEN_ON)
                            addAction(Intent.ACTION_SCREEN_OFF)
                        }
                    )
                }.isSuccess
                if (registered) {
                    screenReceiver = receiver
                    if (!isScreenOn() && screenOffAt == 0L) screenOffAt = System.currentTimeMillis()
                }
            }
        }
    }

    private fun unwatchScreen() {
        val receiver = synchronized(life) {
            val current = screenReceiver
            screenReceiver = null
            current
        } ?: return
        runCatching { unregisterReceiver(receiver) }
    }

    private fun onScreenOn() {
        // Идёт тихий подбор — человек взял телефон: подбор прерываем, туннель возвращаем сразу.
        if (quietScanRunning) {
            abortQuietScan()
            return
        }
        // Туннель работает, а второй выход ждёт повтора — пробуем сразу (с 1.10.50-beta1).
        if (!destroyed && wanted && TunnelState.up && kickSecondRetry()) {
            TunnelDebug.stage("экран включён — второй выход пробую сразу, не дожидаясь паузы")
        }
        // Туннель работает и просрочились фоновые пробы, отложенные на время выключенного экрана:
        // запускаем проверку при пробуждении экрана.
        if (!destroyed && wanted && TunnelState.up && TunnelState.linkWeb == TunnelStatus.LINK_OK) {
            val myEpoch = epoch.get()
            val settings = serviceSettings()
            if (settings.tgSecond && tgFixed == AppExit.AUTO && tgMediaDue(appAutoLastSite)) {
                startLinkCheck(myEpoch, "автопроверка медиа Telegram", 0L, reconnectOnFail = false)
            } else if (settings.appAuto) {
                runCatching { appAutoAfterLink(myEpoch, appAutoLastSite) }
            }
        }
        if (destroyed || !wanted || TunnelState.up) return
        // Только когда туннель лежит и ждёт: идущий подъём или переподъём не трогаем.
        val phase = TunnelState.phase
        if (phase != dev.warpscout.core.state.TunnelStatus.PHASE_FAILED &&
            phase != dev.warpscout.core.state.TunnelStatus.PHASE_NO_NETWORK
        ) return
        val now = System.currentTimeMillis()
        if (now - lastScreenRetryAt < 30_000L) return
        if (!hasUsableNetwork() || lastConfigText == null) return
        lastScreenRetryAt = now
        TunnelDebug.stage("экран включён, а туннель лежит — пробую сразу, не дожидаясь паузы")
        restartAfterNetworkChange("экран включён", R.string.status_reconnect_net, slowAttempt = true)
    }

    private fun describeNetwork(network: android.net.Network): String = runCatching {
        val cm = getSystemService(android.net.ConnectivityManager::class.java)
        val caps = cm?.getNetworkCapabilities(network)
        val kind = when {
            caps == null -> "сеть"
            caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
            caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR) -> "мобильная"
            caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_ETHERNET) -> "Ethernet"
            else -> "сеть"
        }
        val radio = dev.warpscout.app.NetIdentity.radioOf(this, network)
        if (radio.isEmpty()) "$kind ${network}" else "$kind ${network} · $radio"
    }.getOrDefault("сеть")

    /**
     * Переподнять туннель на новой сети. Полный цикл закрытия/открытия здесь обязателен: старый
     * UDP-сокет привязан к прежнему маршруту, и после смены сети каждый `sendto` падает с
     * ENETUNREACH — «туннель есть, а трафика нет», при этом замочек в шторке висит активным.
     */
    private fun restartAfterNetworkChange(
        why: String,
        statusRes: Int = R.string.status_reconnect_net,
        slowAttempt: Boolean = false,
    ) {
        // Закрытому экземпляру и выключенному туннелю переподниматься незачем. Именно отсюда
        // «призраки» прошлых экземпляров поднимали свои туннели на каждую смену сети: в журнале
        // 20:19:44 «новая сеть: Wi-Fi 208 — переподключаю туннель» пришло трижды, от трёх
        // экземпляров, и три туннеля на одном ключе мешали друг другу — до ручного нажатия в 21:26.
        if (destroyed || !wanted) return
        val now = System.currentTimeMillis()
        var releaseDead = false
        synchronized(this) {
            // Переключение сети приходит пачкой событий: перезапускаемся не чаще раза в тихое окно.
            // ВАЖНО: событие внутри паузы нельзя просто терять — именно на нём и терялся туннель,
            // поэтому откладываем один перезапуск, а не выбрасываем его.
            val waitLeft = NET_QUIET_MS - (now - lastNetRestartAt)
            if (waitLeft > 0) {
                if (netRestartPending) return
                netRestartPending = true
                Thread({
                    runCatching { Thread.sleep(waitLeft.coerceAtLeast(120L)) }
                    netRestartPending = false
                    if (!stopped.get() && wanted && !destroyed) {
                        restartAfterNetworkChange("$why (после паузы)", statusRes, slowAttempt)
                    }
                }, "warpscout-net-defer").apply { isDaemon = true }.start()
                return
            }
            lastNetRestartAt = now
            // Бюджет: слишком частые автоматические переподъёмы означают, что сеть not WARP-friendly.
            val cut = now - AUTO_RESTART_WINDOW_MS
            while (autoRestartTimes.isNotEmpty() && autoRestartTimes.first() < cut) {
                autoRestartTimes.removeFirst()
            }
            // Меняем точку — значит, прежние неудачи были про мёртвый адрес, а не про сеть.
            // Копить их в бюджете незачем: иначе после трёх-четырёх таких попыток сервис уходил
            // в «медленный режим» и ждал пять минут, хотя рядом лежала живая точка.
            if (forceFastRetry) {
                forceFastRetry = false
                autoRestartTimes.clear()
            }
            // Медленный повтор и сам редкий — бюджет быстрых попыток к нему не относится. Раньше
            // он упирался в тот же бюджет: «медленный повтор 8 из 12» тут же получал
            // «приостановлено» и заводил ещё один медленный повтор — к 23:14 их шло по пять сразу.
            // Смена сети (с 1.10.40) лимит не тратит и им не останавливается: старый сокет после неё
            // мёртв наверняка, и переподняться нужно в любом случае. Телефон в дороге переходит
            // LTE ↔ H+ ↔ Wi-Fi, и система каждый раз заводит новую сеть: в журнале 23.11, 13:59–14:01
            // седьмая смена за 10 минут выключила рабочий туннель на минуты («повторю через 30 с»,
            // потом 1 и 2 минуты). Неудачный переподъём после смены сети («повтор после неудачи»)
            // лимит тратит, как раньше, — бесконечного цикла на мёртвой сети не будет.
            val netEvent = why.startsWith("новая сеть") || why.startsWith("сеть появилась") || why.startsWith("сеть пропала")
            if (!slowAttempt && !netEvent && autoRestartTimes.size >= AUTO_RESTART_LIMIT) {
                // Быстрые попытки кончились — но это не повод остаться выключенным навсегда:
                // медленный режим, одна попытка через растущую паузу (30 с, 1, 2, дальше по 5 мин).
                slowRetries += 1
                netRestartAttempts = 0
                autoRebind = false
                TunnelState.phase = dev.warpscout.core.state.TunnelStatus.PHASE_FAILED
                TunnelState.up = false
                if (slowRetries <= SLOW_RETRY_LIMIT) {
                    val pause = slowRetryDelayMs(slowRetries)
                    TunnelDebug.error(
                        "автопереподключение приостановлено: $AUTO_RESTART_LIMIT попыток за 10 минут",
                        "медленный режим: повторю через ${pauseText(pause)} " +
                            "(попытка $slowRetries из $SLOW_RETRY_LIMIT); новая сеть или включённый экран — сразу"
                    )
                    TunnelState.status = "нет связи с WARP — повторю через ${pauseText(pause)}"
                    postNotification(TunnelState.status)
                    scheduleSlowRetry(slowRetries, pause)
                } else {
                    TunnelDebug.error(
                        "переподключение прекращено: $SLOW_RETRY_LIMIT медленных попыток подряд",
                        "сеть не пропускает WARP: подключусь при смене сети или включении экрана, " +
                            "или нажми «Подключить» и смени профиль шума"
                    )
                    TunnelState.status = "не удалось подключиться — нажми «Подключить»"
                    postNotification(TunnelState.status)
                    cancelWaits()
                }
                releaseDead = true
            } else if (!netEvent) {
                autoRestartTimes.addLast(now)
            }
        }
        if (releaseDead) {
            // Мёртвую сессию не оставляем крутиться до медленного повтора. Раньше plane продолжал
            // слать rekey по пять инициаций каждые несколько секунд (журнал 23:10–23:13, «ток
            // 403 мА»), а трафик выбранных приложений уходил в пустой tun. Закрываем в своём
            // потоке: сюда приходят и из потоков самого plane, а closeAll() ждёт их завершения.
            epoch.incrementAndGet()
            starting = false
            TunnelState.busy = false
            Thread({ closeAll() }, "warpscout-release").apply { isDaemon = true }.start()
            return
        }
        reconnects.incrementAndGet()
        Thread({
            val text = lastConfigText ?: return@Thread
            autoRebind = true
            // Новая попытка отменяет отложенные (медленный повтор, ожидание сети): иначе они
            // сработали бы посреди неё и сорвали.
            cancelWaits()
            TunnelDebug.stage("$why — переподключаю туннель")
            TunnelState.phase = dev.warpscout.core.state.TunnelStatus.PHASE_RECONNECTING
            TunnelState.status = getString(statusRes)
            postNotification(TunnelState.status)
            val myEpoch = epoch.incrementAndGet()
            stopped.set(true)
            TunnelState.up = false
            starting = false
            TunnelState.busy = false
            // tun не закрываем до нового (с 1.10.50-beta1): сеть VPN для приложений не пропадает.
            closeAll(handover = true)
            // Пауза короткая: маршрут по новой сети обычно уже поднят к моменту события, а лишние
            // 400 мс раньше складывались с другими задержками в те самые «5–8 секунд».
            runCatching { Thread.sleep(120) }
            // Пока спали, пользователь мог нажать «Отключить»: тогда переподнимать нечего.
            if (epoch.get() != myEpoch || destroyed) return@Thread
            stopped.set(false)
            networkChanged = false
            baselineNetwork = null
            // Чистим причину прошлой попытки: иначе «сервер молчит» от прежней точки будет
            // выдавать себя за диагноз новой, и сервис сменит живую точку зря.
            TunnelState.error = null
            // Порядок перебора — под эту сеть: первой пойдёт точка, работавшая на такой же сети.
            val netMoved = memoryNetKind() != failoverNet
            rebuildFailoverOrder()
            // И не тратим инициации на сеть, которая ещё не готова: сразу после включения Wi-Fi
            // адрес раздаётся, портал проверки доступа не пройден — handshake уходит в никуда.
            if (!awaitNetworkReady(3_000)) {
                TunnelDebug.stage("сеть ещё не признана рабочей — пробую как есть")
            }
            // Текст конфига только на одну строку — Endpoint: та, что работала на такой сети.
            // Посреди перебора к ней не возвращаемся: её уже пробовали в этом цикле. Раньше каждая
            // смена точки здесь откатывалась назад — «перехожу на B», а поднимался снова мёртвый A.
            // А если переподнимаем на той же сети из-за смерти сессии (rekey не прошёл), не тратим
            // первую попытку на только что умершую точку — сразу переходим на следующую.
            val startText = if (rotationsSinceUp == 0 && !netMoved && isSessionDead(why)) {
                val skipped = moveToNextPoint(why)
                if (skipped != null) lastConfigText ?: text else preferredStartText(text)
            } else if (rotationsSinceUp == 0 || netMoved) {
                preferredStartText(text)
            } else {
                text
            }
            if (startText != text) lastConfigText = startText
            // Пока ждали сеть (до трёх секунд), попытку могли сменить: «Отключить», новая смена
            // сети, ручное «Подключить». Тогда подниматься нельзя: два подъёма подряд оставляли два
            // data plane в одном экземпляре (журнал 23:14:01, эпохи 73 и 74).
            if (epoch.get() != myEpoch || destroyed || !wanted) return@Thread
            startVpnSafely(startText, lastStartId)
            // Номер попытки, которую только что запустили. Если он не «наш следующий», подъём
            // перехватили, и решать за чужую попытку этот поток не должен.
            val attemptEpoch = epoch.get()
            if (attemptEpoch != myEpoch + 1 || destroyed) return@Thread

            // Проверяем, что переподъём действительно состоялся: «сервис запущен» и «туннель
            // работает» — разные вещи. Если handshake не прошёл, пробуем ещё раз (до трёх),
            // а не оставляем пользователя с молчащим туннелем.
            val outcome = awaitAttempt(15_000)
            if (epoch.get() != attemptEpoch || destroyed || !wanted) return@Thread
            if (outcome == ATTEMPT_UP) {
                netRestartAttempts = 0
                autoRebind = false
                slowRetries = 0
                rotationsSinceUp = 0
                commitCycleMarks()
                // Причина — та, по которой переподнимали: раньше здесь всегда стояло «после смены
                // сети», даже когда сеть не менялась (журнал 22.11: переподъёмы по проверке связи).
                TunnelDebug.ok("туннель переподнят: $why")
                return@Thread
            }
            // «Сервер молчит» — это не «сеть не пускает», а «эта точка умерла»: пять инициаций
            // подряд, ни одного ответа. Повторять её ещё два раза бессмысленно (минута тишины и
            // лишние пробуждения модема), поэтому такую точку меняем сразу.
            val reason = TunnelState.error
            val deadPoint = isSilentPoint(reason)
            netRestartAttempts += 1
            if (netRestartAttempts < 3 && !stopped.get() && !deadPoint) {
                TunnelDebug.stage(
                    "переподъём не удался (попытка $netRestartAttempts из 3) — повторю через 8 с"
                )
                runCatching { Thread.sleep(8_000) }
                if (!stopped.get() && epoch.get() == attemptEpoch && wanted && !destroyed) {
                    restartAfterNetworkChange("повтор после неудачи")
                }
            } else {
                // Три раза стучались в одну точку и не достучались (или она молчит, закрыта или не
                // пропускает данные) — берём следующую из очереди последнего подключения.
                val next = moveToNextPoint(reason) ?: switchCycleNoise()
                if (next != null) {
                    runCatching { Thread.sleep(120) }
                    if (!stopped.get() && epoch.get() == attemptEpoch && wanted && !destroyed) {
                        restartAfterNetworkChange("переход на $next")
                    }
                    return@Thread
                }
                endFailedCycle()
            }
        }, "warpscout-net-restart").apply { isDaemon = true }.start()
    }

    /**
     * Точка не поднялась (молчит, порт закрыт, данные не идут): помечаем её и берём следующую из
     * очереди этой сети. Возвращает адрес следующей точки (текст конфига уже переключён на неё) или
     * null — переходить некуда.
     */
    private fun moveToNextPoint(reason: String?): String? {
        val oldPoint = currentEndpointLine().orEmpty()
        if (oldPoint.isNotEmpty()) {
            cycleTried.add(oldPoint)
            cycleReasons.add(reason.orEmpty())
            oldPoint.substringAfterLast(':').toIntOrNull()?.let { cyclePorts.add(it) }
            when {
                // «Порт закрыт» — прямой ответ сети: точка мертва, сколько ни жди. «Данные не
                // идут» — тоже: рукопожатие прошло, сеть до точки есть, а данных через неё нет.
                isClosedPort(reason) || (isDataDead(reason) && !isPlainNoise(reason)) -> sentryMarkDead(oldPoint)
                // Молчание — только кандидат в мёртвые (см. [cycleSilent]).
                isSilentPoint(reason) -> cycleSilent.add(oldPoint)
            }
        }
        val next = nextFailoverEndpoint() ?: return null
        lastConfigText = next.second
        rotationsSinceUp += 1
        netRestartAttempts = 0
        forceFastRetry = true
        TunnelDebug.stage(
            "$oldPoint не годится — перехожу на ${next.first} " +
                "(смена $rotationsSinceUp из $MAX_ROTATIONS, без ручного нажатия; " +
                "причина: ${(reason ?: "нет ответа").take(80)})"
        )
        TunnelState.phase = dev.warpscout.core.state.TunnelStatus.PHASE_RECONNECTING
        TunnelState.status = "переключаюсь на ${next.first}"
        postNotification(TunnelState.status)
        return next.first
    }

    /**
     * Старт без перебора в интерфейсе (плитка, автоподъём после перезагрузки, возврат туннеля после
     * подбора): если точка не годится, следующую берёт сам сервис — так же, как после смены сети.
     * Раньше такой старт на мёртвой точке кончался «сдался», и туннель лежал до ручного нажатия.
     */
    private fun superviseStart() {
        val attemptEpoch = epoch.get()
        val outcome = awaitAttempt(15_000)
        // Решение fail() уже принято (см. [selfDrivenStart]) — дальше старт обычный.
        selfDrivenStart = false
        if (epoch.get() != attemptEpoch || destroyed || !wanted || stopped.get()) return
        if (outcome != ATTEMPT_FAILED) return
        val reason = TunnelState.error
        // Не «точка не ответила», а поломка (конфиг, tun, protect): fail() уже снял сервис, как раньше.
        if (!isSilentPoint(reason)) return
        val next = moveToNextPoint(reason)
        if (next == null) {
            endFailedCycle()
            return
        }
        autoRebind = true
        runCatching { Thread.sleep(120) }
        if (epoch.get() == attemptEpoch && wanted && !destroyed) restartAfterNetworkChange("переход на $next")
    }

    /**
     * Цикл перебора кончился ничем.
     *
     * Раньше здесь сервис сдавался насовсем: «нажми «Подключить»», и до нажатия туннель лежал — в
     * журнале с 18:14:38 до 18:44:38, полчаса. Хуже того, мёртвый plane и tun оставались на месте:
     * трафик выбранных приложений уходил в пустоту, а первое же «Подключить» получало «уже
     * поднимается или работает». Теперь цикл честно закрывается и назначается следующий — через
     * растущую паузу; новая сеть и включённый экран запускают попытку сразу.
     */
    private fun endFailedCycle() {
        val tried = cycleTried.size.coerceAtLeast(1)
        val silent = cycleSilent.size
        // Все промолчали — это похоже на сеть, а не на точки: в мёртвые их не записываем.
        val allSilent = tried > 1 && silent >= tried
        // Диагностика UDP-мертвого выхода (этап 1, до очистки счётчиков): честно подсказываем,
        // что подсказка — «как у», а не диагноз.
        val udpHint = udpDeadHint()
        cycleSilent.clear()
        cycleTried.clear()
        cycleReasons.clear()
        cyclePorts.clear()
        cycleSwitchedNoise = false
        rotationsSinceUp = 0
        failoverOrder = emptyList()
        failoverPos = -1
        netRestartAttempts = 0
        autoRebind = false
        // Страховочный сторож этой попытки ещё спит (25 с): с новой эпохой он промолчит, а не
        // объявит «таймаут» поверх нашего объяснения.
        epoch.incrementAndGet()
        starting = false
        closeAll()
        TunnelState.busy = false
        TunnelState.up = false
        TunnelState.phase = dev.warpscout.core.state.TunnelStatus.PHASE_FAILED
        // «Не заработала», а не «не ответила»: с 1.10.29 точка, которая отвечает на рукопожатие, но
        // не пропускает данные, тоже не годится — и тоже входит в это число.
        val why = (if (tried == 1) "не удалось поднять туннель: точка не работает"
        else "не удалось поднять туннель: не заработала ни одна из $tried точек") +
            (if (allSilent) " — все молчали, похоже на сеть, а не на точки" else "") + udpHint
        TunnelState.error = why
        // Вся очередь не работает — подбираем новые точки сами (не чаще раза в 30 минут): туннель
        // всё равно лежит, и пауза на подбор ничего не стоит. Не вышло — как раньше, медленные повторы.
        if (hasUsableNetwork() && startRescue(why)) return
        retryLaterAfterFailure(why)
    }

    /**
     * Подсказка «сеть, скорее всего, режет UDP» по следам цикла (этап 1). Не диагноз — подсказка:
     * режимы белых списков режут UDP до любых серверов, и все точки падают одинаково (молча или
     * «порт закрыт» после рукопожатия). Смешанные причины или живой второй выход — подсказку
     * не даём, чтобы не подменять точную диагностику догадкой.
     */
    private fun udpDeadHint(): String {
        if (!hasUsableNetwork()) return ""
        val reasons = synchronized(cycleReasons) { cycleReasons.toList() }
        if (reasons.size < 2) return ""
        val silent = reasons.count { r -> r.contains("молчит") || r.contains("ответа не было") }
        val closed = reasons.count { isClosedPort(it) }
        if (silent + closed < reasons.size) return ""
        val ports = synchronized(cyclePorts) { cyclePorts.toList() }
        val hint = when {
            ports.isNotEmpty() && ports.distinct().size == 1 ->
                "все точки на порту ${ports.first()} отвечали одинаково"
            silent == reasons.size -> "все точки промолчали"
            else -> "все точки отказали одинаково"
        }
        return "; похоже, сеть режет UDP до любых серверов ($hint) — " +
            "попробуйте «весь трафик» через второй выход или свой профиль (Туннелирование)"
    }

    /**
     * Медленный повтор после неудачного цикла перебора (или неудачного подбора сервиса): растущая
     * пауза; новая сеть или включённый экран — сразу.
     */
    private fun retryLaterAfterFailure(why: String) {
        TunnelState.phase = dev.warpscout.core.state.TunnelStatus.PHASE_FAILED
        TunnelState.up = false
        slowRetries += 1
        if (slowRetries > SLOW_RETRY_LIMIT) {
            TunnelDebug.error(
                why,
                "автоповторы кончились: подключусь при смене сети или включении экрана, или нажми «Подключить»"
            )
            TunnelState.status = "не удалось подключиться — нажми «Подключить»"
            postNotification(TunnelState.status)
            cancelWaits()
            return
        }
        if (!hasUsableNetwork()) {
            TunnelDebug.error(why, "сети нет — подниму туннель сам, как только она появится")
            TunnelState.phase = dev.warpscout.core.state.TunnelStatus.PHASE_NO_NETWORK
            TunnelState.status = "нет сети — подключусь, когда появится"
            postNotification(TunnelState.status)
            scheduleRevive()
            return
        }
        val pause = slowRetryDelayMs(slowRetries)
        TunnelDebug.error(
            why,
            "повторю сам через ${pauseText(pause)} (попытка $slowRetries из $SLOW_RETRY_LIMIT); " +
                "новая сеть или включённый экран — сразу"
        )
        TunnelState.status = "нет связи с WARP — повторю через ${pauseText(pause)}"
        postNotification(TunnelState.status)
        scheduleSlowRetry(slowRetries, pause)
    }

    // ------------------------------------------------------------ сам подбор, когда очередь кончилась
    //
    // Зачем. Очередь — тройка последнего подбора плюс память и дозор. Если сеть зарезала их все
    // (журнал 22.11: одна точка без данных, остальные молчат), сервис раньше только повторял те же
    // точки через растущие паузы — до ручного «Подобрать заново». Теперь он подбирает новые сам:
    // туннель всё равно не работает, и пауза на подбор ничего не стоит. Не чаще раза в
    // [RESCUE_GAP_MS]: на сети, где WARP не проходит вовсе, подбор каждые пять минут только сажал
    // бы батарею.

    private val RESCUE_GAP_MS = 30 * 60_000L

    /** Сколько точек проверять подробно: рукопожатие с шумом и данные через туннель. */
    private val RESCUE_REFINE = 8

    /**
     * Когда сервис последний раз подбирал сам — отдельно для Wi-Fi и мобильной (с 1.10.31). Пауза
     * была общей: если на мобильной подбор прошёл 10 минут назад, на новой Wi-Fi без связи сервис
     * ждал бы ещё 20 минут, хотя эта сеть — другая.
     */
    private val lastRescueAtBy = java.util.concurrent.ConcurrentHashMap<String, Long>()

    private val rescueBusy = java.util.concurrent.atomic.AtomicBoolean(false)

    /** Точки последнего подбора сервиса: в переборе на сети [rescueNet] — сразу за текущей. */
    @Volatile
    private var rescueQueue: List<String> = emptyList()

    @Volatile
    private var rescueNet: String = ""

    /**
     * Найденная точка: адрес, профиль шума, время ответа через туннель и площадка выхода (с 1.10.34;
     * null — резолвер её не назвал).
     */
    private data class RescuePoint(val endpoint: Endpoint, val junk: JunkProfile, val dataMs: Double, val site: String? = null)

    /**
     * Запустить подбор, если пора. true — подбор пошёл (дальше он решает сам), false — не время или
     * нечем (тогда — обычные медленные повторы).
     */
    private fun startRescue(why: String): Boolean {
        if (destroyed || !wanted || stopped.get()) return false
        val now = System.currentTimeMillis()
        // Ключ сети сервиса — «мобильная·25001» или «Wi-Fi·192.168.1.1»: группу берём по виду сети.
        val group = if (dev.warpscout.app.NetIdentity.isMobile(memoryNetKind())) ConfigShortlist.GROUP_MOBILE
        else ConfigShortlist.GROUP_WIFI
        val last = lastRescueAtBy[group] ?: 0L
        if (last > 0L && now - last < RESCUE_GAP_MS) return false
        val text = lastConfigText ?: return false
        val cfg = runCatching { WgConf.toWarpConfig("WARP", text) }.getOrNull() ?: return false
        val peer = runCatching { Crypto.unBase64(cfg.account.peerPublicB64) }.getOrNull()
            ?.takeIf { it.size == 32 } ?: return false
        if (!rescueBusy.compareAndSet(false, true)) return true
        lastRescueAtBy[group] = now
        val netAtStart = memoryNetKind()
        // Своё поколение ожиданий: «Выключить», новое «Включить» или смена сети отменяют подбор.
        val gen = waitGen.incrementAndGet()
        TunnelState.phase = TunnelStatus.PHASE_RECONNECTING
        TunnelState.status = "точки очереди не работают — подбираю новые"
        postNotification(TunnelState.status)
        TunnelDebug.stage("$why — подбираю новые точки сам, без нажатия (до минуты)")
        Thread({
            // Туннеля нет — не даём телефону уснуть, пока ищем, но не дольше двух минут (с 1.10.50-beta1):
            // журнал 26.11, 18:32–18:42 — с погашенным экраном подбор «до минуты» шёл десять: между пробами
            // телефон засыпал, и каждая проба растягивалась.
            val wake = acquireRescueWake()
            try {
                // Первая точка, через которую идут данные, — сразу в работу (с 1.10.50-beta1), а не после трёх:
                // прежняя очередь остаётся запасной (см. applyRescue, keepOld).
                val found = runRescue(cfg, peer, gen, firstWins = true)
                if (gen != waitGen.get() || destroyed || !wanted) {
                    // Подбор прервали. Если телефон перешёл на другую сеть, следующий цикл неудач на
                    // ней вправе подобрать заново, не дожидаясь получаса; на той же сети — нет, иначе
                    // включение экрана раз за разом перезапускало бы подбор и тратило батарею.
                    if (memoryNetKind() != netAtStart) lastRescueAtBy.remove(group)
                    return@Thread
                }
                if (found.isEmpty()) {
                    retryLaterAfterFailure("подбор не нашёл точек, через которые идут данные")
                } else {
                    applyRescue(found, cfg, text, keepOld = true, quick = true)
                }
            } catch (e: Throwable) {
                runCatching {
                    TunnelDebug.stage("подбор сервиса не удался: ${e.javaClass.simpleName} ${e.message.orEmpty().take(80)}")
                }
                if (gen == waitGen.get() && wanted && !destroyed) retryLaterAfterFailure(why)
            } finally {
                runCatching { if (wake?.isHeld == true) wake.release() }
                rescueBusy.set(false)
            }
        }, "warpscout-rescue").apply { isDaemon = true; priority = Thread.MIN_PRIORITY }.start()
        return true
    }

    /**
     * Не давать процессору уснуть на время подбора сервиса — не дольше [RESCUE_WAKE_MS] (с 1.10.50-beta1).
     * Только когда туннель уже лёг (подбор сервиса другого и не бывает): работающий туннель так не держим.
     */
    private fun acquireRescueWake(): PowerManager.WakeLock? = runCatching {
        val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
        pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "WilyScout:rescue").apply {
            setReferenceCounted(false)
            acquire(RESCUE_WAKE_MS)
        }
    }.onSuccess {
        if (!isScreenOn()) {
            TunnelDebug.stage("подбор сервиса: экран погашен — не даю телефону уснуть, пока ищу (не дольше ${RESCUE_WAKE_MS / 60_000} мин)")
        }
    }.onFailure {
        TunnelDebug.stage("подбор сервиса: удержать телефон от сна не вышло (${it.javaClass.simpleName}) — ищу как есть")
    }.getOrNull()

    /**
     * Подбор точек самим сервисом: рукопожатие по пулу без шума (параллельно), потом лучшие точки —
     * с профилями шума и проверкой данных. Туннеля в это время нет, поэтому проба данных никому не
     * мешает. Итог — до трёх точек с данными, быстрые первыми.
     */
    private fun runRescue(cfg: WarpConfig, peer: ByteArray, gen: Int, seekAbroad: Boolean = false, firstWins: Boolean = false): List<RescuePoint> {
        fun live() = gen == waitGen.get() && wanted && !destroyed
        val prober = WgProber(
            NetSettings(
                attempts = 2,
                timeoutMs = 1000,
                concurrency = 32,
                betweenAttemptsMs = 40,
                junkPacketsBeforeHandshake = 1,
                udpFactory = protectedUdp()
            )
        )
        val started = System.currentTimeMillis()
        // Известные точки (очередь, память, дозор) — вместе с пулом: вдруг какая-то ожила. Пул —
        // свежая выборка по всем подсетям (seed от времени), а не тот же срез, что не сработал.
        val known = orderedCandidates().mapNotNull { parseEndpoint(it) }
        // Поиск выхода за рубежом смотрит пул шире: площадка зависит от подсети, и нужны разные подсети.
        val pool = (known + EndpointPool.build(EndpointSpec(maxEndpoints = if (seekAbroad) 160 else 96, seed = started)))
            .distinct()
            .filter { it.family == AddrFamily.IPV4 }
        val warp = isWarpPeer(cfg)
        val net = memoryNetKind()
        var profiles = rescueProfiles(cfg)
        // Если на этой сети чистый WireGuard уже замерзал или работала маска, не тратим ~8 с на
        // грубый обход «без шума» (который даёт 0 из 101) — сразу проверяем пул с первой маской.
        val badNoise = if (warp) runCatching { NoiseMemory.frozen(this, net) }.getOrDefault(emptySet()) else emptySet()
        val preferredNoise = if (warp) runCatching { NoiseMemory.preferred(this, net) }.getOrNull() else null
        val useMaskCoarse = warp && ("none" in badNoise || (!preferredNoise.isNullOrBlank() && preferredNoise != "none"))
        val coarseJunk = if (useMaskCoarse) profiles.firstOrNull { !it.isEmpty } else null
        val coarseLabel = coarseJunk?.let { "шум ${JunkLibrary.nameOf(it)}" } ?: "без шума"
        val coarse = prober.scan(pool, cfg.account, peer, junk = coarseJunk, isCancelled = { !live() })
        if (!live()) return emptyList()
        val alive = coarse
            .filter { it.bestVerdict == Verdict.HANDSHAKE_OK || it.bestVerdict == Verdict.COOKIE_REPLY }
            .sortedBy { it.minRtt ?: Double.MAX_VALUE }
        TunnelDebug.stage("подбор сервиса: на рукопожатие ($coarseLabel) ответили ${alive.size} из ${pool.size} точек")
        // Не ответил никто — подробно смотрим точки пула со всеми профилями шума.
        val ranked = if (alive.isNotEmpty()) alive.map { it.endpoint } else pool
        // Поиск выхода за рубежом (с 1.10.34): сначала по одной точке из каждой подсети — у одной
        // подсети одна площадка, и десять быстрых адресов из одной подсети дали бы десять Москв.
        val targets = if (seekAbroad) {
            (ranked.distinctBy { subnet24(it.host) } + ranked).distinct().take(RESCUE_REFINE * 2)
        } else {
            ranked.take(RESCUE_REFINE)
        }
        TunnelDebug.stage("подбор сервиса: шум по порядку — " + profiles.joinToString { JunkLibrary.nameOf(it) })
        // Никто не ответил на текущих «мусорных» параметрах — пробуем другие наборы (beta4-10.4):
        // после волны блокировок рабочими стали 16/40/70 и 6/10/50 вместо прежних 4/40/70, и
        // «Подбор сервиса» — единственное место, где это видно сразу.
        if (warp && alive.isEmpty()) {
            val cur = serviceSettings()
            val others = AwgJunk.others(cur.junkJc, cur.junkJmin, cur.junkJmax)
            if (others.isNotEmpty()) {
                profiles = (profiles + others.flatMap { set -> profiles.take(2).map { it.withJunkSet(set) } })
                    .distinctBy { junkKey(it) }
                TunnelDebug.stage(
                    "подбор сервиса: на мусоре ${cur.junkJc}/${cur.junkJmin}/${cur.junkJmax} никто не ответил — " +
                        "пробую ещё " + others.joinToString { it.line() }
                )
            }
        }
        val found = ArrayList<RescuePoint>()
        // Подсети, о которых уже известно «выход в России», — поиск выхода за рубежом их пропускает.
        val russianNets = HashSet<String>()
        val sites = HashMap<String, String>()
        fun enough(): Boolean = if (seekAbroad) {
            found.count { ExitSite.isAbroad(it.site) } >= dev.warpscout.core.tune.Shortlist.LIMIT
        } else {
            // Туннель лежит (с 1.10.50-beta1): хватает первой точки с данными — поднимаемся на ней сразу.
            found.size >= (if (firstWins) 1 else dev.warpscout.core.tune.Shortlist.LIMIT)
        }
        // Поиск выхода за рубежом — не дольше двух минут: туннеля всё это время нет.
        val deadline = if (seekAbroad) started + ABROAD_MAX_MS else Long.MAX_VALUE
        for (ep in targets) {
            if (!live() || enough() || System.currentTimeMillis() > deadline) break
            if (seekAbroad && subnet24(ep.host) in russianNets) continue
            for (profile in profiles) {
                if (!live()) break
                val r = runCatching {
                    prober.probe(ep, cfg.account, peer, profile.takeIf { !it.isEmpty }, dataProbe = true, askSite = true)
                }.getOrNull() ?: continue
                r.stats.site?.let { site ->
                    sites[ep.render()] = site
                    if (ExitSite.isRussian(site)) russianNets += subnet24(ep.host)
                }
                // Ищем выход за рубежом, а эта точка выходит через Россию: площадка от шума не
                // зависит — другие профили не пробуем, долгую пробу не тратим.
                if (seekAbroad && ExitSite.isRussian(r.stats.site)) break
                val ms = r.stats.dataMs ?: continue
                // Один ответ ещё ничего не обещает (журнал 22.11: подбор сервиса нашёл три точки без
                // шума «с данными», и все замерзали через секунду). Долгая проба: данные должны идти
                // и через полторы секунды. Не удалось повторить рукопожатие — верим первой пробе.
                val long = runCatching {
                    prober.probeSustained(ep, cfg.account, peer, profile.takeIf { !it.isEmpty })
                }.getOrNull()
                if (long != null && long.dataTried && !long.dataSustained) {
                    val name = JunkLibrary.nameOf(profile)
                    if (warp) runCatching { NoiseMemory.note(this, net, name, NoiseBook.FROZE, ep.render()) }
                    TunnelDebug.stage("подбор сервиса: ${ep.render()} · $name — ${long.note.take(90)}, не беру")
                    continue
                }
                found += RescuePoint(ep, profile, ms, r.stats.site)
                break // одной рабочей комбинации на точку хватает
            }
        }
        // Где выходят проверенные точки — в память площадок этой сети.
        if (sites.isNotEmpty()) runCatching { SiteMemory.noteAll(this, net, sites) }
        val siteLine = if (sites.isEmpty()) "" else {
            ", выход: " + sites.values.groupingBy { it }.eachCount().entries
                .sortedByDescending { ExitSite.rank(it.key) }
                .joinToString(", ") { "${ExitSite.describe(it.key)} — ${it.value}" }
        }
        TunnelDebug.stage(
            "подбор сервиса: точек с данными — ${found.size}, " +
                "за ${(System.currentTimeMillis() - started) / 1000} с" + siteLine
        )
        // Выход за рубежом — первыми, дальше быстрые (с 1.10.34).
        return found.sortedWith(compareByDescending<RescuePoint> { ExitSite.rank(it.site) }.thenBy { it.dataMs })
            .let { list -> if (seekAbroad) list.take(dev.warpscout.core.tune.Shortlist.LIMIT) else list }
    }

    /** Подсеть /24 адреса IPv4 («8.34.70»); не IPv4 — сам адрес. */
    private fun subnet24(host: String): String {
        val parts = host.split('.')
        return if (parts.size == 4) parts.take(3).joinToString(".") else host
    }

    /**
     * Профили шума для подбора сервиса. С 1.10.30 первыми — маски: та, с которой на этой сети уже
     * шли данные, потом по [JunkLibrary.serviceOrder] (TLS, QUIC, SIP); «без шума» — последним.
     * Шум, который на этой сети замерзает (см. NoiseMemory), не пробуем вовсе. Раньше первым шёл
     * текущий шум — а он и был «none», который здесь замерзал (журнал 22.11, 19:07: подбор сервиса
     * нашёл три точки без шума, и петля пошла по второму кругу).
     */
    private fun rescueProfiles(cfg: WarpConfig): List<JunkProfile> {
        // Свой сервер AmneziaWG: шум и параметры H/S — договорённость с сервером, их не трогаем.
        if (!isWarpPeer(cfg)) return listOf(cfg.junk)
        val net = memoryNetKind()
        val settings = serviceSettings()
        val set = AwgJunk.of(settings.junkJc, settings.junkJmin, settings.junkJmax)
        val bad = runCatching { NoiseMemory.frozen(this, net) }.getOrDefault(emptySet())
        val worked = runCatching { NoiseMemory.preferred(this, net) }.getOrNull()
            ?.let { JunkLibrary.byName(it)?.withJunkSet(set) }
        val library = JunkLibrary.serviceOrder().map { it.withJunkSet(set) }
        // У разобранного из текста конфига профиль называется «imported»: возвращаем ему имя из
        // библиотеки, если шум тот же, — иначе в «Лучших конфигах» стояло бы непонятное «imported».
        val current = library.firstOrNull { sameJunk(it, cfg.junk) }?.let { cfg.junk.copy(name = it.name) } ?: cfg.junk
        val ordered = (listOfNotNull(worked) + library.filter { !it.isEmpty } + current + JunkLibrary.none())
            .distinctBy { junkKey(it) }
            .filter { JunkLibrary.nameOf(it) !in bad }
        return ordered.take(4).ifEmpty { listOf(JunkLibrary.tlsFixed()) }
    }

    /**
     * Отпечаток шума: сами пакеты и «мусорные» параметры AWG. Числа входят в ключ с beta4-10.4 —
     * иначе профиль, найденный с 16/40/70, считался бы тем же, что и с 4/40/70, и подъём потерял бы
     * рабочие параметры (свап только строки Endpoint в готовом тексте).
     */
    private fun junkKey(p: JunkProfile): String =
        JunkChunk.renderAll(p.i1 + p.i2) + "|" + p.awg.jc + "," + p.awg.jmin + "," + p.awg.jmax

    private fun sameJunk(a: JunkProfile, b: JunkProfile): Boolean = junkKey(a) == junkKey(b)

    /**
     * Подбор сервиса нашёл точки: записываем их тройкой этой сети (её видно в «Лучших конфигах» и в
     * «Резервной»), ставим в перебор сразу за текущей и поднимаем туннель на лучшей.
     */
    private fun applyRescue(found: List<RescuePoint>, cfg: WarpConfig, baseText: String, keepOld: Boolean = false, quick: Boolean = false) {
        val kind = memoryNetKind()
        val mobile = dev.warpscout.app.NetIdentity.isMobile(kind)
        val now = System.currentTimeMillis()
        val ready = found.mapNotNull { pt ->
            val text = if (sameJunk(pt.junk, cfg.junk)) {
                swapEndpointLine(baseText, pt.endpoint.render())
            } else {
                runCatching { WgConf.render(cfg.copy(endpoint = pt.endpoint, junk = pt.junk)) }.getOrNull()
            }
            text?.takeIf { it.isNotBlank() }?.let { pt to it }
        }
        if (ready.isEmpty()) {
            retryLaterAfterFailure("подбор сервиса: конфиг для найденных точек не собрался")
            return
        }
        runCatching {
            val group = if (mobile) ConfigShortlist.GROUP_MOBILE else ConfigShortlist.GROUP_WIFI
            val fresh = ready.map { (pt, text) ->
                ConfigShortlist.Entry(
                    endpoint = pt.endpoint.render(),
                    junk = pt.junk.name,
                    score = 0,
                    resourcesOk = ConfigShortlist.UNKNOWN,
                    resourcesTotal = 0,
                    configText = text,
                    savedAt = now,
                    network = group,
                    dataMs = pt.dataMs.toInt(),
                    site = pt.site.orEmpty()
                )
            }
            // Поиск выхода за рубежом (keepOld): найденные — первыми, прежняя тройка — запасными за
            // ними. Она проверена подбором целиком, и терять её ради непроверенных сайтами точек незачем.
            val old = if (keepOld) {
                ConfigShortlist.forGroup(this, group).filter { e -> fresh.none { it.endpoint == e.endpoint } }
            } else {
                emptyList()
            }
            val combined = (fresh + old).take(ConfigShortlist.MAX)
            ConfigShortlist.save(this, combined)
            val firstEp = combined.firstOrNull()?.endpoint
            val automaticBackup = combined.firstOrNull { it.endpoint != firstEp }?.endpoint
                ?: combined.getOrNull(1)?.endpoint
            if (automaticBackup != null) {
                val p = Prefs(this)
                if (p.updateAutomaticBackup(group, automaticBackup)) {
                    dev.warpscout.app.status.ServiceSettingsStore.syncFromPrefs(this)
                    val where = if (group == ConfigShortlist.GROUP_MOBILE) "мобильной сети" else "Wi-Fi"
                    TunnelDebug.stage("резервная точка по умолчанию для $where: $automaticBackup")
                }
            }
        }
        rescueQueue = ready.map { it.first.endpoint.render() }
        rescueNet = kind
        TunnelDebug.ok(
            (if (quick) "подбор сервиса нашёл рабочую точку: " else "подбор сервиса нашёл новую очередь: ") +
                ready.joinToString { (pt, _) ->
                    "${pt.endpoint.render()} (шум ${pt.junk.name}, данные ${pt.dataMs.toLong()} мс" +
                        (pt.site?.let { ", выход ${ExitSite.describe(it)}" } ?: "") + ")"
                } + (if (quick) " — поднимаю туннель сразу, прежние точки остаются запасными" else "")
        )
        val best = ready.first()
        lastConfigText = best.second
        failoverOrder = emptyList()
        failoverPos = -1
        cycleSilent.clear()
        cycleTried.clear()
        cycleSwitchedNoise = false
        // Не «с нуля»: иначе переподъём начал бы с точки, запомненной для этой сети, а она — из
        // очереди, которая только что не работала.
        rotationsSinceUp = 1
        netRestartAttempts = 0
        slowRetries = 0
        forceFastRetry = true
        autoRebind = true
        restartAfterNetworkChange("подбор нашёл ${best.first.endpoint.render()}", R.string.status_reconnect_net)
    }

    // ------------------------------------------------------------ тихий подбор для Wi-Fi (с 1.10.31)
    //
    // Сценарий из разговора 22.11: первый подбор был на мобильной, потом телефон перешёл на Wi-Fi, и
    // точки мобильной там работают — своих точек у Wi-Fi так и нет. Когда экран выключен 5 минут
    // подряд, подбираем точки для Wi-Fi тихо: туннель примерно на минуту гаснет и возвращается сам.
    // Один раз: после подбора у Wi-Fi есть свои точки (их держит дозор). Включили экран — подбор
    // прерывается, туннель сразу возвращается на прежнюю точку. Заряд ниже 20 % и не на зарядке —
    // ждём зарядки. Работающий туннель ради подбора больше ничем не прерывается.

    private val QUIET_IDLE_MS = 5 * 60_000L
    private val QUIET_MIN_BATTERY = 20

    /** На той же сети — не чаще раза в 6 часов: подбор мог ничего не найти. */
    private val QUIET_RETRY_MS = 6 * 3_600_000L

    /** Когда погас экран; 0 — горит. */
    @Volatile
    private var screenOffAt = 0L

    @Volatile
    private var quietScanRunning = false

    /** Тихий подбор прерван включением экрана — туннель возвращаем на прежнюю точку. */
    @Volatile
    private var quietAborted = false

    @Volatile
    private var quietTriedNet = ""

    @Volatile
    private var quietTriedAt = 0L

    /** Заряд в процентах (−1 — не знаем) и подключена ли зарядка. */
    private fun batteryState(): Pair<Int, Boolean> = runCatching {
        val sticky = registerReceiver(null, android.content.IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        val level = sticky?.getIntExtra(android.os.BatteryManager.EXTRA_LEVEL, -1) ?: -1
        val scale = sticky?.getIntExtra(android.os.BatteryManager.EXTRA_SCALE, 100) ?: 100
        val plugged = (sticky?.getIntExtra(android.os.BatteryManager.EXTRA_PLUGGED, 0) ?: 0) != 0
        (if (level < 0 || scale <= 0) -1 else level * 100 / scale) to plugged
    }.getOrDefault(-1 to false)

    /** Пора ли тихо подобрать точки для Wi-Fi. Зовётся со строкой статистики (раз в ~5 минут). */
    private fun maybeQuietScan() {
        if (destroyed || !wanted || stopped.get() || !TunnelState.up || quietScanRunning || rescueBusy.get()) return
        val offAt = screenOffAt
        val now = System.currentTimeMillis()
        if (offAt <= 0L || isScreenOn() || now - offAt < QUIET_IDLE_MS) return
        val kind = memoryNetKind()
        if (dev.warpscout.app.NetIdentity.isMobile(kind) || !kind.startsWith(dev.warpscout.app.NetIdentity.WIFI)) return
        // Свои точки у Wi-Fi уже есть — подбирать нечего.
        val own = runCatching { ConfigShortlist.forGroup(this, ConfigShortlist.GROUP_WIFI) }.getOrDefault(emptyList())
        if (own.isNotEmpty()) return
        if (quietTriedNet == kind && now - quietTriedAt < QUIET_RETRY_MS) return
        val (pct, charging) = batteryState()
        if (pct in 0 until QUIET_MIN_BATTERY && !charging) return
        quietTriedNet = kind
        quietTriedAt = now
        startQuietScan(now - offAt)
    }

    private fun startQuietScan(idleMs: Long) {
        val text = lastConfigText ?: return
        val cfg = runCatching { WgConf.toWarpConfig("WARP", text) }.getOrNull() ?: return
        val peer = runCatching { Crypto.unBase64(cfg.account.peerPublicB64) }.getOrNull()
            ?.takeIf { it.size == 32 } ?: return
        if (!rescueBusy.compareAndSet(false, true)) return
        quietScanRunning = true
        quietAborted = false
        TunnelDebug.stage(
            "тихий подбор: у Wi-Fi нет своих точек, экран выключен ${idleMs / 60_000} мин — подбираю для этой Wi-Fi " +
                "(туннель вернётся сам, а включишь экран — сразу)"
        )
        // Сессию гасим так же, как перед переподъёмом: проба тем же ключом рядом с работающей
        // сессией отбирает её у туннеля (WARP помнит один адрес на ключ).
        epoch.incrementAndGet()
        stopped.set(true)
        TunnelState.up = false
        starting = false
        TunnelState.busy = false
        closeAll()
        stopped.set(false)
        val gen = waitGen.incrementAndGet()
        TunnelState.phase = TunnelStatus.PHASE_RECONNECTING
        TunnelState.status = "подбираю точки для этой Wi-Fi — туннель вернётся сам"
        postNotification(TunnelState.status)
        Thread({
            var found: List<RescuePoint> = emptyList()
            try {
                found = runRescue(cfg, peer, gen)
            } catch (e: Throwable) {
                runCatching {
                    TunnelDebug.stage("тихий подбор не удался: ${e.javaClass.simpleName} ${e.message.orEmpty().take(80)}")
                }
            } finally {
                rescueBusy.set(false)
                quietScanRunning = false
            }
            if (destroyed || !wanted) return@Thread
            when {
                quietAborted -> {
                    TunnelDebug.stage("тихий подбор прерван: экран включён — возвращаю туннель")
                    restartAfterNetworkChange("экран включён во время подбора", R.string.status_reconnect_net)
                }
                // Подбор отменило другое событие (смена сети, «Включить», «Выключить»): подъёмом там
                // уже занялись — сами не вмешиваемся.
                gen != waitGen.get() -> Unit
                found.isEmpty() -> {
                    TunnelDebug.stage("тихий подбор: новых точек не нашлось — возвращаю прежнюю")
                    restartAfterNetworkChange("тихий подбор окончен", R.string.status_reconnect_net)
                }
                // Найденные — в тройку Wi-Fi (тройка мобильной остаётся), туннель — на лучшую.
                else -> applyRescue(found, cfg, text)
            }
        }, "warpscout-quiet-scan").apply { isDaemon = true; priority = Thread.MIN_PRIORITY }.start()
    }

    /** Экран включили посреди тихого подбора: остановить его, туннель вернёт поток подбора. */
    private fun abortQuietScan() {
        if (!quietScanRunning) return
        quietAborted = true
        waitGen.incrementAndGet()
    }

    // ------------------------------------------------------------ поиск выхода за рубежом (с 1.10.34)
    //
    // Журнал 23.11: Wi-Fi и LTE выходили через Москву (DME) — медиа Telegram «через раз и рывками».
    // Площадку выбирает маршрут оператора, но разные подсети Cloudflare приходят на разные площадки.
    // Человек выбрал (23.11): если выход на этой сети — в России, искать точку с выходом за рубежом
    // самому, но только на зарядке с погашенным экраном и не чаще раза в сутки на сеть. Туннель
    // гаснет примерно на минуту и возвращается сам; включили экран — сразу. Выключается в
    // «Автоматике» (ServiceSettings.abroadSearch).

    /** Дольше поиск не идёт: туннеля всё это время нет. */
    private val ABROAD_MAX_MS = 120_000L

    /**
     * Сколько тишины нужно, чтобы гасить туннель ради поиска выхода за рубежом (beta4-10.44).
     *
     * Три минуты: короткая пауза в мессенджере не должна стоить человеку разрыва соединения —
     * после поиска Telegram всё равно переподключается заново.
     */
    private val ABROAD_QUIET_TRAFFIC_MS = 3 * 60_000L

    /** Пора ли искать выход за рубежом. Зовётся со строкой статистики (раз в ~5 минут). */
    private fun maybeAbroadSearch() {
        if (destroyed || !wanted || stopped.get() || !TunnelState.up || quietScanRunning || rescueBusy.get()) return
        if (quietSession) return
        val offAt = screenOffAt
        val now = System.currentTimeMillis()
        if (offAt <= 0L || isScreenOn() || now - offAt < QUIET_IDLE_MS) return
        if (!serviceSettings().abroadSearch) return
        val site = ExitSite.fromSummary(TunnelState.linkExit)
        if (!ExitSite.isRussian(site)) return
        val (_, charging) = batteryState()
        if (!charging) return
        // Не гасим работающий туннель, если через него прямо сейчас идёт трафик (beta4-10.44).
        // Журнал 07.12, 18:23:17: «поиск выхода за рубежом … экран выключен 11 мин» погасил туннель
        // на 28 секунд — ровно в это время шёл Telegram, и он отвалился. Поиск подождёт тишины.
        val idle = plane?.idleForMs() ?: Long.MAX_VALUE
        if (idle < ABROAD_QUIET_TRAFFIC_MS) {
            TunnelDebug.stage(
                "поиск выхода за рубежом отложен: трафик шёл ${idle / 1000} с назад " +
                    "(жду ${ABROAD_QUIET_TRAFFIC_MS / 60_000} мин тишины)"
            )
            return
        }
        val kind = memoryNetKind()
        if (kind.isBlank()) return
        if (!SiteMemory.searchDue(this, kind)) return
        startAbroadSearch(site, kind, now - offAt)
    }

    private fun startAbroadSearch(site: String, kind: String, idleMs: Long) {
        val text = lastConfigText ?: return
        val cfg = runCatching { WgConf.toWarpConfig("WARP", text) }.getOrNull() ?: return
        if (!isWarpPeer(cfg)) return
        val peer = runCatching { Crypto.unBase64(cfg.account.peerPublicB64) }.getOrNull()
            ?.takeIf { it.size == 32 } ?: return
        if (!rescueBusy.compareAndSet(false, true)) return
        quietScanRunning = true
        quietAborted = false
        // Отметка поиска — до начала (пока «не нашлось»): раз в сутки на сеть, даже если поиск
        // прервут экраном, сменой сети или система закроет сервис посреди поиска.
        runCatching { SiteMemory.noteSearch(this, kind, false) }
        TunnelDebug.stage(
            "поиск выхода за рубежом: выход WARP через ${ExitSite.describe(site)}, телефон на зарядке, экран выключен " +
                "${idleMs / 60_000} мин — ищу точку с выходом за рубежом (туннель вернётся сам, а включишь экран — сразу)"
        )
        // Сессию гасим, как перед тихим подбором: проба тем же ключом рядом с работающей сессией
        // отбирает её у туннеля.
        epoch.incrementAndGet()
        stopped.set(true)
        TunnelState.up = false
        starting = false
        TunnelState.busy = false
        closeAll()
        stopped.set(false)
        val gen = waitGen.incrementAndGet()
        TunnelState.phase = TunnelStatus.PHASE_RECONNECTING
        TunnelState.status = "ищу точку с выходом за рубежом — туннель вернётся сам"
        postNotification(TunnelState.status)
        Thread({
            var found: List<RescuePoint> = emptyList()
            var failed = false
            try {
                found = runRescue(cfg, peer, gen, seekAbroad = true)
            } catch (e: Throwable) {
                failed = true
                runCatching {
                    TunnelDebug.stage("поиск выхода за рубежом не удался: ${e.javaClass.simpleName} ${e.message.orEmpty().take(80)}")
                }
            } finally {
                rescueBusy.set(false)
                quietScanRunning = false
            }
            if (destroyed || !wanted) return@Thread
            val abroad = found.filter { ExitSite.isAbroad(it.site) }
            when {
                quietAborted -> {
                    TunnelDebug.stage("поиск выхода за рубежом прерван: экран включён — возвращаю туннель, следующий поиск через сутки")
                    restartAfterNetworkChange("экран включён во время поиска", R.string.status_reconnect_net)
                }
                // Поиск отменило другое событие (смена сети, «Включить», «Выключить»): подъёмом там
                // уже занялись — сами не вмешиваемся.
                gen != waitGen.get() -> Unit
                abroad.isEmpty() -> {
                    TunnelDebug.stage(
                        if (failed) {
                            "поиск выхода за рубежом не удался — возвращаю прежнюю точку, следующий поиск через сутки"
                        } else {
                            "поиск выхода за рубежом: точек с выходом за рубежом на этой сети не нашлось — " +
                                "возвращаю прежнюю, следующий поиск через сутки"
                        }
                    )
                    restartAfterNetworkChange("поиск выхода окончен", R.string.status_reconnect_net)
                }
                else -> {
                    runCatching { SiteMemory.noteSearch(this, kind, true) }
                    TunnelDebug.ok(
                        "поиск выхода за рубежом: нашлось ${abroad.size} — " +
                            abroad.joinToString { "${it.endpoint.render()} (${ExitSite.describe(it.site)})" }
                    )
                    // Найденные — первыми в тройке этой сети, прежняя тройка — запасными за ними.
                    applyRescue(abroad, cfg, text, keepOld = true)
                }
            }
        }, "warpscout-abroad").apply { isDaemon = true; priority = Thread.MIN_PRIORITY }.start()
    }

    /** Цикл удался: промолчавшие в нём точки — в конец перебора (рядом нашлась живая, сеть ни при чём). */
    private fun commitCycleMarks() {
        val silent = synchronized(cycleSilent) {
            val copy = cycleSilent.toList()
            cycleSilent.clear()
            copy
        }
        cycleTried.clear()
        cycleSwitchedNoise = false
        // Поднялась точка, которая в этом же цикле молчала, — значит, молчала не она, а сеть
        // (с 1.10.42; то же правило, что у дозора). Журнал 24.11, 09:45:55–09:46:09: четыре точки
        // подряд не ответили, а через полминуты первая из них подняла туннель за 118 мс. Все четыре
        // тогда ушли в конец перебора — вместе с рабочей, на которой туннель и стоял.
        val upNow = currentEndpointLine().orEmpty()
        if (upNow.isNotEmpty() && silent.contains(upNow)) {
            TunnelDebug.stage("в этом цикле молчала и точка, что поднялась ($upNow), — молчала сеть, порядок перебора не трогаю")
            return
        }
        silent.distinct().forEach { sentryMarkDead(it) }
        if (silent.isNotEmpty()) {
            TunnelDebug.stage("промолчавшие в этом цикле — в конец перебора: ${silent.distinct().joinToString(", ")}")
        }
    }

    /**
     * Пауза перед медленным повтором: сначала коротко — обрыв часто длится секунды (лифт,
     * переключение соты, роутер перезагрузился), потом реже, чтобы не тратить батарею на сеть, где
     * WARP не проходит. 12 попыток — около 50 минут, как и прежний «час».
     */
    private fun slowRetryDelayMs(attempt: Int): Long = when {
        attempt <= 1 -> 30_000L
        attempt == 2 -> 60_000L
        attempt == 3 -> 2 * 60_000L
        else -> SLOW_RETRY_EVERY_MS
    }

    private fun pauseText(ms: Long): String =
        if (ms < 60_000L) "${ms / 1000} с" else "${ms / 60_000} мин"

    /** Отменить отложенное ожидание (медленный повтор, ожидание сети): см. [waitGen]. */
    private fun cancelWaits() {
        waitGen.incrementAndGet()
    }

    /**
     * Один отложенный медленный повтор на сервис. Новый план отменяет прежний, а сработавший повтор
     * не трогает туннель, который к этому времени уже поднялся сам.
     */
    private fun scheduleSlowRetry(attempt: Int, delayMs: Long) {
        val gen = waitGen.incrementAndGet()
        Thread({
            runCatching { Thread.sleep(delayMs) }
            if (gen != waitGen.get() || destroyed || !wanted) return@Thread
            if (TunnelState.up && plane != null && worker?.isAlive == true) return@Thread
            TunnelDebug.stage("медленный повтор $attempt из $SLOW_RETRY_LIMIT")
            restartAfterNetworkChange("медленный повтор", R.string.status_reconnect_net, slowAttempt = true)
        }, "warpscout-slow-retry").apply { isDaemon = true }.start()
    }

    /**
     * Причина отказа говорит «точка не ответила», а не «сеть не пропускает».
     *
     * Разница важна: в первом случае помогает смена адреса (и ждать незачем), во втором — смена
     * адреса ничего не даст, и лучше вернуться к медленным повторам той же точки.
     */
    private fun isSilentPoint(reason: String?): Boolean {
        val r = reason.orEmpty()
        return r.contains("молчит") || r.contains("ответа не было") ||
            r.contains("порт закрыт") || r.contains("port unreachable") ||
            // «Рукопожатие есть, данных нет» — тоже про точку, а не про сеть: следующая может работать.
            isDataDead(r)
    }

    /** «Порт закрыт» (ICMP) — прямой ответ сети, а не тишина: точка мертва без оговорок. */
    private fun isClosedPort(reason: String?): Boolean {
        val r = reason.orEmpty()
        return r.contains("порт закрыт") || r.contains("port unreachable")
    }

    /** Точка, которой поднят туннель сейчас: берём строку из текста конфига, а не из настроек. */
    private fun currentEndpointLine(): String? =
        lastConfigText?.lineSequence()
            ?.firstOrNull { it.trimStart().startsWith("Endpoint") && '=' in it }
            ?.substringAfter('=')
            ?.trim()
            ?.takeIf { it.isNotEmpty() }

    /** Сессия умерла на текущей точке (rekey не прошёл / тишина), а не сеть переключилась. */
    private fun isSessionDead(why: String): Boolean =
        why.startsWith("сессия не пересогласовывается") ||
            why.contains("молчит") ||
            why.contains("перестал отвечать")

    /**
     * Все точки в цикле промолчали с текущим шумом — до запуска долгого полного подбора один раз
     * пробуем запасной профиль шума (например, tls-fixed вместо chrome:apteka.ru) на первых двух точках.
     */
    private fun switchCycleNoise(): String? {
        if (cycleSwitchedNoise || cycleSilent.size < 2) return null
        val text = lastConfigText ?: return null
        val cfg = runCatching { WgConf.toWarpConfig("failover", text) }.getOrNull() ?: return null
        if (!isWarpPeer(cfg)) return null
        val alt = rescueProfiles(cfg).firstOrNull { !it.isEmpty && !sameJunk(it, cfg.junk) } ?: return null
        val top = failoverOrder.take(2).ifEmpty { listOfNotNull(currentEndpointLine()) }
        val firstLine = top.firstOrNull() ?: return null
        val firstEp = parseEndpoint(firstLine) ?: return null
        val rendered = runCatching { WgConf.render(cfg.copy(endpoint = firstEp, junk = alt)) }.getOrNull()
            ?.takeIf { it.isNotBlank() } ?: return null
        cycleSwitchedNoise = true
        lastConfigText = rendered
        failoverOrder = top
        failoverPos = 0
        cycleTried.clear()
        rotationsSinceUp = 1
        netRestartAttempts = 0
        forceFastRetry = true
        val noiseName = JunkLibrary.nameOf(alt)
        TunnelDebug.stage(
            "все точки промолчали с текущим шумом — до полного подбора пробую шум $noiseName на $firstLine"
        )
        TunnelState.phase = dev.warpscout.core.state.TunnelStatus.PHASE_RECONNECTING
        TunnelState.status = "пробую $firstLine ($noiseName)"
        postNotification(TunnelState.status)
        return firstLine
    }

    /**
     * Следующая точка из очереди последнего подключения: (адрес, готовый текст конфига).
     *
     * Меняем ровно одну строку — `Endpoint = host:port`. Ключи, профиль шума и маршруты остаются
     * теми же: это тот же туннель, просто на другой anycast-адрес Cloudflare. Порядок очереди —
     * тот же, что был в «переборе» (победитель подбора первым), то есть следующая точка обычно
     * тоже проверенная.
     *
     * null — менять некуда: очередь пуста (плитка/автозапуск без подбора), в ней одна точка или
     * мы уже перебрали всё, что разрешено (MAX_ROTATIONS).
     */
    private fun nextFailoverEndpoint(): Pair<String, String>? {
        if (rotationsSinceUp >= MAX_ROTATIONS) return null
        val text = lastConfigText ?: return null
        if (failoverOrder.isEmpty()) rebuildFailoverOrder()
        if (failoverOrder.size < 2) return null
        val current = currentEndpointLine()
        val from = failoverPos.takeIf { it in failoverOrder.indices }
            ?: current?.let { failoverOrder.indexOf(it) }
            ?: -1
        for (step in 1..failoverOrder.size) {
            val idx = (from + step).mod(failoverOrder.size)
            val host = failoverOrder[idx]
            if (host == current || host in cycleTried) continue
            failoverPos = idx
            return host to configForEndpoint(text, host)
        }
        return null
    }

    /**
     * Порядок перебора под текущую сеть: текущая точка → точка, работавшая на такой же сети →
     * очередь последнего подключения.
     *
     * Смысл в первых двух: адреса WARP не универсальны. В журнале с улицы на Wi-Fi работал
     * `162.159.192.10:500`, а на мобильной — `162.159.192.2:500`; без памяти сервис каждый раз
     * начинал с «чужой» точки, тратил на неё попытку и только потом доходил до рабочей.
     */
    private fun rebuildFailoverOrder() {
        val kind = memoryNetKind()
        // Посреди перебора порядок не трогаем. Раньше он строился заново на каждой попытке:
        // только что выбранной точкой вперёд, прежней (мёртвой) — второй, и следующий шаг вёл
        // обратно на неё. Перебор ходил между двумя мёртвыми точками и до остальных не доходил.
        // Новый порядок — в начале цикла, на другой сети или если его ещё нет.
        if (rotationsSinceUp > 0 && failoverOrder.isNotEmpty() && kind == failoverNet) return
        val current = currentEndpointLine()
        val remembered = runCatching { EndpointMemory.goodFor(this, kind) }.getOrNull()
        failoverOrder = orderedCandidates()
        failoverNet = kind
        failoverPos = current?.let { failoverOrder.indexOf(it) } ?: -1
        val backup = runCatching { backupFor(serviceSettings(), kind) }.getOrDefault("").trim()
        if (backup.isNotEmpty() && backup != current && !sentryDead(kind, backup)) {
            TunnelDebug.stage(
                "резервная точка ${if (dev.warpscout.app.NetIdentity.isMobile(kind)) "мобильной сети" else "Wi-Fi"}, " +
                    "выбранная вручную: $backup — она в переборе вторая"
            )
        } else if (remembered != null && remembered != current && !sentryDead(kind, remembered)) {
            TunnelDebug.stage("на сети «$kind» работала $remembered — она в переборе вторая")
        }
        // Сеть могла смениться — метки в снимке должны быть про неё.
        publishMarks()
        // Если порядок поправил дозор — показываем его в журнале: иначе не понять, почему сервис
        // пошёл не на следующую точку очереди, а через одну.
        if (failoverOrder.size > 1 && failoverOrder.any { it != current && sentryMarks.containsKey("$kind|$it") }) {
            TunnelDebug.stage("перебор с учётом дозора: " + failoverOrder.take(6).joinToString(", "))
        }
    }

    /**
     * Точки в порядке перебора для текущей сети. Состояние не меняет: им пользуются и перебор,
     * и дозор.
     *
     * Текущая → работавшая на такой же сети → живые по дозору (свежие первыми) → очередь
     * последнего подключения. Те, кого дозор дважды подряд застал мёртвыми, — в конец, но не вон:
     * точка может ожить, а мёртвыми могут оказаться и все сразу.
     */
    private fun orderedCandidates(): List<String> {
        val kind = memoryNetKind()
        val now = System.currentTimeMillis()
        val settings = runCatching { serviceSettings() }.getOrDefault(dev.warpscout.core.state.ServiceSettings())
        val queue = settings.failover
            .map { it.trim() }
            .filter { it.isNotEmpty() }
        // Тройка подбора именно для этой сети (Wi-Fi или мобильной) — раньше общей очереди.
        val netList = (if (dev.warpscout.app.NetIdentity.isMobile(kind)) settings.listMobile else settings.listWifi)
            .map { it.trim() }
            .filter { it.isNotEmpty() }
        val current = currentEndpointLine()
        val remembered = runCatching { EndpointMemory.goodFor(this, kind) }.getOrNull()
        // Резервная точка этой сети, выбранная человеком: на неё — первой после текущей.
        val backup = backupFor(settings, kind).trim().takeIf { it.isNotEmpty() }
        val prefix = "$kind|"
        val fresh = sentryMarks.entries
            .filter { (key, mark) ->
                key.startsWith(prefix) && mark.fails == 0 && mark.okAt > 0 && now - mark.okAt < SENTRY_FRESH_MS
            }
            .sortedByDescending { it.value.okAt }
            .map { it.key.removePrefix(prefix) }
        // Точки, которые сервис только что подобрал сам (см. applyRescue): проверены данными минуту
        // назад — раньше старой очереди и резервной из неё.
        val rescued = if (rescueNet == kind) rescueQueue else emptyList()
        val head = buildList {
            if (current != null) add(current)
            addAll(rescued)
            if (backup != null) add(backup)
        }
        val tail = buildList {
            if (remembered != null) add(remembered)
            addAll(fresh)
            addAll(netList)
            addAll(queue)
        }.distinct().filter { it !in head }
        // С 1.10.34 среди остальных точек — сначала те, что на этой сети выходили за рубежом, потом
        // неизвестные, московские — последними (см. SiteMemory). Резервная, выбранная человеком, и
        // только что подобранные остаются впереди: это решения, а не догадки.
        val sites = runCatching { SiteMemory.sitesFor(this, kind) }.getOrDefault(emptyMap())
        val all = (head + ExitSite.abroadFirst(tail) { sites[it] }).distinct()
        val (dead, alive) = all.partition { it != current && sentryDead(kind, it, now) }
        return alive + dead
    }

    /** Резервная точка для сети [kind]: своя у мобильной, своя у Wi-Fi (и прочих). */
    private fun backupFor(settings: dev.warpscout.core.state.ServiceSettings, kind: String): String =
        if (dev.warpscout.app.NetIdentity.isMobile(kind)) settings.backupMobile else settings.backup

    /** Точка не поднялась при переподключении: для перебора это то же, что две неудачные пробы. */
    private fun sentryMarkDead(endpoint: String) {
        val key = "${memoryNetKind()}|$endpoint"
        val before = sentryMarks[key] ?: SentryMark()
        sentryMarks[key] = SentryMark(okAt = before.okAt, fails = 2, failAt = System.currentTimeMillis())
        publishMarks()
    }

    /** Дозор дважды подряд не достучался до точки на этой сети, и было это недавно. */
    private fun sentryDead(kind: String, endpoint: String, now: Long = System.currentTimeMillis()): Boolean {
        val mark = sentryMarks["$kind|$endpoint"] ?: return false
        return mark.fails >= 2 && now - mark.failAt < SENTRY_DEAD_MS
    }

    // ------------------------------------------------------------ дозор

    /**
     * Дозор для только что поднятой сессии. Прежний поток гасим: у каждой сессии свой дозор, и
     * живёт он ровно столько, сколько её эпоха.
     */
    private fun startSentry(cfg: WarpConfig, myEpoch: Int) {
        runCatching { sentryThread?.interrupt() }
        sentryThread = null
        if (sentryBanned) return
        // Ключ сервера — 32 байта; без него проба ничего не докажет.
        val peerPublic = runCatching { Crypto.unBase64(cfg.account.peerPublicB64) }.getOrNull()
            ?.takeIf { it.size == 32 } ?: return
        val thread = Thread({
            try {
                sentryLoop(cfg, peerPublic, myEpoch)
            } catch (e: InterruptedException) {
                // штатная остановка вместе с сессией
            } catch (e: Throwable) {
                runCatching {
                    TunnelDebug.stage("дозор остановлен: ${e.javaClass.simpleName} ${e.message.orEmpty().take(80)}")
                }
            }
        }, "warpscout-sentry")
        thread.isDaemon = true
        thread.priority = Thread.MIN_PRIORITY
        sentryThread = thread
        thread.start()
    }

    private fun sentryLoop(cfg: WarpConfig, peerPublic: ByteArray, myEpoch: Int) {
        fun alive() = myEpoch == epoch.get() && !stopped.get() && !sentryOff && !sentryBanned
        var errorPasses = 0
        Thread.sleep(SENTRY_FIRST_MS)
        while (alive()) {
            // Только при живом туннеле, настоящей сети и включённом экране: ночью с погашенным
            // экраном дозор не будит модем ради проверки соседних точек.
            // На медленной связи (с 1.10.40) не ходит: пробы под нагрузкой метили бы живые точки молчащими.
            if (TunnelState.up && hasUsableNetwork() && !slowRadio() && isScreenOn()) {
                errorPasses = if (sentryPass(cfg, peerPublic, myEpoch) == SENTRY_ERRORS) errorPasses + 1 else 0
                if (errorPasses >= 3) {
                    sentryOff = true
                    TunnelDebug.stage("дозор: пробы не уходят (ошибки сокета) — выключен до переподключения")
                    return
                }
            }
            Thread.sleep(SENTRY_EVERY_MS)
        }
    }

    /**
     * Один обход: ближайшая по очереди точка и ещё одна по кругу.
     *
     * Ближайшая — та, на которую сервис перейдёт при аварии: знать про неё важнее всего. Вторая
     * перебирает остальные, чтобы со временем была проверена вся очередь.
     */
    private fun sentryPass(cfg: WarpConfig, peerPublic: ByteArray, myEpoch: Int): Int {
        val kind = memoryNetKind()
        val current = currentEndpointLine()
        val candidates = orderedCandidates().filter { it != current }
        if (candidates.isEmpty()) return SENTRY_IDLE
        val picks = buildList {
            add(candidates.first())
            val rest = candidates.drop(1)
            if (rest.isNotEmpty()) add(rest[(sentryPos++).mod(rest.size)])
        }
        val prober = WgProber(
            NetSettings(
                attempts = 1,
                timeoutMs = 1500,
                betweenAttemptsMs = 0,
                junkPacketsBeforeHandshake = 1,
                udpFactory = protectedUdp()
            )
        )
        // Сначала пробы, выводы — потом: молчание всех точек ещё надо отличить от молчания сети.
        val results = ArrayList<Triple<String, Verdict, Double?>>()
        for (line in picks) {
            if (myEpoch != epoch.get() || stopped.get() || !TunnelState.up) return SENTRY_IDLE
            val endpoint = parseEndpoint(line) ?: continue
            val (verdict, rtt) = sentryProbe(prober, endpoint, cfg, peerPublic)
            results += Triple(line, verdict, rtt)
        }
        if (myEpoch != epoch.get() || stopped.get()) return SENTRY_IDLE

        // Все выбранные точки промолчали. Это две разные вещи: точки и правда закрыли — или сеть
        // сейчас не пропускает НОВЫЕ соединения к WARP, не трогая уже идущее (так ведёт себя DPI).
        // Диагностика-8: с 05:34 все пробы дозора «молчат», а туннель на 188.114.97.1:500 жив и
        // делает rekey с первой инициации — и все запасные точки ушли в «мёртвые» зря. Различаем
        // одной контрольной пробой текущей точки с нового сокета: туннель на ней работает, и если
        // с нового порта молчит и она, виновата сеть, а не точки. Тогда метки точек не трогаем.
        var networkBlocks = false
        var controlNote: String? = null
        if (results.isNotEmpty() && results.all { it.second == Verdict.UDP_SILENT } && current != null) {
            val control = parseEndpoint(current)
            if (control != null && TunnelState.up) {
                val (cv, crtt) = sentryProbe(prober, control, cfg, peerPublic)
                if (myEpoch != epoch.get() || stopped.get()) return SENTRY_IDLE
                if (cv == Verdict.HANDSHAKE_OK || cv == Verdict.COOKIE_REPLY) {
                    controlNote = "контроль: текущая $current с нового порта ✓" +
                        (crtt?.let { " ${it.toLong()} мс" } ?: "") + " — молчат именно эти точки"
                } else {
                    networkBlocks = true
                    controlNote = "контроль: текущая $current с нового порта тоже молчит, а туннель на ней жив — " +
                        "новые соединения к WARP сейчас не проходят, точки мёртвыми не считаю"
                }
            }
        }

        val notes = ArrayList<String>()
        var learned = networkBlocks
        val now = System.currentTimeMillis()
        for ((line, verdict, rtt) in results) {
            val key = "$kind|$line"
            val before = sentryMarks[key] ?: SentryMark()
            when (verdict) {
                Verdict.HANDSHAKE_OK, Verdict.COOKIE_REPLY -> {
                    learned = true
                    sentryMarks[key] = SentryMark(okAt = now)
                    notes += "$line ✓" + (rtt?.let { " ${it.toLong()} мс" } ?: "")
                }
                Verdict.UDP_CLOSED -> {
                    // ICMP «порт закрыт» — ответ сети, а не потеря пакета: мертва сразу.
                    learned = true
                    sentryMarks[key] = SentryMark(okAt = before.okAt, fails = 2, failAt = now)
                    notes += "$line ✗ порт закрыт — в конец перебора"
                }
                Verdict.UDP_SILENT -> {
                    if (networkBlocks) {
                        // Молчит сеть, а не точка: прежняя отметка точки остаётся как была.
                        notes += "$line ✗ молчит"
                    } else {
                        learned = true
                        val fails = before.fails + 1
                        sentryMarks[key] = SentryMark(okAt = before.okAt, fails = fails, failAt = now)
                        notes += "$line ✗ молчит" + if (fails >= 2) " ($fails-й раз — в конец перебора)" else ""
                    }
                }
                else -> notes += "$line ? не проверена (${verdict.name.lowercase()})"
            }
        }
        controlNote?.let { notes += it }
        if (notes.isNotEmpty()) TunnelDebug.stage("дозор: " + notes.joinToString("; "))
        if (learned) publishMarks()
        return if (learned) SENTRY_INFO else if (notes.isEmpty()) SENTRY_IDLE else SENTRY_ERRORS
    }

    /**
     * До двух инициаций на точку. Ответ на любую — точка жива. «Порт закрыт» (ICMP) — мертва,
     * второй пакет не нужен. Молчание повторяем один раз: UDP теряется и на живой точке.
     * Возвращает вердикт и время ответа.
     */
    private fun sentryProbe(
        prober: WgProber,
        endpoint: Endpoint,
        cfg: WarpConfig,
        peerPublic: ByteArray
    ): Pair<Verdict, Double?> {
        var verdict = Verdict.ERROR
        var rtt: Double? = null
        for (attempt in 0 until 2) {
            val result = prober.probe(endpoint, cfg.account, peerPublic, cfg.junk)
            lastSentryProbeAt = System.currentTimeMillis()
            // Если сервер принял пробу за роуминг — один пакет текущей сессии возвращает адрес назад.
            runCatching { plane?.keepaliveNow() }
            verdict = result.stats.bestVerdict
            rtt = result.stats.minRtt
            if (result.accepted || verdict != Verdict.UDP_SILENT) break
        }
        return verdict to rtt
    }

    /** UDP-сокет пробы мимо туннеля: без protect() проба ушла бы внутрь WARP («WARP через WARP»). */
    private fun protectedUdp(): UdpSocketFactory = UdpSocketFactory { _ ->
        val socket = DatagramSocket(null).apply { reuseAddress = true }
        if (!runCatching { protect(socket) }.getOrDefault(false)) {
            runCatching { socket.close() }
            throw java.io.IOException("protect() отказал")
        }
        socket
    }

    /** «host:port» или «[v6]:port» → [Endpoint]; всё прочее (имена записей, мусор) — null. */
    private fun parseEndpoint(text: String): Endpoint? = runCatching {
        val t = text.trim()
        val host: String
        val port: Int
        if (t.startsWith("[")) {
            host = t.substring(1, t.indexOf(']'))
            port = t.substringAfterLast("]:").toInt()
        } else {
            host = t.substringBeforeLast(':')
            port = t.substringAfterLast(':').toInt()
        }
        if (host.isBlank() || host.any { it.isWhitespace() }) null else Endpoint(host, port)
    }.getOrNull()

    /**
     * С чего начинать подъём после смены сети: если на такой же сети уже работала конкретная
     * точка — начинаем сразу с неё. Это и есть «переключается быстро»: без лишней неудачной
     * попытки на адресе, который в этой сети закрыт.
     */
    private fun preferredStartText(text: String): String {
        val current = endpointOf(text)
        val kind = memoryNetKind()
        val remembered = runCatching { EndpointMemory.goodFor(this, kind) }.getOrNull() ?: return text
        if (remembered == current) return text
        // Дозор недавно дважды не достучался до неё — начинать с неё значит потерять попытку.
        if (sentryDead(kind, remembered)) return text
        TunnelDebug.stage("на «$kind» работала $remembered — начинаю с неё, а не с $current")
        return configForEndpoint(text, remembered, kind)
    }

    /**
     * Подставляет в конфиг [baseText] адрес [endpoint], а если для этой точки и текущей сети в
     * [ConfigShortlist] сохранён её проверенный профиль обфускации (`junk`) — берёт его, а не
     * оставляет шум от предыдущей (упавшей) точки. Маршруты, DNS, MTU и ключи остаются из [baseText].
     */
    private fun configForEndpoint(baseText: String, endpoint: String, kind: String = memoryNetKind()): String {
        val group = if (dev.warpscout.app.NetIdentity.isMobile(kind)) ConfigShortlist.GROUP_MOBILE
            else ConfigShortlist.GROUP_WIFI
        val entry = runCatching {
            ConfigShortlist.forGroup(this, group).firstOrNull { it.endpoint.trim() == endpoint && it.configText.isNotBlank() }
                ?: ConfigShortlist.load(this).firstOrNull { it.endpoint.trim() == endpoint && it.configText.isNotBlank() }
        }.getOrNull()
        if (entry != null) {
            val baseCfg = runCatching { WgConf.toWarpConfig("WARP", baseText) }.getOrNull()
            val entryCfg = ConfigShortlist.config(entry)
            if (baseCfg != null && entryCfg != null) {
                val rendered = runCatching { WgConf.render(baseCfg.copy(endpoint = entryCfg.endpoint, junk = entryCfg.junk)) }.getOrNull()
                if (!rendered.isNullOrBlank()) {
                    if (baseCfg.junk.copy(name = "") != entryCfg.junk.copy(name = "")) {
                        val junkNote = entry.junk.ifBlank { entryCfg.junk.name }
                        TunnelDebug.stage("для $endpoint беру её проверенный шум ($junkNote)")
                    }
                    return rendered
                }
            }
        }
        return swapEndpointLine(baseText, endpoint)
    }

    /** Строка Endpoint из произвольного текста конфига. */
    private fun endpointOf(text: String): String? =
        text.lineSequence()
            .firstOrNull { it.trimStart().startsWith("Endpoint") && '=' in it }
            ?.substringAfter('=')?.trim()?.takeIf { it.isNotEmpty() }

    /** Текст конфига с другой строкой `Endpoint =`. Всё остальное байт в байт прежнее. */
    private fun swapEndpointLine(text: String, endpoint: String): String =
        text.lineSequence().joinToString("\n") { line ->
            if (line.trimStart().startsWith("Endpoint") && '=' in line) "Endpoint = $endpoint" else line
        }

    /**
     * Ждём исход попытки: поднялся / провалился / не дождались.
     *
     * Раньше здесь было только «поднялся или нет», и провал выяснялся лишь по концу окна: точка
     * отвечала «порт закрыт» за 0,5 с, а сервис ещё 14,5 с ждал, прежде чем взять следующую. В
     * журнале это ровно те паузы между «✗ handshake не прошёл» и «перехожу на …» — две мёртвые
     * точки стоили полминуты, хотя работы там на две секунды.
     */
    private fun awaitAttempt(timeoutMs: Int): Int {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (stopped.get()) return ATTEMPT_FAILED
            if (TunnelState.up) return ATTEMPT_UP
            // Сервис уже сказал, что попытка кончилась: handshake не прошёл, ошибка записана.
            if (TunnelState.phase == dev.warpscout.core.state.TunnelStatus.PHASE_FAILED) return ATTEMPT_FAILED
            if (TunnelState.error != null && !starting) return ATTEMPT_FAILED
            runCatching { Thread.sleep(100) }
        }
        return if (TunnelState.up) ATTEMPT_UP else ATTEMPT_TIMEOUT
    }

    /** Wi-Fi / мобильная / Ethernet по возможностям сети — ключ для памяти точек. */
    private fun kindOf(caps: android.net.NetworkCapabilities?): String = when {
        caps == null -> ""
        caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
        caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR) -> "мобильная"
        caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_ETHERNET) -> "Ethernet"
        else -> ""
    }

    /**
     * Запомнить сеть, на которой поднимались: по ней выбирается первая точка. Ключ — с оператором
     * или шлюзом (см. NetIdentity): у двух операторов разные фильтры, и точки помнятся отдельно.
     */
    private fun rememberNetKind(network: android.net.Network) {
        val kind = runCatching {
            val cm = getSystemService(android.net.ConnectivityManager::class.java)
            dev.warpscout.app.NetIdentity.keyOf(this, network, cm?.getNetworkCapabilities(network))
        }.getOrDefault("")
        if (kind.isNotEmpty()) lastNetKind = kind
    }

    /**
     * Тип связи сети туннеля сейчас (с 1.10.40): известной сети туннеля, иначе — системной сети по
     * умолчанию (до подъёма точки отсчёта ещё нет).
     */
    private fun currentRadio(): String {
        val known = tunnelRadio
        if (known.isNotEmpty() || baselineNetwork != null) return known
        return runCatching { dev.warpscout.app.NetIdentity.radioOf(this, underlyingNetwork()) }.getOrDefault("")
    }

    /**
     * Медленная мобильная связь — H+, H, 3G, EDGE (с 1.10.40). На ней задержка под нагрузкой доходит
     * до секунд: окна рукопожатия и проверки данных шире, тяжёлые проверки после подъёма не идут, а
     * замерзания шуму не приписываются (журнал 23.11, 15:13–15:56: пинг 1157 мс, замер 1,1 Мбит/с).
     */
    private fun slowRadio(): Boolean = dev.warpscout.app.NetIdentity.isSlowRadio(currentRadio())

    /**
     * Запомнить тип связи сети туннеля. Сменился — пояснения про медленную связь снова пишутся один раз;
     * [announce] — строка «мобильная связь: LTE → H+» (смена типа на той же сети).
     */
    private fun updateRadio(network: android.net.Network?, announce: Boolean = false) {
        val radio = runCatching { dev.warpscout.app.NetIdentity.radioOf(this, network) }.getOrDefault("")
        val was = tunnelRadio
        if (radio == was) return
        tunnelRadio = radio
        slowRadioSaid.clear()
        if (announce && radio.isNotEmpty() && was.isNotEmpty()) TunnelDebug.stage("мобильная связь: $was → $radio")
    }

    /** Пояснение про медленную связь — один раз на тип связи, а не на каждом подъёме. */
    private fun noteSlowRadio(what: String) {
        val radio = currentRadio()
        if (slowRadioSaid.add("$radio|$what")) TunnelDebug.stage("медленная мобильная связь ($radio): $what")
    }

    /** Вид сети для памяти точек: последний известный, иначе — по активной сети. */
    private fun memoryNetKind(): String = lastNetKind.ifBlank {
        runCatching { dev.warpscout.app.NetIdentity.currentKey(this) }.getOrDefault("").ifBlank { netKind() }
    }

    /**
     * Сеть, через которую сейчас пойдёт защищённый сокет: системная сеть по умолчанию, если это не
     * VPN. Наш tun к этому моменту закрыт (подъём всегда начинается с закрытия прежнего), поэтому
     * система отдаёт настоящую сеть. Если она всё ещё называет VPN — честно не знаем (null), и
     * точку отсчёта поставит первое событие сети, как раньше.
     */
    private fun underlyingNetwork(): android.net.Network? = runCatching {
        val cm = getSystemService(android.net.ConnectivityManager::class.java) ?: return@runCatching null
        val network = cm.activeNetwork ?: return@runCatching null
        val caps = cm.getNetworkCapabilities(network) ?: return@runCatching null
        if (caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN)) null else network
    }.getOrNull()

    /** Есть ли хоть одна настоящая (не наша VPN) сеть с интернетом. */
    private fun hasUsableNetwork(): Boolean = runCatching {
        val cm = getSystemService(android.net.ConnectivityManager::class.java) ?: return@runCatching true
        cm.allNetworks.any { n ->
            val caps = cm.getNetworkCapabilities(n) ?: return@any false
            caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
        }
    }.getOrDefault(true)

    /**
     * Сеть, которую система признала рабочей: есть интернет, это не наш VPN и проверка доступа
     * пройдена (`NET_CAPABILITY_VALIDATED`).
     */
    private fun hasValidatedNetwork(): Boolean = runCatching {
        val cm = getSystemService(android.net.ConnectivityManager::class.java) ?: return@runCatching true
        cm.allNetworks.any { n ->
            val caps = cm.getNetworkCapabilities(n) ?: return@any false
            caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
                caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        }
    }.getOrDefault(true)

    /**
     * Ждём готовности сети перед попыткой: сразу после включения Wi-Fi адрес ещё раздаётся, а
     * портал проверки доступа не пройден — четыре инициации в это время уходят в никуда и тратят
     * модем. Ждём не больше трёх секунд: если сеть так и не «подтвердилась», пробуем как есть —
     * на части прошивок VALIDATED не выставляется вообще.
     */
    private fun awaitNetworkReady(timeoutMs: Long): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (stopped.get()) return false
            if (hasValidatedNetwork()) return true
            runCatching { Thread.sleep(100) }
        }
        return hasValidatedNetwork()
    }

    /**
     * Ждём возвращения сети после вынужденного снятия туннеля и поднимаем его сами.
     *
     * Одна проверка раз в 15 секунд — это системный вызов, радио она не будит. Дольше держать
     * бессмысленно: сеть либо есть, либо нет.
     */
    private fun scheduleRevive() {
        // Ожидание одно на сервис: новое отменяет прежнее (см. [waitGen]). Раньше флаг «уже жду»
        // мог остаться от ожидания, которое уже никому не нужно, и новое тогда не заводилось.
        val gen = waitGen.incrementAndGet()
        reviving = true
        Thread({
            try {
                while (gen == waitGen.get() && wanted && !destroyed && !TunnelState.up) {
                    runCatching { Thread.sleep(15_000) }
                    if (gen != waitGen.get() || !wanted || destroyed || TunnelState.up) return@Thread
                    if (!hasUsableNetwork()) continue
                    if (lastConfigText == null) return@Thread
                    TunnelDebug.stage("сеть вернулась — поднимаю туннель без нажатия")
                    // Бюджет быстрых попыток для этого случая не тратим: сеть только что появилась.
                    forceFastRetry = true
                    autoRebind = true
                    netRestartAttempts = 0
                    rotationsSinceUp = 0
                    restartAfterNetworkChange("сеть вернулась сама", R.string.status_reconnect_net)
                    return@Thread
                }
            } finally {
                reviving = false
            }
        }, "warpscout-net-revive").apply { isDaemon = true }.start()
    }

    companion object {
    // 
    // Константы и сборка текста конфига для MASQUE — часть выключенного резерва (beta4-10.44).
    // Путь в этот код закрыт: startMasqueDataPath и scheduleMasqueFallback закомментированы выше.
    // 
//        // User requested a real-device MASQUE fallback trial. This enables attempts but does not itself
//        // imply that CONNECT-IP or bidirectional traffic has already passed end-to-end validation.
//        // Резерв MASQUE окончательно выключен (1.10.51-beta4-10.15). Причина из журнала 06.12:
//        // TCP до Cloudflare встаёт за 78 мс, а TLS-рукопожатие с SNI consumer-masque.cloudflareclient.com
//        // сеть вырезает на всех адресах 162.159.198.x — канал не поднимается ни разу за сессию.
//        // Транспорт оставлен в коде: если Cloudflare переедет на другое имя/адрес, его можно вернуть.
//        private const val MASQUE_FALLBACK_E2E_VALIDATED = false
//        internal const val MASQUE_MARKER = "# WarpScout-Transport: MASQUE-H2"
//        private const val MASQUE_FIRST_TRAFFIC_TIMEOUT_MS = 20_000L
//        private const val MASQUE_RETRY_COOLDOWN_MS = 5 * 60 * 1000L
//
//        /** Собирает текст конфига с маркером прямого Cloudflare MASQUE H2/TCP (CONNECT-IP). */
//        internal fun buildMasqueConfigText(
//            account: WarpAccount,
//            allowedIps: String,
//            dns: List<String>,
//            mtu: Int,
//            extraComments: List<String> = emptyList(),
//        ): String {
//            val endpointHost = account.masqueEndpoint ?: "162.159.198.2"
//            val masqueCfg = WarpConfig(
//                name = "Cloudflare MASQUE",
//                account = account,
//                endpoint = Endpoint(endpointHost, 443),
//                junk = JunkLibrary.none(),
//                allowedIps = allowedIps.ifBlank { "0.0.0.0/0, ::/0" },
//                dns = dns,
//                mtu = mtu.coerceIn(576, 1280),
//                comments = extraComments + "Cloudflare MASQUE H2/TCP reserve; client EC credentials",
//            )
//            return MASQUE_MARKER + "\n" + WgConf.render(masqueCfg)
//        }
//
        /** Живой экземпляр сервиса в этом процессе (см. onCreate). */
        @Volatile
        private var live: WarpVpnService? = null

        /**
         * Соединения приложений через tun (с 1.10.50-beta1, см. TcpGuard): один на процесс — соединения
         * переживают и переподключение, и новый экземпляр сервиса.
         */
        private val tcpGuard = TcpGuard()

        /** Сеть, на которой туннель последний раз поднялся (Network.networkHandle; 0 — не поднимался). */
        @Volatile
        private var lastUpNetHandle = 0L

        /** Сколько держать прежний tun, если новый так и не поднялся (см. parkTun). */
        private const val PARK_MAX_MS = 20_000L

        /** Подбор сервиса не даёт телефону уснуть не дольше этого (см. startRescue). */
        private const val RESCUE_WAKE_MS = 120_000L

        /** Сколько соединений за раз спрашиваем у системы, чьи они (по ~1 мс каждое). */
        private const val MAX_RESET_LOOKUPS = 64

        /** Сбросы по ходу сессии — в журнал не больше стольких. */
        private const val REACTIVE_SAY_LIMIT = 5

        const val ACTION_START = "dev.warpscout.app.tunnel.START"
        const val ACTION_STOP = "dev.warpscout.app.tunnel.STOP"
        const val ACTION_REFRESH_NOTIFICATION = "dev.warpscout.app.tunnel.REFRESH_NOTIFICATION"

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

        /** Сравнительная проба с сокетами, закреплёнными за вторым выходом. */
        const val ACTION_TUNNEL_LANE_SPEED_COMPARISON = "dev.warpscout.app.tunnel.TUNNEL_LANE_SPEED_COMPARISON"
        const val EXTRA_SPEED_COMPARISON_ID = "speedComparisonId"
        const val EXTRA_SPEED_COMPARISON_LANE = "speedComparisonLane"

        /** Адреса второго выхода обновились: сменить таблицу на лету (см. handleSecondRoutes). */
        const val ACTION_SECOND_ROUTES = "dev.warpscout.app.tunnel.SECOND_ROUTES"

        /** План обхода DPI или его переключатель поменялись (с 1.10.49-beta3, см. handleDpiReload). */
        const val ACTION_DPI_RELOAD = "dev.warpscout.app.tunnel.DPI_RELOAD"
        const val ACTION_OPERA_CHECK = "dev.warpscout.app.tunnel.OPERA_CHECK"

        /** Ответ на вопрос про Telegram (с 1.10.36, см. handleTelegramAnswer): «Переключить» / «Оставить». */
        const val ACTION_TG_SWITCH = "dev.warpscout.app.tunnel.TG_SWITCH"
        const val ACTION_TG_STAY = "dev.warpscout.app.tunnel.TG_STAY"

        const val ACTION_LAN_PROXY_RELOAD = "dev.warpscout.app.tunnel.LAN_PROXY_RELOAD"
        const val ACTION_LAN_PROXY_RESET = "dev.warpscout.app.tunnel.LAN_PROXY_RESET"

        /** Сеть, о которой задан вопрос про Telegram. */
        const val EXTRA_NET = "net"

        /** Старт для проверки в подборе: без автозамера скорости (подбор мерит сам). */
        const val EXTRA_QUIET = "quiet"

        /** Внутренний код «адрес замера вне туннеля» для SpeedTest.Result.state. */
        private const val SPEED_BYPASS_CODE = 99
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
        private const val CHANNEL = "warpscout.tunnel.quiet"
        private const val STATUS_ICON_CHANNEL = "warpscout.tunnel.status_icon"
        private const val LEGACY_CHANNEL = "warpscout.tunnel"
        private const val NOTIF_ID = 4200

        /** Уведомление с вопросом про Telegram (с 1.10.36): своё, не туннельное. */
        private const val NOTIF_ASK_ID = 4201

        /** Уведомление «Telegram закреплён за WARP, а медиа не грузится» (с 1.10.44-beta1). */
        private const val NOTIF_TG_NOTE_ID = 4202

        /** Proton Free: серверы не ответили, можно получить новый ключ/сервер. */
        private const val NOTIF_PROTON_DOWN_ID = 4204

        /** Не чаще раза в 6 часов — об одном и том же. */
        private const val TG_PINNED_WARN_GAP_MS = 6 * 60 * 60_000L

        /** Страны второго выхода, далёкие от серверов Telegram в Амстердаме (с 1.10.44-beta1). */
        private val TG_FAR_COUNTRIES = setOf("US", "CA", "MX", "JP", "SG")

        /** Пометка проверки связи «ответ пришёл, но не через WARP» — по ней узнаём «трафик мимо туннеля». */
        private const val BYPASS_WARP_NOTE = "ответ пришёл мимо WARP"

        /** Ночная диагностика: первые 10 минут после подъёма, затем раз в час (с 1.10.51-beta4-10.9). */
        private const val WIFI_DIAGNOSTIC_FIRST_MS = 10 * 60_000L
        // С 1.10.51-beta4-10.9 — раз в час вместо получаса и вдвое меньшей пробой: ночью это была
        // самая дорогая фоновая работа (три пробы, одна из них мимо туннеля, и 45 с wake lock).
        private const val WIFI_DIAGNOSTIC_INTERVAL_MS = 60 * 60_000L
        private const val WIFI_DIAGNOSTIC_WAKE_MS = 45_000L
        private const val WIFI_DIAGNOSTIC_BYTES = 64 * 1024
        private const val WIFI_DIAGNOSTIC_REQUEST = 4203

        /** «Трафик мимо туннеля» переподнимаем не чаще раза в 15 минут (с 1.10.44-beta1). */
        private const val BYPASS_HEAL_GAP_MS = 15 * 60_000L

        /** Замер после подъёма не повторяем, если на той же точке и сети он был так недавно и прошёл (с 1.10.44-beta1). */
        private const val UP_SPEED_GAP_MS = 10 * 60_000L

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

        /** Перерисовать уведомление туннеля после изменения только его статусного значка. */
        fun refreshNotification(context: Context) {
            runCatching {
                context.startService(Intent(context, WarpVpnService::class.java).apply {
                    action = ACTION_REFRESH_NOTIFICATION
                })
            }
        }

        /** Попросить полный замер скорости через туннель (итог придёт в снимке состояния). */
        fun requestSpeedTest(context: Context) {
            runCatching {
                context.startService(Intent(context, WarpVpnService::class.java).apply { action = ACTION_SPEED })
            }
        }

        /** Probe Cloudflare through a selected WilyScout lane (0 = WARP, 1 = second exit). */
        fun requestTunnelLaneSpeedComparison(context: Context, requestId: String, lane: Int) {
            runCatching {
                context.startService(Intent(context, WarpVpnService::class.java).apply {
                    action = ACTION_TUNNEL_LANE_SPEED_COMPARISON
                    putExtra(EXTRA_SPEED_COMPARISON_ID, requestId)
                    putExtra(EXTRA_SPEED_COMPARISON_LANE, lane)
                })
            }.onFailure { t ->
                runCatching {
                    TunnelLaneComparisonBridge.write(
                        context,
                        requestId,
                        org.json.JSONObject()
                            .put("requestId", requestId)
                            .put("lane", lane)
                            .put("lines", org.json.JSONArray().put(
                                "Сервис сравнения маршрута не запустился: ${t.javaClass.simpleName} ${t.message.orEmpty().take(100)}"
                            ))
                            .put("downloadKbps", -1)
                            .put("uploadKbps", -1),
                    )
                }.onFailure { writeError ->
                    TunnelDebug.problem("Сравнение: не удалось сохранить ошибку запуска сервиса: ${writeError.javaClass.simpleName}")
                }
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

        /** Применить настройки локального LAN/Wi-Fi прокси на лету без перезапуска VPN. */
        fun reloadLanProxy(context: Context) {
            runCatching {
                context.startService(Intent(context, WarpVpnService::class.java).apply { action = ACTION_LAN_PROXY_RELOAD })
            }
        }

        /** Сбросить статистику подключённых клиентов LAN-прокси в ОЗУ. */
        fun resetLanProxyStats(context: Context) {
            runCatching {
                context.startService(Intent(context, WarpVpnService::class.java).apply { action = ACTION_LAN_PROXY_RESET })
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

        /** Запустить проверку выхода Opera VPN (через WARP или напрямую по текущей настройке). */
        fun requestOperaCheck(context: Context) {
            runCatching {
                context.startService(Intent(context, WarpVpnService::class.java).apply { action = ACTION_OPERA_CHECK })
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
}
