package dev.warpscout.desktop.tunnel

import dev.warpscout.core.config.WgConf
import dev.warpscout.core.junk.JunkLibrary
import dev.warpscout.core.model.Endpoint
import dev.warpscout.core.model.ResourceCheck
import dev.warpscout.core.model.ResourceResult
import dev.warpscout.core.model.WarpConfig
import dev.warpscout.core.net.HttpClient
import dev.warpscout.core.net.NetSettings
import dev.warpscout.core.net.ResourceProber
import dev.warpscout.core.tune.TunnelVerifier
import dev.warpscout.core.tunnel.DataPlane
import dev.warpscout.core.tunnel.ExitRouter
import dev.warpscout.core.tunnel.IpPacket
import dev.warpscout.core.tunnel.PacketQueueIn
import dev.warpscout.core.tunnel.SecondRetry
import dev.warpscout.core.tunnel.SharedPacketOut
import dev.warpscout.core.tunnel.SocketUdpChannel
import dev.warpscout.core.tunnel.UdpChannel
import java.io.File
import java.io.InputStream
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.Socket
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * Собственный встроенный туннель WarpScout для Windows — без установки AmneziaWG и сторонних VPN.
 *
 * Архитектура 1-в-1 с Android `WarpVpnService`:
 *  • виртуальный сетевой адаптер создаётся напрямую через встроенную подписанную `wintun.dll`;
 *  • шифрование, WireGuard/AmneziaWG handshake, мусорные пакеты, keepalive, пересогласование сессии
 *    (rekey) и детектор зависаний (`StallDetector`) выполняются нашим ядром [DataPlane] из `:core`;
 *  • «Второй выход» работает внутри того же адаптера через [ExitRouter] + [TunDispatcher] + второй
 *    [DataPlane] — при отказе второго сервера трафик мгновенно и без разрыва возвращается в WARP;
 *  • системные маршруты (`0.0.0.0/1 + 128.0.0.0/1`) накатываются ТОЛЬКО после подтверждённого
 *    криптографического handshake, а до IP точек добавляются `/32` bypass-маршруты через физический
 *    шлюз — петля маршрутизации и «сломанный интернет» исключены.
 */
class NativeWintunTunnelManager(
    private val nativeDir: File,
    private val runner: CommandRunner = ProcessCommandRunner(),
    netConfig: PlatformNetConfigurator? = null,
    private val tunFactory: (String) -> TunDevice = { name ->
        if (WindowsAutostart.isLinux()) LinuxTunDevice.open(name)
        else WintunDevice.open(name, nativeDir)
    },
    private val udpFactory: (Endpoint) -> UdpChannel = { ep -> SocketUdpChannel(DatagramSocket(), ep, timeoutMs = 1500) },
    private val onState: (TunnelSnapshot) -> Unit = {},
    private val onLog: (String) -> Unit = {},
    private val exitProber: () -> ExitInfo = { TraceAndSpeed.probeExitInfo() },
    private val handshakeWaitMs: Long = 8000L,
    private val statsPollMs: Long = 1500L,
    private val requireElevationCheck: Boolean = true,
    private val skipNetConfig: Boolean = false,
    private val directTcpSocketFactory: () -> Socket = { Socket() },
    private val directUdpSocketFactory: () -> DatagramSocket = { DatagramSocket() }
) {
    private val netConfig: PlatformNetConfigurator = netConfig ?: if (WindowsAutostart.isLinux()) {
        LinuxNetConfigurator(runner, onLog = onLog)
    } else {
        WindowsNetConfigurator(runner, onLog = onLog)
    }

    companion object {
        const val ADAPTER_NAME = "WilyScout"
        const val PROBE_ADAPTER_NAME = "WilyScoutProbe"
        const val MAX_FAILOVER_QUEUE = WindowsTunnelManager.MAX_FAILOVER_QUEUE
        const val COOLDOWN_MS = WindowsTunnelManager.COOLDOWN_MS
    }

    @Volatile
    var snapshot: TunnelSnapshot = TunnelSnapshot()
        private set

    /** Фактически подключённая конфигурация (включая сработавшую резервную точку). */
    @Volatile
    var activeConfig: WarpConfig? = null
        private set

    @Volatile
    private var activeQueue: List<WarpConfig> = emptyList()

    @Volatile
    private var activeQueueIndex: Int = 0

    @Volatile
    private var activeSecondExit: SecondExitSpec = SecondExitSpec()

    // Текущие активные ресурсы туннеля.
    @Volatile
    private var activeTun: TunDevice? = null

    @Volatile
    private var activeDispatcher: ActiveTunDispatcher? = null

    @Volatile
    private var activeForwarder: DirectRuForwarder? = null

    /** Маршруты «Обхода РФ» через физический шлюз, которые надо снять при закрытии (1.10.79). */
    private var activeDirectRouteCidrs: List<String> = emptyList()

    /** Сколько TCP-пакетов пришло в TUN, хотя в режиме маршрутов ОС их быть не должно (1.10.79). */
    private val directTcpFallbacks = java.util.concurrent.atomic.AtomicLong(0)

    /** Локальный DNS-разделитель зон для пресета «Обход РФ» (1.10.79). */
    private var activeDnsSplitter: LocalDnsSplitter? = null

    @Volatile
    private var activeUseDirectRu: Boolean = false

    private val activeExitRouterRef = AtomicReference<ExitRouter>(ExitRouter.EMPTY)

    @Volatile
    private var activeSecondBypassIps: List<String> = emptyList()

    @Volatile
    private var activeSecondHasIpv6: Boolean = false

    @Volatile
    private var activeSecondAllForeign: Boolean = false

    @Volatile
    private var activeSecondSyncHosts: List<String> = emptyList()

    @Volatile
    private var primaryPlane: DataPlane? = null

    @Volatile
    private var secondaryPlane: DataPlane? = null

    /**
     * Дополнительные выходы (1.10.81): номер выхода в [ExitRouter] → его сессия и очередь.
     * Номер 1 — прежний «Второй выход» (он же первый в списке), дальше — свои серверы.
     */
    private val extraPlanes = java.util.concurrent.ConcurrentHashMap<Int, DataPlane>()

    /** Почему выход не поднялся — по номеру, для интерфейса. */
    private val extraPlaneErrors = java.util.concurrent.ConcurrentHashMap<Int, String>()


    @Volatile
    private var physicalGateway: PhysicalGateway? = null

    private val bypassRoutesAdded = LinkedHashSet<String>()
    private val cancelRequested = AtomicBoolean(false)
    private val reconnecting = AtomicBoolean(false)

    /**
     * Сколько раз подряд второй выход отваливался. Растёт при каждом обрыве и обнуляется, когда
     * сессия поднялась вместе со вторым выходом. По нему считается пауза перед автоповтором.
     */
    private var secondFailStreak = 0

    /**
     * Адреса «своих сайтов», которые обязаны идти через туннель, а не напрямую.
     *
     * В варианте C российские адреса уходят в физическую карту по списку RIPE, и заблокированный
     * по имени RuTracker попадал туда же. Пользователь назначает выход сам (окно «Свои сайты»),
     * а диспетчер это уважает: адрес из набора считается «не напрямую».
     */
    private var activeTunnelOnly = CidrMath.Ipv4Set(emptyList())

    /** Те же адреса в виде CIDR — нужны для маршрутов ОС, когда форвардер не работает. */
    private var activeTunnelOnlyCidrs: List<String> = emptyList()
    private var consecutiveAutoSwitches = 0
    private var cooldownUntilMs = 0L

    private var prevRxBytes = 0L
    private var prevTxBytes = 0L
    private var prevSampleMs = 0L

    private val scheduler = Executors.newSingleThreadScheduledExecutor { r ->
        Thread(r, "warpscout-wintun-stats").apply { isDaemon = true }
    }
    private var statsTask: ScheduledFuture<*>? = null

    private fun update(transform: (TunnelSnapshot) -> TunnelSnapshot) {
        val next = transform(snapshot)
        snapshot = next
        onState(next)
    }

    fun isDriverReady(): Boolean =
        if (WindowsAutostart.isLinux()) LinuxTunDevice.isAvailable()
        else WintunLoader.isAvailable(nativeDir)

    /** Последний определённый физический шлюз и локальный IPv4 (до наката маршрутов TUN). */
    fun currentPhysicalGateway(): PhysicalGateway? = physicalGateway

    @Synchronized
    fun connect(
        primary: WarpConfig,
        fallbacks: List<WarpConfig> = emptyList(),
        secondExit: SecondExitSpec = SecondExitSpec(),
        useDirectRu: Boolean = false,
        /** Адреса «своих сайтов» (домены уже разрешены): пускаем их через туннель даже в «Обходе РФ». */
        tunnelOnlyCidrs: List<String> = emptyList()
    ): Boolean {
        cancelRequested.set(false)
        activeSecondExit = secondExit
        activeUseDirectRu = useDirectRu
        activeTunnelOnly = CidrMath.Ipv4Set(tunnelOnlyCidrs)
        activeTunnelOnlyCidrs = tunnelOnlyCidrs
        if (!activeTunnelOnly.isEmpty) {
            onLog("[свои сайты] ${activeTunnelOnly.size} адресов пойдут через туннель, даже если они российские")
        }
        consecutiveAutoSwitches = 0
        cooldownUntilMs = 0L

        if (requireElevationCheck && !runner.isElevated()) {
            val isLinux = WindowsAutostart.isLinux()
            val msg = if (isLinux) {
                "Для создания TUN-интерфейса (/dev/net/tun) и маршрутов нужны права root или CAP_NET_ADMIN"
            } else {
                "Для создания виртуального адаптера Wintun требуются права администратора"
            }
            onLog(msg)
            update {
                it.copy(
                    phase = TunnelPhase.ERROR,
                    statusMessage = if (isLinux) "Нужны права root (pkexec)" else "Нужны права администратора",
                    lastError = msg,
                    advice = if (isLinux) {
                        "Нажмите «Перезапустить от администратора» (откроется системный запрос пароля pkexec) или запустите через sudo / setcap cap_net_admin+ep."
                    } else {
                        "Нажмите «Перезапустить от администратора» — Windows запросит подтверждение UAC, после чего WilyScout сразу поднимет встроенный туннель без сторонних программ."
                    },
                    needsElevation = true
                )
            }
            return false
        }

        val queue = buildQueue(primary, fallbacks)
        activeQueue = queue
        activeQueueIndex = 0
        stopStatsPoller()
        teardownActiveSession()

        if (!skipNetConfig) {
            physicalGateway = netConfig.detectPhysicalGateway()
            if (physicalGateway != null) {
                val gw = physicalGateway!!
                val ifaceLabel = if (gw.interfaceName.isNotBlank()) gw.interfaceName else "#${gw.interfaceIndex}"
                onLog("Физический шлюз: ${gw.nextHop} (интерфейс $ifaceLabel)")
            } else {
                onLog("Предупреждение: не удалось определить физический шлюз по умолчанию")
            }
        }

        return tryQueueFrom(0, secondExit, isFailover = false)
    }

    @Synchronized
    fun switchToNextEndpoint(): Boolean {
        if (activeQueue.size <= 1) {
            onLog("В очереди нет запасных точек для переключения")
            return false
        }
        val nextIdx = (activeQueueIndex + 1) % activeQueue.size
        onLog("Смена точки входа → ${activeQueue[nextIdx].endpoint.render()}")
        stopStatsPoller()
        teardownActiveSession()
        return tryQueueFrom(nextIdx, activeSecondExit, isFailover = true)
    }

    @Synchronized
    fun disconnect(reason: String = "Туннель выключен") {
        cancelRequested.set(true)
        stopStatsPoller()
        teardownActiveSession()
        cleanupAllBypassRoutes()
        if (!skipNetConfig) {
            runCatching { netConfig.flushDns() }
        }
        resetCounters()
        onLog(reason)
        update {
            TunnelSnapshot(
                phase = TunnelPhase.OFF,
                statusMessage = reason
            )
        }
    }

    fun requestCancel() {
        cancelRequested.set(true)
    }

    fun shutdown() {
        stopStatsPoller()
        teardownActiveSession()
        cleanupAllBypassRoutes()
        scheduler.shutdownNow()
    }

    /**
     * [TunnelVerifier] для [dev.warpscout.core.tune.AutoTuner] на базе нашего встроенного туннеля:
     * проверяет топ-3 кандидата изнутри реального туннеля Wintun без внешних программ.
     */
    fun createVerifier(): TunnelVerifier? {
        if (requireElevationCheck && !runner.isElevated()) return null
        if (!skipNetConfig && !isDriverReady()) return null
        return object : TunnelVerifier {
            override val title: String = "Встроенный туннель WilyScout (Wintun)"

            @Volatile
            private var probeTun: TunDevice? = null

            @Volatile
            private var probePlane: DataPlane? = null

            override fun verify(config: WarpConfig, checks: List<ResourceCheck>, settleMs: Int): List<ResourceResult> {
                val gw = if (!skipNetConfig) netConfig.detectPhysicalGateway() else null
                val bypassIps = resolveIpv4s(config.endpoint.host)
                val added = if (!skipNetConfig) netConfig.addBypassHostRoutes(bypassIps, gw) else emptyList()
                var tun: TunDevice? = null
                var plane: DataPlane? = null
                try {
                    tun = tunFactory(PROBE_ADAPTER_NAME)
                    probeTun = tun
                    if (!skipNetConfig) {
                        val cfgRes = netConfig.configureAdapter(
                            adapterName = PROBE_ADAPTER_NAME,
                            ipv4 = config.account.ipv4,
                            ipv6 = null, // Проверка изнутри идёт по IPv4 (0.0.0.0/1 + 128.0.0.0/1) — не вешаем лишний IPv6 без маршрутов.
                            mtu = config.mtu,
                            dnsServers = config.dns,
                            adapterLuid = tun.adapterLuid
                        )
                        if (!cfgRes.ok) {
                            onLog("проверка изнутри: ошибка настройки адаптера (${cfgRes.combined.take(120)})")
                            return emptyList()
                        }
                    }

                    val upLatch = CountDownLatch(1)
                    val udp = udpFactory(config.endpoint)
                    plane = DataPlane(
                        udp = udp,
                        tunInput = tun.input,
                        tunOutput = tun.output,
                        config = config,
                        settings = NetSettings(attempts = 3, timeoutMs = 1500),
                        onTunnelUp = { upLatch.countDown() },
                        log = { }
                    )
                    probePlane = plane
                    val runnerThread = Thread({ plane.run() }, "ws-probe-plane").apply { isDaemon = true; start() }
                    val ok = upLatch.await(minOf(handshakeWaitMs, 6500L), TimeUnit.MILLISECONDS)
                    if (!ok || !plane.handshakeOk) {
                        onLog("проверка изнутри: нет handshake от ${config.endpoint.render()}")
                        return emptyList()
                    }
                    if (!skipNetConfig) {
                        // Для короткой проверки кандидатов достаточно 2 маршрутов (0.0.0.0/1 + 128.0.0.0/1)
                        // с обязательным вырезанием IP самой точки, чтобы исключить петлю маршрутизации.
                        netConfig.applyRoutes(
                            adapterName = PROBE_ADAPTER_NAME,
                            allowedIpsCsv = "0.0.0.0/0",
                            enableIpv6 = false,
                            adapterLuid = tun.adapterLuid,
                            excludeIpv4s = bypassIps
                        )
                    }
                    if (settleMs > 0) {
                        runCatching { Thread.sleep(minOf(settleMs.toLong(), 1500L)) }
                    }
                    // Быстрый тест «идут ли вообще данные сквозь туннель» (~4 с вместо 30–40 с таймаутов
                    // по всем 10 сайтам, если DPI пропускает handshake, но глушит транспорт).
                    var probeColo = ""
                    if (!skipNetConfig) {
                        val quickTrace = runCatching {
                            HttpClient(timeoutMs = 3500).get("https://1.1.1.1/cdn-cgi/trace")
                        }.getOrNull()
                        if (quickTrace != null && quickTrace.status in 200..299) {
                            probeColo = TraceAndSpeed.parseCloudflareTrace(quickTrace.body)["colo"].orEmpty().uppercase()
                        }
                        val hasData = (quickTrace != null && quickTrace.status in 200..299) || plane.bytesDown > 128L
                        if (!hasData) {
                            onLog("проверка изнутри: ${config.endpoint.render()} · ${config.junk.name} — handshake прошёл, но трафик не идёт (0 Б)")
                            return checks.map { ResourceResult(check = it, ok = false, errorClass = "no_tunnel_traffic") }
                        }
                    }
                    val prober = ResourceProber(HttpClient(timeoutMs = 5500))
                    val rawResults = prober.checkAll(checks)
                    val isRuColo = probeColo in TraceAndSpeed.RU_COLOS
                    val results = if (isRuColo) {
                        // Выход через российский дата-центр Cloudflare (DME/LED/OVB) часто режется ТСПУ:
                        // снимаем «бесплатные» очки контроля/Cloudflare/Google-204, чтобы узел РФ
                        // никогда не проходил порог 75–80% и не мешал поиску зарубежного узла (FRA/ARN/HEL).
                        rawResults.map { r ->
                            if (r.check.baselineExpected ||
                                r.check.url.contains("cloudflare.com/cdn-cgi/trace") ||
                                r.check.url.contains("google.com/generate_204")
                            ) {
                                r.copy(ok = false, errorClass = "ru_colo_$probeColo")
                            } else r
                        }
                    } else {
                        rawResults
                    }
                    val failedNames = results.filterNot { it.ok }.map { it.check.name }
                    val coloNote = when {
                        probeColo.isBlank() -> ""
                        isRuColo -> " · выход $probeColo (узел РФ!)"
                        else -> " · выход $probeColo"
                    }
                    val failNote = if (failedNames.isEmpty()) " · все доступны" else " · не открылись: ${failedNames.take(5).joinToString(", ")}"
                    onLog("проверка изнутри: ${config.endpoint.render()} · ${config.junk.name}$coloNote$failNote")
                    return results
                } catch (e: Exception) {
                    onLog("проверка изнутри (${config.endpoint.render()}): ${e.message}")
                    return emptyList()
                } finally {
                    runCatching { plane?.stop() }
                    if (!skipNetConfig && tun != null) {
                        runCatching { netConfig.cleanupAdapter(tun.adapterName) }
                    }
                    runCatching { tun?.close() }
                    probePlane = null
                    probeTun = null
                    if (added.isNotEmpty() && !skipNetConfig) {
                        netConfig.removeBypassHostRoutes(added, gw)
                    }
                }
            }

            override fun stop() {
                runCatching { probePlane?.stop() }
                runCatching { probeTun?.close() }
            }
        }
    }

    // ---------------------------------------------------------------- внутренняя логика

    private fun tryQueueFrom(
        startIdx: Int,
        secondExit: SecondExitSpec,
        isFailover: Boolean
    ): Boolean {
        val total = activeQueue.size
        val secondParsed = if (secondExit.activeCandidate) {
            WgConf.toWarpConfig("second-exit", secondExit.confText)
        } else null
        val secondBypassIps = if (secondParsed != null) resolveIpv4s(secondParsed.endpoint.host) else emptyList()
        val rawSecondCidrs = if (secondParsed != null) ExitRouter.parse(secondExit.cidrsCsv) else emptyList()
        val isAllForeignSecond = rawSecondCidrs.any { it.trim() == "0.0.0.0/0" }
        val secondHasIpv6 = secondParsed != null && !secondParsed.account.ipv6.isNullOrBlank()
        // Защита от петли в Double-Hop и защита от отправки IPv6 в IPv4-only второй туннель (ProtonVPN):
        //  1. Если у второго выхода нет IPv6 — фильтруем IPv6 CIDR.
        //  2. Всегда вырезаем IP самого сервера второго выхода из ExitRouter, чтобы даже с 0.0.0.0/0
        //     UDP-пакеты к серверу второго выхода шли в lane0 (WARP), а не зацикливались в lane1.
        val sanitizedSecondCidrs = if (secondParsed != null && rawSecondCidrs.isNotEmpty()) {
            val filtered = rawSecondCidrs.filter { secondHasIpv6 || ':' !in it }
            val afterExclude = if (secondBypassIps.isNotEmpty()) {
                ExitRouter.parse(CidrMath.excludeIpv4(filtered.joinToString(", "), secondBypassIps))
            } else {
                filtered
            }
            afterExclude
        } else {
            emptyList()
        }
        // 1.10.81: несколько своих выходов. Одиночный «Второй выход» из настроек — это выход №1;
        // дополнительные (свои серверы с разными списками) идут со своими номерами. Если их нет,
        // всё работает ровно как раньше: одна таблица, одна плоскость.
        val extraExits = secondExit.extraExits
            .filter { it.enabled && it.index != 1 && it.confText.isNotBlank() && it.cidrsCsv.isNotBlank() }
            .filter { slot -> WgConf.toWarpConfig("exit-${slot.index}", slot.confText) != null }
            .distinctBy { it.index }
            .sortedBy { it.index }
        val extraParsed = extraExits.map { it.index to WgConf.toWarpConfig("exit-${it.index}", it.confText)!! }
        val multiExitCidrs = LinkedHashMap<Int, List<String>>()
        if (sanitizedSecondCidrs.isNotEmpty()) multiExitCidrs[1] = sanitizedSecondCidrs
        extraExits.forEach { slot ->
            // Адрес сервера этого выхода вырезаем из его же таблицы: иначе UDP к серверу уходил бы
            // в него самого (петля) — та же ловушка, что и у одиночного Второго выхода.
            val host = WgConf.toWarpConfig("exit-${slot.index}", slot.confText)?.endpoint?.host.orEmpty()
            val serverIps = if (host.isBlank()) emptyList() else resolveIpv4s(host)
            val clean = MultiExitRoutes.sanitize(slot.cidrsCsv, ipv6 = false, serverIps = serverIps)
            if (clean.isNotEmpty()) multiExitCidrs[slot.index] = clean
        }
        val exitRouter = if (multiExitCidrs.isNotEmpty()) {
            ExitRouter.of(multiExitCidrs)
        } else {
            ExitRouter.EMPTY
        }
        // При пресете «Весь зарубежный трафик» (0.0.0.0/0) не прокидываем 0.0.0.0/0 в extraCidrs Wintun,
        // чтобы режим «Обход РФ» сохранялся: российские сайты идут напрямую, зарубежные — в Wintun → Второй выход.
        val secondExtraRouteCidrs = if (isAllForeignSecond) emptyList() else exitRouter.cidrs

        for (offset in 0 until total) {
            if (cancelRequested.get()) {
                teardownActiveSession()
                cleanupAllBypassRoutes()
                update { TunnelSnapshot(phase = TunnelPhase.OFF, statusMessage = "Подключение отменено") }
                return false
            }

            val idx = (startIdx + offset) % total
            val cfg = activeQueue[idx]
            activeQueueIndex = idx

            update {
                it.copy(
                    phase = if (isFailover) TunnelPhase.RECONNECTING else TunnelPhase.CONNECTING,
                    activeEndpoint = cfg.endpoint.render(),
                    activeJunk = cfg.junk.name,
                    statusMessage = "Пробую точку ${offset + 1} из $total: ${cfg.endpoint.render()} (${cfg.junk.name})…",
                    lastError = null,
                    advice = null,
                    needsElevation = false,
                    attemptIndex = offset + 1,
                    attemptTotal = total
                )
            }
            onLog("Поднимаю встроенный туннель (${offset + 1}/$total): ${cfg.endpoint.render()} · шум ${cfg.junk.name}")

            teardownActiveSession()

            // 1. Определяем IP текущей точки WARP (и Второго выхода, если пробуем напрямую) и добавляем /32 bypass-маршруты через физический шлюз.
            val warpBypassIps = resolveIpv4s(cfg.endpoint.host)
            val initialBypassTargets = if (secondExit.preferViaWarp) {
                warpBypassIps.distinct()
            } else {
                (warpBypassIps + secondBypassIps).distinct()
            }
            if (!skipNetConfig) {
                val added = netConfig.addBypassHostRoutes(initialBypassTargets, physicalGateway)
                bypassRoutesAdded.addAll(added)
            }

            // 2. Открываем Wintun-адаптер и настраиваем IP/MTU/DNS (маршруты пока НЕ трогаем!).
            val tun = try {
                tunFactory(ADAPTER_NAME)
            } catch (e: Exception) {
                val msg = e.message ?: e.javaClass.simpleName
                onLog("Ошибка открытия Wintun-адаптера: $msg")
                val elev = "администратор" in msg.lowercase() || "access" in msg.lowercase() || "код windows 5" in msg.lowercase()
                update {
                    it.copy(
                        phase = TunnelPhase.ERROR,
                        statusMessage = if (elev) "Нужны права администратора" else "Ошибка адаптера Wintun",
                        lastError = msg,
                        advice = if (elev) "Перезапустите WilyScout от имени администратора для создания сетевого адаптера."
                        else "Проверьте, что драйвер wintun.dll не заблокирован антивирусом.",
                        needsElevation = elev
                    )
                }
                return false
            }
            activeTun = tun

            val useSecondExit = !exitRouter.isEmpty && secondParsed != null
            // Вариант C (1.10.55): пресет «Обход РФ» через форвардер внутри приложения.
            // В ОС — полный туннель (2 маршрута), RU/LAN форвардятся напрямую через физическую карту.
            //
            // Без физического шлюза per-flow `/32` bypass-маршруты поставить НЕЛЬЗЯ: сокет
            // форвардера ушёл бы обратно в Wintun по `0.0.0.0/1` — получилась бы бесконечная петля.
            // В этом случае откатываемся на обычные маршруты ОС (пресет как раньше, без форвардера).
            val gatewayUsable = skipNetConfig || physicalGateway != null
            val useDirectRuHere = activeUseDirectRu && gatewayUsable
            // 1.10.79: если платформа умеет ставить маршруты напрямую через физический шлюз, российский
            // трафик ведёт обычный стек ОС, а форвардер остаётся только для UDP (там своё окно и
            // повторы не нужны). Это и есть «надёжный вариант»: никакого userspace-TCP на пути.
            val directRoutesMode = useDirectRuHere && netConfig?.supportsDirectRoutes() == true &&
                physicalGateway != null
            val effectiveCfg = if (useDirectRuHere) {
                cfg.copy(allowedIps = "0.0.0.0/0", enableIpv6Address = false)
            } else if (activeUseDirectRu) {
                // Шлюза нет — пресет по-прежнему должен работать: зарубежные адреса через туннель,
                // российские — напрямую по маршрутам ОС (как до варианта C).
                onLog("[прямой RU] Физический шлюз не определён — форвардер отключён, работаю по маршрутам ОС")
                cfg.copy(allowedIps = RuBypassRoutes.allowedIpsCsv(includeIpv6 = cfg.enableIpv6Address))
            } else {
                cfg
            }
            // Если Второй выход работает только по IPv4 (например ProtonVPN 10.2.0.2/32), отключаем IPv6
            // на Wintun-адаптере, чтобы браузер не уходил на ChatGPT/AI по IPv6 через WARP в обход Второго выхода.
            // При форвардере v1 (только IPv4) IPv6 тоже отключаем: IPv6 идёт напрямую через ОС.
            val disableIpv6ForSecond = useSecondExit && !secondHasIpv6
            val useIpv6 = !skipNetConfig && !disableIpv6ForSecond && !useDirectRuHere &&
                netConfig.shouldEnableIpv6(effectiveCfg.allowedIps, effectiveCfg.enableIpv6Address)
            if (disableIpv6ForSecond) {
                onLog("[Второй выход] Сервер только IPv4 — отключаю IPv6 на адаптере, чтобы исключить утечку в WARP")
            }
            if (directRoutesMode) {
                onLog("[Обход РФ] Российские подсети идут обычным стеком Windows по маршрутам через физическую карту (без userspace-прокси); форвардер обслуживает только UDP и особые случаи")
            } else if (useDirectRuHere) {
                onLog("[прямой RU] Пресет «Обход РФ» через форвардер внутри приложения: в ОС 2 маршрута (0.0.0.0/1), российские адреса — напрямую через физическую карту, IPv6 — напрямую через ОС")
            }
            // 1.10.79: в пресете «Обход РФ» первым DNS ставим локальный разделитель зон: российские
            // домены он спрашивает у 77.88.8.8 (адрес вашего региона), остальные — у обычных серверов
            // из настроек. Не поднялся — работаем как раньше, без него.
            var dnsForAdapter = cfg.dns
            if (directRoutesMode) {
                runCatching { activeDnsSplitter?.stop() }
                val splitter = LocalDnsSplitter(settings = cfg.dns, log = onLog)
                if (splitter.start()) {
                    activeDnsSplitter = splitter
                    dnsForAdapter = listOf("127.0.0.1") + cfg.dns
                    onLog("[DNS] Российские зоны (Яндекс, VK, банки, Госуслуги…) разрешаются через 77.88.8.8 — регион будет ваш; остальное — как в настройках")
                } else {
                    activeDnsSplitter = null
                }
            }
            if (!skipNetConfig) {
                val cfgRes = netConfig.configureAdapter(
                    adapterName = ADAPTER_NAME,
                    ipv4 = cfg.account.ipv4,
                    ipv6 = if (useIpv6) cfg.account.ipv6 else null,
                    mtu = cfg.mtu,
                    dnsServers = dnsForAdapter,
                    adapterLuid = tun.adapterLuid
                )
                if (!cfgRes.ok) {
                    val err = cfgRes.combined.ifBlank { "код ${cfgRes.exitCode}" }
                    onLog("Ошибка настройки интерфейса Wintun: $err")
                    teardownActiveSession()
                    continue
                }
            }

            // 3. Подключаем DataPlane (один выход или два выхода через ExitRouter + TunDispatcher).
            val upLatch = CountDownLatch(1)
            val fatalTriggered = AtomicBoolean(false)

            val lane0: PacketQueueIn?
            val lane1: PacketQueueIn?
            val tunInForPrimary: InputStream
            val tunOutShared: java.io.OutputStream
            // 1.10.81: очередь на каждый выход. Индекс в списке = номер выхода в ExitRouter, поэтому
            // раскладка «номер → очередь» — просто индекс. Номер 1 — прежний «Второй выход».
            val extraLanes = sortedMapOf<Int, PacketQueueIn>()
            val needsDispatcher = useSecondExit || extraExits.isNotEmpty()
            if (needsDispatcher) {
                lane0 = PacketQueueIn("warp")
                lane1 = if (useSecondExit) PacketQueueIn("second-exit") else null
                extraExits.forEach { slot ->
                    if (slot.index != 1) extraLanes[slot.index] = PacketQueueIn("exit-${slot.index}")
                }
                tunInForPrimary = lane0
                tunOutShared = SharedPacketOut(tun.output)
            } else {
                lane0 = null
                lane1 = null
                tunInForPrimary = tun.input
                tunOutShared = tun.output
            }
            val laneForIndex = { idx: Int ->
                when (idx) {
                    0 -> lane0
                    1 -> lane1
                    else -> extraLanes[idx]
                }
            }
            // Список очередей для диспетчера: позиция = номер выхода, дырки заполняет очередь WARP
            // (пакеты, попавшие в «дырку», и так идут основным выходом).
            val dispatcherLanes = if (lane0 == null) emptyList() else buildList {
                add(lane0)
                val maxIdx = maxOf(1, extraLanes.keys.maxOrNull() ?: 0)
                for (i in 1..maxIdx) add(laneForIndex(i) ?: lane0)
            }

            val udpPrimary = try {
                udpFactory(cfg.endpoint)
            } catch (e: Exception) {
                onLog("Ошибка UDP-сокета до ${cfg.endpoint.render()}: ${e.message}")
                teardownActiveSession()
                continue
            }

            val plane1 = DataPlane(
                udp = udpPrimary,
                tunInput = tunInForPrimary,
                tunOutput = tunOutShared,
                config = effectiveCfg,
                settings = NetSettings(attempts = 4, timeoutMs = 1500),
                onTunnelUp = { upLatch.countDown() },
                screenOn = { true }, // На ПК экран не усыпляет радиомодем.
                onSuspect = { reason ->
                    if (!cancelRequested.get() && !fatalTriggered.get()) {
                        onLog("[WARP] $reason — проверяю связь пробой данных…")
                        val p = primaryPlane
                        if (p != null) {
                            val before = p.probeReplies
                            p.sendDataProbe()
                            Thread({
                                runCatching { Thread.sleep(3_500L) }
                                if (!cancelRequested.get() && primaryPlane === p && p.probeReplies == before) {
                                    onLog("[WARP] Проба данных не ответила за 3.5 с — переключаю точку входа")
                                    if (fatalTriggered.compareAndSet(false, true)) triggerAutoFailover()
                                }
                            }, "ws-desktop-suspect-probe").apply { isDaemon = true; start() }
                        }
                    }
                },
                log = { msg -> onLog("[WARP] $msg") },
                onFatal = { reason ->
                    if (fatalTriggered.compareAndSet(false, true) && !cancelRequested.get()) {
                        onLog("Сбой активной сессии: $reason — переключаю точку входа")
                        triggerAutoFailover()
                    }
                }
            )
            primaryPlane = plane1

            val planeThread = Thread({
                plane1.run()
                upLatch.countDown()
            }, "ws-desktop-plane1").apply { isDaemon = true; start() }

            // Ждём подтверждённого WireGuard/AWG handshake ДО включения маршрутов!
            val signaled = runCatching { upLatch.await(handshakeWaitMs, TimeUnit.MILLISECONDS) }.getOrDefault(false)
            if (!signaled || !plane1.handshakeOk || cancelRequested.get()) {
                val why = plane1.failureReason ?: "нет ответа за ${handshakeWaitMs / 1000} с"
                onLog("Точка ${cfg.endpoint.render()} не поднялась ($why) — пробую следующую")
                teardownActiveSession()
                runCatching { planeThread.join(600) }
                continue
            }

            // 4. Форвардер RU (вариант C) — запускаем ДО второго выхода: диспетчер нужен всегда,
            //    чтобы делить «RU → напрямую» vs «зарубежные → WARP/второй выход».
            var dispatcherStarted = false
            if (useDirectRuHere && lane0 != null) {
                activeExitRouterRef.set(exitRouter)
                val forwarder = DirectRuForwarder(
                    tunOutput = tunOutShared,
                    physicalGateway = physicalGateway,
                    netConfig = if (skipNetConfig) null else netConfig,
                    log = { msg -> onLog(msg) },
                    tcpSocketFactory = directTcpSocketFactory,
                    udpSocketFactory = directUdpSocketFactory,
                    skipBypass = skipNetConfig
                )
                activeForwarder = forwarder
                val lanes = dispatcherLanes
                val dispatcher = PresetTunDispatcher(
                    tun = tun.input,
                    routerRef = activeExitRouterRef,
                    lanes = lanes,
                    // В режиме маршрутов ОС TCP российских адресов сюда не приходит (его ведёт стек
                    // Windows), остаётся UDP. Но если TCP всё же пришёл — значит, маршрут через
                    // физическую карту не встал: отправляем его напрямую через форвардер всё равно,
                    // потому что утечка российского трафика в WARP (Нидерланды) хуже, чем наш прокси.
                    directHandler = { pkt ->
                        if (directRoutesMode) {
                            val isTcp = pkt.size >= 20 && (pkt[9].toInt() and 0xFF) == 6
                            if (isTcp) directTcpFallbacks.incrementAndGet()
                            forwarder.handlePacket(pkt)
                        } else {
                            forwarder.handlePacket(pkt)
                        }
                    },
                    isDirectDst = { dst ->
                        dst.size == 4 && !activeTunnelOnly.contains(dst) && RuBypassRoutes.isRussianOrLanIpv4(dst)
                    },
                    log = { msg -> onLog("[маршрутизатор] $msg") }
                )
                activeDispatcher = dispatcher
                Thread(dispatcher, "ws-desktop-dispatch").apply { isDaemon = true; start() }
                dispatcherStarted = true
                onLog("[прямой RU] Форвардер запущен: российские адреса идут напрямую через физическую карту")
            }

            // 5. Если настроен Второй выход — запускаем второй DataPlane на том же адаптере!
            //    Сначала пробуем прямой WireGuard; если ТСПУ режет UDP 51820 — автоматически переключаемся
            //    на Double-Hop поверх уже работающего WARP (с TCP MSS clamping 1160 и ICMP PMTU 1200).
            var secondUp = false
            var secondViaWarp = false
            var secondServer = ""
            var secondError = ""
            var routesApplied = false
            // 1.10.81: выходы, которые поднялись (номер → имя сервера) — для журнала и состояния.
            val extraUp = LinkedHashMap<Int, String>()
            if (needsDispatcher && lane0 != null) {
                activeExitRouterRef.set(exitRouter)
                activeSecondBypassIps = secondBypassIps
                activeSecondHasIpv6 = secondHasIpv6
                activeSecondAllForeign = isAllForeignSecond
                activeSecondSyncHosts = secondExit.syncHosts
                if (!dispatcherStarted) {
                    val dispatcher = DynamicTunDispatcher(
                        tun = tun.input,
                        routerRef = activeExitRouterRef,
                        lanes = dispatcherLanes,
                        log = { msg -> onLog("[маршрутизатор] $msg") }
                    )
                    activeDispatcher = dispatcher
                    Thread(dispatcher, "ws-desktop-dispatch").apply { isDaemon = true; start() }
                    dispatcherStarted = true
                }

                // 1.10.81: «Второй выход» теперь необязателен. Раньше код ниже падал бы на пустом
                // конфиге, если владелец настроил только дополнительные выходы. Дальше всё тело
                // работает с secondParsed!!, поэтому проверяем здесь и заходим в него только при
                // настроенном втором выходе.
                // Сначала дополнительные выходы: они не зависят от «Второго» и не ждут его.
                extraParsed.forEach { (idx, parsedCfg) ->
                    val slot = extraExits.first { it.index == idx }
                    val okExit = startExtraExit(
                        index = idx,
                        slot = slot,
                        parsed = parsedCfg,
                        lane = extraLanes[idx] ?: return@forEach,
                        primaryCfg = cfg,
                        preferViaWarp = secondExit.preferViaWarp,
                        waitMs = handshakeWaitMs
                    )
                    if (okExit) extraUp[idx] = parsedCfg.endpoint.render()
                }
                if (extraUp.isNotEmpty()) {
                    onLog(
                        "[Свои выходы] Поднято: " + extraUp.entries.joinToString(", ") { (i, server) ->
                            (extraExits.firstOrNull { it.index == i }?.name?.ifBlank { null } ?: "Выход $i") + " → $server"
                        }
                    )
                }

                if (secondParsed != null && lane1 != null) {

                val primaryIpBytes = Ipv4Nat.ipv4Bytes(cfg.account.ipv4)
                val secondaryIpBytes = Ipv4Nat.ipv4Bytes(secondParsed.account.ipv4)
                val needNat = primaryIpBytes != null && secondaryIpBytes != null && !primaryIpBytes.contentEquals(secondaryIpBytes)
                if (needNat) {
                    onLog("[Второй выход] 1:1 IPv4 NAT активен (${cfg.account.ipv4} ↔ ${secondParsed.account.ipv4})")
                }

                fun launchSecondAttempt(viaWarp: Boolean, timeoutMs: Long): Boolean {
                    val latch = CountDownLatch(1)
                    val udp2 = runCatching { udpFactory(secondParsed.endpoint) }.getOrNull() ?: return false
                    val maxMss = if (viaWarp) Ipv4Nat.DOUBLE_HOP_MAX_TCP_MSS else 0
                    val pmtu = if (viaWarp) Ipv4Nat.DOUBLE_HOP_PMTU else 0
                    val secondIn = if (needNat || viaWarp) {
                        NatRewriteInputStream(
                            delegate = lane1,
                            primaryIpv4 = primaryIpBytes,
                            secondaryIpv4 = secondaryIpBytes,
                            maxTcpMss = maxMss,
                            pmtuLimit = pmtu,
                            pmtuFeedbackOut = if (viaWarp) tunOutShared else null
                        )
                    } else lane1
                    val secondOut = if (needNat || viaWarp) {
                        NatRewriteOutputStream(
                            delegate = tunOutShared,
                            primaryIpv4 = primaryIpBytes,
                            secondaryIpv4 = secondaryIpBytes,
                            maxTcpMss = maxMss
                        )
                    } else tunOutShared

                    val plane2 = DataPlane(
                        udp = udp2,
                        tunInput = secondIn,
                        tunOutput = secondOut,
                        config = secondParsed,
                        settings = NetSettings(attempts = 5, timeoutMs = 1800),
                        onTunnelUp = { latch.countDown() },
                        screenOn = { true },
                        freshStall = true,
                        // Второй выход не жалко: при обрыве трафик возвращается в WARP. Раньше
                        // «мёртвую» сессию ждали общие 45 с, и всё это время браузер молчал
                        // (журнал 07.12: 21:27 и 21:53) — здесь решаем за 20 с.
                        stallWindowMs = 20_000L,
                        stallMinPackets = 30,
                        log = { msg -> onLog("[Второй выход] $msg") },
                        onFatal = { reason ->
                            onLog("Второй выход отключился ($reason) — трафик возвращён в WARP")
                            runCatching { lane1.close() }
                            update {
                                it.copy(
                                    secondExitActive = false,
                                    secondExitServer = "",
                                    secondExitViaWarp = false,
                                    secondExitError = "Сессия прервалась ($reason)"
                                )
                            }
                            // Раньше мёртвый второй выход висел выключенным до ручного «выключить и
                            // включить туннель»: журнал 07.12 — 21:27:52 и 21:53:46, интернет при
                            // этом работает, но выхода своего региона нет. Теперь возвращаем сами.
                            scheduleSecondExitRecovery(reason)
                        }
                    )
                    secondaryPlane = plane2
                    val attemptThread = Thread({
                        plane2.run()
                        latch.countDown()
                    }, if (viaWarp) "ws-desktop-plane2-warp" else "ws-desktop-plane2-direct").apply {
                        isDaemon = true
                        start()
                    }

                    val hsOk = runCatching { latch.await(timeoutMs, TimeUnit.MILLISECONDS) }.getOrDefault(false)
                    if (hsOk && plane2.handshakeOk) {
                        return true
                    }
                    runCatching { plane2.stop() }
                    runCatching { attemptThread.join(400) }
                    if (secondaryPlane === plane2) secondaryPlane = null
                    return false
                }

                // Попытка 1: если пользователь НЕ включил «сразу через WARP», пробуем прямой WireGuard (3.5 с).
                val directOk = if (secondExit.preferViaWarp) {
                    false
                } else {
                    launchSecondAttempt(viaWarp = false, timeoutMs = minOf(handshakeWaitMs, 3500L))
                }
                if (directOk) {
                    secondUp = true
                    secondViaWarp = false
                    secondServer = secondParsed.endpoint.render()
                    onLog("Второй выход активен напрямую: $secondServer (${exitRouter.size} подсетей)")
                } else if (!cancelRequested.get()) {
                    // Double-Hop поверх уже работающего AmneziaWG/WARP (обход блокировки ТСПУ на UDP 51820!).
                    if (secondExit.preferViaWarp) {
                        onLog("[Второй выход] Подключаюсь к ${secondParsed.endpoint.render()} поверх WARP (Double-Hop · обход ТСПУ)…")
                    } else {
                        onLog("[Второй выход] Прямой WireGuard к ${secondParsed.endpoint.render()} не ответил (вероятно, блокировка ТСПУ) — запускаю поверх WARP (Double-Hop)…")
                    }
                    if (!skipNetConfig) {
                        if (!secondExit.preferViaWarp && secondBypassIps.isNotEmpty()) {
                            netConfig.removeBypassHostRoutes(secondBypassIps, physicalGateway)
                            bypassRoutesAdded.removeAll(secondBypassIps.toSet())
                        }
                        val routeRes = netConfig.applyRoutes(
                            adapterName = ADAPTER_NAME,
                            allowedIpsCsv = effectiveCfg.allowedIps,
                            extraCidrs = (secondExtraRouteCidrs + secondBypassIps.map { "$it/32" }).distinct(),
                            enableIpv6 = useIpv6,
                            adapterLuid = tun.adapterLuid,
                            excludeIpv4s = warpBypassIps
                        )
                        routesApplied = true
                        if (!routeRes.ok) {
                            onLog("Предупреждение при установке маршрутов Double-Hop: ${routeRes.combined.take(160)}")
                        }
                        // Короткая пауза, чтобы Windows IP-стек гарантированно принял новые маршруты Wintun
                        // перед первым UDP-пакетом Double-Hop.
                        runCatching { Thread.sleep(150L) }
                    }

                    val warpHopOk = launchSecondAttempt(viaWarp = true, timeoutMs = minOf(handshakeWaitMs, 8000L))
                    if (warpHopOk) {
                        secondUp = true
                        secondViaWarp = true
                        secondServer = secondParsed.endpoint.render()
                        onLog("Второй выход активен поверх WARP (Double-Hop): $secondServer (${exitRouter.size} подсетей, MSS=${Ipv4Nat.DOUBLE_HOP_MAX_TCP_MSS})")
                    } else {
                        secondError = if (secondExit.preferViaWarp) {
                            "Сервер ${secondParsed.endpoint.render()} не ответил через WARP — проверьте ключи или скачайте новый .conf"
                        } else {
                            "Сервер ${secondParsed.endpoint.render()} не ответил ни напрямую, ни через WARP — проверьте ключи или скачайте новый .conf"
                        }
                        onLog("Второй выход (${secondParsed.endpoint.render()}) не ответил поверх WARP — маршруты идут через WARP")
                        runCatching { lane1.close() }
                    }
                } else {
                    runCatching { lane1.close() }
                }
                } // «Второй выход» настроен
            }

            // 5. Handshake подтверждён — накатываем маршруты туннеля на Wintun-адаптер (если ещё не накатили для Double-Hop)!
            if (!skipNetConfig && !routesApplied) {
                val routeRes = netConfig.applyRoutes(
                    adapterName = ADAPTER_NAME,
                    allowedIpsCsv = effectiveCfg.allowedIps,
                    extraCidrs = buildList {
                        if (secondUp) addAll(secondExtraRouteCidrs)
                        // Форвардера нет (Linux или запасной режим) — «свои сайты» накатываем
                        // маршрутами через туннель: иначе российский адрес ушёл бы напрямую.
                        if (!useDirectRuHere) addAll(activeTunnelOnlyCidrs)
                    },
                    enableIpv6 = useIpv6,
                    adapterLuid = tun.adapterLuid,
                    excludeIpv4s = if (secondUp && !secondViaWarp) initialBypassTargets else warpBypassIps
                )
                if (!routeRes.ok) {
                    onLog("Предупреждение при установке маршрутов: ${routeRes.combined.take(160)}")
                }
            }
            if (directRoutesMode) {
                val gw = physicalGateway
                if (gw != null) {
                    val ruCidrs = RuBypassRoutes.russianIpv4Cidrs
                    val t0 = System.currentTimeMillis()
                    val added = runCatching { netConfig.addDirectRoutes(ruCidrs, gw) }.getOrDefault(0)
                    if (added > 0) {
                        activeDirectRouteCidrs = ruCidrs
                        // «Свои сайты» должны идти через туннель даже если они российские. Правило
                        // самое длинное совпадение префикса: их /32 короче российского /16, поэтому
                        // их маршруты ставим на Wintun (через applyRoutes), а не через шлюз.
                        val ownCidrs = activeTunnelOnlyCidrs.filter { '/' in it }
                        if (ownCidrs.isNotEmpty()) {
                            val ownRes = runCatching {
                                netConfig.applyRoutes(
                                    adapterName = ADAPTER_NAME,
                                    allowedIpsCsv = "",
                                    extraCidrs = ownCidrs,
                                    enableIpv6 = false,
                                    adapterLuid = tun.adapterLuid,
                                    excludeIpv4s = emptyList()
                                )
                            }.getOrNull()
                            if (ownRes == null || !ownRes.ok) {
                                onLog("[свои сайты] Не удалось вернуть ${ownCidrs.size} адресов в туннель — они пойдут напрямую")
                            }
                        }
                        onLog(
                            "[Обход РФ] Российские подсети — напрямую, обычным стеком Windows: " +
                                "$added маршрутов за ${System.currentTimeMillis() - t0} мс"
                        )
                    } else {
                        onLog("[Обход РФ] Не удалось поставить RU-маршруты через шлюз — работаю через форвардер")
                    }
                }
            }

            if (!skipNetConfig) {
                runCatching { netConfig.flushDns() }
            }

            if (secondUp) secondFailStreak = 0
            resetCounters()
            activeConfig = effectiveCfg
            val nowMs = System.currentTimeMillis()
            onLog("Встроенный туннель поднят: ${cfg.endpoint.render()} · шум ${cfg.junk.name}")

            update {
                it.copy(
                    phase = TunnelPhase.CONNECTED,
                    activeEndpoint = cfg.endpoint.render(),
                    activeJunk = cfg.junk.name,
                    rxBytes = plane1.bytesDown,
                    txBytes = plane1.bytesUp,
                    rxSpeedBps = 0L,
                    txSpeedBps = 0L,
                    connectedSinceMs = nowMs,
                    handshakeAgeSec = 0L,
                    secondExitActive = secondUp,
                    secondExitServer = secondServer,
                    secondExitViaWarp = secondViaWarp,
                    secondExitError = secondError,
                    secondExitCheckOk = null,
                    secondExitCheckText = if (secondUp) "Проверяю выход (chatgpt.com)…" else "",
                    statusMessage = "Туннель работает: ${cfg.endpoint.render()}",
                    lastError = null,
                    advice = null,
                    needsElevation = false
                )
            }

            // Асинхронно определяем регион выхода и warp=on.
            // Если handshake прошёл, но трафик полностью заблокирован DPI (warp=off и 0 входящих байт),
            // сразу переключаемся на следующую точку (~5 с вместо 45 с ожидания StallDetector).
            scheduler.execute {
                val info = runCatching { exitProber() }.getOrDefault(ExitInfo())
                if (snapshot.isUp && snapshot.activeEndpoint == cfg.endpoint.render() && !cancelRequested.get()) {
                    onLog("Регион выхода: ${info.regionLabel()} · warp=${if (info.warpOn) "on" else "off"}${if (info.ip.isNotBlank()) " · IP ${info.ip}" else ""}")
                    if (info.isRussianColo) {
                        onLog("Внимание: трафик выходит через российский узел Cloudflare (${info.colo}) — часть сервисов (Telegram и др.) может ограничиваться. Попробуйте переключить точку (Топ-3) на зарубежный узел (ARN/HEL/FRA).")
                    }
                    // 1.10.71: Cloudflare определяет страну по адресу выхода. Если сайт видит
                    // российский адрес, Google/Cloudflare отдают российские кэши — такие адреса
                    // в наши таблицы не попадают и уходят напрямую, где провайдер их и режет.
                    // Именно так «YouTube не открывается» при формально поднятом туннеле.
                    // Только для второго выхода и только когда запрос шёл мимо WARP: у самого WARP
                    // loc — всегда страна пользователя, и предупреждение было бы шумом на каждом
                    // подключении.
                    if (info.loc.equals("RU", ignoreCase = true) && !info.warpOn && snapshot.secondExitActive) {
                        onLog(
                            "Внимание: сайты видят выход как российский (loc=RU${if (info.colo.isNotBlank()) ", ${info.colo}" else ""}) — " +
                                "YouTube, Telegram и подобные через него могут не открываться. " +
                                "Верните их категории в WARP или возьмите другой сервер второго выхода."
                        )
                    }
                    update { cur ->
                        cur.copy(
                            exitInfo = info,
                            statusMessage = buildString {
                                append("Подключён · ${info.regionLabel()}")
                                if (info.warpOn) append(" · warp=on")
                            }
                        )
                    }
                    val noTraffic = !info.warpOn && info.ip.isBlank() && plane1.bytesDown < 128L
                    if (noTraffic && !skipNetConfig && activeQueue.size > 1) {
                        onLog("Точка ${cfg.endpoint.render()} (${cfg.junk.name}) не пропускает трафик (warp=off, получено ${plane1.bytesDown} Б) — переключаю на следующую")
                        triggerAutoFailover()
                    }
                }
            }

            startStatsPoller()

            // Если Второй выход активен — сразу в отдельном потоке синхронизируем свежие IP из системного DNS
            // внутри поднятого туннеля (чтобы chatgpt.com/openai.com 100% совпадали с DNS браузера!) и проверяем выход.
            if (secondUp && !skipNetConfig) {
                Thread({
                    runCatching { Thread.sleep(250L) }
                    if (snapshot.isUp && snapshot.secondExitActive && !cancelRequested.get()) {
                        syncAndCheckSecondExit()
                    }
                }, "ws-second-verify").apply { isDaemon = true; start() }
            } else if (!secondUp && secondError.isNotBlank() && !cancelRequested.get()) {
                // Второй выход не поднялся с первого раза — пробуем вернуть его сами, без
                // «выключить и включить туннель».
                scheduleSecondExitRecovery(secondError)
            }
            return true
        }

        val failMsg = "Не удалось поднять встроенный туннель ни на одной из $total точек"
        onLog(failMsg)
        cleanupAllBypassRoutes()
        update {
            it.copy(
                phase = TunnelPhase.ERROR,
                statusMessage = "Туннель не поднялся",
                lastError = failMsg,
                advice = "Провайдер мог закрыть старые адреса или профиль шума. Нажмите «Подобрать и подключить», чтобы найти свежие рабочие точки.",
                needsElevation = false
            )
        }
        return false
    }

    private fun teardownActiveSession() {
        activeConfig = null
        // 1.10.79: снимаем маршруты «Обхода РФ» через физический шлюз. Раньше они либо оставались
        // висеть (и трафик после закрытия шёл мимо провайдера через несуществующий адаптер), либо
        // удалялись только вместе с Wintun-адаптером, к которому не относятся.
        runCatching { activeDnsSplitter?.stop() }
        activeDnsSplitter = null
        val tcpFallbacks = directTcpFallbacks.getAndSet(0)
        if (tcpFallbacks > 0) {
            onLog("[Обход РФ] $tcpFallbacks TCP-пакетов пришло через форвардер, хотя российские маршруты должны были уйти мимо туннеля — проверьте журнал маршрутов")
        }
        if (activeDirectRouteCidrs.isNotEmpty()) {
            val cidrs = activeDirectRouteCidrs
            activeDirectRouteCidrs = emptyList()
            if (!skipNetConfig) runCatching { netConfig.removeDirectRoutes(cidrs, physicalGateway) }
        }
        runCatching { activeDispatcher?.stop() }
        activeDispatcher = null
        runCatching { activeForwarder?.stop() }
        activeForwarder = null
        runCatching { secondaryPlane?.stop() }
        secondaryPlane = null
        extraPlanes.values.forEach { runCatching { it.stop() } }
        extraPlanes.clear()
        extraPlaneErrors.clear()
        runCatching { primaryPlane?.stop() }
        primaryPlane = null
        val tun = activeTun
        activeTun = null
        if (tun != null) {
            if (!skipNetConfig) runCatching { netConfig.cleanupAdapter(tun.adapterName) }
            runCatching { tun.close() }
        }
    }

    private fun cleanupAllBypassRoutes() {
        if (bypassRoutesAdded.isEmpty()) return
        val copy = bypassRoutesAdded.toList()
        bypassRoutesAdded.clear()
        if (!skipNetConfig) {
            netConfig.removeBypassHostRoutes(copy, physicalGateway)
        }
    }

    private fun startStatsPoller() {
        stopStatsPoller()
        statsTask = scheduler.scheduleAtFixedRate(
            { runCatching { pollStats() } },
            statsPollMs,
            statsPollMs,
            TimeUnit.MILLISECONDS
        )
    }

    private fun stopStatsPoller() {
        statsTask?.cancel(false)
        statsTask = null
    }

    /**
     * Поднять дополнительный выход номер [index] (1.10.81).
     *
     * Логика та же, что у одиночного Второго выхода, и это намеренно: сначала пробуем прямой
     * WireGuard (быстрее и без двойного шифрования), а если ТСПУ режет UDP — тот же сервер поверх
     * уже работающего WARP (Double-Hop). Отличие только в номере очереди и в том, что выходов может
     * быть несколько: у каждого своя [PacketQueueIn] и своя плоскость.
     *
     * Возвращает true, если рукопожатие подтверждено. Ошибка не роняет туннель: адреса этого выхода
     * пойдут через WARP (сайт работает, регион будет не тот).
     */
    private fun startExtraExit(
        index: Int,
        slot: ExitSlot,
        parsed: WarpConfig,
        lane: PacketQueueIn,
        primaryCfg: WarpConfig,
        preferViaWarp: Boolean,
        waitMs: Long
    ): Boolean {
        val name = slot.name.ifBlank { "Выход $index" }
        val primaryIp = Ipv4Nat.ipv4Bytes(primaryCfg.account.ipv4)
        val exitIp = Ipv4Nat.ipv4Bytes(parsed.account.ipv4)
        val needNat = primaryIp != null && exitIp != null && !primaryIp.contentEquals(exitIp)

        fun attempt(viaWarp: Boolean, timeoutMs: Long): Boolean {
            val latch = CountDownLatch(1)
            val udp = runCatching { udpFactory(parsed.endpoint) }.getOrNull() ?: return false
            val maxMss = if (viaWarp) Ipv4Nat.DOUBLE_HOP_MAX_TCP_MSS else 0
            val pmtu = if (viaWarp) Ipv4Nat.DOUBLE_HOP_PMTU else 0
            val input = if (needNat || viaWarp) {
                NatRewriteInputStream(
                    delegate = lane,
                    primaryIpv4 = primaryIp,
                    secondaryIpv4 = exitIp,
                    maxTcpMss = maxMss,
                    pmtuLimit = pmtu,
                    pmtuFeedbackOut = if (viaWarp) activeTun?.output else null
                )
            } else lane
            val output = if (needNat || viaWarp) {
                NatRewriteOutputStream(
                    delegate = activeTun?.output ?: return false,
                    primaryIpv4 = primaryIp,
                    secondaryIpv4 = exitIp,
                    maxTcpMss = maxMss
                )
            } else activeTun?.output ?: return false

            val plane = DataPlane(
                udp = udp,
                tunInput = input,
                tunOutput = output,
                config = parsed,
                settings = NetSettings(attempts = 4, timeoutMs = 1500),
                onTunnelUp = { latch.countDown() },
                screenOn = { true },
                freshStall = true,
                stallWindowMs = 20_000L,
                stallMinPackets = 30,
                log = { msg -> onLog("[$name] $msg") },
                onFatal = { reason ->
                    onLog("[$name] отключился ($reason) — адреса этого выхода идут через WARP")
                    extraPlaneErrors[index] = "Сессия прервалась ($reason)"
                    runCatching { lane.close() }
                    extraPlanes.remove(index)?.let { runCatching { it.stop() } }
                }
            )
            extraPlanes[index] = plane
            val thread = Thread({ plane.run(); latch.countDown() }, "ws-exit-$index${if (viaWarp) "-warp" else ""}")
                .apply { isDaemon = true; start() }
            val ok = runCatching { latch.await(timeoutMs, TimeUnit.MILLISECONDS) }.getOrDefault(false)
            if (ok && plane.handshakeOk) return true
            runCatching { plane.stop() }
            runCatching { thread.join(400) }
            extraPlanes.remove(index)
            return false
        }

        val direct = if (preferViaWarp) false else attempt(viaWarp = false, timeoutMs = minOf(waitMs, 3500L))
        if (direct) {
            onLog("[$name] поднят напрямую: ${parsed.endpoint.render()} (${slot.cidrsCsv.count { it == ',' } + 1} подсетей)")
            return true
        }
        if (cancelRequested.get()) return false
        val hop = attempt(viaWarp = true, timeoutMs = minOf(waitMs, 8000L))
        if (hop) {
            onLog("[$name] поднят поверх WARP (Double-Hop): ${parsed.endpoint.render()}")
            return true
        }
        extraPlaneErrors[index] = "Сервер ${parsed.endpoint.render()} не ответил ни напрямую, ни через WARP"
        onLog("[$name] не ответил — адреса этого выхода идут через WARP")
        return false
    }

    private fun resetCounters() {
        prevRxBytes = 0L
        prevTxBytes = 0L
        prevSampleMs = 0L
    }

    /** Диагностика для тестов: сколько пакетов форвардера не доехало до TUN. */
    internal fun debugDirectForwarderDroppedByTun(): Long = activeForwarder?.droppedByTun ?: -1L

    internal fun pollStats() {
        if (!snapshot.isUp) return
        val p1 = primaryPlane ?: return
        val p2 = secondaryPlane
        val extras = extraPlanes.values.toList()
        val rx = p1.bytesDown + (p2?.bytesDown ?: 0L) + extras.sumOf { it.bytesDown }
        val tx = p1.bytesUp + (p2?.bytesUp ?: 0L) + extras.sumOf { it.bytesUp }
        val nowMs = System.currentTimeMillis()
        val dtMs = if (prevSampleMs > 0L) (nowMs - prevSampleMs).coerceAtLeast(1L) else statsPollMs
        val rxSpeed = if (prevSampleMs > 0L) (rx - prevRxBytes).coerceAtLeast(0L) * 1000L / dtMs else 0L
        val txSpeed = if (prevSampleMs > 0L) (tx - prevTxBytes).coerceAtLeast(0L) * 1000L / dtMs else 0L
        prevRxBytes = rx
        prevTxBytes = tx
        prevSampleMs = nowMs

        update {
            it.copy(
                rxBytes = rx,
                txBytes = tx,
                rxSpeedBps = rxSpeed,
                txSpeedBps = txSpeed,
                handshakeAgeSec = p1.sessionAgeMs() / 1000L
            )
        }
    }

    /**
     * Возвращает второй выход после обрыва: переподключает сессию сам, с паузой и пределом попыток.
     *
     * Паузы — те же, что у Android-сервиса ([SecondRetry]): 1, 2, 5, 10 минут. После пятой неудачи
     * подряд сдаёмся и пишем, что делать: бесконечно дёргать туннель из-за мёртвого .conf нельзя —
     * это уже хуже ручного переключения.
     */
    private fun scheduleSecondExitRecovery(reason: String) {
        if (cancelRequested.get()) return
        if (!activeSecondExit.activeCandidate) return
        secondFailStreak++
        if (secondFailStreak > 5) {
            onLog("Второй выход не поднимается ($secondFailStreak-я попытка подряд) — автоповтор остановлен. " +
                "Проверьте .conf второго выхода или выберите другой сервер, затем переподключите туннель.")
            return
        }
        val delayMs = SecondRetry.delayMs(secondFailStreak)
        onLog("Второй выход: верну автоматически через ${SecondRetry.text(delayMs)} (попытка $secondFailStreak из 5)")
        runCatching {
            scheduler.schedule({
                if (!cancelRequested.get() && snapshot.isUp) {
                    onLog("Второй выход: переподключаю туннель, чтобы вернуть выход ($reason)")
                    triggerAutoFailover(rotate = false)
                }
            }, delayMs, TimeUnit.MILLISECONDS)
        }
    }

    private fun triggerAutoFailover(rotate: Boolean = true) {
        if (cancelRequested.get()) return
        val now = System.currentTimeMillis()
        if (now < cooldownUntilMs) return
        if (!reconnecting.compareAndSet(false, true)) return
        scheduler.execute {
            try {
                if (cancelRequested.get()) return@execute
                if (consecutiveAutoSwitches >= MAX_FAILOVER_QUEUE) {
                    cooldownUntilMs = System.currentTimeMillis() + COOLDOWN_MS
                    consecutiveAutoSwitches = 0
                    onLog("Достигнут лимит $MAX_FAILOVER_QUEUE переключений подряд — пауза 5 минут")
                    return@execute
                }
                consecutiveAutoSwitches++
                stopStatsPoller()
                teardownActiveSession()
                if (cancelRequested.get()) return@execute
                val nextIdx = if (!rotate) {
                    // Второй выход вернулся сам — точку входа WARP не трогаем, она рабочая.
                    activeQueueIndex.coerceIn(0, (activeQueue.size - 1).coerceAtLeast(0))
                } else if (activeQueue.isEmpty()) {
                    0
                } else {
                    (activeQueueIndex + 1) % activeQueue.size
                }
                if (activeQueue.isNotEmpty()) {
                    tryQueueFrom(nextIdx, activeSecondExit, isFailover = true)
                }
            } finally {
                reconnecting.set(false)
            }
        }
    }

    internal fun buildQueue(primary: WarpConfig, fallbacks: List<WarpConfig>): List<WarpConfig> {
        val seen = LinkedHashSet<String>()
        val out = ArrayList<WarpConfig>(MAX_FAILOVER_QUEUE)
        fun addIfNew(cfg: WarpConfig) {
            if (out.size >= MAX_FAILOVER_QUEUE) return
            val key = "${cfg.endpoint.render()}|${cfg.junk.name}"
            if (seen.add(key)) out.add(cfg)
        }
        addIfNew(primary)

        // Сначала добавляем запасные точки с ДРУГИМ профилем шума: если DPI зарезал `none`,
        // автопереключение сразу перейдёт на `sip-invite`/`quic:*`/`tls-fixed`, а не на второй `none`.
        val diffJunk = fallbacks.filter { it.junk.name != primary.junk.name }
        val sameJunk = fallbacks.filter { it.junk.name == primary.junk.name }
        diffJunk.forEach { addIfNew(it) }
        sameJunk.forEach { addIfNew(it) }

        // Аварийные запасные точки: если основной профиль был без маскировки (`none`),
        // чередуем маскировку (sip-invite / tls-fixed), чтобы failover мог обойти DPI.
        val emergencyJunks = if (primary.junk.name == "none") {
            listOf(JunkLibrary.sip(), JunkLibrary.tlsFixed(), JunkLibrary.quic("deepseek.com", level = 3, seed = 7L))
        } else {
            listOf(primary.junk, JunkLibrary.sip(), JunkLibrary.tlsFixed())
        }
        WindowsTunnelManager.FALLBACK_ENDPOINTS.forEachIndexed { idx, ep ->
            val j = emergencyJunks[idx % emergencyJunks.size]
            addIfNew(primary.copy(name = "WARP-Fallback ${ep.render()}", endpoint = ep, junk = j))
        }
        return out
    }

    private fun resolveIpv4s(host: String): List<String> {
        if (CidrMath.parseIpv4(host) != null) return listOf(host)
        return runCatching {
            InetAddress.getAllByName(host)
                .mapNotNull { it.hostAddress }
                .filter { CidrMath.parseIpv4(it) != null }
                .distinct()
        }.getOrDefault(emptyList())
    }

    /**
     * Добавляет новые CIDR в живой [ExitRouter] Второго выхода без переподключения туннеля
     * (с автоматическим вырезанием IP сервера Второго выхода для защиты от петли).
     * Возвращает фактически добавленные новые CIDR.
     */
    internal fun addCidrsToLiveRouter(newCidrs: Collection<String>): List<String> {
        if (newCidrs.isEmpty()) return emptyList()
        val cur = activeExitRouterRef.get()
        val existingSet = cur.cidrs.toHashSet()
        val filtered = newCidrs
            .map { it.trim() }
            .filter { it.isNotEmpty() && (activeSecondHasIpv6 || ':' !in it) }
            .distinct()
        val safe = if (activeSecondBypassIps.isNotEmpty()) {
            ExitRouter.parse(CidrMath.excludeIpv4(filtered.joinToString(", "), activeSecondBypassIps))
        } else {
            filtered
        }
        val toAdd = safe.filter { it !in existingSet }
        if (toAdd.isEmpty()) return emptyList()
        val merged = ExitRouter.of((cur.cidrs + toAdd).distinct())
        activeExitRouterRef.set(merged)
        return toAdd
    }

    /**
     * Синхронизирует DNS ключевых доменов Второго выхода прямо изнутри работающего туннеля
     * (системный DNS Windows + 1.1.1.1 DoH + dns.google DoH) и проверяет реальный выход
     * через `https://chatgpt.com/cdn-cgi/trace`.
     */
    fun syncAndCheckSecondExit(
        extraHosts: List<String> = emptyList(),
        onNewCidrs: (List<String>) -> Unit = {}
    ): Boolean {
        if (!snapshot.isUp || !snapshot.secondExitActive) return false
        update { it.copy(secondExitCheckText = "Синхронизирую DNS и проверяю chatgpt.com…") }

        // 1. Если не выбран «Весь зарубежный трафик», освежаем IP ключевых доменов из системного DNS + DoH.
        val addedAll = LinkedHashSet<String>()
        var chatgptIps = emptyList<String>()
        if (!activeSecondAllForeign) {
            val targets = (activeSecondSyncHosts + extraHosts + SecondExitCatalog.CHECK_HOST)
                .map { it.trim().lowercase() }
                .filter { it.isNotEmpty() && '.' in it }
                .distinct()
                .take(80)
            val resolved = SecondExitCatalog.resolveBatch(targets, threads = 12) { host ->
                SecondExitCatalog.resolveMultiSource(
                    host = host,
                    includeIpv6 = activeSecondHasIpv6,
                    includeSystemDns = true
                )
            }
            chatgptIps = resolved[SecondExitCatalog.CHECK_HOST].orEmpty()
            val candidateCidrs = LinkedHashSet<String>()
            for (ips in resolved.values) {
                for (ip in ips) {
                    val cidr = SecondExitCatalog.normalizeCidr(ip) ?: continue
                    if (activeSecondHasIpv6 || ':' !in cidr) candidateCidrs.add(cidr)
                }
            }
            val added = addCidrsToLiveRouter(candidateCidrs)
            addedAll.addAll(added)
            if (added.isNotEmpty()) {
                val cgNote = if (chatgptIps.isNotEmpty()) " (chatgpt.com → ${chatgptIps.take(4).joinToString(", ")})" else ""
                onLog("[Второй выход] Синхронизация DNS внутри туннеля: добавлено ${added.size} свежих IP$cgNote (всего в таблице: ${activeExitRouterRef.get().size})")
                if (!skipNetConfig) runCatching { netConfig.flushDns() }
                onNewCidrs(added)
            } else if (chatgptIps.isNotEmpty()) {
                val r = activeExitRouterRef.get()
                val matched = chatgptIps.count { ip -> ExitRouter.ipBytes(ip)?.let { r.route(it) == 1 } == true }
                onLog("[Второй выход] DNS-сверка: chatgpt.com → ${chatgptIps.take(4).joinToString(", ")} (в таблице: $matched/${chatgptIps.size})")
            }
        }

        if (skipNetConfig) return true

        // 2. Реальная проверка выхода через https://chatgpt.com/cdn-cgi/trace (до 2 попыток: если 1-я ушла в WARP,
        //    добавляем точный системный IP chatgpt.com на лету и повторяем).
        for (attempt in 1..2) {
            val t0 = System.currentTimeMillis()
            val resp = runCatching {
                HttpClient(timeoutMs = 5500).get("https://${SecondExitCatalog.CHECK_HOST}/cdn-cgi/trace")
            }.getOrNull()
            val ms = (System.currentTimeMillis() - t0).coerceAtLeast(1L)

            if (resp == null || resp.status !in 200..299) {
                val errNote = if (resp == null) "таймаут / нет ответа (${ms} мс)" else "HTTP ${resp.status}"
                onLog("[Второй выход] Проверка chatgpt.com: $errNote (пакетов через 2-й выход: ${activeDispatcher?.sentSecondary ?: 0})")
                update {
                    it.copy(
                        secondExitCheckOk = false,
                        secondExitCheckText = "chatgpt.com не ответил: $errNote"
                    )
                }
                return false
            }

            val trace = TraceAndSpeed.parseCloudflareTrace(resp.body)
            val ip = trace["ip"].orEmpty()
            val loc = trace["loc"].orEmpty().uppercase()
            val colo = trace["colo"].orEmpty().uppercase()
            val warpOn = trace["warp"].equals("on", ignoreCase = true) || trace["warp"].equals("plus", ignoreCase = true)

            if (!warpOn && ip.isNotBlank()) {
                val place = buildString {
                    if (loc.isNotBlank()) append(loc)
                    if (colo.isNotBlank()) append(if (isNotEmpty()) " ($colo)" else colo)
                    if (isEmpty()) append("2-й выход")
                }
                val text = "chatgpt.com → $place · IP $ip (${ms} мс)"
                onLog("[Второй выход] Проверка chatgpt.com: ОК · $text · warp=off (пакетов через 2-й выход: ${activeDispatcher?.sentSecondary ?: 0})")
                update {
                    it.copy(
                        secondExitCheckOk = true,
                        // В подписи сразу говорим, что проверяются все выбранные сайты, а не
                        // только chatgpt.com: раньше «ОК» рядом с ним читалось как «всё хорошо».
                        secondExitCheckText = "$text · проверяю сайты по выбранным категориям…"
                    )
                }
                // 1.10.71: chatgpt.com — ещё не доказательство, что через выход открываются
                // YouTube и Telegram. Раньше проверялся только он, поэтому «ОК» в интерфейсе
                // стояло и тогда, когда у пользователя не открывалось ничего.
                probeSecondExitSites()
                return true
            }

            // Запрос ушёл через WARP! Добираем системные IP chatgpt.com и пробуем ещё раз.
            val sysIps = resolveIpv4s(SecondExitCatalog.CHECK_HOST)
            if (attempt == 1 && !activeSecondAllForeign && sysIps.isNotEmpty()) {
                val addedRetry = addCidrsToLiveRouter(sysIps.map { "$it/32" })
                if (addedRetry.isNotEmpty()) {
                    addedAll.addAll(addedRetry)
                    onNewCidrs(addedRetry)
                    onLog("[Второй выход] chatgpt.com на 1-й проверке ушёл в WARP — добавил ${addedRetry.joinToString(", ")} в таблицу, повторяю проверку…")
                    continue
                }
            }

            val warnText = "chatgpt.com ушёл в WARP ($ip) — выберите «Весь зарубежный трафик» или нажмите «Проверить выход»"
            onLog(
                "[Второй выход] Проверка chatgpt.com: ушло через WARP (IP=$ip, loc=$loc, sysIps=${sysIps.joinToString(",")}, " +
                    "пакетов во 2-й выход=${activeDispatcher?.sentSecondary ?: 0}, таблица=${activeExitRouterRef.get().size})"
            )
            update {
                it.copy(
                    secondExitCheckOk = false,
                    secondExitCheckText = warnText
                )
            }
            return false
        }
        return false
    }

    /**
     * Проверяет через второй выход то, ради чего его обычно и включают: YouTube, Telegram, Discord.
     *
     * Зачем отдельно. Проверка выхода смотрит только `chatgpt.com`: он открывается и тогда, когда
     * выход виден российским, — а YouTube с Telegram в этом случае не открываются вовсе, и в
     * журнале не остаётся ни строчки о причине. Здесь каждый сайт получает вердикт: ок, HTTP-код,
     * молчание или «идёт мимо выхода» (значит, его адреса не попали в таблицу).
     */
    private fun probeSecondExitSites() {
        if (cancelRequested.get() || !snapshot.secondExitActive) return
        // Свой поток: проверок теперь столько же, сколько выбрано категорий, и занимать ими
        // планировщик туннеля нельзя — он обслуживает keepalive и пересогласование.
        val task = Runnable {
            val probes = secondExitProbeTargets()
            val parts = ArrayList<String>(probes.size)
            val failed = ArrayList<String>(2)
            for ((name, url) in probes) {
                if (cancelRequested.get() || !snapshot.secondExitActive) return@Runnable
                val host = runCatching { java.net.URI(url).host }.getOrNull() ?: continue
                // Резолвим только DoH: системный DNS в РФ отдаёт подменённые адреса, и вердикт
                // «мимо выхода» тогда был бы про подмену, а не про маршрут.
                val ips = runCatching {
                    SecondExitCatalog.resolveMultiSource(host, includeIpv6 = false, includeSystemDns = false)
                }.getOrDefault(emptyList())
                val router = activeExitRouterRef.get()
                val toExit = ips.count { ip -> ExitRouter.ipBytes(ip)?.let { router.route(it) == 1 } == true }
                if (ips.isNotEmpty() && toExit == 0) {
                    parts += "$name: адреса ${ips.take(2).joinToString(", ")} идут мимо выхода"
                    continue
                }
                val t0 = System.currentTimeMillis()
                val resp = runCatching { HttpClient(timeoutMs = 6000).get(url) }.getOrNull()
                val ms = (System.currentTimeMillis() - t0).coerceAtLeast(1L)
                val ok = resp != null && resp.status in 200..399
                if (ok) {
                    parts += "$name: ок ($ms мс)"
                } else {
                    parts += "$name: не открылся (" + (resp?.let { "HTTP ${it.status}" } ?: "нет ответа") + ")"
                    failed += name
                }
            }
            if (parts.isEmpty()) return@Runnable
            onLog("[Второй выход] Сайты через выход: ${parts.joinToString(" · ")}")
            if (failed.isNotEmpty()) {
                onLog(
                    "[Второй выход] ${failed.joinToString(", ")} не открываются через этот выход — " +
                        "верните их категории в WARP (Маршруты → списки для WARP) или возьмите другой сервер: " +
                        "сайт видит адрес этого выхода, и часть сервисов на нём не работает"
                )
            }
        }
        Thread(task, "warpscout-exit-probe").apply { isDaemon = true }.start()
    }

    /**
     * Что проверять через второй выход: по одному сайту на каждую выбранную категорию
     * (и на каждый свой домен), а не фиксированные три.
     *
     * Раньше проверялись только чатгпт (при подтверждении выхода) и YouTube/Telegram/Discord
     * (после 1.10.71) — и вопрос «а открывается ли то, что я выбрал» оставался без ответа для
     * остальных категорий. Здесь берётся первый (главный) домен каждой категории из списка,
     * который и так уже собран для синхронизации DNS; `www.` и поддомены того же сайта — одна
     * проверка, чтобы не гонять по три запроса на YouTube.
     */
    private fun secondExitProbeTargets(max: Int = 10): List<Pair<String, String>> {
        val hosts = activeSecondSyncHosts
            .map { it.trim().lowercase() }
            .filter { it.isNotBlank() && '.' in it && it != SecondExitCatalog.CHECK_HOST }
        val seenFamilies = LinkedHashSet<String>()
        val out = ArrayList<Pair<String, String>>(max)
        for (raw in hosts) {
            val host = raw.removePrefix("www.")
            val family = host.split('.').takeLast(2).joinToString(".")
            if (!seenFamilies.add(family)) continue
            out += host to "https://$host/"
            if (out.size >= max) break
        }
        return out
    }
}
