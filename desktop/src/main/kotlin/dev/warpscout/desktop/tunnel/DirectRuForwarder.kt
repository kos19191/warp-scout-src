package dev.warpscout.desktop.tunnel

import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.Socket
import java.net.StandardSocketOptions
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ThreadLocalRandom
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * Вариант C (1.10.55, только Windows + встроенный Wintun, пресет «Обход РФ»):
 * в ОС ставятся всего 2 маршрута (`0.0.0.0/1` + `128.0.0.0/1` через Wintun), а российские
 * пакеты, пришедшие в Wintun, форвардятся НАПРЯМУЮ через физическую карту TCP/UDP-прокси
 * внутри приложения — без 21 000 маршрутов в Windows и без перегрузки netprofm/BFE.
 *
 * Как это работает:
 *  • [handlePacket] получает сырой IPv4-пакет из Wintun (диспетчер уже отобрал RU/LAN по
 *    полному RIPE-списку [RuBypassRoutes.isRussianOrLanIpv4]);
 *  • для каждого потока (srcPort → dstIP:dstPort) создаётся обычный [Socket]/[DatagramSocket],
 *    привязанный к физическому IP, и на dst IP ставится per-flow `/32` bypass-маршрут через
 *    физический шлюз ([PlatformNetConfigurator.addBypassHostRoutes]) — иначе сокет ушёл бы
 *    обратно в Wintun по `0.0.0.0/1` и зациклился бы;
 *  • TCP: на Wintun-стороне мы сами говорим TCP/IP-пакетами (SYN-ACK, ACK, PSH, FIN/RST с
 *    корректными seq/ack и контрольными суммами), на физической стороне TCP терминирует
 *    стек Windows. Байтовый поток ретранслируется с дедупликацией ретрансмитов по seq;
 *  • запись в сокет идёт в отдельном writer-потоке: медленный российский сервер НЕ может
 *    застопорить диспетчер и тем самым весь WARP-трафик. Когда очередь переполняется,
 *    данные не подтверждаются (ACK), и клиент повторяет их по RTO — это штатный TCP-backpressure;
 *  • UDP: датаграммы ретранслируются 1-в-1 с заменой портов и idle-таймаутом;
 *  • ICMP отбрасывается (для веба не нужен; ping российских адресов через форвардер не работает);
 *  • IPv6 в этой версии не форвардится: адаптер настраивается без IPv6 (как при IPv4-only
 *    втором выходе), IPv6 идёт напрямую через ОС.
 *
 * Потокобезопасность: [handlePacket] вызывается из потока диспетчера, reader/writer-потоки
 * потоков пишут в [tunOutput] (ожидается [dev.warpscout.core.tunnel.SharedPacketOut] или
 * потокобезопасный аналог). Состояние потока защищено `synchronized(flow)`.
 */
class DirectRuForwarder(
    private val tunOutput: OutputStream,
    private val physicalGateway: PhysicalGateway?,
    private val netConfig: PlatformNetConfigurator?,
    private val log: (String) -> Unit = {},
    private val tcpSocketFactory: () -> Socket = { Socket() },
    private val udpSocketFactory: () -> DatagramSocket = { DatagramSocket() },
    private val connectTimeoutMs: Int = 10_000,
    private val udpIdleTimeoutMs: Long = 60_000L,
    private val skipBypass: Boolean = false
) {
    private val tcpFlows = ConcurrentHashMap<String, TcpFlow>()
    private val udpFlows = ConcurrentHashMap<String, UdpFlow>()
    private val bypassRefs = ConcurrentHashMap<String, AtomicInteger>()

    /** Один общий сокет для многоадресных рассылок (mDNS/SSDP) через физическую карту. */
    private val multicastLock = Any()
    private var multicastSocket: DatagramSocket? = null
    private var multicastIfaceIp: String? = null

    /** Когда последний раз жаловались на конкретную проблему — чтобы не залить журнал. */
    private val lastComplaintAt = ConcurrentHashMap<String, Long>()
    private val stopped = AtomicBoolean(false)
    private val icmpDropLogged = AtomicBoolean(false)
    private val idSeq = AtomicInteger(0)

    /** Счётчики для диагностики в логе. */
    val bytesToClient = AtomicLong(0)
    val bytesToServer = AtomicLong(0)
    val backpressureDrops = AtomicLong(0)

    val activeTcpFlows: Int get() = tcpFlows.size
    val activeUdpFlows: Int get() = udpFlows.size
    val activeBypassRoutes: Int get() = bypassRefs.size

    /**
     * Точка входа из диспетчера: сырой IP-пакет (IPv4).
     * @return true — пакет забран форвардером; false — диспетчер может отправить его в туннель
     *         (ICMP и не-IPv4 в v1 не форвардятся).
     */
    fun handlePacket(packet: ByteArray): Boolean {
        if (stopped.get() || packet.size < 20) return false
        val version = (packet[0].toInt() ushr 4) and 0x0F
        if (version != 4) return false
        val proto = packet[9].toInt() and 0xFF
        return when (proto) {
            6 -> {
                handleTcp(packet)
                true
            }
            17 -> {
                handleUdp(packet)
                true
            }
            1 -> {
                if (icmpDropLogged.compareAndSet(false, true)) {
                    log("[прямой RU] ICMP через форвардер отбрасывается (для веба не нужен)")
                }
                true
            }
            else -> false
        }
    }

    fun stop() {
        if (!stopped.compareAndSet(false, true)) return
        synchronized(multicastLock) {
            runCatching { multicastSocket?.close() }
            multicastSocket = null
            multicastIfaceIp = null
        }
        val tcp = tcpFlows.values.toList()
        val udp = udpFlows.values.toList()
        tcpFlows.clear()
        udpFlows.clear()
        tcp.forEach { runCatching { it.close() } }
        udp.forEach { runCatching { it.close() } }
        // Снимаем все per-flow bypass-маршруты.
        val ips = bypassRefs.keys.toList()
        bypassRefs.clear()
        val nc = netConfig
        if (ips.isNotEmpty() && !skipBypass && nc != null) {
            runCatching { nc.removeBypassHostRoutes(ips, physicalGateway) }
        }
        log("[прямой RU] Форвардер остановлен (в клиент ${bytesToClient.get()} Б, от клиента ${bytesToServer.get()} Б)")
    }

    // ------------------------------------------------------------------ TCP

    private fun handleTcp(packet: ByteArray) {
        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < 20 || packet.size < ihl + 20) return
        val srcIp = packet.copyOfRange(12, 16)
        val dstIp = packet.copyOfRange(16, 20)
        val srcPort = u16(packet, ihl)
        val dstPort = u16(packet, ihl + 2)
        val seq = u32(packet, ihl + 4)
        val ackNo = u32(packet, ihl + 8)
        val dataOffset = ((packet[ihl + 12].toInt() ushr 4) and 0x0F) * 4
        if (dataOffset < 20 || packet.size < ihl + dataOffset) return
        val flags = packet[ihl + 13].toInt() and 0xFF
        val payloadOff = ihl + dataOffset
        val payloadLen = packet.size - payloadOff
        val payload = if (payloadLen > 0) packet.copyOfRange(payloadOff, packet.size) else ByteArray(0)

        val dstIpStr = ipToString(dstIp)
        // TCP на многоадресный или широковещательный адрес — не соединение, а мусор: dial не делаем.
        if (isGroupOrBroadcast(dstIp)) return
        val key = "$srcPort|$dstIpStr|$dstPort"
        val isSyn = (flags and 0x02) != 0
        val isAck = (flags and 0x10) != 0
        val isRst = (flags and 0x04) != 0

        if (isRst) {
            tcpFlows.remove(key)?.let { runCatching { it.close() } }
            return
        }

        if (isSyn && !isAck) {
            val existing = tcpFlows[key]
            if (existing != null && !existing.closed.get()) {
                // Ретрансмит SYN: отвечаем тем же SYN-ACK.
                synchronized(existing) { existing.sendSynAck() }
                return
            }
            val flow = TcpFlow(
                key = key,
                srcIp = srcIp,
                dstIp = dstIp,
                dstIpStr = dstIpStr,
                srcPort = srcPort,
                dstPort = dstPort,
                clientIsn = seq,
                forwarder = this
            )
            tcpFlows[key] = flow
            flow.start()
            return
        }

        val flow = tcpFlows[key] ?: return // пакеты без SYN — дроп
        val window = u16(packet, ihl + 14)
        flow.onClientPacket(seq, ackNo, flags, payload, window)
    }

    private inner class TcpFlow(
        val key: String,
        val srcIp: ByteArray, // 172.16.0.2 (Wintun)
        val dstIp: ByteArray, // российский адрес
        val dstIpStr: String,
        val srcPort: Int,
        val dstPort: Int,
        val clientIsn: Long,
        val forwarder: DirectRuForwarder
    ) {
        val closed = AtomicBoolean(false)
        val serverIsn: Long = ThreadLocalRandom.current().nextLong() and 0xFFFFFFFFL

        // Всё ниже — под synchronized(this).
        var clientNextSeq: Long = (clientIsn + 1) and 0xFFFFFFFFL
        var serverNextSeq: Long = (serverIsn + 1) and 0xFFFFFFFFL
        var clientFin = false
        var serverFin = false

        /** Последнее объявленное клиентом окно (для SYN-ACK оно больше реального буфера Windows). */
        var clientWindow: Int = 65535

        /** Последнее окно, которое мы объявили клиенту — чтобы вовремя слать window update. */
        var lastOfferedWindow: Int = 65535

        private val outQueue = LinkedBlockingQueue<ByteArray>(256)

        @Volatile
        private var connected = false

        @Volatile
        private var socketOut: OutputStream? = null

        @Volatile
        private var socket: Socket? = null

        fun start() {
            sendSynAck()
            Thread({
                try {
                    addBypass(dstIpStr)
                    val s = tcpSocketFactory()
                    socket = s
                    val physIp = physicalGateway?.sourceIp?.takeIf { it.isNotBlank() }
                    if (!physIp.isNullOrBlank() && !skipBypass) {
                        runCatching { s.bind(InetSocketAddress(InetAddress.getByName(physIp), 0)) }
                    }
                    s.connect(InetSocketAddress(InetAddress.getByName(dstIpStr), dstPort), connectTimeoutMs)
                    s.tcpNoDelay = true
                    if (closed.get()) {
                        runCatching { s.close() }
                        return@Thread
                    }
                    socketOut = s.getOutputStream()
                    connected = true
                    startWriter()
                    startReader(s)
                } catch (e: Exception) {
                    if (!closed.get()) {
                        logLimited("tcp-$dstIpStr:$dstPort", "[прямой RU] TCP $dstIpStr:$dstPort не подключился: ${e.message}")
                        sendRst()
                    }
                    close()
                }
            }, "ws-direct-tcp-connect").apply { isDaemon = true; start() }
        }

        /** Отдельный поток записи в физический сокет — диспетчер не блокируется медленным сервером. */
        private fun startWriter() {
            Thread({
                try {
                    while (!closed.get()) {
                        if (!connected) {
                            Thread.sleep(10L)
                            continue
                        }
                        val chunk = outQueue.poll(250L, TimeUnit.MILLISECONDS) ?: continue
                        val out = socketOut ?: continue
                        out.write(chunk)
                        out.flush()
                        bytesToServer.addAndGet(chunk.size.toLong())
                        // Очередь освободилась — обновляем окно, чтобы клиент продолжил отправку.
                        synchronized(this@TcpFlow) {
                            if (!closed.get() && lastOfferedWindow < clientWindow) sendPureAck()
                        }
                    }
                } catch (_: Exception) {
                    if (!closed.get()) {
                        sendRst()
                        close()
                    }
                }
            }, "ws-direct-tcp-writer").apply { isDaemon = true; start() }
        }

        fun onClientPacket(seq: Long, ackNo: Long, flags: Int, payload: ByteArray, window: Int) {
            if (closed.get()) return
            val isFin = (flags and 0x01) != 0
            val isAck = (flags and 0x10) != 0
            synchronized(this) {
                if (closed.get()) return
                clientWindow = window and 0xFFFF
                if (payload.isNotEmpty()) {
                    var data = payload
                    val diff = (seq - clientNextSeq) and 0xFFFFFFFFL
                    when {
                        diff == 0L -> { /* ожидаемые данные */ }
                        diff > 0x80000000L -> {
                            // Старый пакет (ретрансмит): обрезаем уже принятые байты.
                            val already = ((clientNextSeq - seq) and 0xFFFFFFFFL).toInt()
                            data = if (already >= data.size) ByteArray(0) else data.copyOfRange(already, data.size)
                        }
                        else -> {
                            // Будущий пакет (дырка) — данных нет, клиент повторит.
                            data = ByteArray(0)
                        }
                    }
                    if (data.isEmpty()) {
                        // Дубль/дырка: подтверждаем текущее состояние, чтобы клиент не ждал RTO.
                        sendPureAck()
                    } else if (outQueue.offer(data)) {
                        clientNextSeq = (clientNextSeq + data.size) and 0xFFFFFFFFL
                        sendPureAck()
                    } else {
                        // Очередь переполнена: НЕ подтверждаем — клиент повторит позже (backpressure).
                        backpressureDrops.incrementAndGet()
                    }
                }
                if (isFin) {
                    if (!clientFin) {
                        clientFin = true
                        clientNextSeq = (clientNextSeq + 1) and 0xFFFFFFFFL
                        sendPureAck()
                        runCatching { socket?.shutdownOutput() }
                        if (serverFin) close()
                    }
                }
                if (isAck && serverFin) {
                    // Клиент подтвердил наш FIN — можно закрывать.
                    val finSeq = (serverNextSeq - 1) and 0xFFFFFFFFL
                    if (ackNo == ((finSeq + 1) and 0xFFFFFFFFL)) {
                        close()
                    }
                }
            }
        }

        private fun startReader(s: Socket) {
            Thread({
                try {
                    val input: InputStream = s.getInputStream()
                    val buf = ByteArray(1240)
                    while (!closed.get()) {
                        val n = input.read(buf)
                        if (n < 0) break
                        if (n == 0) continue
                        val chunk = buf.copyOf(n)
                        val stillOpen = synchronized(this) {
                            if (closed.get()) return@synchronized false
                            val pkt = buildIpv4TcpPacket(
                                srcIp = dstIp, dstIp = srcIp,
                                srcPort = dstPort, dstPort = srcPort,
                                seq = serverNextSeq, ack = clientNextSeq,
                                flags = 0x18, window = 65535,
                                payload = chunk,
                                identification = nextId()
                            )
                            serverNextSeq = (serverNextSeq + chunk.size) and 0xFFFFFFFFL
                            writeToTun(pkt)
                            bytesToClient.addAndGet(chunk.size.toLong())
                            true
                        }
                        if (!stillOpen) break
                    }
                } catch (_: Exception) {
                    // обрыв — ниже шлём FIN
                } finally {
                    synchronized(this) {
                        if (!closed.get() && !serverFin) {
                            serverFin = true
                            val pkt = buildIpv4TcpPacket(
                                srcIp = dstIp, dstIp = srcIp,
                                srcPort = dstPort, dstPort = srcPort,
                                seq = serverNextSeq, ack = clientNextSeq,
                                flags = 0x11, window = 65535,
                                payload = ByteArray(0),
                                identification = nextId()
                            )
                            serverNextSeq = (serverNextSeq + 1) and 0xFFFFFFFFL
                            writeToTun(pkt)
                            if (clientFin) close()
                        }
                    }
                }
            }, "ws-direct-tcp-read").apply { isDaemon = true; start() }
        }

        fun sendSynAck() {
            synchronized(this) {
                if (closed.get()) return
                val pkt = buildIpv4TcpPacket(
                    srcIp = dstIp, dstIp = srcIp,
                    srcPort = dstPort, dstPort = srcPort,
                    seq = serverIsn, ack = (clientIsn + 1) and 0xFFFFFFFFL,
                    flags = 0x12, window = 65535,
                    payload = ByteArray(0),
                    identification = nextId()
                )
                writeToTun(pkt)
            }
        }

        /**
         * Вызывать только под synchronized(this).
         *
         * Объявляемое окно ограничено свободным местом в очереди на запись — так физический сокет
         * и клиент работают в едином темпе, и данные не теряются при переполнении очереди.
         */
        fun sendPureAck() {
            if (closed.get()) return
            val free = (outQueue.remainingCapacity() * 1240).coerceIn(0, 65535)
            val window = clientWindow.coerceAtMost(free)
            lastOfferedWindow = window
            val pkt = buildIpv4TcpPacket(
                srcIp = dstIp, dstIp = srcIp,
                srcPort = dstPort, dstPort = srcPort,
                seq = serverNextSeq, ack = clientNextSeq,
                flags = 0x10, window = window,
                payload = ByteArray(0),
                identification = nextId()
            )
            writeToTun(pkt)
        }

        fun sendRst() {
            synchronized(this) {
                if (closed.get()) return
                val pkt = buildIpv4TcpPacket(
                    srcIp = dstIp, dstIp = srcIp,
                    srcPort = dstPort, dstPort = srcPort,
                    seq = serverNextSeq, ack = clientNextSeq,
                    flags = 0x14, window = 0,
                    payload = ByteArray(0),
                    identification = nextId()
                )
                writeToTun(pkt)
            }
        }

        fun close() {
            if (!closed.compareAndSet(false, true)) return
            tcpFlows.remove(key, this)
            outQueue.clear()
            runCatching { socket?.close() }
            removeBypass(dstIpStr)
        }
    }

    // ------------------------------------------------------------------ UDP

    private fun handleUdp(packet: ByteArray) {
        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < 20 || packet.size < ihl + 8) return
        val srcIp = packet.copyOfRange(12, 16)
        val dstIp = packet.copyOfRange(16, 20)
        val srcPort = u16(packet, ihl)
        val dstPort = u16(packet, ihl + 2)
        val udpLen = u16(packet, ihl + 4)
        if (udpLen < 8 || packet.size < ihl + udpLen) return
        val payload = packet.copyOfRange(ihl + 8, ihl + udpLen)
        val dstIpStr = ipToString(dstIp)
        if (isGroupOrBroadcast(dstIp)) {
            relayGroup(dstIp, dstIpStr, dstPort, payload)
            return
        }
        val key = "$srcPort|$dstIpStr|$dstPort"
        var flow = udpFlows[key]
        if (flow == null || flow.closed.get()) {
            flow = UdpFlow(key, srcIp, dstIp, dstIpStr, srcPort, dstPort)
            udpFlows[key] = flow
            flow.start()
        }
        flow.forward(payload)
    }

    private inner class UdpFlow(
        val key: String,
        val srcIp: ByteArray,
        val dstIp: ByteArray,
        val dstIpStr: String,
        val srcPort: Int,
        val dstPort: Int
    ) {
        val closed = AtomicBoolean(false)
        var socket: DatagramSocket? = null

        @Volatile
        var lastActivityMs = System.currentTimeMillis()

        fun start() {
            try {
                addBypass(dstIpStr)
                val s = udpSocketFactory()
                socket = s
                val physIp = physicalGateway?.sourceIp?.takeIf { it.isNotBlank() }
                if (!physIp.isNullOrBlank() && !skipBypass) {
                    runCatching { s.bind(InetSocketAddress(InetAddress.getByName(physIp), 0)) }
                }
                s.soTimeout = 1000
                Thread({
                    val buf = ByteArray(2048)
                    while (!closed.get()) {
                        try {
                            val dp = DatagramPacket(buf, buf.size)
                            s.receive(dp)
                            lastActivityMs = System.currentTimeMillis()
                            val data = dp.data.copyOfRange(dp.offset, dp.offset + dp.length)
                            val pkt = buildIpv4UdpPacket(
                                srcIp = dstIp, dstIp = srcIp,
                                srcPort = dstPort, dstPort = srcPort,
                                payload = data,
                                identification = nextId()
                            )
                            writeToTun(pkt)
                            bytesToClient.addAndGet(data.size.toLong())
                        } catch (_: java.net.SocketTimeoutException) {
                            if (System.currentTimeMillis() - lastActivityMs > udpIdleTimeoutMs) {
                                close()
                                break
                            }
                        } catch (_: Exception) {
                            break
                        }
                    }
                }, "ws-direct-udp-read").apply { isDaemon = true; start() }
            } catch (e: Exception) {
                logLimited("udp-$dstIpStr:$dstPort", "[прямой RU] UDP $dstIpStr:$dstPort не создался: ${e.message}")
                close()
            }
        }

        fun forward(payload: ByteArray) {
            if (closed.get() || payload.isEmpty()) return
            lastActivityMs = System.currentTimeMillis()
            try {
                val s = socket ?: return
                s.send(DatagramPacket(payload, payload.size, InetAddress.getByName(dstIpStr), dstPort))
                bytesToServer.addAndGet(payload.size.toLong())
            } catch (_: Exception) {
                close()
            }
        }

        fun close() {
            if (!closed.compareAndSet(false, true)) return
            udpFlows.remove(key, this)
            runCatching { socket?.close() }
            removeBypass(dstIpStr)
        }
    }

    // ------------------------------------------------------------------ multicast

    /**
     * Многоадресный или широковещательный адрес назначения.
     *
     * Такие пакеты (mDNS 224.0.0.251:5353, SSDP 239.255.255.250:1900, NBNS) нельзя отправлять
     * как обычный поток: unicast-сокет, привязанный к физическому IP, для группы не работает —
     * Windows выбирает интерфейс по маршруту (а маршрут по умолчанию ведёт в туннель), и пакет
     * возвращается в Wintun. Получалась петля и по потоку-сокету на каждую рассылку: журнал
     * 07.12 (1.10.67) — 1106 строк «UDP 224.0.0.251:5353 не создался: No buffer space available
     * (maximum connections reached?)» за полтора часа. Теперь рассылки идут через один общий
     * сокет с указанием физического интерфейса, а без него — отбрасываются (петля хуже).
     */
    private fun isGroupOrBroadcast(ip: ByteArray): Boolean {
        val a = ip[0].toInt() and 0xFF
        if (a in 224..239) return true
        // 255.255.255.255 — ограниченный broadcast: его отправляет сама ОС по нужному интерфейсу.
        return a == 255 && ip.all { (it.toInt() and 0xFF) == 255 }
    }

    /** Отправка многоадресной датаграммы через физическую карту (общий сокет, TTL 1). */
    private fun relayGroup(dstIp: ByteArray, dstIpStr: String, dstPort: Int, payload: ByteArray) {
        val a = dstIp[0].toInt() and 0xFF
        if (a == 255) {
            // Ограниченный broadcast из туннеля не пересылаем: DHCP и обнаружение сеть делает сама.
            logLimited("bcast", "[прямой RU] широковещательный пакет $dstIpStr:$dstPort не пересылается — сеть видит его сама")
            return
        }
        val physIp = physicalGateway?.sourceIp?.takeIf { it.isNotBlank() }
        val sock = synchronized(multicastLock) {
            val current = multicastSocket
            if (current != null && !current.isClosed && multicastIfaceIp == physIp) {
                current
            } else {
                runCatching { current?.close() }
                multicastSocket = null
                val created = runCatching {
                    val ni = physicalIface(physIp)
                        ?: error("физическая карта ${physIp ?: "не определена"} не найдена")
                    val s = DatagramSocket(null)
                    s.reuseAddress = true
                    s.bind(InetSocketAddress(0))
                    s.setOption(StandardSocketOptions.IP_MULTICAST_IF, ni)
                    runCatching { s.setOption(StandardSocketOptions.IP_MULTICAST_TTL, 1) }
                    s
                }.getOrElse { e ->
                    logLimited("group-$physIp", "[прямой RU] многоадресные рассылки отключены: ${e.message}")
                    return
                }
                multicastSocket = created
                multicastIfaceIp = physIp
                created
            }
        }
        runCatching {
            sock.send(DatagramPacket(payload, payload.size, InetAddress.getByName(dstIpStr), dstPort))
            bytesToServer.addAndGet(payload.size.toLong())
        }
    }

    /** Сетевой интерфейс, которому принадлежит адрес физической карты. */
    private fun physicalIface(ip: String?): NetworkInterface? {
        if (ip.isNullOrBlank()) return null
        return runCatching {
            NetworkInterface.getNetworkInterfaces().toList().firstOrNull { ni ->
                ni.isUp && ni.inetAddresses.toList().any { it.hostAddress == ip }
            }
        }.getOrNull()
    }

    /** Запись в журнал не чаще одного раза в минуту на одну и ту же причину. */
    private fun logLimited(key: String, message: String) {
        val now = System.currentTimeMillis()
        val last = lastComplaintAt[key] ?: 0L
        if (now - last < 60_000L) return
        lastComplaintAt[key] = now
        log(message)
    }

    // ------------------------------------------------------------------ bypass

    private fun addBypass(ip: String) {
        val nc = netConfig ?: return
        val gw = physicalGateway ?: return
        if (skipBypass) return
        val ref = bypassRefs.computeIfAbsent(ip) { AtomicInteger(0) }
        if (ref.incrementAndGet() == 1) {
            runCatching { nc.addBypassHostRoutes(listOf(ip), gw) }
        }
    }

    private fun removeBypass(ip: String) {
        val nc = netConfig ?: return
        val gw = physicalGateway ?: return
        if (skipBypass) return
        val ref = bypassRefs[ip] ?: return
        if (ref.decrementAndGet() <= 0) {
            bypassRefs.remove(ip, ref)
            runCatching { nc.removeBypassHostRoutes(listOf(ip), gw) }
        }
    }

    private fun writeToTun(pkt: ByteArray) {
        try {
            synchronized(tunOutput) { tunOutput.write(pkt) }
        } catch (_: Exception) {
            // Wintun закрыт — игнорируем
        }
    }

    private fun nextId(): Int = idSeq.incrementAndGet() and 0xFFFF

    companion object {
        fun u16(b: ByteArray, off: Int): Int =
            ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)

        fun u32(b: ByteArray, off: Int): Long =
            ((b[off].toLong() and 0xFF) shl 24) or
                ((b[off + 1].toLong() and 0xFF) shl 16) or
                ((b[off + 2].toLong() and 0xFF) shl 8) or
                (b[off + 3].toLong() and 0xFF)

        fun ipToString(ip: ByteArray): String =
            "${ip[0].toInt() and 0xFF}.${ip[1].toInt() and 0xFF}.${ip[2].toInt() and 0xFF}.${ip[3].toInt() and 0xFF}"

        fun put16(b: ByteArray, off: Int, v: Int) {
            b[off] = ((v ushr 8) and 0xFF).toByte()
            b[off + 1] = (v and 0xFF).toByte()
        }

        fun put32(b: ByteArray, off: Int, v: Long) {
            b[off] = ((v ushr 24) and 0xFF).toByte()
            b[off + 1] = ((v ushr 16) and 0xFF).toByte()
            b[off + 2] = ((v ushr 8) and 0xFF).toByte()
            b[off + 3] = (v and 0xFF).toByte()
        }

        /** Собирает IPv4+TCP пакет (заголовки 20+20, без опций). */
        fun buildIpv4TcpPacket(
            srcIp: ByteArray,
            dstIp: ByteArray,
            srcPort: Int,
            dstPort: Int,
            seq: Long,
            ack: Long,
            flags: Int,
            window: Int,
            payload: ByteArray,
            identification: Int = 0,
            ttl: Int = 64
        ): ByteArray {
            val totalLen = 20 + 20 + payload.size
            val out = ByteArray(totalLen)
            out[0] = 0x45
            out[1] = 0
            put16(out, 2, totalLen)
            put16(out, 4, identification and 0xFFFF)
            put16(out, 6, 0x4000) // DF
            out[8] = ttl.toByte()
            out[9] = 6
            System.arraycopy(srcIp, 0, out, 12, 4)
            System.arraycopy(dstIp, 0, out, 16, 4)
            put16(out, 10, Ipv4Nat.checksum16(out, 0, 20))
            // TCP
            put16(out, 20, srcPort)
            put16(out, 22, dstPort)
            put32(out, 24, seq and 0xFFFFFFFFL)
            put32(out, 28, ack and 0xFFFFFFFFL)
            out[32] = 0x50 // data offset 5
            out[33] = flags.toByte()
            put16(out, 34, window)
            put16(out, 36, 0) // checksum placeholder
            put16(out, 38, 0) // urgent
            if (payload.isNotEmpty()) System.arraycopy(payload, 0, out, 40, payload.size)
            // TCP checksum с псевдозаголовком
            val pseudo = ByteArray(12)
            System.arraycopy(srcIp, 0, pseudo, 0, 4)
            System.arraycopy(dstIp, 0, pseudo, 4, 4)
            pseudo[8] = 0
            pseudo[9] = 6
            put16(pseudo, 10, 20 + payload.size)
            val tcpPart = out.copyOfRange(20, totalLen)
            val sumBuf = pseudo + tcpPart
            put16(out, 36, Ipv4Nat.checksum16(sumBuf, 0, sumBuf.size))
            return out
        }

        /** Собирает IPv4+UDP пакет. */
        fun buildIpv4UdpPacket(
            srcIp: ByteArray,
            dstIp: ByteArray,
            srcPort: Int,
            dstPort: Int,
            payload: ByteArray,
            identification: Int = 0,
            ttl: Int = 64
        ): ByteArray {
            val udpLen = 8 + payload.size
            val totalLen = 20 + udpLen
            val out = ByteArray(totalLen)
            out[0] = 0x45
            out[1] = 0
            put16(out, 2, totalLen)
            put16(out, 4, identification and 0xFFFF)
            put16(out, 6, 0x4000)
            out[8] = ttl.toByte()
            out[9] = 17
            System.arraycopy(srcIp, 0, out, 12, 4)
            System.arraycopy(dstIp, 0, out, 16, 4)
            put16(out, 10, Ipv4Nat.checksum16(out, 0, 20))
            put16(out, 20, srcPort)
            put16(out, 22, dstPort)
            put16(out, 24, udpLen)
            put16(out, 26, 0)
            if (payload.isNotEmpty()) System.arraycopy(payload, 0, out, 28, payload.size)
            val pseudo = ByteArray(12)
            System.arraycopy(srcIp, 0, pseudo, 0, 4)
            System.arraycopy(dstIp, 0, pseudo, 4, 4)
            pseudo[8] = 0
            pseudo[9] = 17
            put16(pseudo, 10, udpLen)
            val udpPart = out.copyOfRange(20, totalLen)
            val sumBuf = pseudo + udpPart
            var csum = Ipv4Nat.checksum16(sumBuf, 0, sumBuf.size)
            if (csum == 0) csum = 0xFFFF
            put16(out, 26, csum)
            return out
        }

        /** Проверка контрольной суммы IPv4-заголовка (для тестов). */
        fun verifyIpv4Checksum(pkt: ByteArray): Boolean {
            if (pkt.size < 20) return false
            return Ipv4Nat.checksum16(pkt, 0, 20) == 0
        }

        /** Проверка TCP checksum (для тестов). */
        fun verifyTcpChecksum(pkt: ByteArray): Boolean {
            if (pkt.size < 40) return false
            val ihl = (pkt[0].toInt() and 0x0F) * 4
            if (ihl < 20 || pkt.size < ihl + 20) return false
            val srcIp = pkt.copyOfRange(12, 16)
            val dstIp = pkt.copyOfRange(16, 20)
            val tcpLen = pkt.size - ihl
            val pseudo = ByteArray(12)
            System.arraycopy(srcIp, 0, pseudo, 0, 4)
            System.arraycopy(dstIp, 0, pseudo, 4, 4)
            pseudo[8] = 0
            pseudo[9] = 6
            put16(pseudo, 10, tcpLen)
            val sumBuf = pseudo + pkt.copyOfRange(ihl, pkt.size)
            return Ipv4Nat.checksum16(sumBuf, 0, sumBuf.size) == 0
        }

        /** Проверка UDP checksum (для тестов). */
        fun verifyUdpChecksum(pkt: ByteArray): Boolean {
            if (pkt.size < 28) return false
            val ihl = (pkt[0].toInt() and 0x0F) * 4
            if (ihl < 20 || pkt.size < ihl + 8) return false
            val srcIp = pkt.copyOfRange(12, 16)
            val dstIp = pkt.copyOfRange(16, 20)
            val udpLen = u16(pkt, ihl + 4)
            if (udpLen < 8 || pkt.size < ihl + udpLen) return false
            val pseudo = ByteArray(12)
            System.arraycopy(srcIp, 0, pseudo, 0, 4)
            System.arraycopy(dstIp, 0, pseudo, 4, 4)
            pseudo[8] = 0
            pseudo[9] = 17
            put16(pseudo, 10, udpLen)
            val sumBuf = pseudo + pkt.copyOfRange(ihl, ihl + udpLen)
            return Ipv4Nat.checksum16(sumBuf, 0, sumBuf.size) == 0
        }
    }
}
