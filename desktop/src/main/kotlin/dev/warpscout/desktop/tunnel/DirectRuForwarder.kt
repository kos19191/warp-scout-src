package dev.warpscout.desktop.tunnel

import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.math.min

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
 *    стек Windows — байтовый поток просто ретранслируется с дедупликацией ретрансмитов
 *    по seq. Потеря пакета на Wintun-стороне пренебрежимо мала (локальный драйвер);
 *  • UDP: датаграммы ретранслируются 1-в-1 с заменой портов;
 *  • ICMP отбрасывается (для веба не нужен; ping российских адресов через форвардер не работает);
 *  • IPv6 в этой версии не форвардится: адаптер настраивается без IPv6 (как при IPv4-only
 *    втором выходе), IPv6 идёт напрямую через ОС.
 *
 * Потокобезопасность: [handlePacket] вызывается из потока диспетчера, reader-потоки потоков
 * пишут в [tunOutput] (ожидается [dev.warpscout.core.tunnel.SharedPacketOut] или потокобезопасный
 * аналог). Состояние потока защищено `synchronized(flow)`.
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
    private val stopped = AtomicBoolean(false)
    private val icmpDropLogged = AtomicBoolean(false)
    private val idSeq = AtomicInteger(0)

    val activeTcpFlows: Int get() = tcpFlows.size
    val activeUdpFlows: Int get() = udpFlows.size

    /** Точка входа из диспетчера: сырой IP-пакет (IPv4). Не-IPv4 отбрасывается. */
    fun handlePacket(packet: ByteArray) {
        if (stopped.get() || packet.size < 20) return
        val version = (packet[0].toInt() ushr 4) and 0x0F
        if (version != 4) return
        val proto = packet[9].toInt() and 0xFF
        when (proto) {
            6 -> handleTcp(packet)
            17 -> handleUdp(packet)
            1 -> {
                if (icmpDropLogged.compareAndSet(false, true)) {
                    log("[прямой RU] ICMP через форвардер отбрасывается (для веба не нужен)")
                }
            }
            else -> { /* прочие протоколы — дроп */ }
        }
    }

    fun stop() {
        if (!stopped.compareAndSet(false, true)) return
        tcpFlows.values.toList().forEach { runCatching { it.close() } }
        udpFlows.values.toList().forEach { runCatching { it.close() } }
        tcpFlows.clear()
        udpFlows.clear()
        // Снимаем все per-flow bypass-маршруты.
        val ips = bypassRefs.keys.toList()
        if (ips.isNotEmpty() && !skipBypass && netConfig != null) {
            runCatching { netConfig.removeBypassHostRoutes(ips, physicalGateway) }
        }
        bypassRefs.clear()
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
        val ack = u32(packet, ihl + 8)
        val dataOffset = ((packet[ihl + 12].toInt() ushr 4) and 0x0F) * 4
        if (dataOffset < 20 || packet.size < ihl + dataOffset) return
        val flags = packet[ihl + 13].toInt() and 0xFF
        val payloadOff = ihl + dataOffset
        val payloadLen = packet.size - payloadOff
        val payload = if (payloadLen > 0) packet.copyOfRange(payloadOff, packet.size) else ByteArray(0)

        val dstIpStr = ipToString(dstIp)
        val key = "$srcPort|$dstIpStr|$dstPort"
        val isSyn = (flags and 0x02) != 0
        val isAck = (flags and 0x10) != 0
        val isFin = (flags and 0x01) != 0
        val isRst = (flags and 0x04) != 0

        if (isRst) {
            tcpFlows.remove(key)?.let { runCatching { it.close() } }
            return
        }

        if (isSyn && !isAck) {
            // Новый поток: SYN-ACK сразу, коннект сокета — в фоне (диспетчер не блокируем).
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
            flow.startConnect()
            return
        }

        val flow = tcpFlows[key] ?: return // пакеты без SYN — дроп
        flow.onClientPacket(seq, ack, flags, payload)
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
        val serverIsn: Long = (Math.random() * 0xFFFFFFFFL).toLong() and 0xFFFFFFFFL
        var clientNextSeq: Long = (clientIsn + 1) and 0xFFFFFFFFL
        var serverNextSeq: Long = (serverIsn + 1) and 0xFFFFFFFFL
        var clientFin = false
        var serverFin = false
        var socket: Socket? = null
        var socketOut: OutputStream? = null
        var socketConnected = false
        val pending = ArrayDeque<ByteArray>()
        var readerThread: Thread? = null
        var connectThread: Thread? = null

        fun startConnect() {
            sendSynAck()
            connectThread = Thread({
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
                    synchronized(this) {
                        if (closed.get()) {
                            runCatching { s.close() }
                            return@Thread
                        }
                        socketConnected = true
                        socketOut = s.getOutputStream()
                        // Сбрасываем буфер, накопившийся до коннекта.
                        while (pending.isNotEmpty()) {
                            val chunk = pending.removeFirst()
                            socketOut?.write(chunk)
                            socketOut?.flush()
                        }
                    }
                    startReader(s)
                } catch (e: Exception) {
                    if (!closed.get()) {
                        log("[прямой RU] TCP $dstIpStr:$dstPort не подключился: ${e.message}")
                        sendRst()
                    }
                    close()
                }
            }, "ws-direct-tcp-connect").apply { isDaemon = true; start() }
        }

        fun onClientPacket(seq: Long, ack: Long, flags: Int, payload: ByteArray) {
            if (closed.get()) return
            val isFin = (flags and 0x01) != 0
            val isAck = (flags and 0x10) != 0
            synchronized(this) {
                // Дедупликация ретрансмитов по seq.
                var data = payload
                if (data.isNotEmpty()) {
                    val diff = (seq - clientNextSeq) and 0xFFFFFFFFL
                    when {
                        diff == 0L -> {
                            clientNextSeq = (clientNextSeq + data.size) and 0xFFFFFFFFL
                        }
                        diff > 0x80000000L -> {
                            // Старый пакет (ретрансмит): обрезаем уже принятые байты.
                            val already = ((clientNextSeq - seq) and 0xFFFFFFFFL).toInt()
                            if (already >= data.size) {
                                data = ByteArray(0)
                            } else {
                                data = data.copyOfRange(already, data.size)
                                clientNextSeq = (clientNextSeq + data.size) and 0xFFFFFFFFL
                            }
                        }
                        else -> {
                            // Будущий пакет (дырка) — дропаем, клиент повторит.
                            data = ByteArray(0)
                        }
                    }
                    if (data.isNotEmpty()) {
                        if (socketConnected && socketOut != null) {
                            try {
                                socketOut!!.write(data)
                                socketOut!!.flush()
                            } catch (_: Exception) {
                                close()
                                return
                            }
                        } else if (!closed.get()) {
                            pending.addLast(data)
                        }
                    }
                    // Чистый ACK на принятые данные.
                    sendPureAck()
                }
                if (isFin) {
                    if (!clientFin) {
                        clientFin = true
                        clientNextSeq = (clientNextSeq + 1) and 0xFFFFFFFFL
                        sendPureAck()
                        runCatching { socketOut?.let { /* FIN на сокете — shutdown output */ } }
                        runCatching { socket?.shutdownOutput() }
                        if (serverFin) close()
                    }
                }
                if (isAck && serverFin) {
                    // Клиент подтвердил наш FIN.
                    val finSeq = (serverNextSeq - 1) and 0xFFFFFFFFL
                    if (ack == ((finSeq + 1) and 0xFFFFFFFFL)) {
                        close()
                    }
                }
            }
        }

        private fun startReader(s: Socket) {
            readerThread = Thread({
                try {
                    val input: InputStream = s.getInputStream()
                    val buf = ByteArray(1240)
                    while (!closed.get()) {
                        val n = input.read(buf)
                        if (n < 0) break
                        if (n == 0) continue
                        val chunk = buf.copyOf(n)
                        synchronized(this) {
                            if (closed.get()) break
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
                        }
                    }
                } catch (_: Exception) {
                    // обрыв — ниже шлём FIN/RST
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

        fun sendPureAck() {
            // Вызывать только под synchronized(this).
            if (closed.get()) return
            val pkt = buildIpv4TcpPacket(
                srcIp = dstIp, dstIp = srcIp,
                srcPort = dstPort, dstPort = srcPort,
                seq = serverNextSeq, ack = clientNextSeq,
                flags = 0x10, window = 65535,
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
        val key = "$srcPort|$dstIpStr|$dstPort"
        var flow = udpFlows[key]
        if (flow == null || flow.closed.get()) {
            flow = UdpFlow(key, srcIp, dstIp, dstIpStr, srcPort, dstPort, this)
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
        val dstPort: Int,
        val forwarder: DirectRuForwarder
    ) {
        val closed = AtomicBoolean(false)
        var socket: DatagramSocket? = null
        var lastActivityMs = System.currentTimeMillis()
        var readerThread: Thread? = null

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
                readerThread = Thread({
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
                        } catch (e: java.net.SocketTimeoutException) {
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
                log("[прямой RU] UDP $dstIpStr:$dstPort не создался: ${e.message}")
                close()
            }
        }

        fun forward(payload: ByteArray) {
            if (closed.get()) return
            lastActivityMs = System.currentTimeMillis()
            try {
                val s = socket ?: return
                s.send(DatagramPacket(payload, payload.size, InetAddress.getByName(dstIpStr), dstPort))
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

    // ------------------------------------------------------------------ bypass

    private fun addBypass(ip: String) {
        if (skipBypass || netConfig == null || physicalGateway == null) return
        val ref = bypassRefs.computeIfAbsent(ip) { AtomicInteger(0) }
        if (ref.incrementAndGet() == 1) {
            runCatching { netConfig.addBypassHostRoutes(listOf(ip), physicalGateway) }
        }
    }

    private fun removeBypass(ip: String) {
        if (skipBypass || netConfig == null || physicalGateway == null) return
        val ref = bypassRefs[ip] ?: return
        if (ref.decrementAndGet() <= 0) {
            bypassRefs.remove(ip, ref)
            runCatching { netConfig.removeBypassHostRoutes(listOf(ip), physicalGateway) }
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
    }
}
