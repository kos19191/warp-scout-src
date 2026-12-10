package dev.warpscout.core.tunnel

// MASQUE TCP выключен в beta4-10.44 и закомментирован целиком: CONNECT-IP data plane поверх HTTP/2 (MASQUE).
// 
// Причина одна и та же во всех журналах: сеть не пропускает TLS-рукопожатие Cloudflare на
// адресах 162.159.198–199 (06.12: TCP встаёт за 78 мс и дальше тишина на всех восьми адресах;
// 07.12, Samsung: «резерв MASQUE отключён: сеть режет TLS до Cloudflare»). Пока код
// существовал, у него оставались пути вызова — и человек ждал 25 секунд впустую.
// 
// Файл оставлен, а не удалён: если Cloudflare вернёт рабочий CONNECT-IP на другом имени или
// адресе, код можно вернуть, а не писать заново. Путей в него в приложении больше нет.

// Ниже — прежний код, построчно закомментирован.
//
//import dev.warpscout.core.crypto.Crypto
//import java.io.InputStream
//import java.io.OutputStream
//import java.util.concurrent.atomic.AtomicBoolean
//import java.util.concurrent.atomic.AtomicLong
//
///** A CONNECT-IP transport carries IP packets, not WireGuard transport messages. */
//interface IpPacketChannel : AutoCloseable {
//    fun sendPacket(packet: ByteArray)
//    fun receivePacket(): ByteArray?
//    override fun close()
//}
//
///** Bridges Android's TUN descriptor directly to a MASQUE CONNECT-IP capsule stream. */
//class MasqueDataPlane(
//    private val channel: IpPacketChannel,
//    private val tunInput: InputStream,
//    private val tunOutput: OutputStream,
//    private val tunReady: ((Long) -> Boolean)? = null,
//    private val onTunnelUp: (() -> Unit)? = null,
//    private val onFatal: ((String) -> Unit)? = null,
//    /**
//     * Клиентский IPv4 адрес туннеля для активной DNS-пробы (1.1.1.1:53) сразу после CONNECT-IP 200.
//     * Без пробы канал ждал пассивно, пока какое-нибудь приложение случайно отправит пакет, из-за
//     * чего startAndAwait успевал убить MASQUE по таймауту. null — не слать пробу (для тестов).
//     */
//    private val probeIpv4: String? = null,
//    private val log: (String) -> Unit = {}
//) {
//    private val stopped = AtomicBoolean(false)
//    private val upSent = AtomicBoolean(false)
//    private val fatalSent = AtomicBoolean(false)
//    private val up = AtomicLong(0)
//    private val down = AtomicLong(0)
//    @Volatile private var probePort: Int = 0
//    @Volatile private var probeTxId: Int = 0
//
//    val bytesUp: Long get() = up.get()
//    val bytesDown: Long get() = down.get()
//    val tunnelUp: Boolean get() = upSent.get()
//
//    /** Fail closed if the authenticated CONNECT-IP stream never carries a real return packet. */
//    fun fail(reason: String) = fatal(reason)
//
//    fun run(): Boolean {
//        log("MASQUE H2: CONNECT-IP accepted; forwarding IP packets (no WireGuard handshake/rekey)")
//        val tx = Thread({ sendLoop() }, "warpscout-masque-tx").apply { isDaemon = true }
//        val rx = Thread({ receiveLoop() }, "warpscout-masque-rx").apply { isDaemon = true }
//        val probeSrc = DataProbe.ipv4Of(probeIpv4)
//        val probe = if (probeSrc != null) {
//            Thread({ probeLoop(probeSrc) }, "warpscout-masque-probe").apply { isDaemon = true }
//        } else null
//        tx.start()
//        rx.start()
//        probe?.start()
//        try {
//            rx.join()
//        } catch (_: InterruptedException) {
//            Thread.currentThread().interrupt()
//        } finally {
//            stop()
//            tx.interrupt()
//            rx.interrupt()
//            probe?.interrupt()
//        }
//        return !fatalSent.get()
//    }
//
//    private fun probeLoop(src: ByteArray) {
//        val port = DataProbe.randomPort(Crypto.random)
//        val txId = Crypto.random.nextInt(0x10000)
//        probePort = port
//        probeTxId = txId
//        val delaysMs = longArrayOf(0L, 1_500L, 2_000L)
//        for ((attempt, delay) in delaysMs.withIndex()) {
//            if (delay > 0L) {
//                try { Thread.sleep(delay) } catch (_: InterruptedException) { return }
//            }
//            if (stopped.get() || upSent.get()) return
//            val query = DataProbe.dnsQuery(src, port, txId)
//            try {
//                channel.sendPacket(query)
//                up.addAndGet(query.size.toLong())
//                if (attempt == 0) log("MASQUE H2: sent in-tunnel DNS probe to 1.1.1.1:53")
//            } catch (e: Exception) {
//                if (!stopped.get()) log("MASQUE H2: probe send failed: ${e.javaClass.simpleName}: ${e.message}")
//                return
//            }
//        }
//    }
//
//    private fun sendLoop() {
//        val packet = ByteArray(65535)
//        try {
//            while (!stopped.get()) {
//                if (tunReady != null && !tunReady.invoke(1000)) continue
//                val n = tunInput.read(packet)
//                if (n < 0) break
//                if (n == 0) continue
//                val ip = packet.copyOf(n)
//                if (!validIpPacket(ip)) continue
//                channel.sendPacket(ip)
//                up.addAndGet(n.toLong())
//                markUpIfBidirectional()
//            }
//        } catch (e: Exception) {
//            if (!stopped.get()) fatal("TUN → MASQUE failed: ${e.javaClass.simpleName}: ${e.message}")
//        }
//    }
//
//    private fun receiveLoop() {
//        try {
//            while (!stopped.get()) {
//                val packet = channel.receivePacket() ?: break
//                if (!validIpPacket(packet)) {
//                    log("MASQUE: dropped malformed IP packet (${packet.size} bytes)")
//                    continue
//                }
//                val pPort = probePort
//                if (pPort != 0 && DataProbe.isReply(packet, pPort, probeTxId)) {
//                    down.addAndGet(packet.size.toLong())
//                    markUpIfBidirectional()
//                    continue
//                }
//                // TUN принимает один IP-пакет на write; объединение пакетов сломает границы пакетов.
//                // Рабочий Android-путь — FileOutputStream без буфера, поэтому записываем пакет сразу.
//                tunOutput.write(packet)
//                down.addAndGet(packet.size.toLong())
//                markUpIfBidirectional()
//            }
//        } catch (e: Exception) {
//            if (!stopped.get()) fatal("MASQUE → TUN failed: ${e.javaClass.simpleName}: ${e.message}")
//        } finally {
//            if (!stopped.get() && !fatalSent.get()) fatal("MASQUE CONNECT-IP stream closed")
//        }
//    }
//
//    private fun markUpIfBidirectional() {
//        if (up.get() > 0 && down.get() > 0 && upSent.compareAndSet(false, true)) {
//            log("MASQUE: bidirectional IP traffic confirmed (${up.get()} up, ${down.get()} down)")
//            onTunnelUp?.invoke()
//        }
//    }
//
//    private fun fatal(reason: String) {
//        if (fatalSent.compareAndSet(false, true)) {
//            log(reason)
//            onFatal?.invoke(reason)
//            stop()
//        }
//    }
//
//    fun stop() {
//        if (!stopped.compareAndSet(false, true)) return
//        runCatching { channel.close() }
//    }
//
//    private fun validIpPacket(packet: ByteArray): Boolean {
//        if (packet.isEmpty()) return false
//        return when ((packet[0].toInt() ushr 4) and 0x0f) {
//            4 -> {
//                if (packet.size < 20) false else {
//                    val headerLen = (packet[0].toInt() and 0x0f) * 4
//                    val total = ((packet[2].toInt() and 0xff) shl 8) or (packet[3].toInt() and 0xff)
//                    headerLen >= 20 && total >= headerLen && total <= packet.size
//                }
//            }
//            6 -> {
//                if (packet.size < 40) false else {
//                    val payload = ((packet[4].toInt() and 0xff) shl 8) or (packet[5].toInt() and 0xff)
//                    40 + payload <= packet.size
//                }
//            }
//            else -> false
//        }
//    }
//}
//