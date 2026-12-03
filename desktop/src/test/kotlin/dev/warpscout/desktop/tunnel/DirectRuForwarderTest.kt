package dev.warpscout.desktop.tunnel

import dev.warpscout.core.tunnel.ExitRouter
import dev.warpscout.core.tunnel.PacketQueueIn
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.ServerSocket
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

class DirectRuForwarderTest {

    private class QueueOutputStream : OutputStream() {
        val packets = LinkedBlockingQueue<ByteArray>()
        override fun write(b: Int) {
            packets.offer(byteArrayOf(b.toByte()))
        }
        override fun write(b: ByteArray, off: Int, len: Int) {
            packets.offer(b.copyOfRange(off, off + len))
        }
        fun poll(timeoutMs: Long = 5000): ByteArray? = packets.poll(timeoutMs, TimeUnit.MILLISECONDS)
    }

    private fun ipBytes(ip: String): ByteArray = InetAddress.getByName(ip).address

    private fun buildClientTcp(
        srcIp: String, dstIp: String, srcPort: Int, dstPort: Int,
        seq: Long, ack: Long, flags: Int, payload: ByteArray = ByteArray(0)
    ): ByteArray = DirectRuForwarder.buildIpv4TcpPacket(
        srcIp = ipBytes(srcIp), dstIp = ipBytes(dstIp),
        srcPort = srcPort, dstPort = dstPort,
        seq = seq, ack = ack, flags = flags, window = 65535,
        payload = payload, identification = 1
    )

    @Test
    fun `built TCP and UDP packets have valid checksums`() {
        val tcp = DirectRuForwarder.buildIpv4TcpPacket(
            srcIp = ipBytes("77.88.55.242"), dstIp = ipBytes("172.16.0.2"),
            srcPort = 443, dstPort = 12345, seq = 1000, ack = 2000,
            flags = 0x18, window = 65535, payload = "hello".toByteArray(), identification = 42
        )
        assertTrue(DirectRuForwarder.verifyIpv4Checksum(tcp), "IPv4 checksum must be valid")
        assertTrue(DirectRuForwarder.verifyTcpChecksum(tcp), "TCP checksum must be valid")
        assertEquals(20 + 20 + 5, tcp.size)

        val udp = DirectRuForwarder.buildIpv4UdpPacket(
            srcIp = ipBytes("77.88.55.242"), dstIp = ipBytes("172.16.0.2"),
            srcPort = 53, dstPort = 12345, payload = byteArrayOf(1, 2, 3), identification = 7
        )
        assertTrue(DirectRuForwarder.verifyIpv4Checksum(udp), "UDP IPv4 checksum must be valid")
        assertEquals(20 + 8 + 3, udp.size)
    }

    @Test
    fun `TCP flow proxies data both ways via loopback server`() {
        val server = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
        val serverPort = server.localPort
        val serverReceived = LinkedBlockingQueue<ByteArray>()
        val serverThread = Thread({
            try {
                val client = server.accept()
                client.tcpNoDelay = true
                val input = client.getInputStream()
                val output = client.getOutputStream()
                // Сразу отвечаем «hello» — форвардер должен завернуть это в PSH клиенту.
                output.write("hello".toByteArray())
                output.flush()
                // Затем читаем «world» от клиента.
                val buf = ByteArray(1024)
                val n = input.read(buf)
                if (n > 0) serverReceived.offer(buf.copyOf(n))
                // Ждём FIN от клиента (EOF), затем закрываемся.
                while (input.read(buf) >= 0) { /* drain */ }
                client.close()
            } catch (_: Exception) {
            }
        }, "test-server").apply { isDaemon = true; start() }

        val tunOut = QueueOutputStream()
        val forwarder = DirectRuForwarder(
            tunOutput = tunOut,
            physicalGateway = null,
            netConfig = null,
            log = {},
            skipBypass = true
        )
        try {
            val tunIp = "172.16.0.2"
            val dstIp = "127.0.0.1"
            val clientPort = 12345
            // SYN от клиента.
            forwarder.handlePacket(buildClientTcp(tunIp, dstIp, clientPort, serverPort, seq = 1000, ack = 0, flags = 0x02))
            val synAck = tunOut.poll() ?: error("SYN-ACK не пришёл")
            assertTrue(DirectRuForwarder.verifyIpv4Checksum(synAck))
            assertTrue(DirectRuForwarder.verifyTcpChecksum(synAck))
            val synAckFlags = synAck[33].toInt() and 0xFF
            assertEquals(0x12, synAckFlags, "Ожидался SYN-ACK (0x12), был $synAckFlags")
            val serverIsn = DirectRuForwarder.u32(synAck, 24)

            // ACK handshake от клиента.
            forwarder.handlePacket(buildClientTcp(tunIp, dstIp, clientPort, serverPort, seq = 1001, ack = (serverIsn + 1) and 0xFFFFFFFFL, flags = 0x10))

            // Сервер пишет «hello» — форвардер должен завернуть в PSH к клиенту.
            val dataPkt = tunOut.poll(8000) ?: error("PSH с данными сервера не пришёл")
            assertTrue(DirectRuForwarder.verifyTcpChecksum(dataPkt))
            val dataFlags = dataPkt[33].toInt() and 0xFF
            assertEquals(0x18, dataFlags, "Ожидался PSH+ACK (0x18), был $dataFlags")
            val dataPayload = dataPkt.copyOfRange(40, dataPkt.size)
            assertEquals("hello", String(dataPayload))

            // Клиент шлёт «world» — сервер должен получить.
            val clientSeqAfterData = 1001L
            forwarder.handlePacket(
                buildClientTcp(
                    tunIp, dstIp, clientPort, serverPort,
                    seq = clientSeqAfterData, ack = (serverIsn + 1 + 5) and 0xFFFFFFFFL,
                    flags = 0x18, payload = "world".toByteArray()
                )
            )
            val got = serverReceived.poll(5000, TimeUnit.MILLISECONDS) ?: error("Сервер не получил данные клиента")
            assertEquals("world", String(got))

            // Клиентский ACK на данные сервера (чистый ACK от форвардера тоже может прийти — пропускаем).
            // FIN от клиента.
            forwarder.handlePacket(
                buildClientTcp(
                    tunIp, dstIp, clientPort, serverPort,
                    seq = (clientSeqAfterData + 5) and 0xFFFFFFFFL,
                    ack = (serverIsn + 1 + 5) and 0xFFFFFFFFL,
                    flags = 0x11
                )
            )
            // Серверный поток должен завершиться (EOF), форвардер шлёт FIN клиенту.
            var sawFin = false
            repeat(10) {
                val p = tunOut.poll(1000) ?: return@repeat
                if ((p[33].toInt() and 0xFF) == 0x11) sawFin = true
            }
            assertTrue(sawFin, "Ожидался FIN от форвардера после закрытия сервера")
        } finally {
            forwarder.stop()
            runCatching { server.close() }
            runCatching { serverThread.join(1000) }
        }
    }

    @Test
    fun `UDP flow proxies datagrams via loopback`() {
        val server = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        val serverPort = server.localPort
        val serverThread = Thread({
            try {
                val buf = ByteArray(2048)
                val dp = DatagramPacket(buf, buf.size)
                server.receive(dp)
                val reply = "pong".toByteArray()
                server.send(DatagramPacket(reply, reply.size, dp.address, dp.port))
            } catch (_: Exception) {
            }
        }, "test-udp-server").apply { isDaemon = true; start() }

        val tunOut = QueueOutputStream()
        val forwarder = DirectRuForwarder(
            tunOutput = tunOut,
            physicalGateway = null,
            netConfig = null,
            log = {},
            skipBypass = true
        )
        try {
            val tunIp = "172.16.0.2"
            val dstIp = "127.0.0.1"
            val clientPort = 54321
            val udpPkt = DirectRuForwarder.buildIpv4UdpPacket(
                srcIp = ipBytes(tunIp), dstIp = ipBytes(dstIp),
                srcPort = clientPort, dstPort = serverPort,
                payload = "ping".toByteArray(), identification = 1
            )
            forwarder.handlePacket(udpPkt)
            val replyPkt = tunOut.poll(8000) ?: error("UDP-ответ не пришёл в Wintun")
            assertTrue(DirectRuForwarder.verifyIpv4Checksum(replyPkt))
            val replyPayload = replyPkt.copyOfRange(28, replyPkt.size)
            assertEquals("pong", String(replyPayload))
            assertEquals(serverPort, DirectRuForwarder.u16(replyPkt, 20))
            assertEquals(clientPort, DirectRuForwarder.u16(replyPkt, 22))
        } finally {
            forwarder.stop()
            runCatching { server.close() }
            runCatching { serverThread.join(1000) }
        }
    }

    @Test
    fun `preset dispatcher sends RU direct foreign to WARP and second-exit to lane1`() {
        val directPackets = LinkedBlockingQueue<ByteArray>()
        val lane0 = PacketQueueIn("warp")
        val lane1 = PacketQueueIn("second-exit")
        val routerRef = AtomicReference(ExitRouter.of(listOf("104.18.32.0/24")))
        val tunQueue = LinkedBlockingQueue<ByteArray>()
        val tunInput = object : InputStream() {
            override fun read(): Int = -1
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                val pkt = tunQueue.poll(100, TimeUnit.MILLISECONDS) ?: return 0
                val n = minOf(pkt.size, len)
                pkt.copyInto(b, off, 0, n)
                return n
            }
        }
        val dispatcher = PresetTunDispatcher(
            tun = tunInput,
            routerRef = routerRef,
            lanes = listOf(lane0, lane1),
            directHandler = { pkt -> directPackets.offer(pkt); true },
            isDirectDst = { dst -> dst.size == 4 && RuBypassRoutes.isRussianOrLanIpv4(dst) },
            log = {}
        )
        val t = Thread(dispatcher, "test-dispatch").apply { isDaemon = true; start() }
        try {
            fun clientPkt(dstIp: String): ByteArray = buildClientTcp(
                "172.16.0.2", dstIp, 1111, 80, seq = 1, ack = 0, flags = 0x02
            )
            tunQueue.offer(clientPkt("77.88.55.242")) // RU → direct
            tunQueue.offer(clientPkt("1.1.1.1")) // foreign → WARP lane0
            tunQueue.offer(clientPkt("104.18.32.47")) // second-exit → lane1
            Thread.sleep(800)
            assertEquals(1, directPackets.size, "RU-пакет должен уйти напрямую")
            // lane0/lane1 — очереди PacketQueueIn: читаем по одному пакету из каждой.
            val buf = ByteArray(65535)
            val n0 = lane0.read(buf, 0, buf.size)
            assertTrue(n0 > 0, "Foreign-пакет должен быть в lane0 (WARP)")
            val n1 = lane1.read(buf, 0, buf.size)
            assertTrue(n1 > 0, "Second-exit пакет должен быть в lane1")
            assertEquals(1L, dispatcher.sentDirect)
            assertEquals(1L, dispatcher.sentPrimary)
            assertEquals(1L, dispatcher.sentSecondary)
        } finally {
            dispatcher.stop()
            runCatching { t.join(1000) }
        }
    }

    @Test
    fun `forwarder ignores non-IPv4 and short packets`() {
        val out = ByteArrayOutputStream()
        val f = DirectRuForwarder(tunOutput = out, physicalGateway = null, netConfig = null, skipBypass = true)
        try {
            assertFalse(f.handlePacket(ByteArray(0)))
            assertFalse(f.handlePacket(byteArrayOf(0x60, 0x00))) // IPv6 version nibble
            assertFalse(f.handlePacket(ByteArray(10) { 0x45 })) // слишком короткий для TCP
            assertEquals(0, f.activeTcpFlows)
            assertEquals(0, f.activeUdpFlows)
        } finally {
            f.stop()
        }
    }

    @Test
    fun `ICMP is taken and dropped without touching tunnel`() {
        val out = ByteArrayOutputStream()
        val f = DirectRuForwarder(tunOutput = out, physicalGateway = null, netConfig = null, skipBypass = true)
        try {
            val icmp = ByteArray(28)
            icmp[0] = 0x45
            icmp[9] = 1 // ICMP
            assertTrue(f.handlePacket(icmp), "ICMP должен считаться обработанным форвардером (дроп)")
            assertEquals(0, out.size())
        } finally {
            f.stop()
        }
    }
}
