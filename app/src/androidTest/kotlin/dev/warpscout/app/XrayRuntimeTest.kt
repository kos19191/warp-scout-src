package dev.warpscout.app

import androidx.test.ext.junit.runners.AndroidJUnit4
import java.net.InetSocketAddress
import java.net.Socket
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

/** Native lifecycle and REALITY echo tests, using a disposable server started by CI. */
@RunWith(AndroidJUnit4::class)
class XrayRuntimeTest {
    // Public test vector only; the server is deliberately unreachable.
    private val link = "vless://01234567-89ab-cdef-0123-456789abcdef@example.com:443" +
        "?encryption=none&security=reality&sni=example.com&fp=chrome" +
        "&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=abcd&flow=xtls-rprx-vision"

    @Test fun conversionRejectsMultipleLinksAndInvalidKeys() {
        assertTrue(XrayLinks.isRealityLink(link))
        assertFalse(XrayLinks.isRealityLink("$link\n$link"))
        assertEquals("vless", XrayLinks.outbound(link).getString("protocol"))
        assertTrue(runCatching { XrayLinks.outbound(link.replace("pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "pbk=invalid")) }.isFailure)
    }

    /** A CI-only server on the emulator host exercises an actual REALITY handshake and echo. */
    @Test fun realityCarriesTrafficToControlledServer() {
        val testLink = "vless://01234567-89ab-cdef-0123-456789abcdef@10.0.2.2:18444" +
            "?encryption=none&security=reality&sni=example.com&fp=chrome" +
            "&pbk=qYS_2KE-GDN_3I5P3rPgyP-A0RzGdo0ngoEBEJbgv14&sid=abcd&flow=xtls-rprx-vision"
        val protected = java.util.concurrent.atomic.AtomicInteger()
        val session = XrayRuntime.start(mapOf("real" to testLink)) { protected.incrementAndGet(); true }
        try {
            val endpoint = session.endpoints.getValue("real")
            val socket = dev.warpscout.core.proxy.LocalSocks.connect(endpoint.port, endpoint.username,
                endpoint.password, byteArrayOf(127, 0, 0, 1), 18181, 10000)
            socket.use {
                // Xray probes its TLS camouflage target on startup; allow its initial detection.
                it.soTimeout = 45000
                val message = "REALITY through Xray".toByteArray(Charsets.UTF_8)
                it.getOutputStream().write(message)
                it.getOutputStream().flush()
                val received = ByteArray(message.size)
                java.io.DataInputStream(it.getInputStream()).readFully(received)
                assertArrayEquals(message, received)
                assertTrue("Xray must ask to protect its outbound socket", protected.get() > 0)
            }
        } finally {
            assertTrue(XrayRuntime.stop(session))
        }
    }

    @Test fun startsAnAuthenticatedListenerAndStopsIt() {
        val first = XrayRuntime.start(mapOf("a" to link, "b" to link)) { true }
        try {
            assertEquals(2, first.endpoints.size)
            val a = first.endpoints.getValue("a")
            val b = first.endpoints.getValue("b")
            assertNotEquals(a.port, b.port)
            assertNotEquals(a.password, b.password)
            Socket().use { sock ->
                sock.connect(InetSocketAddress("127.0.0.1", a.port), 3000)
                sock.soTimeout = 3000
                sock.getOutputStream().write(byteArrayOf(5, 1, 0)) // no authentication is forbidden
                sock.getOutputStream().flush()
                assertEquals(5, sock.getInputStream().read())
                assertEquals(255, sock.getInputStream().read())
            }
            assertTrue(runCatching { XrayRuntime.start(mapOf("other" to link)) { true } }.isFailure)
        } finally {
            assertTrue(XrayRuntime.stop(first))
        }
        val second = XrayRuntime.start(mapOf("a" to link)) { true }
        try {
            assertFalse(XrayRuntime.stop(first)) // stale teardown cannot stop the new core
        } finally {
            assertTrue(XrayRuntime.stop(second))
        }
    }
}
