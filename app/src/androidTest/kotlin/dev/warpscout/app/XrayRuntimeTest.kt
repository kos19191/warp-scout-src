package dev.warpscout.app

import androidx.test.ext.junit.runners.AndroidJUnit4
import java.net.InetSocketAddress
import java.net.Socket
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

/** Native lifecycle smoke tests; these do not establish a REALITY connection to a server. */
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
