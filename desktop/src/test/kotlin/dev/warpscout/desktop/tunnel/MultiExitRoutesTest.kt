package dev.warpscout.desktop.tunnel

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * Несколько выходов одновременно (1.10.81).
 *
 * Проверяем ровно те свойства, из-за которых «разные списки — в разные страны» могут тихо
 * сломаться: номера выходов, петля на сервер выхода и приоритет при пересечении списков.
 */
class MultiExitRoutesTest {

    private val confA = "[Interface]\nPrivateKey = A\n[Peer]\nPublicKey = B\nEndpoint = 1.1.1.1:51820"
    private val confB = "[Interface]\nPrivateKey = C\n[Peer]\nPublicKey = D\nEndpoint = 2.2.2.2:51820"

    private fun slot(index: Int, conf: String, cidrs: String, name: String = "x") =
        ExitSlot(index = index, name = name, confText = conf, cidrsCsv = cidrs)

    @Test
    fun `two exits are routed independently`() {
        val plan = MultiExitRoutes.plan(
            listOf(
                slot(1, confA, "91.108.4.0/22, 149.154.160.0/20", "Telegram"),
                slot(2, confB, "104.18.32.0/24", "ChatGPT")
            )
        )
        assertEquals(listOf(1, 2), plan.routedExits)
        val router = plan.router()
        assertEquals(1, router.route(ip("149.154.167.51")))
        assertEquals(2, router.route(ip("104.18.32.47")))
        assertEquals(0, router.route(ip("8.8.8.8")))
    }

    @Test
    fun `longest prefix wins when lists overlap`() {
        val plan = MultiExitRoutes.plan(
            listOf(
                slot(1, confA, "142.250.0.0/15"),
                slot(2, confB, "142.250.80.0/20")
            )
        )
        val router = plan.router()
        // Точный (более длинный) префикс второго выхода сильнее широкого первого.
        assertEquals(2, router.route(ip("142.250.80.1")))
        assertEquals(1, router.route(ip("142.250.1.1")))
    }

    @Test
    fun `server address of an exit is cut out of its own table`() {
        val plan = MultiExitRoutes.plan(
            listOf(slot(1, confA, "0.0.0.0/0")),
            serverIps = mapOf(1 to listOf("1.1.1.1"))
        )
        val router = plan.router()
        assertEquals(0, router.route(ip("1.1.1.1")), "сервер выхода должен идти мимо него самого — иначе петля")
        assertEquals(1, router.route(ip("8.8.8.8")))
    }

    @Test
    fun `exit without config or addresses is skipped with a reason`() {
        val plan = MultiExitRoutes.plan(
            listOf(
                slot(1, "", "1.2.3.0/24", "без конфига"),
                slot(2, confA, "  ", "без адресов"),
                slot(3, confB, "5.6.7.0/24", "нормальный")
            )
        )
        assertEquals(listOf(3), plan.routedExits)
        assertEquals(2, plan.skipped.size)
        assertTrue(plan.skipped.any { it.index == 1 && it.reason.contains("конфиг") })
        assertTrue(plan.skipped.any { it.index == 2 && it.reason.contains("адрес") })
    }

    @Test
    fun `same server cannot back two exits`() {
        val plan = MultiExitRoutes.plan(
            listOf(slot(1, confA, "10.10.0.0/16"), slot(2, confA, "10.20.0.0/16"))
        )
        assertEquals(listOf(1), plan.routedExits)
        assertTrue(plan.skipped.single().reason.contains("уже используется"))
    }

    @Test
    fun `ipv6 is dropped unless enabled`() {
        val plan = MultiExitRoutes.plan(listOf(slot(1, confA, "5.6.7.0/24, 2a00:1450::/32")))
        assertEquals(listOf("5.6.7.0/24"), plan.byExit[1])
        val withV6 = MultiExitRoutes.plan(listOf(slot(1, confA, "5.6.7.0/24, 2a00:1450::/32")), ipv6 = true)
        assertEquals(2, withV6.byExit[1]?.size)
    }

    @Test
    fun `next index is the first free one and does not shift neighbours`() {
        assertEquals(1, MultiExitRoutes.nextIndex(emptyList()))
        assertEquals(2, MultiExitRoutes.nextIndex(listOf(1)))
        // удалили второй, третий остался третьим — новый выход займёт освободившийся номер
        assertEquals(2, MultiExitRoutes.nextIndex(listOf(1, 3)))
        assertNull(MultiExitRoutes.nextIndex((1..MultiExitRoutes.MAX_EXITS).toList()))
    }

    @Test
    fun `duplicate numbers are rejected`() {
        val plan = MultiExitRoutes.plan(
            listOf(slot(1, confA, "10.0.0.0/8"), slot(1, confB, "11.0.0.0/8"))
        )
        assertEquals(1, plan.byExit.size)
        assertTrue(plan.skipped.single().reason.contains("занят"))
    }

    private fun ip(text: String) = java.net.InetAddress.getByName(text).address
}
