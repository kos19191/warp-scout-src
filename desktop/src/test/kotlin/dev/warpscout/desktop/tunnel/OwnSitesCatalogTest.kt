package dev.warpscout.desktop.tunnel

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * «Свои сайты»: домен → адреса, набор для диспетчера и правка поля фишками.
 *
 * Повод: RuTracker открывался с телефона и не открывался с компьютера — в пресете «Обход РФ»
 * его российский адрес уходил в физическую карту, где провайдер его и режет. Пользователь
 * назначает выход сам, и это должно работать без сюрпризов.
 */
class OwnSitesCatalogTest {

    private fun ip(s: String): ByteArray = Ipv4Nat.ipv4Bytes(s)!!

    @Test
    fun `домены правятся фишками без дублей и с удалением по одной`() {
        var text = ""
        text = OwnSitesCatalog.addToken(text, "rutracker.org")
        text = OwnSitesCatalog.addToken(text, "RuTracker.org")
        text = OwnSitesCatalog.addToken(text, " 1.2.3.0/24 ")
        assertEquals(listOf("rutracker.org", "1.2.3.0/24"), OwnSitesCatalog.tokens(text))

        text = OwnSitesCatalog.withoutToken(text, "RUTRACKER.ORG")
        assertEquals(listOf("1.2.3.0/24"), OwnSitesCatalog.tokens(text))
    }

    @Test
    fun `домены разрешаются в адреса, IPv6 и пустые ответы отбрасываются`() {
        val resolved = mapOf(
            "rutracker.org" to listOf("195.82.146.214", "2a02:29b8::1"),
            "kinozal.tv" to listOf("185.17.0.10"),
            "nnmclub.to" to emptyList()
        )
        val res = OwnSitesCatalog.build(
            text = "mysite.example, 10.0.0.0/8",
            includeTrackers = true,
            resolve = { hosts -> hosts.associateWith { resolved[it] ?: emptyList() } }
        )
        assertTrue("195.82.146.214/32" in res.cidrs, "адрес RuTracker должен попасть в набор")
        assertTrue("185.17.0.10/32" in res.cidrs)
        assertTrue("10.0.0.0/8" in res.cidrs, "своя подсеть передаётся как есть")
        assertFalse(res.cidrs.any { ':' in it }, "IPv6 в диспетчер не отдаём — он разбирает только IPv4")
        assertTrue(res.unresolved > 0, "не найденные домены видны в итоге")
    }

    @Test
    fun `встроенный список трекеров можно выключить`() {
        val off = OwnSitesCatalog.build(text = "", includeTrackers = false) { emptyMap() }
        assertTrue(off.cidrs.isEmpty())

        val on = OwnSitesCatalog.build(text = "", includeTrackers = true) { hosts ->
            hosts.associateWith { listOf("1.1.1.1") }
        }
        assertTrue("rutracker.org" in OwnSitesCatalog.RU_BLOCKED_TRACKERS)
        assertTrue(on.cidrs.isNotEmpty())
    }

    @Test
    fun `набор адресов узнаёт свой адрес и не трогает чужие`() {
        val set = CidrMath.Ipv4Set(listOf("195.82.146.214/32", "10.0.0.0/8", "195.82.146.214/32"))
        assertEquals(2, set.size, "повторы склеиваются")
        assertTrue(set.contains(ip("195.82.146.214")))
        assertTrue(set.contains(ip("10.1.2.3")))
        assertFalse(set.contains(ip("77.88.55.77")), "обычный российский адрес остаётся напрямую")
        assertFalse(set.contains(ip("8.8.8.8")))
    }

    @Test
    fun `сохранённые адреса читаются обратно`() {
        val csv = "195.82.146.214/32, 10.0.0.0/8"
        assertEquals(listOf("195.82.146.214/32", "10.0.0.0/8"), OwnSitesCatalog.parseCidrs(csv))
        assertTrue(OwnSitesCatalog.parseCidrs("").isEmpty())
    }
}
