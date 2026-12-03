package dev.warpscout.desktop.tunnel

import dev.warpscout.desktop.storage.DesktopSettings
import dev.warpscout.desktop.storage.RouteMode
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.math.BigInteger
import java.net.Inet6Address
import java.net.InetAddress

class RuBypassRoutesTest {

    @Test
    fun `default route mode is RF bypass preset`() {
        val defaults = DesktopSettings()
        assertEquals(RouteMode.PRESET, defaults.routeMode)
    }

    @Test
    fun `full RIPE RU list covers major services regional ISPs and LAN`() {
        // С 1.10.55 (вариант C): полный RIPE-список 8690 IPv4 + 2164 IPv6 для проверки
        // ВНУТРИ приложения (форвардер), а не для 21 000 маршрутов в ОС.
        assertTrue(RuBypassRoutes.russianIpv4Cidrs.size in 8000..9000, "Full RIPE RU IPv4 list expected, got ${RuBypassRoutes.russianIpv4Cidrs.size}")
        assertTrue(RuBypassRoutes.russianIpv6Cidrs.size in 2000..2300, "Full RIPE RU IPv6 list expected, got ${RuBypassRoutes.russianIpv6Cidrs.size}")

        val russianAndLan = listOf(
            "5.255.255.77",   // Yandex
            "77.88.55.242",   // Yandex
            "87.240.132.78",  // VK
            "94.100.180.200", // Mail.ru
            "194.54.14.131",  // Sberbank
            "91.194.226.10",  // T-Bank
            "213.59.254.8",   // Gosuslugi
            "185.71.67.1",    // Ozon
            "185.165.123.1",  // Wildberries
            "185.89.12.132",  // Avito
            "217.12.97.1",    // Alfa-Bank
            "195.208.131.1",  // VTB
            // Региональные ISP из полного RIPE-списка (раньше с урезанным списком 109 шли через VPN):
            "212.193.32.1",   // 212.193.32.0/19
            "80.251.48.1",    // 80.251.48.0/20
            "91.226.171.1",   // 91.226.171.0/24
            "178.166.128.1",  // 178.166.128.0/17
            "188.92.240.1",   // 188.92.240.0/21
            "195.62.70.1",    // 195.62.70.0/23
            "213.110.228.1",  // 213.110.228.0/23
            "45.133.148.1",   // 45.133.148.0/22
            "83.167.1.1",
            "2.56.24.1",
            "192.168.1.1",    // LAN router
            "10.0.0.1",       // LAN
            "127.0.0.1"       // Loopback
        )
        for (ip in russianAndLan) {
            assertTrue(RuBypassRoutes.isRussianOrLanIpv4(ip), "$ip should be marked RU/LAN direct")
        }

        val foreign = listOf(
            "1.1.1.1",         // Cloudflare DNS
            "8.8.8.8",         // Google DNS
            "142.250.185.78",  // Google / YouTube
            "162.159.135.232", // Discord
            "149.154.167.99",  // Telegram
            "104.18.32.47"     // OpenAI / ChatGPT
        )
        for (ip in foreign) {
            assertFalse(RuBypassRoutes.isRussianOrLanIpv4(ip), "$ip should NOT be marked RU/LAN")
        }
    }

    @Test
    fun `ipv6 checker marks russian IPv6 direct and foreign via tunnel`() {
        fun bytes(ip: String): ByteArray = (InetAddress.getByName(ip) as Inet6Address).address
        // Яндекс и VK IPv6 — напрямую
        assertTrue(RuBypassRoutes.isRussianIpv6(bytes("2a02:6b8::1")), "Yandex IPv6 must be direct")
        assertTrue(RuBypassRoutes.isRussianIpv6(bytes("2a00:1148::1")), "VK/Mail IPv6 must be direct")
        // Локальные IPv6 — напрямую
        assertTrue(RuBypassRoutes.isRussianIpv6(bytes("::1")), "Loopback must be direct")
        assertTrue(RuBypassRoutes.isRussianIpv6(bytes("fe80::1")), "Link-local must be direct")
        // Cloudflare DNS и Google IPv6 — в туннель
        assertFalse(RuBypassRoutes.isRussianIpv6(bytes("2606:4700:4700::1111")), "Cloudflare IPv6 must go through tunnel")
        assertFalse(RuBypassRoutes.isRussianIpv6(bytes("2001:4860:4860::8888")), "Google IPv6 must go through tunnel")
    }

    @Test
    fun `isDirectDst dispatches by address family`() {
        val v4Ru = InetAddress.getByName("77.88.55.242").address
        val v4Foreign = InetAddress.getByName("1.1.1.1").address
        val v6Ru = (InetAddress.getByName("2a02:6b8::1") as Inet6Address).address
        val v6Foreign = (InetAddress.getByName("2606:4700:4700::1111") as Inet6Address).address
        assertTrue(RuBypassRoutes.isDirectDst(v4Ru))
        assertFalse(RuBypassRoutes.isDirectDst(v4Foreign))
        assertTrue(RuBypassRoutes.isDirectDst(v6Ru))
        assertFalse(RuBypassRoutes.isDirectDst(v6Foreign))
    }
}
