package dev.warpscout.desktop.storage

import dev.warpscout.core.junk.JunkLibrary
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * Правила быстрого старта 1.10.78 (перенесены из Android-беты 1.10.52.9).
 *
 * Проверяем именно то, из-за чего раньше подбор начинал с мусора: кеш брался без срока и без
 * привязки к сети. Здесь же — что «не подошёл» объясняется в журнале, а не молчит.
 */
class TuneCacheTest {

    private val now = 1_700_000_000_000L
    private val hour = 60L * 60L * 1000L

    private fun settings(
        endpoint: String = "162.159.192.1:2408",
        junk: String = "tls-fixed",
        atMs: Long = now - hour,
        network: String = "wifi:home|192.168.1.1"
    ) = DesktopSettings(
        lastTuneEndpoint = endpoint,
        lastTuneJunk = junk,
        lastTuneAtMs = atMs,
        lastTuneNetwork = network
    )

    @Test
    fun `fresh cache on the same network starts from the saved point`() {
        val cached = TuneCache.cachedStart(settings(), "wifi:home|192.168.1.1", nowMs = now)
        assertNotNull(cached)
        assertEquals("162.159.192.1:2408", cached!!.endpoint.render())
        assertEquals("tls-fixed", cached.junkName)
    }

    @Test
    fun `cache older than a day is not used`() {
        val old = settings(atMs = now - TuneCache.MAX_AGE_MS - hour)
        assertNull(TuneCache.cachedStart(old, "wifi:home|192.168.1.1", nowMs = now))
        assertTrue(TuneCache.skipReason(old, "wifi:home|192.168.1.1", nowMs = now).contains("больше суток"))
    }

    @Test
    fun `another network invalidates the cache`() {
        // Точка найдена на домашнем Wi-Fi, а приложение открыли в мобильной сети.
        assertNull(TuneCache.cachedStart(settings(), "gw:10.0.0.1|10.0.0.0", nowMs = now))
        assertTrue(TuneCache.skipReason(settings(), "gw:10.0.0.1|10.0.0.0", nowMs = now).contains("другой сети"))
    }

    @Test
    fun `settings from older versions without network label do not reuse the cache`() {
        // До 1.10.78 метки сети не было: данных, к какой сети относилась точка, не существует.
        assertNull(TuneCache.cachedStart(settings(network = ""), "wifi:home|192.168.1.1", nowMs = now))
    }

    @Test
    fun `unknown network is never guessed`() {
        assertNull(TuneCache.cachedStart(settings(), null, nowMs = now))
        assertTrue(TuneCache.skipReason(settings(), null, nowMs = now).contains("сеть определить"))
    }

    @Test
    fun `cache pointing at a junk profile that no longer exists is ignored`() {
        val profiles = listOf(JunkLibrary.none())
        assertNull(
            TuneCache.cachedStart(settings(junk = "quic:ivi.ru"), "wifi:home|192.168.1.1", profiles, nowMs = now)
        )
        // Пустой список профилей — повода отбрасывать кеш нет: он не про них.
        assertNotNull(TuneCache.cachedStart(settings(junk = "quic:ivi.ru"), "wifi:home|192.168.1.1", emptyList(), nowMs = now))
    }

    @Test
    fun `empty cache says nothing to the journal`() {
        val fresh = DesktopSettings()
        assertNull(TuneCache.cachedStart(fresh, "wifi:home|192.168.1.1", nowMs = now))
        assertEquals("", TuneCache.skipReason(fresh, "wifi:home|192.168.1.1", nowMs = now))
    }

    @Test
    fun `host without port parses like the core does`() {
        assertEquals("162.159.192.1:2408", TuneCache.parseEndpoint("162.159.192.1").render())
        assertEquals("162.159.192.1:943", TuneCache.parseEndpoint(" 162.159.192.1:943 ").render())
    }

    @Test
    fun `shortlist entries live a week`() {
        assertTrue(TuneCache.shortlistEntryAlive(now - 6 * 24 * hour, nowMs = now))
        assertTrue(!TuneCache.shortlistEntryAlive(now - 8 * 24 * hour, nowMs = now))
        // Записи без отметки времени (старые установки) не выкидываем: иначе список исчезнет молча.
        assertTrue(TuneCache.shortlistEntryAlive(0L, nowMs = now))
    }
}
