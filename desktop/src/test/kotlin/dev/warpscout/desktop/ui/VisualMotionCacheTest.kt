package dev.warpscout.desktop.ui

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotSame
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File

/**
 * Тесты кэша растров 1.10.77: именно этот слой убирает перерисовку статичных частей
 * интерфейса на каждый кадр. Проверяем, что растр перерисовывается только при смене
 * размера или ключа — иначе оптимизация превратилась бы в «рисуем заново каждый кадр».
 */
class VisualMotionCacheTest {

    @Test
    fun `same size and key reuse the cached image without redraw`() {
        val holder = BitmapCacheHolder()
        val first = holder.get(320, 200, "key-a")
        assertTrue(holder.fresh, "первый растр должен быть нарисован")
        val second = holder.get(320, 200, "key-a")
        assertSame(first, second, "тот же размер и ключ — тот же растр")
        assertFalse(holder.fresh, "перерисовки быть не должно")
    }

    @Test
    fun `theme change invalidates the cache without reallocating`() {
        val holder = BitmapCacheHolder()
        val first = holder.get(320, 200, "dark")
        val afterTheme = holder.get(320, 200, "light")
        assertSame(first, afterTheme, "смена только ключа переиспользует тот же буфер")
        assertTrue(holder.fresh, "после смены ключа растр надо перерисовать")
    }

    @Test
    fun `size change allocates a new image`() {
        val holder = BitmapCacheHolder()
        val first = holder.get(320, 200, "key")
        val resized = holder.get(400, 260, "key")
        assertNotSame(first, resized)
        assertEquals(400, holder.width)
        assertEquals(260, holder.height)
        assertTrue(holder.fresh)
    }

    @Test
    fun `release frees the raster`() {
        val holder = BitmapCacheHolder()
        holder.get(100, 100, "key")
        holder.release()
        assertEquals(0, holder.width)
        assertEquals(0, holder.height)
    }

    @Test
    fun `key errors are explained without technical noise`() {
        val good = java.util.Base64.getEncoder().encodeToString(ByteArray(32) { (it + 7).toByte() })
        assertTrue(
            dev.warpscout.core.keys.KeySource.explainManualKey("$good\n$good").contains("подходят"),
            "валидная пара ключей не должна давать ошибку"
        )
        // Инструмент проверки: короткий ввод не содержит ключа base64 вовсе.
        assertTrue(dev.warpscout.core.keys.KeySource.explainManualKey("abc").isNotEmpty())
        assertTrue(!dev.warpscout.core.keys.KeySource.isCanonicalCurve25519(good.dropLast(1)))
    }

    @Test
    fun `environment flag enables reduced motion`() {
        // Без переменной окружения режим выключен — дизайн по умолчанию не меняется.
        val settings = VisualMotionSettings.fromEnvironment()
        val raw = System.getenv("WILYSCOUT_REDUCE_ANIMATIONS")?.lowercase()
        val expected = raw == "1" || raw == "true" || raw == "yes"
        assertEquals(expected, settings.reduceAnimations)
    }

    @Test
    fun `reduce motion setting survives save and load`(@TempDir dir: File) {
        val paths = dev.warpscout.desktop.storage.DesktopPaths(dir)
        val store = dev.warpscout.desktop.storage.DesktopStore(paths)
        store.saveSettings(dev.warpscout.desktop.storage.DesktopSettings(reduceMotion = true))
        assertTrue(store.loadSettings().reduceMotion, "переключатель «Меньше движения» должен сохраняться")
        store.saveSettings(dev.warpscout.desktop.storage.DesktopSettings(reduceMotion = false))
        assertFalse(store.loadSettings().reduceMotion)
    }
}
