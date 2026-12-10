package dev.warpscout.desktop.ui

import androidx.compose.ui.graphics.luminance
import dev.warpscout.core.tune.TuningPriority
import dev.warpscout.desktop.storage.*
import dev.warpscout.desktop.tunnel.ProtonVpnHelper
import dev.warpscout.desktop.tunnel.SecondExitCatalog
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Path

class DesignAndSettingsTest {

    @Test
    fun `all 4 designs with all tones resolve cleanly in dark and light modes`() {
        for (dark in listOf(true, false)) {
            for (style in DesignStyle.entries) {
                when (style) {
                    DesignStyle.SOFT -> SoftTone.entries.forEach { tone ->
                        val resolved = resolveDesignTheme(style, tone, GlassTone.CYBER, dark)
                        assertEquals(dark, resolved.semantic.isDark)
                        assertEquals(style, resolved.semantic.designStyle)
                        val lum = resolved.colorScheme.onSurface.luminance()
                        if (dark) assertTrue(lum > 0.5f, "$style/$tone dark onSurface must be light (lum=$lum)")
                        else assertTrue(lum < 0.25f, "$style/$tone light onSurface must be dark (lum=$lum)")
                    }
                    DesignStyle.GLASS -> GlassTone.entries.forEach { tone ->
                        val resolved = resolveDesignTheme(style, SoftTone.LAVENDER, tone, dark)
                        assertEquals(dark, resolved.semantic.isDark)
                        assertEquals(style, resolved.semantic.designStyle)
                        val lum = resolved.colorScheme.onSurface.luminance()
                        if (dark) assertTrue(lum > 0.5f, "$style/$tone dark onSurface must be light (lum=$lum)")
                        else assertTrue(lum < 0.25f, "$style/$tone light onSurface must be dark (lum=$lum)")
                    }
                    else -> {
                        val resolved = resolveDesignTheme(style, SoftTone.LAVENDER, GlassTone.CYBER, dark)
                        assertEquals(dark, resolved.semantic.isDark)
                        assertEquals(style, resolved.semantic.designStyle)
                        val lum = resolved.colorScheme.onSurface.luminance()
                        if (dark) assertTrue(lum > 0.5f, "$style dark onSurface must be light (lum=$lum)")
                        else assertTrue(lum < 0.25f, "$style light onSurface must be dark (lum=$lum)")
                    }
                }
            }
        }
    }

    @Test
    fun `DesktopStore persists design style, tones, uiScale, window size, tuningPriority and considerWhitelist`(@TempDir dir: Path) {
        val store = DesktopStore(DesktopPaths(dir.toFile()))
        val saved = DesktopSettings(
            designStyle = DesignStyle.GLASS,
            softTone = SoftTone.MINT,
            glassTone = GlassTone.AURORA,
            uiScale = 1.15f,
            windowWidthDp = 960,
            windowHeightDp = 820,
            tuningPriority = TuningPriority.ABROAD,
            considerWhitelist = true,
            protonCountry = "JP"
        )
        store.saveSettings(saved)
        val loaded = store.loadSettings()
        assertEquals(DesignStyle.GLASS, loaded.designStyle)
        assertEquals(SoftTone.MINT, loaded.softTone)
        assertEquals(GlassTone.AURORA, loaded.glassTone)
        assertEquals(1.15f, loaded.uiScale, 0.001f)
        // Проверяем расширенный ручной диапазон 70%–200% с точностью до 1%
        store.saveSettings(loaded.copy(uiScale = 1.73f))
        assertEquals(1.73f, store.loadSettings().uiScale, 0.001f)
        store.saveSettings(loaded.copy(uiScale = 0.72f))
        assertEquals(0.72f, store.loadSettings().uiScale, 0.001f)
        assertEquals(960, loaded.windowWidthDp)
        assertEquals(820, loaded.windowHeightDp)
        assertEquals(TuningPriority.ABROAD, loaded.tuningPriority)
        assertTrue(loaded.considerWhitelist)
        assertEquals("JP", loaded.protonCountry)
    }

    @Test
    fun `SecondExitCatalog includes TikTok and normalizeConfInput passes plain conf through`() {
        assertTrue(SecondExitCatalog.CATEGORIES.any { it.id == "tiktok" })
        val conf = """
            [Interface]
            PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
            Address = 10.2.0.2/32
            [Peer]
            PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
            Endpoint = 185.107.56.138:51820
        """.trimIndent()
        val (out, err) = ProtonVpnHelper.normalizeConfInput(conf)
        assertNull(err)
        assertEquals(conf, out)
    }
}
