package dev.warpscout.desktop.ui

import dev.warpscout.desktop.storage.InterfaceLanguage
import kotlin.test.Test
import kotlin.test.assertEquals

class DesktopStringsTest {
    @Test
    fun `Russian remains the default language`() {
        assertEquals("Настройки", DesktopStrings.translate("Настройки", InterfaceLanguage.RU))
    }

    @Test
    fun `English translates navigation and app settings`() {
        assertEquals("Settings", DesktopStrings.translate("Настройки", InterfaceLanguage.EN))
        assertEquals("Check for updates", DesktopStrings.translate("Проверить обновления", InterfaceLanguage.EN))
        assertEquals("Interface language", DesktopStrings.translate("Язык интерфейса", InterfaceLanguage.EN))
    }

    @Test
    fun `unknown technical text is preserved instead of being corrupted`() {
        val text = "WireGuard endpoint: example.invalid"
        assertEquals(text, DesktopStrings.translate(text, InterfaceLanguage.EN))
    }
}
