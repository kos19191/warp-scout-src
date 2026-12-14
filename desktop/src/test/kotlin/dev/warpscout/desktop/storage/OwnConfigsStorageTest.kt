package dev.warpscout.desktop.storage

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File

/**
 * «Свои конфиги» (1.10.80) в файле настроек.
 *
 * Главное, что проверяем: список переживает перезапуск вместе с пометкой активного профиля, а
 * испорченные записи не превращаются в «профиль без конфига» (иначе переключение на него сломало бы
 * Второй выход).
 */
class OwnConfigsStorageTest {

    private val confA = "[Interface]\nPrivateKey = AAA\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = BBB\nEndpoint = 1.2.3.4:51820\n"
    private val confB = "[Interface]\nPrivateKey = CCC\nAddress = 10.0.0.3/32\n\n[Peer]\nPublicKey = DDD\nEndpoint = 5.6.7.8:51820\n"

    @Test
    fun `own configs survive a save and load roundtrip`(@TempDir tmp: File) {
        val store = DesktopStore(DesktopPaths(File(tmp, "app")))
        val settings = DesktopSettings(
            secondExitEnabled = true,
            secondExitConf = confA,
            secondExitConfName = "Дом",
            ownConfigs = listOf(
                OwnConfig("id-1", "Дом", confA, addedAtMs = 1000L, lastUsedAtMs = 2000L),
                OwnConfig("id-2", "Работа", confB, addedAtMs = 1500L, lastUsedAtMs = 0L)
            )
        )
        store.saveSettings(settings)
        val loaded = store.loadSettings()
        assertEquals(settings.ownConfigs, loaded.ownConfigs)
        assertEquals("Дом", loaded.secondExitConfName)
        assertEquals(confA, loaded.secondExitConf)
    }

    @Test
    fun `broken entries are dropped instead of becoming empty profiles`(@TempDir tmp: File) {
        val paths = DesktopPaths(File(tmp, "app"))
        val store = DesktopStore(paths)
        store.saveSettings(DesktopSettings())
        paths.settingsFile.writeText(
            """
            {"ownConfigs":[
              {"id":"ok","name":"Нормальный","conf":"[Interface]\nPrivateKey = A","addedAtMs":5},
              {"id":"","name":"без id","conf":"[Interface]\nPrivateKey = B"},
              {"id":"no-conf","name":"без конфига","conf":"   "}
            ]}
            """.trimIndent()
        )
        val loaded = store.loadSettings()
        assertEquals(1, loaded.ownConfigs.size)
        assertEquals("ok", loaded.ownConfigs.first().id)
        assertEquals(5L, loaded.ownConfigs.first().addedAtMs)
        // Имя сохраняется как есть: подстановка «Свой конфиг» — дело ввода, а не чтения файла.
        assertEquals("Нормальный", loaded.ownConfigs.first().name)
    }

    @Test
    fun `old settings without own configs still load`(@TempDir tmp: File) {
        val paths = DesktopPaths(File(tmp, "app"))
        val store = DesktopStore(paths)
        store.saveSettings(DesktopSettings())
        paths.settingsFile.writeText("""{"theme":"LIGHT"}""")
        val loaded = store.loadSettings()
        assertTrue(loaded.ownConfigs.isEmpty())
        assertEquals(ThemeMode.LIGHT, loaded.theme)
    }
}
