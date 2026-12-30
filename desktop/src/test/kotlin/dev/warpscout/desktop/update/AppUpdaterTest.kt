package dev.warpscout.desktop.update

import dev.warpscout.desktop.tunnel.ProcessCommandRunner
import dev.warpscout.desktop.tunnel.WindowsAutostart
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.io.FileOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class AppUpdaterTest {

    @Test
    fun `BuildInfo loads generated warpscout-build properties`() {
        val info = BuildInfo.load()
        assertTrue(info.version.matches(Regex("""\d+\.\d+\.\d+""")), "Unexpected version: ${info.version}")
        assertTrue(info.buildTimeEpochMs > 0L, "Expected valid ISO buildTimeUtc, got: ${info.buildTimeUtc}")
        assertEquals("kos19191/warp-scout-src", info.githubRepo)
    }

    @Test
    fun `compareVersions and equal-version releases are never an update`() {
        assertTrue(AppUpdater.compareVersions("1.10.26", "1.10.25") > 0)
        assertTrue(AppUpdater.compareVersions("v1.11.0", "1.10.99") > 0)
        assertEquals(0, AppUpdater.compareVersions("v1.10.25", "1.10.25"))
        assertTrue(AppUpdater.compareVersions("1.10.24", "1.10.25") < 0)

        val current = BuildInfo(version = "1.10.25", buildTimeUtc = "2026-11-25T13:00:00Z")
        val sameBuildPreview = ReleaseInfo(
            tagName = "desktop-windows-preview",
            title = "WarpScout Desktop 1.10.25 (Windows)",
            htmlUrl = "https://github.com/kos19191/warp-scout-src/releases/tag/desktop-windows-preview",
            prerelease = true,
            publishedAtUtc = "2026-11-25T13:03:00Z",
            version = "1.10.25",
            msiAsset = ReleaseAsset("WarpScout-1.10.25-windows-x64.msi", "https://example/msi", 100L, "2026-11-25T13:03:00Z"),
            portableAsset = null,
            checksumsAsset = null
        )
        assertFalse(AppUpdater.isNewer(sameBuildPreview, current), "Same version must not trigger self-update")

        // Регрессия 1.10.82: файлы релиза перезалили (восстановление удалённого релиза) — время
        // загрузки ассета стало новее установленной сборки. Это не обновление: номер версии тот же.
        val republished = sameBuildPreview.copy(
            msiAsset = sameBuildPreview.msiAsset!!.copy(updatedAtUtc = "2026-12-30T05:43:00Z")
        )
        assertFalse(
            AppUpdater.isNewer(republished, current),
            "Re-uploaded assets of the same version must not be offered as an update"
        )

        val newerStable = sameBuildPreview.copy(tagName = "v1.10.26", prerelease = false, version = "1.10.26")
        assertTrue(AppUpdater.isNewer(newerStable, current), "Higher SemVer release must be detected as update")
    }

    @Test
    fun `parseReleasesJson and checkForUpdate select best Windows release and respect prerelease flag`() {
        val sampleJson = """
            [
              {
                "tag_name": "desktop-windows-preview",
                "name": "WarpScout Desktop 1.10.26 (Windows)",
                "html_url": "https://github.com/kos19191/warp-scout-src/releases/tag/desktop-windows-preview",
                "draft": false,
                "prerelease": true,
                "published_at": "2026-11-25T14:00:00Z",
                "assets": [
                  {
                    "name": "WarpScout-1.10.26-windows-x64.msi",
                    "browser_download_url": "https://github.com/kos19191/warp-scout-src/releases/download/desktop-windows-preview/WarpScout-1.10.26-windows-x64.msi",
                    "size": 108000000,
                    "updated_at": "2026-11-25T14:05:00Z"
                  },
                  {
                    "name": "WarpScout-1.10.26-windows-x64-portable.zip",
                    "browser_download_url": "https://github.com/kos19191/warp-scout-src/releases/download/desktop-windows-preview/WarpScout-1.10.26-windows-x64-portable.zip",
                    "size": 107500000,
                    "updated_at": "2026-11-25T14:05:00Z"
                  },
                  {
                    "name": "SHA256SUMS.txt",
                    "browser_download_url": "https://github.com/kos19191/warp-scout-src/releases/download/desktop-windows-preview/SHA256SUMS.txt",
                    "size": 211,
                    "updated_at": "2026-11-25T14:05:00Z"
                  }
                ]
              },
              {
                "tag_name": "v1.10.24",
                "name": "WarpScout 1.10.24",
                "html_url": "https://github.com/kos19191/warp-scout-src/releases/tag/v1.10.24",
                "draft": false,
                "prerelease": false,
                "published_at": "2026-11-24T10:00:00Z",
                "assets": [
                  {
                    "name": "WarpScout-1.10.24-windows-x64.msi",
                    "browser_download_url": "https://example/old.msi",
                    "size": 100000000,
                    "updated_at": "2026-11-24T10:00:00Z"
                  }
                ]
              }
            ]
        """.trimIndent()

        val current = BuildInfo(version = "1.10.25", buildTimeUtc = "2026-11-25T13:00:00Z")
        val withPre = AppUpdater.checkForUpdate(current, includePrereleases = true, forLinux = false) { sampleJson }
        assertTrue(withPre.ok)
        assertTrue(withPre.updateAvailable)
        assertEquals("1.10.26", withPre.release?.version)
        assertNotNull(withPre.release?.msiAsset)
        assertNotNull(withPre.release?.portableAsset)
        assertNotNull(withPre.release?.checksumsAsset)

        val stableOnly = AppUpdater.checkForUpdate(current, includePrereleases = false, forLinux = false) { sampleJson }
        assertTrue(stableOnly.ok)
        assertFalse(stableOnly.updateAvailable, "Stable v1.10.24 is older than current 1.10.25")
    }

    @Test
    fun `Windows updater ignores Linux preview releases and Linux updater ignores Windows releases`() {
        val mixedJson = """
            [
              {
                "tag_name": "desktop-linux-preview",
                "name": "WilyScout Desktop 1.10.52 (Linux x64)",
                "html_url": "https://github.com/kos19191/warp-scout-src/releases/tag/desktop-linux-preview",
                "draft": false,
                "prerelease": true,
                "published_at": "2026-12-01T04:00:00Z",
                "assets": [
                  {"name": "WilyScout-1.10.52-linux-x64.deb", "browser_download_url": "https://example/deb", "size": 100, "updated_at": "2026-12-01T04:00:00Z"},
                  {"name": "WilyScout-1.10.52-linux-x64-portable.tar.gz", "browser_download_url": "https://example/tgz", "size": 100, "updated_at": "2026-12-01T04:00:00Z"}
                ]
              },
              {
                "tag_name": "desktop-windows-preview",
                "name": "WilyScout Desktop 1.10.51 (Windows)",
                "html_url": "https://github.com/kos19191/warp-scout-src/releases/tag/desktop-windows-preview",
                "draft": false,
                "prerelease": true,
                "published_at": "2026-12-01T03:00:00Z",
                "assets": [
                  {"name": "WilyScout-1.10.51-windows-x64.msi", "browser_download_url": "https://example/msi", "size": 100, "updated_at": "2026-12-01T03:00:00Z"},
                  {"name": "WilyScout-1.10.51-windows-x64-portable.zip", "browser_download_url": "https://example/zip", "size": 100, "updated_at": "2026-12-01T03:00:00Z"}
                ]
              }
            ]
        """.trimIndent()

        val curWin = BuildInfo(version = "1.10.50", buildTimeUtc = "2026-12-01T01:00:00Z")
        val winRes = AppUpdater.checkForUpdate(curWin, includePrereleases = true, forLinux = false) { mixedJson }
        assertTrue(winRes.ok && winRes.updateAvailable)
        assertEquals("desktop-windows-preview", winRes.release?.tagName)
        assertTrue(winRes.release?.portableAsset?.name?.endsWith(".zip") == true)

        val linRes = AppUpdater.checkForUpdate(curWin, includePrereleases = true, forLinux = true) { mixedJson }
        assertTrue(linRes.ok && linRes.updateAvailable)
        assertEquals("desktop-linux-preview", linRes.release?.tagName)
        assertTrue(linRes.release?.portableAsset?.name?.endsWith(".tar.gz") == true)
    }

    @Test
    fun `SHA-256 parsing and file verification match`(@TempDir tempDir: File) {
        val f = File(tempDir, "WarpScout-1.10.25-windows-x64.msi")
        f.writeText("warpscout-update-payload", Charsets.UTF_8)
        val digest = AppUpdater.computeSha256(f)
        val sums = AppUpdater.parseSha256Sums("$digest  WarpScout-1.10.25-windows-x64.msi\n")
        assertEquals(digest, sums["WarpScout-1.10.25-windows-x64.msi"])
    }

    @Test
    fun `duplicate installs are detected and named`() {
        val a = AppUpdater.InstalledProduct("WilyScout", "{AAA}", "1.10.60", "C:\\Program Files\\WilyScout")
        val b = AppUpdater.InstalledProduct("WilyScout", "{BBB}", "1.10.64", "D:\\Apps\\WilyScout")
        assertTrue(AppUpdater.isOurProductName("WilyScout"))
        assertTrue(AppUpdater.isOurProductName("warpscout"))
        assertFalse(AppUpdater.isOurProductName("WilyScout Helper"))

        // Одна копия — молчим.
        assertNull(AppUpdater.duplicateInstallWarning(listOf(b), File("D:/Apps/WilyScout")))
        // Две разные папки — предупреждаем и называем чужой путь.
        val warn = AppUpdater.duplicateInstallWarning(listOf(a, b), File("D:/Apps/WilyScout"))
        assertNotNull(warn)
        assertTrue(warn!!.contains("C:\\Program Files\\WilyScout") || warn.contains("C:/Program Files/WilyScout"), warn)
        assertFalse(warn.contains("D:\\Apps\\WilyScout"), "Своя папка не должна попадать в список лишних: $warn")
        // Две записи в одной и той же папке (переустановка поверх) — это не «две копии».
        val sameDir = a.copy(productCode = "{CCC}", version = "1.10.62", installLocation = "D:\\Apps\\WilyScout")
        assertNull(AppUpdater.duplicateInstallWarning(listOf(sameDir, b), File("D:/Apps/WilyScout")))
    }

    @Test
    fun `release cache keeps update panel meaningful when GitHub is unreachable`(@TempDir dir: File) {
        val json = """
            [
              {
                "tag_name": "desktop-windows-preview",
                "name": "WilyScout Desktop 1.10.63 (Windows)",
                "html_url": "https://github.com/kos19191/warp-scout-src/releases/tag/desktop-windows-preview",
                "draft": false,
                "prerelease": true,
                "published_at": "2026-12-05T14:00:00Z",
                "assets": [
                  {
                    "name": "WilyScout-1.10.63-windows-x64.msi",
                    "browser_download_url": "https://example/1.10.63.msi",
                    "size": 111000000,
                    "updated_at": "2026-12-05T14:05:00Z"
                  }
                ]
              }
            ]
        """.trimIndent()
        val current = BuildInfo(version = "1.10.60", buildTimeUtc = "2026-12-01T10:00:00Z")

        // Первая проверка удалась — ответ GitHub лёг в кэш.
        val online = AppUpdater.checkForUpdate(current, includePrereleases = true, forLinux = false, cacheDir = dir) { json }
        assertTrue(online.ok)
        assertFalse(online.fromCache)
        assertTrue(online.updateAvailable)

        // GitHub недоступен (туннель выключен) — показываем последнюю удачную проверку, а не ошибку.
        val offline = AppUpdater.checkForUpdate(current, includePrereleases = true, forLinux = false, cacheDir = dir) { null }
        assertTrue(offline.ok, "Cached data must keep the panel usable")
        assertTrue(offline.fromCache)
        assertTrue(offline.updateAvailable)
        assertEquals("1.10.63", offline.release?.version)
        assertTrue(offline.cachedAtEpochMs > 0L)
        assertTrue(offline.message.contains("данные проверки от"), offline.message)

        // Совсем без кэша — честная ошибка с подсказкой про туннель.
        val empty = File(dir, "empty")
        val failed = AppUpdater.checkForUpdate(current, includePrereleases = true, forLinux = false, cacheDir = empty) { null }
        assertFalse(failed.ok)
        assertNotNull(failed.error)
        assertTrue(failed.error!!.contains("туннель", ignoreCase = true), failed.error)
        assertNull(failed.release)
    }

    @Test
    fun `truncated download is reported instead of installed`() {
        // Полный файл — успех.
        assertNull(AppUpdater.checkDownloadedSize(110_939_294L, 110_939_294L))
        // Оборвалось на середине — именно это давало «Data.cab is corrupt».
        val cut = AppUpdater.checkDownloadedSize(60_000_000L, 110_939_294L)
        assertNotNull(cut)
        assertTrue(cut!!.contains("оборвалась"))
        // Неизвестный полный размер (сервер не прислал Content-Length) — доверяем.
        assertNull(AppUpdater.checkDownloadedSize(110_939_294L, 0L))
        // Мусор вместо файла.
        assertNotNull(AppUpdater.checkDownloadedSize(512L, 0L))
    }

    @Test
    fun `picks newest asset when rolling release contains multiple versions`() {
        val json = """
            [
              {
                "tag_name": "desktop-windows-preview",
                "name": "WarpScout Desktop 1.10.27 (Windows)",
                "prerelease": true,
                "draft": false,
                "published_at": "2026-11-25T16:00:00Z",
                "html_url": "https://github.com/kos19191/warp-scout-src/releases/tag/desktop-windows-preview",
                "assets": [
                  {
                    "name": "WarpScout-1.10.25-windows-x64.msi",
                    "browser_download_url": "https://example.invalid/old.msi",
                    "size": 100,
                    "updated_at": "2026-11-25T12:00:00Z"
                  },
                  {
                    "name": "WarpScout-1.10.27-windows-x64.msi",
                    "browser_download_url": "https://example.invalid/new.msi",
                    "size": 200,
                    "updated_at": "2026-11-25T16:00:00Z"
                  }
                ]
              }
            ]
        """.trimIndent()
        val parsed = AppUpdater.parseReleasesJson(json, forLinux = false)
        assertEquals("WarpScout-1.10.27-windows-x64.msi", parsed.single().msiAsset?.name)
    }

    @Test
    fun `buildUpdateScript writes UTF-8 BOM and quotes MSI paths safely for spaces and Cyrillic`(@TempDir tempDir: File) {
        val updatesDir = File(tempDir, "Пользователь Тест/updates").apply { mkdirs() }
        val msiFile = File(updatesDir, "WarpScout-1.10.30-windows-x64.msi")
        val exeFile = File(tempDir, "Program Files/WarpScout/WarpScout.exe")

        val script = AppUpdater.buildUpdateScript(
            downloadedFile = msiFile,
            isMsi = true,
            sameVersion = false,
            updatesDir = updatesDir,
            currentPid = 12345L,
            currentExe = exeFile,
            launchAfter = true
        )
        assertTrue(script.contains("/i `\"\$msiPath`\" /qb! /norestart /l*v `\"\$msiLog`\""))
        assertTrue(script.contains("finally {"))
        assertTrue(script.contains("Start-Process -FilePath \$launchExe -WorkingDirectory \$workDir"))

        val scriptFile = File(updatesDir, "apply-update.ps1")
        AppUpdater.writeScriptWithUtf8Bom(scriptFile, script)
        val raw = scriptFile.readBytes()
        assertTrue(raw.size > 3)
        assertEquals(0xEF.toByte(), raw[0], "PowerShell 5.1 requires UTF-8 BOM for Cyrillic paths")
        assertEquals(0xBB.toByte(), raw[1])
        assertEquals(0xBF.toByte(), raw[2])
    }

    @Test
    fun `consumeLastUpdateError reads once and deletes error marker`(@TempDir tempDir: File) {
        assertNull(AppUpdater.consumeLastUpdateError(tempDir))
        val marker = File(tempDir, "update-error.txt")
        marker.writeText("MSI-установщик завершился с кодом 1603", Charsets.UTF_8)
        assertEquals("MSI-установщик завершился с кодом 1603", AppUpdater.consumeLastUpdateError(tempDir))
        assertFalse(marker.exists())
        assertNull(AppUpdater.consumeLastUpdateError(tempDir))
    }

    @Test
    fun `portable update script runs end-to-end on real Windows with Cyrillic and spaces in path`(@TempDir tempDir: File) {
        assumeTrue(WindowsAutostart.isWindows(), "Windows-only PowerShell/robocopy updater verification")

        val appDir = File(tempDir, "Папка Пользователя/WarpScout App").apply { mkdirs() }
        val updatesDir = File(tempDir, "Данные Пользователя/updates").apply { mkdirs() }
        val appSub = File(appDir, "app").apply { mkdirs() }

        // Старая версия приложения + личный файл пользователя в корне.
        val exe = File(appDir, "WarpScout.exe").apply { writeText("old-exe-v1.10.29") }
        val oldJar = File(appSub, "desktop-1.10.29.jar").apply { writeText("old-jar") }
        val userNotes = File(appDir, "user-notes.txt").apply { writeText("keep-me") }

        // Новый Portable ZIP.
        val zipFile = File(updatesDir, "WarpScout-1.10.30-windows-x64-portable.zip")
        ZipOutputStream(FileOutputStream(zipFile)).use { zos ->
            zos.putNextEntry(ZipEntry("WarpScout.exe"))
            zos.write("new-exe-v1.10.30".toByteArray(Charsets.UTF_8))
            zos.closeEntry()

            zos.putNextEntry(ZipEntry("app/desktop-1.10.30.jar"))
            zos.write("new-jar".toByteArray(Charsets.UTF_8))
            zos.closeEntry()
        }

        val script = AppUpdater.buildUpdateScript(
            downloadedFile = zipFile,
            isMsi = false,
            sameVersion = false,
            updatesDir = updatesDir,
            currentPid = 0L,
            currentExe = exe,
            launchAfter = false
        )
        val scriptFile = File(updatesDir, "apply-update.ps1")
        AppUpdater.writeScriptWithUtf8Bom(scriptFile, script)

        val res = ProcessCommandRunner().run(
            listOf(
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy", "Bypass",
                "-File", scriptFile.absolutePath
            ),
            timeoutMs = 30_000L
        )
        val logText = File(updatesDir, "update.log").takeIf { it.isFile }?.readText(Charsets.UTF_8).orEmpty()
        assertTrue(res.ok, "apply-update.ps1 failed (rc=${res.exitCode}): ${res.combined}\nLOG:\n$logText")
        assertNull(AppUpdater.consumeLastUpdateError(updatesDir), "Unexpected update error; LOG:\n$logText")

        assertEquals("new-exe-v1.10.30", exe.readText(Charsets.UTF_8), "WarpScout.exe must be replaced")
        assertTrue(File(appSub, "desktop-1.10.30.jar").isFile, "New jar must be installed")
        assertFalse(oldJar.exists(), "Stale old jar in app/ must be removed by robocopy /MIR")
        assertTrue(userNotes.isFile && userNotes.readText() == "keep-me", "User files in root must be preserved")
    }

    @Test
    fun `checkForUpdate finds desktop-windows-preview even when releases list has only Android APKs`() {
        val androidOnlyList = """
            [
              {
                "tag_name": "v1.10.49-beta7",
                "name": "WilyScout 1.10.49-beta7",
                "prerelease": true,
                "draft": false,
                "published_at": "2026-11-26T09:24:14Z",
                "assets": [
                  {
                    "name": "WilyScout-1.10.49-beta7.apk",
                    "browser_download_url": "https://example/app.apk",
                    "size": 12000000
                  }
                ]
              }
            ]
        """.trimIndent()
        val desktopTagObj = """
            {
              "tag_name": "desktop-windows-preview",
              "name": "WilyScout Desktop 1.10.35 (Windows)",
              "prerelease": true,
              "draft": false,
              "published_at": "2026-11-26T09:30:00Z",
              "assets": [
                {
                  "name": "WilyScout-1.10.35-windows-x64.msi",
                  "browser_download_url": "https://example/WilyScout-1.10.35-windows-x64.msi",
                  "size": 109000000,
                  "updated_at": "2026-11-26T09:30:00Z"
                }
              ]
            }
        """.trimIndent()

        val cur = BuildInfo("1.10.33", "2026-11-26T03:00:00Z", "abc", "kos19191/warp-scout-src")
        val check = AppUpdater.checkForUpdate(
            current = cur,
            includePrereleases = true,
            previewTag = "desktop-windows-preview",
            forLinux = false,
            fetcher = { url ->
                when {
                    "/releases/tags/desktop-windows-preview" in url -> desktopTagObj
                    "/releases?" in url -> androidOnlyList
                    else -> null
                }
            }
        )
        assertTrue(check.ok)
        assertTrue(check.updateAvailable)
        assertEquals("1.10.35", check.release?.version)
        assertEquals("WilyScout-1.10.35-windows-x64.msi", check.release?.msiAsset?.name)
    }

    @Test
    fun `ProcessCommandRunner Win32 TokenElevation check works on Windows CI runner`() {
        assumeTrue(WindowsAutostart.isWindows(), "Windows-only test")
        val runner = ProcessCommandRunner()
        // На GitHub Actions windows-latest раннер работает под Администратором — Win32 TokenElevation должен вернуть true
        // мгновенно (без запуска cmd.exe / net session).
        val t0 = System.nanoTime()
        val elevated = runner.isElevated()
        val elapsedMs = (System.nanoTime() - t0) / 1_000_000L
        assertTrue(elevated, "Expected elevated token on Windows CI runner")
        assertTrue(elapsedMs < 3000L, "Win32 TokenElevation check should be fast, took ${elapsedMs}ms")
    }
}
