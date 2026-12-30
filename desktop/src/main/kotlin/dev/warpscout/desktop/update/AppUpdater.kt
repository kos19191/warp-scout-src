package dev.warpscout.desktop.update

import com.sun.jna.platform.win32.Advapi32Util
import com.sun.jna.platform.win32.WinReg
import dev.warpscout.core.json.JsonVal
import dev.warpscout.core.net.DirectHttps
import dev.warpscout.core.json.parseJson
import dev.warpscout.desktop.tunnel.WindowsAutostart
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.security.MessageDigest
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale
import java.util.Properties

data class BuildInfo(
    val version: String = "1.10.25",
    val buildTimeUtc: String = "",
    val commitSha: String = "local",
    val githubRepo: String = "kos19191/warp-scout-src"
) {
    val buildTimeEpochMs: Long
        get() = runCatching { Instant.parse(buildTimeUtc).toEpochMilli() }.getOrDefault(0L)

    companion object {
        val current: BuildInfo by lazy { load() }

        fun load(): BuildInfo {
            val stream = BuildInfo::class.java.getResourceAsStream("/warpscout-build.properties")
                ?: return BuildInfo()
            return runCatching {
                val props = Properties()
                stream.use { props.load(it.reader(Charsets.UTF_8)) }
                BuildInfo(
                    version = props.getProperty("version", "1.10.25").trim(),
                    buildTimeUtc = props.getProperty("buildTimeUtc", "").trim(),
                    commitSha = props.getProperty("commitSha", "local").trim(),
                    githubRepo = props.getProperty("githubRepo", "kos19191/warp-scout-src").trim()
                )
            }.getOrDefault(BuildInfo())
        }
    }
}

enum class InstallKind(val title: String) {
    MSI("Установщик MSI"),
    PORTABLE("Портативная сборка (ZIP)")
}

data class ReleaseAsset(
    val name: String,
    val downloadUrl: String,
    val sizeBytes: Long,
    val updatedAtUtc: String
) {
    val updatedAtEpochMs: Long
        get() = runCatching { Instant.parse(updatedAtUtc).toEpochMilli() }.getOrDefault(0L)
}

data class ReleaseInfo(
    val tagName: String,
    val title: String,
    val htmlUrl: String,
    val prerelease: Boolean,
    val publishedAtUtc: String,
    val version: String,
    val msiAsset: ReleaseAsset?,
    val portableAsset: ReleaseAsset?,
    val checksumsAsset: ReleaseAsset?,
    val notes: String = ""
) {
    val primaryAssetEpochMs: Long
        get() = maxOf(
            msiAsset?.updatedAtEpochMs ?: 0L,
            portableAsset?.updatedAtEpochMs ?: 0L,
            runCatching { Instant.parse(publishedAtUtc).toEpochMilli() }.getOrDefault(0L)
        )

    fun assetFor(kind: InstallKind): ReleaseAsset? = when (kind) {
        InstallKind.MSI -> msiAsset ?: portableAsset
        InstallKind.PORTABLE -> portableAsset ?: msiAsset
    }
}

data class UpdateCheckResult(
    val ok: Boolean,
    val updateAvailable: Boolean,
    val release: ReleaseInfo? = null,
    val message: String = "",
    val error: String? = null,
    /** Данные взяты из кэша последней удачной проверки: GitHub сейчас недоступен. */
    val fromCache: Boolean = false,
    val cachedAtEpochMs: Long = 0L
)

data class UpdateDownloadResult(
    val ok: Boolean,
    val file: File? = null,
    val isMsi: Boolean = true,
    val sha256Verified: Boolean = false,
    val error: String? = null
)

/**
 * Проверка, скачивание с проверкой SHA-256 и самообновление WarpScout Desktop из GitHub Releases.
 *
 * Поддерживает и обычные тегированные релизы (`v1.10.26`), и скользящий пререлиз
 * `desktop-windows-preview`: обновление предлагается только когда номер версии в релизе больше
 * установленного (см. [isNewer]).
 */
object AppUpdater {

    private const val USER_AGENT = "WarpScout-Desktop-Updater"

    /** Хост Windows? Нужно вызывающему коду, чтобы не трогать реестр на других ОС. */
    fun isWindowsHost(): Boolean = WindowsAutostart.isWindows()

    fun releasesPageUrl(repo: String = BuildInfo.current.githubRepo): String =
        "https://github.com/$repo/releases"

    fun detectInstallKind(): InstallKind {
        val exePath = System.getProperty("jpackage.app-path")?.trim().orEmpty()
        if (exePath.isBlank()) return InstallKind.MSI
        val normalized = exePath.replace('/', '\\').lowercase()
        if ("\\program files\\" in normalized || "\\program files (x86)\\" in normalized) {
            return InstallKind.MSI
        }
        // Если пользователь поставил MSI в нестандартную папку (например D:\WarpScout),
        // проверяем наличие записи MSI-деинсталлятора Windows с совпадающим InstallLocation.
        val appDir = File(exePath).parentFile
        if (appDir != null && isRegisteredMsiInstall(appDir)) {
            return InstallKind.MSI
        }
        return InstallKind.PORTABLE
    }

    /** Установленная копия, найденная в списке «Программы и компоненты». */
    data class InstalledProduct(
        val name: String,
        val productCode: String,
        val version: String,
        val installLocation: String?
    )

    /**
     * Все установленные копии WilyScout/WarpScout из реестра Windows.
     *
     * Нужно, чтобы отличить «обновилось поверх» от «встало рядом со старой»: при сломанной
     * цепочке MSI-обновлений в системе остаются две записи и две папки, и приложение выглядит
     * как поставленное начисто (1.10.64).
     */
    fun installedProducts(): List<InstalledProduct> {
        if (!WindowsAutostart.isWindows()) return emptyList()
        val roots = listOf(
            WinReg.HKEY_LOCAL_MACHINE to "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
            WinReg.HKEY_LOCAL_MACHINE to "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
            WinReg.HKEY_CURRENT_USER to "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall"
        )
        val out = LinkedHashMap<String, InstalledProduct>()
        for ((hkey, basePath) in roots) {
            val keys = runCatching { Advapi32Util.registryGetKeys(hkey, basePath) }.getOrNull() ?: continue
            for (k in keys) {
                val full = "$basePath\\$k"
                val name = runCatching {
                    if (Advapi32Util.registryValueExists(hkey, full, "DisplayName"))
                        Advapi32Util.registryGetStringValue(hkey, full, "DisplayName")
                    else null
                }.getOrNull() ?: continue
                if (!isOurProductName(name)) continue
                val version = runCatching {
                    if (Advapi32Util.registryValueExists(hkey, full, "DisplayVersion"))
                        Advapi32Util.registryGetStringValue(hkey, full, "DisplayVersion")
                    else null
                }.getOrNull().orEmpty()
                val loc = runCatching {
                    if (Advapi32Util.registryValueExists(hkey, full, "InstallLocation"))
                        Advapi32Util.registryGetStringValue(hkey, full, "InstallLocation")
                    else null
                }.getOrNull()?.trimEnd('\\')?.takeIf { it.isNotBlank() }
                out[k] = InstalledProduct(name, k, version, loc)
            }
        }
        return out.values.toList()
    }

    internal fun isOurProductName(name: String): Boolean =
        name.equals("WilyScout", ignoreCase = true) || name.equals("WarpScout", ignoreCase = true)

    /**
     * Предупреждение, если в системе осталось несколько копий: обновление встало рядом со старой,
     * и запускаться может любая из них.
     */
    internal fun duplicateInstallWarning(products: List<InstalledProduct>, currentExeDir: File?): String? {
        if (products.size < 2) return null
        // .path, а не .absolutePath: путь из jpackage уже абсолютный, а тесты и чужие ФС
        // не должны подмешивать рабочий каталог процесса.
        val currentNorm = currentExeDir?.path?.replace('/', '\\')?.trimEnd('\\')?.lowercase()
        val others = products.filter { p ->
            val loc = p.installLocation?.replace('/', '\\')?.trimEnd('\\')?.lowercase()
            currentNorm == null || loc == null || loc != currentNorm
        }
        if (others.isEmpty()) return null
        val paths = others.mapNotNull { it.installLocation }.distinct().take(3)
        val where = if (paths.isEmpty()) "" else ": " + paths.joinToString("; ")
        return "Найдено несколько установленных копий WilyScout (${products.size}). " +
            "Удалите лишние в «Программы и компоненты», иначе может запускаться старая версия$where"
    }

    private fun isRegisteredMsiInstall(appDir: File): Boolean {
        if (!WindowsAutostart.isWindows()) return false
        val targetNorm = runCatching { appDir.canonicalPath }.getOrDefault(appDir.absolutePath)
            .replace('/', '\\').trimEnd('\\').lowercase()
        return installedProducts().any { p ->
            val loc = p.installLocation?.replace('/', '\\')?.trimEnd('\\')?.lowercase()
            !loc.isNullOrBlank() && loc == targetNorm
        }
    }

    fun currentExeFile(): File? =
        System.getProperty("jpackage.app-path")?.takeIf { it.isNotBlank() }?.let { File(it) }?.takeIf { it.isFile }

    private const val WIN_PREVIEW_RELEASE_TAG = "desktop-windows-preview"
    private const val LINUX_PREVIEW_RELEASE_TAG = "desktop-linux-preview"

    fun defaultPreviewTag(): String =
        if (WindowsAutostart.isLinux()) LINUX_PREVIEW_RELEASE_TAG else WIN_PREVIEW_RELEASE_TAG

    fun checkForUpdate(
        current: BuildInfo = BuildInfo.current,
        includePrereleases: Boolean = true,
        previewTag: String = defaultPreviewTag(),
        forLinux: Boolean = WindowsAutostart.isLinux(),
        cacheDir: File? = null,
        /** Адрес физической карты: им обходим туннель, если через WARP GitHub не отвечает. */
        physicalIp: String? = null,
        /** Поднят ли туннель: тогда прямой маршрут пробуем первым. */
        tunnelUp: Boolean = false,
        log: (String) -> Unit = {},
        fetcher: ((String) -> String?)? = null
    ): UpdateCheckResult {
        val fetch: (String) -> String? = fetcher ?: { url -> routeGet(url, physicalIp, log, tunnelUp = tunnelUp) }
        val tagUrl = "https://api.github.com/repos/${current.githubRepo}/releases/tags/$previewTag"
        val listUrl = "https://api.github.com/repos/${current.githubRepo}/releases?per_page=30"

        val fresh = buildList {
            if (includePrereleases) {
                fetch(tagUrl)?.let { add(it) }
            }
            fetch(listUrl)?.let { add(it) }
        }
        // GitHub без туннеля у российских провайдеров часто недоступен: вместо красной ошибки
        // показываем данные последней удачной проверки (1.10.63).
        var fromCache = false
        var cachedAt = 0L
        val bodies = if (fresh.isNotEmpty()) {
            runCatching { cacheDir?.let { saveReleaseCache(it, fresh) } }
            fresh
        } else {
            val cached = cacheDir?.let { loadReleaseCache(it) }
            if (cached == null || cached.bodies.isEmpty()) {
                return UpdateCheckResult(
                    ok = false,
                    updateAvailable = false,
                    error = "GitHub недоступен: не ответил ни обычный маршрут, ни прямой в обход туннеля. " +
                        "Проверьте подключение к сети и повторите проверку. Если туннель включён, запрос " +
                        "пойдёт мимо него; после подъёма туннеля проверка повторится автоматически"
                )
            }
            fromCache = true
            cachedAt = cached.savedAt
            cached.bodies
        }

        val byTag = LinkedHashMap<String, ReleaseInfo>()
        for (body in bodies) {
            for (rel in parseReleasesJson(body, forLinux = forLinux)) {
                if (rel.msiAsset == null && rel.portableAsset == null) continue
                if (!includePrereleases && rel.prerelease) continue
                if (rel.tagName.endsWith("-draft", ignoreCase = true) && !previewTag.endsWith("-draft", ignoreCase = true)) continue
                val existing = byTag[rel.tagName]
                if (existing == null || rel.primaryAssetEpochMs > existing.primaryAssetEpochMs) {
                    byTag[rel.tagName] = rel
                }
            }
        }
        val releases = byTag.values.toList()

        if (releases.isEmpty()) {
            return UpdateCheckResult(
                ok = true,
                updateAvailable = false,
                message = if (forLinux) "Подходящих Linux-релизов на GitHub не найдено"
                else "Подходящих Windows-релизов на GitHub не найдено"
            )
        }

        // Выбираем лучший релиз: с наибольшей версией, а при равной версии — самый свежий по времени файла.
        val best = releases.maxWithOrNull(
            Comparator<ReleaseInfo> { a, b ->
                val vc = compareVersions(a.version, b.version)
                if (vc != 0) vc else a.primaryAssetEpochMs.compareTo(b.primaryAssetEpochMs)
            }
        )!!

        val newer = isNewer(best, current)
        val stale = if (fromCache) " · данные проверки от ${cacheStampText(cachedAt)}" else ""
        val msg = if (newer) {
            val tagPart = if (best.prerelease) " (${best.tagName})" else ""
            "Доступна новая версия ${best.version}$tagPart$stale"
        } else {
            "У вас установлена актуальная версия ${current.version}$stale"
        }
        return UpdateCheckResult(
            ok = true,
            updateAvailable = newer,
            release = best,
            message = msg,
            fromCache = fromCache,
            cachedAtEpochMs = cachedAt
        )
    }

    /**
     * Проверяет, новее ли удалённый релиз текущей сборки — только по номеру версии.
     *
     * Раньше при равном номере сравнивалось время загрузки файла в релиз (`updated_at` ассета)
     * со временем сборки локального JAR — чтобы ловить «скользящее превью, пересобранное без
     * смены версии». На практике это давало ложные «доступно обновление» на самого себя: любая
     * перезаливка файлов (восстановление удалённого релиза, ручная загрузка, повторная
     * публикация того же билда) делает `updated_at` новее времени сборки установленного JAR,
     * хотя содержимое совпадает. Переустановка в таком случае ничего не меняет — баннер
     * возвращается. Поэтому пересборка без смены номера обновлением больше не считается:
     * CI поднимает `appVersion` на каждый выпуск (1.10.82 → 1.10.83 → …).
     */
    fun isNewer(remote: ReleaseInfo, current: BuildInfo): Boolean =
        compareVersions(remote.version, current.version) > 0

    /** Сравнение версий вида `1.10.25`, `v1.10.24`, `1.11.0-preview`. */
    fun compareVersions(a: String, b: String): Int {
        val pa = parseVersionParts(a)
        val pb = parseVersionParts(b)
        val maxLen = maxOf(pa.size, pb.size)
        for (i in 0 until maxLen) {
            val va = pa.getOrElse(i) { 0 }
            val vb = pb.getOrElse(i) { 0 }
            if (va != vb) return va.compareTo(vb)
        }
        return 0
    }

    private fun parseVersionParts(raw: String): List<Int> {
        val m = Regex("""(\d+(?:\.\d+)+)""").find(raw) ?: return listOf(0)
        return m.groupValues[1].split('.').mapNotNull { it.toIntOrNull() }
    }

    fun parseReleasesJson(json: String, forLinux: Boolean = WindowsAutostart.isLinux()): List<ReleaseInfo> {
        val root = runCatching { parseJson(json) }.getOrNull() ?: return emptyList()
        val items = when (root) {
            is JsonVal.Arr -> root.items
            is JsonVal.Obj -> listOf(root)
            else -> emptyList()
        }
        return items.mapNotNull { item ->
            val obj = item as? JsonVal.Obj ?: return@mapNotNull null
            if (obj.bool("draft") == true) return@mapNotNull null
            val tag = obj.str("tag_name").orEmpty().trim()
            if (tag.isEmpty()) return@mapNotNull null
            val title = obj.str("name").orEmpty().ifBlank { tag }
            val htmlUrl = obj.str("html_url").orEmpty()
            val prerelease = obj.bool("prerelease") ?: false
            val publishedAt = obj.str("published_at").orEmpty()
            val notes = obj.str("body").orEmpty()

            val assets = obj.arr("assets")?.items.orEmpty().mapNotNull { a ->
                val ao = a as? JsonVal.Obj ?: return@mapNotNull null
                val name = ao.str("name").orEmpty()
                val url = ao.str("browser_download_url").orEmpty()
                if (name.isBlank() || url.isBlank()) return@mapNotNull null
                ReleaseAsset(
                    name = name,
                    downloadUrl = url,
                    sizeBytes = ao.num("size")?.toLong() ?: 0L,
                    updatedAtUtc = ao.str("updated_at").orEmpty().ifBlank { publishedAt }
                )
            }.sortedByDescending { it.updatedAtEpochMs }

            // Строго разделяем артефакты Windows (.msi/.zip) и Linux (.deb/.tar.gz),
            // чтобы Windows-клиент никогда не пытался скачать desktop-linux-preview (.tar.gz) и наоборот.
            val msi = if (forLinux) {
                assets.firstOrNull { it.name.endsWith(".deb", ignoreCase = true) }
            } else {
                assets.firstOrNull { it.name.endsWith(".msi", ignoreCase = true) }
            }
            val zip = if (forLinux) {
                assets.firstOrNull {
                    it.name.endsWith(".tar.gz", ignoreCase = true) && "portable" in it.name.lowercase()
                } ?: assets.firstOrNull { it.name.endsWith(".tar.gz", ignoreCase = true) }
            } else {
                assets.firstOrNull {
                    it.name.endsWith(".zip", ignoreCase = true) && "portable" in it.name.lowercase()
                } ?: assets.firstOrNull { it.name.endsWith(".zip", ignoreCase = true) }
            }
            val sums = assets.firstOrNull { it.name.equals("SHA256SUMS.txt", ignoreCase = true) }

            val version = extractVersion(msi?.name, zip?.name, title, tag)

            ReleaseInfo(
                tagName = tag,
                title = title,
                htmlUrl = htmlUrl,
                prerelease = prerelease,
                publishedAtUtc = publishedAt,
                version = version,
                msiAsset = msi,
                portableAsset = zip,
                checksumsAsset = sums,
                notes = notes
            )
        }
    }

    private fun extractVersion(vararg candidates: String?): String {
        val rx = Regex("""(\d+\.\d+(?:\.\d+)*)""")
        for (c in candidates) {
            if (c.isNullOrBlank()) continue
            val m = rx.find(c)
            if (m != null) return m.groupValues[1]
        }
        return "0.0.0"
    }

    /** Имя файла с прошлыми контрольными суммами: нужен, когда GitHub CDN недоступен. */
    private const val SUMS_CACHE_FILE = "SHA256SUMS.cached.txt"
    private const val RELEASE_CACHE_STAMP = "release-cache.stamp"
    private const val RELEASE_CACHE_SLOTS = 4

    fun parseSha256Sums(content: String): Map<String, String> {
        val out = LinkedHashMap<String, String>()
        for (line in content.lineSequence()) {
            val trimmed = line.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("#")) continue
            val parts = trimmed.split(Regex("""\s+"""), limit = 2)
            if (parts.size == 2 && parts[0].length == 64) {
                val fileName = parts[1].trim().removePrefix("*")
                out[fileName] = parts[0].lowercase()
            }
        }
        return out
    }

    fun computeSha256(file: File): String {
        val md = MessageDigest.getInstance("SHA-256")
        FileInputStream(file).use { input ->
            val buf = ByteArray(64 * 1024)
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                md.update(buf, 0, n)
            }
        }
        return md.digest().joinToString("") { "%02x".format(it) }
    }

    fun downloadUpdate(
        release: ReleaseInfo,
        installKind: InstallKind,
        destDir: File,
        onProgress: (downloadedBytes: Long, totalBytes: Long) -> Unit = { _, _ -> },
        physicalIp: String? = null,
        tunnelUp: Boolean = false,
        log: (String) -> Unit = {}
    ): UpdateDownloadResult {
        val asset = release.assetFor(installKind)
            ?: return UpdateDownloadResult(false, error = "В релизе нет файла для Windows")
        val isMsi = asset.name.endsWith(".msi", ignoreCase = true)

        destDir.mkdirs()
        val target = File(destDir, asset.name)
        val tmp = File(destDir, "${asset.name}.part")

        val downloadErr = downloadFileWithRedirects(
            url = asset.downloadUrl,
            targetFile = tmp,
            expectedSize = asset.sizeBytes,
            onProgress = onProgress,
            physicalIp = physicalIp,
            log = log,
            tunnelUp = tunnelUp
        )
        if (downloadErr != null) {
            tmp.delete()
            return UpdateDownloadResult(false, error = downloadErr)
        }

        // Проверяем SHA-256, если в релизе опубликован SHA256SUMS.txt.
        var verified = false
        val sumsAsset = release.checksumsAsset
        if (sumsAsset != null) {
            // Суммы берём ещё и из файла, скачанного в прошлый раз: если сейчас GitHub CDN
            // недоступен и текст не пришёл, сверка не должна молча отключаться (1.10.61).
            val cachedSums = File(destDir, SUMS_CACHE_FILE)
            val freshSums = routeGet(sumsAsset.downloadUrl, physicalIp, log, timeoutMs = 15_000, tunnelUp = tunnelUp)
            if (freshSums != null) runCatching { cachedSums.writeText(freshSums, Charsets.UTF_8) }
            val sumsText = freshSums
                ?: runCatching { cachedSums.takeIf { it.exists() }?.readText(Charsets.UTF_8) }.getOrNull()
            if (sumsText != null) {
                val expected = parseSha256Sums(sumsText)[asset.name]
                if (expected != null) {
                    val actual = computeSha256(tmp)
                    if (!actual.equals(expected, ignoreCase = true)) {
                        tmp.delete()
                        return UpdateDownloadResult(
                            ok = false,
                            error = "Контрольная сумма SHA-256 не совпала (файл повреждён при загрузке)"
                        )
                    }
                    verified = true
                }
            }
        }

        if (target.exists()) target.delete()
        if (!tmp.renameTo(target)) {
            runCatching { tmp.copyTo(target, overwrite = true) }.onFailure {
                tmp.delete()
                return UpdateDownloadResult(false, error = "Не удалось сохранить файл обновления: ${it.message}")
            }
            tmp.delete()
        }

        return UpdateDownloadResult(
            ok = true,
            file = target,
            isMsi = isMsi,
            sha256Verified = verified
        )
    }

    private const val UPDATE_ERROR_FILE = "update-error.txt"

    /** Читает и удаляет сообщение об ошибке предыдущей попытки самообновления (если оно было). */
    fun consumeLastUpdateError(updatesDir: File): String? {
        val errFile = File(updatesDir, UPDATE_ERROR_FILE)
        if (!errFile.isFile) return null
        val text = runCatching { errFile.readText(Charsets.UTF_8).trim() }.getOrNull()
        runCatching { errFile.delete() }
        return text?.takeIf { it.isNotBlank() }
    }

    /** Записывает PowerShell-скрипт с обязательным UTF-8 BOM, чтобы PowerShell 5.1 корректно читал кириллицу в путях. */
    internal fun writeScriptWithUtf8Bom(file: File, script: String) {
        file.parentFile?.mkdirs()
        val bom = byteArrayOf(0xEF.toByte(), 0xBB.toByte(), 0xBF.toByte())
        val body = script.replace("\r\n", "\n").replace("\n", "\r\n").toByteArray(Charsets.UTF_8)
        FileOutputStream(file).use { out ->
            out.write(bom)
            out.write(body)
        }
    }

    /**
     * Генерирует PowerShell-скрипт установки обновления:
     *  • ждёт завершения текущего процесса WarpScout (и дочернего ciadpi.exe из той же папки);
     *  • для MSI передаёт аргументы единой строкой в двойных кавычках (безопасно для пробелов и кириллицы),
     *    пишет подробный `msi-install.log`, повторяет при `1618` и пробует `REINSTALL=ALL` при `1638`;
     *  • для Portable ZIP использует `Expand-Archive` + `robocopy.exe` с `/R:15 /W:1` (устойчиво к временным
     *    блокировкам файлов, очищает устаревшие jar-ы в `app/`/`runtime/`/`bin/`, не трогает лишние файлы в корне);
     *  • пишет подробный журнал в `update.log`, сохраняет ошибку в `update-error.txt` при сбое и
     *    в блоке `finally` ВСЕГДА запускает `WarpScout.exe` обратно.
     */
    internal fun buildUpdateScript(
        downloadedFile: File,
        isMsi: Boolean,
        sameVersion: Boolean,
        updatesDir: File,
        currentPid: Long,
        currentExe: File?,
        launchAfter: Boolean = true
    ): String {
        val psQuote = { s: String -> s.replace("'", "''") }
        val logEsc = psQuote(File(updatesDir, "update.log").absolutePath)
        val errEsc = psQuote(File(updatesDir, UPDATE_ERROR_FILE).absolutePath)
        val msiLogEsc = psQuote(File(updatesDir, "msi-install.log").absolutePath)
        val defaultExePath = currentExe?.absolutePath ?: """C:\Program Files\WilyScout\WilyScout.exe"""
        val defaultExeEsc = psQuote(defaultExePath)
        val appDirEsc = psQuote((currentExe?.parentFile ?: File("""C:\Program Files\WilyScout""")).absolutePath)

        return buildString {
            appendLine("\$ErrorActionPreference = 'Stop'")
            appendLine("\$ProgressPreference = 'SilentlyContinue'")
            appendLine("\$logFile = '$logEsc'")
            appendLine("\$errFile = '$errEsc'")
            appendLine("Remove-Item -Path \$errFile -Force -ErrorAction SilentlyContinue")
            appendLine("function Write-Log([string]\$msg) {")
            appendLine("  \$ts = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'")
            appendLine("  Add-Content -Path \$logFile -Value \"[\$ts] \$msg\" -Encoding UTF8 -ErrorAction SilentlyContinue")
            appendLine("}")
            appendLine("Write-Log '=== WilyScout self-update start ==='")
            appendLine("Write-Log 'Mode: ${if (isMsi) "MSI" else "PORTABLE"} | WaitPid: $currentPid | File: ${psQuote(downloadedFile.absolutePath)}'")
            // Папка текущей установки нужна и в MSI-ветке (установка поверх), и в finally (перезапуск).
            // Раньше в MSI-ветке переменная не объявлялась, и finally падал на Join-Path $appDir —
            // программа после обновления не перезапускалась вовсе (1.10.64).
            appendLine("\$appDir = '$appDirEsc'")
            appendLine("function Get-InstalledCopies {")
            appendLine("  @('HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall',")
            appendLine("    'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall',")
            appendLine("    'HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall') | ForEach-Object {")
            appendLine("    if (Test-Path \$_) {")
            appendLine("      Get-ChildItem \$_ -ErrorAction SilentlyContinue | ForEach-Object {")
            appendLine("        \$props = Get-ItemProperty \$_.PSPath -ErrorAction SilentlyContinue")
            appendLine("        if (\$props.DisplayName -eq 'WilyScout' -or \$props.DisplayName -eq 'WarpScout') {")
            appendLine("          [pscustomobject]@{ Code = \$_.PSChildName; Version = \$props.DisplayVersion; Location = \$props.InstallLocation }")
            appendLine("        }")
            appendLine("      }")
            appendLine("    }")
            appendLine("  }")
            appendLine("}")
            appendLine("try {")
            if (currentPid > 0L) {
                appendLine("  for (\$i = 0; \$i -lt 120; \$i++) {")
                appendLine("    if (-not (Get-Process -Id $currentPid -ErrorAction SilentlyContinue)) { break }")
                appendLine("    Start-Sleep -Milliseconds 250")
                appendLine("  }")
                appendLine("  Write-Log 'Process $currentPid exited (or wait elapsed)'")
            }
            // На всякий случай завершаем оставшийся ciadpi.exe из нашей папки установки, чтобы не держал bin\ciadpi.exe.
            appendLine("  Get-Process -Name 'ciadpi' -ErrorAction SilentlyContinue | ForEach-Object {")
            appendLine("    try {")
            appendLine("      if (\$_.Path -and \$_.Path.StartsWith('$appDirEsc', [System.StringComparison]::OrdinalIgnoreCase)) {")
            appendLine("        Stop-Process -Id \$_.Id -Force -ErrorAction SilentlyContinue")
            appendLine("      }")
            appendLine("    } catch {}")
            appendLine("  }")
            appendLine("  Start-Sleep -Milliseconds 1200")

            if (isMsi) {
                val msiEsc = psQuote(downloadedFile.absolutePath)
                appendLine("  \$msiPath = '$msiEsc'")
                appendLine("  \$msiLog = '$msiLogEsc'")
                appendLine("  if (-not (Test-Path -LiteralPath \$msiPath)) { throw \"Файл обновления не найден: \$msiPath\" }")
                appendLine("  \$before = @(Get-InstalledCopies)")
                appendLine("  foreach (\$c in \$before) { Write-Log \"До установки: \$(\$c.Code) v\$(\$c.Version) в \$(\$c.Location)\" }")
                appendLine("  function Invoke-Msi([string]\$extra) {")
                appendLine("    if ([string]::IsNullOrWhiteSpace(\$extra)) {")
                appendLine("      \$argStr = \"/i `\"\$msiPath`\" /qb! /norestart /l*v `\"\$msiLog`\"\"")
                appendLine("    } else {")
                appendLine("      \$argStr = \"/i `\"\$msiPath`\" \$extra /qb! /norestart /l*v `\"\$msiLog`\"\"")
                appendLine("    }")
                appendLine("    Write-Log \"Running: msiexec.exe \$argStr\"")
                appendLine("    \$p = Start-Process -FilePath 'msiexec.exe' -ArgumentList \$argStr -Wait -PassThru")
                appendLine("    Write-Log \"msiexec exit code: \$(\$p.ExitCode)\"")
                appendLine("    return \$p.ExitCode")
                appendLine("  }")
                appendLine("  \$rc = -1")
                // Обновление должно лечь в ту же папку, где лежит запущенная копия: иначе установщик
                // выбирает путь по умолчанию и рядом появляется вторая копия приложения (1.10.64).
                appendLine("  \$installDir = '$appDirEsc'")
                appendLine("  \$dirProps = if ([string]::IsNullOrWhiteSpace(\$installDir)) { '' } else { \"INSTALLDIR=`\"\$installDir`\" APPLICATIONFOLDER=`\"\$installDir`\"\" }")
                appendLine("  for (\$attempt = 1; \$attempt -le 3; \$attempt++) {")
                if (sameVersion) {
                    appendLine("    \$rc = Invoke-Msi (\"\$dirProps REINSTALL=ALL REINSTALLMODE=vomus\")")
                    appendLine("    if (\$rc -ne 0 -and \$rc -ne 3010 -and \$rc -ne 1618) {")
                    appendLine("      \$rc = Invoke-Msi ''")
                    appendLine("    }")
                } else {
                    appendLine("    \$rc = Invoke-Msi \$dirProps")
                    appendLine("    if (\$rc -ne 0 -and \$rc -ne 3010 -and \$rc -ne 1618) {")
                    appendLine("      Write-Log \"Установка в текущую папку не удалась (код \$rc), пробую путь по умолчанию\"")
                    appendLine("      \$rc = Invoke-Msi ''")
                    appendLine("    }")
                    appendLine("    if (\$rc -eq 1638) {")
                    appendLine("      \$rc = Invoke-Msi 'REINSTALL=ALL REINSTALLMODE=vomus'")
                    appendLine("    }")
                }
                appendLine("    if (\$rc -eq 0 -or \$rc -eq 3010) { break }")
                appendLine("    if (\$rc -eq 1618 -and \$attempt -lt 3) {")
                appendLine("      Write-Log 'msiexec busy (1618), retrying in 4s...'")
                appendLine("      Start-Sleep -Seconds 4")
                appendLine("      continue")
                appendLine("    }")
                appendLine("    break")
                appendLine("  }")
                appendLine("  if (\$rc -ne 0 -and \$rc -ne 3010) {")
                appendLine("    \$errMsg = \"MSI-установщик завершился с кодом \$rc (подробности в \$msiLog). Попробуйте запустить файл \$msiPath вручную.\"")
                appendLine("    Write-Log \$errMsg")
                appendLine("    Set-Content -Path \$errFile -Value \$errMsg -Encoding UTF8 -ErrorAction SilentlyContinue")
                appendLine("  } else {")
                appendLine("    Write-Log 'MSI update completed successfully'")
                appendLine("  }")
                appendLine("  \$after = @(Get-InstalledCopies)")
                appendLine("  foreach (\$c in \$after) { Write-Log \"После установки: \$(\$c.Code) v\$(\$c.Version) в \$(\$c.Location)\" }")
                appendLine("  if (\$after.Count -gt 1) {")
                appendLine("    \$newest = \$after | Sort-Object { try { [version](\$_.Version) } catch { [version]'0.0.0' } } -Descending | Select-Object -First 1")
                appendLine("    Write-Log \"В системе \$(\$after.Count) копий — оставляю \$(\$newest.Code) v\$(\$newest.Version)\"")
                appendLine("    foreach (\$c in \$after) {")
                appendLine("      if (\$c.Code -eq \$newest.Code) { continue }")
                appendLine("      Write-Log \"Удаляю лишнюю копию \$(\$c.Code) v\$(\$c.Version)\"")
                appendLine("      try {")
                appendLine("        \$del = Start-Process -FilePath 'msiexec.exe' -ArgumentList \"/x \$(\$c.Code) /qn /norestart\" -Wait -PassThru")
                appendLine("        Write-Log \"msiexec /x \$(\$c.Code) код \$(\$del.ExitCode)\"")
                appendLine("      } catch { Write-Log \"Не удалось удалить \$(\$c.Code): \$(\$_.Exception.Message)\" }")
                appendLine("    }")
                appendLine("  }")
            } else {
                val zipEsc = psQuote(downloadedFile.absolutePath)
                val stageEsc = psQuote(File(updatesDir, "stage").absolutePath)
                appendLine("  \$zipPath = '$zipEsc'")
                appendLine("  \$stageDir = '$stageEsc'")
                appendLine("  if (-not (Test-Path -LiteralPath \$zipPath)) { throw \"Архив обновления не найден: \$zipPath\" }")
                appendLine("  if (Test-Path -LiteralPath \$stageDir) { Remove-Item -LiteralPath \$stageDir -Recurse -Force }")
                appendLine("  Write-Log \"Extracting archive to \$stageDir...\"")
                appendLine("  Expand-Archive -LiteralPath \$zipPath -DestinationPath \$stageDir -Force")
                // Если в архиве файлы лежат внутри одной корневой подпапки (например WilyScout/WilyScout.exe), разворачиваем её.
                appendLine("  \$srcRoot = \$stageDir")
                appendLine("  if (-not (Test-Path -LiteralPath (Join-Path \$srcRoot 'WilyScout.exe')) -and -not (Test-Path -LiteralPath (Join-Path \$srcRoot 'WarpScout.exe'))) {")
                appendLine("    \$sub = Get-ChildItem -LiteralPath \$stageDir -Directory | Where-Object { (Test-Path -LiteralPath (Join-Path \$_.FullName 'WilyScout.exe')) -or (Test-Path -LiteralPath (Join-Path \$_.FullName 'WarpScout.exe')) } | Select-Object -First 1")
                appendLine("    if (\$sub) { \$srcRoot = \$sub.FullName }")
                appendLine("  }")
                appendLine("  Write-Log \"Syncing files from \$srcRoot -> \$appDir\"")
                appendLine("  foreach (\$subDir in @('app', 'runtime', 'bin')) {")
                appendLine("    \$s = Join-Path \$srcRoot \$subDir")
                appendLine("    if (Test-Path -LiteralPath \$s) {")
                appendLine("      \$d = Join-Path \$appDir \$subDir")
                appendLine("      & robocopy.exe \$s \$d /MIR /R:15 /W:1 /NFL /NDL /NJH /NJS /NP | Out-Null")
                appendLine("      \$rc = \$LASTEXITCODE")
                appendLine("      Write-Log \"robocopy \$subDir exit code: \$rc\"")
                appendLine("      if (\$rc -ge 8) { throw \"Не удалось обновить каталог \$subDir (robocopy код \$rc)\" }")
                appendLine("    }")
                appendLine("  }")
                appendLine("  & robocopy.exe \$srcRoot \$appDir /LEV:1 /R:15 /W:1 /NFL /NDL /NJH /NJS /NP | Out-Null")
                appendLine("  \$rootRc = \$LASTEXITCODE")
                appendLine("  Write-Log \"robocopy root exit code: \$rootRc\"")
                appendLine("  if (\$rootRc -ge 8) { throw \"Не удалось обновить файлы приложения (robocopy код \$rootRc)\" }")
                appendLine("  Remove-Item -LiteralPath \$stageDir -Recurse -Force -ErrorAction SilentlyContinue")
                appendLine("  Write-Log 'Portable update completed successfully'")
            }

            appendLine("} catch {")
            appendLine("  \$msg = \"Ошибка установки обновления: \$(\$_.Exception.Message)\"")
            appendLine("  Write-Log \$msg")
            appendLine("  Set-Content -Path \$errFile -Value \$msg -Encoding UTF8 -ErrorAction SilentlyContinue")
            appendLine("} finally {")
            if (launchAfter) {
                appendLine("  \$newestCopy = @(Get-InstalledCopies) | Sort-Object { try { [version](\$_.Version) } catch { [version]'0.0.0' } } -Descending | Select-Object -First 1")
                appendLine("  \$regExe = if (\$newestCopy -and \$newestCopy.Location) { Join-Path \$newestCopy.Location 'WilyScout.exe' } else { \$null }")
                appendLine("  \$candidates = @(\$regExe, (Join-Path \$appDir 'WilyScout.exe'), 'C:\\Program Files\\WilyScout\\WilyScout.exe', '$defaultExeEsc', 'C:\\Program Files\\WarpScout\\WarpScout.exe')")
                appendLine("  \$launchExe = \$candidates | Where-Object { \$_ -and (Test-Path -LiteralPath \$_) } | Select-Object -First 1")
                appendLine("  if (\$launchExe) {")
                appendLine("    \$workDir = Split-Path -Parent \$launchExe")
                appendLine("    Write-Log \"Relaunching: \$launchExe\"")
                appendLine("    Start-Process -FilePath \$launchExe -WorkingDirectory \$workDir")
                appendLine("  } else {")
                appendLine("    Write-Log 'WilyScout.exe not found for relaunch'")
                appendLine("  }")
            }
            appendLine("  Write-Log '=== WilyScout self-update end ==='")
            appendLine("}")
        }
    }

    /**
     * Запускает фоновый PowerShell-скрипт установки обновления (ждёт завершения текущего процесса,
     * ставит MSI или распаковывает Portable ZIP поверх текущей папки и запускает обновлённый WarpScout.exe).
     */
    fun launchInstallerScript(
        downloadedFile: File,
        isMsi: Boolean,
        sameVersion: Boolean,
        updatesDir: File,
        currentExe: File? = currentExeFile()
    ): Boolean {
        if (!WindowsAutostart.isWindows()) return false
        if (!isMsi && currentExe?.parentFile == null) return false
        updatesDir.mkdirs()
        val scriptFile = File(updatesDir, "apply-update.ps1")
        val stdoutLog = File(updatesDir, "update-stdout.log")
        val currentPid = ProcessHandle.current().pid()

        val script = buildUpdateScript(
            downloadedFile = downloadedFile,
            isMsi = isMsi,
            sameVersion = sameVersion,
            updatesDir = updatesDir,
            currentPid = currentPid,
            currentExe = currentExe,
            launchAfter = true
        )

        return runCatching {
            writeScriptWithUtf8Bom(scriptFile, script)
            // Рабочий каталог = updatesDir (НЕ папка установки, чтобы не блокировать замену файлов),
            // stdin/stdout/stderr перенаправлены в NUL и файл лога — никаких пайпов к закрывающемуся WarpScout.exe.
            ProcessBuilder(
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy", "Bypass",
                "-WindowStyle", "Hidden",
                "-File", scriptFile.absolutePath
            )
                .directory(updatesDir)
                .redirectInput(ProcessBuilder.Redirect.from(File("NUL")))
                .redirectErrorStream(true)
                .redirectOutput(stdoutLog)
                .start()
            true
        }.getOrDefault(false)
    }

    internal data class ReleaseCache(val bodies: List<String>, val savedAt: Long)

    /** Кэш ответов GitHub Releases: панель обновлений остаётся осмысленной без туннеля. */
    internal fun saveReleaseCache(dir: File, bodies: List<String>) {
        dir.mkdirs()
        bodies.forEachIndexed { i, body -> File(dir, "release-cache-$i.json").writeText(body, Charsets.UTF_8) }
        var i = bodies.size
        while (i < RELEASE_CACHE_SLOTS) {
            File(dir, "release-cache-$i.json").delete()
            i++
        }
        File(dir, RELEASE_CACHE_STAMP).writeText(System.currentTimeMillis().toString(), Charsets.UTF_8)
    }

    internal fun loadReleaseCache(dir: File): ReleaseCache? {
        val savedAt = File(dir, RELEASE_CACHE_STAMP).takeIf { it.isFile }
            ?.let { runCatching { it.readText(Charsets.UTF_8).trim().toLongOrNull() }.getOrNull() }
            ?: return null
        val bodies = (0 until RELEASE_CACHE_SLOTS).mapNotNull { i ->
            File(dir, "release-cache-$i.json")
                .takeIf { it.isFile && it.length() > 0L }
                ?.let { runCatching { it.readText(Charsets.UTF_8) }.getOrNull() }
        }
        if (bodies.isEmpty()) return null
        return ReleaseCache(bodies, savedAt)
    }

    /** «5 декабря, 15:23» — чтобы было видно, насколько данные устарели. */
    internal fun cacheStampText(epochMs: Long): String {
        if (epochMs <= 0L) return "неизвестно"
        val fmt = DateTimeFormatter.ofPattern("d MMMM, HH:mm", Locale("ru"))
        return runCatching { Instant.ofEpochMilli(epochMs).atZone(ZoneId.systemDefault()).format(fmt) }
            .getOrDefault("неизвестно")
    }

    /**
     * Проверка, что файл скачан целиком. null — всё в порядке.
     *
     * Раньше признаком успеха было «скачали хотя бы килобайт»: оборванное на 60 из 110 МБ
     * соединение считалось удачной загрузкой, а SHA-256 не сверялась, если не удавалось получить
     * SHA256SUMS.txt (на части сетей CDN GitHub недоступен). Дальше Windows Installer открывал
     * обрезанный MSI и сообщал «The cabinet file Data.cab is corrupt» — виноватым выглядел
     * установщик, хотя файл был недокачан (1.10.61).
     */
    internal fun checkDownloadedSize(downloaded: Long, expectedTotal: Long): String? = when {
        downloaded < 1024L -> "Загруженный файл слишком мал ($downloaded Б)"
        expectedTotal > 0L && downloaded < expectedTotal ->
            "загрузка оборвалась: получено $downloaded из $expectedTotal Б"
        else -> null
    }

    /**
     * Маршруты для запросов к GitHub, в порядке предпочтения.
     *
     * Обычный маршрут — как настроена сеть. Если поднят туннель, запрос уходит через выход WARP,
     * а GitHub адреса Cloudflare WARP придерживает: проверка обновлений и загрузка MSI перестают
     * работать, и обновиться получалось только с выключенным туннелем (1.10.67). Второй маршрут —
     * сокет, привязанный к адресу физической карты: пакеты уходят мимо туннеля, а TLS-проверка
     * остаётся обычной, без ослаблений.
     */
    private fun routeCandidates(physicalIp: String?, tunnelUp: Boolean = false): List<Pair<String, String?>> {
        val direct = physicalIp?.trim()?.takeIf { it.isNotEmpty() }
            ?.let { "напрямую, мимо туннеля ($it)" to it }
        val normal = "обычный маршрут" to null
        // При поднятом туннеле первым идёт прямой маршрут: обычный в этом случае почти наверняка
        // упрётся в отказ GitHub на адрес WARP, и ждать его таймаута незачем.
        return if (tunnelUp && direct != null) listOf(direct, normal) else listOfNotNull(normal, direct)
    }

    /** GET небольшого текста (JSON релизов, SHA256SUMS) с перебором маршрутов. */
    private fun routeGet(
        url: String,
        physicalIp: String?,
        log: (String) -> Unit,
        timeoutMs: Int = 8_000,
        tunnelUp: Boolean = false
    ): String? {
        var lastError: String? = null
        for ((label, bind) in routeCandidates(physicalIp, tunnelUp)) {
            try {
                val res = DirectHttps.getText(
                    url = url,
                    headers = mapOf("Accept" to "application/vnd.github+json"),
                    timeoutMs = timeoutMs,
                    bindIp = bind
                )
                if (res.status in 200..299) {
                    if (bind != null) log("GitHub: ответ получен напрямую, мимо туннеля")
                    return res.text()
                }
                lastError = "HTTP ${res.status}"
                log("GitHub ($label): HTTP ${res.status}")
            } catch (e: Exception) {
                lastError = e.message ?: e.javaClass.simpleName
                log("GitHub ($label): $lastError")
            }
        }
        return null
    }

    /**
     * Скачивание файла обновления: тот же перебор маршрутов, что и у проверки, плюс проверка
     * полноты (1.10.61) — обрезанный файл установщику не отдаём.
     */
    private fun downloadFileWithRedirects(
        url: String,
        targetFile: File,
        expectedSize: Long,
        onProgress: (Long, Long) -> Unit,
        physicalIp: String? = null,
        log: (String) -> Unit = {},
        tunnelUp: Boolean = false
    ): String? {
        var lastError: String? = null
        for ((label, bind) in routeCandidates(physicalIp, tunnelUp)) {
            runCatching { targetFile.delete() }
            try {
                val res = DirectHttps.download(
                    url = url,
                    target = targetFile,
                    headers = mapOf("Accept" to "application/octet-stream"),
                    timeoutMs = 25_000,
                    bindIp = bind,
                    onProgress = { got, total -> onProgress(got, if (total > 0L) total else expectedSize) }
                )
                if (res.status !in 200..299) {
                    lastError = "GitHub вернул HTTP ${res.status}"
                    log("Загрузка ($label): HTTP ${res.status}")
                    runCatching { targetFile.delete() }
                    continue
                }
                val reported = res.headers["content-length"]?.toLongOrNull() ?: 0L
                val expected = maxOf(expectedSize, reported)
                val sizeError = checkDownloadedSize(targetFile.length(), expected)
                if (sizeError != null) {
                    lastError = sizeError
                    log("Загрузка ($label): $sizeError")
                    runCatching { targetFile.delete() }
                    continue
                }
                if (bind != null) log("Загрузка обновления идёт напрямую, мимо туннеля")
                onProgress(targetFile.length(), maxOf(expected, targetFile.length()))
                return null
            } catch (e: Exception) {
                lastError = "${e.javaClass.simpleName}: ${e.message}"
                log("Загрузка ($label): $lastError")
                runCatching { targetFile.delete() }
            }
        }
        return lastError ?: "Не удалось скачать файл обновления"
    }
}
