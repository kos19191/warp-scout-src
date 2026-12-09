package dev.warpscout.app

import android.app.AlertDialog
import android.content.ContentValues
import android.content.Intent
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.Toast
import dev.warpscout.core.config.ConfTarget
import dev.warpscout.core.config.SplitRoutes
import dev.warpscout.core.config.WgConf
import dev.warpscout.core.crypto.Crypto
import dev.warpscout.core.keys.AccountStore
import dev.warpscout.core.keys.KeySource
import dev.warpscout.core.model.WarpAccount
import dev.warpscout.core.model.WarpConfig
import dev.warpscout.core.net.NetSettings
import dev.warpscout.core.net.WgProber
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/** Separate external profiles: never writes the application's active account or pinned endpoint. */
class MyConfigs(private val activity: MainActivity, private val prefs: Prefs, private val current: () -> WarpConfig) {
    private val vault = KeyVault(activity)
    private val storage = activity.getSharedPreferences("external_profiles_index", 0)
    private val alias = "external_profiles_v1"

    private fun read(): JSONObject = vault.getStrict(alias)?.let { JSONObject(it) } ?: JSONObject().put("next", 1).put("profiles", JSONArray())
    private fun save(data: JSONObject) {
        check(vault.putStrict(alias, data.toString())) { "Не удалось зашифровать профили в Android Keystore" }
    }
    private fun toast(text: String) = Toast.makeText(activity, text, Toast.LENGTH_LONG).show()
    private fun reportError(t: Throwable) { toast("Ошибка: ${t.message ?: t.javaClass.simpleName}") }
    private fun format(p: JSONObject): ConfTarget = runCatching { ConfTarget.valueOf(p.getString("target")) }.getOrDefault(ConfTarget.AMNEZIA)
    private fun digest(a: WarpAccount): String = MessageDigest.getInstance("SHA-256").digest(Crypto.unBase64(a.privateB64)).joinToString("") { "%02x".format(it.toInt() and 255) }

    fun show() {
        val data = try { read() } catch (t: Throwable) { reportError(t); return }
        val profiles = data.getJSONArray("profiles")
        val labels = mutableListOf("＋ Создать конфиг")
        for (i in 0 until profiles.length()) {
            val p = profiles.getJSONObject(i)
            val variants = p.getJSONArray("variants")
            val points = (0 until variants.length()).joinToString(" · ") { n ->
                val v = variants.getJSONObject(n)
                "${v.getString("kind")}: ${WgConf.toWarpConfig("", v.getString("conf"))?.endpoint?.render() ?: "?"}"
            }
            labels += "WARP${p.getInt("number")} · ${p.optString("label")} · $points"
        }
        AlertDialog.Builder(activity).setTitle("Мои конфиги")
            .setItems(labels.toTypedArray()) { _, which -> if (which == 0) create() else profileMenu(profiles.getJSONObject(which - 1)) }
            .setNegativeButton("Закрыть", null).show()
    }

    private fun create() {
        if (current().account.peerPublicB64.trim() != dev.warpscout.core.net.WarpDefaults.WARP_PEER_PUBLIC) {
            toast("Создание профилей пока поддерживает только WARP, не сторонний сервер"); return
        }
        // Android's AlertDialog displays the message instead of the item list when both are set.
        // Use buttons so the explanation and both choices are visible together.
        AlertDialog.Builder(activity).setTitle("Ключ для нового конфига")
            .setMessage("Отдельный ключ предпочтителен для другого устройства. Текущий ключ может конфликтовать при одновременном использовании. Новый ключ выдаёт сторонний генератор, который видит его приватную часть.")
            .setPositiveButton("Новый ключ") { _, _ -> chooseTarget(true) }
            .setNeutralButton("Ключ приложения") { _, _ -> chooseTarget(false) }
            .setNegativeButton("Отмена", null).show()
    }

    private fun chooseTarget(fresh: Boolean) {
        val targets = arrayOf(ConfTarget.AMNEZIA, ConfTarget.WIREGUARD, ConfTarget.CLASH)
        AlertDialog.Builder(activity).setTitle("Клиент")
            .setItems(targets.map { it.title }.toTypedArray()) { _, i ->
                chooseRoutes { allowed -> choosePoints(fresh, targets[i], allowed) }
            }
            .setNegativeButton("Назад") { _, _ -> create() }.show()
    }

    /** Choose a snapshot of routes without changing the application's tunnel or global export setting. */
    private fun chooseRoutes(onPick: (String) -> Unit) {
        val selected = runCatching { prefs.exportAllowedIpsValue(true) }.getOrElse { reportError(it); return }
        val full = runCatching { prefs.exportAllowedIpsValue(false) }.getOrElse { reportError(it); return }
        val prefixes = SplitRoutes.prefixesOf(selected)
        val isFull = prefixes.isNotEmpty() && prefixes.all { it == "0.0.0.0/0" || it == "::/0" }
        val detail = if (isFull) "сейчас весь трафик" else "${prefixes.size} подсетей"
        val labels = arrayOf(
            "Выбранные маршруты ($detail)",
            "Весь трафик ($full)"
        )
        AlertDialog.Builder(activity).setTitle("AllowedIPs для этого конфига")
            .setItems(labels) { _, which -> onPick(if (which == 0) selected else full) }
            .setNegativeButton("Отмена", null).show()
    }

    private fun withRoutes(cfg: WarpConfig, allowed: String): WarpConfig = cfg.copy(
        allowedIps = allowed,
        comments = cfg.comments.filterNot { it.startsWith("экспорт AllowedIPs:") || it.startsWith("каналы:") }
    )

    private data class Point(val kind: String, val cfg: WarpConfig, val description: String)
    private fun points(allowed: String? = null): List<Point> {
        val base = current().let { if (allowed == null) it else withRoutes(it, allowed) }
        val result = mutableListOf(Point("cur", base, "Текущая: ${base.endpoint.render()} · ${base.junk.name}"))
        for ((group, kind, label) in listOf(Triple(ConfigShortlist.GROUP_WIFI, "wifi", "Wi-Fi"), Triple(ConfigShortlist.GROUP_MOBILE, "mob", "Мобильная"))) {
            ConfigShortlist.forGroup(activity, group).forEachIndexed { index, e ->
                val cfg = ConfigShortlist.config(e) ?: return@forEachIndexed
                // Keep routes, DNS, account and MTU from current settings; preserve endpoint and noise together.
                val variant = base.copy(endpoint = cfg.endpoint, junk = cfg.junk)
                result += Point(kind + (index + 1), variant, "$label ${index + 1}: ${cfg.endpoint.render()} · ${cfg.junk.name}" + if (e.handshakeOnly) " · только handshake" else "")
            }
        }
        return result
    }

    private fun choosePoints(fresh: Boolean, target: ConfTarget, allowed: String) {
        val choices = try { points(allowed) } catch (t: Throwable) { reportError(t); return }
        val labels = choices.map { it.description } + "Свой Endpoint (шум текущего конфига)"
        val selected = BooleanArray(labels.size); selected[0] = true
        AlertDialog.Builder(activity).setTitle("Точки для экспорта (несколько — ZIP)")
            .setMultiChoiceItems(labels.toTypedArray(), selected) { _, which, checked -> selected[which] = checked }
            .setPositiveButton("Далее") { _, _ ->
                val chosen = choices.filterIndexed { i, _ -> selected[i] }.toMutableList()
                if (selected.last()) {
                    val input = EditText(activity).apply { hint = "host:port"; setSingleLine() }
                    AlertDialog.Builder(activity).setTitle("Свой Endpoint").setView(input)
                        .setPositiveButton("Далее") { _, _ ->
                            try {
                                val ep = WgConf.parseEndpoint(input.text.toString().trim())
                                chosen += Point("own", withRoutes(current().copy(endpoint = ep), allowed), "Свой")
                                labelAndCreate(fresh, target, chosen)
                            } catch (t: Throwable) { reportError(t) }
                        }.setNegativeButton("Отмена", null).show()
                } else labelAndCreate(fresh, target, chosen)
            }.setNegativeButton("Отмена", null).show()
    }

    private fun labelAndCreate(fresh: Boolean, target: ConfTarget, chosen: List<Point>) {
        if (chosen.isEmpty()) { toast("Выберите хотя бы одну точку"); return }
        val input = EditText(activity).apply { hint = "Например, мама (необязательно)"; setSingleLine() }
        AlertDialog.Builder(activity).setTitle("Название для списка").setView(input)
            .setPositiveButton("Создать") { _, _ ->
                val label = input.text.toString().trim().take(60)
                if (!fresh) { createProfile(current().account, target, chosen, label, false); return@setPositiveButton }
                toast("Получаем отдельный аккаунт WARP…")
                Thread {
                    val result = runCatching {
                        // Explicit isolated store: never replace the vault account used by the app.
                        val store = object : AccountStore { override fun load(): String? = null; override fun save(raw: String) {} }
                        val account = KeySource(store = store).fetchFresh()
                        require(account.privateB64 != current().account.privateB64) { "Генератор вернул текущий ключ; новый профиль не создан" }
                        account
                    }
                    activity.runOnUiThread { result.onSuccess { createProfile(it, target, chosen, label, true) }.onFailure { reportError(it) } }
                }.start()
            }.setNegativeButton("Отмена", null).show()
    }

    private fun createProfile(account: WarpAccount, target: ConfTarget, chosen: List<Point>, label: String, fresh: Boolean) {
        try {
            require(KeySource.looksLikeCurve25519(account.privateB64) && KeySource.looksLikeCurve25519(account.peerPublicB64)) { "Некорректный ключ аккаунта" }
            val data = read(); val profiles = data.getJSONArray("profiles"); val hash = digest(account)
            if ((0 until profiles.length()).any { profiles.getJSONObject(it).optString("fingerprint") == hash }) {
                toast("Этот ключ уже есть в «Моих конфигах». Используйте существующий профиль."); return
            }
            // Counter is persisted separately so removing a profile never reuses its number.
            val keyNumbers = data.optJSONObject("keys") ?: JSONObject().also { data.put("keys", it) }
            val number = if (keyNumbers.has(hash)) keyNumbers.getInt(hash) else maxOf(data.optInt("next", 1), storage.getInt("next", 1))
            check(number <= 99999) { "Закончились номера профилей" }
            val variants = JSONArray()
            chosen.forEach { point -> variants.put(JSONObject().put("kind", point.kind).put("conf", WgConf.render(point.cfg.copy(account = account), ConfTarget.AMNEZIA))) }
            val p = JSONObject().put("number", number).put("fingerprint", hash).put("label", label)
                .put("created", System.currentTimeMillis()).put("target", target.name).put("fresh", fresh).put("variants", variants)
            profiles.put(p); keyNumbers.put(hash, number)
            val next = maxOf(number + 1, data.optInt("next", 1), storage.getInt("next", 1))
            data.put("next", next); save(data)
            check(storage.edit().putInt("next", next).commit()) { "Не удалось сохранить счётчик" }
            toast("Создан WARP$number"); profileMenu(p)
        } catch (t: Throwable) { reportError(t) }
    }

    private fun profileMenu(p: JSONObject) {
        val date = SimpleDateFormat("dd.MM.yyyy HH:mm", Locale.getDefault()).format(Date(p.optLong("created")))
        AlertDialog.Builder(activity).setTitle("WARP${p.getInt("number")} · ${p.optString("label")}\n$date · ${format(p).title}\n" + if (p.optBoolean("fresh")) "Отдельный аккаунт" else "Ключ приложения")
            .setItems(arrayOf("Сохранить в Загрузки", "Поделиться файлом", "Маршруты AllowedIPs", "Обновить точки из подборов", "Проверить точки на текущей сети", "Удалить")) { _, which ->
                when (which) {
                    0 -> export(p, false)
                    1 -> export(p, true)
                    2 -> chooseRoutes { allowed -> updateRoutes(p, allowed) }
                    3 -> updatePoints(p)
                    4 -> testPoints(p)
                    5 -> AlertDialog.Builder(activity).setMessage("Удалить профиль из приложения? Уже отправленные файлы останутся действительными.")
                        .setPositiveButton("Удалить") { _, _ -> remove(p.getInt("number")) }.setNegativeButton("Отмена", null).show()
                }
            }.setNegativeButton("Назад") { _, _ -> show() }.show()
    }

    private fun replace(p: JSONObject?) {
        val data = read(); val arr = data.getJSONArray("profiles"); val result = JSONArray()
        for (i in 0 until arr.length()) {
            val old = arr.getJSONObject(i)
            if (old.getInt("number") == p?.getInt("number")) result.put(p) else result.put(old)
        }
        data.put("profiles", result); save(data)
    }
    private fun remove(number: Int) {
        try {
            val data = read(); val arr = data.getJSONArray("profiles"); val result = JSONArray()
            for (i in 0 until arr.length()) if (arr.getJSONObject(i).getInt("number") != number) result.put(arr.getJSONObject(i))
            data.put("profiles", result); save(data); show()
        } catch (t: Throwable) { reportError(t) }
    }

    private fun updateRoutes(p: JSONObject, allowed: String) {
        try {
            val old = p.getJSONArray("variants")
            val updated = JSONArray()
            for (i in 0 until old.length()) {
                val item = old.getJSONObject(i)
                val cfg = WgConf.toWarpConfig("export", item.getString("conf")) ?: error("Повреждён профиль")
                updated.put(JSONObject().put("kind", item.getString("kind"))
                    .put("conf", WgConf.render(withRoutes(cfg, allowed), ConfTarget.AMNEZIA)))
            }
            p.put("variants", updated)
            replace(p)
            toast("Маршруты обновлены. Ранее выгруженные файлы не изменены.")
            profileMenu(p)
        } catch (t: Throwable) { reportError(t) }
    }

    private fun updatePoints(p: JSONObject) {
        try {
            val candidates = points(); val old = p.getJSONArray("variants"); val updated = JSONArray(); var changed = 0
            for (i in 0 until old.length()) {
                val item = old.getJSONObject(i); val kind = item.getString("kind")
                val newer = candidates.firstOrNull { it.kind == kind }
                val cfg = WgConf.toWarpConfig("export", item.getString("conf")) ?: error("Повреждён профиль")
                val next = if (newer != null && kind != "own") { changed++; cfg.copy(endpoint = newer.cfg.endpoint, junk = newer.cfg.junk) } else cfg
                updated.put(JSONObject().put("kind", kind).put("conf", WgConf.render(next, ConfTarget.AMNEZIA)))
            }
            p.put("variants", updated); replace(p); toast("Обновлено точек: $changed. Ранее выгруженные файлы не изменены."); profileMenu(p)
        } catch (t: Throwable) { reportError(t) }
    }

    private fun testPoints(p: JSONObject) {
        if (!p.optBoolean("fresh")) { toast("Проверка общего ключа отключена: она может нарушить активное подключение."); return }
        AlertDialog.Builder(activity).setMessage("Проверка создаёт рукопожатие с этим ключом и может мешать устройству, где профиль сейчас включён. Продолжить?")
            .setPositiveButton("Проверить") { _, _ ->
                toast("Проверяем handshake через активную сеть (возможно, через VPN)…")
                Thread {
                    val result = runCatching {
                        val variants = p.getJSONArray("variants")
                        (0 until variants.length()).joinToString("\n") { i ->
                            val v = variants.getJSONObject(i); val cfg = WgConf.toWarpConfig("test", v.getString("conf")) ?: error("Повреждён профиль")
                            val junk = if (format(p) == ConfTarget.WIREGUARD) null else cfg.junk
                            val probe = WgProber(NetSettings(attempts = 2)).probe(cfg.endpoint, cfg.account, Crypto.unBase64(cfg.account.peerPublicB64), junk)
                            "${v.getString("kind")}: " + if (probe.accepted) "handshake подтверждён" else "не подтверждён (${probe.stats.bestVerdict})"
                        }
                    }
                    activity.runOnUiThread { result.onSuccess { AlertDialog.Builder(activity).setTitle("Проверка: данные не проверялись").setMessage(it).setPositiveButton("OK", null).show() }.onFailure { reportError(it) } }
                }.start()
            }.setNegativeButton("Отмена", null).show()
    }

    private fun export(p: JSONObject, share: Boolean) {
        try {
            val variants = p.getJSONArray("variants"); val target = format(p); val number = p.getInt("number")
            val files = (0 until variants.length()).map { i ->
                val v = variants.getJSONObject(i); val cfg = WgConf.toWarpConfig("WARP$number", v.getString("conf")) ?: error("Повреждён профиль")
                val suffix = if (variants.length() == 1) "" else "-${v.getString("kind")}" 
                "WARP$number$suffix.${target.extension}" to WgConf.render(cfg, target).toByteArray(Charsets.UTF_8)
            }
            val name: String; val bytes: ByteArray
            if (files.size == 1) { name = files[0].first; bytes = files[0].second }
            else {
                name = "WARP$number.zip"; val out = ByteArrayOutputStream()
                ZipOutputStream(out).use { zip -> files.forEach { (n, b) -> zip.putNextEntry(ZipEntry(n)); zip.write(b); zip.closeEntry() } }
                bytes = out.toByteArray()
            }
            if (share) {
                val file = File(ConfigFiles.dir(activity, "configs"), name); file.writeBytes(bytes)
                activity.startActivity(ConfigFiles.shareIntent(activity, file))
            } else {
                toast("Сохранено: ${saveDownload(name, bytes)}")
            }
        } catch (t: Throwable) { reportError(t) }
    }

    private fun saveDownload(name: String, bytes: ByteArray): String {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val resolver = activity.contentResolver
            val values = ContentValues().apply { put(MediaStore.Downloads.DISPLAY_NAME, name); put(MediaStore.Downloads.MIME_TYPE, if (name.endsWith(".zip")) "application/zip" else "application/octet-stream"); put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS); put(MediaStore.Downloads.IS_PENDING, 1) }
            val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values) ?: error("Не удалось создать файл")
            try {
                (resolver.openOutputStream(uri) ?: error("Не удалось открыть файл")).use { it.write(bytes) }
                values.clear(); values.put(MediaStore.Downloads.IS_PENDING, 0)
                check(resolver.update(uri, values, null, null) > 0) { "Не удалось завершить запись" }
            } catch (t: Throwable) { resolver.delete(uri, null, null); throw t }
            return "Загрузки/$name"
        } else {
            val dir = activity.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS) ?: error("Нет каталога загрузок приложения")
            File(dir, name).writeBytes(bytes)
            return File(dir, name).absolutePath
        }
    }
}
