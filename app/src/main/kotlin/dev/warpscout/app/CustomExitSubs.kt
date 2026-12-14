package dev.warpscout.app

import android.content.Context
import dev.warpscout.core.proxy.ProxyFetch
import dev.warpscout.core.proxy.ProxyLink
import java.io.File
import java.util.Base64
import java.util.UUID

/**
 * Подписки резервного выхода (этап «резервный выход»): человек даёт ссылку на подписку
 * (список vless/trojan от своего сервиса), приложение само скачивает список и держит его
 * свежим кнопкой «Обновить». Профили лежат в общем списке [CustomExitConfigs] с меткой sub=
 * (какая подписка их принесла): обновление подписки заменяет только свои профили и сохраняет
 * id выживших — назначения приложений («Туннелирование») при этом не слетают.
 */
object CustomExitSubs {
    private const val FILE_NAME = "custom-exit-subs.txt"
    private val encoder = Base64.getUrlEncoder().withoutPadding()
    private val decoder = Base64.getUrlDecoder()

    data class Sub(
        val id: String,
        val url: String,
        /** Когда последний раз обновлялась (мс); 0 — ещё ни разу. */
        val updatedAt: Long,
    )

    data class RefreshResult(
        /** Сколько профилей в подписке теперь. */
        val total: Int,
        /** Из них новых (добавлены сейчас). */
        val added: Int,
        /** Сколько своих профилей подписка убрала (сервер ушёл из списка). */
        val removed: Int,
        /** Сводка разбора (подошли/пропущены) — для журнала и человека. */
        val detail: String,
    )

    fun list(context: Context): List<Sub> {
        val file = File(context.filesDir, FILE_NAME)
        val raw = runCatching { if (file.isFile) file.readText() else "" }.getOrDefault("")
        return raw.lineSequence().mapNotNull { line ->
            val values = line.split(' ').mapNotNull { part ->
                val eq = part.indexOf('=')
                if (eq <= 0) null else part.substring(0, eq) to part.substring(eq + 1)
            }.toMap()
            val id = decode(values["id"].orEmpty())
            val url = decode(values["url"].orEmpty())
            if (id.isBlank() || url.isBlank()) null
            else Sub(id, url, values["at"].orEmpty().toLongOrNull() ?: 0L)
        }.toList()
    }

    fun add(context: Context, url: String): Sub {
        val clean = url.trim()
        list(context).firstOrNull { it.url == clean }?.let { return it }
        val sub = Sub(UUID.randomUUID().toString(), clean, 0L)
        saveAll(context, list(context) + sub)
        return sub
    }

    fun remove(context: Context, id: String) {
        saveAll(context, list(context).filterNot { it.id == id })
        // И профили этой подписки уходят вместе с ней.
        CustomExitConfigs.saveAll(context, CustomExitConfigs.load(context).filterNot { it.sub == id })
    }

    fun touch(context: Context, id: String, at: Long) {
        saveAll(context, list(context).map { if (it.id == id) it.copy(updatedAt = at) else it })
    }

    /**
     * Скачанное тело подписки [body] применить к списку профилей: выжившие сохраняют id
     * (назначения приложений не слетают), ушедшие удаляются, новые добавляются.
     */
    fun applyBody(context: Context, sub: Sub, body: String): RefreshResult {
        val parsed = ProxyFetch.parseSubscriptionBody(body)
        val all = CustomExitConfigs.load(context)
        val mine = all.filter { it.sub == sub.id }
        val others = all.filter { it.sub != sub.id }
        val byConf = mine.associateBy { it.config }
        val kept = ArrayList<CustomExitConfigs.Entry>()
        var added = 0
        for (cfg in parsed.configs) {
            val raw = renderLink(cfg)
            val existing = byConf[raw]
            if (existing != null) {
                kept += existing
            } else {
                kept += CustomExitConfigs.Entry(
                    id = UUID.randomUUID().toString(),
                    name = cfg.name.ifBlank { cfg.describe() },
                    config = raw,
                    sub = sub.id,
                )
                added++
            }
        }
        // REALITY parameters cannot be reconstructed from ProxyLink.Config; keep the original link.
        var realityAdded = 0
        for (raw in ProxyFetch.realityLinks(body) + ProxyFetch.shadowsocksLinks(body)) {
            if (runCatching { XrayLinks.outbound(raw) }.isFailure) continue
            val existing = byConf[raw]
            if (existing != null) kept += existing else {
                val name = runCatching { java.net.URLDecoder.decode(raw.substringAfter('#', ""), "UTF-8") }
                    .getOrDefault("").trim().ifBlank { if (XrayLinks.isShadowsocksLink(raw)) "Shadowsocks" else "VLESS REALITY" }
                kept += CustomExitConfigs.Entry(UUID.randomUUID().toString(), name, raw, sub.id)
                added++
            }
            realityAdded++
        }
        val removed = mine.count { m -> kept.none { it.id == m.id } }
        CustomExitConfigs.saveAll(context, others + kept)
        touch(context, sub.id, System.currentTimeMillis())
        return RefreshResult(kept.size, added, removed, "Профилей: ${kept.size}, из них Xray: $realityAdded")
    }

    /** Собрать каноническую ссылку из разобранного конфига (чтобы сравнение по строке было стабильным). */
    fun renderLink(cfg: ProxyLink.Config): String = buildString {
        append(
            when (cfg.proto) {
                ProxyLink.Proto.VLESS -> "vless://"
                ProxyLink.Proto.TROJAN -> "trojan://"
            }
        )
        append(cfg.secret).append('@')
        append(if (':' in cfg.host) "[${cfg.host}]" else cfg.host).append(':').append(cfg.port)
        val q = StringBuilder("?security=").append(if (cfg.tls) "tls" else "none")
        if (cfg.proto == ProxyLink.Proto.VLESS) q.append("&encryption=none")
        if (cfg.sni.isNotBlank()) q.append("&sni=").append(urlEncode(cfg.sni))
        if (cfg.insecure) q.append("&allowInsecure=1")
        append(q)
        if (cfg.name.isNotBlank()) append('#').append(urlEncode(cfg.name))
    }

    private fun urlEncode(s: String): String = runCatching {
        java.net.URLEncoder.encode(s, Charsets.UTF_8.name()).replace("+", "%20")
    }.getOrDefault(s)

    private fun saveAll(context: Context, subs: List<Sub>) {
        val text = subs.distinctBy { it.id }.joinToString("\n") { sub ->
            "id=${encode(sub.id)} url=${encode(sub.url)} at=${sub.updatedAt}"
        }
        runCatching {
            val target = File(context.filesDir, FILE_NAME)
            val tmp = File(context.filesDir, "$FILE_NAME.tmp")
            tmp.writeText(text)
            if (!tmp.renameTo(target)) {
                target.writeText(text)
                tmp.delete()
            }
        }
    }

    private fun encode(value: String): String = encoder.encodeToString(value.toByteArray(Charsets.UTF_8))
    private fun decode(value: String): String = runCatching { String(decoder.decode(value), Charsets.UTF_8) }.getOrDefault("")
}
