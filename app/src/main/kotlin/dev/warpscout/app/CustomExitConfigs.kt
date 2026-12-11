package dev.warpscout.app

import android.content.Context
import java.io.File
import java.util.Base64
import java.util.UUID

/** User-managed WireGuard/AmneziaWG profiles, independent from automatically ranked Wi-Fi/mobile exits. */
object CustomExitConfigs {
    private const val FILE_NAME = "custom-exits.txt"
    private const val SEPARATOR = "---"
    private val encoder = Base64.getUrlEncoder().withoutPadding()
    private val decoder = Base64.getUrlDecoder()

    data class Entry(
        val id: String,
        val name: String,
        val config: String,
        /** id подписки [CustomExitSubs], принёсшей профиль; "" — добавлен вручную. */
        val sub: String = "",
    )

    fun load(context: Context): List<Entry> {
        val file = File(context.filesDir, FILE_NAME)
        val raw = runCatching { if (file.isFile) file.readText() else "" }.getOrDefault("")
        return raw.split(Regex("(?m)^${Regex.escape(SEPARATOR)}$"))
            .mapNotNull(::parse)
            .distinctBy { it.id }
    }

    /** Save a new profile unless the exact config is already present; return the stored entry. */
    fun add(context: Context, name: String, config: String): Entry {
        val cleanConfig = config.trim()
        val existing = load(context).firstOrNull { it.config.trim() == cleanConfig }
        if (existing != null) return existing
        val entry = Entry(UUID.randomUUID().toString(), name.trim().ifBlank { "Свой конфиг" }, cleanConfig)
        saveAll(context, load(context) + entry)
        return entry
    }

    fun update(context: Context, entry: Entry) {
        val all = load(context)
        if (all.none { it.id == entry.id }) return
        saveAll(context, all.map { if (it.id == entry.id) entry.copy(name = entry.name.trim().ifBlank { "Свой конфиг" }, config = entry.config.trim()) else it })
    }

    fun remove(context: Context, id: String) {
        saveAll(context, load(context).filterNot { it.id == id })
    }

    fun saveAll(context: Context, entries: List<Entry>) {
        val text = entries.filter { it.id.isNotBlank() && it.config.isNotBlank() }
            .distinctBy { it.id }
            .joinToString("\n$SEPARATOR\n", transform = ::render)
        runCatching {
            val target = File(context.filesDir, FILE_NAME)
            val temporary = File(context.filesDir, "$FILE_NAME.tmp")
            temporary.writeText(text)
            if (!temporary.renameTo(target)) {
                target.writeText(text)
                temporary.delete()
            }
        }
    }

    /** Name a profile by its endpoint when one isn't supplied. */
    fun suggestedName(config: String): String {
        val peer = config.lineSequence().firstOrNull { it.trim().startsWith("Endpoint", ignoreCase = true) }
            ?.substringAfter('=')?.trim().orEmpty()
        return peer.ifBlank { "Свой конфиг" }
    }

    private fun render(entry: Entry): String = buildString {
        append("id=").append(encode(entry.id)).append('\n')
        append("name=").append(encode(entry.name)).append('\n')
        append("conf=").append(encode(entry.config)).append('\n')
        if (entry.sub.isNotBlank()) append("sub=").append(encode(entry.sub)).append('\n')
    }

    private fun parse(block: String): Entry? = runCatching {
        val values = block.lineSequence().mapNotNull { line ->
            val separator = line.indexOf('=')
            if (separator <= 0) null else line.substring(0, separator) to line.substring(separator + 1)
        }.toMap()
        val id = decode(values["id"].orEmpty())
        val config = decode(values["conf"].orEmpty())
        if (id.isBlank() || config.isBlank()) return@runCatching null
        Entry(id, decode(values["name"].orEmpty()).ifBlank { "Свой конфиг" }, config, decode(values["sub"].orEmpty()))
    }.getOrNull()

    private fun encode(value: String): String = encoder.encodeToString(value.toByteArray(Charsets.UTF_8))
    private fun decode(value: String): String = runCatching { String(decoder.decode(value), Charsets.UTF_8) }.getOrDefault("")
}
