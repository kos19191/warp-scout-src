package dev.warpscout.core.proxy

/**
 * Подписки и подборки прокси-ссылок (1.10.52.13, этап «резервный выход»).
 *
 * Подписка — это текст: либо построчный список ссылок (vless://, trojan://, …), либо тот же
 * список целиком в base64 (так отдают v2ray-подписки). Здесь — только разбор текста в список
 * рабочих конфигов; сеть и проверка живости — снаружи ([ProxyProbe]).
 *
 * Что попадает в список, решает [ProxyLink]: vless (tls|none, голый TCP) и trojan; reality/flow,
 * ws/grpc, hy2/tuic, ss отбрасываются с причинами — в итоге считаем, сколько и почему пропущено,
 * чтобы честно сказать человеку («из 700 ссылок подошли 250»).
 */
object ProxyFetch {

    data class Parsed(
        /** Подошедшие конфиги (дубли по host:port:secret схлопнуты), в порядке списка. */
        val configs: List<ProxyLink.Config>,
        /** Сколько строк выглядели как ссылка, но были отброшены (reality, grpc, ss, …). */
        val rejected: Int,
        /** Главные причины отбраковки: короткая причина → сколько ссылок. */
        val reasons: Map<String, Int>,
    )

    /**
     * REALITY-ссылки сохраняем целиком: параметры flow, public key и short ID нельзя
     * восстановить из ограниченного Config. Это только извлечение, не проверка работы.
     * Вызвавший код обязан проверить ссылку Xray и проверить соединение до сохранения
     * автоматически найденного профиля.
     */
    fun realityLinks(body: String): List<String> {
        val result = LinkedHashSet<String>()
        for (line in decodeIfBase64(body).lineSequence()) {
            val clean = line.trim().removePrefix("\uFEFF")
            if (clean.startsWith("#") || clean.startsWith("//")) continue
            for (token in clean.split(Regex("\\s+"))) {
                val value = token.replace("&amp;", "&")
                if (!value.startsWith("vless://", ignoreCase = true)) continue
                val query = value.substringBefore('#').substringAfter('?', "")
                if (query.split('&').any {
                        it.substringBefore('=').equals("security", ignoreCase = true) &&
                            it.substringAfter('=', "").equals("reality", ignoreCase = true)
                    }) result.add(value)
            }
        }
        return result.toList()
    }

    /** Shadowsocks links are retained verbatim for validation by Xray. */
    fun shadowsocksLinks(body: String): List<String> {
        val links = LinkedHashSet<String>()
        for (line in decodeIfBase64(body).lineSequence()) {
            val clean = line.trim().removePrefix("\uFEFF")
            if (clean.startsWith("#") || clean.startsWith("//")) continue
            clean.split(Regex("\\s+")).filterTo(links) { it.startsWith("ss://", ignoreCase = true) }
        }
        return links.toList()
    }

    /** Разобрать тело подписки: plain-текст или base64-блоб построчного списка. */
    fun parseSubscriptionBody(body: String): Parsed {
        val text = decodeIfBase64(body)
        val configs = ArrayList<ProxyLink.Config>()
        val seen = HashSet<String>()
        var rejected = 0
        val reasons = LinkedHashMap<String, Int>()
        for (rawLine in text.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("//") || line.startsWith("#")) continue
            // В подборках попадается несколько ссылок в строке через пробел.
            for (token in line.split(Regex("\\s+"))) {
                if (!ProxyLink.looksLike(token)) continue
                when (val r = ProxyLink.parse(token)) {
                    is ProxyLink.Result.Ok -> {
                        val key = "${r.cfg.proto}|${r.cfg.secret}|${r.cfg.host}|${r.cfg.port}"
                        if (seen.add(key)) configs += r.cfg
                    }
                    is ProxyLink.Result.Bad -> {
                        rejected++
                        val short = r.why.substringBefore('—').substringBefore('(').trim().take(40)
                        reasons[short] = (reasons[short] ?: 0) + 1
                    }
                }
            }
        }
        return Parsed(configs, rejected, reasons)
    }

    /** Тело целиком в base64 (подписки v2ray) → раскодировать; иначе вернуть как есть. */
    private fun decodeIfBase64(body: String): String {
        val t = body.trim()
        if (t.isEmpty() || t.contains("://")) return body
        // base64-блоб: только алфавит base64 (+ переносы), длина кратна 4 с паддингом.
        val compact = t.filter { !it.isWhitespace() }
        if (compact.isEmpty() || compact.length % 4 != 0) return body
        if (!compact.all { it.isLetterOrDigit() || it == '+' || it == '/' || it == '=' || it == '-' || it == '_' }) return body
        val decoded = runCatching {
            String(java.util.Base64.getDecoder().decode(compact), Charsets.UTF_8)
        }.getOrElse {
            runCatching {
                String(java.util.Base64.getUrlDecoder().decode(compact), Charsets.UTF_8)
            }.getOrNull()
        } ?: return body
        return if (decoded.contains("://")) decoded else body
    }

    /** Одна строка-итог для человека: «подошли 12 из 700 (пропущены: reality 358, grpc 62)». */
    fun summary(p: Parsed): String = buildString {
        append("подошли ").append(p.configs.size)
        if (p.rejected > 0) {
            append(", пропущены ").append(p.rejected)
            val top = p.reasons.entries.sortedByDescending { it.value }.take(3)
            if (top.isNotEmpty()) append(": ").append(top.joinToString(", ") { "${it.key} ${it.value}" })
        }
    }
}
