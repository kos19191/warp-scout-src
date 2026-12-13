package dev.warpscout.core.proxy

/**
 * TCP-выходы из ссылок (1.10.52.13, этап 2): vless:// и trojan:// как «свой выход» приложения.
 *
 * Зачем. WireGuard/AmneziaWG — UDP; в сетях с белыми списками UDP до чужих серверов мёртв
 * (этап 1 научился это диагностировать). VLESS+TLS и Trojan — TCP на 443 порт, снаружи
 * неотличимы от HTTPS, поэтому живут там, где WG лежит. Ссылка сохраняется в «Моих конфигах»
 * как обычный профиль; приложение (или «весь трафик») назначается ему как своему выходу.
 *
 * Что берём в этап 2 — осознанно узко, чтобы рукав был надёжным:
 *  • VLESS по голому TCP: security=tls (TLS от сервера) или none (без шифрования — для отладки),
 *    без flow (Vision — вместе с REALITY, этап 4);
 *  • Trojan по TLS (у него TLS — часть протокола).
 *
 * Что отклоняем с понятной причиной (не молча «не разобрался»):
 *  • security=reality — этап 4 (нужен свой X25519-обмен по чужому хелло);
 *  • type/network=ws/grpc/httpupgrade — другой транспорт поверх TCP, отдельная работа;
 *  • hysteria2/tuic — это QUIC/UDP: под белым списком мертвы, смысла добавлять нет;
 *  • ss:// — шифрованный TCP без TLS, тоже отдельная работа.
 */
object ProxyLink {

    enum class Proto { VLESS, TROJAN }

    data class Config(
        val proto: Proto,
        /** uuid (VLESS) или пароль (Trojan) — как в ссылке. */
        val secret: String,
        val host: String,
        val port: Int,
        val tls: Boolean,
        /** Имя для TLS SNI и проверки сертификата; пусто — [host]. */
        val sni: String,
        val insecure: Boolean,
        /** Название из #fragment ссылки; пусто — нет. */
        val name: String,
    ) {
        /** «vless example.com:443» — для журнала и названий профиля. */
        /** Куда смотрит выход: endpoint для WG, для прокси — vless/trojan + хост. */
    fun describe(): String = when (proto) {
        Proto.VLESS, Proto.TROJAN -> "${proto.name.lowercase()} ${renderEndpoint()}"
    }

    /** host:port, IPv6 в скобках — как Endpoint.render(). */
    fun renderEndpoint(): String =
        if (':' in host) "[$host]:$port" else "$host:$port"
    }

    sealed class Result {
        data class Ok(val cfg: Config) : Result()
        data class Bad(val why: String) : Result()
    }

    /** Текст похож на прокси-ссылку (любую, даже неподдерживаемую) — тогда WG-разбор не пробуем. */
    fun looksLike(text: String): Boolean {
        val t = text.trim().removePrefix("\uFEFF")
        return listOf("vless://", "trojan://", "hysteria2://", "hy2://", "tuic://", "ss://")
            .any { t.startsWith(it, ignoreCase = true) }
    }

    fun parse(text: String): Result {
        val clean = text.trim().removePrefix("\uFEFF")
        val sep = clean.indexOf("://")
        val t = if (sep >= 0) clean.substring(0, sep).lowercase() + clean.substring(sep) else clean
        return when {
            t.startsWith("vless://") -> parseVless(t)
            t.startsWith("trojan://") -> parseTrojan(t)
            t.startsWith("hysteria2://") || t.startsWith("hy2://") || t.startsWith("tuic://") ->
                Result.Bad("QUIC/UDP пока не поддерживается")
            t.startsWith("ss://") ->
                Result.Bad("Shadowsocks пока не поддерживается")
            else -> Result.Bad("неизвестная ссылка: ждём vless:// или trojan://")
        }
    }

    // -------------------------------------------------------------------------- разбор

    private class Url(
        val user: String,
        val host: String,
        val port: Int,
        val query: Map<String, String>,
        val name: String,
    )

    /** user@host:port?query#fragment; хост может быть [ipv6]. */
    private fun parseUrl(t: String, scheme: String): Url? {
        var rest = t.removePrefix(scheme)
        val name = rest.substringAfter('#', "").let { urlDecode(it) }
        rest = rest.substringBefore('#')
        val queryText = rest.substringAfter('?', "").replace("&amp;", "&") // публичные подборки отдают HTML-сущности
        rest = rest.substringBefore('?')
        val at = rest.lastIndexOf('@')
        if (at < 0) return null
        val user = urlDecode(rest.substring(0, at))
        // Стандартная запись URI допускает пустой путь «/» перед ? или #.
        // Непустой путь пока не поддерживается: его нельзя молча отбросить.
        val hostPort = rest.substring(at + 1).removeSuffix("/")
        val host: String
        val port: Int
        if (hostPort.startsWith("[")) {
            val close = hostPort.indexOf(']')
            if (close < 0) return null
            host = hostPort.substring(1, close)
            port = hostPort.substring(close + 1).removePrefix(":").toIntOrNull() ?: return null
        } else {
            val colon = hostPort.lastIndexOf(':')
            if (colon < 0) return null
            host = hostPort.substring(0, colon)
            port = hostPort.substring(colon + 1).toIntOrNull() ?: return null
        }
        if (user.isEmpty() || host.isEmpty() || port !in 1..65535) return null
        val query = queryText.split('&').mapNotNull { pair ->
            if (pair.isBlank()) null
            else {
                val eq = pair.indexOf('=')
                if (eq < 0) urlDecode(pair) to ""
                else urlDecode(pair.substring(0, eq)) to urlDecode(pair.substring(eq + 1))
            }
        }.toMap()
        return Url(user, host, port, query, name)
    }

    private fun urlDecode(s: String): String = runCatching {
        java.net.URLDecoder.decode(s, Charsets.UTF_8.name())
    }.getOrDefault(s)

    private fun commonChecks(u: Url): String? {
        val net = u.query["type"] ?: u.query["network"] ?: "tcp"
        if (net.isNotEmpty() && net != "tcp") {
            return "транспорт «$net» пока не поддерживается — только голый TCP (этап 2)"
        }
        // mode=gun — это gRPC без явного type=grpc (так пишут часть подборок).
        val headerType = u.query["headerType"].orEmpty()
        if (headerType.isNotEmpty() && !headerType.equals("none", ignoreCase = true)) {
            return "маскировка «$headerType» пока не поддерживается"
        }
        if (u.query["mode"] == "gun") {
            return "транспорт «grpc» пока не поддерживается — только голый TCP (этап 2)"
        }
        return null
    }

    private fun parseVless(t: String): Result {
        val u = parseUrl(t, "vless://") ?: return Result.Bad("ссылка vless не разбирается")
        if (!VLESS_UUID.matches(u.user)) return Result.Bad("в ссылке vless нет uuid пользователя")
        commonChecks(u)?.let { return Result.Bad(it) }
        val security = (u.query["security"] ?: "none").lowercase()
        if (security == "reality" || security == "xtls") {
            return Result.Bad("REALITY — следующий этап (этап 4); пока только security=tls")
        }
        if (security != "tls" && security != "none") {
            return Result.Bad("security=«$security» не знаем — только tls или none")
        }
        val flow = u.query["flow"].orEmpty()
        if (flow.isNotEmpty()) return Result.Bad("flow=«$flow» (Vision) — вместе с REALITY, этап 4")
        val encryption = u.query["encryption"].orEmpty()
        if (encryption.isNotEmpty() && encryption != "none") {
            return Result.Bad("encryption=«$encryption» не знаем — у VLESS только none")
        }
        return Result.Ok(
            Config(
                proto = Proto.VLESS,
                secret = u.user,
                host = u.host,
                port = u.port,
                tls = security == "tls",
                sni = u.query["sni"] ?: u.query["peer"] ?: "",
                insecure = allowInsecure(u),
                name = u.name,
            )
        )
    }

    /** allowInsecure=1/true (и вариант allow_insecure у trojan-ссылок). */
    private fun allowInsecure(u: Url): Boolean =
        u.query["allowInsecure"] in setOf("1", "true") || u.query["allow_insecure"] in setOf("1", "true")

    private fun parseTrojan(t: String): Result {
        val u = parseUrl(t, "trojan://") ?: return Result.Bad("ссылка trojan не разбирается")
        commonChecks(u)?.let { return Result.Bad(it) }
        // У Trojan TLS — часть протокола; security=none не бывает.
        val security = (u.query["security"] ?: "tls").lowercase()
        if (security != "tls") return Result.Bad("у trojan всегда TLS; security=«$security» не бывает")
        return Result.Ok(
            Config(
                proto = Proto.TROJAN,
                secret = u.user,
                host = u.host,
                port = u.port,
                tls = true,
                sni = u.query["sni"] ?: u.query["peer"] ?: "",
                insecure = allowInsecure(u),
                name = u.name,
            )
        )
    }

    private val VLESS_UUID = Regex("^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$")
}
