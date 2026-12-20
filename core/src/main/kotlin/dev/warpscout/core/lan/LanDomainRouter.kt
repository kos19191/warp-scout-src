package dev.warpscout.core.lan

import dev.warpscout.core.lists.AllowLists
import dev.warpscout.core.lists.ListStore
import dev.warpscout.core.tunnel.ExitRouter
import java.net.InetAddress

/**
 * Доменно-подсетевой маршрутизатор для локального LAN-прокси.
 *
 * Приоритет в режиме [LanProxyConfig.MODE_CONFIG]:
 * 1. Локальные / приватные адреса и голые имена без точки — всегда [Decision.DIRECT].
 * 2. Прямые списки (`directDomains` / `directCidrs`) — всегда [Decision.DIRECT].
 * 3. В режиме [LanProxyConfig.EXIT_AUTO]: если цель в `secondDomains` / `secondCidrs` и второй выход
 *    поднят — [Decision.SECOND] (иначе [Decision.WARP]); если в `proxyDomains` / `proxyCidrs` — [Decision.WARP].
 * 4. В режимах [LanProxyConfig.EXIT_WARP] / [LanProxyConfig.EXIT_OPERA] / [LanProxyConfig.EXIT_SECOND]:
 *    если цель в `proxyDomains` / `secondDomains` (или соответствующих CIDR) — идёт в выбранный выход.
 * 5. Всё остальное — [Decision.DIRECT].
 *
 * В режиме [LanProxyConfig.MODE_ALL] все не-локальные цели идут в выбранный выход (при `EXIT_AUTO`:
 * домены второго выхода → `SECOND` если поднят, иначе `WARP`).
 */
class LanDomainRouter(
    val proxyDomains: Set<String> = emptySet(),
    val directDomains: Set<String> = emptySet(),
    val secondDomains: Set<String> = emptySet(),
    proxyCidrs: List<String> = emptyList(),
    directCidrs: List<String> = emptyList(),
    secondCidrs: List<String> = emptyList(),
) {
    enum class Decision { DIRECT, WARP, OPERA, SECOND }

    private val proxyCidrRouter: ExitRouter? = buildCidrRouter(proxyCidrs)
    private val directCidrRouter: ExitRouter? = buildCidrRouter(directCidrs)
    private val secondCidrRouter: ExitRouter? = buildCidrRouter(secondCidrs)

    val isEmpty: Boolean
        get() = proxyDomains.isEmpty() && directDomains.isEmpty() && secondDomains.isEmpty() &&
            proxyCidrRouter == null && directCidrRouter == null && secondCidrRouter == null

    fun decide(
        rawHost: String,
        config: LanProxyConfig,
        hasSecondExit: Boolean,
    ): Decision {
        val host = normalizeHost(rawHost)
        if (host.isEmpty()) return Decision.DIRECT
        val ipBytes = parseIpLiteral(host)
        if (ipBytes != null) {
            if (isPrivateOrLocalBytes(ipBytes)) return Decision.DIRECT
            return decideExternal(
                isDirect = directCidrRouter?.route(ipBytes) == 1,
                isSecond = secondCidrRouter?.route(ipBytes) == 1,
                isProxy = proxyCidrRouter?.route(ipBytes) == 1,
                config = config,
                hasSecondExit = hasSecondExit,
            )
        }
        // Одиночные имена без точки (localhost, printer, router) и .local / .lan / .home.arpa — локальные.
        if ('.' !in host || host.endsWith(".local") || host.endsWith(".lan") || host.endsWith(".internal") || host.endsWith(".home.arpa")) {
            return Decision.DIRECT
        }
        return decideExternal(
            isDirect = matchesSuffix(host, directDomains),
            isSecond = matchesSuffix(host, secondDomains),
            isProxy = matchesSuffix(host, proxyDomains),
            config = config,
            hasSecondExit = hasSecondExit,
        )
    }

    private fun decideExternal(
        isDirect: Boolean,
        isSecond: Boolean,
        isProxy: Boolean,
        config: LanProxyConfig,
        hasSecondExit: Boolean,
    ): Decision {
        val mode = LanProxyConfig.normalizeMode(config.mode)
        val exit = LanProxyConfig.normalizeExit(config.exit)
        if (mode == LanProxyConfig.MODE_ALL) {
            return when (exit) {
                LanProxyConfig.EXIT_WARP -> Decision.WARP
                LanProxyConfig.EXIT_OPERA -> Decision.OPERA
                LanProxyConfig.EXIT_SECOND -> Decision.SECOND
                else -> if (isSecond && hasSecondExit) Decision.SECOND else Decision.WARP
            }
        }
        if (isDirect) return Decision.DIRECT
        if (!isProxy && !isSecond) return Decision.DIRECT
        return when (exit) {
            LanProxyConfig.EXIT_WARP -> Decision.WARP
            LanProxyConfig.EXIT_OPERA -> Decision.OPERA
            LanProxyConfig.EXIT_SECOND -> Decision.SECOND
            else -> if (isSecond && hasSecondExit) Decision.SECOND else Decision.WARP
        }
    }

    /**
     * Генерирует компактный `proxy.pac` (никогда не включает пароли).
     *
     * Если доменов больше [maxDomains], клиентский PAC направляет все внешние запросы на прокси,
     * чтобы не перегружать движок PAC на Android/iOS, а точную фильтрацию по полному списку делает
     * сам [LanProxyServer] на телефоне.
     */
    fun buildPac(
        rawProxyHostPort: String,
        config: LanProxyConfig,
        maxDomains: Int = DEFAULT_PAC_MAX_DOMAINS,
    ): String {
        val proxyHostPort = sanitizeHostPort(rawProxyHostPort)
        val proxyDirective = "PROXY $proxyHostPort"
        val mode = LanProxyConfig.normalizeMode(config.mode)
        val combinedProxy = LinkedHashSet<String>(proxyDomains.size + secondDomains.size).apply {
            addAll(proxyDomains)
            addAll(secondDomains)
        }
        val total = combinedProxy.size + directDomains.size
        val inlineLists = mode == LanProxyConfig.MODE_CONFIG &&
            total in 1..maxDomains &&
            proxyCidrRouter == null && directCidrRouter == null && secondCidrRouter == null

        return buildString {
            appendLine("// WilyScout LAN Proxy PAC (no credentials included)")
            if (inlineLists) {
                append("var D={")
                appendJsSet(directDomains)
                appendLine("};")
                append("var P={")
                appendJsSet(combinedProxy)
                appendLine("};")
                appendLine("function has(m,h){var p=h;while(p){if(m[p]===1)return true;var i=p.indexOf('.');if(i<0)break;p=p.substring(i+1);}return false;}")
            } else if (mode == LanProxyConfig.MODE_CONFIG && total > maxDomains) {
                appendLine("// Full list ($total domains) is filtered on the phone proxy to keep PAC small.")
            } else if (mode == LanProxyConfig.MODE_CONFIG && (proxyCidrRouter != null || directCidrRouter != null || secondCidrRouter != null)) {
                appendLine("// List contains IP/CIDR rules; full routing is handled on the phone proxy.")
            }
            appendLine("function FindProxyForURL(url,host){")
            appendLine("  var h=(host||'').toLowerCase().replace(/^\\[/,'').replace(/\\]\$/,'');")
            appendLine("  if(!h||isPlainHostName(h)||shExpMatch(h,'*.local')||shExpMatch(h,'*.lan')||shExpMatch(h,'*.home.arpa'))return 'DIRECT';")
            appendLine("  if(h==='localhost'||h==='::1'||h.indexOf('fe80:')===0||h.indexOf('fc')===0&&h.indexOf(':')===4||h.indexOf('fd')===0&&h.indexOf(':')===4)return 'DIRECT';")
            appendLine("  if(isInNet(h,'127.0.0.0','255.0.0.0')||isInNet(h,'10.0.0.0','255.0.0.0')||isInNet(h,'172.16.0.0','255.240.0.0')||isInNet(h,'192.168.0.0','255.255.0.0')||isInNet(h,'169.254.0.0','255.255.0.0'))return 'DIRECT';")
            if (inlineLists) {
                appendLine("  if(has(D,h))return 'DIRECT';")
                appendLine("  if(has(P,h))return '$proxyDirective';")
                appendLine("  return 'DIRECT';")
            } else if (mode == LanProxyConfig.MODE_CONFIG && isEmpty) {
                appendLine("  return 'DIRECT';")
            } else {
                appendLine("  return '$proxyDirective';")
            }
            appendLine("}")
        }
    }

    private fun StringBuilder.appendJsSet(items: Set<String>) {
        var first = true
        for (d in items.sorted()) {
            if (!SAFE_DOMAIN_RE.matches(d)) continue
            if (!first) append(',')
            first = false
            append('\'').append(d).append("':1")
        }
    }

    companion object {
        const val DEFAULT_PAC_MAX_DOMAINS = 1500
        private val SAFE_DOMAIN_RE = Regex("""^[a-z0-9._-]{1,253}$""")
        private val SAFE_HOSTPORT_CHARS = Regex("""[^A-Za-z0-9.\-:\[\]]""")

        fun sanitizeHostPort(raw: String): String {
            val trimmed = raw.trim()
            val bad = SAFE_HOSTPORT_CHARS.find(trimmed)?.range?.first
            val clean = (if (bad != null) trimmed.substring(0, bad) else trimmed).take(128)
            return clean.ifEmpty { "127.0.0.1:${LanProxyConfig.DEFAULT_HTTP_PORT}" }
        }

        fun normalizeHost(raw: String): String {
            var h = raw.trim().lowercase()
            if (h.startsWith("[") && h.endsWith("]") && h.length >= 2) {
                h = h.substring(1, h.length - 1)
            }
            val zone = h.indexOf('%')
            if (zone >= 0) h = h.substring(0, zone)
            return h.trimEnd('.')
        }

        fun matchesSuffix(host: String, set: Set<String>): Boolean {
            if (set.isEmpty()) return false
            var cur = host
            while (true) {
                if (cur in set) return true
                val dot = cur.indexOf('.')
                if (dot < 0 || dot + 1 >= cur.length) return false
                cur = cur.substring(dot + 1)
            }
        }

        /**
         * Разбирает IPv4/IPv6 литерал БЕЗ DNS-запросов. Для доменных имён возвращает `null`.
         */
        fun parseIpLiteral(raw: String): ByteArray? {
            val h = normalizeHost(raw)
            if (h.isEmpty()) return null
            if (':' in h) {
                // Проверяем допустимые символы, чтобы InetAddress.getByName гарантированно не пошёл в DNS.
                for (c in h) {
                    val ok = c in '0'..'9' || c in 'a'..'f' || c == ':' || c == '.'
                    if (!ok) return null
                }
                return runCatching { InetAddress.getByName(h).address }.getOrNull()
            }
            // Строгий IPv4 a.b.c.d
            val parts = h.split('.')
            if (parts.size != 4) return null
            val out = ByteArray(4)
            for (i in 0..3) {
                val p = parts[i]
                if (p.isEmpty() || p.length > 3) return null
                var v = 0
                for (c in p) {
                    if (c !in '0'..'9') return null
                    v = v * 10 + (c - '0')
                }
                if (v !in 0..255) return null
                out[i] = v.toByte()
            }
            return out
        }

        fun isLoopbackOrUnspecifiedHost(raw: String): Boolean {
            val h = normalizeHost(raw)
            if (h == "localhost" || h.endsWith(".localhost")) return true
            val bytes = parseIpLiteral(h) ?: return false
            val ip4 = unwrapV4(bytes)
            if (ip4 != null) {
                val b0 = ip4[0].toInt() and 0xFF
                return b0 == 127 || b0 == 0
            }
            if (bytes.size == 16) {
                var zeroPrefix = true
                for (i in 0..14) if (bytes[i].toInt() != 0) {
                    zeroPrefix = false
                    break
                }
                if (zeroPrefix && (bytes[15].toInt() == 0 || bytes[15].toInt() == 1)) return true
            }
            return false
        }

        fun isPrivateOrLocalBytes(bytes: ByteArray): Boolean {
            val ip4 = unwrapV4(bytes)
            if (ip4 != null) {
                val b0 = ip4[0].toInt() and 0xFF
                val b1 = ip4[1].toInt() and 0xFF
                return b0 == 0 || b0 == 10 || b0 == 127 ||
                    (b0 == 172 && b1 in 16..31) ||
                    (b0 == 192 && b1 == 168) ||
                    (b0 == 169 && b1 == 254) ||
                    (b0 in 224..255)
            }
            if (bytes.size == 16) {
                var zeroPrefix = true
                for (i in 0..14) if (bytes[i].toInt() != 0) {
                    zeroPrefix = false
                    break
                }
                if (zeroPrefix && (bytes[15].toInt() == 0 || bytes[15].toInt() == 1)) return true
                val b0 = bytes[0].toInt() and 0xFF
                val b1 = bytes[1].toInt() and 0xFF
                return (b0 and 0xFE) == 0xFC || (b0 == 0xFE && (b1 and 0xC0) == 0x80) || b0 == 0xFF
            }
            return false
        }

        private fun unwrapV4(raw: ByteArray): ByteArray? {
            if (raw.size == 4) return raw
            if (raw.size == 16) {
                for (i in 0..9) if (raw[i].toInt() != 0) return null
                if ((raw[10].toInt() and 0xFF) == 0xFF && (raw[11].toInt() and 0xFF) == 0xFF) {
                    return raw.copyOfRange(12, 16)
                }
            }
            return null
        }

        private fun buildCidrRouter(cidrs: List<String>): ExitRouter? {
            if (cidrs.isEmpty()) return null
            val clean = cidrs.map { it.trim() }.filter { it.isNotEmpty() }.distinct()
            if (clean.isEmpty()) return null
            return runCatching { ExitRouter.of(clean) }.getOrNull()
        }

        /** Разбирает пользовательское поле сайтов/подсетей (через пробел, запятую, точку с запятой или перенос). */
        fun parseCustomEntries(raw: String, domainsOut: MutableSet<String>, cidrsOut: MutableSet<String>) {
            if (raw.isBlank()) return
            for (line in raw.lineSequence()) {
                val noComment = line.substringBefore('#').trim()
                if (noComment.isEmpty()) continue
                for (token in noComment.split(',', ';', ' ', '\t')) {
                    var t = token.trim().lowercase()
                    if (t.isEmpty()) continue
                    if (t.startsWith("http://")) t = t.removePrefix("http://")
                    if (t.startsWith("https://")) t = t.removePrefix("https://")
                    t = t.substringBefore('/')
                        .let { head ->
                            // Если это CIDR, восстановим маску из исходного токена.
                            if ('/' in token && !token.startsWith("http://") && !token.startsWith("https://")) {
                                token.trim().lowercase()
                            } else {
                                head
                            }
                        }
                    if ('/' in t) {
                        val ip = t.substringBefore('/')
                        val prefix = t.substringAfter('/').toIntOrNull()
                        val bytes = parseIpLiteral(ip)
                        if (bytes != null && prefix != null && prefix in 0..(bytes.size * 8)) {
                            cidrsOut.add(t)
                        }
                        continue
                    }
                    // Убираем возможный порт у домена/IPv4.
                    val colon = t.lastIndexOf(':')
                    if (colon > 0 && t.indexOf(':') == colon && t.substring(colon + 1).all { it.isDigit() }) {
                        t = t.substring(0, colon)
                    }
                    t = normalizeHost(t).removePrefix("*").removePrefix(".")
                    if (t.isEmpty()) continue
                    val ipBytes = parseIpLiteral(t)
                    if (ipBytes != null) {
                        cidrsOut.add("$t/${ipBytes.size * 8}")
                    } else if ('.' in t && SAFE_DOMAIN_RE.matches(t)) {
                        domainsOut.add(t)
                    }
                }
            }
        }

        /** Собирает маршрутизатор из кэшированных списков WilyScout и пользовательских полей сайтов. */
        fun fromConfig(
            store: ListStore,
            blockIds: Collection<String>,
            directIds: Collection<String>,
            secondIds: Collection<String>,
            tunnelSites: String,
            secondSites: String,
        ): LanDomainRouter {
            val proxyD = LinkedHashSet<String>()
            val proxyC = LinkedHashSet<String>()
            val directD = LinkedHashSet<String>()
            val directC = LinkedHashSet<String>()
            val secondD = LinkedHashSet<String>()
            val secondC = LinkedHashSet<String>()

            fun addListId(id: String, dOut: MutableSet<String>, cOut: MutableSet<String>) {
                val raw = runCatching { store.read(id) }.getOrNull() ?: return
                val parsed = AllowLists.parse(raw)
                dOut.addAll(parsed.domains)
                cOut.addAll(parsed.prefixes)
            }

            val normBlock = AllowLists.normalizeBlockSelection(blockIds.toSet())
            val activeSecond = AllowLists.activeSecondSources(normBlock, secondIds.toSet())

            for (id in normBlock) {
                val isSecond = id in activeSecond
                val dOut = if (isSecond) secondD else proxyD
                val cOut = if (isSecond) secondC else proxyC
                val hasRaw = runCatching { store.read(id) != null }.getOrDefault(false)
                if (hasRaw) {
                    addListId(id, dOut, cOut)
                } else if (id == AllowLists.ALL_BLOCKED_ID) {
                    // Запасной вариант: если сводный all-blocked не скачан, читаем отдельные кэшированные категории.
                    for (child in AllowLists.ALL_BLOCKED_CHILDREN) {
                        addListId(child, dOut, cOut)
                    }
                }
            }
            for (id in activeSecond) {
                addListId(id, secondD, secondC)
            }
            for (id in directIds) {
                addListId(id, directD, directC)
            }
            parseCustomEntries(tunnelSites, proxyD, proxyC)
            parseCustomEntries(secondSites, secondD, secondC)

            // Домены/CIDR второго выхода не дублируем в обычном proxy-наборе.
            proxyD.removeAll(secondD)
            proxyC.removeAll(secondC)

            return LanDomainRouter(
                proxyDomains = proxyD,
                directDomains = directD,
                secondDomains = secondD,
                proxyCidrs = proxyC.toList(),
                directCidrs = directC.toList(),
                secondCidrs = secondC.toList(),
            )
        }
    }
}
