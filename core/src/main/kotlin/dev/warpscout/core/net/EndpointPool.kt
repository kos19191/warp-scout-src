package dev.warpscout.core.net

import dev.warpscout.core.model.AddrFamily
import dev.warpscout.core.model.Endpoint
import java.util.Random

/**
 * Пул кандидатов «IP:порт», по которым мы сканируем.
 *
 * Источник знания о сетях и портах — официальная документация генератора:
 *   • https://help-guide.notion.site/Cloudflare-WARP-1f82684dab0d8024a1c8fec230f5e4e1
 *   • открытая часть генератора (warp-generation.github.io, script.js → generateRandomEndpoint)
 */
object WarpDefaults {

    /** Подсети AWG/WireGuard (Cloudflare). '*' заменяется на октет из [octetRange]. */
    val AWG_SUBNETS = listOf(
        "162.159.192.", "162.159.195.",
        "8.6.112.", "8.34.70.", "8.34.146.", "8.35.211.", "8.39.125.", "8.39.204.", "8.39.214.", "8.47.69.",
        "188.114.96.", "188.114.97.", "188.114.98.", "188.114.99."
    )

    /** Имена хостов, которые тоже стоит пробовать. */
    val AWG_HOSTNAMES = listOf("engage.cloudflareclient.com")

    /** Только с включённым Zero Trust (162.159.193.1–10). */
    val ZERO_TRUST_SUBNETS = listOf("162.159.193.")

    /** Порты AWG из документации (54 шт.). */
    val AWG_PORTS = listOf(
        500, 854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928, 934, 939, 942, 943, 945, 946, 955, 968,
        987, 988, 1002, 1010, 1014, 1018, 1070, 1074, 1180, 1387, 1701, 2408, 2506, 3138, 3476, 3581, 3854,
        4177, 4198, 4233, 4500, 5279, 5956, 7103, 7152, 7156, 7281, 7559, 8319, 8742, 8854, 8886
    )

    /**
     * Порты, с которых начинается выборка каждой подсети: на них WARP отвечает чаще всего (их
     * ставит и официальный клиент). Остальные порты идут следом в случайном порядке.
     */
    val POPULAR_PORTS = listOf(500, 2408, 1701, 4500)

    /** WARP WireGuard IPv6 peers observed in WARP registration responses. They are candidates,
     * not a promise of reachability; each must pass the same handshake and data checks as IPv4. */
    val AWG_IPV6_HOSTS = listOf(
        "2606:4700:d0::a29f:c001", "2606:4700:d0::a29f:c007", "2606:4700:d0::a29f:c008"
    )

    /** Порты MASQUE (WireGuard over HTTP/3 CONNECT-UDP). */
    val MASQUE_PORTS = listOf(443, 500, 1701, 4500, 4443, 8443, 8095)
    val MASQUE_SUBNETS = listOf("162.159.198.", "162.159.199.")

    /** Сгенерированный генератором диапазон октетов: 1..10 (не 0..255) — экономим на скане. */
    val DEFAULT_OCTET_RANGE = 1..10

    /** Публичные ключи Cloudflare WARP. */
    const val WARP_PEER_PUBLIC = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
}

enum class PoolMode {
    /** По [samplesPerKey] случайных хостов на каждую пару (подсеть, порт) — быстрый и репрезентативный. */
    STRATIFIED,

    /** Полный перебор подсеть×октет×порт (много; для десктопа). */
    FULL,

    /** Только хостнеймы/поддомены из userList, по одному порту на строку. */
    EXPLICIT
}

data class EndpointSpec(
    val subnets: List<String> = WarpDefaults.AWG_SUBNETS,
    val hostnames: List<String> = WarpDefaults.AWG_HOSTNAMES,
    val ports: List<Int> = WarpDefaults.AWG_PORTS,
    val octetRange: IntRange = WarpDefaults.DEFAULT_OCTET_RANGE,
    val mode: PoolMode = PoolMode.STRATIFIED,
    val samplesPerKey: Int = 2,
    val maxEndpoints: Int = 400,
    val seed: Long = 20261119L,
    /** Add IPv6 candidates to the normal IPv4 pool; network capability is checked by Android. */
    val includeIpv6: Boolean = false
)

object EndpointPool {

    fun build(spec: EndpointSpec): List<Endpoint> {
        // Explicit user lists remain authoritative. Limit and interleave families so neither a
        // short pool nor FULL mode silently excludes IPv6, without exceeding the scan budget.
        if (spec.includeIpv6 && spec.mode != PoolMode.EXPLICIT && spec.maxEndpoints >= 2) {
            val ipv4 = build(spec.copy(includeIpv6 = false))
            val ports = (WarpDefaults.POPULAR_PORTS.filter { it in spec.ports } +
                spec.ports.filter { it !in WarpDefaults.POPULAR_PORTS }).distinct()
            val ipv6 = ports.flatMap { port -> WarpDefaults.AWG_IPV6_HOSTS.map { host -> Endpoint(host, port) } }
            if (ipv6.isEmpty()) return ipv4
            val out = LinkedHashSet<Endpoint>()
            var v4 = 0
            var v6 = 0
            while (out.size < spec.maxEndpoints && (v4 < ipv4.size || v6 < ipv6.size)) {
                repeat(4) { if (out.size < spec.maxEndpoints && v4 < ipv4.size) out.add(ipv4[v4++]) }
                if (out.size < spec.maxEndpoints && v6 < ipv6.size) out.add(ipv6[v6++])
                // A small scan still samples both families instead of consuming the entire budget with IPv4.
                if (v6 == 0 && out.size == spec.maxEndpoints && ipv4.isNotEmpty()) {
                    out.remove(ipv4[v4 - 1]); out.add(ipv6[v6++])
                }
            }
            return out.toList()
        }
        val rnd = Random(spec.seed)
        val out = LinkedHashSet<Endpoint>()
        val octets = spec.octetRange.filter { it in 0..255 }

        if (spec.mode == PoolMode.STRATIFIED) {
            // Детерминированно, но «перемешанно»: для каждой подсети и порта берём samplesPerKey октетов.
            //
            // Подсети ЧЕРЕДУЮТСЯ. Раньше точки шли подсеть за подсетью, и предел maxEndpoints
            // обрезал пул уже на первой: при 54 портах × 2 октетах первые 120 точек были почти все
            // из 162.159.192.x, а 188.114.96–99 и 8.x в скан не попадали вовсе. Журнал 22.11 16:32:
            // «живых 0 из 120» (сеть как раз резала 162.159.192.x), а 188.114.97.1:500 отвечала.
            // Теперь любой предел даёт срез по всем подсетям: в каждой — сначала популярные порты,
            // потом остальные вперемешку, и у соседних портов разные октеты.
            val perSubnet = spec.subnets.mapIndexed { subnetIdx, prefix ->
                val chosen = if (octets.isEmpty()) listOf(1) else
                    octets.shuffled(rnd).take(spec.samplesPerKey).sorted()
                val popularBase = WarpDefaults.POPULAR_PORTS.filter { it in spec.ports }
                // Чередуем популярные порты между подсетями (с 1.10.51-beta4-5): если оператор
                // режет/закрывает порт 500, первые 14 точек пула не состоят целиком из «:500»,
                // а сразу покрывают 500, 2408, 1701 и 4500. Все популярные порты по-прежнему
                // попадают в каждую подсеть в первых 4 слотах.
                val popular = if (popularBase.size > 1) {
                    val shift = subnetIdx % popularBase.size
                    popularBase.drop(shift) + popularBase.take(shift)
                } else {
                    popularBase
                }
                val ports = popular + spec.ports.filter { it !in popular }.shuffled(rnd)
                val firstPass = ports.mapIndexed { j, port -> Endpoint(prefix + chosen[j % chosen.size], port) }
                val allPairs = ports.flatMap { port -> chosen.map { o -> Endpoint(prefix + o, port) } }
                (firstPass + allPairs).distinct()
            }
            val longest = perSubnet.maxOfOrNull { it.size } ?: 0
            for (i in 0 until longest) {
                for (list in perSubnet) {
                    if (i >= list.size) continue
                    out.add(list[i])
                    if (out.size >= spec.maxEndpoints) return out.toList()
                }
            }
            for (h in spec.hostnames) {
                for (port in spec.ports.take(spec.samplesPerKey)) {
                    out.add(Endpoint(h, port, AddrFamily.HOSTNAME))
                    if (out.size >= spec.maxEndpoints) return out.toList()
                }
            }
            return out.toList()
        }

        if (spec.mode == PoolMode.FULL) {
            for (prefix in spec.subnets) {
                for (o in if (octets.isEmpty()) listOf(1) else octets) {
                    for (port in spec.ports) {
                        out.add(Endpoint(prefix + o, port))
                        if (out.size >= spec.maxEndpoints) return out.toList()
                    }
                }
            }
            return out.toList()
        }

        for (line in spec.hostnames) for (e in parseOne(line)) out.add(e)
        for (prefix in spec.subnets) for (p in spec.ports) for (o in octets.take(1)) out.add(Endpoint(prefix + o, p))
        return out.toList().take(spec.maxEndpoints)
    }

    /**
     * Разбор пользовательского списка: по строке на конечную точку.
     * Поддерживается `1.2.3.4:500`, `host:port`, `162.159.192.*:943` (звёздочка → 1..10),
     * диапазоны `188.114.96.1-10:443`, комментарии через #.
     */
    fun parseList(text: String): List<Endpoint> {
        val out = LinkedHashSet<Endpoint>()
        for (rawLine in text.lines()) {
            val line = rawLine.substringBefore('#').substringBefore("//").trim()
            if (line.isEmpty()) continue
            for (part in line.split(',', ' ')) {
                if (part.isBlank()) continue
                out.addAll(parseRange(part.trim()))
            }
        }
        return out.toList()
    }

    fun parseOne(line: String): List<Endpoint> = parseRange(line.trim())

    private fun parseRange(token: String): List<Endpoint> {
        val sep = token.lastIndexOf(':')
        if (sep < 0) return emptyList()
        val rawHost = token.substring(0, sep)
        val hostPart = if (rawHost.startsWith("[") && rawHost.endsWith("]")) rawHost.substring(1, rawHost.length - 1) else rawHost
        val portPart = token.substring(sep + 1).trim()
        val ports = if (portPart == "*") WarpDefaults.AWG_PORTS else listOfNotNull(portPart.toIntOrNull())

        fun hostsWithOctets(): List<String> = when {
            hostPart.contains('*') -> {
                val base = hostPart.trimEnd('*')
                (1..10).map { base + it }
            }
            hostPart.contains('-') -> {
                val idx = hostPart.lastIndexOf('.')
                val base = hostPart.substring(0, idx + 1)
                val range = hostPart.substring(idx + 1).split('-')
                val a = range.getOrNull(0)?.toIntOrNull() ?: 1
                val b = range.getOrNull(1)?.toIntOrNull() ?: a
                (a..maxOf(a, b)).map { base + it }
            }
            else -> listOf(hostPart)
        }

        return hostsWithOctets().flatMap { h ->
            ports.map { p ->
                val family = when {
                    h.contains(':') -> AddrFamily.IPV6
                    Regex("^\\d+\\.\\d+\\.\\d+\\.\\d+$").matches(h) -> AddrFamily.IPV4
                    else -> AddrFamily.HOSTNAME
                }
                Endpoint(h, p, family)
            }
        }
    }
}
