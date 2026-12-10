package dev.warpscout.desktop.tunnel

import dev.warpscout.core.config.SplitRoutes
import java.io.File
import java.net.Inet4Address
import java.net.NetworkInterface
import java.util.concurrent.TimeUnit

/** Общий кроссплатформенный интерфейс настройки TUN-адаптера, маршрутов и DNS (Windows + Linux). */
interface PlatformNetConfigurator {
    fun detectPhysicalGateway(): PhysicalGateway?
    fun addBypassHostRoutes(ipv4Hosts: List<String>, gateway: PhysicalGateway?): List<String>
    fun removeBypassHostRoutes(ipv4Hosts: List<String>, gateway: PhysicalGateway? = null)
    fun configureAdapter(
        adapterName: String,
        ipv4: String,
        ipv6: String?,
        mtu: Int,
        dnsServers: List<String>,
        adapterLuid: Long? = null
    ): CommandResult
    fun shouldEnableIpv6(allowedIpsCsv: String, enableIpv6Requested: Boolean): Boolean
    fun hasPhysicalIpv6DefaultRoute(): Boolean
    fun applyRoutes(
        adapterName: String,
        allowedIpsCsv: String,
        extraCidrs: List<String> = emptyList(),
        enableIpv6: Boolean = true,
        adapterLuid: Long? = null,
        excludeIpv4s: List<String> = emptyList()
    ): CommandResult
    fun flushDns()
    fun cleanupAdapter(adapterName: String) {}

    /**
     * Маршруты «напрямую через физический шлюз» (1.10.79, пресет «Обход РФ» через стек Windows).
     *
     * Пакеты в этих подсетях не попадают в Wintun вообще: их ведёт обычный TCP-стек ОС, со своим
     * окном, SACK и повторами. Возвращает число реально добавленных маршрутов.
     */
    fun addDirectRoutes(cidrs: List<String>, gateway: PhysicalGateway?): Int = 0

    /** Снять маршруты, добавленные [addDirectRoutes]. */
    fun removeDirectRoutes(cidrs: List<String>, gateway: PhysicalGateway?) {}

    /** Поддерживает ли платформа такой режим (на Linux уже работают обычные маршруты ОС). */
    fun supportsDirectRoutes(): Boolean = false
}

/**
 * Настройка сетевого интерфейса `/dev/net/tun` (`wily0`), маршрутов и DNS на Linux.
 *
 * Ключевые особенности:
 *  • все маршруты (включая 1700+ подсетей обхода РФ) накатываются одним вызовом `ip -batch -` за ~20 мс;
 *  • полный туннель реализуется через `0.0.0.0/1 + 128.0.0.0/1` (`::/1 + 8000::/1`) — физический
 *    default-маршрут пользователя никогда не удаляется; при закрытии TUN-устройства ядро Linux
 *    мгновенно и автоматически удаляет все маршруты туннеля;
 *  • DNS настраивается через `systemd-resolved` (`resolvectl dns` + `domain ~.`) с автоматическим
 *    фолбэком на `/etc/resolv.conf` (с полным сохранением и восстановлением оригинала).
 */
class LinuxNetConfigurator(
    private val runner: CommandRunner = ProcessCommandRunner(),
    private val onLog: (String) -> Unit = {},
    private val resolvConfFile: File = File("/etc/resolv.conf"),
    private val batchExecutor: ((List<String>, String) -> CommandResult)? = null
) : PlatformNetConfigurator {

    @Volatile
    private var usedResolvectl = false

    @Volatile
    private var savedResolvConf: String? = null

    override fun detectPhysicalGateway(): PhysicalGateway? {
        val res = runner.run(listOf("ip", "-4", "route", "show", "default"), timeoutMs = 4000L)
        if (!res.ok || res.stdout.isBlank()) return null
        val gw = parseLinuxDefaultRoute(res.stdout) ?: return null
        if (gw.sourceIp.isNotBlank()) return gw
        val resolvedSrc = resolveLinuxDevIpv4(gw.interfaceName)
        return if (resolvedSrc.isNotBlank()) gw.copy(sourceIp = resolvedSrc) else gw
    }

    override fun addBypassHostRoutes(ipv4Hosts: List<String>, gateway: PhysicalGateway?): List<String> {
        val gw = gateway ?: return emptyList()
        val dev = gw.interfaceName.ifBlank { return emptyList() }
        val unique = ipv4Hosts.map { it.trim() }.filter { CidrMath.parseIpv4(it) != null }.distinct()
        if (unique.isEmpty()) return emptyList()

        val lines = unique.map { ip ->
            if (gw.nextHop.isNotBlank() && gw.nextHop != "0.0.0.0") {
                "route replace $ip/32 via ${gw.nextHop} dev $dev"
            } else {
                "route replace $ip/32 dev $dev"
            }
        }
        val res = runIpBatch(listOf("ip", "-4", "-batch", "-"), lines)
        if (!res.ok) {
            onLog("Предупреждение при добавлении Linux bypass-маршрутов: ${res.combined.take(180)}")
        }
        return unique
    }

    override fun removeBypassHostRoutes(ipv4Hosts: List<String>, gateway: PhysicalGateway?) {
        val unique = ipv4Hosts.map { it.trim() }.filter { CidrMath.parseIpv4(it) != null }.distinct()
        if (unique.isEmpty()) return
        val devPart = gateway?.interfaceName?.takeIf { it.isNotBlank() }?.let { " dev $it" }.orEmpty()
        val lines = unique.map { ip -> "route del $ip/32$devPart" }
        runIpBatch(listOf("ip", "-4", "-batch", "-"), lines)
    }

    override fun configureAdapter(
        adapterName: String,
        ipv4: String,
        ipv6: String?,
        mtu: Int,
        dnsServers: List<String>,
        adapterLuid: Long?
    ): CommandResult {
        val ifName = LinuxTunDevice.normalizeInterfaceName(adapterName)
        val cleanV4 = ipv4.substringBefore('/').trim()
        val cleanV6 = ipv6?.substringBefore('/')?.trim()?.takeIf { it.isNotBlank() }

        val upRes = runner.run(listOf("ip", "link", "set", "dev", ifName, "mtu", mtu.toString(), "up"), timeoutMs = 5000L)
        if (!upRes.ok) return upRes

        val addrRes = runner.run(listOf("ip", "-4", "addr", "replace", "$cleanV4/32", "dev", ifName), timeoutMs = 5000L)
        if (!addrRes.ok) return addrRes

        if (cleanV6 != null) {
            runner.run(listOf("ip", "-6", "addr", "replace", "$cleanV6/128", "dev", ifName), timeoutMs = 4000L)
        } else {
            // Если IPv6 отключён (например, для IPv4-only Второго выхода), не назначаем v6 адрес.
            runner.run(listOf("ip", "-6", "addr", "flush", "dev", ifName, "scope", "global"), timeoutMs = 3000L)
        }

        val effectiveDns = dnsServers
            .map { it.trim() }
            .filter { it.isNotBlank() && (cleanV6 != null || ':' !in it) }
            .distinct()
            .ifEmpty { listOf("1.1.1.1", "1.0.0.1") }

        val dnsNote = configureLinuxDns(ifName, effectiveDns)
        onLog("Интерфейс $ifName настроен: IP=$cleanV4, MTU=$mtu, DNS=${effectiveDns.joinToString(",")} ($dnsNote)")
        return CommandResult(0, "configured $ifName ($dnsNote)", "")
    }

    override fun shouldEnableIpv6(allowedIpsCsv: String, enableIpv6Requested: Boolean): Boolean {
        if (!enableIpv6Requested) return false
        val prefixes = SplitRoutes.prefixesOf(allowedIpsCsv)
        if (prefixes.any { ':' in it && it != "::/0" }) return true
        return hasPhysicalIpv6DefaultRoute()
    }

    override fun hasPhysicalIpv6DefaultRoute(): Boolean {
        val res = runner.run(listOf("ip", "-6", "route", "show", "default"), timeoutMs = 3000L)
        if (!res.ok) return false
        return res.stdout.lines().any { line ->
            line.trim().startsWith("default ") && " dev wily" !in line
        }
    }

    override fun applyRoutes(
        adapterName: String,
        allowedIpsCsv: String,
        extraCidrs: List<String>,
        enableIpv6: Boolean,
        adapterLuid: Long?,
        excludeIpv4s: List<String>
    ): CommandResult {
        val ifName = LinuxTunDevice.normalizeInterfaceName(adapterName)
        val rawPrefixes = (SplitRoutes.prefixesOf(allowedIpsCsv) + extraCidrs).distinct()
        val v4Prefixes = ArrayList<String>()
        val v6Prefixes = ArrayList<String>()

        for (p in rawPrefixes) {
            if (':' in p) {
                if (!enableIpv6) continue
                if (p == "::/0") {
                    v6Prefixes.add("::/1")
                    v6Prefixes.add("8000::/1")
                } else {
                    v6Prefixes.add(p)
                }
            } else {
                if (p == "0.0.0.0/0") {
                    v4Prefixes.add("0.0.0.0/1")
                    v4Prefixes.add("128.0.0.0/1")
                } else {
                    v4Prefixes.add(p)
                }
            }
        }

        val finalV4 = if (excludeIpv4s.isNotEmpty() && v4Prefixes.isNotEmpty()) {
            SplitRoutes.prefixesOf(CidrMath.excludeIpv4(v4Prefixes.joinToString(", "), excludeIpv4s)).distinct()
        } else {
            v4Prefixes.distinct()
        }
        val finalV6 = v6Prefixes.distinct()

        val t0 = System.currentTimeMillis()
        val v4Lines = finalV4.map { cidr -> "route replace $cidr dev $ifName metric 5" }
        val v4Res = if (v4Lines.isNotEmpty()) {
            runIpBatch(listOf("ip", "-4", "-batch", "-"), v4Lines)
        } else CommandResult(0, "", "")

        if (finalV6.isNotEmpty()) {
            val v6Lines = finalV6.map { cidr -> "route replace $cidr dev $ifName metric 5" }
            runIpBatch(listOf("ip", "-6", "-batch", "-"), v6Lines)
        }

        val ms = System.currentTimeMillis() - t0
        val total = finalV4.size + finalV6.size
        if (v4Res.ok) {
            onLog("Маршруты Linux применены: $total подсетей на $ifName за ${ms} мс")
            return CommandResult(0, "linux_routes=$total за ${ms} мс", "")
        }
        return v4Res
    }

    override fun flushDns() {
        if (usedResolvectl) {
            runner.run(listOf("resolvectl", "flush-caches"), timeoutMs = 3000L)
        }
    }

    override fun cleanupAdapter(adapterName: String) {
        val ifName = LinuxTunDevice.normalizeInterfaceName(adapterName)
        if (usedResolvectl) {
            runCatching { runner.run(listOf("resolvectl", "revert", ifName), timeoutMs = 3000L) }
            usedResolvectl = false
        }
        val backup = savedResolvConf
        if (backup != null) {
            savedResolvConf = null
            runCatching { resolvConfFile.writeText(backup, Charsets.UTF_8) }
        }
    }

    private fun configureLinuxDns(ifName: String, dnsServers: List<String>): String {
        // 1. systemd-resolved (Ubuntu, Mint, Pop!_OS, Fedora, Debian, Arch с systemd-resolved)
        val status = runner.run(listOf("resolvectl", "status"), timeoutMs = 2500L)
        if (status.ok) {
            val dnsRes = runner.run(listOf("resolvectl", "dns", ifName) + dnsServers, timeoutMs = 3000L)
            if (dnsRes.ok) {
                runner.run(listOf("resolvectl", "domain", ifName, "~."), timeoutMs = 2500L)
                runner.run(listOf("resolvectl", "default-route", ifName, "yes"), timeoutMs = 2500L)
                usedResolvectl = true
                return "systemd-resolved"
            }
        }

        // 2. Классический /etc/resolv.conf (сохраняем оригинал для чистого восстановления)
        return runCatching {
            if (savedResolvConf == null && resolvConfFile.exists()) {
                savedResolvConf = resolvConfFile.readText(Charsets.UTF_8)
            }
            val content = buildString {
                appendLine("# Generated temporarily by WilyScout Desktop")
                dnsServers.forEach { appendLine("nameserver $it") }
            }
            resolvConfFile.writeText(content, Charsets.UTF_8)
            usedResolvectl = false
            "resolv.conf"
        }.getOrElse { e ->
            "DNS не применён: ${e.message}"
        }
    }

    private fun resolveLinuxDevIpv4(dev: String): String {
        if (dev.isBlank()) return ""
        val ipRes = runner.run(listOf("ip", "-4", "-o", "addr", "show", "dev", dev), timeoutMs = 3000L)
        if (ipRes.ok) {
            val m = Regex("""\binet\s+(\d{1,3}(?:\.\d{1,3}){3})/\d+""").find(ipRes.stdout)
            val ip = m?.groupValues?.getOrNull(1).orEmpty()
            if (ip.isNotBlank() && !ip.startsWith("172.16.0.")) return ip
        }
        return runCatching {
            val nif = NetworkInterface.getByName(dev) ?: return@runCatching ""
            nif.inetAddresses.toList()
                .filterIsInstance<Inet4Address>()
                .firstOrNull { !it.isLoopbackAddress && !it.isLinkLocalAddress }
                ?.hostAddress.orEmpty()
        }.getOrDefault("")
    }

    private fun runIpBatch(command: List<String>, lines: List<String>): CommandResult {
        val payload = lines.joinToString("\n") + "\n"
        batchExecutor?.let { return it(command, payload) }
        return try {
            val proc = ProcessBuilder(command).redirectErrorStream(false).start()
            val outSb = StringBuilder()
            val errSb = StringBuilder()
            val tOut = Thread {
                runCatching { proc.inputStream.bufferedReader(Charsets.UTF_8).use { outSb.append(it.readText()) } }
            }.apply { isDaemon = true; start() }
            val tErr = Thread {
                runCatching { proc.errorStream.bufferedReader(Charsets.UTF_8).use { errSb.append(it.readText()) } }
            }.apply { isDaemon = true; start() }

            proc.outputStream.bufferedWriter(Charsets.UTF_8).use { it.write(payload) }
            val done = proc.waitFor(20_000L, TimeUnit.MILLISECONDS)
            if (!done) {
                proc.destroyForcibly()
                return CommandResult(-1, outSb.toString(), "таймаут ip -batch", timedOut = true)
            }
            tOut.join(1000)
            tErr.join(1000)
            CommandResult(proc.exitValue(), outSb.toString().trim(), errSb.toString().trim())
        } catch (e: Exception) {
            CommandResult(-1, "", "${e.javaClass.simpleName}: ${e.message}")
        }
    }

    companion object {
        /**
         * Разбирает вывод `ip -4 route show default`, выбирая лучший физический шлюз
         * (игнорируя наш собственный интерфейс `wily0`/`wilyp0`).
         */
        internal fun parseLinuxDefaultRoute(stdout: String): PhysicalGateway? {
            data class Candidate(val gw: PhysicalGateway, val metric: Int)
            val candidates = ArrayList<Candidate>()
            for (raw in stdout.lines()) {
                val line = raw.trim()
                if (!line.startsWith("default ")) continue
                val tokens = line.split(Regex("""\s+"""))
                fun valueAfter(key: String): String {
                    val idx = tokens.indexOf(key)
                    return if (idx >= 0 && idx + 1 < tokens.size) tokens[idx + 1] else ""
                }
                val dev = valueAfter("dev")
                if (dev.isBlank() || dev.startsWith("wily")) continue
                val via = valueAfter("via").ifBlank { "0.0.0.0" }
                val src = valueAfter("src")
                val metric = valueAfter("metric").toIntOrNull() ?: 100
                candidates += Candidate(
                    PhysicalGateway(
                        nextHop = via,
                        interfaceIndex = 0,
                        interfaceLuid = 0L,
                        sourceIp = src,
                        interfaceName = dev
                    ),
                    metric = metric
                )
            }
            return candidates.minByOrNull { it.metric }?.gw
        }
    }
}
