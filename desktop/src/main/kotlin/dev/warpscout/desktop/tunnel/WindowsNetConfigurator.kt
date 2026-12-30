package dev.warpscout.desktop.tunnel

import dev.warpscout.core.config.SplitRoutes
import java.net.Inet4Address
import java.net.NetworkInterface

data class PhysicalGateway(
    val nextHop: String,
    val interfaceIndex: Int,
    val interfaceLuid: Long = 0L,
    val sourceIp: String = "",
    val interfaceName: String = ""
)

/**
 * Настройка сетевого интерфейса Wintun, DNS и таблицы маршрутизации Windows.
 *
 * Ключевые гарантии безопасности сети:
 *  1. Перед добавлением маршрутов в туннель определяем физический шлюз и добавляем `/32`
 *     bypass-маршруты до IP точек WARP (и Второго выхода) через физическую сетевую карту —
 *     петля маршрутизации невозможна.
 *  2. Полный туннель (`0.0.0.0/0`, `::/0`) реализуется через парные префиксы
 *     `0.0.0.0/1 + 128.0.0.0/1` и `::/1 + 8000::/1`: мы НИКОГДА не удаляем физический
 *     маршрут по умолчанию пользователя. При закрытии адаптера Wintun Windows сама мгновенно
 *     удаляет все маршруты туннеля и возвращает обычный интернет.
 *  3. Все маршруты применяются одним пакетным вызовом PowerShell — быстро даже на сотнях CIDR.
 */
class WindowsNetConfigurator(
    private val runner: CommandRunner = ProcessCommandRunner(),
    private val onLog: (String) -> Unit = {}
) : PlatformNetConfigurator {

    override fun detectPhysicalGateway(): PhysicalGateway? {
        // 1. Быстрый нативный Win32 GetBestRoute2 (~0.2 мс, работает на Ethernet/Wi-Fi/PPPoE/модемах без PowerShell).
        // Если туннель Wintun уже поднят, 1.1.1.1 может указать на Wintun (172.16.0.2 / NextHop=0.0.0.0) —
        // в этом случае пробуем российский адрес 77.88.8.8 (в РФ-пресете он идёт через физическую карту),
        // а затем точный PowerShell-поиск по 0.0.0.0/0 (который WarpScout никогда не перетирает).
        if (WindowsAutostart.isWindows()) {
            for (probeIp in listOf("1.1.1.1", "77.88.8.8")) {
                val nativeGw = runCatching { WindowsIpHelper.getBestIpv4Route(probeIp) }.getOrNull()
                if (nativeGw != null && !isLikelyTunnelGateway(nativeGw)) {
                    return fillSourceIpIfMissing(nativeGw)
                }
            }
        }

        // 2. Резервный путь через PowerShell (всегда смотрит на 0.0.0.0/0, включая PPPoE с NextHop=0.0.0.0).
        val ps = """
            ${'$'}r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                Sort-Object -Property { ${'$'}_.RouteMetric + ${'$'}_.InterfaceMetric } |
                Select-Object -First 1
            if (${'$'}r) {
                ${'$'}ip = (Get-NetIPAddress -InterfaceIndex ${'$'}r.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                    Where-Object { ${'$'}_.IPAddress -notlike '169.254.*' -and ${'$'}_.IPAddress -ne '127.0.0.1' } |
                    Select-Object -First 1).IPAddress
                Write-Output "${'$'}(${'$'}r.NextHop)|${'$'}(${'$'}r.InterfaceIndex)|${'$'}ip"
            }
        """.trimIndent()
        val res = runPs(ps, timeoutMs = 8000L)
        if (!res.ok) return null
        return parseGatewayOutput(res.stdout)?.let { fillSourceIpIfMissing(it) }
    }

    private fun isLikelyTunnelGateway(gw: PhysicalGateway): Boolean {
        val src = gw.sourceIp
        if (src.startsWith("172.16.0.")) return true
        // На поднятом Wintun NextHop=0.0.0.0 и sourceIp=172.16.0.2; на обычном PPPoE sourceIp внешний.
        if (gw.nextHop == "0.0.0.0" && src.isBlank()) return true
        return false
    }

    private fun fillSourceIpIfMissing(gw: PhysicalGateway): PhysicalGateway {
        if (gw.sourceIp.isNotBlank()) return gw
        val resolved = resolveInterfaceIpv4(gw.interfaceIndex)
        return if (resolved.isNotBlank()) gw.copy(sourceIp = resolved) else gw
    }

    private fun resolveInterfaceIpv4(interfaceIndex: Int): String {
        if (interfaceIndex <= 0) return ""
        return runCatching {
            val ifaces = NetworkInterface.getNetworkInterfaces() ?: return@runCatching ""
            while (ifaces.hasMoreElements()) {
                val nif = ifaces.nextElement()
                if (nif.index != interfaceIndex) continue
                val addrs = nif.inetAddresses
                while (addrs.hasMoreElements()) {
                    val addr = addrs.nextElement()
                    if (addr is Inet4Address && !addr.isLoopbackAddress && !addr.isLinkLocalAddress) {
                        val ip = addr.hostAddress.orEmpty()
                        if (ip.isNotBlank() && !ip.startsWith("172.16.0.")) return@runCatching ip
                    }
                }
            }
            ""
        }.getOrDefault("")
    }

    /** Добавляет `/32` маршруты к endpoint'ам через физическую карту (чтобы UDP не уходил в туннель). */
    override fun supportsDirectRoutes(): Boolean = true

    /** Ограничение резервного пути: `route.exe` — процесс на каждый маршрут, тысячи их не ставим. */
    private val MAX_ROUTE_EXE_FALLBACKS = 200

    /**
     * Ставит российские подсети маршрутами через физический шлюз (1.10.79).
     *
     * Это и есть «честный» вариант «Обхода РФ»: пакет не заходит в Wintun, его ведёт нормальный
     * TCP-стек Windows. Форвардер остаётся только для UDP и особых случаев, поэтому пропадают
     * и потери в userspace-прокси, и «дыры» на больших загрузках.
     *
     * Почему не 496 префиксов: полный RIPE-список России — это 8 690 блоков, и после агрегации их
     * всё равно **8 703** (RIPE выдаёт адреса кусками, соседние блоки почти никогда не складываются
     * в один префикс). 496 самых крупных покрывают лишь ~60% российского адресного пространства.
     * Поэтому берём весь список: установка идёт одним нативным вызовом по LUID (~7000 маршрутов,
     * десятки миллисекунд), а не через `netsh` или `route.exe`.
     */
    override fun addDirectRoutes(cidrs: List<String>, gateway: PhysicalGateway?): Int {
        val gw = gateway ?: return 0
        if (cidrs.isEmpty() || gw.nextHop == "0.0.0.0") return 0
        var added = 0
        var viaRouteExe = 0
        for (cidr in cidrs) {
            if (gw.interfaceLuid != 0L && WindowsAutostart.isWindows()) {
                val ok = runCatching { WindowsIpHelper.addRouteViaGateway(cidr, gw, metric = 5) }.getOrDefault(false)
                if (ok) {
                    added++
                    continue
                }
            }
            if (viaRouteExe >= MAX_ROUTE_EXE_FALLBACKS) continue
            val slash = cidr.indexOf('/')
            if (slash <= 0) continue
            val host = cidr.substring(0, slash)
            val prefix = cidr.substring(slash + 1).toIntOrNull() ?: continue
            val mask = if (prefix == 0) "0.0.0.0" else {
                val m = (0xFFFF_FFFFL shl (32 - prefix)) and 0xFFFF_FFFFL
                "${(m ushr 24) and 0xFF}.${(m ushr 16) and 0xFF}.${(m ushr 8) and 0xFF}.${m and 0xFF}"
            }
            viaRouteExe++
            val res = runner.run(
                listOf("route.exe", "ADD", host, "MASK", mask, gw.nextHop, "METRIC", "5", "IF", gw.interfaceIndex.toString()),
                timeoutMs = 4000L
            )
            if (res.ok) added++
        }
        if (viaRouteExe > 0) onLog("Часть RU-маршрутов поставлена через route.exe: $viaRouteExe (нативный путь не сработал)")
        return added
    }

    override fun removeDirectRoutes(cidrs: List<String>, gateway: PhysicalGateway?) {
        val gw = gateway ?: return
        for (cidr in cidrs) {
            if (gw.interfaceLuid != 0L && WindowsAutostart.isWindows()) {
                runCatching { WindowsIpHelper.deleteRouteViaGateway(cidr, gw) }
            }
        }
    }

    override fun addBypassHostRoutes(ipv4Hosts: List<String>, gateway: PhysicalGateway?): List<String> {
        val gw = gateway ?: return emptyList()
        val valid = ipv4Hosts.filter { CidrMath.parseIpv4(it) != null }.distinct()
        if (valid.isEmpty()) return emptyList()
        val added = ArrayList<String>()
        for (ip in valid) {
            if (gw.interfaceLuid != 0L && WindowsAutostart.isWindows()) {
                val ok = runCatching { WindowsIpHelper.addHostBypassRoute(ip, gw) }.getOrDefault(false)
                if (ok) {
                    added.add(ip)
                    continue
                }
            }
            // Резервный путь через route.exe (для классических шлюзов с ненулевым NextHop).
            if (gw.nextHop == "0.0.0.0") continue
            runner.run(listOf("route.exe", "DELETE", ip), timeoutMs = 4000L)
            val res = runner.run(
                listOf("route.exe", "ADD", ip, "MASK", "255.255.255.255", gw.nextHop, "METRIC", "5", "IF", gw.interfaceIndex.toString()),
                timeoutMs = 5000L
            )
            if (res.ok) {
                added.add(ip)
            } else {
                onLog("bypass-маршрут $ip: ${res.combined.take(120)}")
            }
        }
        return added
    }

    override fun removeBypassHostRoutes(ipv4Hosts: List<String>, gateway: PhysicalGateway?) {
        for (ip in ipv4Hosts.distinct()) {
            if (gateway != null && gateway.interfaceLuid != 0L && WindowsAutostart.isWindows()) {
                val deleted = runCatching { WindowsIpHelper.deleteHostBypassRoute(ip, gateway) }.getOrDefault(false)
                if (deleted) continue
            }
            runner.run(listOf("route.exe", "DELETE", ip), timeoutMs = 4000L)
        }
    }

    /** Назначает IPv4/IPv6, MTU, низкую метрику и DNS на созданный Wintun-адаптер. */
    override fun configureAdapter(
        adapterName: String,
        ipv4: String,
        ipv6: String?,
        mtu: Int,
        dnsServers: List<String>,
        adapterLuid: Long?
    ): CommandResult {
        val cleanV4 = ipv4.substringBefore('/').trim()
        val cleanV6 = ipv6?.substringBefore('/')?.trim()?.takeIf { it.isNotBlank() }
        val dnsFiltered = dnsServers.map { it.trim() }.filter { it.isNotEmpty() }

        // Быстрый нативный путь (~120 мс вместо 5–6 с запуска PowerShell):
        // IPv4/IPv6 через CreateUnicastIpAddressEntry, MTU и метрика через SetIpInterfaceEntry
        // (как в wireguard-windows — гарантированно сбивает дефолтный MTU 65535 до 1280),
        // DNS через netsh по имени адаптера с откатом на Set-DnsClientServerAddress.
        if (adapterLuid != null && adapterLuid != 0L && WindowsAutostart.isWindows()) {
            val fastOk = runCatching {
                val ipOk = WindowsIpHelper.addUnicastIpv4(adapterLuid, cleanV4, 32)
                if (!ipOk) return@runCatching null
                if (cleanV6 != null) {
                    runCatching { WindowsIpHelper.addUnicastIpv6(adapterLuid, cleanV6, 128) }
                }
                val ifIndex = WindowsIpHelper.luidToIndex(adapterLuid) ?: return@runCatching null

                // 1. Жёстко ставим MTU и низкую метрику (metric=1) через нативный Win32 SetIpInterfaceEntry.
                var v4If = WindowsIpHelper.setInterfaceMtuAndMetric(adapterLuid, mtu = mtu, metric = 1, isIpv6 = false)
                if (!v4If.ok) {
                    onLog("SetIpInterfaceEntry IPv4 не сработал (rc=${v4If.win32Error}, mtu=${v4If.mtu}) — применяю MTU через PowerShell…")
                    val psMtu = runPs(
                        "Set-NetIPInterface -InterfaceIndex $ifIndex -AddressFamily IPv4 -InterfaceMetric 1 -NlMtuBytes $mtu -ErrorAction Stop",
                        timeoutMs = 8000L
                    )
                    if (!psMtu.ok) {
                        onLog("Предупреждение: не удалось выставить MTU=$mtu на $adapterName: ${psMtu.combined.take(120)}")
                    } else {
                        v4If = WindowsIpHelper.getInterfaceConfig(adapterLuid, isIpv6 = false)
                    }
                }

                // 2. Назначаем DNS на адаптер (с проверкой и откатом на Set-DnsClientServerAddress).
                val dnsV4 = dnsFiltered.filter { ':' !in it }
                var dnsMethod = "none"
                if (dnsV4.isNotEmpty()) {
                    var dnsSetOk = false
                    for (attempt in 0 until 5) {
                        val dnsRes = runner.run(
                            listOf("netsh.exe", "interface", "ipv4", "set", "dnsservers", "name=$adapterName", "source=static", "address=${dnsV4[0]}", "register=none", "validate=no"),
                            timeoutMs = 4000L
                        )
                        if (dnsRes.ok) {
                            dnsSetOk = true
                            break
                        }
                        Thread.sleep(150)
                    }
                    if (dnsSetOk) {
                        dnsMethod = "netsh"
                        dnsV4.drop(1).forEachIndexed { i, dns ->
                            runner.run(
                                listOf("netsh.exe", "interface", "ipv4", "add", "dnsservers", "name=$adapterName", "address=$dns", "index=${i + 2}", "validate=no"),
                                timeoutMs = 4000L
                            )
                        }
                    } else {
                        val dnsArrPs = (if (cleanV6 != null) dnsFiltered else dnsV4).joinToString(", ") { "'${psEscape(it)}'" }
                        val psDns = runPs(
                            "Set-DnsClientServerAddress -InterfaceIndex $ifIndex -ServerAddresses @($dnsArrPs) -ErrorAction Stop",
                            timeoutMs = 8000L
                        )
                        if (psDns.ok) {
                            dnsMethod = "ps"
                        } else {
                            dnsMethod = "failed"
                            onLog("Предупреждение: не удалось назначить DNS на $adapterName: ${psDns.combined.take(120)}")
                        }
                    }
                }

                // 3. IPv6 MTU/метрика/DNS — только если IPv6 действительно включён на адаптере.
                if (cleanV6 != null) {
                    val v6If = WindowsIpHelper.setInterfaceMtuAndMetric(adapterLuid, mtu = mtu, metric = 1, isIpv6 = true)
                    if (!v6If.ok) {
                        runPs(
                            "Set-NetIPInterface -InterfaceIndex $ifIndex -AddressFamily IPv6 -InterfaceMetric 1 -NlMtuBytes $mtu -ErrorAction SilentlyContinue",
                            timeoutMs = 6000L
                        )
                    }
                    val dnsV6 = dnsFiltered.filter { ':' in it }
                    if (dnsV6.isNotEmpty()) {
                        val v6DnsRes = runner.run(
                            listOf("netsh.exe", "interface", "ipv6", "set", "dnsservers", "name=$adapterName", "source=static", "address=${dnsV6[0]}", "register=none", "validate=no"),
                            timeoutMs = 4000L
                        )
                        if (v6DnsRes.ok) {
                            dnsV6.drop(1).forEachIndexed { i, dns ->
                                runner.run(
                                    listOf("netsh.exe", "interface", "ipv6", "add", "dnsservers", "name=$adapterName", "address=$dns", "index=${i + 2}", "validate=no"),
                                    timeoutMs = 4000L
                                )
                            }
                        }
                    }
                }

                val summary = "ifIndex=$ifIndex, IP=$cleanV4, MTU=${v4If.mtu}, metric=${v4If.metric}, DNS=${dnsV4.joinToString(",")} ($dnsMethod)"
                onLog("Адаптер $adapterName настроен: $summary")
                CommandResult(0, summary, "")
            }.getOrNull()
            if (fastOk != null) return fastOk
        }

        val safeName = psEscape(adapterName)
        val effectiveDnsForPs = if (cleanV6 != null) dnsFiltered else dnsFiltered.filter { ':' !in it }
        val dnsArrayPs = effectiveDnsForPs.joinToString(", ") { "'${psEscape(it)}'" }

        val script = buildString {
            appendLine("\$ErrorActionPreference = 'Stop'")
            appendLine("\$adapter = \$null")
            appendLine("for (\$i = 0; \$i -lt 25; \$i++) {")
            appendLine("  \$adapter = Get-NetAdapter -Name '$safeName' -ErrorAction SilentlyContinue")
            appendLine("  if (\$adapter) { break }")
            appendLine("  Start-Sleep -Milliseconds 150")
            appendLine("}")
            appendLine("if (-not \$adapter) { throw 'Адаптер $safeName не появился в Windows' }")
            appendLine("\$idx = \$adapter.ifIndex")
            appendLine("Get-NetIPAddress -InterfaceIndex \$idx -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:\$false -ErrorAction SilentlyContinue")
            appendLine("New-NetIPAddress -InterfaceIndex \$idx -IPAddress '${psEscape(cleanV4)}' -PrefixLength 32 -AddressFamily IPv4 -ErrorAction Stop | Out-Null")
            appendLine("Set-NetIPInterface -InterfaceIndex \$idx -AddressFamily IPv4 -InterfaceMetric 1 -NlMtuBytes $mtu -ErrorAction SilentlyContinue")
            if (cleanV6 != null) {
                appendLine("New-NetIPAddress -InterfaceIndex \$idx -IPAddress '${psEscape(cleanV6)}' -PrefixLength 128 -AddressFamily IPv6 -ErrorAction SilentlyContinue | Out-Null")
                appendLine("Set-NetIPInterface -InterfaceIndex \$idx -AddressFamily IPv6 -InterfaceMetric 1 -NlMtuBytes $mtu -ErrorAction SilentlyContinue")
            }
            if (effectiveDnsForPs.isNotEmpty()) {
                appendLine("Set-DnsClientServerAddress -InterfaceIndex \$idx -ServerAddresses @($dnsArrayPs) -ErrorAction SilentlyContinue")
            }
            appendLine("Write-Output \"ifIndex=\$idx\"")
        }
        return runPs(script, timeoutMs = 15_000L)
    }

    /**
     * Решает, нужно ли включать IPv6 на адаптере Wintun (адрес + DNS + маршруты).
     * В split-режиме (пресет обхода РФ) на IPv4-only провайдере нельзя вешать глобальный IPv6-адрес
     * без IPv6-маршрутов: Windows начнёт запрашивать AAAA и зависать на попытках IPv6.
     */
    override fun shouldEnableIpv6(allowedIpsCsv: String, enableIpv6Requested: Boolean): Boolean {
        if (!enableIpv6Requested) return false
        val v6Prefixes = SplitRoutes.prefixesOf(allowedIpsCsv).filter { ':' in it }
        if (v6Prefixes.isEmpty()) return false
        if (v6Prefixes.size <= 4) return true
        return hasPhysicalIpv6DefaultRoute()
    }

    /** Проверяет, есть ли у физического подключения пользователя глобальный IPv6-маршрут по умолчанию. */
    override fun hasPhysicalIpv6DefaultRoute(): Boolean {
        if (WindowsAutostart.isWindows()) {
            return runCatching { WindowsIpHelper.hasBestIpv6Route() }.getOrDefault(false)
        }
        val ps = """
            ${'$'}r = Get-NetRoute -DestinationPrefix '::/0' -AddressFamily IPv6 -ErrorAction SilentlyContinue |
                Where-Object { ${'$'}_.NextHop -and ${'$'}_.NextHop -ne '::' } |
                Select-Object -First 1
            if (${'$'}r) { Write-Output 'yes' }
        """.trimIndent()
        val res = runPs(ps, timeoutMs = 5000L)
        return res.ok && res.stdout.trim().equals("yes", ignoreCase = true)
    }

    /**
     * Устанавливает маршруты туннеля на адаптер Wintun.
     *
     * `0.0.0.0/0` автоматически разворачивается в `0.0.0.0/1` + `128.0.0.0/1`.
     * Если передан [adapterLuid] на Windows — маршруты ставятся напрямую через `iphlpapi.dll`
     * (`CreateIpForwardEntry2`), что в ~100× быстрее PowerShell `New-NetRoute` и критично
     * для пресета обхода РФ (~21 000 зарубежных подсетей).
     */
    override fun applyRoutes(
        adapterName: String,
        allowedIpsCsv: String,
        extraCidrs: List<String>,
        enableIpv6: Boolean,
        adapterLuid: Long?,
        excludeIpv4s: List<String>
    ): CommandResult {
        val allPrefixes = expandSafeRoutes(allowedIpsCsv, extraCidrs, enableIpv6, excludeIpv4s)
        if (allPrefixes.isEmpty()) return CommandResult(0, "нет маршрутов", "")

        val v4List = allPrefixes.filter { ':' !in it }
        var v6List = allPrefixes.filter { ':' in it }

        // Для split-списка IPv6 не добавляем IPv6-маршруты на IPv4-only провайдерах.
        if (v6List.size > 4 && !hasPhysicalIpv6DefaultRoute()) {
            onLog("Физический IPv6 у провайдера отсутствует — пропускаю ${v6List.size} IPv6-маршрутов")
            v6List = emptyList()
        }
        val prefixes = v4List + v6List

        // Быстрый путь: прямой Win32 IP Helper API (`CreateIpForwardEntry2`) по LUID адаптера Wintun.
        if (adapterLuid != null && WindowsAutostart.isWindows()) {
            val nativeRes = runCatching {
                WindowsIpHelper.addOnLinkRoutes(adapterLuid, prefixes, metric = 5)
            }.getOrNull()
            if (nativeRes != null && nativeRes.ok) {
                flushDns()
                val msg = "routes_native=${nativeRes.added + nativeRes.existed}/${nativeRes.total} за ${nativeRes.elapsedMs} мс" +
                    if (nativeRes.failed > 0) " (ошибок: ${nativeRes.failed})" else ""
                onLog("Маршруты применены: $msg")
                return CommandResult(0, msg, "")
            }
            onLog("Не удалось применить маршруты через iphlpapi.dll — пробую PowerShell…")
        }

        val safeName = psEscape(adapterName)
        val script = buildString {
            appendLine("\$adapter = Get-NetAdapter -Name '$safeName' -ErrorAction Stop")
            appendLine("\$idx = \$adapter.ifIndex")
            if (v4List.isNotEmpty()) {
                val arr = v4List.joinToString(", ") { "'${psEscape(it)}'" }
                appendLine("foreach (\$p in @($arr)) {")
                appendLine("  New-NetRoute -DestinationPrefix \$p -InterfaceIndex \$idx -NextHop '0.0.0.0' -RouteMetric 5 -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Out-Null")
                appendLine("}")
            }
            if (v6List.isNotEmpty()) {
                val arr = v6List.joinToString(", ") { "'${psEscape(it)}'" }
                appendLine("foreach (\$p in @($arr)) {")
                appendLine("  New-NetRoute -DestinationPrefix \$p -InterfaceIndex \$idx -NextHop '::' -RouteMetric 5 -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Out-Null")
                appendLine("}")
            }
            appendLine("Clear-DnsClientCache -ErrorAction SilentlyContinue")
            appendLine("Write-Output 'routes_ok=${v4List.size + v6List.size}'")
        }
        return runPs(script, timeoutMs = 20_000L)
    }

    override fun flushDns() {
        runner.run(listOf("ipconfig.exe", "/flushdns"), timeoutMs = 5000L)
    }

    private fun runPs(script: String, timeoutMs: Long): CommandResult =
        runner.run(
            listOf("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script),
            timeoutMs = timeoutMs
        )

    private fun psEscape(s: String): String = s.replace("'", "''")

    companion object {
        fun parseGatewayOutput(output: String): PhysicalGateway? {
            val line = output.lineSequence().map { it.trim() }.firstOrNull { '|' in it } ?: return null
            val parts = line.split('|')
            if (parts.size < 2) return null
            val hop = parts[0].trim()
            val idx = parts[1].trim().toIntOrNull() ?: return null
            if (CidrMath.parseIpv4(hop) == null || idx <= 0) return null
            val src = parts.getOrNull(2)?.trim()?.takeIf { CidrMath.parseIpv4(it) != null }.orEmpty()
            return PhysicalGateway(nextHop = hop, interfaceIndex = idx, sourceIp = src)
        }

        /**
         * Разворачивает `0.0.0.0/0` → `0.0.0.0/1, 128.0.0.0/1` и `::/0` → `::/1, 8000::/1`,
         * чтобы не затирать физический шлюз по умолчанию, объединяет с `extraCidrs` (Второй выход)
         * и **всегда вырезает `excludeIpv4s`** (IP точек WARP/Второго выхода) — петля маршрутизации
         * невозможна даже при сбое определения шлюза.
         */
        fun expandSafeRoutes(
            allowedIpsCsv: String,
            extraCidrs: List<String> = emptyList(),
            enableIpv6: Boolean = true,
            excludeIpv4s: List<String> = emptyList()
        ): List<String> {
            val raw = SplitRoutes.prefixesOf(allowedIpsCsv) + extraCidrs.map { it.trim() }.filter { '/' in it }
            val out = LinkedHashSet<String>()
            for (cidr in raw) {
                val c = cidr.trim()
                when {
                    c == "0.0.0.0/0" -> {
                        out.add("0.0.0.0/1")
                        out.add("128.0.0.0/1")
                    }
                    c == "::/0" -> {
                        if (enableIpv6) {
                            out.add("::/1")
                            out.add("8000::/1")
                        }
                    }
                    ':' in c -> if (enableIpv6) out.add(c)
                    else -> out.add(c)
                }
            }
            val cleanExcludes = excludeIpv4s.filter { CidrMath.parseIpv4(it) != null }.distinct()
            if (cleanExcludes.isEmpty()) return out.toList()
            val excludedCsv = CidrMath.excludeIpv4(out.joinToString(", "), cleanExcludes)
            return SplitRoutes.prefixesOf(excludedCsv)
        }
    }
}
