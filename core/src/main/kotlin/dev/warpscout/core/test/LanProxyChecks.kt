package dev.warpscout.core.test

import dev.warpscout.core.config.SplitRoutes
import dev.warpscout.core.dpi.TcpPacket
import dev.warpscout.core.lan.LanClientStat
import dev.warpscout.core.lan.LanDomainRouter
import dev.warpscout.core.lan.LanDomainRouter.Decision
import dev.warpscout.core.lan.LanProxyConfig
import dev.warpscout.core.lan.LanProxyServer
import dev.warpscout.core.lan.LanProxyStatus
import dev.warpscout.core.lan.QrCode
import dev.warpscout.core.lists.ListStore
import dev.warpscout.core.state.ServiceSettings
import dev.warpscout.core.tunnel.ExitRouter
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.Base64
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/** Офлайн-проверки локального LAN-прокси (конфиг, роутер/PAC, SOCKS5, HTTP, учёт клиентов, QR). */
class LanProxyChecks(
    private val check: (name: String, ok: Boolean, detail: String) -> Unit,
) {
    fun run() {
        checkConfigAndUrls()
        checkLanAddressFilter()
        checkRouterAndPac()
        checkServiceSettingsRoundtrip()
        checkServerProtocols()
        checkQrEncoder()
        checkSplitRoutesExcludeLan()
    }

    private fun checkConfigAndUrls() {
        val u = LanProxyConfig.generateUsername()
        val p = LanProxyConfig.generatePassword()
        check("LAN: генерация логина/пароля", u.startsWith("ws_") && u.length == 9 && p.length == 12, "$u / len=${p.length}")

        check("LAN: валидация портов по умолчанию", LanProxyConfig.validatePorts(10808, 10809) == null, "10808/10809")
        check("LAN: валидация одного отключённого порта", LanProxyConfig.validatePorts(10808, 0) == null && LanProxyConfig.validatePorts(0, 10809) == null, "0 allowed")
        check("LAN: запрет двух нулевых портов", LanProxyConfig.validatePorts(0, 0) != null, "0/0 rejected")
        check("LAN: запрет одинаковых портов", LanProxyConfig.validatePorts(10808, 10808) != null, "equal rejected")
        check("LAN: запрет привилегированного порта", LanProxyConfig.validatePorts(80, 10809) != null, "80 rejected")

        val tg = LanProxyConfig.telegramUrl("192.168.43.1", 10808, "ws_ab", "a/b+c=d", noAuth = false)
        check("LAN: tg://socks URL + percent-encoding", tg == "tg://socks?server=192.168.43.1&port=10808&user=ws_ab&pass=a%2Fb%2Bc%3Dd", tg)
        val tgOpen = LanProxyConfig.telegramUrl("192.168.43.1", 10808, "ws_ab", "secret", noAuth = true)
        check("LAN: tg://socks без пароля", tgOpen == "tg://socks?server=192.168.43.1&port=10808", tgOpen)

        val s5 = LanProxyConfig.socksUrl("fd12::1", 10808, "u", "p@s", noAuth = false)
        check("LAN: socks5:// с IPv6 и кодированием", s5 == "socks5://u:p%40s@[fd12::1]:10808", s5)
        val masked = LanProxyConfig.maskUrlSecret(tg, "a/b+c=d")
        check("LAN: маскировка пароля в предпросмотре", !masked.contains("a%2Fb") && masked.contains("pass=••••••••"), masked)

        val st = LanProxyStatus(
            running = true,
            socksPort = 10808,
            httpPort = 10809,
            activeConnections = 2,
            totalConnections = 15,
            bytesUp = 1234,
            bytesDown = 5678,
            proxyDomains = 42,
            directDomains = 7,
            secondDomains = 3,
            fullTunnel = false,
            operaReady = true,
            secondReady = true,
            updatedAtMs = 1700000000000L,
            clients = listOf(LanClientStat("192.168.43.22", 2, 10, 500, 2000, 1700000000000L, "SOCKS5")),
        )
        val decoded = LanProxyStatus.fromJson(st.toJson())
        check("LAN: JSON roundtrip LanProxyStatus", decoded == st, "clients=${decoded.clients.size}")
    }

    private fun checkLanAddressFilter() {
        val allowed = listOf("127.0.0.1", "10.0.0.5", "172.16.0.1", "172.31.255.254", "192.168.43.10", "169.254.1.2", "::1", "fd12::1", "fe80::1")
        val denied = listOf("8.8.8.8", "100.64.0.1", "172.32.0.1", "192.169.0.1", "77.111.247.19", "2001:4860:4860::8888")
        val okAllow = allowed.all { LanProxyConfig.isLanAddress(InetAddress.getByName(it)) }
        val okDeny = denied.none { LanProxyConfig.isLanAddress(InetAddress.getByName(it)) }
        val mapped = LanProxyConfig.normalizeClientIp(InetAddress.getByAddress(byteArrayOf(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, -1, -64, -88, 43, 9)))
        check("LAN: фильтр локальных адресов (allow/deny/CGNAT)", okAllow && okDeny, "allow=$okAllow deny=$okDeny")
        check("LAN: нормализация IPv4-mapped IPv6", mapped == "192.168.43.9", mapped)
    }

    private fun checkRouterAndPac() {
        val router = LanDomainRouter(
            proxyDomains = setOf("youtube.com", "googlevideo.com", "overlap.ru"),
            directDomains = setOf("gosuslugi.ru", "overlap.ru"),
            secondDomains = setOf("openai.com"),
            proxyCidrs = listOf("149.154.160.0/20"),
            directCidrs = listOf("77.88.0.0/18"),
        )
        val cfgAuto = LanProxyConfig(mode = LanProxyConfig.MODE_CONFIG, exit = LanProxyConfig.EXIT_AUTO)
        val cfgOpera = LanProxyConfig(mode = LanProxyConfig.MODE_CONFIG, exit = LanProxyConfig.EXIT_OPERA)
        val cfgAll = LanProxyConfig(mode = LanProxyConfig.MODE_ALL, exit = LanProxyConfig.EXIT_WARP)

        val dOk = router.decide("www.youtube.com.", cfgAuto, hasSecondExit = true) == Decision.WARP &&
            router.decide("overlap.ru", cfgAuto, hasSecondExit = true) == Decision.DIRECT &&
            router.decide("sub.gosuslugi.ru", cfgAuto, hasSecondExit = true) == Decision.DIRECT &&
            router.decide("api.openai.com", cfgAuto, hasSecondExit = true) == Decision.SECOND &&
            router.decide("api.openai.com", cfgAuto, hasSecondExit = false) == Decision.WARP &&
            router.decide("example.org", cfgAuto, hasSecondExit = true) == Decision.DIRECT &&
            router.decide("149.154.167.41", cfgAuto, hasSecondExit = true) == Decision.WARP &&
            router.decide("77.88.55.242", cfgAuto, hasSecondExit = true) == Decision.DIRECT &&
            router.decide("192.168.1.1", cfgAll, hasSecondExit = true) == Decision.DIRECT &&
            router.decide("printer.local", cfgAll, hasSecondExit = true) == Decision.DIRECT &&
            router.decide("youtube.com", cfgOpera, hasSecondExit = true) == Decision.OPERA &&
            router.decide("example.org", cfgOpera, hasSecondExit = true) == Decision.DIRECT &&
            router.decide("example.org", cfgAll, hasSecondExit = true) == Decision.WARP
        check("LAN: маршрутизация доменов, CIDR и выходов", dOk, "all cases ok=$dOk")

        val storeMap = mapOf(
            "youtube" to "youtube.com\n||ytimg.com\n",
            "ru-banks" to "sberbank.ru\n",
            "openai" to "chatgpt.com\n",
        )
        val store = ListStore { storeMap[it] }
        val fromCfg = LanDomainRouter.fromConfig(
            store = store,
            blockIds = listOf("youtube", "openai"),
            directIds = listOf("ru-banks"),
            secondIds = listOf("openai"),
            tunnelSites = "https://discord.com/app, 198.51.100.0/24",
            secondSites = "claude.ai",
        )
        val cfgOk = fromCfg.decide("cdn.ytimg.com", cfgAuto, hasSecondExit = true) == Decision.WARP &&
            fromCfg.decide("sberbank.ru", cfgAuto, hasSecondExit = true) == Decision.DIRECT &&
            fromCfg.decide("chatgpt.com", cfgAuto, hasSecondExit = true) == Decision.SECOND &&
            fromCfg.decide("claude.ai", cfgAuto, hasSecondExit = true) == Decision.SECOND &&
            fromCfg.decide("discord.com", cfgAuto, hasSecondExit = true) == Decision.WARP &&
            fromCfg.decide("198.51.100.7", cfgAuto, hasSecondExit = true) == Decision.WARP
        check("LAN: сборка роутера из списков и своих сайтов", cfgOk, "proxy=${fromCfg.proxyDomains.size} second=${fromCfg.secondDomains.size} direct=${fromCfg.directDomains.size}")

        val domainOnly = LanDomainRouter(proxyDomains = setOf("youtube.com"), directDomains = setOf("sber.ru"))
        val pacSmall = domainOnly.buildPac("192.168.43.1:10809", cfgAuto, maxDomains = 100)
        check("LAN: PAC компактный словарь доменов", pacSmall.contains("'youtube.com':1") && pacSmall.contains("'sber.ru':1") && pacSmall.contains("PROXY 192.168.43.1:10809"), "len=${pacSmall.length}")

        val pacBig = LanDomainRouter(proxyDomains = (1..20).map { "d$it.example" }.toSet())
            .buildPac("192.168.43.1:10809", cfgAuto, maxDomains = 5)
        check("LAN: PAC fallback при превышении лимита доменов", !pacBig.contains("'d1.example'") && pacBig.contains("PROXY 192.168.43.1:10809"), "fallback ok")

        val sanitized = LanDomainRouter.sanitizeHostPort("192.168.1.1:10809';alert(1)//")
        check("LAN: санитизация Host в PAC", sanitized == "192.168.1.1:10809", sanitized)
    }

    private fun checkServiceSettingsRoundtrip() {
        val orig = ServiceSettings(
            lanProxyEnabled = true,
            lanProxySocksPort = 11808,
            lanProxyHttpPort = 0,
            lanProxyUser = "ws_test12",
            lanProxyPass = "Pass1234Word",
            lanProxyNoAuth = true,
            lanProxyMode = LanProxyConfig.MODE_ALL,
            lanProxyExit = LanProxyConfig.EXIT_OPERA,
            lanProxyLanOnly = false,
            lanProxyStrictTun = true,
            lanBlockIds = listOf("youtube"),
            lanDirectIds = listOf("ru-banks"),
            lanSecondIds = listOf("openai"),
            lanTunnelSites = "discord.com",
            lanSecondDomains = "openai.com",
        )
        val back = ServiceSettings.fromJson(orig.toJson())
        check("LAN: ServiceSettings JSON roundtrip", back == orig, "socks=${back?.lanProxySocksPort} http=${back?.lanProxyHttpPort}")
        val legacy = ServiceSettings.fromJson("""{"ver":1}""")
        check("LAN: ServiceSettings старый JSON -> порты по умолчанию", legacy != null && legacy.lanProxySocksPort == 10808 && legacy.lanProxyHttpPort == 10809 && !legacy.lanProxyEnabled, "${legacy?.lanProxySocksPort}/${legacy?.lanProxyHttpPort}")
    }

    private fun checkServerProtocols() {
        // Локальный echo-сервер, к которому фейковый dialer направляет все прокси-соединения.
        val echoServer = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        val echoStop = AtomicBoolean(false)
        val echoThread = Thread({
            while (!echoStop.get() && !echoServer.isClosed) {
                val s = try {
                    echoServer.accept()
                } catch (_: Throwable) {
                    break
                }
                Thread({
                    try {
                        val inp = s.getInputStream()
                        val out = s.getOutputStream()
                        val buf = ByteArray(4096)
                        while (true) {
                            val n = inp.read(buf)
                            if (n < 0) break
                            out.write(buf, 0, n)
                            out.flush()
                        }
                    } catch (_: Throwable) {
                    } finally {
                        runCatching { s.close() }
                    }
                }, "lan-test-echo-c").apply { isDaemon = true; start() }
            }
        }, "lan-test-echo").apply { isDaemon = true; start() }

        val seen = CopyOnWriteArrayList<Triple<String, Int, Decision>>()
        val secretPass = "S3cr3tPassXYZ"
        val router = LanDomainRouter(proxyDomains = setOf("example.com"), secondDomains = setOf("second.test"))
        val initialCfg = LanProxyConfig(
            enabled = true,
            socksPort = 10808,
            httpPort = 10809,
            username = "ws_user",
            password = secretPass,
            noAuth = false,
            mode = LanProxyConfig.MODE_CONFIG,
            exit = LanProxyConfig.EXIT_AUTO,
            lanOnly = true,
        )
        val server = LanProxyServer(
            initialConfig = initialCfg,
            initialRouter = router,
            dialer = { host, port, decision, _, timeoutMs, _ ->
                seen.add(Triple(host, port, decision))
                val up = Socket()
                up.connect(java.net.InetSocketAddress("127.0.0.1", echoServer.localPort), timeoutMs)
                LanProxyServer.wrapSocket(up)
            },
            env = { LanProxyServer.EnvSnapshot(fullTunnel = true, operaReady = true, secondReady = true) },
            dialTimeoutMs = 3_000,
            headTimeoutMs = 3_000,
        )
        try {
            val started = server.start(ephemeralSocksForTest = true, ephemeralHttpForTest = true)
            val sPort = server.boundSocksPort
            val hPort = server.boundHttpPort
            check("LAN: старт SOCKS5 + HTTP на эфемерных портах", started && sPort > 0 && hPort > 0, "socks=$sPort http=$hPort")
            if (!started) return

            // 1. SOCKS5 отклоняет no-auth когда включён пароль.
            val noAuthRejected = Socket("127.0.0.1", sPort).use { s ->
                s.soTimeout = 2_000
                s.getOutputStream().write(byteArrayOf(0x05, 0x01, 0x00))
                val r = ByteArray(2)
                readExact(s.getInputStream(), r)
                r[0] == 0x05.toByte() && r[1] == 0xFF.toByte()
            }
            check("LAN: SOCKS5 отклоняет вход без пароля (0xFF)", noAuthRejected, "ok=$noAuthRejected")

            // 2. SOCKS5 отклоняет неверный пароль.
            val badPassRejected = Socket("127.0.0.1", sPort).use { s ->
                s.soTimeout = 2_000
                val out = s.getOutputStream()
                val inp = s.getInputStream()
                out.write(byteArrayOf(0x05, 0x01, 0x02))
                val r1 = ByteArray(2); readExact(inp, r1)
                sendSocksAuth(out, "ws_user", "wrong")
                val r2 = ByteArray(2); readExact(inp, r2)
                r1[1] == 0x02.toByte() && r2[1] == 0x01.toByte()
            }
            check("LAN: SOCKS5 отклоняет неверный пароль", badPassRejected, "ok=$badPassRejected")

            // 3. SOCKS5 с верным паролем + echo + активный счётчик.
            val activeSeen = AtomicBoolean(false)
            val socksOk = Socket("127.0.0.1", sPort).use { s ->
                s.soTimeout = 2_000
                val out = s.getOutputStream()
                val inp = s.getInputStream()
                out.write(byteArrayOf(0x05, 0x02, 0x00, 0x02))
                val r1 = ByteArray(2); readExact(inp, r1)
                sendSocksAuth(out, "ws_user", secretPass)
                val r2 = ByteArray(2); readExact(inp, r2)
                val hostBytes = "example.com".toByteArray()
                val req = ByteArray(4 + 1 + hostBytes.size + 2)
                req[0] = 0x05; req[1] = 0x01; req[2] = 0x00; req[3] = 0x03; req[4] = hostBytes.size.toByte()
                hostBytes.copyInto(req, 5)
                req[5 + hostBytes.size] = 0x01; req[6 + hostBytes.size] = 0xBB.toByte() // 443
                out.write(req); out.flush()
                val r3 = ByteArray(10); readExact(inp, r3)
                val snap = server.snapshot()
                activeSeen.set(snap.activeConnections >= 1 && snap.clients.any { it.ip == "127.0.0.1" && it.active >= 1 })
                val payload = "hello-socks5-tunnel".toByteArray()
                out.write(payload); out.flush()
                val echoed = ByteArray(payload.size); readExact(inp, echoed)
                r1[1] == 0x02.toByte() && r2[1] == 0x00.toByte() && r3[1] == 0x00.toByte() && echoed.contentEquals(payload)
            }
            check("LAN: SOCKS5 CONNECT + auth + эхо-пересылка", socksOk, "ok=$socksOk")
            check("LAN: учёт активного клиента в ОЗУ", activeSeen.get(), "activeSeen=${activeSeen.get()}")
            check("LAN: решение роутера для SOCKS5 (example.com -> WARP)", seen.any { it.first == "example.com" && it.second == 443 && it.third == Decision.WARP }, seen.toString())

            // 4. SOCKS5 отклоняет UDP ASSOCIATE (0x07) и loopback (0x02).
            val udpAndLoopOk = run {
                val udpCode = socks5RawCmd(sPort, "ws_user", secretPass, 0x03, byteArrayOf(0x01, 93, -72, -40, 34, 0, 53))
                val loopCode = socks5RawCmd(sPort, "ws_user", secretPass, 0x01, byteArrayOf(0x01, 127, 0, 0, 1, 0, 80))
                udpCode == 0x07 && loopCode == 0x02
            }
            check("LAN: SOCKS5 отклоняет UDP (0x07) и loopback (0x02)", udpAndLoopOk, "ok=$udpAndLoopOk")

            // 5. HTTP CONNECT без пароля -> 407, с паролем + leftover байтами -> 200 + эхо.
            val http407 = httpExchange(hPort, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            check("LAN: HTTP CONNECT без пароля -> 407", http407.startsWith("HTTP/1.1 407") && http407.contains("Proxy-Authenticate: Basic"), http407.lineSequence().firstOrNull().orEmpty())

            val basic = Base64.getEncoder().encodeToString("ws_user:$secretPass".toByteArray())
            val connectOk = Socket("127.0.0.1", hPort).use { s ->
                s.soTimeout = 2_000
                val out = s.getOutputStream()
                val inp = s.getInputStream()
                // Отправляем заголовок и первые байты данных в одном пакете (проверка leftover).
                val combined = "CONNECT second.test:8443 HTTP/1.1\r\nHost: second.test:8443\r\nProxy-Authorization: Basic $basic\r\n\r\nPING-LEFT".toByteArray()
                out.write(combined); out.flush()
                val respHead = readUntilDoubleCrlf(inp)
                val echoed = ByteArray(9); readExact(inp, echoed)
                respHead.startsWith("HTTP/1.1 200") && String(echoed) == "PING-LEFT"
            }
            check("LAN: HTTP CONNECT + auth + leftover байты", connectOk, "ok=$connectOk")
            check("LAN: решение роутера для HTTP (second.test -> SECOND)", seen.any { it.first == "second.test" && it.third == Decision.SECOND }, seen.lastOrNull().toString())

            // 6. Обычный HTTP GET: Proxy-Authorization вырезается, Connection: close добавляется.
            val plainHttp = httpExchange(
                hPort,
                "GET http://direct.example/test?x=1 HTTP/1.1\r\nHost: direct.example\r\nProxy-Authorization: Basic $basic\r\nProxy-Connection: keep-alive\r\n\r\n",
                halfClose = true,
            )
            val plainOk = plainHttp.startsWith("GET /test?x=1 HTTP/1.1\r\n") &&
                !plainHttp.contains("Proxy-Authorization", ignoreCase = true) &&
                !plainHttp.contains("Proxy-Connection", ignoreCase = true) &&
                plainHttp.contains("Connection: close\r\n")
            check("LAN: обычный HTTP-прокси (зачистка Proxy-* заголовков)", plainOk, plainHttp.lineSequence().firstOrNull().orEmpty())

            // 7. `/` и `/proxy.pac` без пароля и без утечки пароля + 404.
            val home = httpExchange(hPort, "GET / HTTP/1.1\r\nHost: 192.168.43.1:$hPort\r\n\r\n")
            val homeOk = home.startsWith("HTTP/1.1 200") && home.contains("$sPort") && home.contains("$hPort") && !home.contains(secretPass) && !home.contains("ws_user")
            check("LAN: страница / без авторизации и без утечки пароля", homeOk, "len=${home.length}")

            val pac = httpExchange(hPort, "GET /proxy.pac HTTP/1.1\r\nHost: 192.168.43.1:$hPort';alert(1)//\r\n\r\n")
            val pacOk = pac.startsWith("HTTP/1.1 200") && pac.contains("x-ns-proxy-autoconfig") && pac.contains("'PROXY 192.168.43.1:$hPort'") && !pac.contains("alert") && !pac.contains(secretPass)
            check("LAN: /proxy.pac без авторизации и с санитизацией Host", pacOk, "len=${pac.length}")

            val notFound = httpExchange(hPort, "GET /unknown HTTP/1.1\r\nHost: 192.168.43.1:$hPort\r\n\r\n")
            check("LAN: неизвестный путь -> 404", notFound.startsWith("HTTP/1.1 404"), notFound.lineSequence().firstOrNull().orEmpty())

            // 8. Горячее обновление конфига (noAuth = true) без перезапуска.
            server.updateConfig(initialCfg.copy(noAuth = true))
            val openOk = Socket("127.0.0.1", sPort).use { s ->
                s.soTimeout = 2_000
                s.getOutputStream().write(byteArrayOf(0x05, 0x01, 0x00))
                val r = ByteArray(2); readExact(s.getInputStream(), r)
                r[0] == 0x05.toByte() && r[1] == 0x00.toByte()
            }
            check("LAN: updateConfig на лету (включение noAuth)", openOk, "ok=$openOk")

            // 9. Сброс счётчиков и завершение.
            Thread.sleep(60)
            val beforeReset = server.snapshot()
            server.resetStats()
            val afterReset = server.snapshot()
            check("LAN: подсчёт байт/соединений и resetStats()", beforeReset.totalConnections >= 5 && beforeReset.bytesUp > 0 && afterReset.totalConnections == 0L && afterReset.clients.isEmpty(), "before=${beforeReset.totalConnections}/${beforeReset.bytesUp} after=${afterReset.totalConnections}")

            server.stop()
            check("LAN: чистая остановка сервера", !server.isRunning && server.boundSocksPort == 0 && server.boundHttpPort == 0, "stopped")
        } finally {
            server.stop()
            echoStop.set(true)
            runCatching { echoServer.close() }
            runCatching { echoThread.join(500) }
        }
    }

    private fun checkSplitRoutesExcludeLan() {
        val routes = SplitRoutes.excludeLan(
            listOf("0.0.0.0/0", "::/0"),
            keepHosts = listOf("1.1.1.1", "10.2.0.1", "127.0.0.1", "0.0.0.0", "fd00::53", "2606:4700::1111", "fe80::1", "::1"),
            allowV6 = true,
        )
        fun ipv4Covers(ip: String): Boolean {
            val bytes = InetAddress.getByName(ip).address
            val addr = ((bytes[0].toInt() and 0xFF) shl 24) or
                ((bytes[1].toInt() and 0xFF) shl 16) or
                ((bytes[2].toInt() and 0xFF) shl 8) or
                (bytes[3].toInt() and 0xFF)
            return routes.any { cidr ->
                if (cidr.contains(':')) return@any false
                val p = cidr.split('/')
                val bits = p[1].toInt()
                val nb = InetAddress.getByName(p[0]).address
                val net = ((nb[0].toInt() and 0xFF) shl 24) or
                    ((nb[1].toInt() and 0xFF) shl 16) or
                    ((nb[2].toInt() and 0xFF) shl 8) or
                    (nb[3].toInt() and 0xFF)
                val mask = if (bits == 0) 0 else -1 shl (32 - bits)
                (addr and mask) == (net and mask)
            }
        }
        val excludedIps = listOf("0.0.0.1", "10.0.0.1", "10.255.255.254", "127.0.0.1", "169.254.1.1", "172.16.0.2", "172.31.255.254", "192.168.0.1", "192.168.43.1", "192.168.43.120", "224.0.0.1", "240.0.0.1")
        val keptIps = listOf("1.1.1.1", "8.8.8.8", "10.2.0.1", "100.64.0.1", "162.159.192.1", "172.15.255.255", "172.32.0.1", "172.64.36.1", "192.167.255.255", "192.169.0.1")
        check("LAN: excludeLan убирает приватные/hotspot IPv4", excludedIps.none { ipv4Covers(it) }, excludedIps.filter { ipv4Covers(it) }.toString())
        check("LAN: excludeLan сохраняет публичные IPv4, CGNAT и DNS 10.2.0.1", keptIps.all { ipv4Covers(it) }, keptIps.filterNot { ipv4Covers(it) }.toString())
        check("LAN: excludeLan не дублирует 1.1.1.1/32 и 127.0.0.1/32", "1.1.1.1/32" !in routes && "127.0.0.1/32" !in routes, "size=${routes.size}")
        check("LAN: excludeLan заменяет ::/0 на 2000::/3 и хранит fd00::53/128", "::/0" !in routes && "2000::/3" in routes && "fd00::53/128" in routes && "fe80::1/128" !in routes && "2606:4700::1111/128" !in routes, routes.filter { it.contains(':') }.toString())
        val split = SplitRoutes.excludeLan(listOf("162.159.192.0/24", "1.1.1.1/32"))
        check("LAN: excludeLan не трогает частичные маршруты", split == listOf("162.159.192.0/24", "1.1.1.1/32"), split.toString())

        val protectedCalls = java.util.concurrent.atomic.AtomicInteger(0)
        val srv = LanProxyServer(
            initialConfig = LanProxyConfig(socksPort = 0, httpPort = 10809, noAuth = true, lanOnly = true),
            initialRouter = LanDomainRouter(),
            dialer = { _, _, _, _, _, _ -> throw java.io.IOException("unused") },
            protectClient = {
                protectedCalls.incrementAndGet()
                true
            },
        )
        check("LAN: старт сервера с protectClient", srv.start(ephemeralSocksForTest = false, ephemeralHttpForTest = true), srv.lastError)
        try {
            val resp = httpExchange(srv.boundHttpPort, "GET /proxy.pac HTTP/1.0\r\nHost: 127.0.0.1:${srv.boundHttpPort}\r\n\r\n")
            check("LAN: protectClient вызывается для принятого клиента", protectedCalls.get() >= 1 && resp.contains("200"), "calls=${protectedCalls.get()}")
        } finally {
            srv.stop()
        }
    }

    private fun checkQrEncoder() {
        val samples = listOf(
            "Hi" to 1, // v1
            "tg://socks?server=192.168.43.1&port=10808&user=ws_ab12cd&pass=Xy92kLm8Pq12" to 5, // v5 (74 bytes <= 84)
            "socks5://ws_ab12cd:Xy92kLm8Pq12@192.168.43.1:10808/" + "a".repeat(80) to 8, // v8 (131 bytes -> >=7, version info)
            "https://example.com/" + "q".repeat(200) to 11, // v11 (220 bytes -> >=10, 16-bit length)
            "Привет, мир! 123" to 2, // UTF-8
        )
        for ((text, expectedVer) in samples) {
            val m = QrCode.encode(text)
            val decoded = verifyAndDecodeQr(m)
            check(
                "LAN: QR encode/decode v${m.version} (${text.toByteArray().size} B)",
                m.version == expectedVer && decoded == text,
                if (decoded == text) "size=${m.size} mask=${m.mask}" else "expected='$text' got='$decoded' ver=${m.version}",
            )
        }
        val tooLong = runCatching { QrCode.encode("x".repeat(400)) }.isFailure
        check("LAN: QR отклоняет слишком длинную строку (>362 B)", tooLong, "rejected=$tooLong")
        val pbm = QrCode.encode("OK").toPbm(quietZone = 2, scale = 1)
        check("LAN: QR экспорт в PBM", pbm.startsWith("P1\n25 25\n"), pbm.lineSequence().take(2).joinToString(" "))
    }

    /** Независимо проверяет finder/timing/dark/format-BCH/version-BCH/RS-синдромы и декодирует байты из матрицы. */
    private fun verifyAndDecodeQr(m: QrCode.Matrix): String? {
        val size = m.size
        val ver = m.version
        if (size != ver * 4 + 17) return "bad-size"
        // 1. Тёмный модуль.
        if (!m.get(8, size - 8)) return "missing-dark-module"
        // 2. Полосы синхронизации.
        for (i in 8 until size - 8) {
            if (m.get(6, i) != (i % 2 == 0) || m.get(i, 6) != (i % 2 == 0)) return "bad-timing-$i"
        }
        // 3. Две копии форматной информации + BCH + XOR 0x5412.
        var f1 = 0
        for (i in 0..5) if (m.get(8, i)) f1 = f1 or (1 shl i)
        if (m.get(8, 7)) f1 = f1 or (1 shl 6)
        if (m.get(8, 8)) f1 = f1 or (1 shl 7)
        if (m.get(7, 8)) f1 = f1 or (1 shl 8)
        for (i in 9..14) if (m.get(14 - i, 8)) f1 = f1 or (1 shl i)

        var f2 = 0
        for (i in 0..7) if (m.get(size - 1 - i, 8)) f2 = f2 or (1 shl i)
        for (i in 8..14) if (m.get(8, size - 15 + i)) f2 = f2 or (1 shl i)
        if (f1 != f2) return "format-mismatch"
        val rawFmt = f1 xor 0x5412
        val data5 = rawFmt ushr 10
        var rem = data5
        for (i in 0 until 10) rem = (rem shl 1) xor ((rem ushr 9) * 0x537)
        if (rem != (rawFmt and 0x3FF)) return "format-bch"
        if ((data5 ushr 3) != 0b00) return "format-ecl"
        val mask = data5 and 7
        if (mask != m.mask) return "format-mask"

        // 4. Версионная информация (v >= 7).
        if (ver >= 7) {
            var v1 = 0
            var v2 = 0
            for (i in 0 until 18) {
                val a = size - 11 + i % 3
                val b = i / 3
                if (m.get(a, b)) v1 = v1 or (1 shl i)
                if (m.get(b, a)) v2 = v2 or (1 shl i)
            }
            if (v1 != v2 || (v1 ushr 12) != ver) return "version-mismatch"
        }

        // 5. Снимаем маску, читаем кодовые слова зигзагом.
        val fnMod = BooleanArray(size * size)
        val isFn = BooleanArray(size * size)
        QrCode.drawFunctionPatterns(ver, size, fnMod, isFn)
        val rawCw = QrCode.numRawDataModules(ver) / 8
        val all = ByteArray(rawCw)
        var bitIdx = 0
        val totalBits = rawCw * 8
        var right = size - 1
        while (right >= 1) {
            if (right == 6) right = 5
            for (vert in 0 until size) {
                val upward = ((right + 1) and 2) == 0
                val y = if (upward) size - 1 - vert else vert
                for (j in 0..1) {
                    val x = right - j
                    val idx = y * size + x
                    if (!isFn[idx] && bitIdx < totalBits) {
                        val bit = m.get(x, y) xor QrCode.maskBit(mask, x, y)
                        if (bit) all[bitIdx ushr 3] = (all[bitIdx ushr 3].toInt() or (1 shl (7 - (bitIdx and 7)))).toByte()
                        bitIdx++
                    }
                }
            }
            right -= 2
        }

        // 6. Деинтерливинг + проверка синдромов Рида-Соломона (на корнях α^0 .. α^(ec-1)).
        val numBlocks = QrCode.NUM_BLOCKS_M[ver]
        val ecLen = QrCode.ECC_PER_BLOCK_M[ver]
        val numShort = numBlocks - rawCw % numBlocks
        val shortData = rawCw / numBlocks - ecLen
        val dataBlocks = Array(numBlocks) { ByteArray(shortData + if (it < numShort) 0 else 1) }
        val eccBlocks = Array(numBlocks) { ByteArray(ecLen) }
        var k = 0
        for (i in 0 until shortData + 1) {
            for (j in 0 until numBlocks) if (i < dataBlocks[j].size) dataBlocks[j][i] = all[k++]
        }
        for (i in 0 until ecLen) {
            for (j in 0 until numBlocks) eccBlocks[j][i] = all[k++]
        }
        for (j in 0 until numBlocks) {
            val cw = dataBlocks[j] + eccBlocks[j]
            var root = 1
            for (r in 0 until ecLen) {
                var acc = 0
                for (b in cw) acc = QrCode.rsMultiply(acc, root) xor (b.toInt() and 0xFF)
                if (acc != 0) return "rs-syndrome-b$j-r$r"
                root = QrCode.rsMultiply(root, 2)
            }
        }
        val flat = ByteArrayOutputStream()
        for (db in dataBlocks) flat.write(db)
        val bytes = flat.toByteArray()
        var pos = 0
        fun readBits(n: Int): Int {
            var v = 0
            repeat(n) {
                v = (v shl 1) or ((bytes[pos ushr 3].toInt() ushr (7 - (pos and 7))) and 1)
                pos++
            }
            return v
        }
        if (readBits(4) != 0b0100) return "bad-mode"
        val len = readBits(if (ver <= 9) 8 else 16)
        val out = ByteArray(len) { readBits(8).toByte() }
        return String(out, Charsets.UTF_8)
    }

    private fun sendSocksAuth(out: OutputStream, user: String, pass: String) {
        val ub = user.toByteArray()
        val pb = pass.toByteArray()
        val buf = ByteArray(3 + ub.size + pb.size)
        buf[0] = 0x01
        buf[1] = ub.size.toByte()
        ub.copyInto(buf, 2)
        buf[2 + ub.size] = pb.size.toByte()
        pb.copyInto(buf, 3 + ub.size)
        out.write(buf)
        out.flush()
    }

    private fun socks5RawCmd(port: Int, user: String, pass: String, cmd: Int, addrAndPort: ByteArray): Int =
        Socket("127.0.0.1", port).use { s ->
            s.soTimeout = 2_000
            val out = s.getOutputStream()
            val inp = s.getInputStream()
            out.write(byteArrayOf(0x05, 0x01, 0x02))
            readExact(inp, ByteArray(2))
            sendSocksAuth(out, user, pass)
            readExact(inp, ByteArray(2))
            val req = ByteArray(3 + addrAndPort.size)
            req[0] = 0x05; req[1] = cmd.toByte(); req[2] = 0x00
            addrAndPort.copyInto(req, 3)
            out.write(req); out.flush()
            val rep = ByteArray(10)
            readExact(inp, rep)
            rep[1].toInt() and 0xFF
        }

    private fun httpExchange(port: Int, request: String, halfClose: Boolean = false): String =
        Socket("127.0.0.1", port).use { s ->
            s.soTimeout = 2_000
            val out = s.getOutputStream()
            out.write(request.toByteArray(Charsets.ISO_8859_1))
            out.flush()
            if (halfClose) runCatching { s.shutdownOutput() }
            val baos = ByteArrayOutputStream()
            val buf = ByteArray(4096)
            val inp = s.getInputStream()
            while (true) {
                val n = inp.read(buf)
                if (n < 0) break
                baos.write(buf, 0, n)
            }
            String(baos.toByteArray(), Charsets.UTF_8)
        }

    private fun buildDnsQuery(txId: Int, domain: String, qtype: Int = 1): ByteArray {
        val out = ByteArrayOutputStream()
        out.write((txId ushr 8) and 0xFF)
        out.write(txId and 0xFF)
        out.write(0x01) // RD=1
        out.write(0x00)
        out.write(0x00); out.write(0x01) // QDCOUNT=1
        out.write(0x00); out.write(0x00) // ANCOUNT=0
        out.write(0x00); out.write(0x00) // NSCOUNT=0
        out.write(0x00); out.write(0x00) // ARCOUNT=0
        for (label in domain.split('.')) {
            val bytes = label.toByteArray(Charsets.US_ASCII)
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0x00)
        out.write((qtype ushr 8) and 0xFF)
        out.write(qtype and 0xFF)
        out.write(0x00); out.write(0x01) // IN
        return out.toByteArray()
    }

    private fun buildDnsAnswerA(query: ByteArray, ttl1: Int, ip1: ByteArray, ttl2: Int? = null, ip2: ByteArray? = null): ByteArray {
        val out = ByteArrayOutputStream()
        // Intentionally zero txId to verify OperaDnsRelay rewrites it per caller.
        out.write(0x00); out.write(0x00)
        out.write(0x81); out.write(0x80) // QR=1, RD=1, RA=1, NOERROR
        out.write(0x00); out.write(0x01) // QDCOUNT=1
        val an = if (ttl2 != null && ip2 != null) 2 else 1
        out.write(0x00); out.write(an)
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x00)
        out.write(query, 12, query.size - 12)
        fun writeRr(ttl: Int, ip: ByteArray) {
            out.write(0xC0); out.write(0x0C) // pointer to question QNAME
            out.write(0x00); out.write(0x01) // A
            out.write(0x00); out.write(0x01) // IN
            out.write((ttl ushr 24) and 0xFF)
            out.write((ttl ushr 16) and 0xFF)
            out.write((ttl ushr 8) and 0xFF)
            out.write(ttl and 0xFF)
            out.write(0x00); out.write(4)
            out.write(ip)
        }
        writeRr(ttl1, ip1)
        if (ttl2 != null && ip2 != null) writeRr(ttl2, ip2)
        return out.toByteArray()
    }

    private fun readUntilDoubleCrlf(inp: InputStream): String {
        val baos = ByteArrayOutputStream()
        while (true) {
            val b = inp.read()
            if (b < 0) break
            baos.write(b)
            val arr = baos.toByteArray()
            val n = arr.size
            if (n >= 4 && arr[n - 4] == '\r'.code.toByte() && arr[n - 3] == '\n'.code.toByte() &&
                arr[n - 2] == '\r'.code.toByte() && arr[n - 1] == '\n'.code.toByte()
            ) break
        }
        return String(baos.toByteArray(), Charsets.ISO_8859_1)
    }

    private fun readExact(inp: InputStream, dst: ByteArray) {
        var pos = 0
        while (pos < dst.size) {
            val n = inp.read(dst, pos, dst.size - pos)
            if (n < 0) throw IllegalStateException("EOF at $pos/${dst.size}")
            pos += n
        }
    }
}
