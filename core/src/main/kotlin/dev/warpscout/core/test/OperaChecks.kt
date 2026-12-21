package dev.warpscout.core.test

import dev.warpscout.core.dpi.TcpPacket
import dev.warpscout.core.json.JsonVal
import dev.warpscout.core.json.parseJson
import dev.warpscout.core.opera.DigestChallenge
import dev.warpscout.core.opera.OperaApi
import dev.warpscout.core.opera.OperaApiException
import dev.warpscout.core.opera.OperaAuthException
import dev.warpscout.core.opera.OperaConnectException
import dev.warpscout.core.opera.OperaDialedSocket
import dev.warpscout.core.opera.OperaDialer
import dev.warpscout.core.opera.OperaProxy
import dev.warpscout.core.opera.OperaProxyClient
import dev.warpscout.core.opera.OperaSession
import dev.warpscout.core.opera.OperaTcpRelay
import dev.warpscout.core.opera.OperaTls
import dev.warpscout.core.opera.OperaTunnelStream
import dev.warpscout.core.opera.OperaUpstreamPool
import dev.warpscout.core.opera.OperaUpstreamProxy
import dev.warpscout.core.state.ServiceSettings
import dev.warpscout.core.state.TunnelStatus
import dev.warpscout.core.tunnel.AppExit
import dev.warpscout.core.tunnel.AppExitTable
import dev.warpscout.core.tunnel.FlowKey
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.OutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.util.Base64
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/**
 * Offline self-checks for the pure-Kotlin Opera VPN per-app exit.
 */
class OperaChecks(private val check: (String, Boolean, String) -> Unit) {

    private fun ok(name: String, condition: Boolean, detail: String = "") = check(name, condition, detail)

    fun run() {
        digestChecks()
        jsonAndProxyChecks()
        tlsPatternChecks()
        redactionChecks()
        mockApiChecks()
        discoverRepeatChecks()
        connectAndPoolChecks()
        probeConnectExceptionChecks()
        upstreamProxyAndSessionCacheChecks()
        relayChecks()
        routingAndStateChecks()
        operaRouteChecks()
    }

    private fun digestChecks() {
        // RFC 2617 classic example (MD5, qop=auth).
        val ch = DigestChallenge.parse(
            "Digest realm=\"testrealm@host.com\", qop=\"auth,auth-int\", " +
                "nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", " +
                "opaque=\"5ccc069c403ebaf9f0171e9517f40e41\""
        )
        ok("opera digest: parse RFC2617", ch != null && ch.qop == "auth" && ch.opaque.startsWith("5ccc"))
        if (ch != null) {
            val hdr = ch.authorize(
                username = "Mufasa",
                password = "Circle Of Life",
                method = "GET",
                uri = "/dir/index.html",
                nc = 1,
                cnonce = "0a4f113b",
            )
            ok(
                "opera digest: RFC2617 MD5 response",
                hdr.contains("response=\"6629fae49393a05397450978507c4ef1\"") &&
                    hdr.contains("nc=00000001") &&
                    hdr.contains("qop=auth") &&
                    hdr.contains("opaque=\"5ccc069c403ebaf9f0171e9517f40e41\""),
                hdr,
            )
        }

        // SHA-256 + auth-int + stale + userhash.
        val ch2 = DigestChallenge.parse(
            "Digest realm=\"api\", nonce=\"abc123\", algorithm=SHA-256, qop=\"auth-int\", stale=true, userhash=true"
        )
        ok("opera digest: parse SHA-256 auth-int", ch2 != null && ch2.algorithm == "SHA-256" && ch2.qop == "auth-int" && ch2.stale && ch2.userhash)
        if (ch2 != null) {
            val hdr2 = ch2.authorize("u", "p", "POST", "/v4/discover", 2, "deadbeef", "a=1".toByteArray())
            ok("opera digest: SHA-256 header format", hdr2.contains("algorithm=SHA-256") && hdr2.contains("userhash=true") && hdr2.contains("nc=00000002"))
        }

        // Legacy (no qop).
        val ch3 = DigestChallenge.parse("Digest realm=\"r\", nonce=\"n\"")
        ok("opera digest: legacy no-qop", ch3 != null && ch3.qop.isEmpty())
        if (ch3 != null) {
            val hdr3 = ch3.authorize("u", "p", "POST", "/x", 1, "cc")
            ok("opera digest: legacy omits qop/nc", !hdr3.contains("qop=") && !hdr3.contains("nc="))
        }
        ok("opera digest: rejects Basic", DigestChallenge.parse("Basic realm=\"x\"") == null)
    }

    private fun jsonAndProxyChecks() {
        val okObj = parseJson("""{"return_code":{"0":"OK"},"data":{}}""") as JsonVal.Obj
        var passed = true
        try { OperaApi.checkStatus(okObj) } catch (_: Exception) { passed = false }
        ok("opera json: return_code 0", passed)

        val errObj = parseJson("""{"return_code":{"42":"bad req"},"data":null}""") as JsonVal.Obj
        var gotCode = -1L
        try { OperaApi.checkStatus(errObj) } catch (e: OperaApiException) { gotCode = e.code }
        ok("opera json: return_code error", gotCode == 42L, "code=$gotCode")

        val disc = parseJson(
            """{
              "return_code":{"0":"OK"},
              "data":{"ips":[
                {"ip":"77.111.244.10","host":"eu0.sec-tunnel.com","ports":[8443,443],"geo":{"country_code":"NL","country":"Netherlands"}},
                {"ip":"77.111.245.11","ports":[443],"geo":{"country_code":"SE"}},
                {"ip":"bad host","ports":[443]}
              ]}
            }"""
        ) as JsonVal.Obj
        val proxies = OperaApi.parseProxies(disc)
        ok("opera json: parse proxies filters invalid", proxies.size == 2, "size=${proxies.size}")
        if (proxies.size == 2) {
            ok("opera json: prefers port 443", proxies[0].port == 443 && proxies[0].tlsServerName == "eu0.sec-tunnel.com")
            ok("opera json: fallback tlsServerName", proxies[1].tlsServerName == "se0.sec-tunnel.com", proxies[1].tlsServerName)
        }
    }

    private fun tlsPatternChecks() {
        ok("opera tls: exact match", OperaTls.matchesPattern("api2.sec-tunnel.com", "api2.sec-tunnel.com"))
        ok("opera tls: case and trailing dot", OperaTls.matchesPattern("EU0.SEC-TUNNEL.COM.", "eu0.sec-tunnel.com"))
        ok("opera tls: single wildcard", OperaTls.matchesPattern("eu0.sec-tunnel.com", "*.sec-tunnel.com"))
        ok("opera tls: rejects multi-label wildcard", !OperaTls.matchesPattern("a.b.sec-tunnel.com", "*.sec-tunnel.com"))
        ok("opera tls: rejects bare domain for wildcard", !OperaTls.matchesPattern("sec-tunnel.com", "*.sec-tunnel.com"))
        ok("opera tls: rejects TLD wildcard", !OperaTls.matchesPattern("example.com", "*.com"))
        ok("opera tls: rejects wrong host", !OperaTls.matchesPattern("evil.com", "*.sec-tunnel.com"))
        ok("opera tls: rejects IP literal as hostname", !OperaTls.isValidHostname("1.2.3.4") && !OperaTls.isValidHostname("::1"))

        val roots = OperaTls.bundledRoots()
        ok("opera tls: bundled Mozilla roots loaded", roots.size == 113, "count=${roots.size}")
        val hasX2 = roots.any { it.subjectX500Principal.name.contains("CN=ISRG Root X2") }
        val hasX1 = roots.any { it.subjectX500Principal.name.contains("CN=ISRG Root X1") }
        ok("opera tls: bundled roots include ISRG X1 & X2", hasX1 && hasX2, "x1=$hasX1 x2=$hasX2")
        var factoryOk = false
        try {
            OperaTls.bundledOnlySocketFactory()
            factoryOk = true
        } catch (_: Exception) {}
        ok("opera tls: bundledOnlySocketFactory builds", factoryOk)

        fun stubTm(accept: Boolean): javax.net.ssl.X509TrustManager = object : javax.net.ssl.X509TrustManager {
            override fun checkClientTrusted(c: Array<java.security.cert.X509Certificate>?, a: String?) = Unit
            override fun checkServerTrusted(c: Array<java.security.cert.X509Certificate>?, a: String?) {
                if (!accept) throw java.security.cert.CertificateException("Trust anchor not found")
            }
            override fun getAcceptedIssuers(): Array<java.security.cert.X509Certificate> = emptyArray()
        }
        val sample = roots.firstOrNull { it.subjectX500Principal.name.contains("CN=ISRG Root X2") }
        val sampleChain = if (sample != null) arrayOf(sample) else emptyArray()
        var fbAccepted = false
        try {
            OperaTls.compositeTrustManager(stubTm(false), stubTm(true), roots.size).checkServerTrusted(sampleChain, "ECDHE_ECDSA")
            fbAccepted = true
        } catch (_: Exception) {}
        ok("opera tls: composite accepts when fallback trusts", fbAccepted)

        var bothErr = ""
        try {
            OperaTls.compositeTrustManager(stubTm(false), stubTm(false), roots.size).checkServerTrusted(sampleChain, "ECDHE_ECDSA")
        } catch (e: java.security.cert.CertificateException) {
            bothErr = e.message.orEmpty()
        }
        ok(
            "opera tls: composite rejects untrusted with chain summary",
            bothErr.contains("[цепь:") && bothErr.contains("ISRG Root X2") && bothErr.contains("ca=113"),
            bothErr,
        )

        // Verify wrap() omits SNI when sniHost is blank, sends custom SNI when set, and wrapFirstClientHello splits TLS record.
        fun captureClientHello(sni: String, tlsRec: Boolean): ByteArray {
            val srv = ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))
            val cap = AtomicReference<ByteArray>(ByteArray(0))
            val t = Thread({
                runCatching {
                    srv.accept().use { s ->
                        s.soTimeout = 120
                        val out = java.io.ByteArrayOutputStream()
                        val buf = ByteArray(4096)
                        while (out.size() < 8192) {
                            val n = try { s.getInputStream().read(buf) } catch (_: java.net.SocketTimeoutException) { break }
                            if (n <= 0) break
                            out.write(buf, 0, n)
                            if (!tlsRec && out.size() >= 5) {
                                val b = out.toByteArray()
                                val need = 5 + (((b[3].toInt() and 0xFF) shl 8) or (b[4].toInt() and 0xFF))
                                if (b.size >= need) break
                            }
                        }
                        cap.set(out.toByteArray())
                    }
                }
            }, "opera-sni-cap").apply { isDaemon = true; start() }
            try {
                val raw = Socket("127.0.0.1", srv.localPort)
                val target = if (tlsRec) {
                    OperaTls.wrapFirstClientHello(raw, dev.warpscout.core.dpi.DpiTrick.TLSREC, null, null)
                } else raw
                runCatching {
                    OperaTls.wrap(target, verifyHost = "eu0.sec-tunnel.com", port = srv.localPort, timeoutMs = 1000, sniHost = sni)
                }
                runCatching { raw.close() }
                t.join(1000)
            } finally {
                runCatching { srv.close() }
            }
            return cap.get()
        }
        val helloNoSni = captureClientHello("", false)
        val foundNoSni = if (helloNoSni.size > 5) dev.warpscout.core.dpi.TlsHello.findSni(helloNoSni, helloNoSni.size)?.name else "empty"
        ok("opera tls: blank sniHost omits SNI extension", helloNoSni.size > 40 && foundNoSni == null, "len=${helloNoSni.size} sni=$foundNoSni")

        val helloFakeSni = captureClientHello("nplus1.ru", false)
        val foundFakeSni = if (helloFakeSni.size > 5) dev.warpscout.core.dpi.TlsHello.findSni(helloFakeSni, helloFakeSni.size)?.name else null
        ok("opera tls: custom sniHost sent on wire", foundFakeSni == "nplus1.ru", "sni=$foundFakeSni")

        val helloSplit = captureClientHello("api2.sec-tunnel.com", true)
        val firstRecLen = if (helloSplit.size >= 5 && (helloSplit[0].toInt() and 0xFF) == 0x16) {
            5 + (((helloSplit[3].toInt() and 0xFF) shl 8) or (helloSplit[4].toInt() and 0xFF))
        } else 0
        ok(
            "opera tls: wrapFirstClientHello splits TLS record",
            helloSplit.size > 40 && firstRecLen in 6 until helloSplit.size && (helloSplit[firstRecLen].toInt() and 0xFF) == 0x16,
            "total=${helloSplit.size} firstRec=$firstRecLen",
        )

        val se = OperaApi.shortError(OperaConnectException(500, "CONNECT a:443: HTTP 500"))
        ok("opera err: shortError hides custom class name", se == "CONNECT a:443: HTTP 500", se)
    }

    private fun redactionChecks() {
        val s = OperaSession(
            region = "EU",
            email = "SECRET_EMAIL@se0316.best.vpn",
            subscriberPassword = "SECRET_SUB_PASSWORD",
            deviceHash = "SECRET_DEV_HASH",
            assignedDeviceId = "SECRET_ASSIGNED_ID",
            login = "SECRET_PROXY_LOGIN",
            password = "SECRET_PROXY_PASSWORD",
            proxies = listOf(OperaProxy("eu0.sec-tunnel.com", "77.111.244.10", 443, "NL")),
            refreshedAtMs = 1234L,
        )
        val txt = s.toString()
        ok(
            "opera redaction: session toString hides secrets",
            !txt.contains("SECRET_") && txt.contains("EU") && txt.contains("proxies=1"),
            txt,
        )
    }

    private fun mockApiChecks() {
        val sawCookies = LinkedBlockingQueue<String>()
        val sawPaths = LinkedBlockingQueue<String>()
        val sawDiscoverBodies = LinkedBlockingQueue<String>()
        val sawAuthCount = AtomicInteger(0)
        val server = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        val t = Thread({
            while (!server.isClosed) {
                val sock = try { server.accept() } catch (_: IOException) { break }
                sock.use { s ->
                    val inp = s.getInputStream()
                    val head = readRawHeaders(inp)
                    val first = head.firstOrNull().orEmpty()
                    val path = first.split(' ').getOrNull(1).orEmpty()
                    val hdrs = LinkedHashMap<String, String>()
                    var contentLen = 0
                    for (line in head.drop(1)) {
                        val c = line.indexOf(':')
                        if (c > 0) {
                            val k = line.substring(0, c).trim().lowercase()
                            val v = line.substring(c + 1).trim()
                            hdrs[k] = v
                            if (k == "content-length") contentLen = v.toIntOrNull() ?: 0
                        }
                    }
                    val body = ByteArray(contentLen)
                    var off = 0
                    while (off < contentLen) {
                        val n = inp.read(body, off, contentLen - off)
                        if (n < 0) break
                        off += n
                    }
                    val auth = hdrs["authorization"]
                    val out = s.getOutputStream()
                    if (auth == null || !verifyMockDigest(auth, "POST", path, "u1", "p1", "se-realm", "n999")) {
                        val resp = "HTTP/1.1 401 Unauthorized\r\n" +
                            "WWW-Authenticate: Digest realm=\"se-realm\", nonce=\"n999\", qop=\"auth\", algorithm=MD5\r\n" +
                            "Content-Length: 0\r\nConnection: close\r\n\r\n"
                        out.write(resp.toByteArray())
                        out.flush()
                        return@use
                    }
                    sawAuthCount.incrementAndGet()
                    sawPaths.add(path)
                    sawCookies.add(hdrs["cookie"].orEmpty())
                    if (path == "/v4/discover") sawDiscoverBodies.add(String(body, 0, off, Charsets.UTF_8))
                    val (json, setCookie, chunked) = when (path) {
                        "/v4/register_subscriber" -> Triple("""{"return_code":{"0":"OK"},"data":{}}""", "sid=FIRST; Path=/; HttpOnly", false)
                        "/v4/register_device" -> Triple("""{"return_code":{"0":"OK"},"data":{"device_id":"DEV-1","device_password":"PW-1"}}""", "", true)
                        "/v4/discover" -> Triple("""{"return_code":{"0":"OK"},"data":{"ips":[{"ip":"198.51.100.20","host":"nl0.sec-tunnel.com","ports":[443],"geo":{"country_code":"NL"}}]}}""", "", false)
                        "/v4/subscriber_login" -> Triple("""{"return_code":{"0":"OK"},"data":{}}""", "sid=SECOND; Path=/", false)
                        "/v4/device_generate_password" -> Triple("""{"return_code":{"0":"OK"},"data":{"device_password":"PW-2"}}""", "", false)
                        else -> Triple("""{"return_code":{"1":"unknown"}}""", "", false)
                    }
                    val jb = json.toByteArray(Charsets.UTF_8)
                    val sb = StringBuilder("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n")
                    if (setCookie.isNotEmpty()) sb.append("Set-Cookie: ").append(setCookie).append("\r\n")
                    if (chunked) {
                        sb.append("Transfer-Encoding: chunked\r\n\r\n")
                        out.write(sb.toString().toByteArray())
                        out.write("${jb.size.toString(16)}\r\n".toByteArray())
                        out.write(jb)
                        out.write("\r\n0\r\n\r\n".toByteArray())
                    } else {
                        sb.append("Content-Length: ").append(jb.size).append("\r\n\r\n")
                        out.write(sb.toString().toByteArray())
                        out.write(jb)
                    }
                    out.flush()
                }
            }
        }, "opera-mock-api").apply { isDaemon = true; start() }

        try {
            val api = OperaApi(
                dialer = OperaDialer.DIRECT,
                apiHost = "127.0.0.1",
                apiPort = server.localPort,
                apiUser = "u1",
                apiPass = "p1",
                useTls = false,
                clock = { 10_000L },
            )
            val sess = api.connect("eu")
            ok(
                "opera api: connect + digest + chunked",
                sess.region == "EU" && sess.assignedDeviceId == "DEV-1" && sess.password == "PW-1" &&
                    sess.login == OperaApi.sha1UpperHex("DEV-1") && sess.proxies.size == 1,
                sess.toString(),
            )
            val c1 = sawCookies.poll(1, TimeUnit.SECONDS)
            val c2 = sawCookies.poll(1, TimeUnit.SECONDS)
            val c3 = sawCookies.poll(1, TimeUnit.SECONDS)
            ok("opera api: cookie jar forwards sid", c1 == "" && c2 == "sid=FIRST" && c3 == "sid=FIRST", "$c1|$c2|$c3")
            val dBody = sawDiscoverBodies.poll(1, TimeUnit.SECONDS).orEmpty()
            ok("opera api: discover encodes requested_geo", dBody.contains("requested_geo=%22EU%22%2C%2C"), dBody)

            val sess2 = api.refresh(sess)
            val c4 = sawCookies.poll(1, TimeUnit.SECONDS)
            val c5 = sawCookies.poll(1, TimeUnit.SECONDS)
            ok("opera api: refresh rotates password & resets cookies", sess2.password == "PW-2" && c4 == "" && c5 == "sid=SECOND", "${sess2.password}|$c4|$c5")
        } finally {
            runCatching { server.close() }
            runCatching { t.join(500) }
        }
    }

    private fun discoverRepeatChecks() {
        val callNum = AtomicInteger(0)
        val return801OnSecond = java.util.concurrent.atomic.AtomicBoolean(false)
        val server = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        val t = Thread({
            while (!server.isClosed) {
                val sock = try { server.accept() } catch (_: IOException) { break }
                sock.use { s ->
                    val inp = s.getInputStream()
                    val head = readRawHeaders(inp)
                    val path = head.firstOrNull().orEmpty().split(' ').getOrNull(1).orEmpty()
                    var contentLen = 0
                    for (line in head.drop(1)) {
                        val c = line.indexOf(':')
                        if (c > 0 && line.substring(0, c).trim().equals("content-length", ignoreCase = true)) {
                            contentLen = line.substring(c + 1).trim().toIntOrNull() ?: 0
                        }
                    }
                    var rem = contentLen
                    while (rem > 0) {
                        val skipped = inp.read(ByteArray(minOf(rem, 1024)))
                        if (skipped < 0) break
                        rem -= skipped
                    }
                    val json = when (path) {
                        "/v4/subscriber_login" -> """{"return_code":{"0":"OK"},"data":{}}"""
                        "/v4/discover" -> {
                            val n = callNum.incrementAndGet()
                            if (return801OnSecond.get() && n >= 2) {
                                """{"return_code":{"801":"no slots"}}"""
                            } else {
                                val a = "198.51.100.${10 + n * 2}"
                                val b = "198.51.100.${11 + n * 2}"
                                """{"return_code":{"0":"OK"},"data":{"ips":[{"ip":"$a","host":"eu0.sec-tunnel.com","ports":[443],"geo":{"country_code":"NL"}},{"ip":"$b","host":"eu1.sec-tunnel.com","ports":[443],"geo":{"country_code":"DE"}}]}}"""
                            }
                        }
                        else -> """{"return_code":{"1":"unknown"}}"""
                    }
                    val jb = json.toByteArray(Charsets.UTF_8)
                    val resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${jb.size}\r\nConnection: close\r\n\r\n"
                    val out = s.getOutputStream()
                    out.write(resp.toByteArray(Charsets.ISO_8859_1))
                    out.write(jb)
                    out.flush()
                }
            }
        }, "opera-mock-discover").apply { isDaemon = true; start() }

        try {
            val base = OperaSession("EU", "e", "sp", "dh", "DEV-1", "USR", "PWD", emptyList(), 0L)
            val api = OperaApi(
                dialer = OperaDialer.DIRECT,
                apiHost = "127.0.0.1",
                apiPort = server.localPort,
                apiUser = "u1",
                apiPass = "p1",
                useTls = false,
            )
            val got = api.discoverRegion(base, "EU", repeat = 4)
            ok(
                "opera api: discover repeat collects up to 6 and stops",
                got.size == 6 && callNum.get() == 3,
                "size=${got.size} calls=${callNum.get()}",
            )

            callNum.set(0)
            return801OnSecond.set(true)
            val partial = api.discoverRegion(base, "AM", repeat = 4)
            ok(
                "opera api: discover repeat stops on API 801 keeping first batch",
                partial.size == 2 && callNum.get() == 2,
                "size=${partial.size} calls=${callNum.get()}",
            )
        } finally {
            runCatching { server.close() }
            runCatching { t.join(500) }
        }
    }

    private fun probeConnectExceptionChecks() {
        val nextResp = java.util.concurrent.ConcurrentLinkedQueue<String>()
        val server = ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))
        val t = Thread({
            while (!server.isClosed) {
                val sock = try { server.accept() } catch (_: IOException) { break }
                sock.use { s ->
                    val head = readRawHeaders(s.getInputStream())
                    if (head.isEmpty()) return@use
                    val raw = nextResp.poll() ?: "HTTP/1.1 500 Err\r\n\r\n"
                    val out = s.getOutputStream()
                    out.write(raw.toByteArray(Charsets.ISO_8859_1))
                    out.flush()
                }
            }
        }, "opera-mock-probe").apply { isDaemon = true; start() }

        try {
            val proxy = OperaProxy("eu0.sec-tunnel.com", "127.0.0.1", server.localPort, "NL")
            val sess = OperaSession("EU", "e", "sp", "dh", "id", "USR", "PWD", listOf(proxy), 0L)

            // 1. 403 on first target + transient SYN drop on second target keeps 403 and safe headers only.
            nextResp.clear()
            nextResp.add("HTTP/1.1 403 Forbidden\r\nServer: op-edge\r\nSet-Cookie: sid=SECRET123\r\nX-Opera-Reason: geo\r\n\r\n")
            val dials1 = AtomicInteger(0)
            val err1 = try {
                OperaProxyClient.probe(
                    proxy = proxy,
                    session = sess,
                    dialer = OperaDialer { h, p, to ->
                        if (dials1.incrementAndGet() >= 2) throw IOException("connect timed out")
                        val s = Socket()
                        s.connect(java.net.InetSocketAddress(h, p), to)
                        OperaDialedSocket(s)
                    },
                    useTls = false,
                )
                null
            } catch (e: IOException) { e }
            val ce1 = err1 as? OperaConnectException
            val m1 = ce1?.message.orEmpty()
            ok(
                "opera probe: preserves 403 over secondary IOException with safe headers",
                ce1 != null && ce1.statusCode == 403 && dials1.get() == 2 &&
                    m1.contains("HTTP 403 Forbidden") && m1.contains("Server: op-edge") &&
                    m1.contains("X-Opera-Reason: geo") && !m1.contains("SECRET123") && !m1.contains("Set-Cookie"),
                "dials=${dials1.get()} err=$err1",
            )

            // 2. 5xx on first two targets probes third target (www.google.com) and keeps initial status note.
            nextResp.clear()
            nextResp.add("HTTP/1.1 500 Internal Error\r\n\r\n")
            nextResp.add("HTTP/1.1 502 Bad Gateway\r\n\r\n")
            nextResp.add("HTTP/1.1 503 Unavailable\r\n\r\n")
            val dials2 = AtomicInteger(0)
            val err2 = try {
                OperaProxyClient.probe(
                    proxy = proxy,
                    session = sess,
                    dialer = OperaDialer { h, p, to ->
                        dials2.incrementAndGet()
                        val s = Socket()
                        s.connect(java.net.InetSocketAddress(h, p), to)
                        OperaDialedSocket(s)
                    },
                    useTls = false,
                )
                null
            } catch (e: IOException) { e }
            val ce2 = err2 as? OperaConnectException
            ok(
                "opera probe: 5xx falls through to 3rd target and notes initial code",
                ce2 != null && ce2.statusCode == 503 && dials2.get() == 3 &&
                    ce2.message.orEmpty().contains("HTTP 500"),
                "dials=${dials2.get()} err=$err2",
            )

            // 3. 403 on first two targets does not probe 3rd target.
            nextResp.clear()
            nextResp.add("HTTP/1.1 403 Forbidden\r\n\r\n")
            nextResp.add("HTTP/1.1 403 Forbidden\r\n\r\n")
            val dials3 = AtomicInteger(0)
            val err3 = try {
                OperaProxyClient.probe(
                    proxy = proxy,
                    session = sess,
                    dialer = OperaDialer { h, p, to ->
                        dials3.incrementAndGet()
                        val s = Socket()
                        s.connect(java.net.InetSocketAddress(h, p), to)
                        OperaDialedSocket(s)
                    },
                    useTls = false,
                )
                null
            } catch (e: IOException) { e }
            val ce3 = err3 as? OperaConnectException
            ok(
                "opera probe: 403 stops after 2 targets",
                ce3 != null && ce3.statusCode == 403 && dials3.get() == 2,
                "dials=${dials3.get()} err=$err3",
            )

            // 4. probe stops immediately when isAlive turns false after first 502.
            nextResp.clear()
            nextResp.add("HTTP/1.1 502 Bad Gateway\r\nVia: 1.0 opera-vpn\r\n\r\n")
            nextResp.add("HTTP/1.1 502 Bad Gateway\r\n\r\n")
            val dials4 = AtomicInteger(0)
            val alive4 = AtomicBoolean(true)
            val err4 = try {
                OperaProxyClient.probe(
                    proxy = proxy,
                    session = sess,
                    dialer = OperaDialer { h, p, to ->
                        dials4.incrementAndGet()
                        alive4.set(false)
                        val s = Socket()
                        s.connect(java.net.InetSocketAddress(h, p), to)
                        OperaDialedSocket(s)
                    },
                    useTls = false,
                    isAlive = { alive4.get() },
                )
                null
            } catch (e: IOException) { e }
            ok(
                "opera probe: cancellation stops without secondary dials",
                dials4.get() == 1 && err4 != null && err4.message == "отменено",
                "dials=${dials4.get()} err=$err4",
            )

            // 5. probeFirstWorking respects isAlive and shouldStopAfterFailure / onCandidateError.
            val proxy2 = proxy.copy(host = "eu1.sec-tunnel.com")
            val multiSess = sess.copy(proxies = listOf(proxy, proxy2))
            val dials5 = AtomicInteger(0)
            val alive5 = AtomicBoolean(true)
            val err5 = try {
                OperaProxyClient.probeFirstWorking(
                    session = multiSess,
                    dialer = OperaDialer { _, _, _ ->
                        dials5.incrementAndGet()
                        alive5.set(false)
                        throw IOException("socket closed")
                    },
                    useTls = false,
                    isAlive = { alive5.get() },
                )
                null
            } catch (e: IOException) { e }
            ok(
                "opera probeFirstWorking: cancellation skips remaining candidates",
                dials5.get() == 1 && err5 != null && err5.message == "отменено",
                "dials=${dials5.get()} err=$err5",
            )

            val dials6 = AtomicInteger(0)
            val seenErrs = AtomicInteger(0)
            val err6 = try {
                OperaProxyClient.probeFirstWorking(
                    session = multiSess,
                    dialer = OperaDialer { _, _, _ ->
                        dials6.incrementAndGet()
                        throw IOException("read timed out")
                    },
                    useTls = false,
                    shouldStopAfterFailure = { idx, _ -> idx == 0 },
                    onCandidateError = { _, _ -> seenErrs.incrementAndGet() },
                )
                null
            } catch (e: IOException) { e }
            ok(
                "opera probeFirstWorking: shouldStopAfterFailure aborts after first candidate",
                dials6.get() == 1 && seenErrs.get() == 1 && err6 != null && err6 !is OperaConnectException,
                "dials=${dials6.get()} seen=${seenErrs.get()} err=$err6",
            )

            // 6. passwordCountryHint parses non-secret JWT country claim safely without leaking token.
            fun b64u(s: String): String =
                java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(s.toByteArray(Charsets.UTF_8))
            val jwtRu = "${b64u("""{"alg":"HS256"}""")}.${b64u("""{"country":"RU","id":"x"}""")}.sig"
            val jwtShort = "a.${b64u("""{"c":"nl"}""")}.b"
            val jwtNoCountry = "a.${b64u("""{"id":"x"}""")}.b"
            ok(
                "opera session: passwordCountryHint parses JWT country safely",
                sess.copy(password = jwtRu).passwordCountryHint() == "ru" &&
                    sess.copy(password = jwtShort).passwordCountryHint() == "nl" &&
                    sess.copy(password = jwtNoCountry).passwordCountryHint().isEmpty() &&
                    sess.copy(password = "opaque-secret-token").passwordCountryHint().isEmpty() &&
                    sess.copy(password = "a.!!!bad!!!.b").passwordCountryHint().isEmpty(),
                "ru=${sess.copy(password = jwtRu).passwordCountryHint()}",
            )
        } finally {
            runCatching { server.close() }
            runCatching { t.join(500) }
        }
    }

    private fun connectAndPoolChecks() {
        val statusToSend = AtomicInteger(200)
        val trailingPayload = AtomicReference<ByteArray>(byteArrayOf(0xDE.toByte(), 0xAD.toByte(), 0xBE.toByte(), 0xEF.toByte()))
        val server = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        val t = Thread({
            while (!server.isClosed) {
                val sock = try { server.accept() } catch (_: IOException) { break }
                Thread({
                    sock.use { s ->
                        val head = readRawHeaders(s.getInputStream())
                        if (head.isEmpty()) return@use
                        val code = statusToSend.get()
                        val out = s.getOutputStream()
                        out.write("HTTP/1.1 $code Status\r\nX-Test: 1\r\n\r\n".toByteArray())
                        if (code == 200) {
                            val extra = trailingPayload.get()
                            if (extra != null) out.write(extra)
                        }
                        out.flush()
                    }
                }, "opera-mock-proxy-conn").apply { isDaemon = true; start() }
            }
        }, "opera-mock-proxy").apply { isDaemon = true; start() }

        try {
            val proxy1 = OperaProxy("eu0.sec-tunnel.com", "127.0.0.1", server.localPort, "NL")
            val proxy2 = OperaProxy("eu1.sec-tunnel.com", "127.0.0.1", server.localPort, "SE")
            val sess = OperaSession("EU", "e", "sp", "dh", "id", "USR", "PWD", listOf(proxy1, proxy2), 0L)

            val pinClosed = AtomicInteger(0)
            val dialer = OperaDialer { h, p, to ->
                val s = Socket()
                s.connect(java.net.InetSocketAddress(h, p), to)
                OperaDialedSocket(s) { pinClosed.incrementAndGet() }
            }

            // 200 OK + immediate trailing bytes preserved without over-read!
            OperaProxyClient.openTunnel(proxy1, sess, "example.com", 443, dialer = dialer, useTls = false).use { st ->
                val got = ByteArray(4)
                var off = 0
                while (off < 4) {
                    val n = st.input.read(got, off, 4 - off)
                    if (n < 0) break
                    off += n
                }
                ok("opera connect: preserves trailing bytes after 200", got.contentEquals(byteArrayOf(0xDE.toByte(), 0xAD.toByte(), 0xBE.toByte(), 0xEF.toByte())))
            }
            ok("opera connect: cleanup hook runs once", pinClosed.get() == 1, "count=${pinClosed.get()}")

            // IPv6 authority + CRLF rejection.
            ok("opera connect: IPv6 authority", OperaProxyClient.formatAuthority("2001:db8::1%eth0", 443) == "[2001:db8::1]:443")
            val crlfRejected = runCatching { OperaProxyClient.formatAuthority("evil.com\r\nX: 1", 443) }.isFailure
            ok("opera connect: rejects CRLF in host", crlfRejected)

            // Pool behavior: 403 doesn't switch; 502 switches after failThreshold=2; 407 calls onAuthExpired once.
            val authCalls = AtomicInteger(0)
            val exhaustedCalls = AtomicInteger(0)
            val pool = OperaUpstreamPool(
                dialer = OperaDialer.DIRECT,
                useTls = false,
                failThreshold = 2,
                onAuthExpired = { authCalls.incrementAndGet() },
                onAllFailed = { exhaustedCalls.incrementAndGet() },
            )
            pool.setSession(sess)

            statusToSend.set(403)
            repeat(3) {
                runCatching { pool.openTunnel("blocked.test", 25) }
            }
            ok("opera pool: 403 does not rotate proxy", pool.currentProxy()?.host == "eu0.sec-tunnel.com")

            statusToSend.set(500)
            repeat(4) { runCatching { pool.openTunnel("get-v6.only", 443) } }
            ok("opera pool: repeated 500 on same host does not rotate", pool.currentProxy()?.host == "eu0.sec-tunnel.com")
            statusToSend.set(200)
            runCatching { pool.openTunnel("ok.test", 443).close() }
            statusToSend.set(500)
            runCatching { pool.openTunnel("bad1.test", 443) }
            runCatching { pool.openTunnel("bad2.test", 443) }
            ok("opera pool: 500 across distinct hosts rotates proxy", pool.currentProxy()?.host == "eu1.sec-tunnel.com", pool.currentProxy()?.host.orEmpty())
            // On the last proxy, distinct 500s wrap around without falsely pausing fail-closed.
            runCatching { pool.openTunnel("bad3.test", 443) }
            runCatching { pool.openTunnel("bad4.test", 443) }
            ok("opera pool: 500 on last proxy stays ready", pool.isReady() && exhaustedCalls.get() == 0 && pool.currentProxy()?.host == "eu0.sec-tunnel.com", "ready=${pool.isReady()} ex=${exhaustedCalls.get()}")
            pool.setSession(sess)

            statusToSend.set(502)
            repeat(2) { runCatching { pool.openTunnel("a.test", 443) } }
            ok("opera pool: 502 rotates to second proxy", pool.currentProxy()?.host == "eu1.sec-tunnel.com", pool.currentProxy()?.host.orEmpty())

            statusToSend.set(407)
            val is407 = try { pool.openTunnel("a.test", 443); false } catch (_: OperaAuthException) { true }
            try { pool.openTunnel("a.test", 443) } catch (_: IOException) {}
            ok("opera pool: 407 triggers single refresh callback", is407 && authCalls.get() == 1, "calls=${authCalls.get()}")

            statusToSend.set(502)
            repeat(2) { runCatching { pool.openTunnel("a.test", 443) } }
            ok("opera pool: exhaustion enters fail-closed", !pool.isReady() && exhaustedCalls.get() == 1, "exhausted=${exhaustedCalls.get()}")

            // Transient TCP connect retry + error classifier + burst dedup + bad502 skip.
            ok(
                "opera pool: transient TCP connect error classifier",
                OperaUpstreamPool.isTransientTcpConnectError(java.net.ConnectException("ENETUNREACH")) &&
                    OperaUpstreamPool.isTransientTcpConnectError(java.net.SocketTimeoutException("failed to connect to /1.2.3.4 after 2200ms")) &&
                    !OperaUpstreamPool.isTransientTcpConnectError(java.net.SocketTimeoutException("Read timed out")),
            )
            statusToSend.set(200)
            val dialCount = AtomicInteger(0)
            val retryCount = AtomicInteger(0)
            val flakyDialer = OperaDialer { h, p, to ->
                if (dialCount.incrementAndGet() <= 2) {
                    throw java.net.SocketTimeoutException("failed to connect to /$h after ${to}ms")
                }
                OperaDialer.DIRECT.connect(h, p, to)
            }
            val retryPool = OperaUpstreamPool(dialer = flakyDialer, useTls = false, failThreshold = 2)
            retryPool.setDialPolicy(
                maxConcurrentDials = 2,
                minDialGapMs = 10L,
                maxDialGapMs = 50L,
                connectAttempts = 4,
                tcpConnectTimeoutMs = 500,
                failBurstWindowMs = 1_000L,
                maxTcpWraps = 1,
                onRetry = { retryCount.incrementAndGet() },
            )
            retryPool.setSession(sess)
            val recovered = runCatching { retryPool.openTunnel("ok.test", 443, 4_000).close(); true }.getOrDefault(false)
            ok(
                "opera pool: retries transient TCP connect failure and succeeds",
                recovered && dialCount.get() == 3 && retryCount.get() == 2,
                "ok=$recovered dials=${dialCount.get()} retries=${retryCount.get()}",
            )

            // Burst dedup: multiple rapid TCP connect failures count as a single wave, not immediate rotation.
            val deadPool = OperaUpstreamPool(
                dialer = OperaDialer { _, _, _ -> throw java.net.ConnectException("isConnected failed: ENETUNREACH") },
                useTls = false,
                failThreshold = 2,
            )
            deadPool.setDialPolicy(connectAttempts = 1, failBurstWindowMs = 2_000L)
            deadPool.setSession(sess)
            repeat(4) { runCatching { deadPool.openTunnel("a.test", 443, 1_000) } }
            ok(
                "opera pool: burst TCP failures within window do not rotate prematurely",
                deadPool.currentProxy()?.host == "eu0.sec-tunnel.com",
                deadPool.currentProxy()?.host.orEmpty(),
            )
        } finally {
            runCatching { server.close() }
            runCatching { t.join(500) }
        }
    }

    private fun relayChecks() {
        val outQueue = LinkedBlockingQueue<ByteArray>()
        val tunOut = object : OutputStream() {
            override fun write(b: Int) {}
            override fun write(b: ByteArray, off: Int, len: Int) {
                outQueue.add(b.copyOfRange(off, off + len))
            }
        }
        val ready = java.util.concurrent.atomic.AtomicBoolean(false)
        val seenTargets = LinkedBlockingQueue<String>()
        val echoServer = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        val echoThread = Thread({
            while (!echoServer.isClosed) {
                val s = try { echoServer.accept() } catch (_: IOException) { break }
                Thread({
                    s.use { conn ->
                        val buf = ByteArray(8192)
                        val inp = conn.getInputStream()
                        val out = conn.getOutputStream()
                        while (true) {
                            val n = try { inp.read(buf) } catch (_: IOException) { -1 }
                            if (n <= 0) break
                            out.write(buf, 0, n)
                            out.flush()
                        }
                    }
                }, "opera-echo").apply { isDaemon = true; start() }
            }
        }, "opera-echo-srv").apply { isDaemon = true; start() }

        val relay = OperaTcpRelay(
            tunOut = tunOut,
            isReady = { ready.get() },
            openTunnel = { host, port, _ ->
                seenTargets.add("$host:$port")
                val s = Socket("127.0.0.1", echoServer.localPort)
                OperaTunnelStream(s, OperaDialedSocket(s))
            },
        )

        try {
            val c4 = byteArrayOf(10, 0, 0, 2)
            val s4 = byteArrayOf(198.toByte(), 51, 100, 7)

            // 1. Fail-closed when not ready.
            val syn0 = TcpPacket.build(false, c4, s4, 40000, 443, 100, 0, TcpPacket.SYN, 32768)
            relay.onPacket(syn0, syn0.size)
            ok(
                "opera relay: fail-closed when not ready",
                relay.blockedNotReady.get() == 1L && outQueue.isEmpty() && seenTargets.isEmpty(),
            )

            ready.set(true)

            // 2. UDP 443 (QUIC) -> ICMP Port Unreachable (IPv4 & IPv6).
            val quic4 = buildUdpV4(c4, s4, 50000, 443, byteArrayOf(1, 2, 3, 4))
            relay.onPacket(quic4, quic4.size)
            val icmp4 = outQueue.poll(500, TimeUnit.MILLISECONDS)
            ok(
                "opera relay: QUIC v4 -> ICMPv4 unreachable",
                icmp4 != null && (icmp4[9].toInt() and 0xFF) == 1 && (icmp4[20].toInt() and 0xFF) == 3 && (icmp4[21].toInt() and 0xFF) == 3,
            )

            val c6 = InetAddress.getByName("fd00::2").address
            val s6 = InetAddress.getByName("2001:db8::9").address
            val quic6 = buildUdpV6(c6, s6, 50001, 443, byteArrayOf(1, 2, 3, 4))
            relay.onPacket(quic6, quic6.size)
            val icmp6 = outQueue.poll(500, TimeUnit.MILLISECONDS)
            ok(
                "opera relay: QUIC v6 -> ICMPv6 unreachable",
                icmp6 != null && (icmp6[6].toInt() and 0xFF) == 58 && (icmp6[40].toInt() and 0xFF) == 1 && (icmp6[41].toInt() and 0xFF) == 4,
            )

            // 3. Other UDP -> dropped silently.
            val otherUdp = buildUdpV4(c4, s4, 50002, 51820, byteArrayOf(9, 9, 9))
            relay.onPacket(otherUdp, otherUdp.size)
            ok("opera relay: non-443 UDP dropped silently", relay.udpDropped.get() == 1L && outQueue.isEmpty())

            // 4. TLS SNI extraction + exact byte echo (443).
            val hello = buildClientHello("example.org")
            val echoedTls = runTcpRoundTrip(relay, outQueue, false, c4, s4, 41001, 443, hello)
            val tlsTarget = seenTargets.poll(2, TimeUnit.SECONDS)
            ok("opera relay: TLS SNI CONNECT target", tlsTarget == "example.org:443", "target=$tlsTarget")
            ok("opera relay: TLS ClientHello echoed intact", echoedTls.contentEquals(hello), "len=${echoedTls.size}/${hello.size}")

            // 5. HTTP Host extraction (80).
            val httpReq = "GET /ip HTTP/1.1\r\nHost: httpbin.org:80\r\nConnection: close\r\n\r\n".toByteArray()
            val echoedHttp = runTcpRoundTrip(relay, outQueue, false, c4, s4, 41002, 80, httpReq)
            val httpTarget = seenTargets.poll(2, TimeUnit.SECONDS)
            ok("opera relay: HTTP Host CONNECT target", httpTarget == "httpbin.org:80", "target=$httpTarget")
            ok("opera relay: HTTP payload echoed intact", echoedHttp.contentEquals(httpReq))

            // 6. Arbitrary port -> IPv4 literal fallback (8080).
            val raw = "PING-8080\n".toByteArray()
            val echoedRaw = runTcpRoundTrip(relay, outQueue, false, c4, s4, 41003, 8080, raw)
            val rawTarget = seenTargets.poll(2, TimeUnit.SECONDS)
            ok("opera relay: IPv4 literal fallback", rawTarget == "198.51.100.7:8080", "target=$rawTarget")
            ok("opera relay: raw payload echoed intact", echoedRaw.contentEquals(raw))

            // 7. IPv6 flow -> IPv6 literal fallback (8443).
            val raw6 = "PING-V6\n".toByteArray()
            val echoed6 = runTcpRoundTrip(relay, outQueue, true, c6, s6, 41004, 8443, raw6)
            val v6Target = seenTargets.poll(2, TimeUnit.SECONDS)
            ok("opera relay: IPv6 literal fallback", v6Target?.contains("2001:db8") == true && v6Target.endsWith(":8443"), "target=$v6Target")
            ok("opera relay: IPv6 payload echoed intact", echoed6.contentEquals(raw6))
        } finally {
            relay.stop()
            runCatching { echoServer.close() }
            runCatching { echoThread.join(500) }
        }

        // 8. allowBareIpv6 = false resets bare IPv6 immediately without dialing, while IPv6 + SNI still works.
        val out2 = LinkedBlockingQueue<ByteArray>()
        val tun2 = object : OutputStream() {
            override fun write(b: Int) {}
            override fun write(b: ByteArray, off: Int, len: Int) { out2.add(b.copyOfRange(off, off + len)) }
        }
        val targets2 = LinkedBlockingQueue<String>()
        val relayNoV6 = OperaTcpRelay(
            tunOut = tun2,
            isReady = { true },
            openTunnel = { h, p, _ ->
                targets2.add("$h:$p")
                throw IOException("stub-stop")
            },
            allowBareIpv6 = false,
            connectTimeoutMs = 1500,
        )
        try {
            val c6 = InetAddress.getByName("fd00::1").address
            val s6 = InetAddress.getByName("2001:db8::2").address
            val syn = TcpPacket.build(true, c6, s6, 42001, 443, 100, 0, TcpPacket.SYN, 65535)
            relayNoV6.onPacket(syn, syn.size)
            val synAckRaw = out2.poll(1, TimeUnit.SECONDS)
            val synAck = synAckRaw?.let { TcpPacket.parse(it, it.size) }
            if (synAck != null) {
                val bare = "NOT-TLS-OR-HTTP".toByteArray()
                val data = TcpPacket.build(true, c6, s6, 42001, 443, 101, synAck.seq + 1, TcpPacket.ACK or TcpPacket.PSH, 65535, dataLen = bare.size) { b, o ->
                    System.arraycopy(bare, 0, b, o, bare.size)
                }
                relayNoV6.onPacket(data, data.size)
            }
            var sawRst = false
            val until = System.currentTimeMillis() + 1500
            while (System.currentTimeMillis() < until) {
                val pkt = out2.poll(200, TimeUnit.MILLISECONDS) ?: continue
                val seg = TcpPacket.parse(pkt, pkt.size) ?: continue
                if (seg.has(TcpPacket.RST)) { sawRst = true; break }
            }
            ok("opera relay: bare IPv6 rejected with RST when disabled", sawRst && targets2.isEmpty(), "rst=$sawRst targets=$targets2")

            // IPv6 with TLS SNI still invokes openTunnel with the hostname.
            val syn2 = TcpPacket.build(true, c6, s6, 42002, 443, 200, 0, TcpPacket.SYN, 65535)
            relayNoV6.onPacket(syn2, syn2.size)
            val sa2 = out2.poll(1, TimeUnit.SECONDS)?.let { TcpPacket.parse(it, it.size) }
            if (sa2 != null) {
                val ch = buildClientHello("chatgpt.com")
                val d2 = TcpPacket.build(true, c6, s6, 42002, 443, 201, sa2.seq + 1, TcpPacket.ACK or TcpPacket.PSH, 65535, dataLen = ch.size) { b, o ->
                    System.arraycopy(ch, 0, b, o, ch.size)
                }
                relayNoV6.onPacket(d2, d2.size)
            }
            val gotSni = targets2.poll(1500, TimeUnit.MILLISECONDS)
            ok("opera relay: IPv6 with SNI still tunnels when bare IPv6 disabled", gotSni == "chatgpt.com:443", "got=$gotSni")

            // 9. IPv4 SYN|ACK clamps MSS to mtu - 40 (1240 for default 1280), advertises bounded init window,
            // and does not inflate bytesUp when openTunnel fails.
            val c4m = InetAddress.getByName("10.0.0.2").address
            val s4m = InetAddress.getByName("149.154.166.121").address
            val syn4 = TcpPacket.build(false, c4m, s4m, 42003, 443, 300, 0, TcpPacket.SYN, 65535, mss = 1460)
            relayNoV6.onPacket(syn4, syn4.size)
            var sa4: TcpPacket.Seg? = null
            val dl4 = System.currentTimeMillis() + 1000
            while (System.currentTimeMillis() < dl4) {
                val p = out2.poll(100, TimeUnit.MILLISECONDS) ?: continue
                val seg = TcpPacket.parse(p, p.size) ?: continue
                if (!seg.v6 && seg.dport == 42003 && seg.has(TcpPacket.SYN) && seg.has(TcpPacket.ACK)) {
                    sa4 = seg
                    break
                }
            }
            ok(
                "opera relay: IPv4 SYN|ACK clamps MSS to mtu-40 and caps pre-connect window",
                sa4 != null && sa4.mss == 1240 && sa4.window == 16384 && relayNoV6.bytesUp.get() == 0L,
                "mss=${sa4?.mss} wnd=${sa4?.window} up=${relayNoV6.bytesUp.get()}",
            )
        } finally {
            relayNoV6.stop()
        }
    }

    private fun upstreamProxyAndSessionCacheChecks() {
        // Proxy ports ordering & session JSON round-trip.
        val parsedObj = parseJson("""{"data":{"ips":[{"ip":"77.111.246.49","host":"am0.sec-tunnel.com","ports":[8443,443,8080],"geo":{"country_code":"US"}}]}}""") as JsonVal.Obj
        val list = OperaApi.parseProxies(parsedObj)
        ok("opera proxy: preserves allPorts with 443 first", list.size == 1 && list[0].port == 443 && list[0].allPorts == listOf(443, 8443, 8080), "${list.firstOrNull()?.allPorts}")
        val orig = OperaSession("AM", "u@se0316.best.vpn", "SP", "DH", "ID", "LG", "PW", list, 1790000000123L)
        val round = OperaSession.fromJsonObj(parseJson(orig.toJsonObj().render()) as JsonVal.Obj)
        ok("opera cache: session JSON round-trip", round == orig, "$round")

        // Upstream proxy parser & redaction.
        val p1 = OperaUpstreamProxy.parse("127.0.0.1:1080")
        ok("opera upstream: bare host:port defaults to socks5", p1?.scheme == "socks5" && p1.host == "127.0.0.1" && p1.port == 1080)
        val p2 = OperaUpstreamProxy.parse("socks5h://alice:p%40ss+1@relay.example:1081/")
        ok("opera upstream: socks5h creds & redacted label", p2?.user == "alice" && p2.pass == "p@ss+1" && p2.redactedLabel() == "socks5://***@relay.example:1081" && !p2.toString().contains("p@ss+1"), "${p2?.redactedLabel()}")
        val p3 = OperaUpstreamProxy.parse("http://[::1]:3128")
        ok("opera upstream: http ipv6", p3?.scheme == "http" && p3.host == "::1" && p3.port == 3128)
        ok("opera upstream: rejects invalid & https", OperaUpstreamProxy.parse("https://a:443") == null && OperaUpstreamProxy.parse("bad\r\n:80") == null && OperaUpstreamProxy.parse("") == null)

        // Loopback HTTP CONNECT with Basic auth.
        val httpSrv = ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))
        val httpSaw = AtomicReference<String>("")
        val ht = Thread({
            runCatching {
                httpSrv.accept().use { s ->
                    httpSaw.set(readRawHeaders(s.getInputStream()).joinToString("\n"))
                    s.getOutputStream().write("HTTP/1.1 200 Connection Established\r\n\r\nOK".toByteArray())
                    s.getOutputStream().flush()
                }
            }
        }, "opera-mock-http-proxy").apply { isDaemon = true; start() }
        try {
            val hp = OperaUpstreamProxy("http", "127.0.0.1", httpSrv.localPort, "u", "s3cr3t")
            Socket("127.0.0.1", httpSrv.localPort).use { s ->
                hp.handshake(s, "api2.sec-tunnel.com", 443, 2000)
                val b = ByteArray(2)
                s.getInputStream().read(b)
                val expectAuth = Base64.getEncoder().encodeToString("u:s3cr3t".toByteArray())
                ok("opera upstream: HTTP CONNECT Basic auth & no over-read", httpSaw.get().contains("CONNECT api2.sec-tunnel.com:443") && httpSaw.get().contains(expectAuth) && String(b) == "OK")
            }
        } finally {
            runCatching { httpSrv.close() }
            runCatching { ht.join(500) }
        }

        // Loopback SOCKS5 with RFC 1929 user/pass auth.
        val s5Srv = ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))
        val s5AuthOk = AtomicInteger(0)
        val st = Thread({
            runCatching {
                s5Srv.accept().use { s ->
                    val inp = s.getInputStream()
                    val out = s.getOutputStream()
                    val g = ByteArray(4); inp.read(g)
                    out.write(byteArrayOf(0x05, 0x02)); out.flush()
                    val v = inp.read(); val ul = inp.read(); val ub = ByteArray(ul); inp.read(ub)
                    val pl = inp.read(); val pb = ByteArray(pl); inp.read(pb)
                    if (v == 1 && String(ub) == "u" && String(pb) == "pw") s5AuthOk.set(1)
                    out.write(byteArrayOf(0x01, 0x00)); out.flush()
                    val req = ByteArray(10); inp.read(req)
                    out.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80, 'Y'.code.toByte())); out.flush()
                }
            }
        }, "opera-mock-s5-proxy").apply { isDaemon = true; start() }
        try {
            val sp = OperaUpstreamProxy("socks5", "127.0.0.1", s5Srv.localPort, "u", "pw")
            Socket("127.0.0.1", s5Srv.localPort).use { s ->
                sp.handshake(s, "77.111.246.49", 443, 2000)
                val ch = s.getInputStream().read()
                ok("opera upstream: SOCKS5 user/pass handshake", s5AuthOk.get() == 1 && ch == 'Y'.code)
            }
        } finally {
            runCatching { s5Srv.close() }
            runCatching { st.join(500) }
        }

        // ServiceSettings round-trip for new direct-mode fields.
        val ss = ServiceSettings(operaEnabled = true, operaRegion = "AM", operaViaWarp = false, operaFakeSni = "max.ru", operaUpstreamProxy = "socks5://127.0.0.1:1080")
        val ss2 = ServiceSettings.fromJson(ss.toJson())
        ok("opera settings: fakeSni & upstreamProxy round-trip", ss2?.operaFakeSni == "max.ru" && ss2.operaUpstreamProxy == "socks5://127.0.0.1:1080")
    }

    private fun routingAndStateChecks() {
        val enc = AppExit.encodeAllOpera(setOf("com.android.chrome", "org.mozilla.firefox"))
        val dec = AppExit.decodeAllOpera(enc + listOf("com.tg|2", "com.x|c|uuid-1"))
        ok("opera exit: encode/decode opera rules", dec == setOf("com.android.chrome", "org.mozilla.firefox"), dec.toString())
        ok("opera exit: stronger picks OPERA", AppExit.stronger(AppExit.SECOND, AppExit.OPERA) == AppExit.OPERA)
        ok("opera exit: isCustom false for OPERA", !AppExit.isCustom(AppExit.OPERA))

        val table = AppExitTable(
            rules = mapOf(10042 to AppExit.OPERA),
            names = mapOf(10042 to "Chrome"),
            owner = { _, _, _ -> 10042 },
            operaLane = 2,
        )
        val tcpPkt = TcpPacket.build(false, byteArrayOf(10, 0, 0, 2), byteArrayOf(1, 1, 1, 1), 44444, 443, 1, 0, TcpPacket.SYN, 16384)
        val lane = table.decide(tcpPkt, tcpPkt.size, 0)
        ok(
            "opera exit: table routes strictly to operaLane",
            lane == 2 && table.lastStrict && table.lastStrictExit == "Opera VPN" && table.strictNames() == "Chrome",
            "lane=$lane strict=${table.lastStrict} exit=${table.lastStrictExit} name=${table.strictNames()}",
        )
        val dnsPkt = buildUdpV4(byteArrayOf(10, 0, 0, 2), byteArrayOf(1, 1, 1, 1), 53535, 53, byteArrayOf(0, 1, 1, 0, 0, 1))
        val dnsLane = table.decide(dnsPkt, dnsPkt.size, 0)
        ok("opera exit: DNS port 53 stays on WARP (base)", dnsLane == 0 && !table.lastStrict, "dnsLane=$dnsLane")

        val st = TunnelStatus(opera = TunnelStatus.OPERA_UP, operaPeer = "EU · NL · 55 мс", operaError = "", operaCheckAt = 999L)
        val st2 = TunnelStatus.fromJson(st.toJson())
        ok("opera state: TunnelStatus JSON round-trip", st2 != null && st2.opera == TunnelStatus.OPERA_UP && st2.operaPeer == "EU · NL · 55 мс" && st2.operaCheckAt == 999L)
        val stLegacy = TunnelStatus.fromJson("""{"ver":1,"up":true}""")
        ok("opera state: TunnelStatus legacy defaults", stLegacy != null && stLegacy.opera == TunnelStatus.OPERA_OFF && stLegacy.operaPeer == "")

        val ss = ServiceSettings(operaEnabled = true, operaRegion = "AM", operaViaWarp = false, operaApps = listOf("com.a"))
        val ss2 = ServiceSettings.fromJson(ss.toJson())
        ok("opera state: ServiceSettings JSON round-trip", ss2 != null && ss2.operaEnabled && ss2.operaRegion == "AM" && !ss2.operaViaWarp && ss2.operaApps == listOf("com.a"))
        val ssLegacy = ServiceSettings.fromJson("""{"ver":1}""")
        ok("opera state: ServiceSettings legacy defaults", ssLegacy != null && !ssLegacy.operaEnabled && ssLegacy.operaRegion == "EU" && ssLegacy.operaViaWarp && ssLegacy.operaApps.isEmpty())

        // Фактический маршрут (operaVia) и строгая изоляция — новые поля снимков.
        val stVia = TunnelStatus(opera = TunnelStatus.OPERA_UP, operaVia = TunnelStatus.OPERA_VIA_PROXY)
        ok("opera state: operaVia JSON round-trip", TunnelStatus.fromJson(stVia.toJson())?.operaVia == TunnelStatus.OPERA_VIA_PROXY)
        ok("opera state: operaVia legacy default (нет поля → UNKNOWN)", TunnelStatus.fromJson("""{"ver":1}""")?.operaVia == TunnelStatus.OPERA_VIA_UNKNOWN)
        val ssStrict = ServiceSettings(strictIsolation = true)
        ok("settings: strictIsolation JSON round-trip", ServiceSettings.fromJson(ssStrict.toJson())?.strictIsolation == true)
        ok("settings: strictIsolation default off (старый снимок)", ServiceSettings.fromJson("""{"ver":1}""")?.strictIsolation == false)
    }

    /** Маршрут Opera: выбор кода из настройки и решения живой проверки (см. OperaRoute). */
    private fun operaRouteChecks() {
        val R = dev.warpscout.core.opera.OperaRoute
                ok("opera route: WARP-режим, даже с внешним прокси — маршрут WARP", R.code(viaWarp = true, upstreamProxyConfigured = true) == TunnelStatus.OPERA_VIA_WARP)
        ok("opera route: прямой режим с внешним прокси — PROXY", R.code(viaWarp = false, upstreamProxyConfigured = true) == TunnelStatus.OPERA_VIA_PROXY)
        ok("opera route: прямой режим без прокси — DIRECT", R.code(viaWarp = false, upstreamProxyConfigured = false) == TunnelStatus.OPERA_VIA_DIRECT)

        ok("opera route: смена WARP→напрямую требует переподключения", R.needsReconnect(TunnelStatus.OPERA_VIA_DIRECT, TunnelStatus.OPERA_VIA_WARP))
        ok("opera route: смена WARP→внешний прокси требует переподключения", R.needsReconnect(TunnelStatus.OPERA_VIA_PROXY, TunnelStatus.OPERA_VIA_WARP))
        ok("opera route: прямой↔внешний прокси требует переподключения", R.needsReconnect(TunnelStatus.OPERA_VIA_PROXY, TunnelStatus.OPERA_VIA_DIRECT))
        ok("opera route: WARP→второй выход — тот же туннель, без ложной тревоги", !R.needsReconnect(TunnelStatus.OPERA_VIA_WARP, TunnelStatus.OPERA_VIA_SECOND))
        ok("opera route: то же направление — не просит переподключения", !R.needsReconnect(TunnelStatus.OPERA_VIA_DIRECT, TunnelStatus.OPERA_VIA_DIRECT))
        ok("opera route: неизвестный активный маршрут — без ложной тревоги", !R.needsReconnect(TunnelStatus.OPERA_VIA_DIRECT, TunnelStatus.OPERA_VIA_UNKNOWN))

        // Решения проверки (как в оригинальном обработчике): FAIL → REUSE → START_NEW.
        ok(
            "opera check: прямой режим без туннеля — новая проверка, не ошибка",
            R.decideCheck(viaWarp = false, tunnelUp = false, sameParams = false) == dev.warpscout.core.opera.OperaRoute.CheckAction.START_NEW,
        )
        ok(
            "opera check: WARP без туннеля — честная ошибка, не прямой запуск",
            R.decideCheck(viaWarp = true, tunnelUp = false, sameParams = false) == dev.warpscout.core.opera.OperaRoute.CheckAction.FAIL_TUNNEL_DOWN,
        )
        ok(
            "opera check: тот же режим при живом туннеле — reuse (live докрутит сам)",
            R.decideCheck(viaWarp = true, tunnelUp = true, sameParams = true) == dev.warpscout.core.opera.OperaRoute.CheckAction.REUSE_RUNNING,
        )
        ok(
            "opera check: тот же режим и после прошлой неудачи — reuse, ретраи у live-потока",
            R.decideCheck(viaWarp = true, tunnelUp = true, sameParams = true) == dev.warpscout.core.opera.OperaRoute.CheckAction.REUSE_RUNNING,
        )
        ok(
            "opera check: смена ползунка — новая проверка, не переиспользовать старую сессию",
            R.decideCheck(viaWarp = false, tunnelUp = true, sameParams = false) == dev.warpscout.core.opera.OperaRoute.CheckAction.START_NEW,
        )
        ok(
            "opera check: желаем WARP, а живёт прямой режим — новая проверка",
            R.decideCheck(viaWarp = true, tunnelUp = true, sameParams = false) == dev.warpscout.core.opera.OperaRoute.CheckAction.START_NEW,
        )
        ok("opera check: разбудить live только теми же параметрами", R.shouldWakeLive(true, false, true) && !R.shouldWakeLive(true, false, false) && !R.shouldWakeLive(false, false, true))
    }

    private fun runTcpRoundTrip(
        relay: OperaTcpRelay,
        outQueue: LinkedBlockingQueue<ByteArray>,
        v6: Boolean,
        cIp: ByteArray,
        sIp: ByteArray,
        sport: Int,
        dport: Int,
        payload: ByteArray,
    ): ByteArray {
        outQueue.clear()
        val cSeq = 1000
        val syn = TcpPacket.build(v6, cIp, sIp, sport, dport, cSeq, 0, TcpPacket.SYN, 65535)
        relay.onPacket(syn, syn.size)
        var synAck: TcpPacket.Seg? = null
        val synDeadline = System.currentTimeMillis() + 2_000L
        while (System.currentTimeMillis() < synDeadline) {
            val pkt = outQueue.poll(100, TimeUnit.MILLISECONDS) ?: continue
            val seg = TcpPacket.parse(pkt) ?: continue
            if (seg.sport != dport || seg.dport != sport) continue
            if (seg.has(TcpPacket.SYN) && seg.has(TcpPacket.ACK)) {
                synAck = seg
                break
            }
        }
        val gotSynAck = synAck ?: return ByteArray(0)
        val sSeq = gotSynAck.seq + 1
        val ack = TcpPacket.build(v6, cIp, sIp, sport, dport, cSeq + 1, sSeq, TcpPacket.ACK, 65535)
        relay.onPacket(ack, ack.size)
        val data = TcpPacket.build(v6, cIp, sIp, sport, dport, cSeq + 1, sSeq, TcpPacket.ACK or TcpPacket.PSH, 65535, dataLen = payload.size) { b, o ->
            System.arraycopy(payload, 0, b, o, payload.size)
        }
        relay.onPacket(data, data.size)

        val collected = ByteArrayOutputStream()
        var nextExpectedS = sSeq
        val deadline = System.currentTimeMillis() + 3_000L
        while (collected.size() < payload.size && System.currentTimeMillis() < deadline) {
            val pkt = outQueue.poll(200, TimeUnit.MILLISECONDS) ?: continue
            val seg = TcpPacket.parse(pkt) ?: continue
            if (seg.sport != dport || seg.dport != sport) continue
            if (seg.dataLen > 0 && seg.seq == nextExpectedS) {
                collected.write(seg.data, seg.dataOff, seg.dataLen)
                nextExpectedS += seg.dataLen
                val dataAck = TcpPacket.build(v6, cIp, sIp, sport, dport, cSeq + 1 + payload.size, nextExpectedS, TcpPacket.ACK, 65535)
                relay.onPacket(dataAck, dataAck.size)
            }
        }
        val fin = TcpPacket.build(v6, cIp, sIp, sport, dport, cSeq + 1 + payload.size, nextExpectedS, TcpPacket.FIN or TcpPacket.ACK, 65535)
        relay.onPacket(fin, fin.size)
        return collected.toByteArray()
    }

    private fun readRawHeaders(inp: java.io.InputStream): List<String> {
        val out = ByteArrayOutputStream()
        var b1 = -1; var b2 = -1; var b3 = -1; var b4 = -1
        while (out.size() < 8192) {
            val b = inp.read()
            if (b < 0) break
            out.write(b)
            b1 = b2; b2 = b3; b3 = b4; b4 = b
            if (b1 == 13 && b2 == 10 && b3 == 13 && b4 == 10) {
                val arr = out.toByteArray()
                return String(arr, 0, arr.size - 4, Charsets.ISO_8859_1).split("\r\n")
            }
        }
        return emptyList()
    }

    private fun verifyMockDigest(header: String, method: String, uri: String, user: String, pass: String, realm: String, nonce: String): Boolean {
        val rx = Regex("([a-zA-Z0-9_]+)\\s*=\\s*(?:\"([^\"]*)\"|([^,\\s]+))")
        val m = rx.findAll(header.removePrefix("Digest ")).associate { it.groupValues[1] to (it.groupValues[2].ifEmpty { it.groupValues[3] }) }
        fun md5(s: String): String = MessageDigest.getInstance("MD5").digest(s.toByteArray()).joinToString("") { "%02x".format(it) }
        val ha1 = md5("$user:$realm:$pass")
        val ha2 = md5("$method:$uri")
        val expected = md5("$ha1:$nonce:${m["nc"]}:${m["cnonce"]}:auth:$ha2")
        return m["response"] == expected
    }

    private fun buildUdpV4(src: ByteArray, dst: ByteArray, sport: Int, dport: Int, payload: ByteArray): ByteArray {
        val udpLen = 8 + payload.size
        val total = 20 + udpLen
        val p = ByteArray(total)
        p[0] = 0x45
        p[2] = (total ushr 8).toByte(); p[3] = total.toByte()
        p[8] = 64
        p[9] = 17
        System.arraycopy(src, 0, p, 12, 4)
        System.arraycopy(dst, 0, p, 16, 4)
        p[20] = (sport ushr 8).toByte(); p[21] = sport.toByte()
        p[22] = (dport ushr 8).toByte(); p[23] = dport.toByte()
        p[24] = (udpLen ushr 8).toByte(); p[25] = udpLen.toByte()
        System.arraycopy(payload, 0, p, 28, payload.size)
        return p
    }

    private fun buildUdpV6(src: ByteArray, dst: ByteArray, sport: Int, dport: Int, payload: ByteArray): ByteArray {
        val udpLen = 8 + payload.size
        val p = ByteArray(40 + udpLen)
        p[0] = 0x60
        p[4] = (udpLen ushr 8).toByte(); p[5] = udpLen.toByte()
        p[6] = 17
        p[7] = 64
        System.arraycopy(src, 0, p, 8, 16)
        System.arraycopy(dst, 0, p, 24, 16)
        p[40] = (sport ushr 8).toByte(); p[41] = sport.toByte()
        p[42] = (dport ushr 8).toByte(); p[43] = dport.toByte()
        p[44] = (udpLen ushr 8).toByte(); p[45] = udpLen.toByte()
        System.arraycopy(payload, 0, p, 48, payload.size)
        return p
    }

    private fun buildClientHello(sni: String): ByteArray {
        val host = sni.toByteArray(Charsets.US_ASCII)
        val sniEntryLen = 1 + 2 + host.size
        val sniListLen = sniEntryLen
        val extLen = 2 + 2 + 2 + sniListLen
        val body = ByteArrayOutputStream()
        body.write(byteArrayOf(0x03, 0x03)) // TLS 1.2
        body.write(ByteArray(32) { 0x11 }) // random
        body.write(0) // session id len
        body.write(byteArrayOf(0x00, 0x02, 0x13, 0x01)) // cipher suites
        body.write(byteArrayOf(0x01, 0x00)) // compression
        body.write(byteArrayOf((extLen ushr 8).toByte(), extLen.toByte()))
        body.write(byteArrayOf(0x00, 0x00)) // SNI ext type
        val extDataLen = 2 + sniListLen
        body.write(byteArrayOf((extDataLen ushr 8).toByte(), extDataLen.toByte()))
        body.write(byteArrayOf((sniListLen ushr 8).toByte(), sniListLen.toByte()))
        body.write(0x00) // host_name
        body.write(byteArrayOf((host.size ushr 8).toByte(), host.size.toByte()))
        body.write(host)
        val hb = body.toByteArray()
        val out = ByteArrayOutputStream()
        val recLen = 4 + hb.size
        out.write(byteArrayOf(0x16, 0x03, 0x01, (recLen ushr 8).toByte(), recLen.toByte()))
        out.write(byteArrayOf(0x01, ((hb.size ushr 16) and 0xFF).toByte(), ((hb.size ushr 8) and 0xFF).toByte(), (hb.size and 0xFF).toByte()))
        out.write(hb)
        return out.toByteArray()
    }
}
