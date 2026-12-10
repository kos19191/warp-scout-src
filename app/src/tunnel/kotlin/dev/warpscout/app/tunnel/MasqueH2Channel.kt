package dev.warpscout.app.tunnel

// MASQUE TCP выключен в beta4-10.44 и закомментирован целиком: HTTP/2 CONNECT-IP канал к Cloudflare (MASQUE).
// 
// Причина одна и та же во всех журналах: сеть не пропускает TLS-рукопожатие Cloudflare на
// адресах 162.159.198–199 (06.12: TCP встаёт за 78 мс и дальше тишина на всех восьми адресах;
// 07.12, Samsung: «резерв MASQUE отключён: сеть режет TLS до Cloudflare»). Пока код
// существовал, у него оставались пути вызова — и человек ждал 25 секунд впустую.
// 
// Файл оставлен, а не удалён: если Cloudflare вернёт рабочий CONNECT-IP на другом имени или
// адресе, код можно вернуть, а не писать заново. Путей в него в приложении больше нет.

// Ниже — прежний код, построчно закомментирован.
//
//import dev.warpscout.core.model.Endpoint
//import dev.warpscout.core.model.WarpAccount
//import dev.warpscout.core.tunnel.IpPacketChannel
//import okhttp3.Call
//import okhttp3.Connection
//import okhttp3.Dns
//import okhttp3.EventListener
//import okhttp3.Handshake
//import okhttp3.OkHttpClient
//import okhttp3.Protocol
//import okhttp3.Request
//import okhttp3.RequestBody
//import okio.BufferedSink
//import okio.Pipe
//import okio.buffer
//import okio.sink
//import okio.source
//import java.io.IOException
//import java.math.BigInteger
//import java.net.InetAddress
//import java.net.Socket
//import javax.net.SocketFactory
//import java.security.KeyFactory
//import java.security.KeyStore
//import java.security.PrivateKey
//import java.security.PublicKey
//import java.security.Signature
//import java.security.cert.CertificateFactory
//import java.security.cert.X509Certificate
//import java.security.interfaces.ECPrivateKey
//import java.security.spec.ECPublicKeySpec
//import java.security.spec.PKCS8EncodedKeySpec
//import java.security.spec.X509EncodedKeySpec
//import java.util.Date
//import java.util.concurrent.TimeUnit
//import javax.net.ssl.KeyManagerFactory
//import javax.net.ssl.SSLContext
//import javax.net.ssl.X509TrustManager
//import org.bouncycastle.asn1.ASN1Encodable
//import org.bouncycastle.asn1.ASN1Integer
//import org.bouncycastle.asn1.DERBitString
//import org.bouncycastle.asn1.DERSequence
//import org.bouncycastle.asn1.DERTaggedObject
//import org.bouncycastle.asn1.x500.X500Name
//import org.bouncycastle.asn1.x509.AlgorithmIdentifier
//import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
//import org.bouncycastle.asn1.x509.Time
//import org.bouncycastle.asn1.x9.X9ObjectIdentifiers
//
///** Forces Cloudflare's required consumer SNI while the HTTP/2 :authority remains cloudflareaccess.com. */
//private class SniOverridingSocketFactory(private val delegate: javax.net.ssl.SSLSocketFactory) : javax.net.ssl.SSLSocketFactory() {
//    private fun setMasqueSni(socket: Socket): Socket {
//        val ssl = socket as? javax.net.ssl.SSLSocket ?: return socket
//        val params = ssl.sslParameters
//        params.serverNames = listOf(javax.net.ssl.SNIHostName("consumer-masque.cloudflareclient.com"))
//        ssl.sslParameters = params
//        return ssl
//    }
//    override fun getDefaultCipherSuites(): Array<String> = delegate.defaultCipherSuites
//    override fun getSupportedCipherSuites(): Array<String> = delegate.supportedCipherSuites
//    override fun createSocket(): Socket = setMasqueSni(delegate.createSocket())
//    override fun createSocket(s: Socket, host: String, port: Int, autoClose: Boolean): Socket =
//        setMasqueSni(delegate.createSocket(s, host, port, autoClose))
//    override fun createSocket(host: String, port: Int): Socket = setMasqueSni(delegate.createSocket(host, port))
//    override fun createSocket(host: String, port: Int, localHost: InetAddress, localPort: Int): Socket =
//        setMasqueSni(delegate.createSocket(host, port, localHost, localPort))
//    override fun createSocket(host: InetAddress, port: Int): Socket = setMasqueSni(delegate.createSocket(host, port))
//    override fun createSocket(address: InetAddress, port: Int, localAddress: InetAddress, localPort: Int): Socket =
//        setMasqueSni(delegate.createSocket(address, port, localAddress, localPort))
//}
//
///**
// * Cloudflare MASQUE CONNECT-IP over TLS + HTTP/2. This is deliberately not a WireGuard
// * UdpChannel: the HTTP/2 body carries MASQUE DATAGRAM capsules containing raw IP packets.
// */
//class MasqueH2Channel(
//    endpoint: Endpoint,
//    account: WarpAccount,
//    createProtectedSocket: () -> Socket,
//    private val log: (String) -> Unit = {}
//) : IpPacketChannel {
//    private val pipe = Pipe(256L * 1024L)
//    private val requestSink = pipe.sink.buffer()
//    private val client = buildClient(endpoint, account, createProtectedSocket)
//    private var response: okhttp3.Response? = null
//    private var call: okhttp3.Call? = null
//    private var responseSource: okio.BufferedSource? = null
//    @Volatile private var closed = false
//
//    /**
//     * До какого шага дошло соединение: `tcp`, `tls`, `connectip` (ответ на CONNECT получен) или пусто.
//     * Нужен и сторожу, и журналу: журнал 06.12 показал, что канал умирает «молча» — 25 секунд висело
//     * `connecting to 162.159.198.2:443`, и было непонятно, не проходит TCP, TLS или ответ CONNECT.
//     */
//    @Volatile private var setupStage: String = ""
//
//    private fun stageText(): String = when (setupStage) {
//        // В OkHttp connectEnd приходит уже после TLS, поэтому «TCP соединён» ставит secureConnectStart.
//        "tcp" -> "TCP соединён, TLS не ответил"
//        "tls" -> "TLS прошёл, Cloudflare не ответил на CONNECT-IP"
//        "connectip" -> "CONNECT-IP получен"
//        else -> "TCP не соединился"
//    }
//
//    init {
//        val body = object : RequestBody() {
//            override fun contentType() = null
//            override fun contentLength() = -1L
//            override fun isDuplex() = true
//            override fun writeTo(sink: BufferedSink) {
//                pipe.source.buffer().use { source -> sink.writeAll(source) }
//            }
//        }
//        val request = Request.Builder()
//            // CONNECT URI authority is cloudflareaccess.com; TLS SNI is independently pinned to
//            // consumer-masque.cloudflareclient.com by SniOverridingSocketFactory below.
//            .url("https://cloudflareaccess.com/")
//            .header("cf-connect-proto", "cf-connect-ip")
//            .header("pq-enabled", "false")
//            .header("User-Agent", "")
//            .method("CONNECT", body)
//            .build()
//        val activeCall = client.newCall(request)
//        call = activeCall
//        // Сторож установки (beta4-10.13): readTimeout у потока бесконечный (так и надо — это живой
//        // туннель), поэтому без сторожа «TCP соединился, а TLS молчит» висело вечно.
//        val guard = Thread {
//            try {
//                Thread.sleep(SETUP_TIMEOUT_MS)
//            } catch (e: InterruptedException) {
//                return@Thread
//            }
//            if (setupStage != "connectip") {
//                log("MASQUE H2/TCP: за ${SETUP_TIMEOUT_MS / 1000} с не дошло до CONNECT-IP (${stageText()}) — отменяю")
//                runCatching { activeCall.cancel() }
//            }
//        }.apply { isDaemon = true; name = "warpscout-masque-setup"; start() }
//        val rsp = try {
//            activeCall.execute()
//        } finally {
//            guard.interrupt()
//        }
//        response = rsp
//        if (rsp.code != 200) {
//            val code = rsp.code
//            rsp.close()
//            throw IOException("Cloudflare CONNECT-IP returned HTTP $code")
//        }
//        setupStage = "connectip"
//        responseSource = rsp.body?.source() ?: throw IOException("CONNECT-IP response has no body")
//        log("MASQUE H2: authenticated CONNECT-IP stream established to $endpoint")
//    }
//
//    @Synchronized
//    override fun sendPacket(packet: ByteArray) {
//        check(!closed) { "MASQUE channel is closed" }
//        val ip = packet.copyOf()
//        prepareIpPacket(ip)
//        writeVarint(requestSink, CAPSULE_DATAGRAM)
//        writeVarint(requestSink, ip.size.toLong())
//        requestSink.write(ip)
//        requestSink.flush()
//    }
//
//    override fun receivePacket(): ByteArray? {
//        val source = responseSource ?: return null
//        while (!closed) {
//            val type = readVarint(source) ?: return null
//            val length = readVarint(source) ?: throw IOException("truncated MASQUE capsule length")
//            if (length > MAX_CAPSULE_SIZE) throw IOException("oversize MASQUE capsule: $length")
//            if (type != CAPSULE_DATAGRAM) {
//                source.skip(length)
//                continue
//            }
//            val packet = ByteArray(length.toInt())
//            source.readFully(packet)
//            if (isIpPacket(packet)) return packet
//            log("MASQUE: ignored malformed IP datagram")
//        }
//        return null
//    }
//
//    override fun close() {
//        if (closed) return
//        closed = true
//        runCatching { requestSink.close() }
//        runCatching { pipe.source.close() }
//        runCatching { call?.cancel() }
//        runCatching { response?.close() }
//        runCatching { client.connectionPool.evictAll() }
//        runCatching { client.dispatcher.executorService.shutdownNow() }
//    }
//
//    private fun buildClient(endpoint: Endpoint, account: WarpAccount, createProtectedSocket: () -> Socket): OkHttpClient {
//        val privateKey = decodePrivateKey(account.privateB64)
//        val peerKey = decodePeerKey(account.peerPublicB64)
//        val clientCertificate = createClientCertificate(privateKey)
//
//        val keyStore = KeyStore.getInstance("PKCS12").apply { load(null, null) }
//        keyStore.setKeyEntry("masque-client", privateKey, CharArray(0), arrayOf(clientCertificate))
//        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
//            init(keyStore, CharArray(0))
//        }
//        val pinningTrust = object : X509TrustManager {
//            override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
//            override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?) = Unit
//            override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) {
//                if (chain.isNullOrEmpty()) throw java.security.cert.CertificateException("empty Cloudflare certificate chain")
//                val matches = chain.first().publicKey.encoded.contentEquals(peerKey.encoded)
//                if (!matches) throw java.security.cert.CertificateException("Cloudflare MASQUE peer key pin mismatch")
//            }
//        }
//        val sslContext = SSLContext.getInstance("TLS").apply {
//            init(kmf.keyManagers, arrayOf(pinningTrust), null)
//        }
//        val rawSocketFactory = object : SocketFactory() {
//            override fun createSocket(): Socket = createProtectedSocket()
//            override fun createSocket(host: String?, port: Int): Socket = createProtectedSocket().apply { connect(java.net.InetSocketAddress(host, port)) }
//            override fun createSocket(host: String?, port: Int, localHost: InetAddress?, localPort: Int): Socket =
//                createProtectedSocket().apply { bind(java.net.InetSocketAddress(localHost, localPort)); connect(java.net.InetSocketAddress(host, port)) }
//            override fun createSocket(host: InetAddress?, port: Int): Socket = createProtectedSocket().apply { connect(java.net.InetSocketAddress(host, port)) }
//            override fun createSocket(host: InetAddress?, port: Int, localHost: InetAddress?, localPort: Int): Socket =
//                createProtectedSocket().apply { bind(java.net.InetSocketAddress(localHost, localPort)); connect(java.net.InetSocketAddress(host, port)) }
//        }
//        val pinnedIp = InetAddress.getByName(endpoint.host)
//        return OkHttpClient.Builder()
//            // OkHttp требует, чтобы в списке был HTTP/1.1 (или h2_prior_knowledge): с одним только
//            // HTTP_2 конструктор бросает IllegalArgumentException «protocols must contain
//            // h2_prior_knowledge or http/1.1: [h2]» ещё до соединения. Именно это и было в журнале
//            // 06.12 на всех восьми адресах Cloudflare — резерв MASQUE не работал вообще (beta4-10.10).
//            // ALPN всё равно выберет h2: Cloudflare MASQUE без HTTP/2 не отвечает.
//            .protocols(listOf(Protocol.HTTP_2, Protocol.HTTP_1_1))
//            .socketFactory(rawSocketFactory)
//            .sslSocketFactory(SniOverridingSocketFactory(sslContext.socketFactory), pinningTrust)
//            // TLS peer identity is the pinned Cloudflare key, while SNI/HTTP authority intentionally differ.
//            .hostnameVerifier { _, _ -> true }
//            .dns(object : Dns {
//                override fun lookup(hostname: String): List<InetAddress> =
//                    if (hostname.equals(CONNECT_AUTHORITY, ignoreCase = true)) listOf(pinnedIp)
//                    else throw java.net.UnknownHostException("MASQUE client may only resolve its selected endpoint")
//            })
//            // Журнал по шагам: видно, где именно застревает соединение (TCP / TLS / ответ CONNECT).
//            .eventListener(object : EventListener() {
//                override fun connectStart(call: Call, inetSocketAddress: java.net.InetSocketAddress, proxy: java.net.Proxy) {
//                    setupStage = ""
//                    log("MASQUE: TCP → ${inetSocketAddress.hostString}:${inetSocketAddress.port}")
//                }
//
//                override fun connectEnd(
//                    call: Call,
//                    inetSocketAddress: java.net.InetSocketAddress,
//                    proxy: java.net.Proxy,
//                    protocol: Protocol?
//                ) {
//                    setupStage = "tcp"
//                    log("MASQUE: TCP соединение установлено (${inetSocketAddress.hostString}:${inetSocketAddress.port})")
//                }
//
//                override fun connectFailed(
//                    call: Call,
//                    inetSocketAddress: java.net.InetSocketAddress,
//                    proxy: java.net.Proxy,
//                    protocol: Protocol?,
//                    ioe: java.io.IOException
//                ) {
//                    log("MASQUE: TCP не соединился с ${inetSocketAddress.hostString}:${inetSocketAddress.port} — " +
//                        "${ioe.javaClass.simpleName}: ${ioe.message.orEmpty().take(80)}")
//                }
//
//                override fun secureConnectStart(call: Call) {
//                    // Сюда попадаем только после успешного TCP: дальше ждём ответа на ClientHello.
//                    setupStage = "tcp"
//                    log("MASQUE: TCP соединён, TLS рукопожатие…")
//                }
//
//                override fun secureConnectEnd(call: Call, handshake: Handshake?) {
//                    setupStage = "tls"
//                    log("MASQUE: TLS прошёл (${handshake?.tlsVersion?.javaName ?: "?"}, ${handshake?.cipherSuite?.javaName ?: "?"})")
//                }
//
//                override fun requestHeadersEnd(call: Call, request: Request) {
//                    log("MASQUE: CONNECT-IP отправлен, жду ответ Cloudflare")
//                }
//
//                override fun responseHeadersStart(call: Call) {
//                    setupStage = "connectip"
//                }
//            })
//            .connectTimeout(8, TimeUnit.SECONDS)
//            .readTimeout(0, TimeUnit.MILLISECONDS)
//            .writeTimeout(0, TimeUnit.MILLISECONDS)
//            .pingInterval(30, TimeUnit.SECONDS)
//            .build()
//    }
//
//    private fun decodePrivateKey(encoded: String): PrivateKey {
//        val normalized = encoded.replace("-----BEGIN PRIVATE KEY-----", "")
//            .replace("-----END PRIVATE KEY-----", "").filterNot(Char::isWhitespace)
//        val bytes = android.util.Base64.decode(normalized, android.util.Base64.DEFAULT)
//        return KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(bytes))
//    }
//
//    private fun decodePeerKey(encoded: String): PublicKey {
//        val bytes = android.util.Base64.decode(encoded.filterNot(Char::isWhitespace), android.util.Base64.DEFAULT)
//        return KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(bytes))
//    }
//
//    private fun createClientCertificate(privateKey: PrivateKey): X509Certificate {
//        val ec = privateKey as? ECPrivateKey ?: throw IOException("MASQUE client key is not ECDSA")
//        val publicPoint = multiply(ec.params.generator, ec.s, ec.params)
//            ?: throw IOException("could not derive MASQUE client public key")
//        val publicKey = KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(publicPoint, ec.params))
//        val now = System.currentTimeMillis()
//        val name = X500Name("CN=WarpScout MASQUE")
//        val algorithm = AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA256)
//        val tbs = DERSequence(arrayOf<ASN1Encodable>(
//            DERTaggedObject(true, 0, ASN1Integer(2)),
//            ASN1Integer(BigInteger.valueOf(now)),
//            algorithm,
//            name,
//            DERSequence(arrayOf<ASN1Encodable>(Time(Date(now - 60_000)), Time(Date(now + 86_400_000)))),
//            name,
//            SubjectPublicKeyInfo.getInstance(publicKey.encoded)
//        ))
//        val signer = Signature.getInstance("SHA256withECDSA")
//        signer.initSign(privateKey)
//        signer.update(tbs.getEncoded("DER"))
//        val certificateDer = DERSequence(arrayOf<ASN1Encodable>(tbs, algorithm, DERBitString(signer.sign())))
//            .getEncoded("DER")
//        return CertificateFactory.getInstance("X.509")
//            .generateCertificate(java.io.ByteArrayInputStream(certificateDer)) as X509Certificate
//    }
//
//    private data class Point(val x: BigInteger, val y: BigInteger)
//
//    private fun multiply(g: java.security.spec.ECPoint, scalar: BigInteger, params: java.security.spec.ECParameterSpec): java.security.spec.ECPoint? {
//        val field = params.curve.field as? java.security.spec.ECFieldFp ?: throw IOException("unsupported MASQUE EC curve")
//        val p = field.p
//        val a = params.curve.a.mod(p)
//        var result: Point? = null
//        var addend: Point? = Point(g.affineX, g.affineY)
//        var k = scalar
//        while (k.signum() > 0) {
//            if (k.testBit(0)) result = addPoints(result, addend, p, a)
//            addend = addPoints(addend, addend, p, a)
//            k = k.shiftRight(1)
//        }
//        return result?.let { java.security.spec.ECPoint(it.x, it.y) }
//    }
//
//    private fun addPoints(p1: Point?, p2: Point?, p: BigInteger, a: BigInteger): Point? {
//        if (p1 == null) return p2
//        if (p2 == null) return p1
//        val slope = if (p1.x == p2.x && p1.y == p2.y) {
//            if (p1.y.signum() == 0) return null
//            p1.x.multiply(p1.x).multiply(BigInteger.valueOf(3)).add(a)
//                .multiply(p1.y.shiftLeft(1).modInverse(p)).mod(p)
//        } else {
//            if (p1.x == p2.x) return null
//            p2.y.subtract(p1.y).multiply(p2.x.subtract(p1.x).mod(p).modInverse(p)).mod(p)
//        }
//        val x = slope.multiply(slope).subtract(p1.x).subtract(p2.x).mod(p)
//        val y = slope.multiply(p1.x.subtract(x)).subtract(p1.y).mod(p)
//        return Point(x, y)
//    }
//
//    private fun prepareIpPacket(packet: ByteArray) {
//        if (!isIpPacket(packet)) throw IOException("invalid IP packet for CONNECT-IP")
//        when ((packet[0].toInt() ushr 4) and 0x0f) {
//            4 -> {
//                val ttl = packet[8].toInt() and 0xff
//                if (ttl <= 1) throw IOException("IPv4 TTL exhausted")
//                packet[8] = (ttl - 1).toByte()
//                val headerLength = (packet[0].toInt() and 0x0f) * 4
//                packet[10] = 0; packet[11] = 0
//                var sum = 0L
//                var i = 0
//                while (i < headerLength) {
//                    sum += ((packet[i].toInt() and 0xff) shl 8) + (packet[i + 1].toInt() and 0xff)
//                    i += 2
//                }
//                while (sum ushr 16 != 0L) sum = (sum and 0xffff) + (sum ushr 16)
//                val checksum = sum.toInt().inv() and 0xffff
//                packet[10] = (checksum ushr 8).toByte(); packet[11] = checksum.toByte()
//            }
//            6 -> {
//                val hop = packet[7].toInt() and 0xff
//                if (hop <= 1) throw IOException("IPv6 hop limit exhausted")
//                packet[7] = (hop - 1).toByte()
//            }
//        }
//    }
//
//    private fun isIpPacket(packet: ByteArray): Boolean {
//        if (packet.isEmpty()) return false
//        return when ((packet[0].toInt() ushr 4) and 0x0f) {
//            4 -> {
//                if (packet.size < 20) false else {
//                    val ihl = (packet[0].toInt() and 0x0f) * 4
//                    val total = ((packet[2].toInt() and 0xff) shl 8) or (packet[3].toInt() and 0xff)
//                    ihl >= 20 && total >= ihl && total <= packet.size
//                }
//            }
//            6 -> if (packet.size < 40) false else {
//                val payload = ((packet[4].toInt() and 0xff) shl 8) or (packet[5].toInt() and 0xff)
//                40 + payload <= packet.size
//            }
//            else -> false
//        }
//    }
//
//    private fun writeVarint(sink: BufferedSink, value: Long) {
//        when {
//            value < 64 -> sink.writeByte(value.toInt())
//            value < 16384 -> sink.writeShort((value.toInt() or 0x4000))
//            value < 1L shl 30 -> sink.writeInt((value.toInt() or 0x80000000.toInt()))
//            else -> sink.writeLong(value or Long.MIN_VALUE)
//        }
//    }
//
//    private fun readVarint(source: okio.BufferedSource): Long? {
//        val first = try { source.readByte().toInt() and 0xff } catch (e: java.io.EOFException) { return null }
//        val width = 1 shl (first ushr 6)
//        var value = (first and 0x3f).toLong()
//        repeat(width - 1) { value = (value shl 8) or (source.readByte().toInt() and 0xff).toLong() }
//        return value
//    }
//
//    companion object {
//        /** Сколько ждём установку канала (TCP → TLS → ответ CONNECT), прежде чем отменить попытку. */
//        private const val SETUP_TIMEOUT_MS = 8_000L
//        private const val CAPSULE_DATAGRAM = 0L
//        private const val MAX_CAPSULE_SIZE = 65_535L
//        private const val MASQUE_SNI = "consumer-masque.cloudflareclient.com"
//        private const val CONNECT_AUTHORITY = "cloudflareaccess.com"
//    }
//}
//