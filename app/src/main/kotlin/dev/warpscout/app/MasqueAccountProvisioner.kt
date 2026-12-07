package dev.warpscout.app

// MASQUE TCP выключен в beta4-10.44 и закомментирован целиком: регистрация устройства Cloudflare под MASQUE.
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
//import android.content.Context
//import android.net.ConnectivityManager
//import android.net.Network
//import android.net.NetworkCapabilities
//import android.os.Build
//import android.util.Base64
//import org.json.JSONObject
//import okhttp3.Dns
//import okhttp3.MediaType.Companion.toMediaType
//import okhttp3.OkHttpClient
//import okhttp3.Request
//import okhttp3.RequestBody.Companion.toRequestBody
//import java.net.InetAddress
//import java.security.KeyPairGenerator
//import java.security.SecureRandom
//import java.security.spec.ECGenParameterSpec
//import java.security.spec.X509EncodedKeySpec
//import java.security.KeyFactory
//import java.text.SimpleDateFormat
//import java.util.Date
//import java.util.Locale
//import java.util.TimeZone
//
///**
// * Cloudflare WARP registration and MASQUE key enrollment over platform-verified HTTPS.
// * Prefer an already-working Android VPN network as the API route (it can bypass a provider block);
// * otherwise use a validated non-VPN network. Mirrors are deliberately not involved.
// */
//class MasqueAccountProvisioner(private val context: Context) {
//
//    fun registerAndEnroll(progress: (String) -> Unit = {}): String {
//        val (network, routeLabel) = selectRegistrationNetwork()
//        progress("route:$routeLabel")
//        val api = "$API_ROOT/$API_VERSION"
//        val random = SecureRandom()
//
//        // Cloudflare's registration endpoint first creates a device record. Its temporary WG key
//        // is random and discarded; the private WARP key is never generated or transmitted.
//        val temporaryKey = ByteArray(32).also(random::nextBytes)
//        val serial = ByteArray(8).also(random::nextBytes).joinToString("") { "%02x".format(it.toInt() and 0xff) }
//        val keyGenerator = KeyPairGenerator.getInstance("EC")
//        keyGenerator.initialize(ECGenParameterSpec("secp256r1"), random)
//        val clientKeys = keyGenerator.generateKeyPair()
//        val registration = JSONObject()
//            .put("key", Base64.encodeToString(temporaryKey, Base64.NO_WRAP))
//            .put("install_id", "")
//            .put("fcm_token", "")
//            .put("tos", cloudflareTimestamp())
//            .put("model", "PC")
//            .put("serial_number", serial)
//            .put("os_version", Build.VERSION.RELEASE.orEmpty())
//            .put("key_type", "curve25519")
//            .put("tunnel_type", "wireguard")
//            .put("locale", Locale.getDefault().toString())
//
//        progress("register")
//        val created = request(network, "POST", "$api/reg", registration, null, "device registration")
//        val deviceId = created.optString("id").takeIf(String::isNotBlank)
//            ?: throw IllegalStateException("Cloudflare registration response omitted device ID")
//        val accessToken = created.optString("token").takeIf(String::isNotBlank)
//            ?: throw IllegalStateException("Cloudflare registration response omitted access token")
//
//        val clientPublicDer = clientKeys.public.encoded // X.509 SubjectPublicKeyInfo, as required by /reg PATCH.
//
//        val enrollment = JSONObject()
//            .put("key", Base64.encodeToString(clientPublicDer, Base64.NO_WRAP))
//            .put("key_type", "secp256r1")
//            .put("tunnel_type", "masque")
//            .put("name", "WilyScout MASQUE")
//        progress("enroll")
//        val enrolled = request(network, "PATCH", "$api/reg/$deviceId", enrollment, accessToken, "MASQUE key enrollment")
//
//        val config = enrolled.optJSONObject("config")
//            ?: throw IllegalStateException("Cloudflare MASQUE enrollment response omitted config")
//        val peer = config.optJSONArray("peers")?.optJSONObject(0)
//            ?: throw IllegalStateException("Cloudflare MASQUE enrollment response omitted peer")
//        val interfaceAddresses = config.optJSONObject("interface")?.optJSONObject("addresses")
//            ?: throw IllegalStateException("Cloudflare MASQUE enrollment response omitted interface addresses")
//        val serverKeyDer = decodePublicKey(peer.optString("public_key"))
//        // Refuse a malformed/unexpected peer key before persisting it as the TLS SPKI pin.
//        val serverKey = (KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(serverKeyDer)) as? java.security.interfaces.ECPublicKey)
//            ?: throw IllegalStateException("Cloudflare peer pin is not an EC public key")
//        require(serverKey.params.curve.field.fieldSize == 256) {
//            "Cloudflare peer pin is not an ECDSA P-256 key"
//        }
//        val ipv4 = interfaceAddresses.optString("v4").substringBefore('/').trim()
//        val ipv6 = interfaceAddresses.optString("v6").substringBefore('/').trim()
//        require(ipv4.split('.').size == 4 && ipv4.all { it.isDigit() || it == '.' }) {
//            "Cloudflare returned an invalid MASQUE IPv4 address"
//        }
//        val masqueEndpoint = masqueEndpointIpv4(peer.optJSONObject("endpoint")?.optString("v4").orEmpty())
//        if (masqueEndpoint != null) progress("endpoint:$masqueEndpoint")
//
//        // This compact account format is consumed by MasqueKeySource. Private key is PKCS#8
//        // generated locally, server pin is DER SPKI, and bearer token/device ID are not retained.
//        return JSONObject()
//            .put("privKey", Base64.encodeToString(clientKeys.private.encoded, Base64.NO_WRAP))
//            .put("peer_pub", Base64.encodeToString(serverKeyDer, Base64.NO_WRAP))
//            .put("client_ipv4", ipv4)
//            .put("client_ipv6", ipv6.ifBlank { JSONObject.NULL })
//            .put("masque_endpoint", masqueEndpoint ?: JSONObject.NULL)
//            .put("source", "Cloudflare official registration")
//            .toString()
//    }
//
//    private fun request(
//        network: Network,
//        method: String,
//        url: String,
//        body: JSONObject,
//        bearer: String?,
//        operation: String
//    ): JSONObject {
//        val client = OkHttpClient.Builder()
//            .socketFactory(network.socketFactory)
//            .dns(object : Dns {
//                override fun lookup(hostname: String): List<InetAddress> = network.getAllByName(hostname).toList()
//            })
//            .connectTimeout(15, java.util.concurrent.TimeUnit.SECONDS)
//            .readTimeout(30, java.util.concurrent.TimeUnit.SECONDS)
//            .writeTimeout(15, java.util.concurrent.TimeUnit.SECONDS)
//            .callTimeout(45, java.util.concurrent.TimeUnit.SECONDS)
//            .followRedirects(false)
//            .followSslRedirects(false)
//            .build()
//        val requestBody = body.toString().toRequestBody("application/json; charset=utf-8".toMediaType())
//        val builder = Request.Builder()
//            .url(url)
//            .header("User-Agent", "WARP for Android")
//            .header("CF-Client-Version", "a-6.35-4471")
//            .header("Accept", "application/json")
//            .method(method, requestBody)
//        if (!bearer.isNullOrBlank()) builder.header("Authorization", "Bearer $bearer")
//
//        val response = try {
//            client.newCall(builder.build()).execute()
//        } catch (e: java.io.IOException) {
//            throw IllegalStateException("Cloudflare $operation request failed: ${e.message ?: e.javaClass.simpleName}", e)
//        }
//        response.use {
//            val responseText = response.body?.byteStream()?.use { input ->
//                val out = java.io.ByteArrayOutputStream()
//                val chunk = ByteArray(4096)
//                while (true) {
//                    val n = input.read(chunk)
//                    if (n < 0) break
//                    if (out.size() + n > MAX_RESPONSE_BYTES) {
//                        throw IllegalStateException("Cloudflare response exceeded the size limit")
//                    }
//                    out.write(chunk, 0, n)
//                }
//                out.toString(Charsets.UTF_8.name())
//            }.orEmpty()
//            if (response.code != 200) {
//                // Do not include the response body: API error bodies can contain account details.
//                throw IllegalStateException("Cloudflare ${method} request failed with HTTP ${response.code}")
//            }
//            return JSONObject(responseText)
//        }
//    }
//
//    private fun selectRegistrationNetwork(): Pair<Network, String> {
//        val manager = context.getSystemService(ConnectivityManager::class.java)
//            ?: throw IllegalStateException("Android network service is unavailable")
//        val candidates = manager.allNetworks.mapNotNull { network ->
//            val caps = manager.getNetworkCapabilities(network) ?: return@mapNotNull null
//            if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) network to caps else null
//        }
//        // When WARP is already connected, use its Android VPN Network for the Cloudflare API.
//        // The former non-VPN-only binding sent /reg directly through the carrier, which can time out
//        // on networks that block Cloudflare's registration host even though WARP itself works.
//        val vpn = candidates.filter { it.second.hasTransport(NetworkCapabilities.TRANSPORT_VPN) }
//        vpn.firstOrNull { it.second.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) }
//            ?.let { return it.first to "active VPN route" }
//        vpn.firstOrNull()?.let { return it.first to "active VPN route (unvalidated)" }
//        val nonVpn = candidates.filter {
//            it.second.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
//                !it.second.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
//        }
//        nonVpn.firstOrNull { it.second.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) }
//            ?.let { return it.first to "validated direct network" }
//        nonVpn.firstOrNull()?.let { return it.first to "direct network" }
//        candidates.firstOrNull()?.let { return it.first to "available network" }
//        throw IllegalStateException("No internet network is available for Cloudflare registration")
//    }
//
//    /** The enrollment API returns an IPv4 peer as "162.159.198.2:0"; MASQUE uses UDP/TCP 443. */
//    private fun masqueEndpointIpv4(value: String): String? {
//        val raw = value.trim().substringBefore('/')
//        if (raw.isBlank()) return null
//        val host = if (raw.count { it == ':' } == 1) {
//            val port = raw.substringAfterLast(':').toIntOrNull() ?: return null
//            if (port !in 0..65535) return null
//            raw.substringBeforeLast(':')
//        } else raw
//        val octets = host.split('.')
//        if (octets.size != 4) return null
//        val parts = octets.map { it.toIntOrNull() ?: return null }
//        if (parts.any { it !in 0..255 } || parts[0] != 162 || parts[1] != 159 || parts[2] !in 198..199) {
//            return null
//        }
//        return parts.joinToString(".")
//    }
//
//    private fun decodePublicKey(value: String): ByteArray {
//        val normalized = value
//            .replace("-----BEGIN PUBLIC KEY-----", "")
//            .replace("-----END PUBLIC KEY-----", "")
//            .filterNot(Char::isWhitespace)
//        require(normalized.isNotBlank()) { "Cloudflare response contained an empty peer public key" }
//        return Base64.decode(normalized, Base64.DEFAULT)
//    }
//
//    private fun cloudflareTimestamp(): String {
//        val format = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS", Locale.US)
//        format.timeZone = TimeZone.getTimeZone("UTC")
//        return format.format(Date()) + "+00:00"
//    }
//
//    companion object {
//        private const val API_ROOT = "https://api.cloudflareclient.com"
//        private const val API_VERSION = "v0a4471"
//        private const val MAX_RESPONSE_BYTES = 64 * 1024
//    }
//}
//