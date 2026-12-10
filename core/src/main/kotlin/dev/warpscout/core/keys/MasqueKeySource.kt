package dev.warpscout.core.keys

// MASQUE TCP выключен в beta4-10.44 и закомментирован целиком: EC-ключи и профиль MASQUE.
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
//import dev.warpscout.core.crypto.Crypto
//import dev.warpscout.core.model.WarpAccount
//import dev.warpscout.core.net.HttpClient
//
///**
// * MASQUE uses a separate ECDSA client certificate and address lease; it must never reuse the
// * regular WARP Curve25519 account. User-initiated Cloudflare API registration stores the profile
// * as privKey, peer_pub, client_ipv4, and client_ipv6. Unverified mirror defaults are empty.
// */
//class MasqueKeySource(
//    private val http: HttpClient = HttpClient(timeoutMs = 5000),
//    private val store: AccountStore = AccountStore.IN_MEMORY,
//    private val mirrors: List<String> = KeySourceConfig.MASQUE_MIRRORS,
//    /** Android may provide a Network-bound fetcher so credential lookup bypasses the active VPN TUN. */
//    private val fetchBody: ((String) -> String)? = null
//) {
//    fun account(progress: (String) -> Unit = {}): WarpAccount {
//        val errors = mutableListOf<String>()
//        for (mirror in mirrors) {
//            try {
//                val body = fetchBody?.invoke(mirror) ?: http.get(mirror, maxBytes = 32 * 1024).let { response ->
//                    if (response.status !in 200..299) throw IllegalStateException("HTTP ${response.status}")
//                    response.body
//                }
//                val account = KeySource.parseAccount(body, mirror)
//                if (account == null || !validMasqueKeys(account)) {
//                    errors += "$mirror returned an invalid MASQUE profile"
//                    continue
//                }
//                store.save(body)
//                progress("MASQUE: credentials received from configured mirror")
//                return account
//            } catch (e: Exception) {
//                errors += "$mirror ${e.javaClass.simpleName}"
//            }
//        }
//        val cached = store.load()?.let { KeySource.parseAccount(it, "MASQUE cache") }
//        if (cached != null && validMasqueKeys(cached)) {
//            progress("MASQUE: using encrypted cached credentials; mirrors unavailable")
//            return cached
//        }
//        throw KeySource.AllMirrorsFailed(
//            if (mirrors.isEmpty()) "No Cloudflare MASQUE profile is registered; open Settings and register a device first"
//            else "MASQUE credentials unavailable: ${errors.joinToString("; ").take(240)}"
//        )
//    }
//
//    companion object {
//        /** EC PKCS#8 client key + EC SubjectPublicKeyInfo peer pin, not WG's 32-byte key pair. */
//        fun validMasqueKeys(account: WarpAccount): Boolean = runCatching {
//            val privateKey = Crypto.unBase64(account.privateB64)
//            val peerKey = Crypto.unBase64(account.peerPublicB64)
//            privateKey.size >= 48 && peerKey.size >= 64 &&
//                account.ipv4.substringBefore('/').split('.').size == 4
//        }.getOrDefault(false)
//    }
//}
//