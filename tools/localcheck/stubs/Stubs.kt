// Минимальные заглушки для локальной проверки компиляции без Gradle/Maven-кэша.
// Не входит в сборку приложения: лежит вне sourceSets, используется только kotlinc вручную.
package dev.warpscout.core.model

data class WarpAccount(
    val privateB64: String = "",
    val peerPublicB64: String = "",
    val ipv4: String = "",
    val ipv6: String? = null
)

data class Endpoint(val host: String, val port: Int) {
    fun render(): String = "$host:$port"
}

data class JunkProfile(
    val name: String = "none",
    val i1: List<String> = emptyList(),
    val kind: JunkKind = JunkKind.NONE
)

enum class JunkKind { NONE, TLS, QUIC, SIP }

data class WarpConfig(
    val name: String = "",
    val account: WarpAccount = WarpAccount(),
    val endpoint: Endpoint = Endpoint("0.0.0.0", 0),
    val junk: JunkProfile = JunkProfile(),
    val allowedIps: String = "0.0.0.0/0",
    val dns: List<String> = emptyList(),
    val mtu: Int = 1280,
    val enableIpv6Address: Boolean = false,
    val persistentKeepalive: Int? = null
)

data class ResourceCheck(val url: String = "", val name: String = "")
data class ResourceResult(val check: ResourceCheck = ResourceCheck(), val ok: Boolean = true, val detail: String = "")
enum class AddrFamily { V4, V6 }
