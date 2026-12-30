import dev.warpscout.core.masque.MasqueEnrollment
import dev.warpscout.core.masque.MasqueDataPlane
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.util.Base64

fun main() {
    var pass = 0; var fail = 0
    fun check(name: String, cond: Boolean, extra: String = "") {
        if (cond) { pass++; println("  OK   $name") } else { fail++; println("  FAIL $name $extra") }
    }

    val gen = KeyPairGenerator.getInstance("EC")
    gen.initialize(ECGenParameterSpec("secp256r1"))
    val kp = gen.generateKeyPair()
    val b64 = Base64.getEncoder()

    val profile = MasqueEnrollment.Profile(
        privateKeyPkcs8B64 = b64.encodeToString(kp.private.encoded),
        peerPublicSpkiB64 = b64.encodeToString(kp.public.encoded),
        clientIpv4 = "172.16.0.2",
        clientIpv6 = "2606:4700:110:8a1b::2",
        endpointHost = "consumer-masque.cloudflareclient.com"
    )
    val json = profile.toJson()
    println("== профиль MASQUE ==")
    check("toJson содержит privKey", json.contains("\"privKey\""))
    check("toJson содержит client_ipv4", json.contains("\"client_ipv4\""))

    val parsed = MasqueEnrollment.Profile.parse(json)
    check("parse возвращает профиль", parsed != null)
    check("адрес IPv4 прочитан", parsed?.clientIpv4 == "172.16.0.2", parsed?.clientIpv4 ?: "null")
    check("IPv6 сохранён", parsed?.clientIpv6 == "2606:4700:110:8a1b::2")
    check("endpoint прочитан", parsed?.endpointHost == "consumer-masque.cloudflareclient.com")
    check("ключ совпадает после round-trip", parsed?.privateKeyPkcs8B64 == profile.privateKeyPkcs8B64)

    println("== валидация ==")
    check("пустой профиль — ошибка", MasqueDataPlane.validate("") != null)
    check("мусор — ошибка", MasqueDataPlane.validate("not json") != null)
    check("обрезанный профиль — ошибка", MasqueDataPlane.validate("""{"privKey":"x"}""") != null)
    check("полный профиль — без ошибки", MasqueDataPlane.validate(json) == null, MasqueDataPlane.validate(json) ?: "")

    println("== повреждённый ключ ==")
    // Подменяем ВСЁ тело base64 другим корректным по длине, но не ключевым значением.
    val badPriv = java.util.Base64.getEncoder().encodeToString(ByteArray(124) { 7 })
    val brokenProfile = profile.copy(privateKeyPkcs8B64 = badPriv)
    check("битый приватный ключ отвергается", MasqueDataPlane.validate(brokenProfile.toJson()) != null)
    val badPeer = profile.copy(peerPublicSpkiB64 = java.util.Base64.getEncoder().encodeToString(ByteArray(91) { 3 }))
    check("битый публичный ключ отвергается", MasqueDataPlane.validate(badPeer.toJson()) != null)
    val badIp = profile.copy(clientIpv4 = "999.1.1.1")
    check("некорректный IPv4 отвергается", MasqueDataPlane.validate(badIp.toJson()) != null)

    println("== канал без соединения ==")
    val ch = dev.warpscout.core.masque.MasqueChannel(parsed!!, "127.0.0.1")
    val ipv4 = ByteArray(20).also { it[0] = 0x45; it[3] = 20; it[8] = 64; it[9] = 6 }
    val e1 = runCatching { ch.sendPacket(ipv4) }.exceptionOrNull()
    check("неоткрытый канал даёт IOException", e1 is java.io.IOException, e1?.javaClass?.name ?: "нет ошибки")
    check("receive без канала = null", ch.receive() == null)
    ch.close()
    check("close повторно безопасен", runCatching { ch.close() }.isSuccess)

    println("\nИТОГ: pass=$pass fail=$fail")
    if (fail > 0) throw AssertionError("$fail проверок провалились")
}
