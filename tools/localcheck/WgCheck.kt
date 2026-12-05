import dev.warpscout.core.wg.Wg
import dev.warpscout.core.crypto.Crypto

fun main() {
    var pass = 0; var fail = 0
    fun check(n: String, c: Boolean, e: String = "") { if (c) pass++ else { fail++; println("  FAIL $n $e") } }

    // Собираем «сессию» вручную: ключи и счётчики
    val sendKey = ByteArray(32) { it.toByte() }
    val recvKey = sendKey  // симметрично для теста
    val session = Wg.Session(receiveKey = recvKey, sendKey = sendKey, sendCounter = 0)
    val payload = ByteArray(100) { (it * 3).toByte() }

    val (pkt, next) = Wg.buildTransport(2, session, payload)
    println("пакет: ${pkt.size} байт, счётчик → ${next.sendCounter}")
    check("длина пакета = 16+data+16", pkt.size == 16 + payload.size + 16, "получено ${pkt.size}")
    check("счётчик увеличен", next.sendCounter == 1L)

    // Обратная расшифровка через openTransport
    val opened = Wg.openTransport(pkt, 2, Wg.Session(receiveKey = recvKey, sendKey = sendKey))
    check("openTransport вернул данные", opened != null)
    check("данные совпадают", opened?.first?.contentEquals(payload) == true)

    // Новый путь encryptTransportInto должен давать байт-в-байт тот же пакет
    val out = ByteArray(16 + payload.size + 16)
    val n = Wg.encryptTransportInto(2, sendKey, 0L, payload, payload.size, out)
    check("encryptTransportInto длина", n == pkt.size, "n=$n")
    check("encryptTransportInto байт-в-байт", out.copyOf(n).contentEquals(pkt))

    // decryptTransportInto
    val back = ByteArray(payload.size + 16)
    val dn = Wg.decryptTransportInto(pkt, pkt.size, recvKey, 0L, back)
    check("decryptTransportInto длина", dn == payload.size, "dn=$dn")
    check("decryptTransportInto данные", back.copyOf(maxOf(dn, 0)).contentEquals(payload))

    // Битый пакет
    val broken = pkt.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 0xFF).toByte() }
    check("битый тег → -1", Wg.decryptTransportInto(broken, broken.size, recvKey, 0L, back) == -1)
    check("слишком короткий → -1", Wg.decryptTransportInto(ByteArray(8), 8, recvKey, 0L, back) == -1)

    // Разные счётчики дают разные nonce → разные пакеты
    val out2 = ByteArray(16 + payload.size + 16)
    Wg.encryptTransportInto(2, sendKey, 1L, payload, payload.size, out2)
    check("счётчик меняет шифротекст", !out2.copyOf(n).contentEquals(pkt))

    println("\nИТОГ: pass=$pass fail=$fail")
    if (fail > 0) throw AssertionError("$fail провалились")
}
