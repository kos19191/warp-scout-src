import dev.warpscout.core.crypto.Crypto

fun main() {
    var pass = 0; var fail = 0
    fun check(name: String, cond: Boolean, extra: String = "") {
        if (cond) pass++ else { fail++; println("  FAIL $name $extra") }
    }
    val key = ByteArray(32) { (0x80 + it).toByte() }
    val nonce = byteArrayOf(0x07,0,0,0, 0x40,0x41,0x42,0x43,0x44,0x45,0x46,0x47)
    val aad = byteArrayOf(0x50,0x51,0x52,0x53,0xc0.toByte(),0xc1.toByte(),0xc2.toByte(),0xc3.toByte(),
                          0xc4.toByte(),0xc5.toByte(),0xc6.toByte(),0xc7.toByte())
    val plain = ("Ladies and Gentlemen of the class of '99: If I could offer you only one tip " +
        "for the future, sunscreen would be it.").toByteArray(Charsets.UTF_8)
    val expected = "1ae10b594f09e26a7e902ecbd0600691"

    // 1. Старое API (через JCA на десктопе)
    val sealed = Crypto.chacha20Poly1305Seal(key, nonce, plain, aad)
    val tag = sealed.copyOfRange(sealed.size - 16, sealed.size).joinToString("") { "%02x".format(it) }
    check("Seal: эталонный тег RFC 8439", tag == expected, "получен $tag")
    val opened = Crypto.chacha20Poly1305Open(key, nonce, sealed, aad)
    check("Open: исходный текст", opened?.contentEquals(plain) == true)

    // 2. Новый путь «в буфер» — должен давать те же байты
    val out = ByteArray(plain.size + 16)
    val n = Crypto.chacha20Poly1305SealInto(key, nonce, plain, 0, plain.size, aad, out, 0)
    check("SealInto: длина", n == sealed.size, "n=$n ожидалось ${sealed.size}")
    check("SealInto: те же байты, что Seal", out.contentEquals(sealed))
    check("SealInto: тег верный", out.copyOfRange(n-16, n).joinToString("") { "%02x".format(it) } == expected)

    // 3. Смещение во входном буфере (пакет без копии)
    val padded = ByteArray(10 + plain.size).also { System.arraycopy(plain, 0, it, 10, plain.size) }
    val out2 = ByteArray(plain.size + 16)
    val n2 = Crypto.chacha20Poly1305SealInto(key, nonce, padded, 10, plain.size, aad, out2, 0)
    check("SealInto со смещением входа", n2 == sealed.size && out2.contentEquals(sealed))

    // 4. Расшифровка в переиспользуемый буфер
    // Буфер ровно на размер данных (тег на выход не идёт) — раньше здесь скрывался баг.
    val plainOut = ByteArray(plain.size)
    val n3 = Crypto.chacha20Poly1305OpenInto(key, nonce, sealed, 0, sealed.size, aad, plainOut, 0)
    check("OpenInto: длина", n3 == plain.size, "n=$n3")
    check("OpenInto: исходный текст", plainOut.copyOf(n3).contentEquals(plain))

    // 5. Битый тег — пакет отбрасывается
    val broken = sealed.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 0xFF).toByte() }
    val scratch = ByteArray(plain.size)
    check("OpenInto битый тег → -1", Crypto.chacha20Poly1305OpenInto(key, nonce, broken, 0, broken.size, aad, scratch, 0) == -1)
    check("Open битый тег → null", Crypto.chacha20Poly1305Open(key, nonce, broken, aad) == null)

    // 6. Короткий шифротекст не должен ронять процесс
    check("OpenInto слишком короткий → -1", Crypto.chacha20Poly1305OpenInto(key, nonce, ByteArray(8), 0, 8, aad, scratch, 0) == -1)

    // 7. Буфер меньше нужного — внятная ошибка, а не порча памяти
    val tooSmall = ByteArray(4)
    val threw = runCatching { Crypto.chacha20Poly1305SealInto(key, nonce, plain, 0, plain.size, aad, tooSmall, 0) }.isFailure
    check("маленький буфер → отказ", threw)

    println("\nИТОГ: pass=$pass fail=$fail")
    if (fail > 0) throw AssertionError("$fail проверок провалились")
}
