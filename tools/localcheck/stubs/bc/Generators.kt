package org.bouncycastle.crypto.generators

object OpenBSDBCrypt {
    fun generate(version: String, password: ByteArray, salt: ByteArray, cost: Int): String = "stub"
    fun checkPassword(hash: String, password: ByteArray): Boolean = false
}
