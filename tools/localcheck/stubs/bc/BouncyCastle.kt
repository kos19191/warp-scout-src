// Стабы BouncyCastle для локальной проверки типов (в сборке используется настоящая библиотека).
package org.bouncycastle.crypto.params

class KeyParameter(val key: ByteArray)
class AEADParameters(val key: KeyParameter, macSize: Int, nonce: ByteArray, aad: ByteArray)
class ParametersWithIV(val params: Any, val iv: ByteArray)
class X25519PrivateKeyParameters {
    constructor(bytes: ByteArray, off: Int = 0)
    constructor(random: java.security.SecureRandom)
    @get:JvmName("encodedBytes")
    val encoded: ByteArray get() = ByteArray(32)

    fun generatePublicKey(): X25519PublicKeyParameters = X25519PublicKeyParameters(ByteArray(32))
    fun getEncoded(): ByteArray = ByteArray(32)
    fun generateSecret(pub: X25519PublicKeyParameters, out: ByteArray, off: Int): Int = 32
}
class X25519PublicKeyParameters(bytes: ByteArray, off: Int = 0) {
    @get:JvmName("encodedBytes")
    val encoded: ByteArray get() = ByteArray(32)
}

class Ed25519PublicKeyParameters(bytes: ByteArray, off: Int = 0) {
    val encoded: ByteArray = bytes.copyOfRange(off, minOf(bytes.size, off + 32))
}
class Ed25519PrivateKeyParameters(bytes: ByteArray, off: Int = 0) {
    fun generatePublicKey(): Ed25519PublicKeyParameters = Ed25519PublicKeyParameters(ByteArray(32))
    @get:JvmName("encodedBytes")
    val encoded: ByteArray get() = ByteArray(32)
}
