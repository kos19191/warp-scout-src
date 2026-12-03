package org.bouncycastle.crypto.engines

class ChaCha7539Engine {
    fun init(forEncryption: Boolean, params: Any) {}
    fun processBytes(input: ByteArray, inOff: Int, len: Int, out: ByteArray, outOff: Int): Int = len
    fun doFinal(out: ByteArray, outOff: Int): Int = 0
}
