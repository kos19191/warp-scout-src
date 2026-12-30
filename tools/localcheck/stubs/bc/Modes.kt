package org.bouncycastle.crypto.modes

import org.bouncycastle.crypto.params.AEADParameters

class ChaCha20Poly1305 {
    fun init(forEncryption: Boolean, params: AEADParameters) {}
    fun processBytes(input: ByteArray, inOff: Int, len: Int, out: ByteArray, outOff: Int): Int = len
    fun doFinal(out: ByteArray, outOff: Int): Int = 0
    fun getOutputSize(len: Int): Int = len + 16
}
