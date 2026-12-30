package org.bouncycastle.crypto.macs

import org.bouncycastle.crypto.params.KeyParameter

class Poly1305 {
    fun init(params: KeyParameter) {}
    fun update(b: ByteArray, off: Int, len: Int) {}
    fun doFinal(out: ByteArray, outOff: Int): Int = 16
}
