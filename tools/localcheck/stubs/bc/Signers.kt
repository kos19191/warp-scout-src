package org.bouncycastle.crypto.signers

import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters

class Ed25519Signer {
    fun init(forSigning: Boolean, params: Any) {}
    fun update(b: ByteArray, off: Int, len: Int) {}
    fun update(b: ByteArray) {}
    fun verifySignature(sig: ByteArray): Boolean = true
    fun generateSignature(): ByteArray = ByteArray(64)
}
