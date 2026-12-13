package dev.warpscout.core.proxy

import java.io.DataInputStream
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket

/** Authenticated SOCKS5 connection to a loopback-only Xray inbound. */
object LocalSocks {
    fun connect(port: Int, user: String, password: String, address: ByteArray, targetPort: Int, timeoutMs: Int): Socket {
        require(port in 1..65535 && targetPort in 1..65535)
        require(address.size == 4 || address.size == 16)
        val username = user.toByteArray(Charsets.UTF_8)
        val pass = password.toByteArray(Charsets.UTF_8)
        require(username.size in 1..255 && pass.size in 1..255)
        val socket = Socket()
        try {
            socket.connect(InetSocketAddress("127.0.0.1", port), timeoutMs)
            socket.soTimeout = timeoutMs
            val input = DataInputStream(socket.getInputStream())
            val out = socket.getOutputStream()
            out.write(byteArrayOf(5, 1, 2)); out.flush()
            if (input.readUnsignedByte() != 5 || input.readUnsignedByte() != 2) throw IOException("SOCKS authentication unavailable")
            out.write(1); out.write(username.size); out.write(username)
            out.write(pass.size); out.write(pass); out.flush()
            if (input.readUnsignedByte() != 1 || input.readUnsignedByte() != 0) throw IOException("SOCKS authentication failed")
            out.write(byteArrayOf(5, 1, 0, (if (address.size == 4) 1 else 4).toByte()))
            out.write(address); out.write(targetPort ushr 8); out.write(targetPort and 255); out.flush()
            if (input.readUnsignedByte() != 5 || input.readUnsignedByte() != 0) throw IOException("SOCKS connection failed")
            if (input.readUnsignedByte() != 0) throw IOException("Invalid SOCKS reply")
            val len = when (input.readUnsignedByte()) {
                1 -> 4
                4 -> 16
                3 -> input.readUnsignedByte()
                else -> throw IOException("Invalid SOCKS address")
            }
            input.readFully(ByteArray(len + 2))
            socket.soTimeout = 0
            return socket
        } catch (t: Throwable) {
            runCatching { socket.close() }
            throw t
        }
    }
}
