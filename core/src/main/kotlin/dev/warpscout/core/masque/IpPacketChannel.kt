package dev.warpscout.core.masque

/** Транспорт, который передаёт готовые IP-пакеты (MASQUE CONNECT-IP). */
interface IpPacketChannel : AutoCloseable {
    fun sendPacket(packet: ByteArray)
    override fun close()
}
