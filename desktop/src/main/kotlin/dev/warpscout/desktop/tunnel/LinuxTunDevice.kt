package dev.warpscout.desktop.tunnel

import com.sun.jna.Library
import com.sun.jna.Memory
import com.sun.jna.Native
import com.sun.jna.NativeLong
import com.sun.jna.Pointer
import com.sun.jna.Structure
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Нативное TUN-устройство Linux поверх системного `/dev/net/tun` (встроено в ядро Linux,
 * никаких сторонних драйверов не требуется).
 *
 * Реализует тот же интерфейс [TunDevice], что и Windows [WintunDevice], поэтому весь
 * [NativeWintunTunnelManager], [DataPlane] (AmneziaWG/WARP), Double-Hop и [DynamicTunDispatcher]
 * работают на Linux 1-в-1 без изменений.
 */
class LinuxTunDevice private constructor(
    override val adapterName: String,
    private val fd: Int,
    private val libc: LinuxCLib
) : TunDevice {

    private val closed = AtomicBoolean(false)

    override val adapterLuid: Long? = null

    override val input: InputStream = object : InputStream() {
        private val oneByte = ByteArray(1)

        override fun read(): Int {
            val n = read(oneByte, 0, 1)
            return if (n <= 0) -1 else (oneByte[0].toInt() and 0xFF)
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (closed.get()) return -1
            if (len <= 0) return 0
            val pfd = PollFd().apply {
                fd = this@LinuxTunDevice.fd
                events = POLLIN.toShort()
                revents = 0
            }
            val mem = Memory(len.toLong())
            while (!closed.get()) {
                pfd.revents = 0
                val ready = libc.poll(pfd, NativeLong(1L), 250)
                if (closed.get()) return -1
                if (ready == 0) continue
                if (ready < 0) {
                    val err = Native.getLastError()
                    if (err == EINTR) continue
                    return -1
                }
                if ((pfd.revents.toInt() and (POLLERR or POLLHUP or POLLNVAL)) != 0) {
                    return -1
                }
                if ((pfd.revents.toInt() and POLLIN) != 0) {
                    val n = libc.read(fd, mem, NativeLong(len.toLong())).toLong()
                    if (n < 0) {
                        val err = Native.getLastError()
                        if (err == EINTR || err == EAGAIN) continue
                        return -1
                    }
                    if (n == 0L) return -1
                    val count = n.toInt().coerceAtMost(len)
                    mem.read(0, b, off, count)
                    return count
                }
            }
            return -1
        }
    }

    override val output: OutputStream = object : OutputStream() {
        override fun write(b: Int) {
            write(byteArrayOf(b.toByte()), 0, 1)
        }

        override fun write(b: ByteArray, off: Int, len: Int) {
            if (closed.get()) throw IOException("Linux TUN $adapterName закрыт")
            if (len <= 0) return
            val mem = Memory(len.toLong())
            mem.write(0, b, off, len)
            val written = libc.write(fd, mem, NativeLong(len.toLong())).toLong()
            if (written < 0) {
                val err = Native.getLastError()
                if (closed.get()) throw IOException("Linux TUN $adapterName закрыт")
                throw IOException("Ошибка записи в TUN $adapterName (errno=$err)")
            }
        }
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        runCatching { libc.close(fd) }
    }

    @Structure.FieldOrder("fd", "events", "revents")
    class PollFd : Structure() {
        @JvmField var fd: Int = 0
        @JvmField var events: Short = 0
        @JvmField var revents: Short = 0
    }

    interface LinuxCLib : Library {
        fun open(path: String, flags: Int): Int
        fun ioctl(fd: Int, request: NativeLong, arg: Pointer): Int
        fun read(fd: Int, buf: Pointer, count: NativeLong): NativeLong
        fun write(fd: Int, buf: Pointer, count: NativeLong): NativeLong
        fun poll(fds: PollFd, nfds: NativeLong, timeoutMs: Int): Int
        fun close(fd: Int): Int
    }

    companion object {
        private const val DEV_NET_TUN = "/dev/net/tun"
        private const val O_RDWR = 2
        private const val O_CLOEXEC = 0x80000 // 02000000 octal on Linux x86_64/arm64
        private const val IFF_TUN = 0x0001
        private const val IFF_NO_PI = 0x1000
        private const val TUNSETIFF = 0x400454caL // _IOW('T', 202, int)
        private const val IFNAMSIZ = 16
        private const val IFREQ_SIZE = 40
        private const val POLLIN = 0x0001
        private const val POLLERR = 0x0008
        private const val POLLHUP = 0x0010
        private const val POLLNVAL = 0x0020
        private const val EINTR = 4
        private const val EAGAIN = 11

        @Volatile
        private var cachedLibc: LinuxCLib? = null

        private fun libc(): LinuxCLib {
            cachedLibc?.let { return it }
            return synchronized(this) {
                cachedLibc ?: Native.load("c", LinuxCLib::class.java).also { cachedLibc = it }
            }
        }

        /** Проверяет наличие системного устройства `/dev/net/tun` в ядре Linux. */
        fun isAvailable(): Boolean = File(DEV_NET_TUN).exists()

        /** Приводит имя адаптера к компактному Linux-имени (до 15 символов ASCII). */
        fun normalizeInterfaceName(name: String): String {
            val lower = name.lowercase()
            return when {
                "probe" in lower -> "wilyp0"
                "wily" in lower || "warp" in lower -> "wily0"
                else -> lower.filter { it in 'a'..'z' || it in '0'..'9' }.take(IFNAMSIZ - 1).ifBlank { "wily0" }
            }
        }

        fun open(requestedName: String = "wily0"): LinuxTunDevice {
            if (!isAvailable()) {
                throw IllegalStateException("Устройство $DEV_NET_TUN недоступно (проверьте модуль ядра tun: sudo modprobe tun)")
            }
            val ifName = normalizeInterfaceName(requestedName)
            val c = libc()
            val fd = c.open(DEV_NET_TUN, O_RDWR or O_CLOEXEC)
            if (fd < 0) {
                val err = Native.getLastError()
                throw IllegalStateException("Не удалось открыть $DEV_NET_TUN (errno=$err) — нужны права root или CAP_NET_ADMIN")
            }
            val ifr = Memory(IFREQ_SIZE.toLong())
            ifr.clear()
            val nameBytes = ifName.toByteArray(Charsets.US_ASCII)
            ifr.write(0, nameBytes, 0, minOf(nameBytes.size, IFNAMSIZ - 1))
            ifr.setShort(16L, (IFF_TUN or IFF_NO_PI).toShort())

            val rc = c.ioctl(fd, NativeLong(TUNSETIFF), ifr)
            if (rc < 0) {
                val err = Native.getLastError()
                runCatching { c.close(fd) }
                throw IllegalStateException("ioctl(TUNSETIFF, $ifName) завершился ошибкой (errno=$err) — нужны права root или CAP_NET_ADMIN")
            }

            // Ядро могло вернуть фактическое имя интерфейса в первых 16 байтах ifr.
            val actualBytes = ifr.getByteArray(0, IFNAMSIZ)
            val nulIdx = actualBytes.indexOf(0.toByte()).let { if (it < 0) IFNAMSIZ else it }
            val actualName = String(actualBytes, 0, nulIdx, Charsets.US_ASCII).ifBlank { ifName }

            return LinuxTunDevice(actualName, fd, c)
        }
    }
}
