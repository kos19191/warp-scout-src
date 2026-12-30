package dev.warpscout.desktop.tunnel

import dev.warpscout.core.tunnel.ExitRouter
import dev.warpscout.core.tunnel.IpPacket
import dev.warpscout.core.tunnel.PacketQueueIn
import java.io.InputStream
import java.util.concurrent.atomic.AtomicReference

/** Общий интерфейс активных диспетчеров Wintun (обычный и пресетный с форвардером RU). */
interface ActiveTunDispatcher : Runnable {
    fun stop()
    val sentPrimary: Long
    val sentSecondary: Long
    val sentDirect: Long
}

/**
 * Диспетчер пакетов Wintun с горячей заменой таблицы [ExitRouter] через [AtomicReference],
 * чтобы новые IP из системного DNS добавлялись во Второй выход на лету без переподключения туннеля.
 */
class DynamicTunDispatcher(
    private val tun: InputStream,
    private val routerRef: AtomicReference<ExitRouter>,
    private val lanes: List<PacketQueueIn>,
    private val log: (String) -> Unit = {}
) : ActiveTunDispatcher {

    @Volatile
    private var stopped = false

    @Volatile
    override var sentPrimary: Long = 0L
        private set

    @Volatile
    override var sentSecondary: Long = 0L
        private set

    override val sentDirect: Long get() = 0L

    @Volatile
    var dropped: Long = 0L
        private set

    override fun stop() {
        stopped = true
        lanes.forEach { runCatching { it.close() } }
    }

    override fun run() {
        val buf = ByteArray(65535)
        while (!stopped) {
            val n = try {
                tun.read(buf)
            } catch (_: Exception) {
                -1
            }
            if (n <= 0) break
            val packet = buf.copyOf(n)
            val dst = IpPacket.dst(packet)
            if (dst == null) {
                dropped++
                continue
            }
            val wanted = routerRef.get().route(dst)
            // 1.10.81: выходов может быть больше двух — раскладываем по номеру, а упавший/закрытый
            // выход отдаёт трафик основному (сайт работает, регион будет не тот — это лучше обрыва).
            val lane = if (wanted in lanes.indices && !lanes[wanted].isClosed()) wanted else 0
            if (lane in lanes.indices) {
                lanes[lane].offer(packet)
                if (lane == 0) sentPrimary++ else sentSecondary++
            } else {
                dropped++
            }
        }
        lanes.forEach { runCatching { it.close() } }
        log("диспетчер tun остановлен (WARP: $sentPrimary, 2-й выход: $sentSecondary)")
    }
}

/**
 * Диспетчер пресета «Обход РФ» (вариант C): RU/LAN — в [directHandler] (форвардер напрямую
 * через физическую карту), остальное — по [routerRef] в WARP (lane 0) или второй выход (lane 1).
 * Приоритет: прямой RU выигрывает у второго выхода (российский адрес не должен уходить в NL).
 */
class PresetTunDispatcher(
    private val tun: InputStream,
    private val routerRef: AtomicReference<ExitRouter>,
    private val lanes: List<PacketQueueIn>,
    private val directHandler: (ByteArray) -> Boolean,
    private val isDirectDst: (ByteArray) -> Boolean,
    private val log: (String) -> Unit = {}
) : ActiveTunDispatcher {

    @Volatile
    private var stopped = false

    @Volatile
    override var sentPrimary: Long = 0L
        private set

    @Volatile
    override var sentSecondary: Long = 0L
        private set

    @Volatile
    override var sentDirect: Long = 0L
        private set

    @Volatile
    var dropped: Long = 0L
        private set

    override fun stop() {
        stopped = true
        lanes.forEach { runCatching { it.close() } }
    }

    override fun run() {
        val buf = ByteArray(65535)
        while (!stopped) {
            val n = try {
                tun.read(buf)
            } catch (_: Exception) {
                -1
            }
            if (n <= 0) break
            val packet = buf.copyOf(n)
            val dst = IpPacket.dst(packet)
            if (dst == null) {
                dropped++
                continue
            }
            // IPv6 в v1 не форвардится (адаптер без IPv6) — такие пакеты, если вдруг пришли, в WARP.
            if (dst.size == 4 && isDirectDst(dst)) {
                val taken = runCatching { directHandler(packet) }.getOrDefault(false)
                if (taken) {
                    sentDirect++
                    continue
                }
                // ICMP/прочее форвардер не обслуживает — отдаём в WARP, чтобы не терять пакеты.
            }
            val wanted = routerRef.get().route(dst)
            // 1.10.81: выходов может быть больше двух — раскладываем по номеру, а упавший/закрытый
            // выход отдаёт трафик основному (сайт работает, регион будет не тот — это лучше обрыва).
            val lane = if (wanted in lanes.indices && !lanes[wanted].isClosed()) wanted else 0
            if (lane in lanes.indices) {
                lanes[lane].offer(packet)
                if (lane == 0) sentPrimary++ else sentSecondary++
            } else {
                dropped++
            }
        }
        lanes.forEach { runCatching { it.close() } }
        log("диспетчер tun остановлен (прямо: $sentDirect, WARP: $sentPrimary, 2-й выход: $sentSecondary)")
    }
}
