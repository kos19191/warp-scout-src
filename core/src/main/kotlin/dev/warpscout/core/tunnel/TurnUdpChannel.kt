package dev.warpscout.core.tunnel

import dev.warpscout.core.model.Endpoint
import dev.warpscout.core.net.turn.Stun
import dev.warpscout.core.net.turn.TurnClient
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * [UdpChannel] поверх TURN-релея: тот же интерфейс, что у [SocketUdpChannel], поэтому
 * [DataPlane] про подмену транспорта ничего не знает.
 *
 * Зачем: в режиме «белых списков» UDP до Cloudflare не доходит вообще, а TCP 443 к разрешённому
 * российскому адресу — доходит. TURN-релей такого сервиса стоит на «белом» IP, принимает у нас
 * ChannelData по TCP и сам отправляет UDP пиру, то есть WARP-эндпоинту:
 *
 *     телефон —TCP:443→ TURN (белый IP) —UDP:2408→ WARP → интернет
 *
 * Что важно в реализации: релей забывает разрешения (permission) и привязки каналов, поэтому их
 * нужно периодически обновлять — иначе туннель «есть», а трафика нет. Обновлением занимается
 * поток чтения, других читателей у сокета нет.
 */
class TurnUdpChannel(
    private val client: TurnClient,
    private val peer: Endpoint,
    private val channel: Int = Stun.CHANNEL_MIN,
    private val refreshEveryMs: Long = 240_000,
    private val log: (String) -> Unit = {}
) : UdpChannel {

    private val queue = LinkedBlockingQueue<ByteArray>()
    private val closed = AtomicBoolean(false)
    private val reader: Thread

    @Volatile
    private var lastRefresh = System.currentTimeMillis()

    /** Маркер «канал закрыт»: пустой массив, кладётся в очередь, чтобы разбудить [receive]. */
    private val poison = ByteArray(0)

    init {
        client.createPermission(peer.host)
        client.channelBind(peer.host, peer.port, channel)
        reader = Thread({ readLoop() }, "warpscout-turn-${peer.port}").apply {
            isDaemon = true
            start()
        }
    }

    private fun readLoop() {
        while (!closed.get()) {
            val packet = try {
                client.receive(1000)
            } catch (e: Exception) {
                if (!closed.get()) log("TURN: чтение прервалось (${e.javaClass.simpleName}: ${e.message})")
                // дальше сокета уже нет: помечаем канал закрытым, чтобы send() падал явно,
                // а не «успешно» отправлял пакеты в никуда
                closed.set(true)
                runCatching { client.close() }
                break
            }
            if (packet != null && packet.isNotEmpty()) queue.offer(packet)
            val now = System.currentTimeMillis()
            if (now - lastRefresh >= refreshEveryMs && !closed.get()) {
                lastRefresh = now
                // Permission живёт ~5 минут, аллокация — 10; обновляем оба, иначе релей забудет пира
                runCatching {
                    client.refresh(600)
                    client.createPermission(peer.host)
                    client.channelBind(peer.host, peer.port, channel)
                }.onFailure { log("TURN: не удалось обновить разрешения (${it.message})") }
            }
        }
        queue.offer(poison)
    }

    override fun send(packet: ByteArray) {
        if (closed.get()) throw IllegalStateException("TURN-канал закрыт")
        client.send(packet)
    }

    /**
     * Как и [SocketUdpChannel], возвращает null по таймауту. Ждать здесь обязательно: без
     * блокирующего poll закрытый канал вернул бы null мгновенно, и цикл чтения в [DataPlane]
     * закрутился бы вхолостую на 100 % ядра.
     */
    override fun receive(): ByteArray? {
        val p = queue.poll(500, TimeUnit.MILLISECONDS) ?: return null
        if (p === poison || p.isEmpty()) return null
        return p
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        runCatching { client.close() }
        queue.offer(poison)
        runCatching { reader.join(500) }
    }
}
