package dev.warpscout.core.tunnel

import java.io.InputStream
import java.io.OutputStream

/**
 * Второй выход: «эти IP — через другой сервер, остальное — через основной».
 *
 * Зачем: WARP anycast, страну выхода выбрать нельзя. Единственный честный способ получить
 * «ChatGPT через Германию, а всё остальное через WARP» — держать **два туннеля одновременно**
 * (в одном tun-интерфейсе) и раскладывать пакеты по адресу назначения. Таблица ниже и есть
 * это правило: подсети (полученные из доменов через DoH) → номер выхода.
 *
 * 0 — основной выход (WARP), 1 — второй.
 */
class ExitRouter private constructor(
    private val v4ByLen: Map<Int, Set<Int>>,
    private val v6Exact: Set<String>,
    /** Исходные CIDR'ы — нужны сервису, чтобы добавить маршруты в tun (в split-режиме). */
    val cidrs: List<String>
) {

    // Плоский массив на 33 длины префикса + список только реально присутствующих длин (убирает
    // 32 поиска в HashMap с boxing'ом Int на каждом исходящем пакете).
    private val v4Table: Array<Set<Int>?> = Array(33) { len -> v4ByLen[len] }
    private val v4Lens: IntArray = (32 downTo 1).filter { v4ByLen[it]?.isNotEmpty() == true }.toIntArray()
    private val hasV4Default: Boolean = v4ByLen[0]?.isNotEmpty() == true
    private val hasV6: Boolean = v6Exact.isNotEmpty()

    val size: Int get() = v4ByLen.values.sumOf { it.size } + v6Exact.size
    val isEmpty: Boolean get() = size == 0

    /** Быстрая маршрутизация прямо по сырому IP-пакету без аллокаций. -1 — не валидный IP. */
    fun routePacket(p: ByteArray, len: Int): Int {
        if (len < 1 || len > p.size) return -1
        return when ((p[0].toInt() ushr 4) and 0x0F) {
            4 -> {
                if (len < 20) return -1
                if (v4Lens.isEmpty()) return if (hasV4Default) 1 else 0
                val ip = u32(p, 16)
                for (prefix in v4Lens) {
                    val set = v4Table[prefix] ?: continue
                    if (set.contains(ip ushr (32 - prefix))) return 1
                }
                if (hasV4Default) 1 else 0
            }

            6 -> {
                if (len < 40) return -1
                if (!hasV6) return 0
                if (v6Exact.contains(hex16(p, 24))) 1 else 0
            }

            else -> -1
        }
    }

    /** Куда отправить пакет с таким адресом назначения (сырые байты: 4 или 16). */
    fun route(dst: ByteArray): Int {
        if (dst.size == 4) {
            if (v4Lens.isEmpty()) return if (hasV4Default) 1 else 0
            val ip = u32(dst, 0)
            for (prefix in v4Lens) {
                val set = v4Table[prefix] ?: continue
                if (set.contains(ip ushr (32 - prefix))) return 1
            }
            // /0 отдельно: сдвиг на 32 в Java не сдвигает, поэтому проверяем самим фактом наличия.
            if (hasV4Default) return 1
            return 0
        }
        if (dst.size == 16) {
            return if (hasV6 && v6Exact.contains(hex16(dst, 0))) 1 else 0
        }
        return 0
    }

    companion object {

        val EMPTY: ExitRouter = ExitRouter(emptyMap(), emptySet(), emptyList())
        private val HEX = "0123456789abcdef".toCharArray()

        /** Разбор строки «1.2.3.0/24, 5.6.7.8/32» или списка строк. */
        fun parse(text: String): List<String> = text
            .split(',', '\n', '\r', ';', ' ', '\t')
            .map { it.trim() }
            .filter { it.isNotEmpty() }

        fun of(cidrs: List<String>): ExitRouter {
            val v4 = HashMap<Int, MutableSet<Int>>()
            val v6 = HashSet<String>()
            val kept = ArrayList<String>()
            cidrs.forEach { raw ->
                val item = raw.trim()
                if (item.isEmpty() || '/' !in item) return@forEach
                val host = item.substringBefore('/')
                val len = item.substringAfter('/').toIntOrNull() ?: return@forEach
                val bytes = ipBytes(host) ?: return@forEach
                when (bytes.size) {
                    4 -> {
                        if (len !in 0..32) return@forEach
                        val ip = u32(bytes, 0)
                        // Храним ровно старшие len бит — по ним и сравниваем при маршрутизации.
                        v4.getOrPut(len) { HashSet() }.add(if (len == 0) 0 else ip ushr (32 - len))
                        kept += item
                    }

                    16 -> {
                        // Для доменных адресов хватает точного совпадения: DoH отдаёт /128.
                        if (len != 128) return@forEach
                        v6.add(hex16(bytes, 0))
                        kept += item
                    }
                }
            }
            return ExitRouter(v4, v6, kept)
        }

        private fun u32(b: ByteArray, off: Int): Int =
            ((b[off].toInt() and 0xFF) shl 24) or
                ((b[off + 1].toInt() and 0xFF) shl 16) or
                ((b[off + 2].toInt() and 0xFF) shl 8) or
                (b[off + 3].toInt() and 0xFF)

        private fun hex16(b: ByteArray, off: Int): String {
            val out = CharArray(32)
            var j = 0
            for (i in 0 until 16) {
                val v = b[off + i].toInt() and 0xFF
                out[j++] = HEX[v ushr 4]
                out[j++] = HEX[v and 0x0F]
            }
            return String(out)
        }

        /** Строковый IP → байты (IPv4 или IPv6). null — если не разобралось. */
        fun ipBytes(text: String): ByteArray? = runCatching {
            val addr = java.net.InetAddress.getByName(text)
            addr.address
        }.getOrNull()
    }
}

/** Минимальный разбор IP-пакета из tun: нужен только адрес назначения. */
object IpPacket {

    /** 4 — IPv4, 6 — IPv6, 0 — не IP. */
    fun version(raw: ByteArray): Int = if (raw.isEmpty()) 0 else (raw[0].toInt() shr 4) and 0x0F

    fun dst(raw: ByteArray): ByteArray? = when (version(raw)) {
        4 -> if (raw.size < 20) null else raw.copyOfRange(16, 20)
        6 -> if (raw.size < 40) null else raw.copyOfRange(24, 40)
        else -> null
    }

    fun protocol(raw: ByteArray): Int = when (version(raw)) {
        4 -> if (raw.size > 9) raw[9].toInt() and 0xFF else -1
        6 -> if (raw.size > 6) raw[6].toInt() and 0xFF else -1
        else -> -1
    }
}

/**
 * Кольцевая очередь пакетов с предвыделенными слотами, которую [DataPlane] читает как обычный поток.
 * Нужна, чтобы два data plane (два выхода) могли жить на одном tun без аллокаций ByteArray и узлов
 * LinkedBlockingQueue на каждый пакет.
 */
class PacketQueueIn(private val name: String) : InputStream() {

    private val lock = Object()
    private val slots = Array(CAPACITY) { ByteArray(DEFAULT_SLOT) }
    private val lengths = IntArray(CAPACITY)
    private var head = 0
    private var tail = 0
    private var count = 0

    @Volatile
    private var closed = false

    fun offer(packet: ByteArray) = offer(packet, packet.size)

    /** Записать пакет [src] длиной [len] напрямую в предвыделенный слот кольца без аллокаций. */
    fun offer(src: ByteArray, len: Int) {
        if (closed || len <= 0 || len > src.size) return
        synchronized(lock) {
            if (closed || count >= CAPACITY) return
            var slot = slots[tail]
            if (slot.size < len) {
                slot = ByteArray(len)
                slots[tail] = slot
            }
            System.arraycopy(src, 0, slot, 0, len)
            lengths[tail] = len
            tail = (tail + 1) and MASK
            val wasEmpty = count == 0
            count++
            if (wasEmpty) lock.notifyAll()
        }
    }

    /** Очередь закрыта — выход больше не обслуживается (диспетчер тогда вернётся к основному). */
    fun isClosed(): Boolean = closed

    /**
     * Выход на паузе (с 1.10.50-beta1): его серверы не ответили, и сервис повторит позже. Диспетчер
     * отправляет пакеты в основной выход, как при закрытой очереди, а читатели очереди не выходят —
     * следующая попытка читает ту же очередь. Пакеты, что лежали в очереди, выбрасываются.
     */
    @Volatile
    var paused: Boolean = false
        set(value) {
            field = value
            if (value) {
                synchronized(lock) {
                    head = 0
                    tail = 0
                    count = 0
                }
            }
        }

    /** Пакеты можно отдавать этому выходу: очередь открыта и не на паузе. */
    fun usable(): Boolean = !closed && !paused

    override fun read(): Int {
        val buf = ByteArray(1)
        val n = read(buf, 0, 1)
        return if (n <= 0) -1 else buf[0].toInt() and 0xFF
    }

    override fun read(b: ByteArray, off: Int, len: Int): Int {
        synchronized(lock) {
            while (count == 0) {
                if (closed) return -1
                try {
                    lock.wait(250L)
                } catch (_: InterruptedException) {
                    return -1
                }
            }
            val n = minOf(len, lengths[head])
            System.arraycopy(slots[head], 0, b, off, n)
            head = (head + 1) and MASK
            count--
            return n
        }
    }

    override fun close() {
        closed = true
        synchronized(lock) { lock.notifyAll() }
    }

    /**
     * Отдельный читатель очереди (с 1.10.31): его закрытие не закрывает саму очередь. Второй выход
     * меняет сервер (автопоиск Proton Free) — data plane прежнего сервера при остановке закрывает
     * свой вход, и без этого очередь закрылась бы вместе с ним: диспетчер вернул бы сайты второго
     * выхода в WARP на время смены сервера.
     */
    fun view(): InputStream = object : InputStream() {
        @Volatile
        private var viewClosed = false

        override fun read(): Int {
            val buf = ByteArray(1)
            val n = read(buf, 0, 1)
            return if (n <= 0) -1 else buf[0].toInt() and 0xFF
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            synchronized(lock) {
                while (count == 0) {
                    if (viewClosed || closed) return -1
                    try {
                        lock.wait(250L)
                    } catch (_: InterruptedException) {
                        return -1
                    }
                }
                if (viewClosed) return -1
                val n = minOf(len, lengths[head])
                System.arraycopy(slots[head], 0, b, off, n)
                head = (head + 1) and MASK
                count--
                return n
            }
        }

        override fun close() {
            viewClosed = true
            synchronized(lock) { lock.notifyAll() }
        }
    }

    override fun toString(): String = "PacketQueueIn($name)"

    companion object {
        private const val CAPACITY = 512
        private const val MASK = CAPACITY - 1
        private const val DEFAULT_SLOT = 2048
    }
}

/**
 * Перехват пакетов из tun до раскладки по выходам (с 1.10.49-beta3: обход DPI в туннеле — см.
 * dev.warpscout.core.dpi.DpiRelay). Зовётся из потока диспетчера на каждый пакет — должен быть быстрым.
 */
fun interface PacketTap {
    /** true — пакет забран: в выходы его не отдавать. */
    fun take(packet: ByteArray, len: Int): Boolean

    /** Диспетчер остановлен: свои соединения закрыть. */
    fun close() {}
}

/** Один выход в tun для нескольких data plane: записи не должны перемешиваться. */
class SharedPacketOut(private val out: OutputStream) : OutputStream() {

    override fun write(b: Int) = write(byteArrayOf(b.toByte()), 0, 1)

    override fun write(b: ByteArray, off: Int, len: Int) {
        synchronized(this) { out.write(b, off, len) }
    }

    override fun close() {
        // Реальный дескриптор закрывает сервис, а не один из выходов.
    }
}

/**
 * Читает tun и раскладывает пакеты: адрес назначения → [ExitRouter] → очередь нужного выхода.
 * Пакеты, для которых выхода нет, отбрасываются (их не должно быть: маршруты в tun добавляются).
 */
class TunDispatcher(
    private val tun: InputStream,
    router: ExitRouter,
    private val lanes: List<PacketQueueIn>,
    /**
     * Ждать данных в tun (см. `DataPlane.tunReady`). Дескриптор tun неблокирующий: пустое чтение
     * возвращает 0, и раньше диспетчер принимал его за конец потока и останавливался сразу после
     * запуска — второй выход в раздельном режиме молча не работал.
     */
    private val tunReady: ((Long) -> Boolean)? = null,
    private val log: (String) -> Unit = {}
) : Runnable {

    @Volatile
    private var stopped = false

    /**
     * Таблица «адрес → выход». Меняется на лету (с 1.10.31): адреса сайтов второго выхода
     * обновляются раз в сутки, и ради новой таблицы рвать работающий туннель незачем.
     */
    @Volatile
    var router: ExitRouter = router

    /**
     * Выход по приложениям (с 1.10.39, см. [AppExitTable]): правило приложения перекрывает решение
     * по адресу. null — правил нет: ровно прежний путь, без вопросов системе.
     */
    @Volatile
    var appExits: AppExitTable? = null

    /** Если основной выбран Proton, не возвращать его пакеты в WARP при отказе второго туннеля. */
    @Volatile
    var secondFailClosed: Boolean = false

    /**
     * Обход DPI в туннеле (с 1.10.49-beta3, см. [PacketTap]): видит пакет первым и забирает соединения,
     * которые туннель ведёт сам — напрямую с приёмом. null — обхода нет: прежний путь.
     */
    @Volatile
    var tap: PacketTap? = null

    /** Выходов больше одного: есть второй выход (диспетчер бывает и с одним — ради обхода DPI). */
    val multiLane: Boolean get() = lanes.size > 1

    /**
     * Соединения замеров автовыбора выхода (с 1.10.43, см. AppAuto): «свой порт|адрес|порт» → выход.
     * Замер сравнивает сервис через WARP и через второй выход, и направлять его по адресу назначения
     * нельзя: тем же адресом в эти секунды пользуется само приложение (у Instagram сайт и приложение —
     * на одних адресах), и его живые соединения переехали бы на другой выход и оборвались. Поэтому
     * правило — ровно на соединение замера; пока замеров нет, пакеты здесь не разбираются вовсе.
     */
    private val pinned = java.util.concurrent.ConcurrentHashMap<String, Int>()
    private val pinnedV4Map = HashMap<Long, Int>()
    @Volatile
    private var pinnedV4Keys = LongArray(0)
    @Volatile
    private var pinnedV4Lanes = IntArray(0)

    @Volatile
    private var anyPinned = false

    /** Закрепить соединение замера ([localPort] → [remoteIp]:[remotePort], TCP по IPv4) за выходом [lane]. */
    @Synchronized
    fun pin(localPort: Int, remoteIp: String, remotePort: Int, lane: Int) {
        val cleanIp = remoteIp.trim()
        val ip4 = parseIpv4(cleanIp)
        if (ip4 != null) {
            pinnedV4Map[packV4Pin(localPort, ip4, remotePort)] = lane
            rebuildPinnedV4()
        } else {
            pinned[pinKey(localPort, cleanIp, remotePort)] = lane
        }
        anyPinned = pinnedV4Map.isNotEmpty() || pinned.isNotEmpty()
    }

    @Synchronized
    fun unpin(localPort: Int, remoteIp: String, remotePort: Int) {
        val cleanIp = remoteIp.trim()
        val ip4 = parseIpv4(cleanIp)
        if (ip4 != null) {
            pinnedV4Map.remove(packV4Pin(localPort, ip4, remotePort))
            rebuildPinnedV4()
        } else {
            pinned.remove(pinKey(localPort, cleanIp, remotePort))
        }
        anyPinned = pinnedV4Map.isNotEmpty() || pinned.isNotEmpty()
    }

    private fun rebuildPinnedV4() {
        val sz = pinnedV4Map.size
        val ks = LongArray(sz)
        val ls = IntArray(sz)
        var i = 0
        for ((k, v) in pinnedV4Map) {
            ks[i] = k
            ls[i] = v
            i++
        }
        pinnedV4Keys = ks
        pinnedV4Lanes = ls
    }

    private fun packV4Pin(sport: Int, ip32: Int, dport: Int): Long =
        ((sport.toLong() and 0xFFFFL) shl 48) or
            ((dport.toLong() and 0xFFFFL) shl 32) or
            (ip32.toLong() and 0xFFFFFFFFL)

    private fun parseIpv4(ip: String): Int? {
        var acc = 0
        var part = 0
        var digits = 0
        var dots = 0
        for (i in 0 until ip.length) {
            val c = ip[i]
            if (c == '.') {
                if (digits == 0 || part > 255 || dots == 3) return null
                acc = (acc shl 8) or part
                part = 0
                digits = 0
                dots++
            } else if (c in '0'..'9') {
                part = part * 10 + (c - '0')
                digits++
                if (digits > 3) return null
            } else {
                return null
            }
        }
        if (dots != 3 || digits == 0 || part > 255) return null
        return (acc shl 8) or part
    }

    /**
     * То же для любого адреса — IPv4 и IPv6 (с 1.10.50-beta1). Обходу DPI запасной путь «через туннель»
     * нужен и по IPv6: журнал 26.11 — без закрепления соединение YouTube к адресу Google по IPv6 уходило
     * по адресу во второй выход, а у сервера Proton IPv6 нет, — «ни напрямую, ни через туннель».
     */
    fun pinAddr(localPort: Int, remote: java.net.InetAddress, remotePort: Int, lane: Int) =
        pin(localPort, addrKey(remote.address), remotePort, lane)

    fun unpinAddr(localPort: Int, remote: java.net.InetAddress, remotePort: Int) =
        unpin(localPort, addrKey(remote.address), remotePort)

    private fun pinKey(localPort: Int, remoteIp: String, remotePort: Int): String = "$localPort|${remoteIp.trim()}|$remotePort"

    /** Выход закреплённого соединения; −1 — пакет не из закреплённых (только TCP: замеры и обход ходят так). */
    internal fun pinnedLane(p: ByteArray, len: Int): Int {
        if (len < 20 || len > p.size) return -1
        return when ((p[0].toInt() ushr 4) and 0x0F) {
            4 -> {
                val keys = pinnedV4Keys
                if (keys.isEmpty()) return -1
                val ihl = (p[0].toInt() and 0x0F) * 4
                if (ihl < 20 || len < ihl + 4 || (p[9].toInt() and 0xFF) != 6) return -1
                if ((((p[6].toInt() and 0x1F) shl 8) or (p[7].toInt() and 0xFF)) != 0) return -1
                val sport = ((p[ihl].toInt() and 0xFF) shl 8) or (p[ihl + 1].toInt() and 0xFF)
                val dport = ((p[ihl + 2].toInt() and 0xFF) shl 8) or (p[ihl + 3].toInt() and 0xFF)
                val ip32 = ((p[16].toInt() and 0xFF) shl 24) or
                    ((p[17].toInt() and 0xFF) shl 16) or
                    ((p[18].toInt() and 0xFF) shl 8) or
                    (p[19].toInt() and 0xFF)
                val needle = packV4Pin(sport, ip32, dport)
                val lanesSnap = pinnedV4Lanes
                for (i in keys.indices) {
                    if (keys[i] == needle) return if (i < lanesSnap.size) lanesSnap[i] else -1
                }
                -1
            }

            6 -> {
                if (pinned.isEmpty() || len < 44 || (p[6].toInt() and 0xFF) != 6) return -1
                val sport = ((p[40].toInt() and 0xFF) shl 8) or (p[41].toInt() and 0xFF)
                val dport = ((p[42].toInt() and 0xFF) shl 8) or (p[43].toInt() and 0xFF)
                pinned[pinKey(sport, addrKey(p.copyOfRange(24, 40)), dport)] ?: -1
            }

            else -> -1
        }
    }

    /** Ключ адреса: IPv4 — «a.b.c.d» (как у замеров), IPv6 — 32 шестнадцатеричные цифры. */
    private fun addrKey(addr: ByteArray): String =
        if (addr.size == 4) {
            "${addr[0].toInt() and 0xFF}.${addr[1].toInt() and 0xFF}.${addr[2].toInt() and 0xFF}.${addr[3].toInt() and 0xFF}"
        } else {
            addr.joinToString("") { String.format(java.util.Locale.US, "%02x", it.toInt() and 0xFF) }
        }

    var sentPrimary: Long = 0L
        private set
    var sentSecondary: Long = 0L
        private set
    var dropped: Long = 0L
        private set

    /** Пакетов, забранных обходом DPI ([tap]). */
    var tapped: Long = 0L
        private set

    /**
     * Пакеты приложений «только второй выход» (TikTok, с 1.10.44-beta1, см. [AppExitTable.lastStrict]),
     * придержанные, пока второй выход не работал: в WARP их не отдаём.
     */
    @Volatile
    var strictHeld: Long = 0L
        private set

    /** Про придержанные пакеты в журнал — один раз за сессию. */
    private var strictSaid = false

    /** Про молчаливый возврат во второй выход→WARP в журнал — один раз за сессию. */
    private var fallbackSaid = false

    /**
     * Пакетов, заблокированных строгой изоляцией исключённых приложений
     * ([AppExitTable.LANE_DROP], см. [StrictIsolation]; по умолчанию выключена).
     */
    @Volatile
    var strictDropped: Long = 0L
        private set

    /** Про блокировки строгой изоляции в журнал — один раз за сессию (детали — в таблице выхода). */
    private var strictDropSaid = false

    fun stop() {
        stopped = true
        lanes.forEach { runCatching { it.close() } }
        runCatching { tap?.close() }
    }

    override fun run() {
        val buf = ByteArray(65535)
        while (!stopped) {
            val n = try {
                tun.read(buf)
            } catch (e: Exception) {
                -1
            }
            if (n < 0) break
            if (n == 0) {
                // Пусто — ждём пакет, а не выходим: 0 у неблокирующего tun значит «пока нечего».
                val waitTun = tunReady
                if (waitTun == null || !runCatching { waitTun(5_000L) }.getOrDefault(false)) {
                    if (!stopped) runCatching { Thread.sleep(20) }
                }
                continue
            }
            val t = tap
            if (t != null && runCatching { t.take(buf, n) }.getOrDefault(false)) {
                tapped++
                continue
            }
            val byAddress = router.routePacket(buf, n)
            if (byAddress < 0) {
                dropped++
                continue
            }
            val pin = if (anyPinned) pinnedLane(buf, n) else -1
            val table = appExits
            val wanted = if (pin >= 0) pin else table?.decide(buf, n, byAddress) ?: byAddress
            // Строгая изоляция: соединению здесь быть не должно — не отдаём его ни одному рукаву
            // (ни в WARP, ни в свой/второй/Opera): пакет просто не идёт через туннель.
            if (wanted == AppExitTable.LANE_DROP) {
                strictDropped++
                if (!strictDropSaid) {
                    strictDropSaid = true
                    log("строгая изоляция: часть соединений заблокирована — детали в строках «строгая изоляция» выше")
                }
                continue
            }
            val wantedUsable = wanted in lanes.indices && lanes[wanted].usable()
            // В режиме основного Proton выход из строя не должен незаметно возвращать трафик в WARP:
            // либо второй канал доступен, либо пакет отбрасывается (fail-closed).
            if (secondFailClosed && wanted == 1 && !wantedUsable) {
                dropped++
                if (!strictSaid) {
                    strictSaid = true
                    log("основной Proton недоступен — трафик блокирую, через WARP не отправляю")
                }
                continue
            }
            // «Только второй выход» (TikTok, с 1.10.44-beta1) и свои выходы приложений (с 1.10.52.13):
            // выход лёг — пакет не уходит в WARP, а придерживается (приложение повторит само). Иначе
            // TikTok увидел бы российский адрес московской площадки WARP и снова запомнил бы регион, —
            // и тот же смысл у приложения, которому выбран свой выход: ему нужен именно тот регион.
            if (pin < 0 && wanted > 0 && table != null && table.lastStrict && !wantedUsable) {
                strictHeld++
                if (!strictSaid) {
                    strictSaid = true
                    val exit = table.lastStrictExit
                    log(
                        "${table.strictNames()}: «$exit» сейчас не работает — пакеты придерживаю, " +
                            "через WARP не пускаю (иначе увидит чужой адрес и запомнит регион)"
                    )
                }
                continue
            }
            // Если второй выход (или свой) отказал (сессию не поднял или умер), его подсети не теряются:
            // трафик возвращается в основной туннель — регион будет не тот, зато сайт работает.
            // Так же и приложения с «Второй выход» (решил человек 23.11): идут через WARP.
            val lane = if (wantedUsable) wanted else 0
            // Молчаливый возврат в WARP — с 1.10.51-beta4-10.31 одной строкой в журнале: иначе
            // выглядит так, будто второй выход работает, а приложение (и проверка страны у Gemini)
            // видит российский адрес.
            if (wanted > 0 && lane == 0 && !fallbackSaid) {
                fallbackSaid = true
                log("один из выходов сейчас не работает — его приложения идут через WARP, пока он не поднимется")
            }
            if (lane in lanes.indices) {
                lanes[lane].offer(buf, n)
                if (lane == 0) sentPrimary++ else sentSecondary++
            } else {
                dropped++
            }
        }
        lanes.forEach { runCatching { it.close() } }
        log("диспетчер tun остановлен")
    }
}
