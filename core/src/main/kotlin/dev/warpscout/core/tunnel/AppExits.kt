package dev.warpscout.core.tunnel

import dev.warpscout.core.state.ServiceSettings
import java.net.InetAddress
import java.net.InetSocketAddress

/**
 * Выход по приложениям (с 1.10.39): «Само» / «Всегда WARP» / «Второй выход».
 *
 * Зачем. До 1.10.39 выход решался только по адресу назначения ([ExitRouter]): сайты из списков
 * второго выхода — через свой сервер, остальное — через WARP. Человек написал 23.11: «дай
 * возможность пропускать через второй канал любые приложения и отключать второй канал для них».
 * Telegram через Москву работал, через второй выход медиа не грузилось, а убрать его со второго
 * выхода можно было, только выключив второй выход целиком. А Aurora Store ходила с российского
 * адреса, хотя ей нужен зарубежный.
 *
 * Правило — на приложение:
 *  • [AUTO] — как раньше: по адресу ([ExitRouter]);
 *  • [WARP] — всегда WARP: второй выход для приложения выключен, даже к сайтам из его списков;
 *  • [SECOND] — приложение целиком через второй выход.
 *
 * Как узнать приложение. В tun приходят голые IP-пакеты, без пометки, чей пакет. С Android 10 VPN
 * может спросить систему, какому приложению принадлежит соединение
 * (`ConnectivityManager.getConnectionOwnerUid` — так делают RethinkDNS и NetGuard). Спрашиваем один
 * раз на соединение и запоминаем; и только когда ответ может что-то поменять (см. [AppExitTable.decide]).
 */
object AppExit {
    const val AUTO = 0
    const val WARP = 1
    const val SECOND = 2

    /**
     * Свои выходы приложений (1.10.52.13): правило [CUSTOM_BASE]+слот — приложение целиком через
     * свой профиль WireGuard/AmneziaWG из «Моих конфигов». Слот — номер профиля среди активных в
     * этой сессии; рукав диспетчера = 2 + слот (0 — WARP, 1 — второй выход). Вмещаем 12 своих
     * (RULE_BITS = 4). В хранилище пишется не слот, а uuid профиля («pkg|c|uuid»): слоты съезжают
     * при удалении профиля, uuid — нет. Свои выходы всегда «строгие» (как «только второй выход» у
     * TikTok): при лежащем профиле приложение ждёт, а не сваливается в WARP с чужим регионом.
     */
    const val CUSTOM_BASE = 4

    /**
     * Ключ «весь трафик» в правилах выхода (1.10.52.13, этап 1): строка «*|правило» или
     * «*|c|uuid» в том же наборе. Пакетом не является, поэтому старые сборки строку просто
     * пропускают при разборе приложений (откат безопасен).
     */
    const val ALL_PACKAGES = "*"

    /**
     * Выход Opera VPN (1.10.51.2-opera-draft): отдельное правило в 4-битном диапазоне (`RULE_BITS = 4`).
     * В хранилище пишется как «pkg|o» (отдельно от числовых правил и custom uuid). Всегда строгий:
     * при неготовом или упавшем Opera пакеты придерживаются, а не сваливаются в WARP.
     */
    const val OPERA = 14

    fun isCustom(rule: Int): Boolean = rule in CUSTOM_BASE until OPERA

    /** Слот своего выхода по правилу (0-based); рукав диспетчера — 2 + слот. */
    fun customSlot(rule: Int): Int = rule - CUSTOM_BASE

    fun ruleForSlot(slot: Int): Int = CUSTOM_BASE + slot

    /** Строка снимка «пакет|правило» → пара. «Само» не хранится; кривая строка — null. */
    fun decode(line: String): Pair<String, Int>? {
        val pkg = line.substringBefore('|').trim()
        val rule = line.substringAfter('|', "").trim().toIntOrNull() ?: return null
        if (pkg.isEmpty() || (rule != WARP && rule != SECOND)) return null
        return pkg to rule
    }

    fun encode(pkg: String, rule: Int): String = "$pkg|$rule"

    fun decodeAll(lines: Collection<String>): Map<String, Int> {
        val out = LinkedHashMap<String, Int>()
        lines.forEach { line -> decode(line)?.let { (pkg, rule) -> out[pkg] = rule } }
        return out
    }

    /** Для снимка: только «WARP» и «Второй выход», по имени пакета — снимок не «меняется» сам. */
    fun encodeAll(rules: Map<String, Int>): List<String> = rules
        .filter { (pkg, rule) -> pkg.isNotBlank() && (rule == WARP || rule == SECOND) }
        .toSortedMap()
        .map { (pkg, rule) -> encode(pkg, rule) }

    // ---- Свои выходы: та же строка-набор, но «pkg|c|uuid». Старые сборки такие строки пропускают
    // (decode выше не разбирает), поэтому откат приложения правила не ломает — они просто молчат.

    fun encodeCustom(pkg: String, uuid: String): String = "$pkg|c|$uuid"

    fun decodeCustom(line: String): Pair<String, String>? {
        val pkg = line.substringBefore('|').trim()
        val rest = line.substringAfter('|', "")
        if (!rest.startsWith("c|")) return null
        val uuid = rest.removePrefix("c|").trim()
        if (pkg.isEmpty() || uuid.isEmpty()) return null
        return pkg to uuid
    }

    fun decodeAllCustom(lines: Collection<String>): Map<String, String> {
        val out = LinkedHashMap<String, String>()
        lines.forEach { line -> decodeCustom(line)?.let { (pkg, uuid) -> out[pkg] = uuid } }
        return out
    }

    fun encodeAllCustom(rules: Map<String, String>): List<String> = rules
        .filter { (pkg, uuid) -> pkg.isNotBlank() && uuid.isNotBlank() }
        .toSortedMap()
        .map { (pkg, uuid) -> encodeCustom(pkg, uuid) }

    // ---- Выход Opera VPN: «pkg|o» в том же строковом наборе (старые сборки пропускают).

    fun encodeOpera(pkg: String): String = "$pkg|o"

    fun decodeOpera(line: String): String? {
        val pkg = line.substringBefore('|').trim()
        val rest = line.substringAfter('|', "").trim()
        if (pkg.isEmpty() || rest != "o") return null
        return pkg
    }

    fun decodeAllOpera(lines: Collection<String>): Set<String> {
        val out = LinkedHashSet<String>()
        lines.forEach { line -> decodeOpera(line)?.let { out.add(it) } }
        return out
    }

    fun encodeAllOpera(pkgs: Collection<String>): List<String> = pkgs
        .map { it.trim() }
        .filter { it.isNotEmpty() }
        .distinct()
        .sorted()
        .map { encodeOpera(it) }

    /**
     * Общий uid у нескольких пакетов: «второй выход» сильнее «WARP», «WARP» сильнее «Само».
     * Свои выходы между собой не сравнимы (maxOf взял бы больший слот) — для общего uid действует
     * первое встреченное своё правило; это редкая конфигурация, и журнал её покажет.
     */
    fun stronger(a: Int, b: Int): Int = when {
        a == OPERA -> OPERA
        b == OPERA -> OPERA
        isCustom(a) -> a
        isCustom(b) -> b
        else -> maxOf(a, b)
    }
}

/**
 * Соединение из пакета tun: протокол, адреса и порты. Только TCP и UDP, без заголовков расширения
 * IPv6; фрагмент IPv4 без начала (портов в нём нет) — null.
 */
class FlowKey private constructor(
    val proto: Int,
    val src: ByteArray,
    val sport: Int,
    val dst: ByteArray,
    val dport: Int,
) {
    private val hash: Int = (((proto * 31 + src.contentHashCode()) * 31 + sport) * 31 + dst.contentHashCode()) * 31 + dport

    override fun equals(other: Any?): Boolean =
        other is FlowKey && proto == other.proto && sport == other.sport && dport == other.dport &&
            src.contentEquals(other.src) && dst.contentEquals(other.dst)

    override fun hashCode(): Int = hash

    val local: InetSocketAddress get() = InetSocketAddress(InetAddress.getByAddress(src), sport)
    val remote: InetSocketAddress get() = InetSocketAddress(InetAddress.getByAddress(dst), dport)

    companion object {
        const val TCP = 6
        const val UDP = 17

        private fun u16(p: ByteArray, off: Int): Int = ((p[off].toInt() and 0xFF) shl 8) or (p[off + 1].toInt() and 0xFF)

        fun of(p: ByteArray, len: Int = p.size): FlowKey? {
            if (len < 1 || len > p.size) return null
            when ((p[0].toInt() ushr 4) and 0x0F) {
                4 -> {
                    if (len < 20) return null
                    val ihl = (p[0].toInt() and 0x0F) * 4
                    if (ihl < 20 || len < ihl + 4) return null
                    // Смещение фрагмента не ноль — портов в пакете нет.
                    val fragOffset = ((p[6].toInt() and 0x1F) shl 8) or (p[7].toInt() and 0xFF)
                    if (fragOffset != 0) return null
                    val proto = p[9].toInt() and 0xFF
                    if (proto != TCP && proto != UDP) return null
                    return FlowKey(proto, p.copyOfRange(12, 16), u16(p, ihl), p.copyOfRange(16, 20), u16(p, ihl + 2))
                }

                6 -> {
                    if (len < 44) return null
                    val proto = p[6].toInt() and 0xFF
                    if (proto != TCP && proto != UDP) return null
                    return FlowKey(proto, p.copyOfRange(8, 24), u16(p, 40), p.copyOfRange(24, 40), u16(p, 42))
                }
            }
            return null
        }

        /**
         * Пакет открывает соединение TCP: флаг SYN без ACK (с 1.10.43). По нему автовыбор выхода
         * отличает новое соединение от уже идущего: идущее на другой выход не переносим — у другого
         * выхода другой адрес отправителя, и соединение оборвалось бы.
         */
        fun isTcpOpen(p: ByteArray, len: Int = p.size): Boolean {
            if (len < 1 || len > p.size) return false
            val flags = when ((p[0].toInt() ushr 4) and 0x0F) {
                4 -> {
                    if (len < 20) return false
                    val ihl = (p[0].toInt() and 0x0F) * 4
                    if (ihl < 20 || len < ihl + 14 || (p[9].toInt() and 0xFF) != TCP) return false
                    p[ihl + 13].toInt() and 0xFF
                }

                6 -> {
                    if (len < 54 || (p[6].toInt() and 0xFF) != TCP) return false
                    p[53].toInt() and 0xFF
                }

                else -> return false
            }
            return (flags and 0x02) != 0 && (flags and 0x10) == 0
        }
    }
}

/**
 * Правила выхода на одну сессию туннеля: uid приложения → [AppExit]. Решает диспетчер tun
 * ([TunDispatcher.appExits]) — один поток, поэтому таблица соединений без замков.
 *
 * @param rules  uid → [AppExit.WARP] или [AppExit.SECOND] (остальное — «Само»)
 * @param owner  чьё соединение: (протокол, свой адрес, адрес назначения) → uid; меньше нуля — не знаю
 * @param names  uid → название приложения для журнала
 * @param strict uid приложений «только второй выход» (с 1.10.44-beta1, TikTok): их правило
 *               [AppExit.SECOND] без запасного пути через WARP — см. [lastStrict]
 * @param addressScopedUids uid браузеров и приложений, связанных с выбранными списками.
 * @param restrictAddressRouting ограничивает адресный второй выход этими uid; пустой набор и неизвестный uid безопасно идут через WARP.
 */
class AppExitTable(
    rules: Map<Int, Int>,
    private val owner: (Int, InetSocketAddress, InetSocketAddress) -> Int,
    private val names: Map<Int, String> = emptyMap(),
    private val log: (String) -> Unit = {},
    private val maxFlows: Int = 4096,
    private val clock: () -> Long = System::currentTimeMillis,
    private val strict: Set<Int> = emptySet(),
    /** UID'ы, для которых адресные списки/сайты могут менять выход: браузеры и связанные приложения. */
    private val addressScopedUids: Set<Int> = emptySet(),
    /** Ограничивает маршрутизацию по адресу даже при пустом наборе UID (например, Android не знает владельца). */
    private val restrictAddressRouting: Boolean = false,
    /** Свои выходы (1.10.52.13): слот (0-based) → имя профиля — для строк журнала. */
    private val customNames: List<String> = emptyList(),
    /**
     * «Весь трафик через выбранный выход» (1.10.52.13, этап 1): выход по умолчанию для всех
     * приложений без своего правила — и для пакетов, чей владелец неизвестен. [AppExit.AUTO] —
     * выключено. Явное правило приложения сильнее умолчания. Строгость — как у типа выхода: свой
     * профиль держит пакеты при обрыве, второй выход отпускает в WARP (как у обычных правил).
     */
    private val defaultRule: Int = AppExit.AUTO,
    /** Рукав диспетчера для выхода Opera VPN (>= 2); −1 — Opera в этой сессии не поднят. */
    private val operaLane: Int = -1,
    /**
     * Строгая изоляция исключённых приложений (см. [StrictIsolation]): null — выключена (по
     * умолчанию), пакеты идут как раньше. При включённой проверке [decide] возвращает [LANE_DROP]
     * для соединения, чей владелец не должен находиться в туннеле.
     */
    private val isolation: StrictIsolation? = null,
    /** uid → пакеты этого uid (для [StrictIsolation.verdict]); null/пусто — владелец неизвестен. */
    private val packagesOf: (Int) -> Array<String>? = { null },
    /**
     * Таблица построена РАДИ ОДНОЙ строгой изоляции (шлюз `StrictIsolation.wanted`, обычный WARP
     * или основной Proton — без второго/custom/Opera-выхода): правил и адресных ограничений в ней
     * нет, для остальных пакетов она прозрачна (decide возвращает base). Нужно, чтобы позже
     * таблицу можно было заменить на полную (например, при установке автоправил).
     */
    val isolationOnly: Boolean = false,
    /**
     * Система перестала называть владельцев соединений (см. [strictUnavailable]) — один раз на
     * сессию, для экрана: «проверка включена, но фактически не работает».
     */
    private val onStrictUnavailable: (() -> Unit)? = null,
) {
    /** В этой таблице есть строгая изоляция — состояние сессии для экрана (STRICT_OK). */
    val hasIsolation: Boolean get() = isolation != null
    private val rules: Map<Int, Int> = rules.filterValues {
        it == AppExit.WARP || it == AppExit.SECOND || AppExit.isCustom(it) || (it == AppExit.OPERA && operaLane > 0)
    }
    private val anyWarp = this.rules.values.any { it == AppExit.WARP } ||
        defaultRule == AppExit.WARP || defaultRule == AppExit.SECOND || AppExit.isCustom(defaultRule)
    private val anySecond = this.rules.values.any { it == AppExit.SECOND } ||
        defaultRule == AppExit.WARP || defaultRule == AppExit.SECOND || AppExit.isCustom(defaultRule)
    private val anyCustom = this.rules.values.any { AppExit.isCustom(it) } || AppExit.isCustom(defaultRule)
    private val anyOpera = this.rules.values.any { it == AppExit.OPERA } || defaultRule == AppExit.OPERA

    /**
     * Автоматический аварийный переход (см. AppAuto): uid → [AppExit.SECOND] или
     * [AppExit.WARP] по замерам сервиса, меняется на ходу ([setAuto]). Ручное правило сильнее. Переезжают
     * только новые соединения — уже идущие TCP остаются на своём выходе — и только по IPv4: по IPv6
     * второй выход часто не ходит, а фильтры на московской площадке режут именно IPv4.
     */
    @Volatile
    private var auto: Map<Int, Int> = emptyMap()

    @Volatile
    private var autoWarp = false

    @Volatile
    private var autoSecond = false

    /**
     * Правило пропало (WARP снова в порядке или автоматика выключена), а соединения, открытые по нему,
     * ещё идут: [LINGER_MS] они идут прежним путём — иначе переехали бы на другой выход и оборвались.
     * Новые соединения — уже по новым правилам. Без этого таблица без ручных правил переставала бы
     * смотреть на пакеты вовсе, и все такие соединения переехали бы разом.
     */
    @Volatile
    private var lingerSecond = false

    @Volatile
    private var lingerWarp = false

    @Volatile
    private var lingerUntil = 0L

    /** Новые автоправила (прежние заменяются целиком); у приложений с ручным правилом — не действуют. */
    fun setAuto(next: Map<Int, Int>) {
        val clean = next.filter { (uid, rule) -> uid !in rules && (rule == AppExit.WARP || rule == AppExit.SECOND) }
        val hadSecond = autoSecond || lingerSecond
        val hadWarp = autoWarp || lingerWarp
        auto = clean
        autoWarp = clean.values.any { it == AppExit.WARP }
        autoSecond = clean.values.any { it == AppExit.SECOND }
        if ((hadSecond && !autoSecond) || (hadWarp && !autoWarp)) {
            lingerUntil = clock() + LINGER_MS
            if (hadSecond && !autoSecond) lingerSecond = true
            if (hadWarp && !autoWarp) lingerWarp = true
        }
    }

    /** Действующие автоправила. */
    fun autoRules(): Map<Int, Int> = auto

    val isEmpty: Boolean get() = rules.isEmpty() && auto.isEmpty() && addressScopedUids.isEmpty() && !restrictAddressRouting && defaultRule == AppExit.AUTO

    /**
     * Последний [decide] отправил пакет приложения «только второй выход» во второй выход (с
     * 1.10.44-beta1, см. [strict]). TikTok запоминает регион по адресу: стоит ему один раз сходить
     * через московский WARP — и лента снова «российская», даже когда второй выход вернётся. Поэтому
     * диспетчер такой пакет при упавшем втором выходе не отдаёт в WARP, а придерживает. Пишет и
     * читает один поток — диспетчер tun.
     */
    var lastStrict: Boolean = false
        private set

    /**
     * Какой выход придержан последним строгим решением (1.10.52.13): «второй выход» или имя своего
     * профиля — диспетчер пишет его в журнал, когда придерживает пакеты.
     */
    var lastStrictExit: String = "второй выход"
        private set

    private var lastStrictUid: Int = -1

    /**
     * Во второй выход по правилу приложения: uid → [пакетов, байт] (с 1.10.44-beta1). Только то, что
     * приложение отправило (из tun) — ответы диспетчер не видит, но и по этим цифрам ясно, ходит ли
     * TikTok через второй выход и сколько. Пишет диспетчер, читает строка статистики.
     */
    private val perUid = java.util.concurrent.ConcurrentHashMap<Int, LongArray>()

    /** Отметки для [secondUsage] «за интервал»: uid → [пакетов, байт] на прошлый вызов. */
    private val marks = HashMap<Int, LongArray>()

    /** Компактный ключ IPv4-соединения без ByteArray; scratchV4 используется для поиска без аллокаций. */
    private class V4Key(
        var proto: Int = 0,
        var srcIp: Int = 0,
        var sport: Int = 0,
        var dstIp: Int = 0,
        var dport: Int = 0,
    ) {
        fun set(proto: Int, srcIp: Int, sport: Int, dstIp: Int, dport: Int) {
            this.proto = proto
            this.srcIp = srcIp
            this.sport = sport
            this.dstIp = dstIp
            this.dport = dport
        }

        fun copy(): V4Key = V4Key(proto, srcIp, sport, dstIp, dport)

        override fun hashCode(): Int =
            ((((proto * 31 + srcIp) * 31 + sport) * 31 + dstIp) * 31 + dport)

        override fun equals(other: Any?): Boolean =
            other is V4Key && proto == other.proto && srcIp == other.srcIp &&
                sport == other.sport && dstIp == other.dstIp && dport == other.dport
    }

    private val scratchV4 = V4Key()

    /** IPv4-соединения: поиск по scratchV4 не создаёт объектов; при промахе кладётся copy(). */
    private val v4Flows = object : LinkedHashMap<V4Key, Int>(256, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<V4Key, Int>?): Boolean = size > maxFlows
    }

    /** IPv6-соединения → правило его приложения и uid (см. [encode]). Старые вытесняются: соединение спросим ещё раз. */
    private val flows = object : LinkedHashMap<FlowKey, Int>(64, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<FlowKey, Int>?): Boolean = size > maxFlows
    }

    /** О каком приложении уже написали в журнал (один раз на сессию). */
    private val announced = HashSet<Int>()

    @Volatile
    var lookups: Long = 0L
        private set

    /** Система не назвала владельца (соединение уже закрыто или чужое). */
    @Volatile
    var misses: Long = 0L
        private set

    @Volatile
    var lookupNanos: Long = 0L
        private set

    @Volatile
    var maxLookupNanos: Long = 0L
        private set

    /** Пакетов, ушедших не туда, куда вёл адрес: через второй выход по правилу и через WARP по правилу. */
    @Volatile
    var movedToSecond: Long = 0L
        private set

    @Volatile
    var movedToWarp: Long = 0L
        private set

    /** Пакетов, ушедших в свои выходы по правилу приложения (1.10.52.13). */
    @Volatile
    var movedToCustom: Long = 0L
        private set

    /** Пакетов, ушедших в выход Opera VPN по правилу приложения. */
    @Volatile
    var movedToOpera: Long = 0L
        private set

    /**
     * Android не называет владельцев совсем: первые [FAIL_LIMIT] запросов подряд без ответа. Тогда
     * дальше не спрашиваем — каждый вопрос стоит вызова системы, а толку нет; в журнале — строка.
     */
    @Volatile
    var disabled: Boolean = false
        private set

    // ---------------------------------------------------------------- строгая изоляция (StrictIsolation)

    /** Соединений спрошено у системы ради строгой изоляции. */
    @Volatile
    var strictLookups: Long = 0L
        private set

    /** Заблокировано соединений, чей владелец не должен находиться в туннеле. */
    @Volatile
    var strictBlockedFlows: Long = 0L
        private set

    /** Соединений с неизвестным владельцем (политика — пропуск, см. [StrictIsolation]). */
    @Volatile
    var strictUnknownFlows: Long = 0L
        private set

    private var strictMisses: Long = 0L

    /** Система не называет владельцев — строгая проверка выключена до конца сессии. */
    private var strictUnavailable = false

    private var strictSaidUnavailable = false

    /** О каком uid уже написали строку блокировки (один раз на сессию). */
    private val strictSaidUids = HashSet<Int>()

    /** Вердикты строгой изоляции по соединениям IPv6: ключ → ordinal [StrictIsolation.Verdict]. */
    private val strictFlows = object : LinkedHashMap<FlowKey, Int>(128, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<FlowKey, Int>?): Boolean = size > maxFlows
    }

    /** То же для IPv4 — поиск без аллокаций на пакет, как у [v4Flows] (горячий путь диспетчера). */
    private val strictScratchV4 = V4Key()

    private val strictV4Flows = object : LinkedHashMap<V4Key, Int>(128, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<V4Key, Int>?): Boolean = size > maxFlows
    }

    /**
     * Вердикт строгой изоляции на пакет: владелец спрашивается один раз на соединение (как и
     * правило выхода) и кэшируется. Нет ключа соединения (фрагмент с не нулевым смещением,
     * не TCP/UDP) — UNKNOWN: политика «пропуск», первый пакет потока уже заблокирован.
     */
    private fun strictVerdict(p: ByteArray, len: Int): StrictIsolation.Verdict {
        val st = isolation ?: return StrictIsolation.Verdict.ALLOW
        if (disabled || strictUnavailable) {
            if (!strictSaidUnavailable) {
                strictSaidUnavailable = true
                log("строгая изоляция: система не называет владельцев соединений — проверка не работает, соединения пропускаются")
                onStrictUnavailable?.invoke()
            }
            return StrictIsolation.Verdict.UNKNOWN
        }
        if (len < 1 || len > p.size) return StrictIsolation.Verdict.UNKNOWN
        val ver = (p[0].toInt() ushr 4) and 0x0F
        var proto = 0
        var srcIp = 0
        var sport = 0
        var dstIp = 0
        var dport = 0
        var key6: FlowKey? = null
        when (ver) {
            4 -> {
                if (len < 20) return StrictIsolation.Verdict.UNKNOWN
                val ihl = (p[0].toInt() and 0x0F) * 4
                if (ihl < 20 || len < ihl + 4) return StrictIsolation.Verdict.UNKNOWN
                val fragOffset = ((p[6].toInt() and 0x1F) shl 8) or (p[7].toInt() and 0xFF)
                if (fragOffset != 0) return StrictIsolation.Verdict.UNKNOWN
                proto = p[9].toInt() and 0xFF
                if (proto != FlowKey.TCP && proto != FlowKey.UDP) return StrictIsolation.Verdict.UNKNOWN
                sport = ((p[ihl].toInt() and 0xFF) shl 8) or (p[ihl + 1].toInt() and 0xFF)
                dport = ((p[ihl + 2].toInt() and 0xFF) shl 8) or (p[ihl + 3].toInt() and 0xFF)
                srcIp = ((p[12].toInt() and 0xFF) shl 24) or ((p[13].toInt() and 0xFF) shl 16) or
                    ((p[14].toInt() and 0xFF) shl 8) or (p[15].toInt() and 0xFF)
                dstIp = ((p[16].toInt() and 0xFF) shl 24) or ((p[17].toInt() and 0xFF) shl 16) or
                    ((p[18].toInt() and 0xFF) shl 8) or (p[19].toInt() and 0xFF)
            }

            6 -> {
                val k6 = FlowKey.of(p, len) ?: return StrictIsolation.Verdict.UNKNOWN
                key6 = k6
                proto = k6.proto
                sport = k6.sport
                dport = k6.dport
            }

            else -> return StrictIsolation.Verdict.UNKNOWN
        }
        val cached: Int? = if (key6 != null) {
            strictFlows[key6]
        } else {
            strictScratchV4.set(proto, srcIp, sport, dstIp, dport)
            strictV4Flows[strictScratchV4]
        }
        if (cached != null) return StrictIsolation.Verdict.values()[cached]
        strictLookups++
        val local: InetSocketAddress
        val remote: InetSocketAddress
        if (key6 != null) {
            local = key6.local
            remote = key6.remote
        } else {
            local = InetSocketAddress(InetAddress.getByAddress(intToIp4(srcIp)), sport)
            remote = InetSocketAddress(InetAddress.getByAddress(intToIp4(dstIp)), dport)
        }
        val uid = try {
            owner(proto, local, remote)
        } catch (_: Exception) {
            -1
        }
        val verdict = if (uid < 0) {
            strictMisses++
            if (strictMisses >= FAIL_LIMIT && strictMisses == strictLookups) {
                strictUnavailable = true
                strictSaidUnavailable = true
                log(
                    "строгая изоляция не работает: Android не называет владельцев соединений " +
                        "($strictMisses запросов без ответа) — соединения пропускаются"
                )
                onStrictUnavailable?.invoke()
                StrictIsolation.Verdict.UNKNOWN
            } else {
                strictUnknownFlows++
                StrictIsolation.Verdict.UNKNOWN
            }
        } else {
            st.verdict(uid, packagesOf).also { v ->
                when (v) {
                    StrictIsolation.Verdict.DROP -> {
                        strictBlockedFlows++
                        if (strictSaidUids.add(uid)) {
                            val why = if (st.mode == ServiceSettings.APPS_ONLY) {
                                "вне списка «только выбранные»"
                            } else {
                                "в списке исключений"
                            }
                            log(
                                "строгая изоляция: ${names[uid] ?: "uid $uid"} ($uid) $why — соединение заблокировано, " +
                                    "пакеты этого приложения через туннель не идут"
                            )
                        }
                    }

                    StrictIsolation.Verdict.UNKNOWN -> strictUnknownFlows++
                    StrictIsolation.Verdict.ALLOW -> {}
                }
            }
        }
        if (key6 != null) {
            strictFlows[key6] = verdict.ordinal
        } else {
            strictV4Flows[strictScratchV4.copy()] = verdict.ordinal
        }
        return verdict
    }

    private fun intToIp4(v: Int): ByteArray = byteArrayOf(
        (v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte(),
    )

    /**
     * Куда отправить пакет. [base] — решение по адресу ([ExitRouter.route]: 0 — WARP, 1 — второй
     * выход). Ручное правило приложения выше; адресный выбор второго выхода применяется только к
     * [addressScopedUids] (браузеры и приложения, связанные с выбранными списками). Остальные приложения
     * сохраняют основной выход по адресу. DNS (порт 53) — как решил адрес, пока ни одно приложение
     * не назначено на свой выход: запросов много, каждый — новое соединение, а ответы DNS от страны
     * выхода почти не зависят. Как только есть правило своего выхода, DNS идёт обычным порядком —
     * приложение со своим выходом резолвит через него, а не через WARP; при недоступном своём
     * выходе пакеты придерживаются (см. диспетчер), а не уходят в WARP молча.
     */
    fun decide(p: ByteArray, len: Int, base: Int): Int {
        lastStrict = false
        // Строгая изоляция — до любых остальных решений: соединению, которому здесь быть не должно,
        // не виден ни рукав выхода, ни запасной путь в WARP (см. StrictIsolation; по умолчанию выкл).
        if (isolation != null && strictVerdict(p, len) == StrictIsolation.Verdict.DROP) return LANE_DROP
        // «Весь трафик через выбранный выход»: рукав умолчания. DNS и не-TCP/UDP при включённом
        // умолчании идут туда же — иначе при мёртвом основном выходе (белый список) DNS ломал бы всё.
        // Считается до проверки disabled: умолчанию владелец соединения не нужен.
        val defaultLane: Int = when {
            defaultRule == AppExit.AUTO -> -1
            else -> {
                if (AppExit.isCustom(defaultRule)) {
                    lastStrict = true
                    lastStrictExit = customNames.getOrNull(AppExit.customSlot(defaultRule)) ?: "свой выход"
                }
                laneOf(defaultRule)
            }
        }
        lastStrictUid = -1
        // Без определения владельца адресное правило не должно случайно отправить не-браузерное
        // приложение во второй выход: безопасный запасной путь — основной WARP.
        if (disabled) return if (defaultLane >= 0) defaultLane else if (restrictAddressRouting && base == 1) 0 else base
        // Часы — только пока доживают соединения снятого правила (см. lingerSecond): это редкость.
        if ((lingerSecond || lingerWarp) && clock() > lingerUntil) {
            lingerSecond = false
            lingerWarp = false
        }
        val need = (base == 1 && (anyWarp || autoWarp || lingerWarp || restrictAddressRouting || anyCustom || anyOpera)) ||
            (base == 0 && (anySecond || autoSecond || lingerSecond || anyCustom || anyOpera))
        if (!need) return base
        if (len < 1 || len > p.size) return base
        return try {
            // DNS-пакет этого потока: при любом исходе ниже решает, куда он пойдёт (см. Opera).
            var dnsFlow = false
            val ver = (p[0].toInt() ushr 4) and 0x0F
            val code = if (ver == 4) {
                if (len < 20) return base
                val ihl = (p[0].toInt() and 0x0F) * 4
                if (ihl < 20 || len < ihl + 4) return base
                val fragOffset = ((p[6].toInt() and 0x1F) shl 8) or (p[7].toInt() and 0xFF)
                if (fragOffset != 0) return if (defaultLane >= 0) defaultLane else base
                val proto = p[9].toInt() and 0xFF
                if (proto != FlowKey.TCP && proto != FlowKey.UDP) return if (defaultLane >= 0) defaultLane else base
                val sport = ((p[ihl].toInt() and 0xFF) shl 8) or (p[ihl + 1].toInt() and 0xFF)
                val dport = ((p[ihl + 2].toInt() and 0xFF) shl 8) or (p[ihl + 3].toInt() and 0xFF)
                dnsFlow = dport == 53 || sport == 53
                if (!anyCustom && dnsFlow) return if (defaultLane >= 0) defaultLane else base
                val srcIp = ((p[12].toInt() and 0xFF) shl 24) or ((p[13].toInt() and 0xFF) shl 16) or
                    ((p[14].toInt() and 0xFF) shl 8) or (p[15].toInt() and 0xFF)
                val dstIp = ((p[16].toInt() and 0xFF) shl 24) or ((p[17].toInt() and 0xFF) shl 16) or
                    ((p[18].toInt() and 0xFF) shl 8) or (p[19].toInt() and 0xFF)
                scratchV4.set(proto, srcIp, sport, dstIp, dport)
                v4Flows[scratchV4] ?: run {
                    // Одиночный TCP RST для неизвестного (уже закрытого) соединения: владелец
                    // в ядре обычно уже отсутствует, и менять выход для сброса бессмысленно.
                    if (proto == FlowKey.TCP && len >= ihl + 14 && (p[ihl + 13].toInt() and 0x04) != 0) {
                        return base
                    }
                    // Без ручных правил, без умолчания и без ограничения по адресу (только
                    // автовыбор) новые уже-идущие TCP-потоки (без SYN) и потоки во время linger
                    // гарантированно AUTO: не тратим 2–5 мс на Binder-запрос getConnectionOwnerUid.
                    if (rules.isEmpty() && defaultRule == AppExit.AUTO && !restrictAddressRouting && base == 0 &&
                        (!autoSecond || (proto == FlowKey.TCP && !FlowKey.isTcpOpen(p, len)))
                    ) {
                        return base
                    }
                    val fk = FlowKey.of(p, len) ?: return base
                    lookup(fk, p, len).also { v4Flows[scratchV4.copy()] = it }
                }
            } else if (ver == 6) {
                // Автовыбор действует только на IPv4: без ручных правил, умолчания и без
                // addressScopedRouting IPv6-пакеты при base == 0 гарантированно идут по адресу без
                // запросов системе.
                if (rules.isEmpty() && defaultRule == AppExit.AUTO && !restrictAddressRouting && base == 0) return base
                val key = FlowKey.of(p, len) ?: return if (defaultLane >= 0) defaultLane else base
                dnsFlow = key.dport == 53 || key.sport == 53
                if (!anyCustom && dnsFlow) return if (defaultLane >= 0) defaultLane else base
                flows[key] ?: lookup(key, p, len).also { flows[key] = it }
            } else {
                return if (defaultLane >= 0) defaultLane else base
            }
            val rule = code and RULE_MASK
            val uid = (code ushr RULE_BITS) - 1
            val addressBase = if (!restrictAddressRouting || uid in addressScopedUids) base else 0
            when (rule) {
                AppExit.WARP -> {
                    if (base != 0) movedToWarp++
                    0
                }

                AppExit.SECOND, SECOND_STRICT -> {
                    if (base != 1) movedToSecond++
                    if (rule == SECOND_STRICT) {
                        lastStrict = true
                        lastStrictExit = "второй выход"
                    }
                    if (uid >= 0) {
                        val n = perUid.getOrPut(uid) { LongArray(2) }
                        n[0]++
                        n[1] += len.toLong()
                    }
                    1
                }

                AppExit.OPERA -> {
                    // DNS приложения с Opera-выходом никогда не в Opera (только TCP, см.
                    // OperaTcpRelay): ускорение порта 53 выключается, как только в сессии
                    // появляются свои выходы (anyCustom), — и запрос молча отбрасывался рукавом:
                    // приложение не резолвилось, новые соединения не открывались вовсе, хотя
                    // проверка выхода отчитывалась об успехе. Как и обещает строка журнала, —
                    // через WARP (addressBase).
                    if (dnsFlow) addressBase
                    else if (operaLane > 0) {
                        movedToOpera++
                        lastStrict = true
                        lastStrictExit = "Opera VPN"
                        lastStrictUid = uid
                        if (uid >= 0) {
                            val n = perUid.getOrPut(uid) { LongArray(2) }
                            n[0]++
                            n[1] += len.toLong()
                        }
                        operaLane
                    } else {
                        addressBase
                    }
                }

                else -> {
                    // Свой выход (1.10.52.13): рукав = 2 + слот; всегда строгий — при лежащем
                    // профиле приложение ждёт, а не едет в WARP с чужим регионом.
                    if (AppExit.isCustom(rule)) {
                        movedToCustom++
                        lastStrict = true
                        lastStrictExit = customNames.getOrNull(AppExit.customSlot(rule)) ?: "свой выход"
                        lastStrictUid = uid
                        if (uid >= 0) {
                            val n = perUid.getOrPut(uid) { LongArray(2) }
                            n[0]++
                            n[1] += len.toLong()
                        }
                        2 + AppExit.customSlot(rule)
                    } else {
                        addressBase
                    }
                }
            }
        } catch (e: Exception) {
            base
        }
    }

    /** Рукав для правила-константы (WARP→0, SECOND→1, свой→2+слот); AUTO — «нет умолчания» (−1). */
    private fun laneOf(rule: Int): Int = when {
        rule == AppExit.SECOND -> 1
        AppExit.isCustom(rule) -> 2 + AppExit.customSlot(rule)
        else -> 0
    }

    private fun lookup(key: FlowKey, p: ByteArray, len: Int): Int {
        val t0 = System.nanoTime()
        val uid = try {
            owner(key.proto, key.local, key.remote)
        } catch (e: Exception) {
            -1
        }
        val dt = System.nanoTime() - t0
        lookups++
        lookupNanos += dt
        if (dt > maxLookupNanos) maxLookupNanos = dt
        if (uid < 0) {
            misses++
            if (misses >= FAIL_LIMIT && misses == lookups) {
                disabled = true
                log(
                    "выход по приложениям не работает: Android не называет владельцев соединений " +
                        "($misses запросов без ответа) — приложения идут как «Само», по адресам"
                )
            }
            // «Весь трафик через выбранный выход»: пакеты без владельца — тоже в умолчание.
            return defaultRule.takeIf { it != AppExit.AUTO } ?: AppExit.AUTO
        }
        val rule = rules[uid] ?: return encode(uid, if (defaultRule != AppExit.AUTO) defaultRule else autoRule(uid, key, p, len))
        val effective = if (rule == AppExit.SECOND && uid in strict) SECOND_STRICT else rule
        if (announced.add(uid)) {
            val name = names[uid] ?: "uid $uid"
            log(
                when {
                    effective == AppExit.OPERA ->
                        "выход по приложениям: $name — через «Opera VPN» (так выбрано, только TCP; " +
                            "QUIC/UDP блокируются, DNS через WARP): при сбое пакеты придерживаются, в WARP не уходят"
                    AppExit.isCustom(effective) -> {
                        val exit = customNames.getOrNull(AppExit.customSlot(effective)) ?: "свой выход"
                        "выход по приложениям: $name — целиком через «$exit» (так выбрано): " +
                            "если этот выход ляжет, $name подождёт его, через WARP не пойдёт"
                    }
                    effective == SECOND_STRICT -> "выход по приложениям: $name — целиком и только через второй выход (так выбрано): " +
                        "если второй выход ляжет, $name подождёт его, через WARP не пойдёт"
                    effective == AppExit.SECOND -> "выход по приложениям: $name — целиком через второй выход (так выбрано)"
                    else -> "выход по приложениям: $name — всегда через WARP, второй выход для него выключен (так выбрано)"
                }
            )
        }
        return encode(uid, effective)
    }

    /** Правило и uid в одном числе — так таблица соединений помнит и то и другое без лишних объектов. */
    private fun encode(uid: Int, rule: Int): Int = ((uid + 1) shl RULE_BITS) or (rule and RULE_MASK)

    /** Названия приложений со строгим выходом — для строки журнала диспетчера. */
    fun strictNames(): String {
        val u = lastStrictUid
        if (u >= 0) return names[u] ?: "uid $u"
        return strict.mapNotNull { names[it] }.distinct().sorted().joinToString(", ").ifBlank { "TikTok" }
    }

    /** Правило приложения, выбранное человеком ([AppExit.WARP] / [AppExit.SECOND]); нет — [AppExit.AUTO]. */
    fun manualRuleOf(uid: Int): Int = rules[uid] ?: AppExit.AUTO

    /**
     * Что ушло во второй выход по правилу приложения: (название, пакетов, байт), больше всего — первым.
     * [sinceLast] — за интервал с прошлого такого вызова (строка статистики раз в 5 минут), иначе — за сессию.
     */
    fun secondUsage(sinceLast: Boolean): List<Triple<String, Long, Long>> {
        val out = ArrayList<Triple<String, Long, Long>>()
        synchronized(marks) {
            perUid.forEach { (uid, n) ->
                val packets = n[0]
                val bytes = n[1]
                val m = if (sinceLast) marks.getOrPut(uid) { LongArray(2) } else null
                val dp = packets - (m?.get(0) ?: 0L)
                val db = bytes - (m?.get(1) ?: 0L)
                if (m != null) {
                    m[0] = packets
                    m[1] = bytes
                }
                if (dp > 0) out += Triple(names[uid] ?: "uid $uid", dp, db)
            }
        }
        return out.sortedByDescending { it.third }
    }

    /** «TikTok 1520 пак. (0,3 МБ), ChatGPT 12 пак. (4 КБ)» — пусто, если во второй выход по правилам ничего не ушло. */
    fun secondUsageText(sinceLast: Boolean): String = secondUsage(sinceLast).joinToString(", ") { (name, packets, bytes) ->
        "$name $packets пак. (${sizeText(bytes)})"
    }

    /**
     * Автоправило для соединения (см. [auto]): только IPv4, и для TCP — только если это первый пакет
     * соединения (SYN). Соединение, которое уже шло, когда правило появилось, остаётся «Само».
     */
    private fun autoRule(uid: Int, key: FlowKey, p: ByteArray, len: Int): Int {
        val rule = auto[uid] ?: return AppExit.AUTO
        if (key.dst.size != 4) return AppExit.AUTO
        if (key.proto == FlowKey.TCP && !FlowKey.isTcpOpen(p, len)) return AppExit.AUTO
        return rule
    }

    /** Строка в журнал: сколько спрашивали и сколько это стоило. */
    fun summary(): String {
        val avg = if (lookups > 0) lookupNanos / lookups / 1000 else 0L
        return "выход по приложениям: запросов владельца $lookups (не названо $misses), в среднем ${avg} мкс, " +
            "дольше всего ${maxLookupNanos / 1000} мкс; пакетов через второй выход по правилу $movedToSecond, " +
            "через WARP по правилу $movedToWarp" +
            (if (movedToCustom > 0) ", в свои выходы по правилу $movedToCustom" else "") +
            (if (movedToOpera > 0) ", в Opera VPN по правилу $movedToOpera" else "") +
            (if (auto.isNotEmpty()) "; автовыбор: правил ${auto.size}" else "") +
            secondUsageText(false).let { if (it.isEmpty()) "" else "; в выходы по правилам (вверх): $it" } +
            if (disabled) " — выключено: Android не отвечает" else ""
    }

    companion object {
        const val FAIL_LIMIT = 64L

        /**
         * [decide] вернул «заблокировано строгой изоляцией»: диспетчер не отдаёт пакет ни одному
         * рукаву (см. TunDispatcher). Отрицательное — вне пространства рукавов (0..lanes) и
         * закодированных правил (uid+1 << RULE_BITS | rule >= 16).
         */
        const val LANE_DROP = -2

        /** Внутреннее правило «только второй выход» (с 1.10.44-beta1): в настройках его нет, это [AppExit.SECOND] + [strict]. */
        const val SECOND_STRICT = 3

        /** Сколько младших бит числа в таблице соединений занимает правило (см. [encode]). */
        const val RULE_BITS = 4
        const val RULE_MASK = (1 shl RULE_BITS) - 1

        /** «512 Б», «48 КБ», «1,4 МБ» — для строк журнала. */
        fun sizeText(bytes: Long): String = when {
            bytes < 1024 -> "$bytes Б"
            bytes < 1024 * 1024 -> "${bytes / 1024} КБ"
            else -> String.format(java.util.Locale("ru"), "%.1f МБ", bytes / 1048576.0)
        }

        /** Сколько доживают соединения снятого автоправила (см. lingerSecond). */
        const val LINGER_MS = 10 * 60_000L
    }
}
