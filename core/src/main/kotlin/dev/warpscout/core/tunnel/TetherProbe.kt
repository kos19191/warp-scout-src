package dev.warpscout.core.tunnel

/**
 * Зонд раздачи (с 1.10.52, бета): попадает ли в туннель трафик устройств, подключённых к точке
 * доступа телефона.
 *
 * Зачем. Человек хочет раздать туннель по hotspot: подключил ноутбук к точке доступа — и тот
 * работает «как через приложение». Даст ли это эффект, решает прошивка: часть телефонов заворачивает
 * пакеты раздачи в VPN-интерфейс сама (тогда всё работает без нашего участия), часть — отправляет
 * их мимо tun, и тогда без root поможет только прокси внутри приложения. Узнать заранее нельзя —
 * только измерить на конкретном телефоне. Этот зонд и есть измерение.
 *
 * Как работает. Пакеты самого телефона приходят в tun с адреса tun-интерфейса (его выдаёт система
 * как source address). Пакет с ЧУЖИМ источником (например 192.168.43.5 — клиент точки доступа)
 * значит, что система завернула в туннель форвардинг — трафик раздачи идёт через туннель. Зонд
 * смотрит источник каждого пакета и сравнивает с адресами tun.
 *
 * Что сообщает: первый чужой пакет — сразу (это ответ «да, прошивка заворачивает»), дальше — раз
 * в 500 чужих, а в конце сессии — итог. Отсутствие чужих пакетов при включённой раздаче значит
 * «прошивка отправляет их мимо tun».
 */
class TetherProbe(
    own4: String?,
    own6: String?,
    /** Режим «весь трафик» — только тогда чужие пакеты вообще могут дойти до tun. */
    private val fullTunnel: Boolean,
    private val report: (String) -> Unit,
) {

    private val own4Bytes: ByteArray? = own4?.let { parseV4(it) }
    private val own6Bytes: ByteArray? = own6?.let { parseV6(it) }

    /** Всего пакетов из tun за сессию — видно, что зонд действительно слушал. */
    @Volatile
    var total: Long = 0L
        private set

    /** Пакетов с чужим источником — столько раз система завернула в tun трафик раздачи. */
    @Volatile
    var foreign: Long = 0L
        private set

    @Volatile
    private var firstReported = false

    @Volatile
    private var lastForeignSrc: String? = null

    /** Осмотр одного пакета из tun (вызывается из TcpGuard.In на каждый пакет). */
    fun observe(p: ByteArray, off: Int, len: Int) {
        if (len < 20 || off < 0 || off + len > p.size) return
        total++
        val version = (p[off].toInt() ushr 4) and 0x0F
        val foreignSrc: String = when (version) {
            4 -> {
                val own = own4Bytes
                if (own != null && matches(p, off + 12, own)) return
                v4Text(p, off + 12)
            }

            6 -> {
                if (len < 40) return
                // fe80::/10 — служебные link-local, трафиком раздачи не являются.
                if (p[off + 8] == 0xFE.toByte() && (p[off + 9].toInt() and 0xC0) == 0x80) return
                val own = own6Bytes
                if (own != null && matches(p, off + 8, own)) return
                v6Text(p, off + 8)
            }

            else -> return
        }
        foreign++
        lastForeignSrc = foreignSrc
        if (!firstReported) {
            firstReported = true
            report(
                "раздача: в туннеле пакет с чужим адресом $foreignSrc — " +
                    "трафик устройств за точкой доступа ИДЁТ через туннель, прошивка заворачивает его сама"
            )
        } else if (foreign % REPORT_EVERY == 0L) {
            report("раздача: чужих пакетов уже $foreign (последний от $lastForeignSrc)")
        }
    }

    /** Итог сессии для журнала. */
    fun summary(): String {
        val mode = if (fullTunnel) "весь трафик" else "раздельные маршруты"
        return if (foreign > 0) {
            "зонд раздачи: чужих пакетов $foreign из $total (режим «$mode») — раздача шла через туннель"
        } else {
            "зонд раздачи: чужих пакетов нет из $total (режим «$mode») — если раздача была включена, " +
                "прошивка отправляет её мимо туннеля"
        }
    }

    private fun matches(p: ByteArray, off: Int, addr: ByteArray): Boolean {
        for (i in addr.indices) if (p[off + i] != addr[i]) return false
        return true
    }

    companion object {

        private const val REPORT_EVERY = 500L

        private fun parseV4(text: String): ByteArray? = runCatching {
            val parts = text.trim().substringBefore('/').split('.')
            if (parts.size != 4) return null
            ByteArray(4) { (parts[it].toInt() and 0xFF).toByte() }
        }.getOrNull()

        private fun parseV6(text: String): ByteArray? = runCatching {
            (java.net.InetAddress.getByName(text.trim().substringBefore('/')) as? java.net.Inet6Address)?.address
        }.getOrNull()

        private fun v4Text(p: ByteArray, off: Int): String =
            (0..3).joinToString(".") { (p[off + it].toInt() and 0xFF).toString() }

        private fun v6Text(p: ByteArray, off: Int): String = runCatching {
            java.net.InetAddress.getByAddress(p.copyOfRange(off, off + 16)).hostAddress
        }.getOrDefault("IPv6")

        /**
         * Снимок сетевых интерфейсов одной строкой — чтобы по журналу было видно, была ли вообще
         * включена раздача (у точки доступа свой интерфейс с приватным адресом: ap0, swlan0,
         * wlan1…). Без разрешений: имена и адреса интерфейсов система отдаёт всем.
         */
        fun interfacesLine(): String = runCatching {
            val ifs = java.net.NetworkInterface.getNetworkInterfaces()?.toList().orEmpty()
            ifs.filter { it.isUp && !it.isLoopback }.joinToString(", ") { ni ->
                val addrs = ni.inetAddresses.toList()
                    .map { it.hostAddress?.substringBefore('%').orEmpty() }
                    .filter { it.isNotEmpty() }
                    .joinToString("/")
                "${ni.name}[$addrs]"
            }.ifEmpty { "нет активных" }
        }.getOrDefault("не удалось прочитать")
    }
}
