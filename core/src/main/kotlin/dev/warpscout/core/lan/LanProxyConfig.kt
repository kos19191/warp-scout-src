package dev.warpscout.core.lan

import dev.warpscout.core.json.JsonVal
import dev.warpscout.core.json.parseJson
import java.net.InetAddress
import java.security.SecureRandom

/**
 * Настройки локального LAN/Wi-Fi прокси (TCP-only: SOCKS5 + HTTP/CONNECT + `/proxy.pac` + `/`).
 * Работает внутри `WarpVpnService` и применяется на лету без перезапуска VPN-туннеля.
 */
data class LanProxyConfig(
    val enabled: Boolean = false,
    val socksPort: Int = DEFAULT_SOCKS_PORT,
    val httpPort: Int = DEFAULT_HTTP_PORT,
    val username: String = "",
    val password: String = "",
    val noAuth: Boolean = false,
    val mode: Int = MODE_CONFIG,
    val exit: Int = EXIT_AUTO,
    val lanOnly: Boolean = true,
    val strictTunnel: Boolean = false,
) {
    /** Хотя бы один слушатель включён (порт 0 отключает соответствующий протокол). */
    val hasAnyListener: Boolean get() = socksPort in MIN_PORT..MAX_PORT || httpPort in MIN_PORT..MAX_PORT

    /** Требовать ли авторизацию от подключающихся клиентов. */
    val authRequired: Boolean get() = !noAuth && (username.isNotEmpty() || password.isNotEmpty())

    companion object {
        const val DEFAULT_SOCKS_PORT = 10808
        const val DEFAULT_HTTP_PORT = 10809
        const val MIN_PORT = 1024
        const val MAX_PORT = 65535

        /** Маршрутизировать по активным спискам/сайтам WilyScout (остальное — напрямую через `protect()`). */
        const val MODE_CONFIG = 0

        /** Направлять весь внешний трафик гостей через выбранный выход (кроме локальных сетей). */
        const val MODE_ALL = 1

        /** Авто: домены второго выхода → второй выход (если поднят, иначе WARP), остальные → WARP. */
        const val EXIT_AUTO = 0

        /** Принудительно через основной выход WARP. */
        const val EXIT_WARP = 1

        /** Принудительно через выход Opera VPN (`OperaUpstreamPool.openTunnel`, только TCP). */
        const val EXIT_OPERA = 2

        /** Принудительно через второй выход Proton/WireGuard. */
        const val EXIT_SECOND = 3

        private val RNG = SecureRandom()
        private const val USER_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"
        private const val PASS_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789"

        fun normalizePort(port: Int, fallback: Int): Int = when {
            port == 0 -> 0
            port in MIN_PORT..MAX_PORT -> port
            else -> fallback
        }

        fun normalizeMode(mode: Int): Int = if (mode == MODE_ALL) MODE_ALL else MODE_CONFIG

        fun normalizeExit(exit: Int): Int = when (exit) {
            EXIT_WARP, EXIT_OPERA, EXIT_SECOND -> exit
            else -> EXIT_AUTO
        }

        /** Проверяет пару портов перед сохранением; возвращает `null`, если всё корректно, либо текст ошибки. */
        fun validatePorts(socksPort: Int, httpPort: Int): String? {
            if (socksPort != 0 && socksPort !in MIN_PORT..MAX_PORT) {
                return "Порт SOCKS5 должен быть 0 (выкл) или от $MIN_PORT до $MAX_PORT"
            }
            if (httpPort != 0 && httpPort !in MIN_PORT..MAX_PORT) {
                return "Порт HTTP должен быть 0 (выкл) или от $MIN_PORT до $MAX_PORT"
            }
            if (socksPort == 0 && httpPort == 0) {
                return "Нельзя выключить оба порта одновременно"
            }
            if (socksPort != 0 && socksPort == httpPort) {
                return "Порты SOCKS5 и HTTP должны отличаться"
            }
            return null
        }

        fun generateUsername(): String = buildString(9) {
            append("ws_")
            repeat(6) { append(USER_ALPHABET[RNG.nextInt(USER_ALPHABET.length)]) }
        }

        fun generatePassword(length: Int = 12): String = buildString(length) {
            repeat(length) { append(PASS_ALPHABET[RNG.nextInt(PASS_ALPHABET.length)]) }
        }

        /** Оформляет хост для URL (IPv6-литералы в квадратных скобках). */
        fun formatHost(host: String): String {
            val h = host.trim().substringBefore('%')
            return if (':' in h && !h.startsWith("[")) "[$h]" else h
        }

        /** RFC 3986 percent-encoding (без плюсов для пробелов, чтобы Telegram и браузеры читали одинаково). */
        fun urlEncode(value: String): String {
            val bytes = value.toByteArray(Charsets.UTF_8)
            val sb = StringBuilder(bytes.size + 8)
            for (b in bytes) {
                val c = b.toInt() and 0xFF
                val unreserved = (c in 'A'.code..'Z'.code) ||
                    (c in 'a'.code..'z'.code) ||
                    (c in '0'.code..'9'.code) ||
                    c == '-'.code || c == '_'.code || c == '.'.code || c == '~'.code
                if (unreserved) {
                    sb.append(c.toChar())
                } else {
                    sb.append('%')
                    sb.append(HEX[c ushr 4])
                    sb.append(HEX[c and 0x0F])
                }
            }
            return sb.toString()
        }

        private const val HEX = "0123456789ABCDEF"

        fun telegramUrl(host: String, port: Int, user: String, pass: String, noAuth: Boolean): String {
            val h = urlEncode(host.trim().substringBefore('%'))
            val base = "tg://socks?server=$h&port=$port"
            if (noAuth || (user.isEmpty() && pass.isEmpty())) return base
            return "$base&user=${urlEncode(user)}&pass=${urlEncode(pass)}"
        }

        fun socksUrl(host: String, port: Int, user: String, pass: String, noAuth: Boolean): String {
            val h = formatHost(host)
            if (noAuth || (user.isEmpty() && pass.isEmpty())) return "socks5://$h:$port"
            return "socks5://${urlEncode(user)}:${urlEncode(pass)}@$h:$port"
        }

        fun httpUrl(host: String, port: Int, user: String, pass: String, noAuth: Boolean): String {
            val h = formatHost(host)
            if (noAuth || (user.isEmpty() && pass.isEmpty())) return "http://$h:$port"
            return "http://${urlEncode(user)}:${urlEncode(pass)}@$h:$port"
        }

        fun pacUrl(host: String, httpPort: Int): String = "http://${formatHost(host)}:$httpPort/proxy.pac"

        fun webUrl(host: String, httpPort: Int): String = "http://${formatHost(host)}:$httpPort/"

        /**
         * Маскирует пароль в текстовом предпросмотре ссылки (в буфер обмена и в QR попадает реальная ссылка).
         */
        fun maskUrlSecret(url: String, password: String): String {
            if (password.isEmpty()) return url
            val enc = urlEncode(password)
            return url
                .replace("pass=$enc", "pass=••••••••")
                .replace(":$enc@", ":••••••••@")
        }

        /**
         * Проверяет, принадлежит ли IP клиента локальной сети (RFC 1918, link-local, loopback, ULA IPv6).
         * CGNAT `100.64.0.0/10` и публичные адреса отклоняются, чтобы прокси не был доступен со стороны оператора.
         */
        fun isLanAddress(addr: InetAddress?): Boolean {
            if (addr == null) return false
            val raw = addr.address
            val ip4 = when {
                raw.size == 4 -> raw
                raw.size == 16 && isIpv4Mapped(raw) -> raw.copyOfRange(12, 16)
                else -> null
            }
            if (ip4 != null) {
                val b0 = ip4[0].toInt() and 0xFF
                val b1 = ip4[1].toInt() and 0xFF
                return when {
                    b0 == 127 -> true // 127.0.0.0/8 loopback
                    b0 == 10 -> true // 10.0.0.0/8 RFC 1918
                    b0 == 172 && b1 in 16..31 -> true // 172.16.0.0/12 RFC 1918
                    b0 == 192 && b1 == 168 -> true // 192.168.0.0/16 RFC 1918
                    b0 == 169 && b1 == 254 -> true // 169.254.0.0/16 link-local
                    else -> false
                }
            }
            if (raw.size == 16) {
                // ::1 loopback
                var allZeroPrefix = true
                for (i in 0..14) {
                    if (raw[i].toInt() != 0) {
                        allZeroPrefix = false
                        break
                    }
                }
                if (allZeroPrefix && raw[15].toInt() == 1) return true
                val b0 = raw[0].toInt() and 0xFF
                val b1 = raw[1].toInt() and 0xFF
                // fc00::/7 (ULA)
                if ((b0 and 0xFE) == 0xFC) return true
                // fe80::/10 (link-local)
                if (b0 == 0xFE && (b1 and 0xC0) == 0x80) return true
            }
            return false
        }

        fun normalizeClientIp(addr: InetAddress?): String {
            if (addr == null) return "unknown"
            val raw = addr.address
            if (raw.size == 16 && isIpv4Mapped(raw)) {
                return "${raw[12].toInt() and 0xFF}.${raw[13].toInt() and 0xFF}.${raw[14].toInt() and 0xFF}.${raw[15].toInt() and 0xFF}"
            }
            return addr.hostAddress?.substringBefore('%') ?: "unknown"
        }

        private fun isIpv4Mapped(raw: ByteArray): Boolean {
            if (raw.size != 16) return false
            for (i in 0..9) if (raw[i].toInt() != 0) return false
            return (raw[10].toInt() and 0xFF) == 0xFF && (raw[11].toInt() and 0xFF) == 0xFF
        }
    }
}

/** Сводка по одному клиенту, подключившемуся к LAN-прокси (хранится только в ОЗУ). */
data class LanClientStat(
    val ip: String,
    val active: Int,
    val total: Long,
    val bytesUp: Long,
    val bytesDown: Long,
    val lastSeenMs: Long,
    val lastProto: String = "",
)

/** Снимок состояния LAN-прокси, передаваемый из `:vpn` в процесс интерфейса. */
data class LanProxyStatus(
    val running: Boolean = false,
    val socksPort: Int = 0,
    val httpPort: Int = 0,
    val error: String = "",
    val activeConnections: Int = 0,
    val totalConnections: Long = 0L,
    val bytesUp: Long = 0L,
    val bytesDown: Long = 0L,
    val proxyDomains: Int = 0,
    val directDomains: Int = 0,
    val secondDomains: Int = 0,
    val fullTunnel: Boolean = true,
    val operaReady: Boolean = false,
    val secondReady: Boolean = false,
    val updatedAtMs: Long = 0L,
    val clients: List<LanClientStat> = emptyList(),
) {
    fun toJson(): String = JsonVal.obj(
        "running" to JsonVal.bool(running),
        "socksPort" to JsonVal.num(socksPort),
        "httpPort" to JsonVal.num(httpPort),
        "error" to JsonVal.str(error),
        "activeConnections" to JsonVal.num(activeConnections),
        "totalConnections" to JsonVal.num(totalConnections),
        "bytesUp" to JsonVal.num(bytesUp),
        "bytesDown" to JsonVal.num(bytesDown),
        "proxyDomains" to JsonVal.num(proxyDomains),
        "directDomains" to JsonVal.num(directDomains),
        "secondDomains" to JsonVal.num(secondDomains),
        "fullTunnel" to JsonVal.bool(fullTunnel),
        "operaReady" to JsonVal.bool(operaReady),
        "secondReady" to JsonVal.bool(secondReady),
        "updatedAtMs" to JsonVal.num(updatedAtMs),
        "clients" to JsonVal.arr(
            clients.map { c ->
                JsonVal.obj(
                    "ip" to JsonVal.str(c.ip),
                    "active" to JsonVal.num(c.active),
                    "total" to JsonVal.num(c.total),
                    "bytesUp" to JsonVal.num(c.bytesUp),
                    "bytesDown" to JsonVal.num(c.bytesDown),
                    "lastSeenMs" to JsonVal.num(c.lastSeenMs),
                    "lastProto" to JsonVal.str(c.lastProto),
                )
            }
        ),
    ).render()

    companion object {
        fun fromJson(text: String): LanProxyStatus {
            val obj = runCatching { parseJson(text) as? JsonVal.Obj }.getOrNull() ?: return LanProxyStatus()
            val list = obj.arr("clients")?.items.orEmpty().mapNotNull { item ->
                val co = item as? JsonVal.Obj ?: return@mapNotNull null
                val ip = co.str("ip")?.takeIf { it.isNotEmpty() } ?: return@mapNotNull null
                LanClientStat(
                    ip = ip,
                    active = co.longVal("active").toInt().coerceAtLeast(0),
                    total = co.longVal("total").coerceAtLeast(0L),
                    bytesUp = co.longVal("bytesUp").coerceAtLeast(0L),
                    bytesDown = co.longVal("bytesDown").coerceAtLeast(0L),
                    lastSeenMs = co.longVal("lastSeenMs").coerceAtLeast(0L),
                    lastProto = co.str("lastProto").orEmpty(),
                )
            }
            return LanProxyStatus(
                running = obj.bool("running") ?: false,
                socksPort = obj.longVal("socksPort").toInt().coerceIn(0, LanProxyConfig.MAX_PORT),
                httpPort = obj.longVal("httpPort").toInt().coerceIn(0, LanProxyConfig.MAX_PORT),
                error = obj.str("error").orEmpty(),
                activeConnections = obj.longVal("activeConnections").toInt().coerceAtLeast(0),
                totalConnections = obj.longVal("totalConnections").coerceAtLeast(0L),
                bytesUp = obj.longVal("bytesUp").coerceAtLeast(0L),
                bytesDown = obj.longVal("bytesDown").coerceAtLeast(0L),
                proxyDomains = obj.longVal("proxyDomains").toInt().coerceAtLeast(0),
                directDomains = obj.longVal("directDomains").toInt().coerceAtLeast(0),
                secondDomains = obj.longVal("secondDomains").toInt().coerceAtLeast(0),
                fullTunnel = obj.bool("fullTunnel") ?: true,
                operaReady = obj.bool("operaReady") ?: false,
                secondReady = obj.bool("secondReady") ?: false,
                updatedAtMs = obj.longVal("updatedAtMs").coerceAtLeast(0L),
                clients = list,
            )
        }

        private fun JsonVal.Obj.longVal(key: String): Long {
            val n = fields[key] as? JsonVal.Num ?: return 0L
            return n.raw.trim().toLongOrNull() ?: n.v.toLong()
        }
    }
}
