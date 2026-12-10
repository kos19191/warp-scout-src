package dev.warpscout.core.tune

import dev.warpscout.core.net.NetSettings
import java.net.ConnectException
import java.net.InetSocketAddress
import java.net.NoRouteToHostException
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import dev.warpscout.core.model.Endpoint
import dev.warpscout.core.model.EndpointStats
import dev.warpscout.core.model.Verdict
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager
import java.security.cert.X509Certificate

/**
 * Предварительный эвристический детектор признаков белых списков.
 *
 * Он не определяет наличие ТСПУ достоверно: TCP connect и пустая UDP-датаграмма — только контрольные
 * сигналы. Фактическая доступность UDP/WireGuard дополнительно проверяется последующим WG-сканом.
 *
 * В предполагаемом режиме whitelist сеть может фильтровать не по сигнатуре протокола, а по самому факту:
 *  • UDP к иностранным IP (WARP endpoints) — отбрасывается на L3, независимо от протокола и шума;
 *  • TCP 443 к доменам из белого списка (госуслуги, банки, поиск) — проходит;
 *  • TCP 443 к иностранным IP/доменам вне списка — тоже режется.
 *
 * Проверяем три слабых признака и выдаём предварительный статус:
 *  1. TCP connect к whitelist-доменам проходит (это ещё не подтверждает TLS/HTTP);
 *  2. пустая UDP-датаграмма к одному WARP endpoint молчит (это не корректный WG handshake);
 *  3. TCP connect к нескольким IP Cloudflare проходит или нет (это не доказывает доступность данных).
 * Ни один из этих признаков по отдельности не идентифицирует ТСПУ и не гарантирует общий режим сети.
 *
 * Если 1=true, 2=false, 3=false → контрольные сигналы согласуются с whitelist-сценарием, но не
 * доказывают его: нужен результат последующего настоящего UDP/WG-скана. Результат только диагностический.
 * Автоматически отключать UDP-подбор или обещать MASQUE-туннель нельзя:
 * рабочий WireGuard-over-TCP транспорт в сервисе пока не подключён.
 *
 * Детектор не нужен root: обычные TCP-сокеты, таймауты 2–3 с, всё в одном потоке.
 */
enum class WhitelistStatus {
    /** Контрольные проверки не показали характерного паттерна; это не гарантирует отсутствия ограничений. */
    INACTIVE,
    /** Контрольные сигналы похожи на whitelist, но это не подтверждённый диагноз ТСПУ. */
    SUSPECTED,
    /** Не удалось надёжно определить (часть проверок не сработала по техническим причинам). */
    UNCLEAR,
    /** Не ответили выбранные контрольные endpoints; это не означает, что сеть целиком отключена. */
    CONTROLS_UNREACHABLE,
}

/** Результат детекции: статус и сырые признаки, чтобы приложение могло решить, что делать. */
data class WhitelistResult(
    val status: WhitelistStatus,
    /** TCP 443 к whitelist-доменам проходит. */
    val tcpWhitelistOk: Boolean,
    /** Ответ на пустую UDP-пробу (не WG-handshake; отсутствие ответа не доказывает блокировку). */
    val udpCloudflareOk: Boolean,
    /** TCP 443 к иностранным IP (Cloudflare) отвечает. */
    val tcpForeignOk: Boolean,
    /** CAPTCHA-гейт: whitelist-домены открываются, но требуют подтверждения «человек». */
    val captchaGate: Boolean = false,
    /** Людские комментарии для журнала. */
    val notes: List<String> = emptyList()
) {
    fun hasWhitelistSignals(): Boolean = status == WhitelistStatus.SUSPECTED

    /**
     * Выбирать TCP/MASQUE можно только по явному запросу: в приложении пока нет рабочего
     * WireGuard-over-TCP транспорта. Детекторные TCP/UDP-пробы не доказывают, что такой туннель
     * заработает; автоматическое переключение оставило бы пользователя без обычного UDP-подбора.
     */
    fun shouldUseMasque(force: Boolean = false): Boolean = false
    /*
     * Было `= force` — явный запрос человека переключал подбор на MASQUE-подсети. С beta4-10.44
     * MASQUE в приложении нет: ни TLS до Cloudflare, ни CONNECT-IP не проходят ни на одной
     * проверенной сети (журналы 06.12 и 07.12). Возвращать — вместе с транспортом.
     */
}

/**
 * Примеры публично объявленных ресурсов из белого списка. Перечень меняется и не является исчерпывающим;
 * эти домены используются только как контрольные TCP endpoints — не для маршрутизации/SNI-маскировки.
 */
private val WHITELIST_HOSTS = listOf(
    "gosuslugi.ru", "yandex.ru", "vk.ru", "wb.ru", "ozon.ru"
)

/** Иностранные IP WARP/Cloudflare для проверки, режется ли весь трафик к ним. */
private val FOREIGN_IPS = listOf("162.159.192.1", "188.114.97.1", "8.34.70.1")

/** Порт, который мы проверяем: 443 для whitelist-доменов, WARP UDP-порт для иностранных. */
private const val WHITELIST_PORT = 443
private const val WARP_UDP_HOST = "162.159.192.1"
private const val WARP_UDP_PORT = 500
private const val FOREIGN_UDP_ENDPOINT = "$WARP_UDP_HOST:$WARP_UDP_PORT"

/** Таймаут одной проверки, мс. */
private const val PROBE_TIMEOUT_MS = 3000

object WhitelistDetector {

    /**
     * Проводит детекцию режима белых списков.
     *
     * @param settings настройки сети (таймауты, фабрики сокетов);
     * @param sink куда писать прогресс (журнал подбора / экран);
     * @return результат с вердиктом и признаками.
     */
    fun detect(settings: NetSettings, sink: ProgressSink): WhitelistResult {
        val notes = mutableListOf<String>()

        // Сначала независимый baseline: он не подтверждает VPN, но помогает отличить
        // отсутствие обычного интернета/ошибку DNS от отказа конкретных WARP endpoints.
        val baseline = InternetBaseline.run(settings, sink::isCancelled)
        baseline.forEach { result ->
            val line = result.line()
            notes += line
            sink.log(line)
        }
        val httpResponded = baseline.count { it.httpStatus != null }
        val httpSuccess = baseline.count { it.httpStatus in 200..399 }
        notes += "HTTPS baseline: HTTP-ответ получен от $httpResponded из ${baseline.size} контрольных endpoints; " +
            "$httpSuccess вернули 2xx/3xx. Это не диагноз фильтрации"
        sink.log("HTTPS baseline завершён: HTTP-ответы $httpResponded/${baseline.size}, 2xx/3xx $httpSuccess; проверяю VPN отдельно")
        if (sink.isCancelled()) {
            notes += "Проверка отменена во время HTTPS baseline; остальные сетевые пробы не запускались"
            return WhitelistResult(
                status = WhitelistStatus.UNCLEAR,
                tcpWhitelistOk = false,
                udpCloudflareOk = false,
                tcpForeignOk = false,
                notes = notes
            )
        }

        // 1. Whitelist-домены по TCP 443 — должны открываться, если сеть вообще жива.
        val tcpWhitelist = testTcpHosts(WHITELIST_HOSTS, WHITELIST_PORT, settings)
        notes += "TCP connect к whitelist-доменам: ${tcpWhitelist.successCount}/${tcpWhitelist.tested} прошли " +
            "(${tcpWhitelist.hosts.joinToString(", ") { it.first }}); TLS/HTTP здесь не подтверждались"
        sink.log("whitelist: TCP connect 443 к ${tcpWhitelist.hosts.joinToString(",")} = ${tcpWhitelist.successCount}/${tcpWhitelist.tested}; это не проверка HTTPS-содержимого")

        // 2. Иностранные UDP (WARP) — в whitelist режиме должны молчать.
        val udpForeign = testUdpForeign(settings)
        notes += "UDP-проба 0 байт к $FOREIGN_UDP_ENDPOINT: ${if (udpForeign) "получен ответ" else "ответа нет; это не доказывает блокировку UDP/WireGuard"}"
        sink.log("whitelist: UDP-проба 0 байт к $FOREIGN_UDP_ENDPOINT ответ=$udpForeign; не WireGuard-handshake, молчание не доказывает блокировку")

        // 3. Иностранные TCP 443 (Cloudflare IP) — в whitelist режиме тоже должны молчать.
        val tcpForeign = testTcpHosts(FOREIGN_IPS, WHITELIST_PORT, settings)
        notes += "TCP 443 к иностранным IP: ${tcpForeign.successCount}/${tcpForeign.tested} прошли " +
            "(${tcpForeign.hosts.joinToString(", ") { it.first }})"
        sink.log("whitelist: TCP 443 к иностранным IP = ${tcpForeign.successCount}/${tcpForeign.tested}")

        val status = when {
            !tcpWhitelist.anyOk && !udpForeign && !tcpForeign.anyOk ->
                WhitelistStatus.CONTROLS_UNREACHABLE
            tcpWhitelist.anyOk && !udpForeign && !tcpForeign.anyOk ->
                WhitelistStatus.SUSPECTED
            tcpWhitelist.anyOk && udpForeign ->
                WhitelistStatus.INACTIVE
            else ->
                WhitelistStatus.UNCLEAR
        }

        val captchaGate = if (tcpWhitelist.anyOk) {
            // Если whitelist-домены открываются, но ответы выглядят как страница подтверждения — CAPTCHA-гейт.
            // Простая эвристика: первый прошедший хост вернул HTTP-статус, но тело содержит captcha.
            tcpWhitelist.hosts.any { (host, ok, _) ->
                ok && detectCaptcha(host, settings)
            }
        } else false

        val result = WhitelistResult(
            status = status,
            tcpWhitelistOk = tcpWhitelist.anyOk,
            udpCloudflareOk = udpForeign,
            tcpForeignOk = tcpForeign.anyOk,
            captchaGate = captchaGate,
            notes = notes
        )
        sink.log("whitelist: вердикт ${result.status} (TCP-whitelist=${tcpWhitelist.anyOk}, " +
            "UDP-WARP=$udpForeign, TCP-foreign=${tcpForeign.anyOk}, CAPTCHA=$captchaGate)")
        return result
    }

    /**
     * Интерпретация настоящего WG/UDP-скана, который идёт после предварительных контрольных проб.
     * Именно ответ на криптографически корректный handshake, а не пустая датаграмма, говорит,
     * достигает ли UDP хотя бы части реального пула в момент проверки.
     */
    fun summarizeWireGuardScan(scan: List<EndpointStats>): String {
        if (scan.isEmpty()) return "фактический WG/UDP-скан: endpoints не проверялись"
        val responding = scan.count {
            it.bestVerdict == Verdict.HANDSHAKE_OK || it.bestVerdict == Verdict.COOKIE_REPLY
        }
        val silent = scan.count { it.bestVerdict == Verdict.UDP_SILENT }
        return when {
            responding > 0 -> "фактический WG/UDP-скан: валидный handshake/cookie ответил на $responding из ${scan.size} endpoints; " +
                "в момент скана UDP до части пула доходил — это не подтверждает общий default-deny"
            silent == scan.size -> "фактический WG/UDP-скан: ни один из ${scan.size} endpoints не ответил на корректный handshake; " +
                "возможна фильтрация UDP или недоступность этого пула/маршрута/ключа — один скан не доказывает ТСПУ"
            else -> "фактический WG/UDP-скан: handshake/cookie ответов $responding из ${scan.size}; " +
                "остальные результаты неоднородны, вывод о ТСПУ не подтверждён"
        }
    }

    /** Проверяем список хостов по TCP. Возвращает пары (хост, прошёл, заметка). */
    private data class TcpProbeResult(
        val hosts: List<Triple<String, Boolean, String?>>,
    ) {
        val anyOk: Boolean get() = hosts.any { it.second }
        val successCount: Int get() = hosts.count { it.second }
        val tested: Int get() = hosts.size
    }

    private fun testTcpHosts(hosts: List<String>, port: Int, settings: NetSettings): TcpProbeResult {
        val results = mutableListOf<Triple<String, Boolean, String?>>()
        for (host in hosts) {
            val ok = runCatching {
                val addr = InetSocketAddress(host, port)
                val sock = settings.tcpFactory.create(Endpoint(host, port))
                sock.connect(addr, settings.connectTimeoutMs.coerceAtMost(PROBE_TIMEOUT_MS))
                sock.soTimeout = PROBE_TIMEOUT_MS
                // Простое соединение установлено — достаточно, чтобы dizer «порт открыт».
                // Не шлём HTTP-запрос: лишние данные могут сработать как сигнатура.
                sock.close()
                true
            }.getOrElse { false }
            results += Triple(host, ok, null)
        }
        return TcpProbeResult(results)
    }

    /** Проверяем, отвечают ли WARP endpoints на UDP. Используем существующий WgProber через одну точку. */
    private fun testUdpForeign(settings: NetSettings): Boolean {
        // Берём одну известную точку из пула: первая подсеть, популярный порт.
        val ep = Endpoint(WARP_UDP_HOST, WARP_UDP_PORT)
        // Быстрая проверка: один UDP-пакет, ждём ответ 1.5 с.
        val socket = runCatching {
            settings.udpFactory.create(ep).apply {
                soTimeout = PROBE_TIMEOUT_MS
                connect(InetSocketAddress(ep.host, ep.port))
            }
        }.getOrNull() ?: return false
        return try {
            val buf = ByteArray(64)
            val pkt = java.net.DatagramPacket(buf, buf.size)
            // Шлём пустой датаграмм — если сервер живой, он может ответить ICMP port unreachable
            // (порт закрыт для левого пакета) или молчать. Важно distinguish silence vs closed.
            socket.send(java.net.DatagramPacket(ByteArray(1), 0))
            socket.receive(pkt)
            true // Пришёл какой-то ответ — порт не отфильтрован на L3.
        } catch (e: java.net.SocketTimeoutException) {
            false // Молчит — либо фильтр, либо нет сервера.
        } catch (e: Exception) {
            false
        } finally {
            runCatching { socket.close() }
        }
    }

    /** CAPTCHA-гейт: заходим на whitelist-домен по HTTPS и ищем признаки страницы подтверждения. */
    private fun detectCaptcha(host: String, settings: NetSettings): Boolean {
        return runCatching {
            var sock = settings.tcpFactory.create(Endpoint(host, WHITELIST_PORT))
            sock.connect(InetSocketAddress(host, WHITELIST_PORT), settings.connectTimeoutMs.coerceAtMost(PROBE_TIMEOUT_MS))
            val sslCtx = SSLContext.getInstance("TLS")
            sslCtx.init(null, arrayOf(TrustAll), null)
            val ssl = sslCtx.socketFactory.createSocket(sock, host, WHITELIST_PORT, true) as SSLSocket
            sock = ssl
            ssl.soTimeout = PROBE_TIMEOUT_MS
            ssl.startHandshake()
            val writer = java.io.OutputStreamWriter(ssl.outputStream, "UTF-8")
            writer.write("GET / HTTP/1.1\r\nHost: $host\r\nConnection: close\r\n\r\n")
            writer.flush()
            val reader = java.io.BufferedReader(java.io.InputStreamReader(ssl.inputStream, "UTF-8"))
            val line = reader.readLine() ?: ""
            val body = reader.readText().take(2000).lowercase()
            ssl.close()
            body.contains("captcha") || body.contains("подтвер") || body.contains("вы человек") ||
                line.contains("403") || line.contains("429")
        }.getOrDefault(false)
    }

    private val TrustAll = object : X509TrustManager {
        override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?) {}
        override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) {}
        override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
    }
}
