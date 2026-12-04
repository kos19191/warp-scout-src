package dev.warpscout.app

import dev.warpscout.core.model.ResourceCheck
import dev.warpscout.core.net.DnsInspector
import dev.warpscout.core.net.ResourceProber
import dev.warpscout.core.net.SpeedTest
import dev.warpscout.core.net.TelegramMedia
import dev.warpscout.core.net.NetSettings
import dev.warpscout.core.tunnel.AppAuto
import dev.warpscout.core.tune.ProgressSink
import dev.warpscout.core.tune.WhitelistDetector
import java.net.HttpURLConnection
import java.net.URL
import java.security.SecureRandom

/** On-demand network diagnostics: direct audit or current-route comparison; never changes VPN state. */
object NetworkDiagnostics {
    private val dnsDomains = listOf("youtube.com", "discord.com", "whatsapp.com", "github.com")

    private data class CidrTarget(val group: String, val check: ResourceCheck)

    // A small, explicit comparison set modeled on dpi-ch's whitelist-vs-regular controls.
    // These are only control websites, not a claim that every operator whitelists the same domains.
    private val cidrTargets = listOf(
        CidrTarget("Предполагаемые адреса из белых списков", ResourceCheck("MAX", "https://max.ru/", timeoutMs = 5000)),
        CidrTarget("Предполагаемые адреса из белых списков", ResourceCheck("Яндекс", "https://ya.ru/", timeoutMs = 5000)),
        CidrTarget("Предполагаемые адреса из белых списков", ResourceCheck("ВКонтакте", "https://vk.ru/", timeoutMs = 5000)),
        CidrTarget("Обычные контрольные сайты", ResourceCheck("GitHub", "https://github.com/", timeoutMs = 5000)),
        CidrTarget("Обычные контрольные сайты", ResourceCheck("Wikipedia", "https://ru.wikipedia.org/", timeoutMs = 5000)),
        CidrTarget("Обычные контрольные сайты", ResourceCheck("Google", "https://www.google.com/", timeoutMs = 5000)),
    )

    /** Compare the system A answer with two independent DoH answers. Differences are not a verdict. */
    fun dnsReport(): List<String> {
        val results = DnsInspector().check(dnsDomains)
        val lines = mutableListOf("DNS-проверка (A-записи; системный DNS сравнивается с Cloudflare и Google DoH):")
        results.forEach { r ->
            val system = r.system.distinct().ifEmpty { listOf("нет ответа") }
            val cloudflare = r.cloudflareDoH.distinct().ifEmpty { listOf("нет ответа") }
            val google = r.googleDoH.distinct().ifEmpty { listOf("нет ответа") }
            val independent = (r.cloudflareDoH + r.googleDoH).toSet()
            val interpretation = when {
                r.cloudflareDoH.isEmpty() && r.googleDoH.isEmpty() -> "DoH-контроль не ответил — сравнение невозможно"
                r.system.isEmpty() -> "системный DNS не вернул адрес, хотя хотя бы один DoH ответил"
                r.system.any { it !in independent } -> "ответ системного DNS отличается; это повод проверить, но не доказательство подмены (CDN может выдавать разные IP)"
                else -> "системный ответ совпал хотя бы с одним DoH"
            }
            lines += "• ${r.domain}: системный ${system.joinToString()}; Cloudflare ${cloudflare.joinToString()}; Google ${google.joinToString()} — $interpretation"
        }
        lines += "Важно: разные IP у CDN/балансировщиков могут быть нормой. Отчёт показывает расхождения, а не выносит автоматический диагноз."
        return lines
    }

    /** A small client-to-server upload probe, inspired by dpi-ch's packet-limit checks. */
    fun uploadReport(): List<String> {
        val payload = ByteArray(64 * 1024).also { SecureRandom().nextBytes(it) }
        var sent = 0
        var stage = "TCP/TLS"
        var conn: HttpURLConnection? = null
        val started = System.nanoTime()
        return try {
            val connection = (URL("https://speed.cloudflare.com/__up").openConnection() as HttpURLConnection).apply {
                connectTimeout = 5000
                readTimeout = 5000
                requestMethod = "POST"
                doOutput = true
                useCaches = false
                setRequestProperty("Content-Type", "application/octet-stream")
                setRequestProperty("User-Agent", "WilyScout-Diagnostic")
                setFixedLengthStreamingMode(payload.size)
            }
            conn = connection
            stage = "отправка тела"
            connection.outputStream.use { out ->
                var offset = 0
                while (offset < payload.size) {
                    val size = minOf(1024, payload.size - offset)
                    out.write(payload, offset, size)
                    out.flush()
                    offset += size
                    sent = offset
                }
            }
            stage = "ответ сервера"
            val status = connection.responseCode
            val elapsed = (System.nanoTime() - started) / 1_000_000
            listOf(
                "Проба отправки данных: передано приложению сокета $sent из ${payload.size} байт за ${elapsed} мс; сервер вернул HTTP $status.",
                if (status in 200..399) "Передача принята этим контрольным узлом. Это не тест всех подсетей и не точный диагноз лимита пакетов."
                else "Узел ответил отказом/ошибкой; по одному HTTP-ответу нельзя определить причину или сделать вывод о фильтрации."
            )
        } catch (t: Exception) {
            val elapsed = (System.nanoTime() - started) / 1_000_000
            listOf(
                "Проба отправки данных остановилась на этапе «$stage»: передано приложению сокета $sent из ${payload.size} байт за ${elapsed} мс.",
                "Ошибка: ${t.message ?: t.javaClass.simpleName}. Неполная отправка — только наблюдение, не доказательство блокировки."
            )
        } finally {
            runCatching { conn?.disconnect() }
        }
    }

    /**
     * Reproducible route-comparison sample: the same Cloudflare IPv4 download and upload for every
     * manually selected route. The opener may pin flows to WARP or the second-exit lane; direct and
     * third-party VPN tests use the route Android exposes to this app process.
     */
    data class SpeedComparisonResult(
        val lines: List<String>,
        val downloadKbps: Int?,
        val downloadBytes: Long,
        val downloadMs: Long,
        val downloadTtfbMs: Int,
        val uploadKbps: Int?,
        val uploadBytes: Int,
        val uploadMs: Long,
        val uploadHttpStatus: Int?,
    )

    private data class UploadResult(
        val line: String,
        val kbps: Int?,
        val bytes: Int,
        val ms: Long,
        val httpStatus: Int?,
    )

    /**
     * A fixed, repeatable speed sample. Download and upload share the same HTTPS/TLS socket
     * implementation on every route. [opener] can pin those sockets to a selected VPN lane;
     * [releaseConnections] clears its per-flow routing pins after both probes finish.
     */
    fun speedComparisonReport(
        progress: (String) -> Unit = {},
        opener: AppAuto.Opener = AppAuto.tlsOpener { _, _, _ -> },
        releaseConnections: () -> Unit = {},
    ): SpeedComparisonResult {
        try {
            progress("Cloudflare: загрузка контрольного файла 4 МиБ")
            val download = AppAuto.fetch(
                AppAuto.Probe("Cloudflare", "https://speed.cloudflare.com/__down?bytes=4194304"),
                resolve = { host ->
                    runCatching { java.net.InetAddress.getAllByName(host).filterIsInstance<java.net.Inet4Address>().mapNotNull { it.hostAddress } }
                        .getOrDefault(emptyList())
                },
                inTunnel = { true },
                opener = opener,
                maxBytes = 4 * 1024 * 1024,
                maxMs = 12_000L,
                readTimeoutMs = 10_000,
            )
            val downloadRate = if (download.ok && !download.unknown && download.kbps > 0)
                SpeedTest.human(download.kbps) else "не засчитан (${download.note})"
            val lines = mutableListOf(
                "Cloudflare download (4 МиБ, IPv4): $downloadRate; получено ${download.bytes / 1024} КБ за ${download.ms} мс; TTFB ${download.ttfbMs} мс."
            )

            progress("Cloudflare: отправка контрольных 256 КиБ")
            val upload = uploadSpeedReport(opener)
            lines += upload.line
            lines += "Для всех этапов используется один и тот же узел Cloudflare, IPv4, HTTPS и объём данных. Замер процесса WilyScout — ориентир маршрута, не трафик UID других приложений и не скорость видео."
            return SpeedComparisonResult(
                lines = lines,
                downloadKbps = download.kbps.takeIf { download.ok && !download.unknown && it > 0 },
                downloadBytes = download.bytes,
                downloadMs = download.ms,
                downloadTtfbMs = download.ttfbMs,
                uploadKbps = upload.kbps,
                uploadBytes = upload.bytes,
                uploadMs = upload.ms,
                uploadHttpStatus = upload.httpStatus,
            )
        } finally {
            releaseConnections()
        }
    }

    private fun uploadSpeedReport(opener: AppAuto.Opener): UploadResult {
        val host = "speed.cloudflare.com"
        val size = 256 * 1024
        val payload = ByteArray(size).also { SecureRandom().nextBytes(it) }
        val started = System.nanoTime()
        var sent = 0
        var status: Int? = null
        var socket: java.net.Socket? = null
        return try {
            val ip = java.net.InetAddress.getAllByName(host).filterIsInstance<java.net.Inet4Address>()
                .firstOrNull()?.hostAddress ?: throw java.net.UnknownHostException("$host не вернул IPv4")
            val activeSocket = opener.open(ip, host, 443, 6_000)
            socket = activeSocket
            activeSocket.soTimeout = 10_000
            val out = activeSocket.getOutputStream()
            out.write(("POST /__up HTTP/1.1\r\nHost: $host\r\nContent-Type: application/octet-stream\r\n" +
                "Content-Length: $size\r\nUser-Agent: WilyScout-RouteComparison\r\nConnection: close\r\n\r\n")
                .toByteArray(Charsets.ISO_8859_1))
            out.write(payload)
            out.flush()
            sent = size
            val input = java.io.BufferedInputStream(activeSocket.getInputStream())
            fun readLine(): String {
                val bytes = java.io.ByteArrayOutputStream()
                while (bytes.size() < 8192) {
                    val b = input.read()
                    if (b < 0 || b == 10) break
                    if (b != 13) bytes.write(b)
                }
                return bytes.toString("ISO-8859-1")
            }
            val first = readLine()
            val code = first.split(' ').getOrNull(1)?.toIntOrNull()
            status = code
            while (readLine().isNotEmpty()) { /* consume response headers */ }
            val elapsed = ((System.nanoTime() - started) / 1_000_000L).coerceAtLeast(1L)
            val kbps = if (code != null && code in 200..399 && sent == size)
                SpeedTest.kbpsOf(sent.toLong(), elapsed) else null
            UploadResult(
                line = "Cloudflare upload (256 КиБ, IPv4): передано $sent из $size байт за ${elapsed} мс; " +
                    (kbps?.let { SpeedTest.human(it) } ?: "скорость не засчитана") + ", HTTP ${status ?: "нет ответа"}.",
                kbps = kbps, bytes = sent, ms = elapsed, httpStatus = status,
            )
        } catch (t: Throwable) {
            val elapsed = ((System.nanoTime() - started) / 1_000_000L).coerceAtLeast(1L)
            UploadResult(
                line = "Cloudflare upload (256 КиБ, IPv4): прервано после $sent байт за ${elapsed} мс; ${t.javaClass.simpleName}: ${t.message.orEmpty().take(100)}.",
                kbps = null, bytes = sent, ms = elapsed, httpStatus = status,
            )
        } finally {
            runCatching { socket?.close() }
        }
    }

    /** Full direct-network audit: DNS comparison, whitelist signals/site controls, then a 64 KiB upload. */
    fun globalReport(progress: (String) -> Unit = {}): List<String> {
        val lines = mutableListOf<String>()
        fun section(title: String, report: () -> List<String>) {
            progress(title)
            lines += ""
            lines += "══ $title ══"
            report().forEach { line ->
                lines += line
                progress(line)
            }
        }
        section("DNS: системный ответ и два DoH-контроля") { dnsReport() }
        section("Сайты и признаки белых списков") { whitelistReport(progress) }
        section("Отправка контрольных 64 КБ") { uploadReport() }
        return lines
    }

    /** Run the existing whitelist heuristic plus real HTTPS controls from both comparison groups. */
    fun whitelistReport(progress: (String) -> Unit = {}): List<String> {
        val probe = ResourceProber()
        val results = probe.checkParallel(cidrTargets.map { it.check }, "default")
        val lines = mutableListOf("Сравнение HTTPS-контролей (проверки идут напрямую, без VPN):")
        val grouped = cidrTargets.zip(results).groupBy { it.first.group }
        grouped.forEach { (group, rows) ->
            val ok = rows.count { it.second.ok }
            lines += "$group: доступно $ok из ${rows.size}."
            rows.forEach { (target, result) ->
                val status = result.status?.let { "HTTP $it" } ?: result.errorClass ?: "нет ответа"
                lines += "• ${target.check.name}: $status${result.elapsedMs.takeIf { it > 0 }?.let { " · ${it} мс" }.orEmpty()}"
            }
        }

        progress("Контрольные HTTPS-сайты проверены; проверяю дополнительные признаки белых списков")
        val detector = WhitelistDetector.detect(NetSettings(connectTimeoutMs = 3000), object : ProgressSink {
            override fun log(message: String) = progress(message)
        })
        val label = when (detector.status) {
            dev.warpscout.core.tune.WhitelistStatus.SUSPECTED -> "контрольные сигналы похожи на режим белых списков"
            dev.warpscout.core.tune.WhitelistStatus.INACTIVE -> "характерный рисунок белых списков не выявлен"
            dev.warpscout.core.tune.WhitelistStatus.CONTROLS_UNREACHABLE -> "контрольные узлы не ответили; возможно, нет обычного доступа или недоступны сами узлы"
            dev.warpscout.core.tune.WhitelistStatus.UNCLEAR -> "результаты неоднозначны"
        }
        lines += ""
        lines += "Сводка WilyScout: $label."
        lines += "Контрольные TCP-проверки: белые домены ${if (detector.tcpWhitelistOk) "доступны" else "не ответили"}; " +
            "иностранный TCP ${if (detector.tcpForeignOk) "доступен" else "не ответил"}; " +
            "UDP-проба ${if (detector.udpCloudflareOk) "получила ответ" else "молчит"}; " +
            "CAPTCHA-признак ${if (detector.captchaGate) "есть" else "не замечен"}."
        lines += detector.notes
        lines += "Это эвристика, не доказательство фильтрации. Молчание UDP-пробы не доказывает блокировку; итог сверяйте с реальным WG-подбором."
        return lines
    }
}
