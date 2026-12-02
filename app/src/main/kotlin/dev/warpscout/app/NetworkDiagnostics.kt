package dev.warpscout.app

import dev.warpscout.core.model.ResourceCheck
import dev.warpscout.core.net.DnsInspector
import dev.warpscout.core.net.ResourceProber
import dev.warpscout.core.net.NetSettings
import dev.warpscout.core.tune.ProgressSink
import dev.warpscout.core.tune.WhitelistDetector
import java.net.HttpURLConnection
import java.net.URL
import java.security.SecureRandom

/** On-demand, underlay diagnostics: descriptive evidence only; never selects a tunnel automatically. */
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
