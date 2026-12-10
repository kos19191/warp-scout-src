package dev.warpscout.core.net

import dev.warpscout.core.model.ResourceResult

/**
 * Объяснение проверки сайтов: не «открылось 8 из 10», а что именно не открылось и почему.
 *
 * Повод (1.10.71): в журнале «Проверка сайтов: открылось 8 из 10 · DNS чистый» — и всё. Какой сайт
 * не открылся и отчего (таймаут, RST, HTTP-код, отравленный DNS) — не видно ни в журнале, ни на
 * экране. Пользователь спрашивает «почему не работает YouTube», а приложение отвечает цифрой.
 *
 * Здесь только слова: проверки выполняет [ResourceProber], подмена DNS — [DnsInspector].
 */
object SiteCheckReport {

    /** Причина отказа одним-двумя словами: по ней уже понятно, куда смотреть. */
    fun reason(result: ResourceResult): String {
        if (result.ok) return "ок"
        val status = result.status
        if (status != null && status > 0) return "HTTP $status"
        val err = result.errorClass.orEmpty()
        val text = when {
            err.contains("Timeout", ignoreCase = true) -> "таймаут"
            err.contains("UnknownHost", ignoreCase = true) -> "имя не разрешилось (DNS)"
            err.contains("SSL", ignoreCase = true) || err.contains("Handshake", ignoreCase = true) ->
                "TLS не прошёл (обрыв)"
            err.contains("Refused", ignoreCase = true) -> "соединение отклонено"
            err.contains("NoRoute", ignoreCase = true) || err.contains("Unreachable", ignoreCase = true) ->
                "нет маршрута"
            err.contains("reset", ignoreCase = true) || err.contains("reset by peer", ignoreCase = true) ->
                "соединение сброшено"
            err.isNotBlank() -> err
            result.detail.isNotBlank() -> result.detail
            else -> "нет ответа"
        }
        return if (result.detail.isNotBlank() && !text.contains(result.detail)) "$text · ${result.detail}" else text
    }

    /** «Проверка сайтов: открылось 8 из 10 · не открылось: YouTube — таймаут, X — HTTP 403». */
    fun line(results: List<ResourceResult>, limit: Int = 6): String {
        if (results.isEmpty()) return "Проверка сайтов: проверять нечего"
        val okCount = results.count { it.ok }
        val head = "Проверка сайтов: открылось $okCount из ${results.size}"
        val failed = results.filter { !it.ok }
        if (failed.isEmpty()) return head
        val shown = failed.take(limit).joinToString(", ") { "${it.check.name} — ${reason(it)}" }
        val more = if (failed.size > limit) " и ещё ${failed.size - limit}" else ""
        return "$head · не открылось: $shown$more"
    }

    /**
     * «youtube.com → системный 82.112.1.1, DoH 142.250.1.1 · подмена DNS» — или, если адрес
     * отвечает, «отличается от DoH (у Google/Cloudflare это норма — балансировка)».
     *
     * Разница важна: у крупных CDN системный и DoH-ответы почти всегда разные, и раньше это
     * писалось как «подмена DNS» с предупреждением — ложная тревога на ровном месте.
     */
    fun dnsLine(check: DnsCheck): String {
        val sys = check.system.take(3).joinToString(", ").ifBlank { "нет ответа" }
        val doh = (check.cloudflareDoH + check.googleDoH).distinct().take(3).joinToString(", ").ifBlank { "нет ответа" }
        val verdict = when {
            check.poisoned -> "подмена DNS: адрес провайдера не отвечает"
            check.suspicious -> "отличается от DoH (для крупных CDN это норма — балансировка)"
            else -> "совпадает с DoH"
        }
        return "${check.domain} → системный $sys, DoH $doh · $verdict"
    }
}
