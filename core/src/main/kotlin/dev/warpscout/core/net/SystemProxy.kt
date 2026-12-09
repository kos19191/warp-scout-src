package dev.warpscout.core.net

import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ProxySelector
import java.net.URI

/**
 * Системный прокси для запросов наружу (ключи WARP, обновления, проверки).
 *
 * Зачем (1.10.75). В сети с обязательным прокси (офис, корпоративный Wi-Fi) все зеркала ключей
 * `*.warp-api.cfd` недоступны напрямую: приложение получало пустой аккаунт, уходило в эвристику и
 * падало (в 1.10.73 — `ArrayIndexOutOfBoundsException` внутри X25519). Пользователь видел «не
 * запускается», хотя на самом деле не было ключа.
 *
 * Порядок поиска: переменные окружения (`HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY` + `NO_PROXY`) →
 * `ProxySelector` JVM. В Windows селектор читает настройки системы (реестр/WinHTTP), если процесс
 * запущен с `-Djava.net.useSystemProxies=true` — этот флаг ставим в `jvmArgs` десктопа.
 */
object SystemProxy {

    /** Прокси для [uri] или null, если ходить надо напрямую. */
    fun forUri(uri: URI): Proxy? {
        val host = uri.host ?: return null
        envProxy(uri.scheme ?: "http", host)?.let { return it }
        val selector = runCatching { ProxySelector.getDefault() }.getOrNull() ?: return null
        val chosen = runCatching { selector.select(uri)?.firstOrNull() }.getOrNull() ?: return null
        if (chosen.type() == Proxy.Type.DIRECT) return null
        val address = chosen.address() as? InetSocketAddress ?: return null
        if (address.isUnresolved) return null
        if (bypassed(host)) return null
        return chosen
    }

    /** Человеческая подпись прокси для журнала: «HTTP 10.0.0.1:3128» или null. */
    fun describe(uri: URI): String? = forUri(uri)?.let { p ->
        val addr = p.address() as? InetSocketAddress ?: return@let null
        "${p.type()} ${addr.hostString}:${addr.port}"
    }

    private fun envProxy(scheme: String, host: String): Proxy? {
        val https = scheme.equals("https", ignoreCase = true)
        val names = if (https) {
            listOf("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy")
        } else {
            listOf("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy")
        }
        for (name in names) {
            val raw = System.getenv(name)?.trim()?.takeIf { it.isNotEmpty() } ?: continue
            val (proxyHost, port) = parse(raw) ?: continue
            if (bypassed(host)) continue
            return Proxy(Proxy.Type.HTTP, InetSocketAddress(proxyHost, port))
        }
        return null
    }

    /** `http://user:pass@host:3128` → (host, 3128). Без порта — 8080, как у curl. */
    private fun parse(raw: String): Pair<String, Int>? {
        var text = raw.substringAfter("://", raw).substringBefore('/')
        text = text.substringAfter('@', text)
        if (text.isBlank()) return null
        val host = text.substringBefore(':')
        if (host.isBlank()) return null
        val port = text.substringAfter(':', "").toIntOrNull() ?: 8080
        if (port !in 1..65535) return null
        return host to port
    }

    /** `NO_PROXY=localhost,10.0.0.0/8,.corp.local` — простые случаи: суффикс домена и точный хост. */
    private fun bypassed(host: String): Boolean {
        val raw = (System.getenv("NO_PROXY") ?: System.getenv("no_proxy"))?.trim() ?: return false
        if (raw == "*") return true
        val h = host.lowercase()
        return raw.split(',', ' ', ';').any { entry ->
            val e = entry.trim().lowercase().removePrefix(".")
            if (e.isEmpty()) return@any false
            h == e || h.endsWith(".$e")
        }
    }
}
