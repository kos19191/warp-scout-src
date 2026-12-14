package dev.warpscout.app

import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.security.SecureRandom
import libXray.DialerController
import libXray.LibXray
import org.json.JSONArray
import org.json.JSONObject

/**
 * Process-wide Xray instance. Callers own sessions by token and must stop them when their VPN
 * session ends. A failed start never returns endpoints. No credentials or native errors are logged.
 * VPN sessions use this runtime for explicitly assigned REALITY profiles. Automatic search does not.
 */
object XrayRuntime {
    data class Endpoint(val port: Int, val username: String, val password: String)
    class Session internal constructor(
        internal val token: Any,
        val endpoints: Map<String, Endpoint>,
        internal val protectCalls: java.util.concurrent.atomic.AtomicInteger,
        internal val protectFailures: java.util.concurrent.atomic.AtomicInteger,
    )

    private val lock = Any()
    private var active: Any? = null
    private val denyController = object : DialerController {
        override fun protectFd(fd: Long): Boolean = false
    }
    // libXray appends controllers; registering a deny controller on stop permanently blocks
    // every later dial in this process. Register one stable controller and switch its delegate.
    @Volatile private var controllerDelegate: DialerController = denyController
    private var controllerRegistered = false
    private val processController = object : DialerController {
        override fun protectFd(fd: Long): Boolean = controllerDelegate.protectFd(fd)
    }

    // Called only while holding lock. The deny delegate remains in place outside a session.
    private fun useController(controller: DialerController) {
        if (!controllerRegistered) {
            LibXray.registerDialerController(processController)
            controllerRegistered = true
        }
        controllerDelegate = controller
    }

    /** Each key is a profile id, each value a VLESS/REALITY share link. */
    fun start(links: Map<String, String>, diagnosticLog: String? = null, protect: (Int) -> Boolean): Session = synchronized(lock) {
        require(links.isNotEmpty() && links.size <= 16 && links.keys.none { it.isBlank() })
        check(active == null) { "Xray уже занят другой сессией" }
        val state = request("getXrayState", JSONObject())
        // running=false is omitted by the upstream Go JSON encoder (omitempty).
        val stateData = state.optJSONObject("data")
        check(state.optBoolean("success", false) && stateData != null && !stateData.optBoolean("running", false)) {
            "Xray занят или его состояние неизвестно"
        }
        val reservations = ArrayList<ServerSocket>()
        var controllerInstalled = false
        try {
            val endpoints = LinkedHashMap<String, Endpoint>()
            val inbounds = JSONArray()
            val outbounds = JSONArray()
            val rules = JSONArray()
            links.entries.forEachIndexed { i, (id, link) ->
                val outbound = XrayLinks.outbound(link)
                val reservation = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
                reservations.add(reservation)
                val endpoint = Endpoint(reservation.localPort, randomSecret(), randomSecret())
                endpoints[id] = endpoint
                val inputTag = "in-$i"
                val outputTag = "out-$i"
                outbound.put("tag", outputTag)
                outbounds.put(outbound)
                inbounds.put(JSONObject().put("tag", inputTag).put("listen", "127.0.0.1")
                    .put("port", endpoint.port).put("protocol", "socks")
                    .put("settings", JSONObject().put("auth", "password").put("udp", false)
                        .put("accounts", JSONArray().put(JSONObject().put("user", endpoint.username).put("pass", endpoint.password)))))
                rules.put(JSONObject().put("type", "field").put("inboundTag", JSONArray().put(inputTag)).put("outboundTag", outputTag))
            }
            // Outbound errors are emitted at info level by Xray; warnings alone miss them.
            // This is enabled only for the app-private, short-lived manual diagnostic.
            val logging = JSONObject().put("access", "none")
                .put("loglevel", if (diagnosticLog == null) "none" else "info")
            if (diagnosticLog != null) logging.put("error", diagnosticLog)
            val config = JSONObject().put("log", logging)
                .put("inbounds", inbounds).put("outbounds", outbounds)
                .put("routing", JSONObject().put("rules", rules))
            val protectCalls = java.util.concurrent.atomic.AtomicInteger()
            val protectFailures = java.util.concurrent.atomic.AtomicInteger()
            val controller = object : DialerController {
                override fun protectFd(fd: Long): Boolean {
                    protectCalls.incrementAndGet()
                    val ok = fd >= 0 && fd <= Int.MAX_VALUE && runCatching { protect(fd.toInt()) }.getOrDefault(false)
                    if (!ok) protectFailures.incrementAndGet()
                    return ok
                }
            }
            useController(controller)
            controllerInstalled = true
            LibXray.setDNS(controller, "1.1.1.1:53")
            // Xray binds the ports itself; a competing process may take one in this interval.
            // A bind failure aborts the whole session and callers must keep traffic blocked.
            // Credentials restrict use of a running Xray listener, but do not authenticate a
            // different process impersonating a stopped server.
            reservations.forEach { it.close() }
            val payload = JSONObject().put("xrayJson", config.toString())
            if (!invoke("runXray", payload)) throw IOException("Не удалось запустить Xray")
            val token = Any()
            active = token
            Session(token, endpoints.toMap(), protectCalls, protectFailures)
        } catch (_: Throwable) {
            if (controllerInstalled) {
                runCatching { LibXray.resetDNS() }
                controllerDelegate = denyController
            }
            throw IOException("Не удалось подготовить Xray")
        } finally {
            reservations.forEach { runCatching { it.close() } }
        }
    }

    /** Run the upstream outbound probe without a managed core or local SOCKS listener. */
    fun probeOutbound(outbound: JSONObject): String = synchronized(lock) {
        if (active != null) return@synchronized "Штатная проверка Xray: пропущена, движок занят."
        try {
            val state = request("getXrayState", JSONObject())
            val data = state.optJSONObject("data")
            if (!state.optBoolean("success", false) || data == null || data.optBoolean("running", false)) {
                return@synchronized "Штатная проверка Xray: пропущена, движок занят или его состояние неизвестно."
            }
            // The caller requires all VPNs to be off. Match the regular probe's dialer and DNS.
            val controller = object : DialerController {
                override fun protectFd(fd: Long): Boolean = fd >= 0 && fd <= Int.MAX_VALUE
            }
            try {
                useController(controller)
                LibXray.setDNS(controller, "1.1.1.1:53")
                val config = JSONObject().put("outbounds", JSONArray().put(outbound))
                val payload = JSONObject().put("configs", JSONArray().put(JSONObject().put("xrayJson", config.toString())))
                    .put("timeout", 12).put("url", "https://one.one.one.one/cdn-cgi/trace")
                val response = request("pingBatch", payload)
                val result = response.optJSONObject("data")?.optJSONArray("results")?.optJSONObject(0)
                when {
                    !response.optBoolean("success", false) || result == null ->
                        "Штатная проверка Xray: не удалось выполнить запрос движка."
                    result.optBoolean("success", false) ->
                        "Штатная проверка Xray без SOCKS: сайт ответил (${result.optLong("delay")} мс)."
                    result.optLong("delay") == 11000L ->
                        "Штатная проверка Xray без SOCKS: превышено время ожидания."
                    else -> "Штатная проверка Xray без SOCKS: сайт не ответил; причина не определена."
                }
            } finally {
                runCatching { LibXray.resetDNS() }
                controllerDelegate = denyController
            }
        } catch (_: Throwable) {
            // Native error strings can contain endpoint and credential data.
            "Штатная проверка Xray: не удалось выполнить запрос движка."
        }
    }

    /** A stale session cannot stop a newer one. */
    fun stop(session: Session): Boolean = synchronized(lock) {
        if (active !== session.token) return@synchronized false
        try {
            // Keep the token if stop fails: do not start another core in an unknown state.
            val stopped = invoke("stopXray", JSONObject())
            if (stopped) active = null
            stopped
        } finally {
            runCatching { LibXray.resetDNS() }
            controllerDelegate = denyController
        }
    }

    private fun randomSecret(): String {
        val bytes = ByteArray(24)
        SecureRandom().nextBytes(bytes)
        return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    }

    private fun invoke(method: String, payload: JSONObject): Boolean =
        request(method, payload).optBoolean("success", false)

    private fun request(method: String, payload: JSONObject): JSONObject {
        val req = JSONObject().put("apiVersion", 3).put("method", method).put("payload", payload)
        return JSONObject(LibXray.invoke(req.toString()))
    }
}
