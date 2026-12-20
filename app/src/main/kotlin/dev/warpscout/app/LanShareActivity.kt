package dev.warpscout.app

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Color
import android.graphics.Typeface
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.text.method.HideReturnsTransformationMethod
import android.text.method.PasswordTransformationMethod
import android.view.View
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import com.google.android.material.button.MaterialButton
import dev.warpscout.app.databinding.ActivityLanShareBinding
import dev.warpscout.app.status.LanProxyStatusStore
import dev.warpscout.app.status.TunnelStatusBus
import dev.warpscout.core.lan.LanClientStat
import dev.warpscout.core.lan.LanProxyConfig
import dev.warpscout.core.lan.LanProxyStatus
import dev.warpscout.core.lan.QrCode
import java.net.Inet4Address
import java.net.NetworkInterface
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Экран настройки и мониторинга локальной раздачи трафика в LAN / по Wi-Fi (SOCKS5 + HTTP/PAC).
 * Весь дисковый и сетевой ввод-вывод выполняется на фоновом потоке.
 */
class LanShareActivity : AppCompatActivity() {

    private lateinit var binding: ActivityLanShareBinding
    private lateinit var prefs: Prefs
    private val tunnel by lazy { TunnelFactory.create(this) }
    private val mainHandler = Handler(Looper.getMainLooper())
    private val io = Executors.newSingleThreadExecutor { r ->
        Thread(r, "warpscout-lan-ui").apply { isDaemon = true }
    }
    private val pollBusy = AtomicBoolean(false)

    private var suppressListeners = false
    private var showPassword = false
    private var qrTab = TAB_TG
    private var ipCandidates: List<IpCandidate> = emptyList()
    private var selectedIp: String = ""
    private var lastStatus: LanProxyStatus = LanProxyStatus()
    private var lastTunnelUp: Boolean = false
    private var lastQrUrl: String? = null
    private var lastQrBitmap: Bitmap? = null
    private var visible = false

    private data class IpCandidate(val ip: String, val iface: String, val rank: Int) {
        fun label(): String = "$ip ($iface)"
    }

    private val pollTask = object : Runnable {
        override fun run() {
            if (!visible) return
            refreshStatusAsync()
            mainHandler.postDelayed(this, POLL_INTERVAL_MS)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        val designKind = runCatching { Prefs(this).design }.getOrDefault(Prefs.DESIGN_CLASSIC)
        if (designKind != Prefs.DESIGN_CLASSIC) {
            runCatching { setTheme(Design.theme(this, designKind)) }
        }
        runCatching { Lang.applyFromPrefs(this) }
        super.onCreate(savedInstanceState)

        binding = ActivityLanShareBinding.inflate(layoutInflater)
        setContentView(binding.root)

        prefs = Prefs(this)
        prefs.ensureLanCredentials()

        setupSpinners()
        loadFormFromPrefs()
        setupListeners()
        updateQrTabsUi()
        refreshIpsAsync()
        refreshStatusAsync()
    }

    override fun onResume() {
        super.onResume()
        visible = true
        mainHandler.removeCallbacks(pollTask)
        mainHandler.post(pollTask)
    }

    override fun onPause() {
        visible = false
        mainHandler.removeCallbacks(pollTask)
        super.onPause()
    }

    override fun onDestroy() {
        visible = false
        mainHandler.removeCallbacksAndMessages(null)
        runCatching { io.shutdownNow() }
        super.onDestroy()
    }

    /** Выходы, доступные в этой сборке: позиция в выпадающем списке -> значение EXIT_* (Opera нет). */
    private val lanExitValues = listOf(
        LanProxyConfig.EXIT_AUTO,
        LanProxyConfig.EXIT_WARP,
        LanProxyConfig.EXIT_SECOND,
    )

    private fun setupSpinners() {
        val modeLabels = listOf(
            getString(R.string.lan_mode_config),
            getString(R.string.lan_mode_all),
        )
        binding.spinnerLanMode.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, modeLabels)

        val exitLabels = listOf(
            getString(R.string.lan_exit_auto),
            getString(R.string.lan_exit_warp),
            getString(R.string.lan_exit_second),
        )
        binding.spinnerLanExit.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, exitLabels)
    }

    private fun loadFormFromPrefs() {
        suppressListeners = true
        try {
            binding.switchLanEnabled.isChecked = prefs.lanProxyEnabled
            binding.spinnerLanMode.setSelection(LanProxyConfig.normalizeMode(prefs.lanProxyMode))
            val exitIdx = lanExitValues.indexOf(LanProxyConfig.normalizeExit(prefs.lanProxyExit)).coerceAtLeast(0)
            binding.spinnerLanExit.setSelection(exitIdx)
            binding.editLanSocksPort.setText(prefs.lanProxySocksPort.toString())
            binding.editLanHttpPort.setText(prefs.lanProxyHttpPort.toString())
            binding.switchLanNoAuth.isChecked = prefs.lanProxyNoAuth
            binding.editLanUser.setText(prefs.lanProxyUser)
            binding.editLanPass.setText(prefs.lanProxyPass)
            binding.switchLanOnly.isChecked = prefs.lanProxyLanOnly
            binding.switchLanStrictTun.isChecked = prefs.lanProxyStrictTun
            updateAuthBoxState()
            applyPasswordVisibility()
        } finally {
            suppressListeners = false
        }
    }

    private fun setupListeners() {
        binding.btnLanBack.setOnClickListener { finish() }

        binding.switchLanEnabled.setOnCheckedChangeListener { _, isChecked ->
            if (suppressListeners) return@setOnCheckedChangeListener
            if (isChecked && !saveFormToPrefs(silent = true)) {
                suppressListeners = true
                binding.switchLanEnabled.isChecked = false
                suppressListeners = false
                return@setOnCheckedChangeListener
            }
            prefs.lanProxyEnabled = isChecked
            applyToService()
            renderStatus()
        }

        binding.switchLanNoAuth.setOnCheckedChangeListener { _, _ ->
            if (suppressListeners) return@setOnCheckedChangeListener
            updateAuthBoxState()
        }

        binding.btnLanTogglePass.setOnClickListener {
            showPassword = !showPassword
            applyPasswordVisibility()
            renderQr()
        }

        binding.btnLanRegenCreds.setOnClickListener {
            prefs.regenerateLanProxyCredentials()
            binding.editLanUser.setText(prefs.lanProxyUser)
            binding.editLanPass.setText(prefs.lanProxyPass)
            renderQr()
            if (prefs.lanProxyEnabled) applyToService()
            Toast.makeText(this, getString(R.string.lan_share_creds_updated), Toast.LENGTH_SHORT).show()
        }

        binding.btnLanApply.setOnClickListener {
            if (saveFormToPrefs(silent = false)) {
                applyToService()
                renderQr()
                renderStatus()
                Toast.makeText(this, getString(R.string.lan_share_applied), Toast.LENGTH_SHORT).show()
            }
        }

        binding.btnLanRefreshIp.setOnClickListener { refreshIpsAsync() }
        binding.btnLanHotspot.setOnClickListener { openHotspotSettings() }
        binding.btnLanTestProxy.setOnClickListener { testLocalProxyAsync() }

        binding.spinnerLanIp.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) {
                selectedIp = ipCandidates.getOrNull(position)?.ip.orEmpty()
                renderQr()
                renderStatus()
            }

            override fun onNothingSelected(parent: AdapterView<*>?) {}
        }

        val tabClick = { tab: Int ->
            qrTab = tab
            updateQrTabsUi()
            renderQr()
        }
        binding.btnQrTabTg.setOnClickListener { tabClick(TAB_TG) }
        binding.btnQrTabSocks.setOnClickListener { tabClick(TAB_SOCKS) }
        binding.btnQrTabHttp.setOnClickListener { tabClick(TAB_HTTP) }
        binding.btnQrTabPac.setOnClickListener { tabClick(TAB_PAC) }
        binding.btnQrTabWeb.setOnClickListener { tabClick(TAB_WEB) }

        binding.btnLanCopyUrl.setOnClickListener {
            val url = currentShareUrl()
            if (url.isNullOrEmpty()) {
                Toast.makeText(this, getString(R.string.lan_share_no_url), Toast.LENGTH_SHORT).show()
            } else {
                copyText("WilyScout LAN", url)
            }
        }

        binding.btnLanCopyAll.setOnClickListener {
            val ip = activeIpOrPlaceholder()
            val cfg = currentSavedConfig()
            val text = buildString {
                appendLine("IP: $ip")
                if (cfg.socksPort > 0) appendLine("SOCKS5: $ip:${cfg.socksPort}")
                if (cfg.httpPort > 0) {
                    appendLine("HTTP: $ip:${cfg.httpPort}")
                    appendLine("PAC: ${LanProxyConfig.pacUrl(ip, cfg.httpPort)}")
                    appendLine("Page: ${LanProxyConfig.webUrl(ip, cfg.httpPort)}")
                }
                if (cfg.noAuth) {
                    appendLine("Auth: off")
                } else {
                    appendLine("User: ${cfg.username}")
                    appendLine("Password: ${cfg.password}")
                }
            }.trimEnd()
            copyText("WilyScout LAN", text)
        }

        binding.btnLanResetStats.setOnClickListener {
            io.execute {
                runCatching { tunnel.resetLanProxyStats() }
                mainHandler.postDelayed({ if (visible) refreshStatusAsync() }, 250L)
            }
        }
    }

    private fun updateAuthBoxState() {
        val open = binding.switchLanNoAuth.isChecked
        binding.lanAuthBox.visibility = if (open) View.GONE else View.VISIBLE
    }

    private fun applyPasswordVisibility() {
        binding.editLanPass.transformationMethod =
            if (showPassword) HideReturnsTransformationMethod.getInstance()
            else PasswordTransformationMethod.getInstance()
        binding.editLanPass.setSelection(binding.editLanPass.text?.length ?: 0)
        binding.btnLanTogglePass.setText(
            if (showPassword) R.string.lan_share_hide_pass else R.string.lan_share_show_pass
        )
    }

    private fun saveFormToPrefs(silent: Boolean): Boolean {
        val socks = binding.editLanSocksPort.text?.toString()?.trim()?.toIntOrNull()
        val http = binding.editLanHttpPort.text?.toString()?.trim()?.toIntOrNull()
        if (socks == null || http == null) {
            showFormError(getString(R.string.lan_share_err_port_nan))
            return false
        }
        val portErr = LanProxyConfig.validatePorts(socks, http)
        if (portErr != null) {
            showFormError(portErr)
            return false
        }
        val noAuth = binding.switchLanNoAuth.isChecked
        val user = binding.editLanUser.text?.toString()?.trim().orEmpty()
        val pass = binding.editLanPass.text?.toString()?.trim().orEmpty()
        if (!noAuth && user.isEmpty() && pass.isEmpty()) {
            showFormError(getString(R.string.lan_share_err_empty_auth))
            return false
        }
        if (':' in user) {
            showFormError(getString(R.string.lan_share_err_user_colon))
            return false
        }
        if (!silent) binding.textLanFormError.visibility = View.GONE
        binding.textLanFormError.visibility = View.GONE

        prefs.lanProxySocksPort = socks
        prefs.lanProxyHttpPort = http
        prefs.lanProxyNoAuth = noAuth
        prefs.lanProxyUser = user
        prefs.lanProxyPass = pass
        prefs.lanProxyMode = binding.spinnerLanMode.selectedItemPosition
        prefs.lanProxyExit = lanExitValues.getOrElse(binding.spinnerLanExit.selectedItemPosition) { LanProxyConfig.EXIT_AUTO }
        prefs.lanProxyLanOnly = binding.switchLanOnly.isChecked
        prefs.lanProxyStrictTun = binding.switchLanStrictTun.isChecked
        return true
    }

    private fun showFormError(msg: String) {
        binding.textLanFormError.text = msg
        binding.textLanFormError.visibility = View.VISIBLE
    }

    private fun applyToService() {
        io.execute {
            runCatching { tunnel.reloadLanProxy() }
            mainHandler.postDelayed({ if (visible) refreshStatusAsync() }, 350L)
            mainHandler.postDelayed({ if (visible) refreshStatusAsync() }, 1_000L)
        }
    }

    private fun refreshIpsAsync() {
        io.execute {
            val found = findLanCandidates()
            mainHandler.post {
                if (isFinishing || isDestroyed) return@post
                val prev = selectedIp
                ipCandidates = found
                val labels = if (found.isEmpty()) {
                    listOf(getString(R.string.lan_share_no_ip))
                } else {
                    found.map { it.label() }
                }
                binding.spinnerLanIp.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, labels)
                val idx = found.indexOfFirst { it.ip == prev }.takeIf { it >= 0 } ?: 0
                if (found.isNotEmpty()) {
                    binding.spinnerLanIp.setSelection(idx)
                    selectedIp = found[idx].ip
                } else {
                    selectedIp = ""
                }
                renderQr()
                renderStatus()
            }
        }
    }

    private fun refreshStatusAsync() {
        if (!pollBusy.compareAndSet(false, true)) return
        val app = applicationContext
        io.execute {
            try {
                val st = LanProxyStatusStore.read(app)
                val tUp = runCatching { TunnelStatusBus.read(app)?.up == true }.getOrDefault(false)
                mainHandler.post {
                    if (isFinishing || isDestroyed) return@post
                    lastStatus = st
                    lastTunnelUp = tUp
                    renderStatus()
                }
            } finally {
                pollBusy.set(false)
            }
        }
    }

    private fun renderStatus() {
        val enabled = prefs.lanProxyEnabled
        val st = lastStatus
        binding.textLanStatus.text = when {
            !enabled -> getString(R.string.lan_share_status_off)
            st.error.isNotEmpty() -> getString(R.string.lan_share_status_error, st.error)
            st.running -> {
                val ports = listOfNotNull(
                    if (st.socksPort > 0) "SOCKS5 :${st.socksPort}" else null,
                    if (st.httpPort > 0) "HTTP/PAC :${st.httpPort}" else null,
                ).joinToString(" · ")
                getString(R.string.lan_share_status_running, ports)
            }
            !lastTunnelUp -> getString(R.string.lan_share_status_waiting_vpn)
            else -> getString(R.string.lan_share_status_starting)
        }

        if (st.running || st.totalConnections > 0L) {
            binding.textLanStats.text = getString(
                R.string.lan_share_stats_fmt,
                st.activeConnections,
                st.totalConnections,
                formatBytes(st.bytesUp),
                formatBytes(st.bytesDown),
                st.proxyDomains,
                st.directDomains,
                st.secondDomains,
            )
            binding.textLanStats.visibility = View.VISIBLE
        } else {
            binding.textLanStats.visibility = View.GONE
        }

        val warnings = ArrayList<String>()
        if (enabled && ipCandidates.isEmpty()) {
            warnings.add(getString(R.string.lan_warn_no_ip))
        }
        if (enabled && prefs.lanProxyNoAuth) {
            warnings.add(getString(R.string.lan_warn_no_auth))
        }
        if (prefs.lanProxyMode == LanProxyConfig.MODE_CONFIG) {
            warnings.add(getString(R.string.lan_warn_mode_config_direct))
        }
        if (enabled && st.running && prefs.lanProxyExit == LanProxyConfig.EXIT_OPERA && !st.operaReady) {
            warnings.add(getString(R.string.lan_warn_opera_not_ready))
        }
        if (enabled && st.running && prefs.lanProxyExit == LanProxyConfig.EXIT_SECOND && !st.secondReady) {
            warnings.add(getString(R.string.lan_warn_second_not_ready))
        }
        if (enabled && st.running && !st.fullTunnel && prefs.lanProxyMode == LanProxyConfig.MODE_ALL &&
            prefs.lanProxyExit != LanProxyConfig.EXIT_OPERA
        ) {
            warnings.add(getString(R.string.lan_warn_partial_tun))
        }
        if (warnings.isEmpty()) {
            binding.textLanWarning.visibility = View.GONE
        } else {
            binding.textLanWarning.text = warnings.joinToString("\n")
            binding.textLanWarning.visibility = View.VISIBLE
        }

        val httpPort = prefs.lanProxyHttpPort
        val socksPort = prefs.lanProxySocksPort
        binding.textLanSetupNote.text = when {
            selectedIp.isNotEmpty() && httpPort > 0 ->
                getString(R.string.lan_share_setup_note_ip, "$selectedIp:$httpPort", LanProxyConfig.pacUrl(selectedIp, httpPort))
            selectedIp.isNotEmpty() && socksPort > 0 ->
                getString(R.string.lan_share_setup_note_socks, "$selectedIp:$socksPort")
            else -> getString(R.string.lan_share_setup_note)
        }

        renderClients(st.clients)
    }

    private fun testLocalProxyAsync() {
        val ip = selectedIp.trim()
        val st = lastStatus
        if (!prefs.lanProxyEnabled || !st.running || ip.isEmpty()) {
            binding.textLanTestResult.text = getString(R.string.lan_share_test_not_ready)
            binding.textLanTestResult.visibility = View.VISIBLE
            return
        }
        val httpPort = st.httpPort
        val socksPort = st.socksPort
        binding.btnLanTestProxy.isEnabled = false
        binding.textLanTestResult.text = getString(R.string.lan_share_test_running, ip)
        binding.textLanTestResult.visibility = View.VISIBLE
        io.execute {
            val parts = ArrayList<String>()
            if (httpPort > 0) {
                val res = runCatching {
                    val t0 = System.nanoTime()
                    java.net.Socket().use { s ->
                        s.soTimeout = 2_000
                        s.connect(java.net.InetSocketAddress(ip, httpPort), 2_000)
                        val req = "GET /proxy.pac HTTP/1.0\r\nHost: $ip:$httpPort\r\nConnection: close\r\n\r\n"
                        s.getOutputStream().write(req.toByteArray(Charsets.US_ASCII))
                        s.getOutputStream().flush()
                        val line = s.getInputStream().bufferedReader(Charsets.US_ASCII).readLine().orEmpty()
                        val ms = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
                        if (line.startsWith("HTTP/1.") && line.contains(" 200")) {
                            "HTTP/PAC ✓ ($ms ms)"
                        } else {
                            "HTTP/PAC ✗ (${line.ifBlank { "empty" }})"
                        }
                    }
                }.getOrElse { e ->
                    "HTTP/PAC ✗ (${e.javaClass.simpleName}: ${e.message.orEmpty().take(48)})"
                }
                parts.add(res)
            }
            if (socksPort > 0) {
                val res = runCatching {
                    val t0 = System.nanoTime()
                    java.net.Socket().use { s ->
                        s.soTimeout = 2_000
                        s.connect(java.net.InetSocketAddress(ip, socksPort), 2_000)
                        s.getOutputStream().write(byteArrayOf(0x05, 0x01, 0x00))
                        s.getOutputStream().flush()
                        val buf = ByteArray(2)
                        var got = 0
                        val inp = s.getInputStream()
                        while (got < 2) {
                            val n = inp.read(buf, got, 2 - got)
                            if (n < 0) break
                            got += n
                        }
                        val ms = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
                        if (got == 2 && buf[0].toInt() == 0x05) {
                            "SOCKS5 ✓ ($ms ms)"
                        } else {
                            "SOCKS5 ✗ (bad reply)"
                        }
                    }
                }.getOrElse { e ->
                    "SOCKS5 ✗ (${e.javaClass.simpleName}: ${e.message.orEmpty().take(48)})"
                }
                parts.add(res)
            }
            val summary = "$ip · " + parts.joinToString(" · ")
            mainHandler.post {
                if (isFinishing || isDestroyed) return@post
                binding.btnLanTestProxy.isEnabled = true
                binding.textLanTestResult.text = summary
                binding.textLanTestResult.visibility = View.VISIBLE
            }
        }
    }

    private fun renderClients(clients: List<LanClientStat>) {
        val box = binding.lanClientsContainer
        box.removeAllViews()
        if (clients.isEmpty()) {
            val tv = TextView(this).apply {
                text = getString(R.string.lan_share_clients_empty)
                textSize = 13f
                alpha = 0.7f
                setPadding(0, dp(4), 0, dp(4))
            }
            box.addView(tv)
            return
        }
        val now = System.currentTimeMillis()
        for (c in clients) {
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(0, dp(6), 0, dp(6))
            }
            val title = TextView(this).apply {
                typeface = Typeface.MONOSPACE
                textSize = 14f
                val badge = if (c.active > 0) "● " else "○ "
                val proto = if (c.lastProto.isNotEmpty()) " · ${c.lastProto}" else ""
                text = "$badge${c.ip}$proto"
            }
            val sub = TextView(this).apply {
                textSize = 12f
                alpha = 0.78f
                text = getString(
                    R.string.lan_share_client_row_fmt,
                    c.active,
                    c.total,
                    formatBytes(c.bytesUp),
                    formatBytes(c.bytesDown),
                    formatAgo(now - c.lastSeenMs),
                )
            }
            row.addView(title)
            row.addView(sub)
            box.addView(row)
        }
    }

    private fun updateQrTabsUi() {
        val tabs = listOf(
            TAB_TG to binding.btnQrTabTg,
            TAB_SOCKS to binding.btnQrTabSocks,
            TAB_HTTP to binding.btnQrTabHttp,
            TAB_PAC to binding.btnQrTabPac,
            TAB_WEB to binding.btnQrTabWeb,
        )
        for ((id, btn) in tabs) {
            styleTab(btn, id == qrTab)
        }
    }

    private fun styleTab(btn: MaterialButton, selected: Boolean) {
        btn.alpha = if (selected) 1.0f else 0.58f
        btn.strokeWidth = dp(if (selected) 2 else 1)
        btn.setTypeface(null, if (selected) Typeface.BOLD else Typeface.NORMAL)
    }

    private fun currentSavedConfig(): LanProxyConfig = LanProxyConfig(
        enabled = prefs.lanProxyEnabled,
        socksPort = prefs.lanProxySocksPort,
        httpPort = prefs.lanProxyHttpPort,
        username = prefs.lanProxyUser,
        password = prefs.lanProxyPass,
        noAuth = prefs.lanProxyNoAuth,
        mode = prefs.lanProxyMode,
        exit = prefs.lanProxyExit,
        lanOnly = prefs.lanProxyLanOnly,
        strictTunnel = prefs.lanProxyStrictTun,
    )

    private fun activeIpOrPlaceholder(): String = selectedIp.ifEmpty { "192.168.43.1" }

    private fun currentShareUrl(): String? {
        if (selectedIp.isEmpty()) return null
        val cfg = currentSavedConfig()
        val ip = selectedIp
        return when (qrTab) {
            TAB_TG -> if (cfg.socksPort > 0) LanProxyConfig.telegramUrl(ip, cfg.socksPort, cfg.username, cfg.password, cfg.noAuth) else null
            TAB_SOCKS -> if (cfg.socksPort > 0) LanProxyConfig.socksUrl(ip, cfg.socksPort, cfg.username, cfg.password, cfg.noAuth) else null
            TAB_HTTP -> if (cfg.httpPort > 0) LanProxyConfig.httpUrl(ip, cfg.httpPort, cfg.username, cfg.password, cfg.noAuth) else null
            TAB_PAC -> if (cfg.httpPort > 0) LanProxyConfig.pacUrl(ip, cfg.httpPort) else null
            TAB_WEB -> if (cfg.httpPort > 0) LanProxyConfig.webUrl(ip, cfg.httpPort) else null
            else -> null
        }
    }

    private fun renderQr() {
        val url = currentShareUrl()
        if (url.isNullOrEmpty()) {
            binding.imageLanQr.setImageDrawable(null)
            binding.textLanQrUrl.text = if (selectedIp.isEmpty()) {
                getString(R.string.lan_share_qr_no_ip)
            } else {
                getString(R.string.lan_share_qr_port_disabled)
            }
            return
        }
        val cfg = currentSavedConfig()
        binding.textLanQrUrl.text = if (showPassword || cfg.noAuth) url else LanProxyConfig.maskUrlSecret(url, cfg.password)
        if (url == lastQrUrl && lastQrBitmap != null) {
            binding.imageLanQr.setImageBitmap(lastQrBitmap)
            return
        }
        val bmp = runCatching { renderQrBitmap(url) }.getOrNull()
        if (bmp != null) {
            lastQrUrl = url
            lastQrBitmap = bmp
            binding.imageLanQr.setImageBitmap(bmp)
        } else {
            binding.imageLanQr.setImageDrawable(null)
            binding.textLanQrUrl.text = getString(R.string.lan_share_qr_too_long)
        }
    }

    private fun renderQrBitmap(text: String): Bitmap {
        val m = QrCode.encode(text)
        val qz = 4
        val dim = m.size + qz * 2
        val scale = (560 / dim).coerceIn(6, 16)
        val outSize = dim * scale
        val pixels = IntArray(outSize * outSize)
        pixels.fill(Color.WHITE)
        for (my in 0 until m.size) {
            for (mx in 0 until m.size) {
                if (!m.get(mx, my)) continue
                val startY = (my + qz) * scale
                val startX = (mx + qz) * scale
                for (dy in 0 until scale) {
                    val row = (startY + dy) * outSize + startX
                    for (dx in 0 until scale) {
                        pixels[row + dx] = Color.BLACK
                    }
                }
            }
        }
        return Bitmap.createBitmap(pixels, outSize, outSize, Bitmap.Config.RGB_565)
    }

    private fun openHotspotSettings() {
        val intents = listOf(
            Intent().setClassName("com.android.settings", "com.android.settings.TetherSettings"),
            Intent("android.settings.TETHER_SETTINGS"),
            Intent(Settings.ACTION_WIRELESS_SETTINGS),
            Intent(Settings.ACTION_WIFI_SETTINGS),
        )
        for (intent in intents) {
            if (runCatching { startActivity(intent) }.isSuccess) return
        }
        Toast.makeText(this, getString(R.string.lan_share_hotspot_failed), Toast.LENGTH_SHORT).show()
    }

    private fun copyText(label: String, text: String) {
        val cm = getSystemService(CLIPBOARD_SERVICE) as? ClipboardManager ?: return
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
        Toast.makeText(this, getString(R.string.lan_share_copied), Toast.LENGTH_SHORT).show()
    }

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density + 0.5f).toInt()

    private fun formatAgo(diffMs: Long): String {
        val sec = (diffMs / 1000L).coerceAtLeast(0L)
        return when {
            sec < 10 -> getString(R.string.lan_ago_now)
            sec < 60 -> getString(R.string.lan_ago_sec, sec)
            sec < 3600 -> getString(R.string.lan_ago_min, sec / 60)
            else -> getString(R.string.lan_ago_hr, sec / 3600)
        }
    }

    companion object {
        private const val TAB_TG = 0
        private const val TAB_SOCKS = 1
        private const val TAB_HTTP = 2
        private const val TAB_PAC = 3
        private const val TAB_WEB = 4
        private const val POLL_INTERVAL_MS = 1_500L

        private val EXCLUDED_PREFIXES = listOf(
            "tun", "tap", "rmnet", "ccmni", "r_rmnet", "v4-", "dummy",
            "lo", "p2p", "clat", "ip_vti", "ip6_vti", "sit", "gre", "rev_rmnet",
        )

        private fun findLanCandidates(): List<IpCandidate> {
            val out = ArrayList<IpCandidate>()
            runCatching {
                val ifaces = NetworkInterface.getNetworkInterfaces() ?: return@runCatching
                while (ifaces.hasMoreElements()) {
                    val nif = ifaces.nextElement()
                    val name = nif.name.orEmpty().lowercase(Locale.US)
                    if (name.isEmpty() || !nif.isUp || nif.isLoopback) continue
                    if (EXCLUDED_PREFIXES.any { name.startsWith(it) }) continue
                    val rank = when {
                        name.startsWith("ap") -> 0
                        name.startsWith("swlan") -> 1
                        name.startsWith("softap") -> 1
                        name.startsWith("wlan") -> 2
                        name.startsWith("rndis") -> 3
                        name.startsWith("usb") -> 4
                        name.startsWith("eth") -> 5
                        else -> 6
                    }
                    val addrs = nif.inetAddresses
                    while (addrs.hasMoreElements()) {
                        val a = addrs.nextElement()
                        if (a !is Inet4Address || a.isLoopbackAddress) continue
                        if (!LanProxyConfig.isLanAddress(a)) continue
                        val ip = a.hostAddress ?: continue
                        out.add(IpCandidate(ip = ip, iface = nif.name.orEmpty(), rank = rank))
                    }
                }
            }
            return out.sortedWith(compareBy<IpCandidate> { it.rank }.thenBy { it.iface }.thenBy { it.ip })
                .distinctBy { it.ip }
        }

        private fun formatBytes(bytes: Long): String {
            val b = bytes.coerceAtLeast(0L)
            return when {
                b < 1024L -> "$b B"
                b < 1024L * 1024L -> String.format(Locale.US, "%.1f KB", b / 1024.0)
                b < 1024L * 1024L * 1024L -> String.format(Locale.US, "%.1f MB", b / (1024.0 * 1024.0))
                else -> String.format(Locale.US, "%.2f GB", b / (1024.0 * 1024.0 * 1024.0))
            }
        }
    }
}
