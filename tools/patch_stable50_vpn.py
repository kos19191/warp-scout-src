#!/usr/bin/env python3
"""Apply the narrowly scoped VPN-consent fix to a clean v1.10.50 checkout for CI builds."""
from __future__ import annotations

import re
import sys
from pathlib import Path


def replace_once(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    count = text.count(old)
    if count != 1:
        raise SystemExit(f"{path}: expected one patch anchor, found {count}: {old[:90]!r}")
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


def main(root: Path) -> None:
    gradle = root / "app/build.gradle.kts"
    gradle_text = gradle.read_text(encoding="utf-8")
    if 'versionName = "1.10.50"' not in gradle_text:
        raise SystemExit("refusing to patch: checkout is not stable 1.10.50")
    if not re.search(r"versionCode\s*=\s*98\b", gradle_text):
        raise SystemExit("refusing to patch: expected v1.10.50 versionCode 98")
    gradle_text = re.sub(r"versionCode\s*=\s*98\b", "versionCode = 99", gradle_text, count=1)
    replace_build_rev = '''        buildConfigField(
            "String",
            "BUILD_REV",
            "\\\"" + (System.getenv("GITHUB_SHA")?.take(7) ?: "local") + "\\\""
        )'''
    if gradle_text.count(replace_build_rev) != 1:
        raise SystemExit("expected one BUILD_REV expression in stable v1.10.50")
    gradle_text = gradle_text.replace(
        replace_build_rev,
        '        buildConfigField("String", "BUILD_REV", "\\\"stable50fix\\\"")',
        1,
    )
    gradle.write_text(gradle_text, encoding="utf-8")

    interface = root / "app/src/main/kotlin/dev/warpscout/app/TunnelController.kt"
    replace_once(
        interface,
        "interface TunnelController {\n",
        "interface TunnelController {\n    companion object {\n        const val REQUEST_VPN = 4211\n    }\n\n",
    )

    controller = root / "app/src/tunnel/kotlin/dev/warpscout/app/VpnTunnelController.kt"
    replace_once(
        controller,
        """    override fun ensurePermission(activity: Activity): Boolean {
        val request = runCatching { VpnService.prepare(activity) }.getOrNull()
        if (request == null) return true
        runCatching { activity.startActivityForResult(request, REQUEST_VPN) }
        return false
    }
""",
        """    override fun ensurePermission(activity: Activity): Boolean {
        val request = try {
            VpnService.prepare(activity)
        } catch (t: Throwable) {
            TunnelDebug.error("не удалось проверить разрешение на VPN: ${t.javaClass.simpleName}: ${t.message}")
            return false
        }
        if (request == null) return true
        try {
            activity.startActivityForResult(request, TunnelController.REQUEST_VPN)
        } catch (t: Throwable) {
            TunnelDebug.error(
                "Android не открыл запрос разрешения на VPN: ${t.javaClass.simpleName}: ${t.message}",
                "открой системные настройки VPN и разреши WilyScout"
            )
        }
        return false
    }
""",
    )
    replace_once(controller, "        const val REQUEST_VPN = 4211\n", "")

    main_activity = root / "app/src/main/kotlin/dev/warpscout/app/MainActivity.kt"
    replace_once(main_activity, "import android.net.Uri\n", "import android.net.Uri\nimport android.net.VpnService\n")
    replace_once(
        main_activity,
        "    private val tunnel by lazy { TunnelFactory.create(this) }\n",
        "    private val tunnel by lazy { TunnelFactory.create(this) }\n"
        "    /** Действие, приостановленное до ответа Android на запрос разрешения VPN. */\n"
        "    private var pendingVpnPermissionAction: (() -> Unit)? = null\n",
    )

    replace_once(
        main_activity,
        """        if (foreignVpn != null) {
            warnForeignVpn(foreignVpn)
            return
        }
        autoConnectAfterScan = autoConnect
""",
        """        if (foreignVpn != null) {
            warnForeignVpn(foreignVpn)
            return
        }
        // Получаем системное согласие до любых сетевых проб; после ответа продолжаем этот подбор.
        if (tunnel.supported && !ensureVpnPermission { startScan(autoConnect, mode) }) return
        autoConnectAfterScan = autoConnect
""",
    )

    replace_once(
        main_activity,
        """    private fun connectAfterScan() {
        val cfg = currentConfig() ?: return noConfig()
        if (!tunnel.ensurePermission(this)) return
        connectWithFallback(cfg)
    }
""",
        """    private fun connectAfterScan() {
        val cfg = currentConfig() ?: return noConfig()
        if (!ensureVpnPermission { connectAfterScan() }) return
        connectWithFallback(cfg)
    }
""",
    )
    replace_once(
        main_activity,
        """        if (!tunnel.ensurePermission(this)) return
        connectWithFallback(cfg)
    }

    private fun setupButtons() {
""",
        """        if (!ensureVpnPermission { restoreTunnelAfterScan(found, target) }) return
        connectWithFallback(cfg)
    }

    private fun setupButtons() {
""",
    )
    replace_once(
        main_activity,
        '        if (!tunnel.ensurePermission(this)) return\n        TunnelDebug.stage("переключение из топа: ${entry.endpoint} · шум ${entry.junk}")',
        '        if (!ensureVpnPermission { switchToShortlist(entry) }) return\n'
        '        TunnelDebug.stage("переключение из топа: ${entry.endpoint} · шум ${entry.junk}")',
    )
    replace_once(
        main_activity,
        """        if (!tunnel.ensurePermission(this)) return
        connectWithFallback(cfg)
    }

    /**
     * «Отменить подключение». Сам туннель гасит поток перебора — он единственный, кто шлёт старты,
""",
        """        if (!ensureVpnPermission { toggleTunnel() }) return
        connectWithFallback(cfg)
    }

    /**
     * «Отменить подключение». Сам туннель гасит поток перебора — он единственный, кто шлёт старты,
""",
    )

    helper = """    /** Запрос разрешения с понятной ошибкой и продолжением исходного действия после ответа Android. */
    private fun ensureVpnPermission(action: () -> Unit): Boolean {
        if (!tunnel.supported) return false
        if (tunnel.ensurePermission(this)) {
            pendingVpnPermissionAction = null
            return true
        }
        pendingVpnPermissionAction = action
        TunnelDebug.stage("VPN не запущен: ожидаю подтверждение разрешения Android")
        banner(getString(R.string.vpn_permission_requesting))
        return false
    }

"""
    replace_once(
        main_activity,
        """    /**
     * Подключиться по итогам подбора — то же, что «Включить» на выключенном туннеле, но без
     * переключателя: он теперь выключает и туннель, который сервис держит в ожидании повтора.
     */
    private fun connectAfterScan() {
""",
        helper + """    /**
     * Подключиться по итогам подбора — то же, что «Включить» на выключенном туннеле, но без
     * переключателя: он теперь выключает и туннель, который сервис держит в ожидании повтора.
     */
    private fun connectAfterScan() {
""",
    )

    callback = """    @Deprecated("Deprecated in AndroidX; VPN consent still returns through this platform callback")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != TunnelController.REQUEST_VPN) return
        val action = pendingVpnPermissionAction
        pendingVpnPermissionAction = null
        val granted = runCatching { VpnService.prepare(this) == null }.getOrElse { t ->
            TunnelDebug.error("не удалось повторно проверить разрешение VPN: ${t.javaClass.simpleName}: ${t.message}")
            false
        }
        if (granted) {
            TunnelDebug.stage("Android выдал разрешение на VPN (result=$resultCode)")
            if (action != null) {
                binding.root.post { if (!isFinishing && !isDestroyed) action() }
            } else {
                banner(getString(R.string.vpn_permission_granted))
            }
        } else {
            TunnelDebug.stage("разрешение Android на VPN не выдано (result=$resultCode)")
            banner(getString(R.string.vpn_permission_denied), error = true)
        }
    }

"""
    replace_once(main_activity, "    override fun onSaveInstanceState(outState: Bundle) {\n", callback + "    override fun onSaveInstanceState(outState: Bundle) {\n")

    strings = root / "app/src/main/res/values/strings.xml"
    replace_once(
        strings,
        '    <string name="btn_run">Сканировать и подобрать</string>\n',
        '    <string name="vpn_permission_requesting">Сначала подтвердите системный запрос Android на VPN. Если окно не появилось, проверьте разрешение WilyScout в системных настройках VPN.</string>\n'
        '    <string name="vpn_permission_denied">Разрешение на VPN не выдано. Подключение и подбор не запущены.</string>\n'
        '    <string name="vpn_permission_granted">Разрешение выдано. Нажмите «Подключить», чтобы запустить туннель.</string>\n'
        '    <string name="btn_run">Сканировать и подобрать</string>\n',
    )

    print("Patched stable v1.10.50 VPN consent flow; versionCode 98 → 99")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: patch_stable50_vpn.py STABLE_CHECKOUT")
    main(Path(sys.argv[1]).resolve())
