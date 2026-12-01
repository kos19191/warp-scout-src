package dev.warpscout.desktop.tunnel

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File

class LinuxTunnelTest {

    @Test
    fun `normalizeInterfaceName keeps names compact and safe for Linux IFNAMSIZ`() {
        assertEquals("wily0", LinuxTunDevice.normalizeInterfaceName("WilyScout"))
        assertEquals("wilyp0", LinuxTunDevice.normalizeInterfaceName("WilyScoutProbe"))
        assertEquals("wily0", LinuxTunDevice.normalizeInterfaceName("WarpScout"))
        assertTrue(LinuxTunDevice.normalizeInterfaceName("VeryLongCustomTunnelInterfaceName").length <= 15)
    }

    @Test
    fun `parseLinuxDefaultRoute picks lowest metric physical gateway and ignores wily0`() {
        val sample = """
            default dev wily0 scope link metric 5
            default via 192.168.1.1 dev wlp2s0 proto dhcp src 192.168.1.42 metric 600
            default via 10.0.0.1 dev enp3s0 proto dhcp src 10.0.0.25 metric 100
        """.trimIndent()

        val gw = LinuxNetConfigurator.parseLinuxDefaultRoute(sample)
        assertNotNull(gw)
        assertEquals("10.0.0.1", gw!!.nextHop)
        assertEquals("enp3s0", gw.interfaceName)
        assertEquals("10.0.0.25", gw.sourceIp)

        // PPPoE без via
        val ppp = LinuxNetConfigurator.parseLinuxDefaultRoute("default dev ppp0 scope link")
        assertNotNull(ppp)
        assertEquals("0.0.0.0", ppp!!.nextHop)
        assertEquals("ppp0", ppp.interfaceName)

        // Только наш туннель -> null
        assertNull(LinuxNetConfigurator.parseLinuxDefaultRoute("default dev wily0 scope link"))
    }

    @Test
    fun `LinuxNetConfigurator applies split routes via ip -batch and excludes warp endpoint`() {
        val batches = mutableListOf<Pair<List<String>, String>>()
        val fakeRunner = object : CommandRunner {
            override fun run(command: List<String>, timeoutMs: Long) = CommandResult(0, "", "")
            override fun isElevated() = true
            override fun runElevated(executable: String, args: List<String>, timeoutMs: Long) = CommandResult(0, "", "")
        }

        val cfg = LinuxNetConfigurator(
            runner = fakeRunner,
            batchExecutor = { cmd, payload ->
                batches += cmd to payload
                CommandResult(0, "", "")
            }
        )

        val res = cfg.applyRoutes(
            adapterName = "WilyScout",
            allowedIpsCsv = "0.0.0.0/0, ::/0",
            extraCidrs = listOf("104.18.32.47/32"),
            enableIpv6 = false,
            excludeIpv4s = listOf("188.114.96.4")
        )
        assertTrue(res.ok)
        assertEquals(1, batches.size)
        val (cmd, payload) = batches.first()
        assertEquals(listOf("ip", "-4", "-batch", "-"), cmd)
        assertTrue("dev wily0 metric 5" in payload)
        assertTrue("route replace 0.0.0.0/1 dev wily0" in payload, "Lower half 0.0.0.0/1 does not contain 188.114.96.4")
        assertTrue("route replace 128.0.0.0/1 dev wily0" !in payload, "Upper half 128.0.0.0/1 must be split around 188.114.96.4")
        assertTrue("188.114.96.4/32" !in payload)
    }

    @Test
    fun `LinuxNetConfigurator configures and restores resolv conf cleanly when systemd-resolved unavailable`(
        @TempDir tmp: File
    ) {
        val resolv = File(tmp, "resolv.conf")
        val original = "nameserver 192.168.1.1\nsearch lan\n"
        resolv.writeText(original)

        val calls = mutableListOf<List<String>>()
        val fakeRunner = object : CommandRunner {
            override fun run(command: List<String>, timeoutMs: Long): CommandResult {
                calls += command
                // Имитируем систему без systemd-resolved
                if (command.firstOrNull() == "resolvectl") return CommandResult(1, "", "not running")
                return CommandResult(0, "", "")
            }
            override fun isElevated() = true
            override fun runElevated(executable: String, args: List<String>, timeoutMs: Long) = CommandResult(0, "", "")
        }

        val cfg = LinuxNetConfigurator(runner = fakeRunner, resolvConfFile = resolv)
        val res = cfg.configureAdapter("WilyScout", "172.16.0.2/32", null, 1280, listOf("1.1.1.1", "1.0.0.1"))
        assertTrue(res.ok)
        assertTrue(resolv.readText().contains("nameserver 1.1.1.1"))
        assertTrue(calls.any { it.contains("wily0") && it.contains("1280") })

        cfg.cleanupAdapter("WilyScout")
        assertEquals(original, resolv.readText(), "Original /etc/resolv.conf must be restored on tunnel stop")
    }

    @Test
    fun `buildLinuxElevationCommand uses Polkit wrapper with fallback XAUTHORITY and omits user DBUS`() {
        val env = mapOf(
            "DISPLAY" to ":0",
            "DBUS_SESSION_BUS_ADDRESS" to "unix:path=/run/user/1000/bus",
            "XDG_RUNTIME_DIR" to "/run/user/1000"
        )
        val cmd = WindowsAutostart.buildLinuxElevationCommand(
            exe = "/opt/wilyscout/bin/WilyScout",
            extraArgs = listOf("--autoconnect", "--elevated-marker=/tmp/m.tmp"),
            env = env,
            userHome = "/home/mint",
            rootWrapperPath = "/opt/wilyscout/bin/wilyscout-root",
            fileExists = { it == "/home/mint/.Xauthority" }
        )

        assertEquals("pkexec", cmd[0])
        assertEquals("/opt/wilyscout/bin/wilyscout-root", cmd[1])
        assertTrue("--user-home=/home/mint" in cmd)
        assertTrue("--display=:0" in cmd)
        assertTrue("--xauthority=/home/mint/.Xauthority" in cmd)
        assertTrue("--autoconnect" in cmd)
        assertTrue("--elevated-marker=/tmp/m.tmp" in cmd)
        assertTrue(cmd.none { "DBUS_SESSION_BUS_ADDRESS" in it }, "User DBUS must not leak into root GUI process")
        assertTrue(cmd.none { "XDG_RUNTIME_DIR" in it }, "User XDG_RUNTIME_DIR must not leak into X11 root process")
    }

    @Test
    fun `buildLinuxElevationCommand falls back to pkexec env for portable build with explicit XAUTHORITY`() {
        val env = mapOf(
            "DISPLAY" to ":0",
            "XAUTHORITY" to "/run/user/1000/xauth_abc",
            "DBUS_SESSION_BUS_ADDRESS" to "unix:path=/run/user/1000/bus"
        )
        val cmd = WindowsAutostart.buildLinuxElevationCommand(
            exe = "/home/mint/WilyScout/bin/WilyScout",
            extraArgs = listOf("--autoconnect"),
            env = env,
            userHome = "/home/mint",
            rootWrapperPath = null,
            fileExists = { it == "/run/user/1000/xauth_abc" }
        )

        assertEquals(listOf("pkexec", "env"), cmd.take(2))
        assertTrue("DISPLAY=:0" in cmd)
        assertTrue("XAUTHORITY=/run/user/1000/xauth_abc" in cmd)
        assertTrue("WILY_USER_HOME=/home/mint" in cmd)
        assertTrue("/home/mint/WilyScout/bin/WilyScout" in cmd)
        assertTrue(cmd.none { it.startsWith("DBUS_SESSION_BUS_ADDRESS=") })
    }
}
