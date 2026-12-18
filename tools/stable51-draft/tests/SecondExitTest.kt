package dev.warpscout.app

import android.content.Intent
import android.net.Uri
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

@RunWith(AndroidJUnit4::class)
class SecondExitTest {
    private val inst get() = InstrumentationRegistry.getInstrumentation()
    private val ctx get() = inst.targetContext
    private val config = """
        [Interface]
        PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
        Address = 10.2.0.2/32
        DNS = 10.2.0.1
        [Peer]
        PublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
        AllowedIPs = 0.0.0.0/0
        Endpoint = 192.0.2.123:51820
    """.trimIndent()

    @Test fun fixedAndAutomaticCandidates() {
        val prefs = Prefs(ctx)
        prefs.secondConf = config
        prefs.secondExitOn = true
        prefs.secondProtonFixed = true
        assertTrue(SecondProton.candidates(ctx, prefs).isEmpty())
        assertTrue(prefs.serviceSettings().secondPeers.isEmpty())
        assertEquals(config, prefs.serviceSettings().secondConf)
        prefs.secondProtonFixed = false
        assertTrue("automatic Proton should offer candidates", SecondProton.candidates(ctx, prefs).isNotEmpty())
        assertTrue(prefs.serviceSettings().secondPeers.isNotEmpty())
    }

    @Test fun importAndCancelRestoresDraft() {
        val prefs = Prefs(ctx)
        prefs.uiMode = Prefs.UI_ADVANCED
        prefs.welcomePending = false
        prefs.secondExitOn = false
        prefs.secondConf = ""
        prefs.secondOwnConf = ""
        prefs.secondProtonConf = ""
        prefs.secondProtonFixed = false
        prefs.secondProfile = 0
        prefs.secondDomains = "old.example"
        prefs.secondCidrs = "192.0.2.0/24"
        prefs.secondBuiltSig = "old-signature"
        ctx.getSharedPreferences("second_exit_applied", 0).edit().clear().commit()
        val intent = Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        val activity = inst.startActivitySync(intent) as MainActivity
        inst.waitForIdleSync()
        val file = File(ctx.cacheDir, "test-proton.conf").apply { writeText(config) }
        fun invoke(name: String, vararg args: Any) {
            val method = activity.javaClass.declaredMethods.first { it.name == name && it.parameterTypes.size == args.size }
            method.isAccessible = true
            method.invoke(activity, *args)
        }
        inst.runOnMainSync {
            invoke("saveSecondBaseline")
            invoke("loadSecondConf", Uri.fromFile(file))
            assertTrue(prefs.secondProtonFixed)
            assertEquals(config, prefs.secondConf)
            assertTrue(prefs.serviceSettings().secondPeers.isEmpty())
            prefs.secondDomains = "new.example"
            prefs.secondCidrs = "198.51.100.0/24"
            prefs.secondBuiltSig = "new-signature"
            invoke("cancelSecondEdits")
            assertEquals("", prefs.secondConf)
            assertEquals("old.example", prefs.secondDomains)
            assertEquals("192.0.2.0/24", prefs.secondCidrs)
            assertEquals("old-signature", prefs.secondBuiltSig)
            assertFalse(prefs.secondProtonFixed)
            val field = activity.findViewById<android.widget.EditText>(R.id.editSecondConf)
            field.requestFocus()
            field.setText(config)
            assertTrue("pasted Proton must use its exact server", prefs.secondProtonFixed)
            assertTrue(prefs.serviceSettings().secondPeers.isEmpty())
            invoke("cancelSecondEdits")
            assertEquals("", prefs.secondConf)
            assertFalse(prefs.secondProtonFixed)
        }
        activity.finish()
        file.delete()
    }
}
