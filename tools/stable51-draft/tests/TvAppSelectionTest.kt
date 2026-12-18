package dev.warpscout.app

import android.content.Intent
import android.os.SystemClock
import android.view.KeyEvent
import android.view.View
import android.widget.FrameLayout
import android.widget.ListView
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class TvAppSelectionTest {
    @Test fun selectAndSaveFromRemote() {
        val inst = InstrumentationRegistry.getInstrumentation()
        val ctx = inst.targetContext
        val prefs = Prefs(ctx)
        prefs.welcomePending = false
        prefs.uiMode = Prefs.UI_ADVANCED
        prefs.appsMode = Prefs.APPS_ONLY
        prefs.appsSelected = emptySet()
        prefs.tunnelPanelChosen = true
        val activity = inst.startActivitySync(Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) as MainActivity
        inst.waitForIdleSync()
        inst.runOnMainSync {
            val show = activity.javaClass.getDeclaredMethod("showPage", Int::class.javaPrimitiveType)
            show.isAccessible = true
            show.invoke(activity, 2)
            val root = activity.findViewById<View>(R.id.root)
            root.findViewWithTag<View>("tunnelPanelHead").performClick()
        }
        inst.waitForIdleSync()
        var list: ListView? = null
        repeat(40) {
            inst.runOnMainSync {
                val host = activity.findViewById<View>(R.id.root).findViewWithTag<FrameLayout>("embeddedTunnelingHost")
                val systemApps = host?.findViewById<android.widget.CheckBox>(R.id.appsSystemCheck)
                if (systemApps != null && !systemApps.isChecked) systemApps.isChecked = true
                val candidate = host?.findViewById<ListView>(R.id.appsList)
                if (candidate != null && candidate.adapter != null && candidate.adapter.count > 0) list = candidate
            }
            if (list != null) return@repeat
            SystemClock.sleep(250)
        }
        val apps = list ?: throw AssertionError("TV application list did not load")
        var pkg = ""
        inst.runOnMainSync {
            val item = apps.adapter.getItem(0)
            val getter = item.javaClass.getDeclaredMethod("getPkg")
            getter.isAccessible = true
            pkg = getter.invoke(item) as String
            apps.requestFocus()
            apps.setSelection(0)
        }
        inst.waitForIdleSync()
        inst.runOnMainSync {
            val row = apps.getChildAt(0) ?: throw AssertionError("Selected row is not visible")
            assertTrue("application row must take D-pad focus", row.requestFocus())
        }
        var toggled = false
        repeat(3) {
            if (toggled) return@repeat
            inst.runOnMainSync {
                val row = apps.getChildAt(0) ?: throw AssertionError("Selected row is not visible")
                if (!row.hasFocus()) assertTrue("application row must take D-pad focus", row.requestFocus())
            }
            inst.sendKeySync(KeyEvent(KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_DPAD_CENTER))
            inst.sendKeySync(KeyEvent(KeyEvent.ACTION_UP, KeyEvent.KEYCODE_DPAD_CENTER))
            inst.waitForIdleSync()
            inst.runOnMainSync {
                val row = apps.getChildAt(0) ?: throw AssertionError("Selected row is not visible")
                toggled = row.findViewById<android.widget.CheckBox>(R.id.appCheck).isChecked
            }
        }
        inst.runOnMainSync {
            val row = apps.getChildAt(0) ?: throw AssertionError("Selected row is not visible")
            assertTrue("D-pad center should toggle the row", row.findViewById<android.widget.CheckBox>(R.id.appCheck).isChecked)
            val dirty = activity.javaClass.getDeclaredField("embeddedPanelDirty")
            dirty.isAccessible = true
            dirty.setBoolean(activity, true)
            val refresh = activity.javaClass.getDeclaredMethod("refreshEmbeddedTunnelingPanel")
            refresh.isAccessible = true
            refresh.invoke(activity)
            val host = activity.findViewById<View>(R.id.root).findViewWithTag<FrameLayout>("embeddedTunnelingHost")
            assertSame("refresh must not discard an unsaved draft", apps, host.findViewById<ListView>(R.id.appsList))
        }
        // Save is reachable by remote; verify the click changes persisted selection.
        val save = activity.findViewById<View>(R.id.appsSave)
        inst.runOnMainSync { assertTrue("save must take D-pad focus", save.requestFocus()) }
        inst.sendKeySync(KeyEvent(KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_DPAD_CENTER))
        inst.sendKeySync(KeyEvent(KeyEvent.ACTION_UP, KeyEvent.KEYCODE_DPAD_CENTER))
        inst.waitForIdleSync()
        assertTrue("selected TV app must be saved", pkg in prefs.appsSelected)
        inst.runOnMainSync { activity.finish() }
    }
    @Test fun tvOwnServerOpensEditor() {
        val inst = InstrumentationRegistry.getInstrumentation()
        val ctx = inst.targetContext
        val prefs = Prefs(ctx)
        prefs.welcomePending = false
        prefs.uiMode = Prefs.UI_ADVANCED
        prefs.secondOwnConf = ""
        val activity = inst.startActivitySync(Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) as MainActivity
        inst.waitForIdleSync()
        inst.runOnMainSync {
            val show = activity.javaClass.getDeclaredMethod("showPage", Int::class.javaPrimitiveType)
            show.isAccessible = true
            show.invoke(activity, 2)
            activity.findViewById<View>(R.id.bypassSecondHead).performClick()
        }
        inst.waitForIdleSync()
        inst.runOnMainSync {
            val button = activity.findViewById<View>(R.id.root).findViewWithTag<View>("btnSecondOwnProfile")
            assertTrue("empty own profile must be available on TV", button.isEnabled)
            assertTrue("own server must take remote focus", button.requestFocus())
        }
        inst.sendKeySync(KeyEvent(KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_DPAD_CENTER))
        inst.sendKeySync(KeyEvent(KeyEvent.ACTION_UP, KeyEvent.KEYCODE_DPAD_CENTER))
        inst.waitForIdleSync()
        val field = activity.javaClass.getDeclaredField("tvConfigDialog").apply { isAccessible = true }
        val dialog = field.get(activity) as? androidx.appcompat.app.AlertDialog
            ?: throw AssertionError("TV config dialog did not open")
        val config = """
            [Interface]
            PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
            Address = 10.2.0.2/32
            [Peer]
            PublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
            AllowedIPs = 0.0.0.0/0
            Endpoint = 192.0.2.123:51820
        """.trimIndent()
        inst.runOnMainSync {
            val editor = dialog.window!!.decorView.findViewWithTag<android.widget.EditText>("tvServerConfigInput")
                ?: throw AssertionError("TV config editor is missing")
            editor.setText(config)
            val save = dialog.getButton(androidx.appcompat.app.AlertDialog.BUTTON_POSITIVE)
            assertTrue("TV server save must take D-pad focus", save.requestFocus())
        }
        inst.sendKeySync(KeyEvent(KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_DPAD_CENTER))
        inst.sendKeySync(KeyEvent(KeyEvent.ACTION_UP, KeyEvent.KEYCODE_DPAD_CENTER))
        inst.waitForIdleSync()
        assertTrue("TV server config must be saved", prefs.secondOwnConf.contains("192.0.2.123:51820"))
        // Reset the fixture so later tests start from a clean configuration.
        prefs.secondOwnConf = ""
        inst.runOnMainSync { activity.finish() }
    }

    @Test fun tvBackupServerCanBeAdded() {
        val inst = InstrumentationRegistry.getInstrumentation()
        val ctx = inst.targetContext
        val prefs = Prefs(ctx)
        prefs.welcomePending = false
        prefs.uiMode = Prefs.UI_ADVANCED
        val activity = inst.startActivitySync(Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) as MainActivity
        inst.waitForIdleSync()
        val previous = prefs.secondConf
        inst.runOnMainSync {
            activity.javaClass.getDeclaredMethod("addCustomExitFromSheet").apply { isAccessible = true }.invoke(activity)
        }
        inst.waitForIdleSync()
        val dialog = activity.javaClass.getDeclaredField("tvConfigDialog").apply { isAccessible = true }.get(activity)
            as? androidx.appcompat.app.AlertDialog ?: throw AssertionError("TV backup server editor did not open")
        val config = """
            [Interface]
            PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
            Address = 10.2.0.2/32
            [Peer]
            PublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
            AllowedIPs = 0.0.0.0/0
            Endpoint = 192.0.2.124:51820
        """.trimIndent()
        inst.runOnMainSync {
            dialog.window!!.decorView.findViewWithTag<android.widget.EditText>("tvServerConfigInput").setText(config)
            assertTrue(dialog.getButton(androidx.appcompat.app.AlertDialog.BUTTON_POSITIVE).requestFocus())
        }
        inst.sendKeySync(KeyEvent(KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_DPAD_CENTER))
        inst.sendKeySync(KeyEvent(KeyEvent.ACTION_UP, KeyEvent.KEYCODE_DPAD_CENTER))
        inst.waitForIdleSync()
        assertTrue("backup server must be stored", CustomExitConfigs.load(ctx).any { it.config.contains("192.0.2.124:51820") })
        assertEquals("adding backup must not switch active config", previous, prefs.secondConf)
        // Remove the fixture so later tests start from a clean configuration.
        CustomExitConfigs.load(ctx).filter { it.config.contains("192.0.2.124:51820") }
            .forEach { CustomExitConfigs.remove(ctx, it.id) }
        inst.runOnMainSync { activity.finish() }
    }

}
