package dev.warpscout.app

import android.content.Intent
import android.os.SystemClock
import android.view.View
import android.widget.HorizontalScrollView
import android.widget.LinearLayout
import android.widget.TextView
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class FontAccessibilityTest {
    private val inst get() = InstrumentationRegistry.getInstrumentation()
    private fun scale(value: String) {
        inst.uiAutomation.executeShellCommand("settings put system font_scale $value").close()
        SystemClock.sleep(2500)
    }

    @Test fun normalFontKeepsNormalNavigation() {
        val ctx = inst.targetContext
        try {
            scale("1.0")
            val prefs = Prefs(ctx)
            prefs.uiMode = Prefs.UI_ADVANCED
            prefs.welcomePending = false
            val activity = inst.startActivitySync(Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) as MainActivity
            inst.waitForIdleSync()
            inst.runOnMainSync {
                assertFalse("normal font should retain original navigation", activity.findViewById<LinearLayout>(R.id.navBar).parent is HorizontalScrollView)
            }
            activity.finish()
        } finally {
            scale("1.0")
        }
    }

    @Test fun largeTextNavigationAndButtons() {
        val ctx = inst.targetContext
        try {
            scale("2.0")
            val prefs = Prefs(ctx)
            prefs.uiMode = Prefs.UI_ADVANCED
            prefs.welcomePending = false
            val activity = inst.startActivitySync(Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) as MainActivity
            inst.waitForIdleSync()
            SystemClock.sleep(2500)
            inst.runOnMainSync {
                assertTrue("large font setting applied", activity.resources.configuration.fontScale >= 1.8f)
                val nav = activity.findViewById<LinearLayout>(R.id.navBar)
                assertTrue("navigation must be scrollable", nav.parent is HorizontalScrollView)
                for (id in listOf(R.id.nav_start, R.id.nav_scan, R.id.nav_apps, R.id.nav_bypass, R.id.nav_settings, R.id.nav_log)) {
                    val button = activity.findViewById<TextView>(id)
                    assertNotNull(button)
                    assertTrue("navigation control should be clickable", button.isClickable)
                    assertTrue("navigation control should have size", button.measuredWidth > 0 && button.measuredHeight > 0)
                    button.layout?.let { layout ->
                        assertEquals("navigation label must not be ellipsized", 0, (0 until layout.lineCount).sumOf { layout.getEllipsisCount(it) })
                    }
                    button.performClick()
                }
                assertEquals(View.VISIBLE, activity.findViewById<View>(R.id.pageLog).visibility)
                val card = activity.findViewById<View>(R.id.simpleCardTunnel)
                assertEquals(LinearLayout.VERTICAL, (card.parent as LinearLayout).orientation)
                val save = activity.findViewById<View>(R.id.btnSaveSecond)
                assertEquals("second-exit actions stack", LinearLayout.VERTICAL, (save.parent as LinearLayout).orientation)
                val route = dev.warpscout.app.databinding.ScreenRouteBinding.inflate(activity.layoutInflater)
                LargeFontLayout.adaptContent(route.root)
                assertEquals("route button grows with text", android.view.ViewGroup.LayoutParams.WRAP_CONTENT, route.routeScan.layoutParams.height)
            }
            activity.finish()
        } finally {
            scale("1.0")
        }
    }
}
