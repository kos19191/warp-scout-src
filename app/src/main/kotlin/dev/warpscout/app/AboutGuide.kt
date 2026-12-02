package dev.warpscout.app

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.util.TypedValue
import android.view.View
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.core.content.ContextCompat
import com.google.android.material.R as MaterialR

/** Builds the expandable, tab-by-tab guide shown inside Settings → About the app. */
object AboutGuide {
    enum class TroubleshootAction {
        RESCAN_AND_CONNECT,
        CHECK_AVAILABILITY,
        RECONNECT_CURRENT,
        CHECK_DPI,
        RESCAN_FOR_STABILITY,
        OPEN_SECOND_EXIT,
        WHITELIST_AND_RESCAN,
    }

    private data class TroubleshootingCase(
        val title: Int,
        val details: Int,
        val actionLabel: Int,
        val action: TroubleshootAction,
    )

    private data class Section(
        val key: String,
        val title: Int,
        val summary: Int,
        val description: Int,
        val icon: Int,
    )

    private var sectionAccordion: SettingsAccordion? = null

    fun collapseAll() {
        sectionAccordion?.closeAll()
    }

    fun attach(
        context: Context,
        prefs: Prefs,
        container: LinearLayout,
        onTroubleshoot: (TroubleshootAction) -> Unit,
    ) {
        container.removeAllViews()
        val density = context.resources.displayMetrics.density
        fun dp(value: Int) = (value * density).toInt()
        fun color(attr: Int, fallback: Int): Int = runCatching {
            val value = TypedValue()
            context.theme.resolveAttribute(attr, value, true)
            if (value.resourceId != 0) ContextCompat.getColor(context, value.resourceId) else value.data
        }.getOrDefault(fallback)

        val accent = color(MaterialR.attr.colorPrimary, ContextCompat.getColor(context, android.R.color.holo_blue_dark))
        val bodyColor = color(MaterialR.attr.colorOnSurfaceVariant, accent)
        val outline = color(MaterialR.attr.colorOutlineVariant, bodyColor)
        val selectableBackground = TypedValue().also {
            context.theme.resolveAttribute(android.R.attr.selectableItemBackground, it, true)
        }.resourceId

        val sections = listOf(
            Section("about_home", R.string.about_home_title, R.string.about_home_summary, R.string.about_home_body, R.drawable.ic_nav_home),
            Section("about_scan", R.string.about_scan_title, R.string.about_scan_summary, R.string.about_scan_body, R.drawable.ic_nav_scan),
            Section("about_routes", R.string.about_routes_title, R.string.about_routes_summary, R.string.about_routes_body, R.drawable.ic_nav_routes),
            Section("about_bypass", R.string.about_bypass_title, R.string.about_bypass_summary, R.string.about_bypass_body, R.drawable.ic_nav_bypass),
            Section("about_settings", R.string.about_settings_title, R.string.about_settings_summary, R.string.about_settings_body, R.drawable.ic_nav_settings),
            Section("about_log", R.string.about_log_title, R.string.about_log_summary, R.string.about_log_body, R.drawable.ic_nav_log),
        )
        val accordion = SettingsAccordion(prefs) { open ->
            context.getString(if (open) R.string.group_expanded else R.string.group_collapsed)
        }
        sectionAccordion = accordion

        sections.forEachIndexed { index, section ->
            val heading = LinearLayout(context).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = android.view.Gravity.CENTER_VERTICAL
                minimumHeight = dp(64)
                setPadding(dp(12), dp(8), dp(8), dp(8))
                isClickable = true
                isFocusable = true
                if (selectableBackground != 0) setBackgroundResource(selectableBackground)
            }

            val icon = ImageView(context).apply {
                setImageResource(section.icon)
                imageTintList = android.content.res.ColorStateList.valueOf(accent)
                importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
            }
            heading.addView(icon, LinearLayout.LayoutParams(dp(24), dp(24)).apply { marginEnd = dp(12) })

            val labels = LinearLayout(context).apply { orientation = LinearLayout.VERTICAL }
            labels.addView(TextView(context).apply {
                text = context.getString(section.title)
                setTextAppearance(MaterialR.style.TextAppearance_Material3_TitleSmall)
                setTextColor(color(MaterialR.attr.colorOnSurface, accent))
            })
            labels.addView(TextView(context).apply {
                text = context.getString(section.summary)
                setTextAppearance(MaterialR.style.TextAppearance_Material3_BodySmall)
                setTextColor(bodyColor)
            })
            heading.addView(labels, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))

            val arrow = ImageView(context).apply {
                setImageResource(R.drawable.ic_chevron_down)
                imageTintList = android.content.res.ColorStateList.valueOf(bodyColor)
                importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
            }
            heading.addView(arrow, LinearLayout.LayoutParams(dp(24), dp(24)).apply { marginStart = dp(8) })

            val description = TextView(context).apply {
                text = context.getString(section.description)
                setTextAppearance(MaterialR.style.TextAppearance_Material3_BodyMedium)
                setTextColor(bodyColor)
                setPadding(dp(16), dp(2), dp(16), dp(16))
                setTextIsSelectable(true)
                accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_NONE
            }

            container.addView(heading, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT))
            container.addView(description, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT))
            accordion.add(section.key, heading, description, arrow)

            if (index < sections.lastIndex) {
                container.addView(View(context).apply { setBackgroundColor(outline) }, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(1)))
            }
        }

        val troubleshootButton = TextView(context).apply {
            text = context.getString(R.string.troubleshoot_button)
            setTextAppearance(MaterialR.style.TextAppearance_Material3_TitleSmall)
            setTextColor(accent)
            setPadding(dp(12), dp(18), dp(12), dp(18))
            isClickable = true
            isFocusable = true
            if (selectableBackground != 0) setBackgroundResource(selectableBackground)
            setOnClickListener { showTroubleshooting(context, onTroubleshoot) }
        }
        container.addView(troubleshootButton, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT))

        val supportLink = TextView(context).apply {
            text = context.getString(R.string.about_support_telegram)
            setTextAppearance(MaterialR.style.TextAppearance_Material3_TitleSmall)
            setTextColor(accent)
            setPadding(dp(12), dp(18), dp(12), dp(18))
            isClickable = true
            isFocusable = true
            if (selectableBackground != 0) setBackgroundResource(selectableBackground)
            setOnClickListener { openTelegramSupport(context) }
        }
        container.addView(supportLink, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT))
    }

    fun showHelpDialog(context: Context, onTroubleshoot: (TroubleshootAction) -> Unit) {
        com.google.android.material.dialog.MaterialAlertDialogBuilder(context)
            .setTitle(R.string.about_title)
            .setMessage(R.string.about_quick_help_body)
            .setPositiveButton(R.string.about_help_troubleshoot) { _, _ ->
                showTroubleshooting(context, onTroubleshoot)
            }
            .setNeutralButton(R.string.about_support_telegram) { _, _ -> openTelegramSupport(context) }
            .show()
    }

    /** Open the invite through Telegram's deep link; never silently fall back to a browser. */
    fun openTelegramSupport(context: Context) {
        val invite = "fVPYG28PDxA1MDli"
        val intents = listOf(
            Intent(Intent.ACTION_VIEW, Uri.parse("tg://join?invite=$invite")),
            Intent(Intent.ACTION_VIEW, Uri.parse("https://t.me/+$invite")).setPackage("org.telegram.messenger"),
            Intent(Intent.ACTION_VIEW, Uri.parse("https://t.me/+$invite")).setPackage("org.thunderdog.challegram"),
        )
        val opened = intents.any { intent -> runCatching { context.startActivity(intent) }.isSuccess }
        if (!opened) Toast.makeText(context, R.string.telegram_app_missing, Toast.LENGTH_LONG).show()
    }

    private fun showTroubleshooting(context: Context, onTroubleshoot: (TroubleshootAction) -> Unit) {
        val cases = listOf(
            TroubleshootingCase(R.string.troubleshoot_connect_title, R.string.troubleshoot_connect_details, R.string.troubleshoot_scan_action, TroubleshootAction.RESCAN_AND_CONNECT),
            TroubleshootingCase(R.string.troubleshoot_permission_title, R.string.troubleshoot_permission_details, R.string.troubleshoot_permission_action, TroubleshootAction.RESCAN_AND_CONNECT),
            TroubleshootingCase(R.string.troubleshoot_internet_title, R.string.troubleshoot_internet_details, R.string.troubleshoot_check_action, TroubleshootAction.CHECK_AVAILABILITY),
            TroubleshootingCase(R.string.troubleshoot_network_title, R.string.troubleshoot_network_details, R.string.troubleshoot_reconnect_action, TroubleshootAction.RECONNECT_CURRENT),
            TroubleshootingCase(R.string.troubleshoot_site_title, R.string.troubleshoot_site_details, R.string.troubleshoot_dpi_action, TroubleshootAction.CHECK_DPI),
            TroubleshootingCase(R.string.troubleshoot_slow_title, R.string.troubleshoot_slow_details, R.string.troubleshoot_stability_action, TroubleshootAction.RESCAN_FOR_STABILITY),
            TroubleshootingCase(R.string.troubleshoot_second_title, R.string.troubleshoot_second_details, R.string.troubleshoot_second_action, TroubleshootAction.OPEN_SECOND_EXIT),
            TroubleshootingCase(R.string.troubleshoot_whitelist_title, R.string.troubleshoot_whitelist_details, R.string.troubleshoot_whitelist_action, TroubleshootAction.WHITELIST_AND_RESCAN),
        )
        com.google.android.material.dialog.MaterialAlertDialogBuilder(context)
            .setTitle(R.string.troubleshoot_title)
            .setItems(cases.map { context.getString(it.title) }.toTypedArray()) { _, index ->
                val item = cases[index]
                com.google.android.material.dialog.MaterialAlertDialogBuilder(context)
                    .setTitle(item.title)
                    .setMessage(item.details)
                    .setPositiveButton(item.actionLabel) { _, _ -> onTroubleshoot(item.action) }
                    .setNegativeButton(R.string.close_label, null)
                    .show()
            }
            .setNegativeButton(R.string.close_label, null)
            .show()
    }
}
