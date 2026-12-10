package dev.warpscout.app

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Typeface
import android.widget.ScrollView
import android.widget.TextView
import com.google.android.material.dialog.MaterialAlertDialogBuilder

/**
 * Отчёт об аварийном завершении — **на главном экране**, а не в журнале (beta4-10.23).
 *
 * Почему так. После вылета человеку нужно открыть журнал, найти раздел «Падения», скопировать
 * текст — а если приложение вылетает снова и снова, добраться до журнала просто нечем. Просьба
 * была прямой: «после краша даже в журнал нет возможности зайти, сделай всю информацию об аварийном
 * завершении на начальном экране, с возможностью отправить отчёт».
 *
 * Внутри — версия, устройство, причина со стеком и последние строки журнала; кнопка «Отправить
 * отчёт» отдаёт всё это мессенджеру или почте готовым текстом, без ручного копирования.
 *
 * С beta4-10.30 при запуске этот отчёт не открывается сам и плашки на главном экране больше нет
 * (просьба 07.12: «оставь только в журнале информацию»). Причина прошлого падения пишется в журнал
 * при старте (см. MainActivity.logCrashIfAny) и целиком попадает в выгруженный журнал. Окно
 * осталось на случай, если понадобится показать отчёт по нажатию откуда-то ещё.
 *
 * Отдельно от [SafeMode]: тот показывает отчёт **до** построения интерфейса и на голых TextView,
 * потому что тема могла не загрузиться. Здесь интерфейс уже построен, поэтому обычный диалог.
 */
object CrashUi {

    /** Показать отчёт. Сбой самого отчёта не должен ронять экран — вызывающий оборачивает в try. */
    fun show(activity: Activity, report: String, onClose: () -> Unit = {}) {
        val text = TextView(activity).apply {
            text = report
            textSize = 11f
            typeface = Typeface.MONOSPACE
            setTextIsSelectable(true)
            setPadding(dp(activity, 18), dp(activity, 10), dp(activity, 18), 0)
        }
        val hint = TextView(activity).apply {
            setText(R.string.crash_report_hint)
            textSize = 13f
            setPadding(dp(activity, 18), dp(activity, 4), dp(activity, 18), dp(activity, 4))
        }
        val scroll = ScrollView(activity).apply {
            addView(
                android.widget.LinearLayout(activity).apply {
                    orientation = android.widget.LinearLayout.VERTICAL
                    addView(hint)
                    addView(text)
                }
            )
        }
        MaterialAlertDialogBuilder(activity)
            .setTitle(R.string.crash_report_title)
            .setView(scroll)
            .setPositiveButton(R.string.crash_report_send) { _, _ ->
                share(activity, report)
                onClose()
            }
            .setNeutralButton(R.string.crash_report_copy) { _, _ ->
                copy(activity, report)
                onClose()
            }
            .setNegativeButton(R.string.crash_report_continue) { _, _ -> onClose() }
            .setOnCancelListener { onClose() }
            .show()
    }

    private fun share(activity: Activity, text: String) {
        runCatching {
            val send = Intent(Intent.ACTION_SEND).apply {
                type = "text/plain"
                putExtra(Intent.EXTRA_SUBJECT, activity.getString(R.string.crash_report_title))
                putExtra(Intent.EXTRA_TEXT, text)
            }
            activity.startActivity(Intent.createChooser(send, activity.getString(R.string.crash_report_send)))
        }
    }

    private fun copy(activity: Activity, text: String) {
        runCatching {
            val cm = activity.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText("WilyScout", text))
        }
    }

    private fun dp(activity: Activity, value: Int): Int =
        (value * activity.resources.displayMetrics.density).toInt()
}
