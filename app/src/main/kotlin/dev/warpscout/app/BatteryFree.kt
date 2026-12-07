package dev.warpscout.app

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.PowerManager
import android.provider.Settings

/**
 * «Не выгружать приложение» — исключение из оптимизации батареи (beta4-10.25).
 *
 * Повод. В журнале с телефона видно: туннель работал до 01:58, дальше — тишина до утра, и ни одной
 * строки об остановке. Приложение не выключалось, его закрыли снаружи: Samsung, Vivo и прочие
 * «оптимизаторы» выгружают фоновые приложения ради заряда, а вместе с процессом пропадает VpnService.
 *
 * Само приложение эту настройку поменять не может — только попросить у системы экран, где человек
 * нажимает «Без ограничений». Поэтому: [ignored] проверяет текущее состояние, [request] открывает
 * системное разрешение, [openSettings] — общий экран оптимизации батареи (для телефонов, где
 * точечного разрешения нет).
 *
 * Всё в `runCatching`: на части прошивок этих экранов нет вовсе, и нажатие не должно ничего ронять.
 */
object BatteryFree {

    /** Приложение уже исключено из оптимизации (или спросить нечего — считаем, что всё в порядке). */
    fun ignored(context: Context): Boolean = runCatching {
        val pm = context.getSystemService(PowerManager::class.java) ?: return runCatching { true }.getOrDefault(true)
        pm.isIgnoringBatteryOptimizations(context.packageName)
    }.getOrDefault(true)

    /** Точечное разрешение «без ограничений» для нашего приложения. */
    fun request(activity: Activity) {
        val direct = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS)
            .setData(Uri.parse("package:" + activity.packageName))
        val opened = runCatching { activity.startActivity(direct) }.isSuccess
        if (!opened) openSettings(activity)
    }

    /** Общий список приложений с ограничениями батареи. */
    fun openSettings(activity: Activity) {
        runCatching {
            activity.startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
        }.onFailure {
            runCatching { activity.startActivity(Intent(Settings.ACTION_SETTINGS)) }
        }
    }
}
