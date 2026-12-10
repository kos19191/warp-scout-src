package dev.warpscout.app

import android.content.Context
import androidx.work.Constraints
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import java.util.concurrent.TimeUnit

/** Периодический авто-подбор: раз в N часов (0 — выключено), только когда есть сеть. */
object Schedule {

    private const val NAME = "warpscout-tune"
    const val DEFAULT_PERIOD_HOURS = 24

    /** Периоды, между которыми выбирает пользователь (часы; 0 — выключено). */
    val PERIODS = listOf(0, 1, 3, 6, 12, 24)

    /**
     * Минимальный период у WorkManager — 15 минут, поэтому часы безопасны даже для «каждый час»:
     * система всё равно может отложить запуск (Doze), и это нормально для фонового подбора.
     */
    fun enable(context: Context, hours: Int = DEFAULT_PERIOD_HOURS) {
        WorkManager.getInstance(context).enqueueUniquePeriodicWork(
            NAME,
            ExistingPeriodicWorkPolicy.UPDATE,
            request(hours)
        )
    }

    /**
     * Вызов при старте экрана: добавить расписание только если его ещё нет. KEEP важен — простое
     * открытие приложения не должно каждый раз переносить ежедневный подбор ещё на одни сутки.
     */
    fun ensureEnabled(context: Context, hours: Int = DEFAULT_PERIOD_HOURS) {
        WorkManager.getInstance(context).enqueueUniquePeriodicWork(
            NAME,
            ExistingPeriodicWorkPolicy.KEEP,
            request(hours)
        )
    }

    fun disable(context: Context) {
        WorkManager.getInstance(context).cancelUniqueWork(NAME)
    }

    private fun request(hours: Int) = PeriodicWorkRequestBuilder<TuneWorker>(
        hours.coerceIn(1, 24).toLong(), TimeUnit.HOURS
    )
        // Первый скан — через полный выбранный интервал, а не сразу при первой загрузке приложения.
        .setInitialDelay(hours.coerceIn(1, 24).toLong(), TimeUnit.HOURS)
        .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
        .build()
}
