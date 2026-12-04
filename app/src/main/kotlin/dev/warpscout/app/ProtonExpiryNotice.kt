package dev.warpscout.app

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.work.Data
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.Worker
import androidx.work.WorkerParameters
import dev.warpscout.core.crypto.Crypto
import dev.warpscout.core.lists.ProtonFree
import java.util.concurrent.TimeUnit

/** Запланировать заблаговременное напоминание об истечении созданного в приложении ключа Proton. */
object ProtonExpiryNotice {
    private const val WORK_NAME = "warpscout-proton-key-expiry"
    private const val CHANNEL = "warpscout.proton.expiry"
    private const val NOTIFICATION_ID = 4205
    private const val PROTON_DOWN_NOTIFICATION_ID = 4204
    private const val REMIND_BEFORE_MS = 14L * 24 * 60 * 60 * 1000
    private const val KEY_EXPIRY = "expiry"
    private const val KEY_PUBLIC = "publicKey"

    /** Вызывается при сохранении нового ключа — заменяет прежнее напоминание. */
    fun schedule(context: Context, expiresAt: Long, publicKey: String) {
        enqueue(context, expiresAt, publicKey, replace = true)
    }

    /** Восстанавливает напоминание для сохранённого ключа, не пересоздавая его при каждом запуске. */
    fun ensureScheduled(context: Context, expiresAt: Long, publicKey: String) {
        enqueue(context, expiresAt, publicKey, replace = false)
    }

    private fun enqueue(context: Context, expiresAt: Long, publicKey: String, replace: Boolean) {
        val app = context.applicationContext
        val prefs = Prefs(app)
        if (expiresAt <= 0L || publicKey.isBlank()) {
            if (replace) {
                WorkManager.getInstance(app).cancelUniqueWork(WORK_NAME)
                prefs.protonExpiryNoticeScheduled = ""
            }
            return
        }
        val identity = "$expiresAt|$publicKey"
        if (prefs.protonExpiryNoticeSent == identity || (!replace && prefs.protonExpiryNoticeScheduled == identity)) return
        val delay = (expiresAt - REMIND_BEFORE_MS - System.currentTimeMillis()).coerceAtLeast(0L)
        val request = OneTimeWorkRequestBuilder<ProtonExpiryWorker>()
            .setInitialDelay(delay, TimeUnit.MILLISECONDS)
            .setInputData(
                Data.Builder()
                    .putLong(KEY_EXPIRY, expiresAt)
                    .putString(KEY_PUBLIC, publicKey)
                    .build()
            )
            .build()
        WorkManager.getInstance(app).enqueueUniqueWork(WORK_NAME, ExistingWorkPolicy.REPLACE, request)
        prefs.protonExpiryNoticeScheduled = identity
    }

    internal fun post(context: Context, expiresAt: Long) {
        val app = context.applicationContext
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val manager = app.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            manager.createNotificationChannel(
                NotificationChannel(CHANNEL, app.getString(R.string.proton_expiry_channel), NotificationManager.IMPORTANCE_DEFAULT).apply {
                    setSound(null, null)
                    enableVibration(false)
                }
            )
        }
        val open = PendingIntent.getActivity(
            app,
            NOTIFICATION_ID,
            Intent(app, MainActivity::class.java)
                .setAction(ACTION_PROTON_RENEW)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val date = java.text.SimpleDateFormat("dd.MM.yyyy", java.util.Locale.getDefault())
            .format(java.util.Date(expiresAt))
        val text = app.getString(R.string.proton_expiry_text, date)
        val notification = NotificationCompat.Builder(app, CHANNEL)
            .setContentTitle(app.getString(R.string.proton_expiry_title))
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setSmallIcon(R.drawable.ic_stat_wilyscout)
            .setPriority(NotificationCompat.PRIORITY_DEFAULT)
            .setOnlyAlertOnce(true)
            .setAutoCancel(true)
            .setContentIntent(open)
            .addAction(0, app.getString(R.string.proton_expiry_action), open)
            .build()
        val manager = app.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        manager.notify(NOTIFICATION_ID, notification)
    }

    internal fun clear(context: Context) {
        runCatching {
            val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            manager.cancel(NOTIFICATION_ID)
            manager.cancel(PROTON_DOWN_NOTIFICATION_ID)
        }
    }

    internal fun isCurrentKey(prefs: Prefs, expectedExpiry: Long, expectedPublic: String): Boolean {
        if (prefs.protonKeyExpires != expectedExpiry || prefs.protonKeyPublic != expectedPublic) return false
        if ((!prefs.secondExitOn && !prefs.primaryProton) || prefs.secondProfile != 1 || !ProtonFree.isProton(prefs.secondProtonConf)) return false
        val privateText = prefs.secondProtonConf.lineSequence()
            .map { it.substringBefore('#').trim() }
            .firstOrNull { it.substringBefore('=').trim().equals("PrivateKey", ignoreCase = true) }
            ?.substringAfter('=')?.trim() ?: return false
        return runCatching {
            Crypto.base64(Crypto.publicOf(Crypto.unBase64(privateText))) == expectedPublic
        }.getOrDefault(false)
    }

    internal const val INPUT_EXPIRY = KEY_EXPIRY
    internal const val INPUT_PUBLIC = KEY_PUBLIC
}

/** Однократная задача WorkManager: сработает и если приложение долго не открывали. */
class ProtonExpiryWorker(appContext: Context, params: WorkerParameters) : Worker(appContext, params) {
    override fun doWork(): Result {
        val expiry = inputData.getLong(ProtonExpiryNotice.INPUT_EXPIRY, 0L)
        val publicKey = inputData.getString(ProtonExpiryNotice.INPUT_PUBLIC).orEmpty()
        if (expiry <= 0L || publicKey.isBlank()) return Result.success()
        val prefs = Prefs(applicationContext)
        if (!ProtonExpiryNotice.isCurrentKey(prefs, expiry, publicKey)) return Result.success()
        val identity = "$expiry|$publicKey"
        runCatching { ProtonExpiryNotice.post(applicationContext, expiry) }
            .onFailure { TunnelDebug.stage("Proton: напоминание о сроке ключа не показалось (${it.javaClass.simpleName})") }
        prefs.protonExpiryNoticeSent = identity
        return Result.success()
    }
}
