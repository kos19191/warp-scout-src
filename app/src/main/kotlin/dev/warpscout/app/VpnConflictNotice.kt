package dev.warpscout.app

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import android.provider.Settings
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat

/** A tap-through warning for boot/system starts that cannot show an Activity dialog. */
object VpnConflictNotice {
    private const val CHANNEL = "vpn-conflict"
    private const val NOTICE_ID = 7319

    fun clear(context: Context) = runCatching {
        NotificationManagerCompat.from(context.applicationContext).cancel(NOTICE_ID)
    }

    fun show(context: Context, iface: String, reason: String) = runCatching {
        val app = context.applicationContext
        val manager = app.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && manager.getNotificationChannel(CHANNEL) == null) {
            manager.createNotificationChannel(
                NotificationChannel(
                    CHANNEL,
                    app.getString(R.string.vpn_conflict_channel),
                    NotificationManager.IMPORTANCE_DEFAULT
                ).apply {
                    description = app.getString(R.string.vpn_conflict_channel_description)
                    setShowBadge(false)
                }
            )
        }
        val settings = Intent(Settings.ACTION_VPN_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        val pending = PendingIntent.getActivity(
            app,
            NOTICE_ID,
            settings,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val notice = NotificationCompat.Builder(app, CHANNEL)
            .setSmallIcon(R.drawable.ic_tile_tunnel)
            .setContentTitle(app.getString(R.string.vpn_conflict_notice_title))
            .setContentText(app.getString(R.string.vpn_conflict_notice_text, iface))
            .setStyle(
                NotificationCompat.BigTextStyle().bigText(
                    app.getString(R.string.vpn_conflict_notice_big, iface, reason)
                )
            )
            .setCategory(NotificationCompat.CATEGORY_STATUS)
            .setAutoCancel(true)
            .setContentIntent(pending)
            .addAction(0, app.getString(R.string.foreign_vpn_settings), pending)
            .build()
        NotificationManagerCompat.from(app).notify(NOTICE_ID, notice)
    }
}
