package com.cpluspatch.wristauth

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.util.Log
import com.cpluspatch.wristauth.proto.Enroll

object Notifications {
    private const val ENROLL_CHANNEL = "enroll"

    /** Posts the pairing prompt for [enroll]. [raw] is its wire bytes, which the activity parses again. */
    fun notifyEnroll(context: Context, enroll: Enroll, raw: ByteArray) {
        val manager = context.getSystemService(NotificationManager::class.java)
        if (!manager.areNotificationsEnabled()) {
            Log.w(TAG, "notifications not permitted, dropping enroll")
            return
        }

        manager.createNotificationChannel(
            NotificationChannel(
                ENROLL_CHANNEL,
                context.getString(R.string.notif_channel_enroll),
                NotificationManager.IMPORTANCE_HIGH,
            ),
        )

        val id = notificationId(enroll.nonce)
        val open = Intent(context, EnrollActivity::class.java)
            .putExtra(EnrollActivity.EXTRA_ENROLL, raw)
        val tap = PendingIntent.getActivity(
            context,
            id,
            open,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val notification = Notification.Builder(context, ENROLL_CHANNEL)
            .setSmallIcon(android.R.drawable.sym_def_app_icon)
            .setContentTitle(context.getString(R.string.notif_enroll_title, enroll.hostId))
            .setContentText(context.getString(R.string.notif_enroll_text, enroll.user))
            .setContentIntent(tap)
            .setAutoCancel(true)
            .build()

        manager.notify(id, notification)
    }

    fun cancelEnroll(context: Context, nonce: ByteArray) {
        context.getSystemService(NotificationManager::class.java).cancel(notificationId(nonce))
    }

    private fun notificationId(nonce: ByteArray) = nonce.contentHashCode()
}
