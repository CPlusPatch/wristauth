package com.cpluspatch.wristauth

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.graphics.drawable.Icon
import android.util.Log
import com.cpluspatch.wristauth.proto.Auth
import com.cpluspatch.wristauth.proto.Enroll

object Notifications {
    private const val ENROLL_CHANNEL = "enroll"
    private const val AUTH_CHANNEL = "auth"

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
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(context.getString(R.string.notif_enroll_title, enroll.hostId))
            .setContentText(context.getString(R.string.notif_enroll_text, enroll.user))
            .setContentIntent(tap)
            .setAutoCancel(true)
            .build()

        manager.notify(id, notification)
    }

    /** Posts the approval prompt for [auth]. [raw] is its wire bytes, which the activity parses again and signs. */
    fun notifyAuth(context: Context, auth: Auth, raw: ByteArray) {
        val manager = context.getSystemService(NotificationManager::class.java)
        if (!manager.areNotificationsEnabled()) {
            Log.w(TAG, "notifications not permitted, dropping auth")
            return
        }

        manager.createNotificationChannel(
            NotificationChannel(
                AUTH_CHANNEL,
                context.getString(R.string.notif_channel_auth),
                NotificationManager.IMPORTANCE_HIGH,
            ).apply { enableVibration(true) },
        )

        val id = notificationId(auth.nonce)
        val open = Intent(context, ApprovalActivity::class.java)
            .putExtra(ApprovalActivity.EXTRA_AUTH, raw)
        val tap = PendingIntent.getActivity(
            context,
            id,
            open,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val text = auth.cmd?.let { context.getString(R.string.notif_auth_text_cmd, auth.user, it) } ?: auth.user
        val builder = Notification.Builder(context, AUTH_CHANNEL)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(context.getString(R.string.notif_auth_title, auth.service, auth.hostId))
            .setContentText(text)
            .setContentIntent(tap)
            .setAutoCancel(true)
            // A timeout of 0 means none, so an already past exp still gets a short one.
            .setTimeoutAfter(millisUntil(auth.exp).coerceAtLeast(1))

        if (Settings(context).inlineApprove) {
            val approve = PendingIntent.getActivity(
                context,
                id + 1,
                // Its own action keeps this PendingIntent distinct from every tap intent.
                Intent(open).setAction(ApprovalActivity.EXTRA_APPROVE).putExtra(ApprovalActivity.EXTRA_APPROVE, true),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
            val icon = Icon.createWithResource(context, R.drawable.ic_check)
            builder.addAction(
                Notification.Action.Builder(icon, context.getString(R.string.approval_approve), approve).build(),
            )
        }

        // Android 14+ grants full-screen intents to non-call apps only if the user allows it.
        if (manager.canUseFullScreenIntent()) builder.setFullScreenIntent(tap, true)

        manager.notify(id, builder.build())
    }

    fun cancel(context: Context, nonce: ByteArray) {
        context.getSystemService(NotificationManager::class.java).cancel(notificationId(nonce))
    }

    private fun notificationId(nonce: ByteArray) = nonce.contentHashCode()
}
