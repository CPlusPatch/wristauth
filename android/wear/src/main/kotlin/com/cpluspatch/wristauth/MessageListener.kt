package com.cpluspatch.wristauth

import android.util.Log
import com.cpluspatch.wristauth.proto.Auth
import com.cpluspatch.wristauth.proto.AuthResp
import com.cpluspatch.wristauth.proto.Cancel
import com.cpluspatch.wristauth.proto.Enroll
import com.cpluspatch.wristauth.proto.EnrollResp
import com.cpluspatch.wristauth.proto.ProtocolException
import com.cpluspatch.wristauth.proto.parse
import com.google.android.gms.wearable.MessageEvent
import com.google.android.gms.wearable.WearableListenerService

internal const val TAG = "wristauth"

private const val MESSAGE_PATH = "/wristauth/msg"

class MessageListener : WearableListenerService() {
    override fun onMessageReceived(event: MessageEvent) {
        if (event.path != MESSAGE_PATH) {
            Log.w(TAG, "dropped message on unknown path")
            return
        }

        val message = try {
            parse(event.data)
        } catch (e: ProtocolException) {
            Log.w(TAG, "dropped invalid message: ${e.kind}")
            return
        }

        when (message) {
            is Enroll -> {
                if (message.isExpired()) {
                    Log.w(TAG, "dropped expired enroll")
                    return
                }

                if (!message.isUsable()) {
                    Log.w(TAG, "dropped unusable enroll")
                    return
                }

                Notifications.notifyEnroll(this, message, event.data)
            }
            is Auth, is Cancel -> Log.i(TAG, "${message.type} not handled yet")
            is AuthResp, is EnrollResp -> Log.w(TAG, "dropped ${message.type}, not for the watch")
        }
    }
}
