package com.cpluspatch.wristauth

import android.util.Log
import com.google.android.gms.wearable.MessageEvent
import com.google.android.gms.wearable.WearableListenerService

class MessageListener : WearableListenerService() {
    override fun onMessageReceived(event: MessageEvent) {
        Log.i("wristauth", "received ${event.data.size} bytes on ${event.path}")
    }
}
