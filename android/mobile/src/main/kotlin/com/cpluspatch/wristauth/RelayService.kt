package com.cpluspatch.wristauth

import android.util.Log
import com.google.android.gms.wearable.CapabilityClient
import com.google.android.gms.wearable.Wearable
import org.unifiedpush.android.connector.FailedReason
import org.unifiedpush.android.connector.PushService
import org.unifiedpush.android.connector.data.PushEndpoint
import org.unifiedpush.android.connector.data.PushMessage

const val SIGNER_CAPABILITY = "wristauth_signer"
const val MESSAGE_PATH = "/wristauth/msg"
private const val TAG = "wristauth"

/** Forwards pushes to the watch untouched. Never parse, store or log the content. */
class RelayService : PushService() {
    override fun onNewEndpoint(endpoint: PushEndpoint, instance: String) {
        RelayPrefs.of(this).edit()
            .putString(RelayPrefs.ENDPOINT, endpoint.url)
            .putBoolean(RelayPrefs.TEMPORARY, endpoint.temporary)
            .remove(RelayPrefs.FAILURE)
            .apply()
    }

    override fun onUnregistered(instance: String) {
        RelayPrefs.of(this).edit()
            .remove(RelayPrefs.ENDPOINT)
            .remove(RelayPrefs.TEMPORARY)
            .apply()
    }

    override fun onRegistrationFailed(reason: FailedReason, instance: String) {
        RelayPrefs.of(this).edit().putString(RelayPrefs.FAILURE, reason.name).apply()
    }

    override fun onMessage(message: PushMessage, instance: String) {
        val bytes = message.content
        val messages = Wearable.getMessageClient(this)

        Wearable.getCapabilityClient(this)
            .getCapability(SIGNER_CAPABILITY, CapabilityClient.FILTER_REACHABLE)
            .addOnSuccessListener { info ->
                Log.i(TAG, "relaying ${bytes.size} bytes to ${info.nodes.size} nodes")
                for (node in info.nodes) {
                    messages.sendMessage(node.id, MESSAGE_PATH, bytes)
                        .addOnFailureListener { Log.w(TAG, "send failed: ${it.javaClass.simpleName}") }
                }
            }
            .addOnFailureListener { Log.w(TAG, "capability lookup failed: ${it.javaClass.simpleName}") }
    }
}
