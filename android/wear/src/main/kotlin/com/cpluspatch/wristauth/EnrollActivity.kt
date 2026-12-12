package com.cpluspatch.wristauth

import android.os.Bundle
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import androidx.wear.compose.material3.MaterialTheme
import com.cpluspatch.wristauth.proto.Enroll
import com.cpluspatch.wristauth.proto.ProtocolException
import com.cpluspatch.wristauth.proto.parse

class EnrollActivity : ComponentActivity() {
    private val viewModel: EnrollViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        if (viewModel.enroll == null) {
            // The extra is untrusted input, so it goes through parse like a message from the phone.
            val enroll = parseEnroll(intent.getByteArrayExtra(EXTRA_ENROLL))
                ?.takeUnless { it.isExpired() || !it.isUsable() }
            enroll?.let { Notifications.cancelEnroll(this, it.nonce) }
            viewModel.load(enroll)
        }

        setContent {
            BackHandler(enabled = viewModel.state is EnrollState.Working) {}

            MaterialTheme {
                EnrollScreen(
                    state = viewModel.state,
                    onAccept = viewModel::accept,
                    onReplace = viewModel::replace,
                    onRetry = viewModel::retry,
                    onClose = ::finish,
                )
            }
        }
    }

    private fun parseEnroll(raw: ByteArray?): Enroll? =
        try {
            raw?.let(::parse) as? Enroll
        } catch (e: ProtocolException) {
            Log.w(TAG, "invalid enroll extra: ${e.kind}")
            null
        }

    companion object {
        const val EXTRA_ENROLL = "com.cpluspatch.wristauth.ENROLL"
    }
}
