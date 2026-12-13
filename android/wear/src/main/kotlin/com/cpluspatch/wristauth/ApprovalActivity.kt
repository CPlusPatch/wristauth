package com.cpluspatch.wristauth

import android.os.Bundle
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import androidx.lifecycle.lifecycleScope
import com.cpluspatch.wristauth.proto.Auth
import com.cpluspatch.wristauth.proto.ProtocolException
import com.cpluspatch.wristauth.proto.parse
import kotlinx.coroutines.launch

class ApprovalActivity : ComponentActivity() {
    private val viewModel: ApprovalViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        if (viewModel.nonce == null) {
            // The extra is untrusted input, so it goes through parse like a message from the phone.
            val raw = intent.getByteArrayExtra(EXTRA_AUTH)
            val auth = parseAuth(raw)?.takeUnless { millisUntil(it.exp) <= 0 }
            viewModel.load(auth, raw, auth?.findPairing(this))
            if (intent.getBooleanExtra(EXTRA_APPROVE, false)) viewModel.approve()
        }

        viewModel.nonce?.let { nonce ->
            Notifications.cancel(this, nonce)
            lifecycleScope.launch {
                PendingCancels.await(nonce)
                finish()
            }
        }

        setContent {
            BackHandler(enabled = viewModel.state is ApprovalState.Working) {}

            WristauthTheme {
                ApprovalScreen(
                    state = viewModel.state,
                    onApprove = viewModel::approve,
                    onDeny = viewModel::deny,
                    onUsePassword = viewModel::usePassword,
                    onRetry = viewModel::retry,
                    onClose = ::finish,
                )
            }
        }
    }

    private fun parseAuth(raw: ByteArray?): Auth? =
        try {
            raw?.let(::parse) as? Auth
        } catch (e: ProtocolException) {
            Log.w(TAG, "invalid auth extra: ${e.kind}")
            null
        }

    companion object {
        const val EXTRA_AUTH = "com.cpluspatch.wristauth.AUTH"
        const val EXTRA_APPROVE = "com.cpluspatch.wristauth.APPROVE"
    }
}
