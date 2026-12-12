package com.cpluspatch.wristauth

import android.app.Application
import android.util.Log
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.cpluspatch.wristauth.proto.Auth
import com.cpluspatch.wristauth.proto.AuthResp
import com.cpluspatch.wristauth.proto.Verdict
import com.cpluspatch.wristauth.proto.toJson
import java.io.IOException
import android.security.keystore.KeyPermanentlyInvalidatedException
import java.security.GeneralSecurityException
import java.security.KeyStoreException
import java.security.ProviderException
import java.security.UnrecoverableKeyException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private class Request(val auth: Auth, val raw: ByteArray, val pairing: Pairing)

/** Holds the approval request so it survives recreation. Only one job runs at a time. */
class ApprovalViewModel(application: Application) : AndroidViewModel(application) {
    private var request: Request? = null

    /** Set once a response is chosen, so Retry sends the same verdict. */
    private var verdict: Verdict? = null
    private var job: Job? = null

    var state: ApprovalState by mutableStateOf(ApprovalState.Invalid)
        private set

    val nonce: ByteArray? get() = request?.auth?.nonce

    fun load(auth: Auth?, raw: ByteArray?, pairing: Pairing?) {
        if (auth == null || raw == null || pairing == null) {
            state = ApprovalState.Invalid
            return
        }

        request = Request(auth, raw, pairing)
        state = prompt(auth)

        viewModelScope.launch { countdown(auth) }
    }

    fun approve() = respond(Verdict.APPROVE)

    fun deny() = respond(Verdict.DENY)

    fun usePassword() = respond(Verdict.PASSWORD)

    fun retry() {
        verdict?.let(::respond)
    }

    private fun respond(choice: Verdict) {
        if (job?.isActive == true) return

        if (state !is ApprovalState.Prompt && state !is ApprovalState.Failed) return

        val current = request ?: return

        if (millisUntil(current.auth.exp) <= 0) {
            state = ApprovalState.Expired
            return
        }

        verdict = choice
        state = ApprovalState.Working

        job = viewModelScope.launch {
            val sig = if (choice == Verdict.APPROVE) {
                try {
                    withContext(Dispatchers.Default) {
                        Keys.sign(Keys.alias(current.auth.hostId, current.auth.user), current.raw)
                    }
                } catch (e: KeyPermanentlyInvalidatedException) {
                    return@launch signFailed(e, canRetry = false)
                } catch (e: UnrecoverableKeyException) {
                    return@launch signFailed(e, canRetry = false)
                } catch (e: KeyStoreException) {
                    return@launch signFailed(e, canRetry = false)
                } catch (e: GeneralSecurityException) {
                    return@launch signFailed(e, canRetry = true)
                } catch (e: ProviderException) {
                    return@launch signFailed(e, canRetry = true)
                } catch (e: IOException) {
                    return@launch signFailed(e, canRetry = true)
                }
            } else {
                null
            }

            post(current, AuthResp(current.auth.hostId, current.auth.nonce, choice, sig).toJson(), choice)
        }
    }

    private suspend fun post(current: Request, body: ByteArray, choice: Verdict) {
        state = try {
            postJson(current.pairing.respUrl, current.pairing.respToken, body)
            ApprovalState.Sent(choice)
        } catch (e: HttpException) {
            Log.w(TAG, "auth_resp rejected: ${e.status}")
            if (e.status < 500) {
                ApprovalState.Failed(R.string.approval_error_rejected, canRetry = false)
            } else {
                ApprovalState.Failed(R.string.approval_error_unreachable, canRetry = true)
            }
        } catch (e: IOException) {
            // The message can hold the host name, so only the class is logged.
            Log.w(TAG, "auth_resp failed: ${e.javaClass.simpleName}")
            ApprovalState.Failed(R.string.approval_error_unreachable, canRetry = true)
        }
    }

    private fun signFailed(e: Exception, canRetry: Boolean) {
        Log.w(TAG, "signing failed: ${e.javaClass.simpleName}")
        val message = if (canRetry) R.string.approval_error_locked else R.string.approval_error_key
        state = ApprovalState.Failed(message, canRetry)
    }

    /** Updates the seconds left until the host stops waiting, then switches to Expired unless a post is in flight. */
    private suspend fun countdown(auth: Auth) {
        while (state !is ApprovalState.Sent && state !is ApprovalState.Expired && state !is ApprovalState.Invalid) {
            val remaining = millisUntil(auth.exp)
            if (remaining <= 0 && state !is ApprovalState.Working) {
                state = ApprovalState.Expired
                return
            }

            if (state is ApprovalState.Prompt) state = prompt(auth, remaining)

            // Wake when the displayed second changes.
            val wait = remaining % 1000
            delay(if (wait <= 0L) 1000 else wait)
        }
    }

    private fun prompt(auth: Auth, remaining: Long = millisUntil(auth.exp)) =
        ApprovalState.Prompt(
            hostId = auth.hostId,
            user = auth.user,
            service = auth.service,
            tty = auth.tty,
            cmd = auth.cmd,
            secondsLeft = (remaining + 999) / 1000,
        )
}
