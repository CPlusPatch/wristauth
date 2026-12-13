package com.cpluspatch.wristauth

import android.app.Application
import android.util.Log
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.cpluspatch.wristauth.proto.Enroll
import com.cpluspatch.wristauth.proto.EnrollResp
import com.cpluspatch.wristauth.proto.fingerprint
import com.cpluspatch.wristauth.proto.toJson
import java.io.IOException
import java.security.GeneralSecurityException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Holds the enrollment so it survives recreation. Only one job runs at a time. */
class EnrollViewModel(application: Application) : AndroidViewModel(application) {
    var enroll: Enroll? = null
        private set

    var state: EnrollState by mutableStateOf(EnrollState.Invalid)
        private set

    // Set once the key exists, so Retry only posts again.
    private var pendingBody: ByteArray? = null
    private var pendingFingerprint: String? = null
    private var job: Job? = null

    fun load(request: Enroll?) {
        enroll = request
        state = request?.let { EnrollState.Prompt(it.hostId, it.user) } ?: EnrollState.Invalid
    }

    fun accept() {
        if (job?.isActive == true) return

        val request = enroll?.takeUnless { it.isExpired() }
        if (request == null) {
            state = EnrollState.Invalid
            return
        }

        if (Keys.exists(Keys.alias(request.hostId, request.user))) {
            state = EnrollState.ConfirmReplace(request.hostId, request.user)
        } else {
            replace()
        }
    }

    fun replace() {
        if (job?.isActive == true) return

        val request = enroll ?: return
        state = EnrollState.Working

        job = viewModelScope.launch {
            val alias = Keys.alias(request.hostId, request.user)
            val pairing = Pairing(request.hostId, request.user, request.respUrl, request.respToken)
            val key = try {
                withContext(Dispatchers.Default) {
                    Keys.generate(alias, request.nonce).also { Pairings(getApplication()).save(pairing) }
                }
            } catch (e: GeneralSecurityException) {
                return@launch keyFailed(e)
            } catch (e: RuntimeException) {
                return@launch keyFailed(e)
            }

            pendingBody = EnrollResp(request.hostId, request.nonce, key.spki, key.attestation).toJson()
            pendingFingerprint = fingerprint(key.spki)
            post()
        }
    }

    fun retry() {
        if (job?.isActive == true) return

        if (pendingBody == null) {
            replace()
        } else {
            state = EnrollState.Working
            job = viewModelScope.launch { post() }
        }
    }

    private suspend fun post() {
        val request = enroll ?: return
        val body = pendingBody ?: return
        val fingerprint = pendingFingerprint ?: return

        state = try {
            postJson(request.respUrl, request.respToken, body)
            EnrollState.Done(fingerprint)
        } catch (e: HttpException) {
            Log.w(TAG, "enroll_resp rejected: ${e.status}")
            val rejected = e.status < 500
            EnrollState.Failed(if (rejected) R.string.enroll_error_rejected else R.string.enroll_error_unreachable)
        } catch (e: IOException) {
            // The message can hold the host name, so only the class is logged.
            Log.w(TAG, "enroll_resp failed: ${e.javaClass.simpleName}")
            EnrollState.Failed(R.string.enroll_error_unreachable)
        }
    }

    private fun keyFailed(e: Exception) {
        Log.w(TAG, "key generation failed: ${e.javaClass.simpleName}")
        state = EnrollState.Failed(R.string.enroll_error_key)
    }
}
