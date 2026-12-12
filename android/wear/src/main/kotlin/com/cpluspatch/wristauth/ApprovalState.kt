package com.cpluspatch.wristauth

import androidx.annotation.StringRes
import com.cpluspatch.wristauth.proto.Verdict

sealed interface ApprovalState {
    data object Invalid : ApprovalState

    class Prompt(
        val hostId: String,
        val user: String,
        val service: String,
        val tty: String?,
        val cmd: String?,
        val secondsLeft: Long,
    ) : ApprovalState

    data object Working : ApprovalState

    class Sent(val verdict: Verdict) : ApprovalState

    data object Expired : ApprovalState

    class Failed(@StringRes val message: Int, val canRetry: Boolean) : ApprovalState
}
