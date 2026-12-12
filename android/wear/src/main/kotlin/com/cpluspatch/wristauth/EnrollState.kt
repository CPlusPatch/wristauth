package com.cpluspatch.wristauth

import androidx.annotation.StringRes

sealed interface EnrollState {
    data object Invalid : EnrollState

    class Prompt(val hostId: String, val user: String) : EnrollState

    class ConfirmReplace(val hostId: String, val user: String) : EnrollState

    data object Working : EnrollState

    class Done(val fingerprint: String) : EnrollState

    class Failed(@StringRes val message: Int) : EnrollState
}
