package com.cpluspatch.wristauth

import android.content.Context
import androidx.core.content.edit

/** User options, kept in their own preferences file. */
class Settings(context: Context) {
    private val prefs = context.getSharedPreferences("settings", Context.MODE_PRIVATE)

    var inlineApprove: Boolean
        get() = prefs.getBoolean("inline_approve", false)
        set(value) = prefs.edit { putBoolean("inline_approve", value) }
}
