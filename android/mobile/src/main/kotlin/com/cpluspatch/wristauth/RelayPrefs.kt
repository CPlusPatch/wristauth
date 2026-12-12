package com.cpluspatch.wristauth

import android.content.Context
import android.content.SharedPreferences

object RelayPrefs {
    const val FILE = "relay"
    const val ENDPOINT = "endpoint"
    const val TEMPORARY = "temporary"
    const val FAILURE = "failure"

    fun of(context: Context): SharedPreferences =
        context.getSharedPreferences(FILE, Context.MODE_PRIVATE)
}
