package com.cpluspatch.wristauth

import android.content.Context
import android.util.Log
import com.cpluspatch.wristauth.proto.Auth
import java.io.IOException
import java.security.GeneralSecurityException
import org.json.JSONException

/** Milliseconds until [exp] (Unix seconds) on the local clock. Zero or less once the host has stopped waiting. */
internal fun millisUntil(exp: Long): Long = exp * 1000 - System.currentTimeMillis()

/** The pairing to answer this request with, or null if the watch has no key or no readable pairing for it. */
internal fun Auth.findPairing(context: Context): Pairing? {
    val alias = Keys.alias(hostId, user)

    return try {
        if (Keys.exists(alias)) Pairings(context).get(alias) else null
    } catch (e: GeneralSecurityException) {
        Log.w(TAG, "can't read pairing: ${e.javaClass.simpleName}")
        null
    } catch (e: IOException) {
        Log.w(TAG, "can't read pairing: ${e.javaClass.simpleName}")
        null
    } catch (e: JSONException) {
        Log.w(TAG, "can't read pairing: ${e.javaClass.simpleName}")
        null
    } catch (e: IllegalArgumentException) {
        // Bad base64 in the stored token.
        Log.w(TAG, "can't read pairing: ${e.javaClass.simpleName}")
        null
    }
}
