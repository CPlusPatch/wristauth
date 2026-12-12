package com.cpluspatch.wristauth

import com.cpluspatch.wristauth.proto.Enroll
import java.net.MalformedURLException
import java.net.URL

/** Clock skew allowed between the host and this watch, in seconds. */
private const val SKEW_SECS = 60

/** True once the local clock is past [Enroll.exp] (Unix seconds) plus the allowed skew. */
internal fun Enroll.isExpired(): Boolean = System.currentTimeMillis() / 1000 > exp + SKEW_SECS

/** The response URL is https with a host, and the token can sit in an Authorization header. */
internal fun Enroll.isUsable(): Boolean {
    val url = try {
        URL(respUrl)
    } catch (e: MalformedURLException) {
        return false
    }

    return url.protocol == "https" && url.host.isNotEmpty() &&
        respToken.isNotEmpty() && respToken.all { it in '!'..'~' }
}
