package com.cpluspatch.wristauth

import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** The server answered with a non-2xx [status]. The message never holds the URL. */
class HttpException(val status: Int) : IOException("HTTP $status")

private const val TIMEOUT_MS = 10_000

/** POSTs [body] as JSON with a bearer [token]. Retries once on an I/O error or a 5xx. [url] must be https. */
suspend fun postJson(url: String, token: String, body: ByteArray) {
    withContext(Dispatchers.IO) {
        try {
            send(url, token, body)
        } catch (e: HttpException) {
            if (e.status < 500) throw e
            send(url, token, body)
        } catch (e: IOException) {
            send(url, token, body)
        }
    }
}

private fun send(url: String, token: String, body: ByteArray) {
    val connection = URL(url).openConnection() as HttpURLConnection
    try {
        connection.requestMethod = "POST"
        connection.connectTimeout = TIMEOUT_MS
        connection.readTimeout = TIMEOUT_MS
        // A redirect would resend the bearer token to another host.
        connection.instanceFollowRedirects = false
        connection.doOutput = true
        connection.setFixedLengthStreamingMode(body.size)
        connection.setRequestProperty("Content-Type", "application/json")
        connection.setRequestProperty("Authorization", "Bearer $token")
        connection.outputStream.use { it.write(body) }

        val status = connection.responseCode
        if (status !in 200..299) throw HttpException(status)
    } finally {
        connection.disconnect()
    }
}
