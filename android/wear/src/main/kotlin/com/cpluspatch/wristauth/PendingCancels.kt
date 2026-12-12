package com.cpluspatch.wristauth

import java.nio.ByteBuffer
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update

/** The nonces of the most recent `cancel` messages, so an open approval screen can close itself. */
object PendingCancels {
    private const val CAPACITY = 64

    // ByteBuffer gives ByteArray content equality.
    private val cancelled = MutableStateFlow<List<ByteBuffer>>(emptyList())

    fun cancel(nonce: ByteArray) {
        val key = ByteBuffer.wrap(nonce.copyOf())
        cancelled.update { (it + key).takeLast(CAPACITY) }
    }

    fun isCancelled(nonce: ByteArray): Boolean = ByteBuffer.wrap(nonce) in cancelled.value

    /** Returns once [nonce] has been cancelled, at once if it already was. */
    suspend fun await(nonce: ByteArray) {
        val key = ByteBuffer.wrap(nonce.copyOf())
        cancelled.first { key in it }
    }
}
