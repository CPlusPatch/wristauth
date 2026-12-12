package com.cpluspatch.wristauth.proto

import java.security.MessageDigest

/** Protocol domain separator: "wristauth-v1" followed by a NUL byte. */
val DOMAIN: ByteArray = "wristauth-v1\u0000".toByteArray(Charsets.US_ASCII)

/** Why a message or signature was rejected. Mirrors the Rust `Error` variants. */
enum class ProtocolError {
    /** Invalid JSON, a missing or mistyped field, or bad base64url. */
    MALFORMED,

    /** `v` is missing or isn't 1. */
    UNSUPPORTED_VERSION,

    /** `type` is missing or isn't a known message type. */
    UNKNOWN_TYPE,

    /** `auth_resp` has a `sig` that doesn't match its `verdict`. */
    SIG_MISMATCH,

    /** The public key isn't a valid P-256 SubjectPublicKeyInfo. */
    INVALID_KEY,

    /** The signature isn't valid DER. */
    INVALID_SIGNATURE,

    /** The signature is well formed but doesn't verify. */
    VERIFY_FAILED,
}

/** Thrown for any protocol violation; [kind] says which. */
class ProtocolException(
    val kind: ProtocolError,
    message: String,
    cause: Throwable? = null,
) : Exception(message, cause)

/** First 6 bytes of SHA-256([spki]) as lowercase hex, grouped `xxxx-xxxx-xxxx`. */
fun fingerprint(spki: ByteArray): String {
    val digest = MessageDigest.getInstance("SHA-256").digest(spki)

    return (0 until 6).joinToString("") { "%02x".format(digest[it]) }.chunked(4).joinToString("-")
}
