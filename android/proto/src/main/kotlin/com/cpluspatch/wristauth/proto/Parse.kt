package com.cpluspatch.wristauth.proto

import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

private fun malformed(why: String, cause: Throwable? = null) =
    ProtocolException(ProtocolError.MALFORMED, "malformed message: $why", cause)

private fun decodeUtf8(raw: ByteArray): String =
    try {
        Charsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(raw))
            .toString()
    } catch (e: CharacterCodingException) {
        throw malformed("invalid UTF-8", e)
    }

private fun parseJson(raw: ByteArray): JsonObject {
    val element = try {
        Json.parseToJsonElement(decodeUtf8(raw))
    } catch (e: SerializationException) {
        throw malformed(e.message ?: "invalid JSON", e)
    }

    return element as? JsonObject ?: throw malformed("not a JSON object")
}

private fun JsonElement?.isString(): Boolean = this is JsonPrimitive && isString

/**
 * Parses a received message. Unknown fields are ignored.
 *
 * Callers keep [raw]: signatures are checked against these exact bytes, never against a
 * re-serialized message. Drop any message that throws.
 *
 * @throws ProtocolException with kind MALFORMED, UNSUPPORTED_VERSION, UNKNOWN_TYPE or SIG_MISMATCH.
 */
fun parse(raw: ByteArray): Message {
    val obj = parseJson(raw)

    val version = obj["v"]
    if (version !is JsonPrimitive || version.isString || version.content != "1") {
        throw ProtocolException(ProtocolError.UNSUPPORTED_VERSION, "unsupported protocol version")
    }

    val type = obj["type"]
    if (!type.isString()) {
        throw ProtocolException(ProtocolError.UNKNOWN_TYPE, "unknown message type")
    }

    return when ((type as JsonPrimitive).content) {
        "auth" -> decodeBody(Auth.serializer(), obj)
        "cancel" -> decodeBody(Cancel.serializer(), obj)
        "enroll" -> decodeBody(Enroll.serializer(), obj)
        "auth_resp" -> {
            val resp = decodeBody(AuthResp.serializer(), obj)
            if ((resp.sig != null) != (resp.verdict == Verdict.APPROVE)) {
                throw ProtocolException(
                    ProtocolError.SIG_MISMATCH,
                    "sig must be present exactly when verdict is approve",
                )
            }

            resp
        }
        "enroll_resp" -> decodeBody(EnrollResp.serializer(), obj)
        else -> throw ProtocolException(ProtocolError.UNKNOWN_TYPE, "unknown message type")
    }
}
