package com.cpluspatch.wristauth.proto

import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

@Serializable
enum class Verdict {
    @SerialName("approve") APPROVE,
    @SerialName("deny") DENY,
    @SerialName("password") PASSWORD,
}

/** A wire message. Field order in each class is the protocol order. */
sealed interface Message {
    /** The `type` value on the wire. */
    val type: String
}

@Serializable
class Auth(
    @SerialName("host_id") val hostId: String,
    @Serializable(NonceSerializer::class) val nonce: ByteArray,
    val user: String,
    val service: String,
    val tty: String? = null,
    val cmd: String? = null,
    @Serializable(UnixTimeSerializer::class) val iat: Long,
    @Serializable(UnixTimeSerializer::class) val exp: Long,
) : Message {
    override val type get() = "auth"
}

@Serializable
class Cancel(
    @SerialName("host_id") val hostId: String,
    @Serializable(NonceSerializer::class) val nonce: ByteArray,
) : Message {
    override val type get() = "cancel"
}

@Serializable
class Enroll(
    @SerialName("host_id") val hostId: String,
    val user: String,
    @Serializable(NonceSerializer::class) val nonce: ByteArray,
    @SerialName("resp_url") val respUrl: String,
    @SerialName("resp_token") val respToken: String,
    @Serializable(UnixTimeSerializer::class) val exp: Long,
) : Message {
    override val type get() = "enroll"
}

@Serializable
class AuthResp(
    @SerialName("host_id") val hostId: String,
    @Serializable(NonceSerializer::class) val nonce: ByteArray,
    val verdict: Verdict,
    /** DER signature. Present exactly when [verdict] is [Verdict.APPROVE]. */
    @Serializable(Base64UrlSerializer::class) val sig: ByteArray? = null,
) : Message {
    override val type get() = "auth_resp"
}

@Serializable
class EnrollResp(
    @SerialName("host_id") val hostId: String,
    @Serializable(NonceSerializer::class) val nonce: ByteArray,
    @Serializable(Base64UrlSerializer::class) val spki: ByteArray,
    val attestation: List<@Serializable(Base64UrlSerializer::class) ByteArray>,
) : Message {
    override val type get() = "enroll_resp"
}

private val json = Json {
    ignoreUnknownKeys = true
    encodeDefaults = true
}

internal fun <T : Any> decodeBody(serializer: KSerializer<T>, element: JsonElement): T =
    try {
        json.decodeFromJsonElement(serializer, element)
    } catch (e: IllegalArgumentException) {
        throw ProtocolException(ProtocolError.MALFORMED, "malformed message: ${e.message}", e)
    }

/** Compact JSON with keys `v`, `type`, then the fields in protocol order. */
fun Message.toJson(): ByteArray {
    val body = when (this) {
        is Auth -> json.encodeToJsonElement(Auth.serializer(), this)
        is Cancel -> json.encodeToJsonElement(Cancel.serializer(), this)
        is Enroll -> json.encodeToJsonElement(Enroll.serializer(), this)
        is AuthResp -> json.encodeToJsonElement(AuthResp.serializer(), this)
        is EnrollResp -> json.encodeToJsonElement(EnrollResp.serializer(), this)
    } as JsonObject
    val fields = body.filterNot { (key, value) -> key == "sig" && value is JsonNull }
    val wire = JsonObject(mapOf("v" to JsonPrimitive(1), "type" to JsonPrimitive(type)) + fields)

    return json.encodeToString(JsonElement.serializer(), wire).toByteArray(Charsets.UTF_8)
}
