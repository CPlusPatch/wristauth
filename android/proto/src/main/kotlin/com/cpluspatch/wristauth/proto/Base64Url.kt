package com.cpluspatch.wristauth.proto

import kotlin.io.encoding.Base64
import kotlinx.serialization.KSerializer
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

private val codec = Base64.UrlSafe.withPadding(Base64.PaddingOption.ABSENT)

/** Encodes [bytes] as base64url without padding. */
fun encodeBase64Url(bytes: ByteArray): String = codec.encode(bytes)

/**
 * Decodes base64url without padding.
 *
 * @throws IllegalArgumentException on padding, characters outside the URL-safe alphabet or
 *   non-zero trailing bits.
 */
fun decodeBase64Url(text: String): ByteArray {
    val bytes = codec.decode(text)
    require(encodeBase64Url(bytes) == text) { "not canonical base64url" }

    return bytes
}

/** Serializes a [ByteArray] as a strict base64url string. */
object Base64UrlSerializer : KSerializer<ByteArray> {
    override val descriptor = PrimitiveSerialDescriptor("Base64Url", PrimitiveKind.STRING)

    override fun serialize(encoder: Encoder, value: ByteArray) =
        encoder.encodeString(encodeBase64Url(value))

    override fun deserialize(decoder: Decoder): ByteArray =
        decodeBase64Url(decoder.decodeString())
}

/** Like [Base64UrlSerializer], but the decoded value must be 32 bytes. */
object NonceSerializer : KSerializer<ByteArray> {
    override val descriptor = PrimitiveSerialDescriptor("Nonce", PrimitiveKind.STRING)

    override fun serialize(encoder: Encoder, value: ByteArray) =
        Base64UrlSerializer.serialize(encoder, value)

    override fun deserialize(decoder: Decoder): ByteArray {
        val nonce = Base64UrlSerializer.deserialize(decoder)
        require(nonce.size == 32) { "nonce must be 32 bytes" }

        return nonce
    }
}
