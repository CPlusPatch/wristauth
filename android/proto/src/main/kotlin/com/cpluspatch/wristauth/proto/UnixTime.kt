package com.cpluspatch.wristauth.proto

import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerializationException
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.json.JsonDecoder
import kotlinx.serialization.json.JsonPrimitive

private val unsignedInteger = Regex("0|[1-9][0-9]*")

/** A non-negative integer JSON number. kotlinx alone would also accept `"5"`, `+5`, `05` and `-0`. */
object UnixTimeSerializer : KSerializer<Long> {
    override val descriptor = PrimitiveSerialDescriptor("UnixTime", PrimitiveKind.LONG)

    override fun serialize(encoder: Encoder, value: Long) = encoder.encodeLong(value)

    override fun deserialize(decoder: Decoder): Long {
        val element = (decoder as JsonDecoder).decodeJsonElement()
        val time = (element as? JsonPrimitive)
            ?.takeUnless { it.isString }
            ?.content
            ?.takeIf { unsignedInteger.matches(it) }
            ?.toLongOrNull()

        return time ?: throw SerializationException("expected an unsigned integer")
    }
}
