package com.cpluspatch.wristauth.proto

import java.io.File
import java.security.KeyFactory
import java.security.Signature
import java.security.SignatureException
import java.security.spec.X509EncodedKeySpec
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class VectorsTest {
    private val doc = Json.parseToJsonElement(
        File(System.getProperty("wristauth.vectors")).readText(),
    ).jsonObject

    private fun JsonElement.bytes() = decodeBase64Url(jsonPrimitive.content)

    private fun JsonElement.text() = jsonPrimitive.content

    private val messages get() = doc.getValue("messages").jsonArray.map { it.jsonObject }

    private fun errorName(kind: ProtocolError) = kind.name.lowercase()

    /** Only the verdict is compared: the JDK reports s = 0 as a failed check, not bad DER as Rust does. */
    private fun verify(spki: ByteArray, message: ByteArray, sigDer: ByteArray): Boolean {
        val key = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki))
        val signature = Signature.getInstance("SHA256withECDSA")
        signature.initVerify(key)
        signature.update(DOMAIN)
        signature.update(message)

        return try {
            signature.verify(sigDer)
        } catch (_: SignatureException) {
            false
        }
    }

    @Test
    fun constantsAndFingerprint() {
        assertEquals(1, doc.getValue("version").jsonPrimitive.int)
        assertArrayEquals(doc.getValue("domain").bytes(), DOMAIN)
        assertEquals(
            doc.getValue("fingerprint").text(),
            fingerprint(doc.getValue("spki").bytes()),
        )
    }

    @Test
    fun messagesParseToExpectedFields() {
        for (entry in messages) {
            val type = entry.getValue("type").text()
            val raw = entry.getValue("raw").bytes()

            val message = parse(raw)

            val expected = JsonObject(
                entry.getValue("fields").jsonObject + ("type" to JsonPrimitive(type)),
            )
            assertEquals(type, expected, bodyOf(message))
        }
    }

    @Test
    fun roundtripIsByteIdentical() {
        for (entry in messages.filter { it.getValue("roundtrip").jsonPrimitive.boolean }) {
            val raw = entry.getValue("raw").bytes()

            val json = parse(raw).toJson()

            assertArrayEquals(entry.getValue("type").text(), raw, json)
        }
    }

    @Test
    fun invalidMessagesAreRejected() {
        for (entry in doc.getValue("invalid_messages").jsonArray.map { it.jsonObject }) {
            val reason = entry.getValue("reason").text()

            val error = try {
                parse(entry.getValue("raw").bytes())
                null
            } catch (e: ProtocolException) {
                e
            }

            assertEquals(reason, entry.getValue("error").text(), error?.let { errorName(it.kind) })
        }
    }

    @Test
    fun signaturesVerifyAsExpected() {
        val spki = doc.getValue("spki").bytes()
        val entries = doc.getValue("signatures").jsonArray.map { it.jsonObject }

        val expected = entries.associate {
            it.getValue("case").text() to it.getValue("valid").jsonPrimitive.boolean
        }

        val actual = entries.associate {
            it.getValue("case").text() to
                verify(spki, it.getValue("message").bytes(), it.getValue("sig_der").bytes())
        }

        assertEquals(expected, actual)
    }

    @Test
    fun authRespApproveSignatureMatchesMessage0() {
        val approve = messages.first {
            it.getValue("type").text() == "auth_resp" &&
                it.getValue("fields").jsonObject.getValue("verdict").text() == "approve"
        }
        val sig = approve.getValue("fields").jsonObject.getValue("sig").bytes()

        val result = verify(doc.getValue("spki").bytes(), messages[0].getValue("raw").bytes(), sig)

        assertTrue(result)
    }

    @Test
    fun sizeCaseFitsInAPush() {
        val sizes = doc.getValue("sizes").jsonObject
        val entry = messages[sizes.getValue("auth_message_index").jsonPrimitive.int]
        val raw = entry.getValue("raw").bytes()

        val cmd = (parse(raw) as Auth).cmd

        assertEquals(sizes.getValue("max_cmd_bytes").jsonPrimitive.int, cmd!!.encodeToByteArray().size)
        assertTrue("${raw.size} bytes", raw.size < sizes.getValue("limit").jsonPrimitive.int)
    }

    @Test
    fun base64UrlRejectsNonCanonicalInput() {
        for (text in listOf("AA==", "AB", "+A", "/A", "A")) {
            try {
                decodeBase64Url(text)
                fail("accepted $text")
            } catch (_: IllegalArgumentException) {
            }
        }
    }

    /** The message as a JSON object including `type`, without `v`. */
    private fun bodyOf(message: Message): JsonObject =
        JsonObject(Json.parseToJsonElement(message.toJson().decodeToString()).jsonObject - "v")
}
