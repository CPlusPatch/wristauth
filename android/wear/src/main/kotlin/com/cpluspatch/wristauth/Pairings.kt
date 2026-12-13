package com.cpluspatch.wristauth

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.util.Log
import androidx.core.content.edit
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import org.json.JSONException
import org.json.JSONObject

class Pairing(
    val hostId: String,
    val user: String,
    val respUrl: String,
    val respToken: String,
)

class PairedHost(val hostId: String, val user: String) {
    val alias = Keys.alias(hostId, user)
}

/** Where each host's response URL and token live. The token is encrypted with a Keystore key. */
class Pairings(context: Context) {
    private val prefs = context.getSharedPreferences("pairings", Context.MODE_PRIVATE)

    fun save(pairing: Pairing) {
        val json = JSONObject()
            .put("host_id", pairing.hostId)
            .put("user", pairing.user)
            .put("resp_url", pairing.respUrl)
            .put("resp_token", encrypt(pairing.respToken))
        prefs.edit { putString(Keys.alias(pairing.hostId, pairing.user), json.toString()) }
    }

    /** The pairing under [alias], or null if there is none. Crypto errors are thrown as GeneralSecurityException. */
    fun get(alias: String): Pairing? {
        val json = JSONObject(prefs.getString(alias, null) ?: return null)

        return Pairing(
            json.getString("host_id"),
            json.getString("user"),
            json.getString("resp_url"),
            decrypt(json.getString("resp_token")),
        )
    }

    /** Every pairing's host and user, without decrypting tokens. Unreadable entries are skipped. */
    fun list(): List<PairedHost> =
        prefs.all.values.mapNotNull { value ->
            try {
                val json = JSONObject(value as String)
                PairedHost(json.getString("host_id"), json.getString("user"))
            } catch (e: JSONException) {
                Log.w(TAG, "skipping unreadable pairing: ${e.javaClass.simpleName}")
                null
            } catch (e: ClassCastException) {
                Log.w(TAG, "skipping unreadable pairing: ${e.javaClass.simpleName}")
                null
            }
        }.sortedWith(compareBy({ it.hostId }, { it.user }))

    fun remove(alias: String) {
        prefs.edit { remove(alias) }
    }

    private fun encrypt(plain: String): String {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, secretKey())
        val sealed = cipher.iv + cipher.doFinal(plain.toByteArray(Charsets.UTF_8))

        return Base64.encodeToString(sealed, Base64.NO_WRAP)
    }

    private fun decrypt(encoded: String): String {
        val sealed = Base64.decode(encoded, Base64.NO_WRAP)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, secretKey(), GCMParameterSpec(TAG_BITS, sealed, 0, IV_BYTES))

        return String(cipher.doFinal(sealed, IV_BYTES, sealed.size - IV_BYTES), Charsets.UTF_8)
    }

    private fun secretKey(): SecretKey {
        val store = KeyStore.getInstance(PROVIDER).apply { load(null) }
        (store.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }

        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .build()
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER)
        generator.init(spec)

        return generator.generateKey()
    }

    private companion object {
        const val PROVIDER = "AndroidKeyStore"

        // Differs from the "wristauth:<host_id>:<user>" signing key aliases.
        const val KEY_ALIAS = "wristauth-pairings-key"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val IV_BYTES = 12
        const val TAG_BITS = 128
    }
}
