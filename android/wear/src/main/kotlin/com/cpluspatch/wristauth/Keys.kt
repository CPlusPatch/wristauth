package com.cpluspatch.wristauth

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.spec.ECGenParameterSpec

/** Signing keys in the Android Keystore, one per host and user. */
object Keys {
    private const val PROVIDER = "AndroidKeyStore"

    fun alias(hostId: String, user: String) = "wristauth:$hostId:$user"

    /** Replaces any key under [alias] and returns the new public key as SPKI. */
    fun generate(alias: String, nonce: ByteArray): ByteArray =
        try {
            generate(alias, nonce, strongBox = true)
        } catch (e: StrongBoxUnavailableException) {
            generate(alias, nonce, strongBox = false)
        }

    fun exists(alias: String): Boolean = keyStore().containsAlias(alias)

    private fun generate(alias: String, nonce: ByteArray, strongBox: Boolean): ByteArray {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUnlockedDeviceRequired(true)
            .setAttestationChallenge(nonce)
            .setIsStrongBoxBacked(strongBox)
            .build()
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER)
        generator.initialize(spec)

        return generator.generateKeyPair().public.encoded
    }

    private fun keyStore(): KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }
}
