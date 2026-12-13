package com.cpluspatch.wristauth

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import com.cpluspatch.wristauth.proto.DOMAIN
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.KeyStoreException
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/** Signing keys in the Android Keystore, one per host and user. */
object Keys {
    private const val PROVIDER = "AndroidKeyStore"

    fun alias(hostId: String, user: String) = "wristauth:$hostId:$user"

    /** A new public key as SPKI and its attestation chain as certificate DER, leaf first. */
    class Generated(val spki: ByteArray, val attestation: List<ByteArray>)

    /** Replaces any key under [alias], attesting [nonce] as the challenge. */
    fun generate(alias: String, nonce: ByteArray): Generated =
        try {
            generate(alias, nonce, strongBox = true)
        } catch (e: StrongBoxUnavailableException) {
            generate(alias, nonce, strongBox = false)
        }

    fun exists(alias: String): Boolean = keyStore().containsAlias(alias)

    fun delete(alias: String) = keyStore().deleteEntry(alias)

    /** Signs `DOMAIN || raw` and returns a DER signature. Throws GeneralSecurityException, for example while the watch is locked. */
    fun sign(alias: String, raw: ByteArray): ByteArray {
        val key = keyStore().getKey(alias, null) as? PrivateKey ?: throw KeyStoreException("no signing key")
        val signature = Signature.getInstance("SHA256withECDSA")
        signature.initSign(key)
        signature.update(DOMAIN)
        signature.update(raw)

        return signature.sign()
    }

    private fun generate(alias: String, nonce: ByteArray, strongBox: Boolean): Generated {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUnlockedDeviceRequired(true)
            .setAttestationChallenge(nonce)
            .setIsStrongBoxBacked(strongBox)
            .build()
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER)
        generator.initialize(spec)

        val spki = generator.generateKeyPair().public.encoded
        val chain = keyStore().getCertificateChain(alias) ?: throw KeyStoreException("no attestation chain")

        return Generated(spki, chain.map { it.encoded })
    }

    private fun keyStore(): KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }
}
