use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;
use sha2::{Digest, Sha256};

use crate::{DOMAIN, Error};

/// Verifies an ECDSA P-256/SHA-256 DER signature over `DOMAIN || message`.
/// Both low-S and high-S signatures are accepted.
pub fn verify(spki_der: &[u8], message: &[u8], sig_der: &[u8]) -> Result<(), Error> {
    let key = VerifyingKey::from_public_key_der(spki_der).map_err(|_| Error::InvalidKey)?;
    let sig = Signature::from_der(sig_der).map_err(|_| Error::InvalidSignature)?;

    let mut signed = Vec::with_capacity(DOMAIN.len() + message.len());
    signed.extend_from_slice(DOMAIN);
    signed.extend_from_slice(message);

    key.verify(&signed, &sig).map_err(|_| Error::VerifyFailed)
}

/// First 6 bytes of SHA-256(`spki_der`) as lowercase hex, grouped `xxxx-xxxx-xxxx`.
pub fn fingerprint(spki_der: &[u8]) -> String {
    let digest = Sha256::digest(spki_der);

    format!(
        "{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}",
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5]
    )
}
