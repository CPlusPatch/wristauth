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

/// Whether `spki_der` is a valid P-256 SubjectPublicKeyInfo.
pub fn check_key(spki_der: &[u8]) -> Result<(), Error> {
    VerifyingKey::from_public_key_der(spki_der).map_err(|_| Error::InvalidKey)?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    use super::*;

    const SPKI: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEuy6XtZyzCzkHj7Gbp2jD1gfInPxS5msbYN5VfyzymeA4TZ2A0WbA2cjGEIEIWzR9J5KrDpvFtKm9aNpiURtdJA";

    #[test]
    fn accepts_a_valid_key() {
        let spki = URL_SAFE_NO_PAD.decode(SPKI).unwrap();

        assert_eq!(check_key(&spki), Ok(()));
    }

    #[test]
    fn rejects_garbage_and_truncated_keys() {
        let spki = URL_SAFE_NO_PAD.decode(SPKI).unwrap();

        assert_eq!(check_key(b"not a key"), Err(Error::InvalidKey));
        assert_eq!(check_key(&spki[..spki.len() - 1]), Err(Error::InvalidKey));
        assert_eq!(check_key(&[]), Err(Error::InvalidKey));
    }
}
