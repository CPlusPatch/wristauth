//! Checks the Android Keystore key attestation the watch sends when enrolling.

mod chain;
mod key_description;
#[cfg(test)]
mod tests;

use std::fmt;

use key_description::{KeyDescription, SecurityLevel};

/// What the host knows about the key it is waiting for.
pub struct Expected<'a> {
    /// The nonce the watch must have put in the attestation challenge.
    pub challenge: &'a [u8],
    /// SHA-256 of the watch app's signing certificate.
    pub app_cert_sha256: &'a [u8; 32],
    /// The key the watch announced, as SubjectPublicKeyInfo DER.
    pub spki: &'a [u8],
}

/// Why an attestation was rejected, as a short reason for the user.
#[derive(Debug, PartialEq, Eq)]
pub struct Error(String);

impl Error {
    fn new(reason: impl Into<String>) -> Self {
        Self(reason.into())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl From<x509_cert::der::Error> for Error {
    fn from(err: x509_cert::der::Error) -> Self {
        Self::new(format!("malformed attestation data: {err}"))
    }
}

/// Checks that `chain` (certificate DER, leaf first) attests `expected`.
pub fn verify(chain: &[Vec<u8>], expected: &Expected) -> Result<(), Error> {
    let (spki, description) = verify_chain(chain)?;

    check(&description, &spki, expected)
}

/// Checks the chain against the pinned roots and returns the leaf's SubjectPublicKeyInfo DER and
/// the key description it carries.
fn verify_chain(chain: &[Vec<u8>]) -> Result<(Vec<u8>, KeyDescription), Error> {
    let leaf = chain::verify(chain)?;
    let description = key_description::parse(&leaf.key_description)?;

    Ok((leaf.spki, description))
}

/// Checks a key description against what the host expects.
// The boot state, verified boot key, validity dates and revocation are not checked on purpose:
// custom ROMs and unlocked watches stay allowed.
fn check(description: &KeyDescription, leaf_spki: &[u8], expected: &Expected) -> Result<(), Error> {
    if leaf_spki != expected.spki {
        return Err(Error::new("the attested key is not the key the watch sent"));
    }

    for level in [
        description.attestation_security_level,
        description.key_mint_security_level,
    ] {
        if level == SecurityLevel::Software {
            return Err(Error::new("the key is not held in secure hardware"));
        }
    }

    if description.challenge != expected.challenge {
        return Err(Error::new("the attestation challenge does not match"));
    }

    if !description.unlocked_device_required {
        return Err(Error::new("the key does not require an unlocked device"));
    }

    if !description
        .app_signature_digests
        .iter()
        .any(|digest| digest == expected.app_cert_sha256)
    {
        return Err(Error::new(
            "the key was not made by the watch app with the configured signing certificate",
        ));
    }

    Ok(())
}
