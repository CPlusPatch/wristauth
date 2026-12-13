//! The key attestation extension (`KeyDescription`) from the Android Keystore schema.

use x509_cert::der::asn1::AnyRef;
use x509_cert::der::{Decode, Reader, SliceReader, Tag, TagNumber, Tagged};

use super::Error;

const UNLOCKED_DEVICE_REQUIRED: u32 = 509;
const ATTESTATION_APPLICATION_ID: u32 = 709;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityLevel {
    Software,
    TrustedEnvironment,
    StrongBox,
}

/// The fields of a `KeyDescription` that enrollment checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyDescription {
    pub attestation_security_level: SecurityLevel,
    pub key_mint_security_level: SecurityLevel,
    pub challenge: Vec<u8>,
    /// `unlockedDeviceRequired` is set in either authorization list.
    pub unlocked_device_required: bool,
    /// The `signature_digests` of the software-enforced `attestationApplicationId`.
    pub app_signature_digests: Vec<Vec<u8>>,
}

/// Parses the extension value. Unknown authorization tags are ignored.
pub fn parse(der: &[u8]) -> Result<KeyDescription, Error> {
    let fields = children(AnyRef::from_der(der)?, Tag::Sequence)?;
    let Some(
        [
            version,
            attestation,
            key_mintversion,
            key_mint,
            challenge,
            unique_id,
            software,
            hardware,
        ],
    ) = fields.first_chunk()
    else {
        return Err(Error::new("the key description has too few fields"));
    };

    expect(*version, Tag::Integer)?;
    expect(*key_mintversion, Tag::Integer)?;
    expect(*unique_id, Tag::OctetString)?;
    expect(*challenge, Tag::OctetString)?;

    let software = authorization_list(*software)?;
    let hardware = authorization_list(*hardware)?;
    let app_signature_digests = match software.application_id {
        Some(id) => signature_digests(id)?,
        None => Vec::new(),
    };

    Ok(KeyDescription {
        attestation_security_level: security_level(*attestation)?,
        key_mint_security_level: security_level(*key_mint)?,
        challenge: challenge.value().to_vec(),
        unlocked_device_required: software.unlocked_device_required
            || hardware.unlocked_device_required,
        app_signature_digests,
    })
}

#[derive(Default)]
struct AuthorizationList<'a> {
    unlocked_device_required: bool,
    application_id: Option<&'a [u8]>,
}

/// The two fields enrollment reads, found by tag number in a list of EXPLICIT context tags.
fn authorization_list(list: AnyRef<'_>) -> Result<AuthorizationList<'_>, Error> {
    let mut found = AuthorizationList::default();

    for item in children(list, Tag::Sequence)? {
        let Tag::ContextSpecific {
            constructed: true,
            number: TagNumber(number),
        } = item.tag()
        else {
            continue;
        };

        match number {
            UNLOCKED_DEVICE_REQUIRED => {
                let inner = explicit(item)?;

                expect(inner, Tag::Null)?;
                found.unlocked_device_required = true;
            }
            ATTESTATION_APPLICATION_ID => {
                let inner = explicit(item)?;

                expect(inner, Tag::OctetString)?;

                if found.application_id.replace(inner.value()).is_some() {
                    return Err(Error::new("the key description repeats the app id"));
                }
            }
            _ => {}
        }
    }

    Ok(found)
}

/// `AttestationApplicationId ::= SEQUENCE { package_infos SET OF ..., signature_digests SET OF OCTET STRING }`
fn signature_digests(der: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
    let fields = children(AnyRef::from_der(der)?, Tag::Sequence)?;
    let Some([package_infos, digests]) = fields.first_chunk() else {
        return Err(Error::new("the app id has too few fields"));
    };

    expect(*package_infos, Tag::Set)?;

    children(*digests, Tag::Set)?
        .into_iter()
        .map(|digest| {
            expect(digest, Tag::OctetString)?;

            Ok(digest.value().to_vec())
        })
        .collect()
}

/// The elements of a constructed value with the given tag.
fn children(parent: AnyRef<'_>, tag: Tag) -> Result<Vec<AnyRef<'_>>, Error> {
    expect(parent, tag)?;

    let mut reader = SliceReader::new(parent.value())?;
    let mut items = Vec::new();

    while !reader.is_finished() {
        items.push(AnyRef::decode(&mut reader)?);
    }

    Ok(items)
}

/// The one value inside an EXPLICIT tag.
fn explicit(tagged: AnyRef<'_>) -> Result<AnyRef<'_>, Error> {
    Ok(AnyRef::from_der(tagged.value())?)
}

fn expect(value: AnyRef<'_>, tag: Tag) -> Result<(), Error> {
    if value.tag() != tag {
        return Err(Error::new(format!(
            "unexpected {} in the key description",
            value.tag()
        )));
    }

    Ok(())
}

fn security_level(value: AnyRef<'_>) -> Result<SecurityLevel, Error> {
    expect(value, Tag::Enumerated)?;

    match value.value() {
        [0] => Ok(SecurityLevel::Software),
        [1] => Ok(SecurityLevel::TrustedEnvironment),
        [2] => Ok(SecurityLevel::StrongBox),
        _ => Err(Error::new("unknown security level")),
    }
}

#[cfg(test)]
mod tests;
