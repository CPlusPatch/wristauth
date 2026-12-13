//! Certificate chain parsing, root pinning and signature checks.

use ring::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA384_ASN1, ECDSA_P384_SHA256_ASN1, ECDSA_P384_SHA384_ASN1,
    RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey, VerificationAlgorithm,
};
use x509_cert::Certificate;
use x509_cert::der::asn1::{AnyRef, ObjectIdentifier};
use x509_cert::der::{Decode, Encode, Reader, SliceReader};
use x509_cert::spki::SubjectPublicKeyInfoOwned;

use super::Error;

const MAX_CHAIN: usize = 10;
/// Google's attestation roots (https://android.googleapis.com/attestation/root). The RSA key
/// signed every root issued before 2026.
const ROOTS: [&[u8]; 2] = [
    include_bytes!("roots/google-rsa.der"),
    include_bytes!("roots/google-p384.der"),
];

const KEY_DESCRIPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.11129.2.1.17");
const RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const SECP256R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const SHA256_WITH_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
const ECDSA_WITH_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const ECDSA_WITH_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");

/// What a verified chain tells about its leaf.
pub struct Leaf {
    /// SubjectPublicKeyInfo DER (re-encoded, which is the input for DER certificates).
    pub spki: Vec<u8>,
    /// The key attestation extension value.
    pub key_description: Vec<u8>,
}

/// Checks that the chain ends in a pinned root, that each certificate is signed by the next, and
/// that the leaf alone carries the key attestation extension.
pub fn verify(chain: &[Vec<u8>]) -> Result<Leaf, Error> {
    if chain.is_empty() {
        return Err(Error::new("the attestation chain is empty"));
    }

    if chain.len() > MAX_CHAIN {
        return Err(Error::new("the attestation chain is too long"));
    }

    let certs = chain
        .iter()
        .enumerate()
        .map(|(i, der)| {
            Certificate::from_der(der)
                .map_err(|_| Error::new(format!("certificate {i} of the chain is malformed")))
        })
        .collect::<Result<Vec<_>, _>>()?;

    let root = spki_der(&certs[certs.len() - 1])?;

    if !pinned_spkis()?.contains(&root) {
        return Err(Error::new("the chain does not end in a Google root"));
    }

    // The root is trusted by its key, so its own signature is not checked. No CA bit or keyUsage
    // is checked either: the leaf-only extension rule stops an attested leaf from issuing.
    for (i, pair) in certs.windows(2).enumerate() {
        verify_signature(&chain[i], &pair[0], &pair[1])
            .map_err(|err| Error::new(format!("certificate {i} of the chain: {err}")))?;
    }

    Ok(Leaf {
        spki: spki_der(&certs[0])?,
        key_description: key_description(&certs)?,
    })
}

fn pinned_spkis() -> Result<Vec<Vec<u8>>, Error> {
    ROOTS
        .iter()
        .map(|der| spki_der(&Certificate::from_der(der)?))
        .collect()
}

fn spki_der(cert: &Certificate) -> Result<Vec<u8>, Error> {
    Ok(cert.tbs_certificate().subject_public_key_info().to_der()?)
}

/// The extension value from the leaf. Scanning from the root, the first certificate that has the
/// extension must be the leaf, so a certificate above it cannot vouch for a leaf's claims.
pub(super) fn key_description(certs: &[Certificate]) -> Result<Vec<u8>, Error> {
    for (i, cert) in certs.iter().enumerate().rev() {
        let mut found = cert
            .tbs_certificate()
            .extensions()
            .into_iter()
            .flatten()
            .filter(|ext| ext.extn_id == KEY_DESCRIPTION);

        let Some(ext) = found.next() else {
            continue;
        };

        if i != 0 {
            return Err(Error::new(
                "a certificate above the leaf carries the key attestation",
            ));
        }

        if found.next().is_some() {
            return Err(Error::new("the leaf has two key attestations"));
        }

        return Ok(ext.extn_value.as_bytes().to_vec());
    }

    Err(Error::new("the leaf has no key attestation"))
}

/// Checks `cert`'s signature with `issuer`'s key, over the tbsCertificate bytes as they appear in
/// `der`.
fn verify_signature(der: &[u8], cert: &Certificate, issuer: &Certificate) -> Result<(), Error> {
    if cert.signature_algorithm() != cert.tbs_certificate().signature() {
        return Err(Error::new(
            "the signature algorithms of the certificate differ",
        ));
    }

    let key = issuer.tbs_certificate().subject_public_key_info();
    let algorithm = algorithm(cert.signature_algorithm().oid, key)?;
    let (Some(key), Some(sig)) = (
        key.subject_public_key.as_bytes(),
        cert.signature().as_bytes(),
    ) else {
        return Err(Error::new("the key or signature is not whole bytes"));
    };

    UnparsedPublicKey::new(algorithm, key)
        .verify(tbs_bytes(der)?, sig)
        .map_err(|_| Error::new("the signature is invalid"))
}

/// The signature algorithm for a signature OID and the issuer's key type.
fn algorithm(
    signature: ObjectIdentifier,
    key: &SubjectPublicKeyInfoOwned,
) -> Result<&'static dyn VerificationAlgorithm, Error> {
    let key_oid = key.algorithm.oid;
    let curve = match &key.algorithm.parameters {
        Some(params) if key_oid == EC_PUBLIC_KEY => params.decode_as::<ObjectIdentifier>().ok(),
        _ => None,
    };

    if signature == SHA256_WITH_RSA && key_oid == RSA_ENCRYPTION {
        return Ok(&RSA_PKCS1_2048_8192_SHA256);
    }

    let (p256, p384) = (curve == Some(SECP256R1), curve == Some(SECP384R1));

    if signature == ECDSA_WITH_SHA256 && p256 {
        Ok(&ECDSA_P256_SHA256_ASN1)
    } else if signature == ECDSA_WITH_SHA384 && p256 {
        Ok(&ECDSA_P256_SHA384_ASN1)
    } else if signature == ECDSA_WITH_SHA256 && p384 {
        Ok(&ECDSA_P384_SHA256_ASN1)
    } else if signature == ECDSA_WITH_SHA384 && p384 {
        Ok(&ECDSA_P384_SHA384_ASN1)
    } else {
        Err(Error::new("unsupported signature algorithm"))
    }
}

/// The first element of the certificate SEQUENCE, byte for byte.
fn tbs_bytes(der: &[u8]) -> Result<&[u8], Error> {
    let cert = AnyRef::from_der(der)?;
    let mut reader = SliceReader::new(cert.value())?;

    AnyRef::decode(&mut reader)?;

    let len = usize::try_from(reader.position())
        .map_err(|_| Error::new("the certificate is too large"))?;

    Ok(&cert.value()[..len])
}
