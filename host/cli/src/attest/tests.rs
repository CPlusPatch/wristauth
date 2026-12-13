use std::fs;
use std::path::Path;

use x509_cert::Certificate;
use x509_cert::der::Decode;

use super::*;

const CAIMAN: (&str, &[u8]) = (
    "caiman_sdk36_TEE_EC_RKP",
    b"d688d763-6118-4ca6-94b2-e6cd9ed7e4e4",
);
const FRANKEL: (&str, &[u8]) = (
    "frankel_sdk37_TEE_EC_2026",
    b"146aaf16-7814-4e44-acdb-e5d652a7b602",
);
const APP_DIGEST: &str = "103938ee4537e59e8ee792f654504fb8346fc6b346d0bbc4415fc339fcfc8ec1";

fn chain(name: &str) -> Vec<Vec<u8>> {
    (1..=5)
        .map(|i| {
            let file = format!("testdata/attest/{name}_{i}.der");

            fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(file)).unwrap()
        })
        .collect()
}

fn app_digest() -> [u8; 32] {
    let mut digest = [0; 32];

    for (byte, pair) in digest.iter_mut().zip(APP_DIGEST.as_bytes().chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
    }

    digest
}

fn err(result: Result<(), Error>) -> String {
    result.unwrap_err().to_string()
}

fn each_fixture(test: impl Fn(&[Vec<u8>], &[u8], &KeyDescription, &[u8])) {
    for (name, challenge) in [CAIMAN, FRANKEL] {
        let chain = chain(name);
        let (spki, description) = verify_chain(&chain).unwrap();

        test(&chain, challenge, &description, &spki);
    }
}

fn expected<'a>(challenge: &'a [u8], digest: &'a [u8; 32], spki: &'a [u8]) -> Expected<'a> {
    Expected {
        challenge,
        app_cert_sha256: digest,
        spki,
    }
}

#[test]
fn real_chains_parse_to_the_known_values() {
    each_fixture(|_, challenge, description, _| {
        assert_eq!(
            description.attestation_security_level,
            SecurityLevel::TrustedEnvironment
        );
        assert_eq!(
            description.key_mint_security_level,
            SecurityLevel::TrustedEnvironment
        );
        assert_eq!(description.challenge, challenge);
        assert_eq!(description.app_signature_digests, [app_digest().to_vec()]);
        assert!(!description.unlocked_device_required);
    });
}

#[test]
fn real_chains_fail_only_for_the_missing_unlocked_flag() {
    each_fixture(|chain, challenge, _, spki| {
        let digest = app_digest();

        let result = verify(chain, &expected(challenge, &digest, spki));

        assert!(err(result).contains("unlocked"));
    });
}

#[test]
fn passes_when_the_unlocked_flag_is_set() {
    each_fixture(|_, challenge, description, spki| {
        let digest = app_digest();
        let mut description = description.clone();

        description.unlocked_device_required = true;

        assert_eq!(
            check(&description, spki, &expected(challenge, &digest, spki)),
            Ok(())
        );
    });
}

#[test]
fn rejects_each_mismatch() {
    each_fixture(|_, challenge, description, spki| {
        let digest = app_digest();
        let mut description = description.clone();

        description.unlocked_device_required = true;

        let wrong_challenge = check(&description, spki, &expected(b"other", &digest, spki));
        let wrong_digest = check(&description, spki, &expected(challenge, &[0; 32], spki));
        let wrong_spki = check(&description, spki, &expected(challenge, &digest, b"other"));

        assert!(err(wrong_challenge).contains("challenge"));
        assert!(err(wrong_digest).contains("signing certificate"));
        assert!(err(wrong_spki).contains("key the watch sent"));

        let mut software_attestation = description.clone();
        let mut software_key_mint = description.clone();

        software_attestation.attestation_security_level = SecurityLevel::Software;
        software_key_mint.key_mint_security_level = SecurityLevel::Software;

        for description in [software_attestation, software_key_mint] {
            let result = check(&description, spki, &expected(challenge, &digest, spki));

            assert!(err(result).contains("secure hardware"));
        }
    });
}

#[test]
fn a_flipped_signature_byte_in_an_intermediate_fails() {
    for (name, _) in [CAIMAN, FRANKEL] {
        let mut chain = chain(name);
        let last = chain[1].len() - 1;

        chain[1][last] ^= 1;

        let result = verify_chain(&chain).map(|_| ());

        assert!(err(result).contains("certificate 1"));
    }
}

#[test]
fn an_unknown_root_is_refused() {
    let mut other = chain(FRANKEL.0);
    let mut chain = chain(CAIMAN.0);

    chain[4] = other.swap_remove(0);

    let result = verify_chain(&chain).map(|_| ());

    assert!(err(result).contains("Google root"));
}

#[test]
fn a_chain_without_its_root_is_refused() {
    let mut chain = chain(CAIMAN.0);

    chain.pop();

    assert!(err(verify_chain(&chain).map(|_| ())).contains("Google root"));
}

#[test]
fn a_reordered_chain_is_refused() {
    let mut chain = chain(CAIMAN.0);

    chain.reverse();

    assert!(err(verify_chain(&chain).map(|_| ())).contains("Google root"));
}

#[test]
fn a_chain_without_the_leaf_has_no_attestation() {
    for (name, _) in [CAIMAN, FRANKEL] {
        let result = verify_chain(&chain(name)[1..]).map(|_| ());

        assert!(err(result).contains("no key attestation"));
    }
}

#[test]
fn the_extension_above_the_leaf_is_refused() {
    let mut der = chain(CAIMAN.0);

    der.swap(0, 1);

    let certs: Vec<_> = der
        .iter()
        .map(|der| Certificate::from_der(der).unwrap())
        .collect();

    let result = chain::key_description(&certs);

    assert!(result.unwrap_err().to_string().contains("above the leaf"));
}

#[test]
fn bad_input_is_an_error_not_a_panic() {
    let digest = [0; 32];
    let expected = expected(b"", &digest, b"");
    let long = vec![vec![0x30, 0x00]; 11];

    assert!(err(verify(&[], &expected)).contains("empty"));
    assert!(err(verify(&[b"garbage".to_vec()], &expected)).contains("malformed"));
    assert!(err(verify(&[vec![]], &expected)).contains("malformed"));
    assert!(err(verify(&long, &expected)).contains("too long"));

    for mut cert in chain(CAIMAN.0) {
        cert.truncate(cert.len() / 2);

        assert!(verify(&[cert], &expected).is_err());
    }
}

#[test]
fn bad_key_descriptions_are_errors() {
    for der in [
        &b""[..],
        &[0x30, 0x00],
        &[0x30, 0x03, 0x02, 0x01, 0x04],
        &[0xa0, 0x80],
        &[0x30, 0x84, 0xff, 0xff, 0xff, 0xff],
    ] {
        assert!(key_description::parse(der).is_err());
    }
}
