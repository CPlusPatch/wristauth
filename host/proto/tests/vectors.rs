//! Checks the library against `testvectors/v1.json`.

use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;
use wristauth_proto::{DOMAIN, Error, fingerprint, parse, verify};

fn b64(value: &Value) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(value.as_str().unwrap()).unwrap()
}

fn message_error_name(error: &Error) -> &'static str {
    match error {
        Error::Malformed(_) => "malformed",
        Error::UnsupportedVersion => "unsupported_version",
        Error::UnknownType => "unknown_type",
        Error::SigMismatch => "sig_mismatch",
        other => panic!("unexpected error {other}"),
    }
}

fn verify_error_name(result: Result<(), Error>) -> Option<&'static str> {
    match result {
        Ok(()) => None,
        Err(Error::InvalidSignature) => Some("invalid_signature"),
        Err(Error::VerifyFailed) => Some("verify_failed"),
        Err(other) => panic!("unexpected error {other}"),
    }
}

fn load() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testvectors/v1.json");

    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

#[test]
fn constants_and_fingerprint() {
    let doc = load();

    assert_eq!(doc["version"], 1);
    assert_eq!(b64(&doc["domain"]), DOMAIN);
    assert_eq!(doc["fingerprint"], fingerprint(&b64(&doc["spki"])));
}

#[test]
fn messages_parse_to_expected_fields() {
    let doc = load();

    for entry in doc["messages"].as_array().unwrap() {
        let raw = b64(&entry["raw"]);
        let message = parse(&raw).unwrap_or_else(|e| panic!("{}: {e}", entry["type"]));

        let mut expected = entry["fields"].clone();
        expected["type"] = entry["type"].clone();
        assert_eq!(serde_json::to_value(&message).unwrap(), expected);

        if entry["roundtrip"].as_bool().unwrap() {
            assert_eq!(message.to_json(), raw, "{}", entry["type"]);
        }
    }
}

#[test]
fn invalid_messages_are_rejected() {
    let doc = load();

    for entry in doc["invalid_messages"].as_array().unwrap() {
        let error = parse(&b64(&entry["raw"])).expect_err(entry["reason"].as_str().unwrap());

        assert_eq!(
            message_error_name(&error),
            entry["error"].as_str().unwrap(),
            "{}",
            entry["reason"]
        );
    }
}

#[test]
fn signatures_verify_as_expected() {
    let doc = load();
    let spki = b64(&doc["spki"]);

    for entry in doc["signatures"].as_array().unwrap() {
        let result = verify(&spki, &b64(&entry["message"]), &b64(&entry["sig_der"]));
        let expected = entry["error"].as_str();

        assert_eq!(verify_error_name(result), expected, "{}", entry["case"]);
        assert_eq!(entry["valid"].as_bool().unwrap(), expected.is_none());
    }
}

#[test]
fn auth_resp_approve_signature_matches_message_0() {
    let doc = load();
    let spki = b64(&doc["spki"]);
    let message_0 = b64(&doc["messages"][0]["raw"]);
    let approve = doc["messages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["type"] == "auth_resp" && m["fields"]["verdict"] == "approve")
        .unwrap();
    let sig = b64(&approve["fields"]["sig"]);

    assert!(verify(&spki, &message_0, &sig).is_ok());
}

#[test]
fn size_case_fits_in_a_push() {
    let doc = load();
    let sizes = &doc["sizes"];
    let index = sizes["auth_message_index"].as_u64().unwrap() as usize;
    let raw = b64(&doc["messages"][index]["raw"]);
    let cmd = doc["messages"][index]["fields"]["cmd"].as_str().unwrap();

    assert_eq!(cmd.len() as u64, sizes["max_cmd_bytes"].as_u64().unwrap());
    assert!(
        (raw.len() as u64) < sizes["limit"].as_u64().unwrap(),
        "{} bytes",
        raw.len()
    );
}
