//! Builds `testvectors/v1.json` and compares it with the committed file.
//! Run with `WRISTAUTH_WRITE_VECTORS=1` to rewrite the file.

use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::{EncodePrivateKey, EncodePublicKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use wristauth_proto::{
    Auth, AuthResp, Cancel, DOMAIN, Enroll, EnrollResp, Message, Nonce, Verdict, fingerprint, parse,
};

const IAT: u64 = 1765558800;
const MAX_CMD_BYTES: usize = 512;
const SIZE_LIMIT: usize = 3500;

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn key(label: &str) -> SigningKey {
    SigningKey::from_slice(&Sha256::digest(label)).unwrap()
}

fn nonce(start: u8) -> Nonce {
    Nonce(std::array::from_fn(|i| start + i as u8))
}

fn sign_with_domain(key: &SigningKey, message: &[u8]) -> Signature {
    key.sign(&[DOMAIN, message].concat())
}

fn auth(nonce: Nonce, service: &str, tty: Option<&str>, cmd: Option<&str>) -> Auth {
    Auth {
        host_id: "desktop".into(),
        nonce,
        user: "jesse".into(),
        service: service.into(),
        tty: tty.map(Into::into),
        cmd: cmd.map(Into::into),
        iat: IAT,
        exp: IAT + 30,
    }
}

fn message_entry(raw: &[u8], message: &Message, roundtrip: bool) -> Value {
    let mut fields = serde_json::to_value(message).unwrap();
    let kind = fields.as_object_mut().unwrap().remove("type").unwrap();

    json!({ "raw": b64(raw), "type": kind, "fields": fields, "roundtrip": roundtrip })
}

fn signature_entry(case: &str, message: &[u8], sig: &[u8], error: Option<&str>) -> Value {
    json!({
        "case": case,
        "message": b64(message),
        "sig_der": b64(sig),
        "valid": error.is_none(),
        "error": error,
    })
}

/// Replaces the character at `index` of a base64url string.
fn with_char(encoded: &str, index: usize, c: char) -> String {
    let mut chars: Vec<char> = encoded.chars().collect();
    chars[index] = c;

    chars.into_iter().collect()
}

/// Sets the lowest bit of the last character, which is unused padding in a 32-byte value.
fn with_trailing_bits(encoded: &str) -> String {
    const ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let last = encoded.chars().last().unwrap();
    let value = ALPHABET.find(last).unwrap();
    assert_eq!(value & 3, 0);

    let mut out = encoded.to_string();
    out.pop();
    out.push(ALPHABET.chars().nth(value | 1).unwrap());

    out
}

/// DER `SEQUENCE { INTEGER r, INTEGER 0 }`.
fn der_with_zero_s(r: &[u8]) -> Vec<u8> {
    let pad = usize::from(r[0] & 0x80 != 0);
    let mut der = vec![0x30, (r.len() + pad + 5) as u8, 0x02, (r.len() + pad) as u8];
    der.resize(4 + pad, 0);
    der.extend_from_slice(r);
    der.extend_from_slice(&[0x02, 0x01, 0x00]);

    der
}

fn build() -> Value {
    let key1 = key("wristauth test key 1");
    let key2 = key("wristauth test key 2");
    let spki = key1.verifying_key().to_public_key_der().unwrap();
    let spki = spki.as_bytes();
    let pkcs8 = key1.to_pkcs8_der().unwrap();
    let nonce_a = nonce(0x00);
    let nonce_b = nonce(0x20);

    let auth0 = Message::Auth(auth(
        nonce_a,
        "sudo",
        Some("/dev/pts/3"),
        Some("sudo pacman -Syu"),
    ));
    let n = b64(&nonce_a.0);
    let raw0 = format!(
        concat!(
            r#"{{"v":1,"type":"auth","host_id":"desktop","nonce":"{}","user":"jesse","#,
            r#""service":"sudo","tty":"/dev/pts/3","cmd":"sudo pacman -Syu","#,
            r#""iat":{},"exp":{}}}"#,
        ),
        n,
        IAT,
        IAT + 30,
    )
    .into_bytes();

    let sig = sign_with_domain(&key1, &raw0).normalize_s();
    let (r, s) = sig.split_scalars();
    let high = Signature::from_scalars(r.to_bytes(), (-s).to_bytes()).unwrap();
    assert_ne!(high, high.normalize_s());

    let polkit = Message::Auth(auth(nonce_a, "polkit-1", None, None));
    let cancel = Message::Cancel(Cancel {
        host_id: "desktop".into(),
        nonce: nonce_a,
    });
    let enroll = Message::Enroll(Enroll {
        host_id: "desktop".into(),
        user: "jesse".into(),
        nonce: nonce_b,
        resp_url: "https://ntfy.example/wristauth-desktop-resp".into(),
        resp_token: "tk_example".into(),
        exp: IAT + 300,
    });
    let resp = |verdict, sig: Option<Vec<u8>>| {
        Message::AuthResp(AuthResp {
            host_id: "desktop".into(),
            nonce: nonce_a,
            verdict,
            sig,
        })
    };
    let enroll_resp = Message::EnrollResp(EnrollResp {
        host_id: "desktop".into(),
        nonce: nonce_b,
        spki: spki.to_vec(),
        attestation: vec![],
    });
    let size_case = Message::Auth(Auth {
        host_id: "h".repeat(32),
        user: "u".repeat(32),
        ..auth(
            nonce_a,
            "polkit-1",
            Some("/dev/pts/999"),
            Some(&"\u{1}".repeat(MAX_CMD_BYTES)),
        )
    });

    let unknown_field_raw = format!(
        concat!(
            r#"{{"v":1,"type":"auth","host_id":"desktop","nonce":"{}","user":"jesse","#,
            r#""service":"sudo","tty":"/dev/pts/3","cmd":"sudo pacman -Syu","#,
            r#""iat":{},"exp":{},"extra":{{"future":true}}}}"#,
        ),
        n,
        IAT,
        IAT + 30,
    )
    .into_bytes();
    let unknown_field = parse(&unknown_field_raw).unwrap();
    let no_tty_cmd_raw = format!(
        concat!(
            r#"{{"v":1,"type":"auth","host_id":"desktop","nonce":"{}","user":"jesse","#,
            r#""service":"polkit-1","iat":{},"exp":{}}}"#,
        ),
        n,
        IAT,
        IAT + 30,
    )
    .into_bytes();
    let no_tty_cmd = parse(&no_tty_cmd_raw).unwrap();
    let cancel_raw = format!(r#"{{"v":1,"type":"cancel","host_id":"desktop","nonce":"{n}"}}"#);
    let enroll_raw = format!(
        concat!(
            r#"{{"v":1,"type":"enroll","host_id":"desktop","user":"jesse","nonce":"{}","#,
            r#""resp_url":"https://ntfy.example/wristauth-desktop-resp","#,
            r#""resp_token":"tk_example","exp":{}}}"#,
        ),
        b64(&nonce_b.0),
        IAT + 300,
    );
    let approve_raw = format!(
        r#"{{"v":1,"type":"auth_resp","host_id":"desktop","nonce":"{n}","verdict":"approve","sig":"{}"}}"#,
        b64(sig.to_der().as_bytes()),
    );
    let enroll_resp_raw = format!(
        concat!(
            r#"{{"v":1,"type":"enroll_resp","host_id":"desktop","nonce":"{}","#,
            r#""spki":"{}","attestation":[]}}"#,
        ),
        b64(&nonce_b.0),
        b64(spki),
    );

    // Each type has a hand-written canonical raw, so the round trip checks `to_json` field order.
    // The size case goes last: `sizes.auth_message_index` points at it.
    let messages: Vec<(Message, Vec<u8>, bool)> = vec![
        (auth0.clone(), raw0.clone(), true),
        (polkit.clone(), polkit.to_json(), true),
        (unknown_field, unknown_field_raw, false),
        (no_tty_cmd, no_tty_cmd_raw, false),
        (cancel.clone(), cancel_raw.into_bytes(), true),
        (enroll.clone(), enroll_raw.into_bytes(), true),
        (
            resp(Verdict::Approve, Some(sig.to_der().as_bytes().to_vec())),
            approve_raw.into_bytes(),
            true,
        ),
        (
            resp(Verdict::Deny, None),
            resp(Verdict::Deny, None).to_json(),
            true,
        ),
        (
            resp(Verdict::Password, None),
            resp(Verdict::Password, None).to_json(),
            true,
        ),
        (enroll_resp.clone(), enroll_resp_raw.into_bytes(), true),
        (size_case.clone(), size_case.to_json(), true),
    ];
    let size_case_index = messages.len() - 1;
    let messages: Vec<Value> = messages
        .iter()
        .map(|(message, raw, roundtrip)| message_entry(raw, message, *roundtrip))
        .collect();

    let invalid = |reason: &str, error: &str, raw: String| json!({ "raw": b64(raw.as_bytes()), "reason": reason, "error": error });
    let cancel_with = |v: u8, kind: &str, nonce: &str| {
        format!(r#"{{"v":{v},"type":"{kind}","host_id":"desktop","nonce":"{nonce}"}}"#)
    };
    let auth_resp_with = |verdict: &str, sig: &str| {
        format!(
            r#"{{"v":1,"type":"auth_resp","host_id":"desktop","nonce":"{n}","verdict":"{verdict}"{sig}}}"#
        )
    };
    let auth_with = |iat: &str| {
        format!(
            concat!(
                r#"{{"v":1,"type":"auth","host_id":"desktop","nonce":"{}","user":"jesse","#,
                r#""service":"sudo","tty":"/dev/pts/3","cmd":"sudo pacman -Syu","#,
                r#""iat":{},"exp":{}}}"#,
            ),
            n,
            iat,
            IAT + 30,
        )
    };
    let enroll_resp_with = |spki: &str| {
        format!(
            r#"{{"v":1,"type":"enroll_resp","host_id":"desktop","nonce":"{n}","spki":"{spki}","attestation":[]}}"#
        )
    };
    let valid_cancel = cancel_with(1, "cancel", &n);
    let invalid_messages = [
        invalid(
            "version_2",
            "unsupported_version",
            cancel_with(2, "cancel", &n),
        ),
        invalid(
            "version_missing",
            "unsupported_version",
            format!(r#"{{"type":"cancel","host_id":"desktop","nonce":"{n}"}}"#),
        ),
        invalid(
            "version_string",
            "unsupported_version",
            valid_cancel.replacen(r#""v":1"#, r#""v":"1""#, 1),
        ),
        invalid("json_array", "malformed", "[1]".to_string()),
        invalid("unknown_type", "unknown_type", cancel_with(1, "ping", &n)),
        invalid(
            "type_missing",
            "unknown_type",
            format!(r#"{{"v":1,"host_id":"desktop","nonce":"{n}"}}"#),
        ),
        invalid(
            "approve_without_sig",
            "sig_mismatch",
            auth_resp_with("approve", ""),
        ),
        invalid(
            "approve_with_null_sig",
            "sig_mismatch",
            auth_resp_with("approve", r#","sig":null"#),
        ),
        invalid(
            "deny_with_sig",
            "sig_mismatch",
            auth_resp_with("deny", r#","sig":"MAA""#),
        ),
        invalid(
            "approve_sig_not_base64url",
            "malformed",
            auth_resp_with("approve", r#","sig":"MAA=""#),
        ),
        invalid(
            "nonce_31_bytes",
            "malformed",
            cancel_with(1, "cancel", &b64(&nonce_a.0[..31])),
        ),
        invalid(
            "nonce_with_padding",
            "malformed",
            cancel_with(1, "cancel", &format!("{}=", b64(&nonce_a.0))),
        ),
        invalid(
            "nonce_trailing_bits",
            "malformed",
            cancel_with(1, "cancel", &with_trailing_bits(&n)),
        ),
        invalid(
            "nonce_plus",
            "malformed",
            cancel_with(1, "cancel", &with_char(&n, 2, '+')),
        ),
        invalid(
            "nonce_slash",
            "malformed",
            cancel_with(1, "cancel", &with_char(&n, 2, '/')),
        ),
        invalid(
            "missing_host_id",
            "malformed",
            format!(r#"{{"v":1,"type":"cancel","nonce":"{n}"}}"#),
        ),
        invalid(
            "truncated_json",
            "malformed",
            valid_cancel[..valid_cancel.len() - 1].to_string(),
        ),
        invalid("iat_string", "malformed", auth_with(r#""1765558800""#)),
        invalid(
            "enroll_resp_spki_not_base64url",
            "malformed",
            enroll_resp_with("MAA="),
        ),
    ];

    let wrong_domain: Signature = key1.sign(&raw0);
    let other_key = sign_with_domain(&key2, &raw0);
    let mut flipped = raw0.clone();
    flipped[10] ^= 1;
    let der = sig.to_der();
    let signatures = [
        signature_entry("valid", &raw0, der.as_bytes(), None),
        signature_entry("high_s", &raw0, high.to_der().as_bytes(), None),
        signature_entry(
            "wrong_domain",
            &raw0,
            wrong_domain.to_der().as_bytes(),
            Some("verify_failed"),
        ),
        signature_entry(
            "flipped_byte",
            &flipped,
            der.as_bytes(),
            Some("verify_failed"),
        ),
        signature_entry(
            "truncated_der",
            &raw0,
            &der.as_bytes()[..der.as_bytes().len() - 1],
            Some("invalid_signature"),
        ),
        signature_entry(
            "trailing_garbage",
            &raw0,
            &[der.as_bytes(), &[0]].concat(),
            Some("invalid_signature"),
        ),
        signature_entry(
            "s_zero",
            &raw0,
            &der_with_zero_s(&r.to_bytes()),
            Some("invalid_signature"),
        ),
        signature_entry(
            "other_key",
            &raw0,
            other_key.to_der().as_bytes(),
            Some("verify_failed"),
        ),
    ];

    json!({
        "version": 1,
        "domain": b64(DOMAIN),
        "private_key_pkcs8": b64(pkcs8.as_bytes()),
        "spki": b64(spki),
        "fingerprint": fingerprint(spki),
        "messages": messages,
        "invalid_messages": invalid_messages,
        "signatures": signatures,
        "sizes": {
            "auth_message_index": size_case_index,
            "max_cmd_bytes": MAX_CMD_BYTES,
            "limit": SIZE_LIMIT,
        },
    })
}

#[test]
fn vectors_match_committed_file() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testvectors/v1.json");
    let mut generated = serde_json::to_string_pretty(&build()).unwrap();
    generated.push('\n');

    if std::env::var_os("WRISTAUTH_WRITE_VECTORS").is_some() {
        std::fs::write(&path, &generated).unwrap();
        return;
    }

    let committed = std::fs::read_to_string(&path).unwrap();
    assert!(
        committed == generated,
        "testvectors/v1.json is stale; regenerate with WRISTAUTH_WRITE_VECTORS=1"
    );
}
