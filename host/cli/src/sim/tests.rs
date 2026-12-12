use wristauth_proto::{Auth, Cancel, Enroll, verify};

use super::*;

const NOW: u64 = 1_000_000;

fn sim(behavior: Behavior) -> Sim {
    Sim::new(
        SigningKey::from_slice(&[7; 32]).unwrap(),
        behavior,
        Target {
            url: "http://flag.invalid/resp".into(),
            token: None,
        },
    )
}

fn auth(nonce: u8, exp: u64) -> Vec<u8> {
    Message::Auth(Auth {
        host_id: "desk".into(),
        nonce: Nonce([nonce; 32]),
        user: "jesse".into(),
        service: "sudo".into(),
        tty: None,
        cmd: Some("ls".into()),
        iat: exp - 30,
        exp,
    })
    .to_json()
}

fn enroll(nonce: u8) -> Vec<u8> {
    Message::Enroll(Enroll {
        host_id: "desk".into(),
        user: "jesse".into(),
        nonce: Nonce([nonce; 32]),
        resp_url: "http://enroll.invalid/resp".into(),
        resp_token: "tk_w".into(),
        exp: NOW + 300,
    })
    .to_json()
}

fn reply(handled: Option<Handled>) -> AuthResp {
    let bytes = handled.unwrap().reply.unwrap();

    match parse(&bytes).unwrap() {
        Message::AuthResp(resp) => resp,
        other => panic!("not an auth_resp: {other:?}"),
    }
}

#[test]
fn approve_signs_the_exact_received_bytes() {
    let mut sim = sim(Behavior::Approve);
    // Whitespace the serializer would never produce, so a re-serialized signature would fail.
    let raw = [auth(1, NOW + 30), b" ".to_vec()].concat();

    let resp = reply(sim.handle(&raw, NOW));

    assert_eq!(resp.verdict, Verdict::Approve);
    assert_eq!(resp.nonce, Nonce([1; 32]));
    assert_eq!(resp.host_id, "desk");
    assert_eq!(verify(&sim.spki(), &raw, &resp.sig.unwrap()), Ok(()));
}

#[test]
fn deny_and_password_are_unsigned() {
    for (behavior, verdict) in [
        (Behavior::Deny, Verdict::Deny),
        (Behavior::Password, Verdict::Password),
    ] {
        let resp = reply(sim(behavior).handle(&auth(1, NOW + 30), NOW));

        assert_eq!(resp.verdict, verdict);
        assert_eq!(resp.sig, None);
    }
}

#[test]
fn ignore_sends_no_reply_but_reports() {
    let handled = sim(Behavior::Ignore)
        .handle(&auth(1, NOW + 30), NOW)
        .unwrap();

    assert_eq!(handled.reply, None);
    assert!(handled.line.contains("jesse ls"), "{}", handled.line);
}

#[test]
fn expired_auth_is_dropped_after_the_slack() {
    let mut sim = sim(Behavior::Approve);

    assert_eq!(sim.handle(&auth(1, NOW - 61), NOW), None);
    assert!(sim.handle(&auth(2, NOW - 60), NOW).is_some());
}

#[test]
fn a_huge_exp_does_not_overflow() {
    let mut sim = sim(Behavior::Approve);

    assert!(sim.handle(&auth(1, u64::MAX), NOW).is_some());
}

#[test]
fn a_nonce_is_answered_once() {
    let mut sim = sim(Behavior::Approve);

    assert!(sim.handle(&auth(1, NOW + 30), NOW).is_some());
    assert_eq!(sim.handle(&auth(1, NOW + 30), NOW), None);
    assert!(sim.handle(&enroll(2), NOW).is_some());
    assert_eq!(sim.handle(&enroll(2), NOW), None);
}

#[test]
fn enroll_replies_with_the_own_key_and_redirects_later_replies() {
    let mut sim = sim(Behavior::Approve);

    let handled = sim.handle(&enroll(3), NOW).unwrap();

    let Message::EnrollResp(resp) = parse(&handled.reply.unwrap()).unwrap() else {
        panic!("not an enroll_resp");
    };

    assert_eq!(resp.spki, sim.spki());
    assert_eq!(resp.nonce, Nonce([3; 32]));
    assert_eq!(resp.host_id, "desk");
    assert!(resp.attestation.is_empty());
    assert_eq!(sim.target.url, "http://enroll.invalid/resp");
    assert_eq!(sim.target.token.as_deref(), Some("tk_w"));
}

#[test]
fn cancel_is_reported_and_garbage_is_skipped() {
    let mut sim = sim(Behavior::Approve);
    let cancel = Message::Cancel(Cancel {
        host_id: "desk".into(),
        nonce: Nonce([9; 32]),
    })
    .to_json();

    let handled = sim.handle(&cancel, NOW).unwrap();

    assert_eq!(handled.line, "cancel 09090909");
    assert_eq!(handled.reply, None);
    assert_eq!(sim.handle(b"not json", NOW), None);
}

#[test]
fn token_files_lose_only_the_trailing_newline() {
    let path = crate::util::temp_dir("sim-token").join("token");

    fs::write(&path, "tk_abc\n").unwrap();

    assert_eq!(read_token(&path).unwrap(), "tk_abc");
}

#[test]
fn control_characters_are_replaced_before_printing() {
    assert_eq!(printable("a\x1b[31mb\nc"), "a [31mb c");
}
