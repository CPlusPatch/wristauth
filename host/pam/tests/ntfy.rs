//! End-to-end tests of the approval flow against a real `ntfy serve`.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::EncodePublicKey;
use serde_json::json;
use wristauth_pam::{Config, Error, Interrupt, Outcome, PamEnv, authenticate, ntfy};
use wristauth_proto::{Auth, AuthResp, Cancel, DOMAIN, Message, Nonce, Verdict, parse};

const HOST_ID: &str = "desktop";
const TOKEN: &str = "tk_test";
const CMD: &str = "sudo ls /root";

struct Server {
    child: Child,
    dir: PathBuf,
    base: String,
}

impl Server {
    fn start(name: &str) -> Self {
        let port = free_port();
        let dir =
            std::env::temp_dir().join(format!("wristauth-ntfy-{}-{name}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();

        let base = format!("http://127.0.0.1:{port}");
        let mut child = Command::new("ntfy")
            .args(["serve", "--config", "/dev/null"])
            .args(["--listen-http", &format!("127.0.0.1:{port}")])
            .args(["--base-url", &base])
            .arg("--cache-file")
            .arg(dir.join("cache.db"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("ntfy must be on PATH");
        let agent = ntfy::agent();
        let give_up = Instant::now() + Duration::from_secs(15);

        while agent.get(format!("{base}/v1/health")).call().is_err() {
            assert!(child.try_wait().unwrap().is_none(), "ntfy exited early");
            assert!(Instant::now() < give_up, "ntfy did not become healthy");

            thread::sleep(Duration::from_millis(50));
        }

        Self { child, dir, base }
    }

    fn url(&self, topic: &str) -> String {
        format!("{}/{topic}", self.base)
    }

    /// The `auth` and `cancel` messages published to the push topic so far.
    fn pushed(&self) -> (Vec<Auth>, Vec<Cancel>) {
        let deadline = Instant::now() + Duration::from_millis(500);
        let stream = ntfy::subscribe(&ntfy::agent(), &self.url("push"), None, 0, deadline).unwrap();
        let (mut auths, mut cancels) = (vec![], vec![]);

        for body in stream {
            match parse(body.unwrap().as_bytes()) {
                Ok(Message::Auth(auth)) => auths.push(auth),
                Ok(Message::Cancel(cancel)) => cancels.push(cancel),
                _ => {}
            }
        }

        (auths, cancels)
    }

    fn assert_cancelled(&self) {
        let (auths, cancels) = self.pushed();

        assert_eq!(auths.len(), 1);
        assert_eq!(auths[0].cmd.as_deref(), Some(CMD));
        assert_eq!(cancels.len(), 1);
        assert_eq!(cancels[0].nonce, auths[0].nonce);
        assert_eq!(cancels[0].host_id, HOST_ID);
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// The config parser requires https, so the local http URLs are set afterwards.
fn config(base: &str, timeout_secs: u64) -> Config {
    let mut cfg = Config::parse(&format!(
        r#"
host_id = "{HOST_ID}"
timeout_secs = {timeout_secs}
require_local_seat = false

[push]
endpoint = "https://ntfy.invalid/push"
token = "{TOKEN}"

[response]
url = "https://ntfy.invalid/resp"
read_token = "{TOKEN}"
write_token = "{TOKEN}"
"#
    ))
    .unwrap();

    cfg.push.endpoint = format!("{base}/push");
    cfg.response.url = format!("{base}/resp");

    cfg
}

fn env() -> PamEnv {
    PamEnv {
        user: "jesse".into(),
        service: "sudo".into(),
        tty: Some("/dev/pts/3".into()),
    }
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_slice(&[seed; 32]).unwrap()
}

fn spki(key: &SigningKey) -> Vec<u8> {
    key.verifying_key()
        .to_public_key_der()
        .unwrap()
        .as_bytes()
        .to_vec()
}

fn resp(host_id: &str, nonce: Nonce, verdict: Verdict, sig: Option<Vec<u8>>) -> Vec<u8> {
    Message::AuthResp(AuthResp {
        host_id: host_id.into(),
        nonce,
        verdict,
        sig,
    })
    .to_json()
}

fn approve(key: &SigningKey, raw: &[u8], nonce: Nonce) -> Vec<u8> {
    let signed = [DOMAIN, raw].concat();
    let sig: Signature = key.sign(&signed);

    resp(
        HOST_ID,
        nonce,
        Verdict::Approve,
        Some(sig.to_der().as_bytes().to_vec()),
    )
}

/// A fake watch: waits for the first `auth` on the push topic, then posts what `respond` returns.
fn spawn_watch(
    server: &Server,
    respond: impl FnOnce(&[u8], Nonce) -> Vec<Vec<u8>> + Send + 'static,
) {
    let push = server.url("push");
    let resp_url = server.url("resp");

    thread::spawn(move || {
        let agent = ntfy::agent();
        let deadline = Instant::now() + Duration::from_secs(15);

        for body in ntfy::subscribe(&agent, &push, None, 0, deadline).unwrap() {
            let raw = body.unwrap().into_bytes();
            let Ok(Message::Auth(auth)) = parse(&raw) else {
                continue;
            };

            for reply in respond(&raw, auth.nonce) {
                ntfy::publish(
                    &agent,
                    &resp_url,
                    Some(TOKEN),
                    &reply,
                    Duration::from_secs(5),
                )
                .unwrap();
            }

            return;
        }
    });
}

fn run(server: &Server, timeout_secs: u64, spki: &[u8]) -> (Result<Outcome, Error>, Duration) {
    let start = Instant::now();
    let result = authenticate(
        &config(&server.base, timeout_secs),
        &env(),
        spki,
        &ntfy::agent(),
        Some(CMD.into()),
        &Interrupt::inert(),
    );

    (result, start.elapsed())
}

#[test]
fn valid_approval_is_approved() {
    let server = Server::start("approve");
    let signer = key(7);
    spawn_watch(&server, {
        let signer = signer.clone();
        move |raw, nonce| vec![approve(&signer, raw, nonce)]
    });

    let (result, _) = run(&server, 5, &spki(&signer));

    assert!(matches!(result, Ok(Outcome::Approved)), "{result:?}");
    server.assert_cancelled();
}

#[test]
fn forged_approval_is_skipped_for_a_valid_one() {
    let server = Server::start("forged");
    let signer = key(7);
    spawn_watch(&server, {
        let signer = signer.clone();
        move |raw, nonce| vec![approve(&key(9), raw, nonce), approve(&signer, raw, nonce)]
    });

    let (result, _) = run(&server, 5, &spki(&signer));

    assert!(matches!(result, Ok(Outcome::Approved)), "{result:?}");
    server.assert_cancelled();
}

#[test]
fn forged_approval_does_not_hide_a_later_deny() {
    let server = Server::start("forged-deny");
    spawn_watch(&server, |raw, nonce| {
        vec![
            approve(&key(9), raw, nonce),
            resp(HOST_ID, nonce, Verdict::Deny, None),
        ]
    });

    let (result, elapsed) = run(&server, 5, &spki(&key(7)));

    assert!(matches!(result, Ok(Outcome::Denied)), "{result:?}");
    assert!(elapsed < Duration::from_secs(3), "{elapsed:?}");
    server.assert_cancelled();
}

#[test]
fn forged_approval_alone_times_out() {
    let server = Server::start("forged-only");
    spawn_watch(&server, |raw, nonce| vec![approve(&key(9), raw, nonce)]);

    let (result, elapsed) = run(&server, 2, &spki(&key(7)));

    assert!(matches!(result, Ok(Outcome::Timeout)), "{result:?}");
    assert!(elapsed >= Duration::from_secs(2), "{elapsed:?}");
    server.assert_cancelled();
}

#[test]
fn deny_returns_before_the_timeout() {
    let server = Server::start("deny");
    spawn_watch(&server, |_, nonce| {
        vec![resp(HOST_ID, nonce, Verdict::Deny, None)]
    });

    let (result, elapsed) = run(&server, 5, &spki(&key(7)));

    assert!(matches!(result, Ok(Outcome::Denied)), "{result:?}");
    assert!(elapsed < Duration::from_secs(3), "{elapsed:?}");
    server.assert_cancelled();
}

#[test]
fn password_verdict_means_use_password() {
    let server = Server::start("password");
    spawn_watch(&server, |_, nonce| {
        vec![resp(HOST_ID, nonce, Verdict::Password, None)]
    });

    let (result, elapsed) = run(&server, 5, &spki(&key(7)));

    assert!(matches!(result, Ok(Outcome::UsePassword)), "{result:?}");
    assert!(elapsed < Duration::from_secs(3), "{elapsed:?}");
    server.assert_cancelled();
}

#[test]
fn responses_for_another_nonce_or_host_time_out() {
    let server = Server::start("mismatch");
    spawn_watch(&server, |_, nonce| {
        vec![
            resp(HOST_ID, Nonce([0; 32]), Verdict::Deny, None),
            resp("laptop", nonce, Verdict::Password, None),
        ]
    });

    let (result, elapsed) = run(&server, 2, &spki(&key(7)));

    assert!(matches!(result, Ok(Outcome::Timeout)), "{result:?}");
    assert!(elapsed >= Duration::from_secs(2), "{elapsed:?}");
    server.assert_cancelled();
}

#[test]
fn unreachable_ntfy_is_an_error() {
    let base = format!("http://127.0.0.1:{}", free_port());
    let start = Instant::now();

    let result = authenticate(
        &config(&base, 5),
        &env(),
        &spki(&key(7)),
        &ntfy::agent(),
        None,
        &Interrupt::inert(),
    );

    assert!(matches!(result, Err(Error::Http(_))), "{result:?}");
    assert!(start.elapsed() < Duration::from_secs(3));
}

#[test]
fn invalid_stored_key_is_an_error() {
    let server = Server::start("bad-key");
    let signer = key(7);
    spawn_watch(&server, move |raw, nonce| {
        vec![approve(&signer, raw, nonce)]
    });

    let (result, elapsed) = run(&server, 5, &[1, 2, 3]);

    assert!(
        matches!(
            result,
            Err(Error::Proto(wristauth_proto::Error::InvalidKey))
        ),
        "{result:?}"
    );
    assert!(elapsed < Duration::from_secs(3), "{elapsed:?}");
    server.assert_cancelled();
}

fn read_request(conn: &mut TcpStream) -> (String, Vec<u8>) {
    let mut reader = BufReader::new(conn);
    let (mut head, mut len) = (String::new(), 0);

    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();

        if line.trim().is_empty() {
            break;
        }

        if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            len = value.trim().parse().unwrap();
        }

        head += &line;
    }

    let mut body = vec![0; len];
    reader.read_exact(&mut body).unwrap();

    (head, body)
}

/// A fake ntfy that ends the first response stream with no events, then serves a deny.
fn spawn_flaky_ntfy() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());

    thread::spawn(move || {
        let (mut nonce, mut streams) = (None, 0);

        for conn in listener.incoming() {
            let mut conn = conn.unwrap();
            let (head, body) = read_request(&mut conn);
            let mut reply = String::new();

            if head.starts_with("POST") {
                if let Ok(Message::Auth(auth)) = parse(&body) {
                    nonce = Some(auth.nonce);
                }
            } else {
                streams += 1;

                if streams > 1 {
                    let deny = resp(HOST_ID, nonce.unwrap(), Verdict::Deny, None);
                    let message = String::from_utf8(deny).unwrap();

                    reply = format!("{}\n", json!({"event": "message", "message": message}));
                }
            }

            write!(
                conn,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                reply.len()
            )
            .unwrap();
        }
    });

    base
}

#[test]
fn reconnects_when_the_stream_ends_early() {
    let base = spawn_flaky_ntfy();
    let start = Instant::now();

    let result = authenticate(
        &config(&base, 5),
        &env(),
        &spki(&key(7)),
        &ntfy::agent(),
        None,
        &Interrupt::inert(),
    );
    let elapsed = start.elapsed();

    assert!(matches!(result, Ok(Outcome::Denied)), "{result:?}");
    assert!(elapsed >= Duration::from_secs(1), "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(4), "{elapsed:?}");
}
