//! End-to-end tests of `enroll` and `test` against a real `ntfy serve` and the simulated watch.

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};

use common::Server;
use p256::ecdsa::SigningKey;
use wristauth_cli::enroll::{self, Args};
use wristauth_cli::selftest;
use wristauth_cli::sim::{Behavior, Sim, Target};
use wristauth_pam::ntfy::agent;
use wristauth_pam::{Config, Interrupt, Outcome};
use wristauth_proto::fingerprint;

const TOKEN: &str = "tk_test";

/// The config parser requires https, so the local http URLs are set afterwards.
fn config(server: &Server) -> Config {
    let mut cfg = Config::parse(&format!(
        r#"
host_id = "desktop"
timeout_secs = 5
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

    cfg.push.endpoint = server.url("push");
    cfg.response.url = server.url("resp");

    cfg
}

fn signing_key() -> SigningKey {
    SigningKey::from_slice(&[7; 32]).unwrap()
}

/// A simulated watch on the server's push topic, stopped on drop.
struct Watch {
    spki: Vec<u8>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Watch {
    fn start(server: &Server, behavior: Behavior) -> Self {
        let mut sim = Sim::new(
            signing_key(),
            behavior,
            Target {
                url: server.url("resp"),
                token: Some(TOKEN.into()),
            },
        );
        let spki = sim.spki();
        let push = server.url("push");
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let thread = thread::spawn(move || {
            wristauth_cli::sim::run(&agent(), &mut sim, &push, Some(TOKEN), &flag).unwrap();
        });

        Self {
            spki,
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);

        if let Some(thread) = self.thread.take() {
            thread.join().unwrap();
        }
    }
}

struct Paths {
    config: PathBuf,
    keys: PathBuf,
}

fn paths(name: &str) -> Paths {
    let dir = std::env::temp_dir().join(format!("wristauth-cli-it-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    Paths {
        config: dir.join("config.toml"),
        keys: dir.join("keys"),
    }
}

fn run_enroll(server: &Server, paths: &Paths, answer: &str) -> (wristauth_cli::Result<()>, String) {
    let cfg = config(server);
    let endpoint = cfg.push.endpoint.clone();
    let mut out = Vec::new();
    let result = enroll::enroll(
        &Args {
            user: "jesse",
            endpoint: &endpoint,
            host_id: None,
            no_attestation: true,
        },
        cfg,
        &paths.config,
        &paths.keys,
        &agent(),
        &mut answer.as_bytes(),
        &mut out,
    );

    (result, String::from_utf8(out).unwrap())
}

fn run_test(server: &Server, keys: &Path) -> (Outcome, String) {
    let mut out = Vec::new();
    let outcome = selftest::run(
        &config(server),
        keys,
        "jesse",
        &agent(),
        &Interrupt::inert(),
        |_| Ok(()),
        &mut out,
    )
    .unwrap();

    (outcome, String::from_utf8(out).unwrap())
}

#[test]
fn enroll_stores_the_key_the_watch_sends() {
    let server = Server::start("enroll");
    let watch = Watch::start(&server, Behavior::Approve);
    let paths = paths("enroll");

    let (result, out) = run_enroll(&server, &paths, "y\n");

    result.unwrap();
    assert_eq!(fs::read(paths.keys.join("jesse.spki")).unwrap(), watch.spki);
    assert!(out.contains(&format!(
        "Does the watch show {}? [y/N]",
        fingerprint(&watch.spki)
    )));
    assert!(out.ends_with(&format!("enrolled jesse ({})\n", fingerprint(&watch.spki))));
}

#[test]
fn declining_the_fingerprint_writes_nothing() {
    let server = Server::start("enroll-no");
    let _watch = Watch::start(&server, Behavior::Approve);
    let paths = paths("enroll-no");

    let (result, _) = run_enroll(&server, &paths, "n\n");

    assert!(result.is_err());
    assert!(!paths.keys.exists());
}

#[test]
fn test_command_reports_approval_and_denial() {
    for (behavior, outcome, words) in [
        (Behavior::Approve, Outcome::Approved, "approved"),
        (Behavior::Deny, Outcome::Denied, "denied on the watch"),
    ] {
        let server = Server::start(&format!("test-{behavior:?}"));
        let watch = Watch::start(&server, behavior);
        let paths = paths(&format!("test-{behavior:?}"));

        fs::create_dir_all(&paths.keys).unwrap();
        fs::write(paths.keys.join("jesse.spki"), &watch.spki).unwrap();

        let (got, out) = run_test(&server, &paths.keys);

        assert_eq!(got, outcome);
        assert!(
            out.contains("sending request, approve it on the watch\n"),
            "{out}"
        );
        assert!(out.ends_with(&format!("{words}\n")), "{out}");
    }
}
