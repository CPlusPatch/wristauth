//! Tests of the `run` setup steps that fail before any network use.

use std::cell::Cell;
use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use wristauth_pam::seat::SeatError;
use wristauth_pam::{Error, Interrupt, try_run_with};

fn vars() -> Vec<(OsString, OsString)> {
    [
        ("PAM_TYPE", "auth"),
        ("PAM_USER", "jesse"),
        ("PAM_SERVICE", "sudo"),
    ]
    .map(|(k, v)| (k.into(), v.into()))
    .into()
}

/// Writes a config pointing at an unused port, so any network use would fail the test.
fn setup(name: &str, require_local_seat: bool) -> (PathBuf, PathBuf) {
    let dir = std::env::temp_dir().join(format!("wristauth-run-{}-{name}", std::process::id()));
    let keys = dir.join("keys");
    fs::create_dir_all(&keys).unwrap();

    let config = dir.join("config.toml");
    fs::write(
        &config,
        format!(
            r#"
host_id = "desktop"
timeout_secs = 12
require_local_seat = {require_local_seat}

[push]
endpoint = "https://127.0.0.1:1/push"

[response]
url = "https://127.0.0.1:1/resp"
read_token = "tk_read"
write_token = "tk_write"
"#
        ),
    )
    .unwrap();

    (config, keys)
}

/// A seat check that always passes.
fn seat_ok(_: &wristauth_pam::PamEnv) -> Result<(), Error> {
    Ok(())
}

#[test]
fn required_seat_check_failure_propagates() {
    let (config, keys) = setup("seat", true);

    let result = try_run_with(
        vars(),
        &config,
        &keys,
        |_| {},
        |_| Err(Error::Seat(SeatError::NotLocal)),
        &Interrupt::inert(),
    );

    assert!(
        matches!(result, Err(Error::Seat(SeatError::NotLocal))),
        "{result:?}"
    );
}

#[test]
fn seat_check_is_skipped_when_not_required() {
    let (config, keys) = setup("noseat", false);
    let called = Cell::new(false);

    let _ = try_run_with(
        vars(),
        &config,
        &keys,
        |_| {},
        |_| {
            called.set(true);

            Ok(())
        },
        &Interrupt::inert(),
    );

    assert!(!called.get());
}

#[test]
fn missing_key_fails_without_network() {
    let (config, keys) = setup("nokey", false);

    let result = try_run_with(vars(), &config, &keys, |_| {}, seat_ok, &Interrupt::inert());

    assert!(
        matches!(&result, Err(Error::NoKey(user)) if user == "jesse"),
        "{result:?}"
    );
}

#[test]
fn watchdog_gets_the_timeout_plus_five_seconds() {
    let (config, keys) = setup("watchdog", true);
    let mut limit = None;

    let _ = try_run_with(
        vars(),
        &config,
        &keys,
        |d| limit = Some(d),
        seat_ok,
        &Interrupt::inert(),
    );

    assert_eq!(limit, Some(Duration::from_secs(17)));
}

#[test]
fn rejected_environment_fails_before_reading_the_config() {
    let missing = PathBuf::from("/nonexistent/config.toml");
    let mut vars = vars();
    vars.push(("PAM_RHOST".into(), "10.0.0.1".into()));

    let result = try_run_with(
        vars,
        &missing,
        &missing,
        |_| panic!("watchdog started"),
        seat_ok,
        &Interrupt::inert(),
    );

    assert!(matches!(result, Err(Error::Env(_))), "{result:?}");
}
