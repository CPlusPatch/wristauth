//! `wristauth test`: runs the approval flow for a user the way PAM would.

use std::io::{self, Write};
use std::path::Path;

use wristauth_pam::ntfy::Agent;
use wristauth_pam::{Config, Interrupt, Outcome, PamEnv, authenticate, load_key};
use wristauth_proto::fingerprint;

use crate::Result;

/// Service name shown to the seat check and the watch.
const SERVICE: &str = "wristauth-test";

/// Prints each step to `output` and returns the outcome. A failed step is an error.
pub fn run(
    cfg: &Config,
    keys_dir: &Path,
    user: &str,
    agent: &Agent,
    interrupt: &Interrupt,
    check_seat: impl FnOnce(&PamEnv) -> std::result::Result<(), wristauth_pam::Error>,
    output: &mut impl Write,
) -> Result<Outcome> {
    writeln!(
        output,
        "config loaded: host_id {}, timeout {} s",
        cfg.host_id, cfg.timeout_secs
    )?;

    let env = PamEnv {
        user: user.into(),
        service: SERVICE.into(),
        tty: None,
    };

    if cfg.require_local_seat {
        check_seat(&env)?;

        writeln!(output, "seat check passed")?;
    }

    let spki = load_key(keys_dir, user)?.ok_or_else(|| format!("user {user} not enrolled"))?;

    writeln!(output, "key found: {}", fingerprint(&spki))?;
    writeln!(output, "sending request, approve it on the watch")?;

    let outcome = authenticate(
        cfg,
        &env,
        &spki,
        agent,
        Some("wristauth test".into()),
        interrupt,
    )?;

    writeln!(output, "{}", describe(outcome))?;

    Ok(outcome)
}

/// Loads the config, with a hint when only root can read it.
pub fn load_config(path: &Path) -> Result<Config> {
    Config::load(path).map_err(|err| match err {
        wristauth_pam::Error::Read(_, ref io) if io.kind() == io::ErrorKind::PermissionDenied => {
            format!("{err} (the config is readable only by root, try sudo)").into()
        }
        err => err.into(),
    })
}

fn describe(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::Approved => "approved",
        Outcome::Denied => "denied on the watch",
        Outcome::UsePassword => "the watch asked for the password",
        Outcome::Timeout => "no answer before the timeout",
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::util::temp_dir;

    fn run_with(
        dir: &Path,
        check_seat: impl FnOnce(&PamEnv) -> std::result::Result<(), wristauth_pam::Error>,
    ) -> (Result<Outcome>, String) {
        let mut out = Vec::new();
        let result = run(
            &load_config(&dir.join("config.toml")).unwrap(),
            &dir.join("keys"),
            "jesse",
            &wristauth_pam::ntfy::agent(),
            &Interrupt::inert(),
            check_seat,
            &mut out,
        );

        (result, String::from_utf8(out).unwrap())
    }

    fn write_config(dir: &Path, seat: bool) {
        fs::write(
            dir.join("config.toml"),
            format!(
                r#"host_id = "desk"
require_local_seat = {seat}

[push]
endpoint = "https://ntfy.invalid/push"

[response]
url = "https://ntfy.invalid/resp"
read_token = "r"
write_token = "w"
"#
            ),
        )
        .unwrap();
    }

    #[test]
    fn unenrolled_user_is_an_error() {
        let dir = temp_dir("selftest-nokey");
        write_config(&dir, false);

        let (result, out) = run_with(&dir, |_| Ok(()));

        assert_eq!(result.unwrap_err().to_string(), "user jesse not enrolled");
        assert!(out.starts_with("config loaded: host_id desk, timeout 30 s\n"));
    }

    #[test]
    fn seat_failure_stops_before_the_key_is_read() {
        let dir = temp_dir("selftest-seat");
        write_config(&dir, true);

        let (result, out) = run_with(&dir, |_| {
            Err(wristauth_pam::seat::SeatError::NotLocal.into())
        });

        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("remote or has no seat")
        );
        assert!(!out.contains("seat check passed"));
    }

    #[test]
    fn missing_config_is_an_error() {
        let dir = temp_dir("selftest-noconfig");

        assert!(load_config(&dir.join("config.toml")).is_err());
    }

    #[test]
    fn unreadable_config_suggests_sudo() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("selftest-perm");
        write_config(&dir, false);
        let path = dir.join("config.toml");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();

        let err = load_config(&path).unwrap_err();

        assert!(err.to_string().contains("try sudo"), "{err}");
    }
}
