//! Core of `wristauth-pam`, the binary PAM runs through `pam_exec.so`.

pub mod cmd;
pub mod config;
pub mod env;
mod error;
pub mod flow;
pub mod key;
pub mod log;
pub mod ntfy;
pub mod seat;
pub mod signal;

use std::ffi::OsString;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

pub use config::{CONFIG_PATH, Config, KEYS_DIR};
pub use env::{PamEnv, safe_user};
pub use error::Error;
pub use flow::{Outcome, authenticate};
pub use key::load_key;
pub use signal::Interrupt;

/// Seconds past `timeout_secs` before main's watchdog exits 1.
const WATCHDOG_SLACK_SECS: u64 = 5;

/// Runs one PAM authentication. Exits success only for a verified approval.
/// `watchdog` gets the hard limit for the whole run once the config is loaded.
pub fn run(
    vars: impl IntoIterator<Item = (OsString, OsString)>,
    watchdog: impl FnOnce(Duration),
) -> ExitCode {
    let interrupt = Interrupt::install().unwrap_or_else(|err| {
        log::warn(format_args!("cannot handle signals: {err}"));

        Interrupt::inert()
    });
    let result = try_run_with(
        vars,
        Path::new(CONFIG_PATH),
        Path::new(KEYS_DIR),
        watchdog,
        seat::check,
        &interrupt,
    );

    match result {
        Ok(Outcome::Approved) => ExitCode::SUCCESS,
        Ok(_) => ExitCode::FAILURE,
        Err(err) => {
            log::warn(err);

            ExitCode::FAILURE
        }
    }
}

/// `run` with the config path, keys directory, seat check and signal handling given, so tests
/// can replace them. `check_seat` runs only when the config requires a local seat.
pub fn try_run_with(
    vars: impl IntoIterator<Item = (OsString, OsString)>,
    config_path: &Path,
    keys_dir: &Path,
    watchdog: impl FnOnce(Duration),
    check_seat: impl FnOnce(&PamEnv) -> Result<(), Error>,
    interrupt: &Interrupt,
) -> Result<Outcome, Error> {
    let env = PamEnv::from_vars(vars)?;
    let cfg = Config::load(config_path)?;

    watchdog(Duration::from_secs(cfg.timeout_secs + WATCHDOG_SLACK_SECS));

    if cfg.require_local_seat {
        check_seat(&env)?;
    }

    let Some(spki) = load_key(keys_dir, &env.user)? else {
        return Err(Error::NoKey(env.user));
    };

    let cmd = if env.service == "sudo" {
        cmd::of_parent()
    } else {
        None
    };

    authenticate(&cfg, &env, &spki, &ntfy::agent(), cmd, interrupt)
}
