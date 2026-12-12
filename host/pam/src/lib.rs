//! Core of `wristauth-pam`, the binary PAM runs through `pam_exec.so`.

pub mod config;
pub mod env;
mod error;
pub mod flow;
pub mod key;
pub mod log;
pub mod ntfy;

use std::ffi::OsString;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

pub use config::{CONFIG_PATH, Config, KEYS_DIR};
pub use env::PamEnv;
pub use error::Error;
pub use flow::{Outcome, authenticate};
pub use key::load_key;

/// Seconds past `timeout_secs` before main's watchdog exits 1.
const WATCHDOG_SLACK_SECS: u64 = 5;

/// Runs one PAM authentication. Exits success only for a verified approval.
/// `watchdog` gets the hard limit for the whole run once the config is loaded.
pub fn run(
    vars: impl IntoIterator<Item = (OsString, OsString)>,
    watchdog: impl FnOnce(Duration),
) -> ExitCode {
    let result = try_run_with(vars, Path::new(CONFIG_PATH), Path::new(KEYS_DIR), watchdog);

    match result {
        Ok(Outcome::Approved) => ExitCode::SUCCESS,
        Ok(_) => ExitCode::FAILURE,
        Err(err) => {
            log::warn(err);

            ExitCode::FAILURE
        }
    }
}

/// `run` with the config path and keys directory given, so tests can point elsewhere.
pub fn try_run_with(
    vars: impl IntoIterator<Item = (OsString, OsString)>,
    config_path: &Path,
    keys_dir: &Path,
    watchdog: impl FnOnce(Duration),
) -> Result<Outcome, Error> {
    let env = PamEnv::from_vars(vars)?;
    let cfg = Config::load(config_path)?;

    watchdog(Duration::from_secs(cfg.timeout_secs + WATCHDOG_SLACK_SECS));

    // The seat check isn't implemented yet, so fail closed.
    if cfg.require_local_seat {
        return Err(Error::SeatCheckUnavailable);
    }

    let Some(spki) = load_key(keys_dir, &env.user)? else {
        return Err(Error::NoKey(env.user));
    };

    authenticate(&cfg, &env, &spki, &ntfy::agent())
}
