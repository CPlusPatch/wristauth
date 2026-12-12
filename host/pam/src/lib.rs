//! Core of `wristauth-pam`, the binary PAM runs through `pam_exec.so`.

pub mod config;
pub mod env;
mod error;
pub mod key;
pub mod log;

pub use config::{CONFIG_PATH, Config, KEYS_DIR};
pub use env::PamEnv;
pub use error::Error;
pub use key::load_key;
