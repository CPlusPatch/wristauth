//! Core of `wristauth`, the host admin tool.

pub mod attest;
pub mod config_init;
pub mod enroll;
pub mod keys;
pub mod selftest;
#[cfg(feature = "sim")]
pub mod sim;
pub mod util;

/// Errors are shown to the user as `wristauth: <error>`.
pub type Error = Box<dyn std::error::Error>;
pub type Result<T> = std::result::Result<T, Error>;
