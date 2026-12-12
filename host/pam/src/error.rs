use std::fmt;
use std::io;
use std::path::PathBuf;

use crate::env::EnvError;
use crate::seat::SeatError;

#[derive(Debug)]
pub enum Error {
    Config(String),
    Env(EnvError),
    Read(PathBuf, io::Error),
    Random(getrandom::Error),
    Clock,
    Http(ureq::Error),
    /// The response stream broke before the deadline.
    Stream(io::Error),
    /// The stored key is unusable.
    Proto(wristauth_proto::Error),
    Seat(SeatError),
    NoKey(String),
}

impl fmt::Display for Error {
    // The ntfy URLs are secret topics, so HTTP and stream errors print a kind or status only.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(why) => write!(f, "invalid config: {why}"),
            Self::Env(err) => write!(f, "rejected PAM environment: {err}"),
            Self::Read(path, err) => write!(f, "cannot read {}: {err}", path.display()),
            Self::Random(err) => write!(f, "cannot generate nonce: {err}"),
            Self::Clock => f.write_str("system clock is before the Unix epoch"),
            Self::Http(err) => write!(f, "ntfy request failed: {}", http_summary(err)),
            Self::Stream(err) => write!(f, "response stream failed: {}", err.kind()),
            Self::Proto(err) => write!(f, "{err}"),
            Self::Seat(err) => write!(f, "seat check failed: {err}"),
            Self::NoKey(user) => write!(f, "no enrolled key for user {user}"),
        }
    }
}

fn http_summary(err: &ureq::Error) -> String {
    match err {
        ureq::Error::StatusCode(status) => format!("HTTP status {status}"),
        ureq::Error::Timeout(_) => "timed out".into(),
        ureq::Error::Io(err) => format!("network error: {}", err.kind()),
        _ => "network error".into(),
    }
}

impl std::error::Error for Error {}

impl From<EnvError> for Error {
    fn from(err: EnvError) -> Self {
        Self::Env(err)
    }
}

impl From<SeatError> for Error {
    fn from(err: SeatError) -> Self {
        Self::Seat(err)
    }
}

impl From<ureq::Error> for Error {
    fn from(err: ureq::Error) -> Self {
        Self::Http(err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_errors_omit_the_url() {
        let err = Error::Http(ureq::Error::BadUri("https://ntfy.example/upSECRET".into()));

        assert!(!err.to_string().contains("upSECRET"));
        assert_eq!(
            Error::Http(ureq::Error::StatusCode(403)).to_string(),
            "ntfy request failed: HTTP status 403"
        );
    }
}
