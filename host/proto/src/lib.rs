//! Wire protocol v1: message types, parsing, signature checks and fingerprints.
//! The normative spec is `docs/protocol.md`.

mod b64;
mod crypto;
mod message;

use std::fmt;

pub use crypto::{check_key, fingerprint, verify};
pub use message::{Auth, AuthResp, Cancel, Enroll, EnrollResp, Message, Nonce, Verdict, parse};

/// Domain separator prepended to signed messages.
pub const DOMAIN: &[u8] = b"wristauth-v1\0";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Invalid JSON, a missing or mistyped field, or bad base64url.
    Malformed(String),
    /// `v` is missing or isn't 1.
    UnsupportedVersion,
    /// `type` is missing or isn't a known message type.
    UnknownType,
    /// `auth_resp` has a `sig` that doesn't match its `verdict`.
    SigMismatch,
    /// The public key isn't a valid P-256 SubjectPublicKeyInfo.
    InvalidKey,
    /// The signature isn't valid DER.
    InvalidSignature,
    /// The signature is well formed but doesn't verify.
    VerifyFailed,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(why) => write!(f, "malformed message: {why}"),
            Self::UnsupportedVersion => f.write_str("unsupported protocol version"),
            Self::UnknownType => f.write_str("unknown message type"),
            Self::SigMismatch => f.write_str("sig must be present exactly when verdict is approve"),
            Self::InvalidKey => f.write_str("invalid public key"),
            Self::InvalidSignature => f.write_str("invalid signature encoding"),
            Self::VerifyFailed => f.write_str("signature verification failed"),
        }
    }
}

impl std::error::Error for Error {}
