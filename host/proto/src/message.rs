use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

use crate::{Error, b64};

/// A 32-byte challenge, encoded as base64url.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Nonce(pub [u8; 32]);

impl Serialize for Nonce {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        b64::serialize(&self.0, s)
    }
}

impl<'de> Deserialize<'de> for Nonce {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let bytes = b64::deserialize(d)?;
        let nonce = <[u8; 32]>::try_from(bytes.as_slice())
            .map_err(|_| serde::de::Error::custom("nonce must be 32 bytes"))?;

        Ok(Self(nonce))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Approve,
    Deny,
    Password,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Auth {
    pub host_id: String,
    pub nonce: Nonce,
    pub user: String,
    pub service: String,
    pub tty: Option<String>,
    pub cmd: Option<String>,
    pub iat: u64,
    pub exp: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cancel {
    pub host_id: String,
    pub nonce: Nonce,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Enroll {
    pub host_id: String,
    pub user: String,
    pub nonce: Nonce,
    pub resp_url: String,
    pub resp_token: String,
    pub exp: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthResp {
    pub host_id: String,
    pub nonce: Nonce,
    pub verdict: Verdict,
    /// DER signature. Present exactly when `verdict` is `Approve`.
    #[serde(default, with = "b64::option", skip_serializing_if = "Option::is_none")]
    pub sig: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollResp {
    pub host_id: String,
    pub nonce: Nonce,
    #[serde(with = "b64")]
    pub spki: Vec<u8>,
    #[serde(with = "b64::list")]
    pub attestation: Vec<Vec<u8>>,
}

/// Serializes as the body fields plus a `type` key, without `v`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Message {
    Auth(Auth),
    Cancel(Cancel),
    Enroll(Enroll),
    AuthResp(AuthResp),
    EnrollResp(EnrollResp),
}

impl Message {
    /// Compact JSON with keys `v`, `type`, then the fields in protocol order.
    pub fn to_json(&self) -> Vec<u8> {
        #[derive(Serialize)]
        struct Wire<'a> {
            v: u8,
            #[serde(flatten)]
            message: &'a Message,
        }

        serde_json::to_vec(&Wire {
            v: 1,
            message: self,
        })
        .expect("messages always serialize")
    }
}

/// Parses a received message. Unknown fields are ignored.
///
/// Callers keep `raw`: signatures are checked against these exact bytes, never against
/// a re-serialized message. Drop any message that returns an error.
pub fn parse(raw: &[u8]) -> Result<Message, Error> {
    let value: Value = serde_json::from_slice(raw).map_err(malformed)?;

    if !value.is_object() {
        return Err(Error::Malformed("not a JSON object".into()));
    }

    if value.get("v").and_then(Value::as_u64) != Some(1) {
        return Err(Error::UnsupportedVersion);
    }

    let kind = value
        .get("type")
        .and_then(Value::as_str)
        .ok_or(Error::UnknownType)?;
    let message = match kind {
        "auth" => Message::Auth(body(value)?),
        "cancel" => Message::Cancel(body(value)?),
        "enroll" => Message::Enroll(body(value)?),
        "auth_resp" => {
            let resp: AuthResp = body(value)?;
            if resp.sig.is_some() != (resp.verdict == Verdict::Approve) {
                return Err(Error::SigMismatch);
            }

            Message::AuthResp(resp)
        }
        "enroll_resp" => Message::EnrollResp(body(value)?),
        _ => return Err(Error::UnknownType),
    };

    Ok(message)
}

fn body<T: DeserializeOwned>(value: Value) -> Result<T, Error> {
    serde_json::from_value(value).map_err(malformed)
}

fn malformed(err: serde_json::Error) -> Error {
    Error::Malformed(err.to_string())
}
