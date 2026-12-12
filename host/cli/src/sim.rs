//! `wristauth sim-watch`: a fake watch for development and tests. It answers requests
//! with a fixed verdict and never checks who is asking.

use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use clap::ValueEnum;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::{DecodePrivateKey, EncodePublicKey};
use wristauth_pam::ntfy::{self, Agent};
use wristauth_proto::{AuthResp, DOMAIN, EnrollResp, Message, Nonce, Verdict, parse};

use crate::Result;
use crate::util::unix_now;

const PUBLISH_TIMEOUT: Duration = Duration::from_secs(5);
const RETRY_DELAY: Duration = Duration::from_secs(1);
/// How far before startup to stream, so a request sent just before isn't missed.
const SINCE_SLACK_SECS: u64 = 5;
/// How long past `exp` an auth is still answered, to tolerate clock skew.
const EXPIRY_SLACK_SECS: u64 = 60;
/// How long one connection lasts, which bounds how late `stop` is noticed.
const CONNECTION: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Behavior {
    Approve,
    Deny,
    Password,
    /// Send no reply.
    Ignore,
}

/// Where replies go. An `enroll` message replaces it with the URL and token it carries.
pub struct Target {
    pub url: String,
    pub token: Option<String>,
}

/// What to do with one message.
#[derive(Debug, PartialEq, Eq)]
pub struct Handled {
    /// A one-line summary for the operator.
    pub line: String,
    pub reply: Option<Vec<u8>>,
}

pub struct Sim {
    key: SigningKey,
    behavior: Behavior,
    pub target: Target,
    seen: HashSet<[u8; 32]>,
}

impl Sim {
    pub fn new(key: SigningKey, behavior: Behavior, target: Target) -> Self {
        Self {
            key,
            behavior,
            target,
            seen: HashSet::new(),
        }
    }

    /// The reply to a raw push message at `now` (Unix seconds). `None` skips it silently.
    pub fn handle(&mut self, raw: &[u8], now: u64) -> Option<Handled> {
        match parse(raw).ok()? {
            Message::Enroll(enroll) if self.seen.insert(enroll.nonce.0) => {
                self.target = Target {
                    url: enroll.resp_url,
                    token: Some(enroll.resp_token),
                };

                Some(Handled {
                    line: format!(
                        "enroll {} for {}",
                        short(enroll.nonce),
                        printable(&enroll.user)
                    ),
                    reply: Some(
                        Message::EnrollResp(EnrollResp {
                            host_id: enroll.host_id,
                            nonce: enroll.nonce,
                            spki: self.spki(),
                            attestation: vec![],
                        })
                        .to_json(),
                    ),
                })
            }
            Message::Auth(auth)
                if auth.exp.saturating_add(EXPIRY_SLACK_SECS) >= now
                    && self.seen.insert(auth.nonce.0) =>
            {
                let verdict = match self.behavior {
                    Behavior::Approve => Some(Verdict::Approve),
                    Behavior::Deny => Some(Verdict::Deny),
                    Behavior::Password => Some(Verdict::Password),
                    Behavior::Ignore => None,
                };
                let reply = verdict.map(|verdict| {
                    let sig = (verdict == Verdict::Approve).then(|| self.sign(raw));

                    Message::AuthResp(AuthResp {
                        host_id: auth.host_id,
                        nonce: auth.nonce,
                        verdict,
                        sig,
                    })
                    .to_json()
                });

                Some(Handled {
                    line: format!(
                        "auth {} {} {}: {:?}",
                        short(auth.nonce),
                        printable(&auth.user),
                        printable(auth.cmd.as_deref().unwrap_or("-")),
                        self.behavior
                    ),
                    reply,
                })
            }
            Message::Cancel(cancel) => Some(Handled {
                line: format!("cancel {}", short(cancel.nonce)),
                reply: None,
            }),
            _ => None,
        }
    }

    pub fn spki(&self) -> Vec<u8> {
        self.key
            .verifying_key()
            .to_public_key_der()
            .expect("a P-256 key always encodes")
            .into_vec()
    }

    /// A DER signature over `DOMAIN || raw`.
    fn sign(&self, raw: &[u8]) -> Vec<u8> {
        let sig: Signature = self.key.sign(&[DOMAIN, raw].concat());

        sig.to_der().as_bytes().to_vec()
    }
}

/// `text` with control characters replaced, so a message can't write escape sequences to the terminal.
fn printable(text: &str) -> String {
    text.replace(char::is_control, " ")
}

/// The first four bytes of a nonce as hex.
fn short(nonce: Nonce) -> String {
    nonce.0[..4].iter().map(|b| format!("{b:02x}")).collect()
}

pub fn load_key(path: &Path) -> Result<SigningKey> {
    let der = fs::read(path).map_err(|err| format!("cannot read {}: {err}", path.display()))?;

    SigningKey::from_pkcs8_der(&der)
        .map_err(|_| format!("{} is not a PKCS#8 P-256 key", path.display()).into())
}

/// A token from a file, without its trailing newline.
pub fn read_token(path: &Path) -> Result<String> {
    let text =
        fs::read_to_string(path).map_err(|err| format!("cannot read {}: {err}", path.display()))?;

    Ok(text.trim_end_matches(['\n', '\r']).into())
}

/// Answers messages on the push topic until `stop` is set, which is checked between
/// connections and on each message. Network errors are printed and retried.
pub fn run(
    agent: &Agent,
    sim: &mut Sim,
    push_url: &str,
    push_token: Option<&str>,
    stop: &AtomicBool,
) -> Result<()> {
    let since = unix_now()?.saturating_sub(SINCE_SLACK_SECS);

    // Each reconnect replays from `since`; the nonce dedupe in `Sim` drops the repeats.
    while !stop.load(Ordering::Relaxed) {
        let result = ntfy::watch(
            agent,
            push_url,
            push_token,
            since,
            Instant::now() + CONNECTION,
            |body| {
                let now = unix_now().map_err(|_| wristauth_pam::Error::Clock)?;

                if let Some(handled) = sim.handle(body.as_bytes(), now) {
                    println!("{}", handled.line);

                    if let Some(reply) = handled.reply {
                        post(agent, &sim.target, &reply);
                    }
                }

                Ok(stop.load(Ordering::Relaxed).then_some(()))
            },
        );

        if let Err(err) = result {
            eprintln!("wristauth: {err}");
        }

        thread::sleep(RETRY_DELAY);
    }

    Ok(())
}

fn post(agent: &Agent, target: &Target, reply: &[u8]) {
    let sent = ntfy::publish(
        agent,
        &target.url,
        target.token.as_deref(),
        reply,
        PUBLISH_TIMEOUT,
    );

    if let Err(err) = sent {
        eprintln!("wristauth: cannot send the reply: {err}");
    }
}

#[cfg(test)]
mod tests;
