//! `wristauth enroll`: pairs a user's watch key with this host.

use std::fs;
use std::io::{self, BufRead, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use toml_edit::{DocumentMut, Value};
use wristauth_pam::config::check_url;
use wristauth_pam::ntfy::{self, Agent};
use wristauth_pam::{Config, load_key};
use wristauth_proto::{Enroll, Message, Nonce, check_key, fingerprint, parse};

use crate::Result;
use crate::attest::{self, Expected};
use crate::config_init::{PLACEHOLDER_TOKEN, PLACEHOLDER_URL};
use crate::util::{confirm, create_dir, unix_now, write_atomic};

const WAIT_SECS: u64 = 300;
const PUBLISH_TIMEOUT: Duration = Duration::from_secs(5);
/// How far before now to stream, to tolerate clock skew with the ntfy server.
const SINCE_SLACK_SECS: u64 = 60;

pub struct Args<'a> {
    pub user: &'a str,
    pub endpoint: &'a str,
    pub host_id: Option<&'a str>,
    /// Accept the watch's key without checking its key attestation.
    pub no_attestation: bool,
}

/// Loads the config, with a hint when it doesn't exist yet.
pub fn load_config(path: &Path) -> Result<Config> {
    if !path.try_exists()? {
        return Err(format!(
            "{} does not exist: run `wristauth config init` first, then fill in [response]",
            path.display()
        )
        .into());
    }

    Ok(Config::load(path)?)
}

/// Sends an enroll request and stores the key the watch answers with, once the user confirms
/// the fingerprint. Changes to the endpoint or host id are written back to `config_path`.
pub fn enroll(
    args: &Args,
    cfg: Config,
    config_path: &Path,
    keys_dir: &Path,
    agent: &Agent,
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> Result<()> {
    let response = &cfg.response;

    if response.url == PLACEHOLDER_URL
        || response.read_token == PLACEHOLDER_TOKEN
        || response.write_token == PLACEHOLDER_TOKEN
    {
        return Err(format!("fill in [response] in {} first", config_path.display()).into());
    }

    let app_cert = app_cert_sha256(args, &cfg, config_path, output)?;
    let cfg = update_config(args, cfg, config_path, input, output)?;
    let mut nonce = [0u8; 32];

    getrandom::fill(&mut nonce).map_err(|err| format!("cannot generate nonce: {err}"))?;

    let nonce = Nonce(nonce);
    let now = unix_now()?;
    let request = Message::Enroll(Enroll {
        host_id: cfg.host_id.clone(),
        user: args.user.into(),
        nonce,
        resp_url: cfg.response.url.clone(),
        resp_token: cfg.response.write_token.clone(),
        exp: now + WAIT_SECS,
    })
    .to_json();

    ntfy::publish(
        agent,
        &cfg.push.endpoint,
        cfg.push.token.as_deref(),
        &request,
        PUBLISH_TIMEOUT,
    )
    .map_err(|err| format!("cannot send the enroll request: {err}"))?;

    writeln!(
        output,
        "Waiting for the watch to accept (up to 5 minutes)..."
    )?;

    let mut rejected = false;
    let spki = ntfy::watch(
        agent,
        &cfg.response.url,
        Some(&cfg.response.read_token),
        now.saturating_sub(SINCE_SLACK_SECS),
        Instant::now() + Duration::from_secs(WAIT_SECS),
        // A failed write ends the wait as a value, since the callback can only return ntfy errors.
        |body| {
            Ok(
                match answer(body, &cfg.host_id, nonce, app_cert.as_ref(), output) {
                    Ok(Answer::Key(spki)) => Some(Ok(spki)),
                    Ok(Answer::Rejected) => {
                        rejected = true;
                        None
                    }
                    Ok(Answer::Other) => None,
                    Err(err) => Some(Err(err)),
                },
            )
        },
    )?
    .ok_or_else(|| no_answer(rejected))??;
    let print = fingerprint(&spki);

    if !confirm(input, output, &format!("Does the watch show {print}?"))? {
        return Err("fingerprint not confirmed, nothing was written".into());
    }

    store(keys_dir, args.user, &spki, output)?;
    writeln!(output, "enrolled {} ({print})", args.user)?;

    Ok(())
}

/// The SHA-256 the watch app's signing certificate must have, or `None` with `--no-attestation`.
fn app_cert_sha256(
    args: &Args,
    cfg: &Config,
    config_path: &Path,
    output: &mut impl Write,
) -> Result<Option<[u8; 32]>> {
    if args.no_attestation {
        writeln!(output, "warning: not checking the watch's key attestation")?;

        return Ok(None);
    }

    let hex = cfg.attestation.as_ref().map(|a| a.app_cert_sha256.as_str());

    match hex.and_then(parse_sha256) {
        Some(digest) => Ok(Some(digest)),
        None => Err(format!(
            "set [attestation] app_cert_sha256 (64 hex digits) in {}, or pass --no-attestation",
            config_path.display()
        )
        .into()),
    }
}

fn parse_sha256(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }

    let mut digest = [0; 32];

    for (byte, pair) in digest.iter_mut().zip(hex.as_bytes().chunks(2)) {
        *byte = u8::from_str_radix(str::from_utf8(pair).ok()?, 16).ok()?;
    }

    Some(digest)
}

/// What a message on the response topic means for this enrollment.
#[derive(Debug, PartialEq, Eq)]
enum Answer {
    Key(Vec<u8>),
    /// The answer for this request failed the attestation check and was reported.
    Rejected,
    Other,
}

fn no_answer(rejected: bool) -> &'static str {
    if rejected {
        return "no valid answer from the watch";
    }

    "no answer from the watch. If the watch said it paired, the ntfy server likely refused the \
~5 KB answer: raise message-size-limit (see docs/protocol.md)"
}

/// The key in an `enroll_resp` for this request. An answer that fails the attestation check is
/// reported and skipped, like any other message that is not the answer.
fn answer(
    body: &str,
    host_id: &str,
    nonce: Nonce,
    app_cert_sha256: Option<&[u8; 32]>,
    output: &mut impl Write,
) -> io::Result<Answer> {
    let Ok(Message::EnrollResp(resp)) = parse(body.as_bytes()) else {
        return Ok(Answer::Other);
    };

    if resp.host_id != host_id || resp.nonce != nonce || check_key(&resp.spki).is_err() {
        return Ok(Answer::Other);
    }

    if let Some(app_cert_sha256) = app_cert_sha256 {
        let expected = Expected {
            challenge: &nonce.0,
            app_cert_sha256,
            spki: &resp.spki,
        };

        if let Err(err) = attest::verify(&resp.attestation, &expected) {
            writeln!(output, "ignored an answer: {err}")?;

            return Ok(Answer::Rejected);
        }
    }

    Ok(Answer::Key(resp.spki))
}

fn store(keys_dir: &Path, user: &str, spki: &[u8], output: &mut impl Write) -> Result<()> {
    if let Some(old) = load_key(keys_dir, user)? {
        writeln!(
            output,
            "warning: this replaces the existing key for {user} ({})",
            fingerprint(&old)
        )?;
    }

    create_dir(keys_dir, 0o755)?;

    write_atomic(&keys_dir.join(format!("{user}.spki")), spki, 0o644)
}

/// Applies `--endpoint` and `--host-id` to the config file after asking, and returns the
/// config to use. The file is only touched when something changes.
fn update_config(
    args: &Args,
    cfg: Config,
    config_path: &Path,
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> Result<Config> {
    let mut changes = Vec::new();

    if args.endpoint != cfg.push.endpoint {
        check_url("--endpoint", args.endpoint)?;
    }

    if args.host_id.is_some_and(str::is_empty) {
        return Err("--host-id must not be empty".into());
    }

    if args.endpoint != cfg.push.endpoint {
        // The template's placeholder isn't anyone's setting.
        if cfg.push.endpoint != PLACEHOLDER_URL {
            approve_replace(input, output, "push endpoint")?;
        }

        changes.push((["push", "endpoint"].as_slice(), args.endpoint));
    }

    if let Some(host_id) = args.host_id.filter(|id| *id != cfg.host_id) {
        approve_replace(input, output, "host id")?;

        changes.push((["host_id"].as_slice(), host_id));
    }

    if changes.is_empty() {
        return Ok(cfg);
    }

    let text = fs::read_to_string(config_path)
        .map_err(|err| format!("cannot read {}: {err}", config_path.display()))?;
    let text = set_values(&text, &changes)?;
    let cfg = Config::parse(&text)?;

    write_atomic(config_path, text.as_bytes(), 0o600)?;

    Ok(cfg)
}

fn approve_replace(input: &mut impl BufRead, output: &mut impl Write, what: &str) -> Result<()> {
    let question = format!("Replace {what}? This affects every user on this host.");

    if !confirm(input, output, &question)? {
        return Err(format!("{what} not replaced, nothing was written").into());
    }

    Ok(())
}

/// Sets string values in a TOML document, keeping comments and every other key as they are.
fn set_values(text: &str, changes: &[(&[&str], &str)]) -> Result<String> {
    let mut doc: DocumentMut = text.parse().map_err(|_| "the config is not valid TOML")?;

    for (path, new) in changes {
        let mut item = doc.as_item_mut();

        for key in *path {
            item = item
                .get_mut(key)
                .ok_or_else(|| format!("the config has no {}", path.join(".")))?;
        }

        let value = item
            .as_value_mut()
            .ok_or_else(|| format!("{} is not a value", path.join(".")))?;
        let decor = value.decor().clone();

        *value = Value::from(*new);
        *value.decor_mut() = decor;
    }

    Ok(doc.to_string())
}

#[cfg(test)]
mod tests;
