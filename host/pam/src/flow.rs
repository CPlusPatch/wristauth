//! One approval attempt: push an `auth`, wait for a verified `auth_resp`, then cancel.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ureq::Agent;
use wristauth_proto::{Auth, AuthResp, Cancel, Message, Nonce, Verdict, parse, verify};

use crate::signal::Interrupt;
use crate::{Config, Error, PamEnv, log, ntfy};

const PUBLISH_TIMEOUT: Duration = Duration::from_secs(5);
const CANCEL_TIMEOUT: Duration = Duration::from_secs(3);
/// How far before `iat` to stream, to tolerate clock skew with the ntfy server.
const SINCE_SLACK_SECS: u64 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Approved,
    Denied,
    UsePassword,
    Timeout,
}

struct Request<'a> {
    cfg: &'a Config,
    spki: &'a [u8],
    agent: &'a Agent,
    nonce: Nonce,
    tag: String,
    /// The exact bytes pushed to the watch. The signature covers them.
    raw: Vec<u8>,
    iat: u64,
    deadline: Instant,
}

pub fn authenticate(
    cfg: &Config,
    env: &PamEnv,
    spki: &[u8],
    agent: &Agent,
    cmd: Option<String>,
    interrupt: &Interrupt,
) -> Result<Outcome, Error> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(Error::Random)?;

    let nonce = Nonce(bytes);
    let deadline = Instant::now() + Duration::from_secs(cfg.timeout_secs);
    let iat = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Clock)?
        .as_secs();
    let raw = Message::Auth(Auth {
        host_id: cfg.host_id.clone(),
        nonce,
        user: env.user.clone(),
        service: env.service.clone(),
        tty: env.tty.clone(),
        cmd,
        iat,
        exp: iat + cfg.timeout_secs,
    })
    .to_json();
    let req = Request {
        cfg,
        spki,
        agent,
        nonce,
        tag: URL_SAFE_NO_PAD.encode(nonce.0)[..8].to_string(),
        raw,
        iat,
        deadline,
    };

    // Armed before the push, so a signal while it's in flight still cancels.
    interrupt.arm(req.canceller());

    let result = req.run();

    interrupt.fire();

    result
}

impl Request<'_> {
    fn run(&self) -> Result<Outcome, Error> {
        let timeout = PUBLISH_TIMEOUT.min(Duration::from_secs(self.cfg.timeout_secs));
        let push = &self.cfg.push;

        ntfy::publish(
            self.agent,
            &push.endpoint,
            push.token.as_deref(),
            &self.raw,
            timeout,
        )?;
        log::info(format_args!("request {} sent", self.tag));

        let outcome = self.wait()?;

        log::info(format_args!("request {} finished: {outcome:?}", self.tag));

        Ok(outcome)
    }

    /// Streams the response topic until a verdict or the deadline.
    fn wait(&self) -> Result<Outcome, Error> {
        let response = &self.cfg.response;
        let since = self.iat.saturating_sub(SINCE_SLACK_SECS);
        let outcome = ntfy::watch(
            self.agent,
            &response.url,
            Some(&response.read_token),
            since,
            self.deadline,
            |body| self.verdict(body),
        )?;

        Ok(outcome.unwrap_or(Outcome::Timeout))
    }

    /// The outcome a message decides, if it is a response to this request.
    fn verdict(&self, body: &str) -> Result<Option<Outcome>, Error> {
        let Ok(Message::AuthResp(resp)) = parse(body.as_bytes()) else {
            return Ok(None);
        };

        if resp.host_id != self.cfg.host_id || resp.nonce != self.nonce {
            return Ok(None);
        }

        match resp.verdict {
            Verdict::Deny => Ok(Some(Outcome::Denied)),
            Verdict::Password => Ok(Some(Outcome::UsePassword)),
            Verdict::Approve if self.approved(&resp)? => Ok(Some(Outcome::Approved)),
            Verdict::Approve => Ok(None),
        }
    }

    /// Whether the approval's signature verifies. A forged one is logged and ignored.
    fn approved(&self, resp: &AuthResp) -> Result<bool, Error> {
        let Some(sig) = &resp.sig else {
            return Ok(false);
        };

        match verify(self.spki, &self.raw, sig) {
            Ok(()) => Ok(true),
            Err(err @ wristauth_proto::Error::InvalidKey) => Err(Error::Proto(err)),
            Err(err) => {
                log::warn(format_args!("request {}: bad approval: {err}", self.tag));

                Ok(false)
            }
        }
    }

    /// An owned cancel push, so a signal handler thread can send it.
    fn canceller(&self) -> impl FnOnce() + Send + 'static {
        let body = Message::Cancel(Cancel {
            host_id: self.cfg.host_id.clone(),
            nonce: self.nonce,
        })
        .to_json();
        let agent = self.agent.clone();
        let endpoint = self.cfg.push.endpoint.clone();
        let token = self.cfg.push.token.clone();
        let tag = self.tag.clone();

        move || {
            let sent = ntfy::publish(&agent, &endpoint, token.as_deref(), &body, CANCEL_TIMEOUT);

            if let Err(err) = sent {
                log::warn(format_args!("request {tag}: cancel failed: {err}"));
            }
        }
    }
}
