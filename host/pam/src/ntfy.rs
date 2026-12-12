//! A small ntfy client: publish a raw body, stream a topic's messages.

use std::io::{BufRead, BufReader};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use serde::Deserialize;
use ureq::config::Config;
use ureq::tls::TlsConfig;
use ureq::typestate::WithBody;
use ureq::{BodyReader, RequestBuilder};

pub use ureq::Agent;

use crate::Error;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Caps what an untrusted ntfy server can make us buffer during one wait.
const STREAM_LIMIT: u64 = 1 << 20;
/// Minimum time between stream connections made by `watch`.
const RECONNECT_DELAY: Duration = Duration::from_secs(1);

/// An agent with the ring crypto provider passed explicitly, no redirects and a connect timeout.
pub fn agent() -> Agent {
    // The deprecation only says ring lacks post-quantum key exchange, which ntfy doesn't need.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = TlsConfig::builder()
        .unversioned_rustls_crypto_provider(provider)
        .build();
    let config: Config = Agent::config_builder()
        .tls_config(tls)
        .timeout_connect(Some(CONNECT_TIMEOUT))
        .max_redirects(0)
        .build();

    config.into()
}

fn bearer<B>(req: RequestBuilder<B>, token: Option<&str>) -> RequestBuilder<B> {
    match token {
        Some(token) => req.header("Authorization", format!("Bearer {token}")),
        None => req,
    }
}

/// POSTs `body` to the topic `url`. HTTP error statuses are errors.
pub fn publish(
    agent: &Agent,
    url: &str,
    token: Option<&str>,
    body: &[u8],
    timeout: Duration,
) -> Result<(), Error> {
    let req: RequestBuilder<WithBody> = bearer(agent.post(url), token);

    req.config()
        .timeout_global(Some(timeout))
        .build()
        .send(body)?;

    Ok(())
}

#[derive(Deserialize)]
struct Event {
    event: String,
    message: Option<String>,
}

/// The message bodies of a topic stream, in order.
pub struct Subscription {
    reader: BufReader<BodyReader<'static>>,
    deadline: Instant,
    done: bool,
}

/// Streams the topic `url` from `since` (Unix seconds, inclusive) until `deadline`.
/// The stream ends quietly when a read fails at or after the deadline.
pub fn subscribe(
    agent: &Agent,
    url: &str,
    token: Option<&str>,
    since: u64,
    deadline: Instant,
) -> Result<Subscription, Error> {
    let url = format!("{}/json?since={since}", url.trim_end_matches('/'));
    let req = bearer(agent.get(url), token);
    let remaining = deadline.saturating_duration_since(Instant::now());
    let body = req
        .config()
        .timeout_global(Some(remaining))
        .build()
        .call()?
        .into_body();

    Ok(Subscription {
        reader: BufReader::new(body.into_with_config().limit(STREAM_LIMIT).reader()),
        deadline,
        done: false,
    })
}

impl Iterator for Subscription {
    type Item = Result<String, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        let mut line = Vec::new();

        while !self.done {
            line.clear();

            match self.reader.read_until(b'\n', &mut line) {
                Ok(0) => self.done = true,
                Ok(_) => {
                    if let Some(message) = message_body(&line) {
                        return Some(Ok(message));
                    }
                }
                Err(err) => {
                    self.done = true;

                    if Instant::now() < self.deadline {
                        return Some(Err(Error::Stream(err)));
                    }
                }
            }
        }

        None
    }
}

/// Feeds each message of the topic `url` to `on_message` until it returns `Some`, reconnecting
/// when the server closes the stream early. `None` means the deadline passed first.
pub fn watch<T>(
    agent: &Agent,
    url: &str,
    token: Option<&str>,
    since: u64,
    deadline: Instant,
    mut on_message: impl FnMut(&str) -> Result<Option<T>, Error>,
) -> Result<Option<T>, Error> {
    loop {
        let started = Instant::now();

        for body in subscribe(agent, url, token, since, deadline)? {
            if let Some(found) = on_message(&body?)? {
                return Ok(Some(found));
            }
        }

        let next = (started + RECONNECT_DELAY).min(deadline);

        thread::sleep(next.saturating_duration_since(Instant::now()));

        if Instant::now() >= deadline {
            return Ok(None);
        }
    }
}

/// The `message` of a `message` event. Other events and invalid JSON give `None`.
fn message_body(line: &[u8]) -> Option<String> {
    let event: Event = serde_json::from_slice(line).ok()?;

    if event.event != "message" {
        return None;
    }

    event.message
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_message_events() {
        let line = br#"{"id":"a","time":1,"event":"message","topic":"t","message":"{\"v\":1}"}"#;

        assert_eq!(message_body(line).as_deref(), Some(r#"{"v":1}"#));
    }

    #[test]
    fn skips_other_events_and_invalid_lines() {
        assert_eq!(message_body(br#"{"event":"open","topic":"t"}"#), None);
        assert_eq!(message_body(br#"{"event":"keepalive"}"#), None);
        assert_eq!(message_body(br#"{"event":"message"}"#), None);
        assert_eq!(message_body(b"not json\n"), None);
        assert_eq!(message_body(&[0xff, 0xfe]), None);
    }
}
