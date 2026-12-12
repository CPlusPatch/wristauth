use std::fs;
use std::path::Path;

use serde::Deserialize;

use crate::Error;

pub const CONFIG_PATH: &str = "/etc/wristauth/config.toml";
pub const KEYS_DIR: &str = "/etc/wristauth/keys";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub host_id: String,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default = "default_true")]
    pub require_local_seat: bool,
    pub push: Push,
    pub response: Response,
    pub attestation: Option<Attestation>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Push {
    pub endpoint: String,
    pub token: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub url: String,
    pub read_token: String,
    pub write_token: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attestation {
    pub app_cert_sha256: String,
}

fn default_timeout_secs() -> u64 {
    30
}

fn default_true() -> bool {
    true
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, Error> {
        let text = fs::read_to_string(path).map_err(|err| Error::Read(path.into(), err))?;

        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self, Error> {
        let cfg: Self = toml::from_str(text).map_err(|err| parse_error(text, &err))?;

        if cfg.host_id.is_empty() {
            return Err(Error::Config("host_id must not be empty".into()));
        }

        if !(1..=300).contains(&cfg.timeout_secs) {
            return Err(Error::Config("timeout_secs must be 1 to 300".into()));
        }

        for (name, url) in [
            ("push.endpoint", &cfg.push.endpoint),
            ("response.url", &cfg.response.url),
        ] {
            check_url(name, url)?;
        }

        Ok(cfg)
    }
}

/// Fails unless `url` starts with `https://`. `name` is the setting's name in messages.
pub fn check_url(name: &str, url: &str) -> Result<(), Error> {
    // The VM test's ntfy has no certificate the webpki roots would trust.
    if cfg!(feature = "insecure-http") && url.starts_with("http://") {
        return Ok(());
    }

    if !url.starts_with("https://") {
        return Err(Error::Config(format!("{name} must start with https://")));
    }

    Ok(())
}

/// toml's messages can echo the offending value, and values here include tokens.
/// Report the line only.
fn parse_error(text: &str, err: &toml::de::Error) -> Error {
    let why = match err.span() {
        Some(span) => {
            let before = &text.as_bytes()[..span.start.min(text.len())];
            let line = before.iter().filter(|b| **b == b'\n').count() + 1;

            format!("parse error at line {line}")
        }
        None => "parse error".into(),
    };

    Error::Config(why)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FULL: &str = r#"
host_id = "desktop"
timeout_secs = 45
require_local_seat = false

[push]
endpoint = "https://ntfy.example/upXXXX"
token = "tk_push"

[response]
url = "https://ntfy.example/wristauth-desktop-resp"
read_token = "tk_read"
write_token = "tk_write"

[attestation]
app_cert_sha256 = "abcd"
"#;

    const MINIMAL: &str = r#"
host_id = "desktop"

[push]
endpoint = "https://ntfy.example/upXXXX"

[response]
url = "https://ntfy.example/resp"
read_token = "tk_read"
write_token = "tk_write"
"#;

    fn err(text: &str) -> String {
        Config::parse(text)
            .expect_err("config should be rejected")
            .to_string()
    }

    #[test]
    fn parses_full_example() {
        let cfg = Config::parse(FULL).unwrap();

        assert_eq!(cfg.host_id, "desktop");
        assert_eq!(cfg.timeout_secs, 45);
        assert!(!cfg.require_local_seat);
        assert_eq!(cfg.push.token.as_deref(), Some("tk_push"));
        assert_eq!(cfg.response.read_token, "tk_read");
        assert_eq!(cfg.attestation.unwrap().app_cert_sha256, "abcd");
    }

    #[test]
    fn applies_defaults() {
        let cfg = Config::parse(MINIMAL).unwrap();

        assert_eq!(cfg.timeout_secs, 30);
        assert!(cfg.require_local_seat);
        assert!(cfg.push.token.is_none());
        assert!(cfg.attestation.is_none());
    }

    #[test]
    fn rejects_unknown_fields() {
        assert_eq!(
            err(&format!("extra = 1\n{MINIMAL}")),
            "invalid config: parse error at line 1"
        );
        assert!(err(&MINIMAL.replace("[push]", "[push]\nsecret = \"x\"")).contains("line 5"));
    }

    #[test]
    fn parse_errors_do_not_echo_values() {
        let text = MINIMAL.replace(
            "host_id = \"desktop\"",
            "host_id = \"tk_leaky\"\ntimeout_secs = \"tk_leaky\"",
        );

        let message = err(&text);

        assert!(message.contains("parse error at line"), "{message}");
        assert!(!message.contains("tk_leaky"), "{message}");
    }

    #[test]
    #[cfg(not(feature = "insecure-http"))]
    fn rejects_non_https_urls() {
        let http_push = MINIMAL.replace("https://ntfy.example/upXXXX", "http://ntfy.example/up");
        let http_resp = MINIMAL.replace("https://ntfy.example/resp", "http://ntfy.example/resp");

        assert!(err(&http_push).contains("push.endpoint must start with https://"));
        assert!(err(&http_resp).contains("response.url must start with https://"));
    }

    #[test]
    fn rejects_bad_timeout() {
        for bad in ["0", "301"] {
            let text = format!("timeout_secs = {bad}\n{MINIMAL}");

            assert!(err(&text).contains("timeout_secs"));
        }

        let text = format!("timeout_secs = 300\n{MINIMAL}");

        assert_eq!(Config::parse(&text).unwrap().timeout_secs, 300);
    }

    #[test]
    fn rejects_empty_values() {
        assert!(err(&MINIMAL.replace("desktop", "")).contains("host_id"));
        assert!(err(&MINIMAL.replace("https://ntfy.example/upXXXX", "")).contains("push.endpoint"));
        assert!(err(&MINIMAL.replace("https://ntfy.example/resp", "")).contains("response.url"));
    }

    #[test]
    fn rejects_missing_sections() {
        assert!(err("host_id = \"desktop\"").contains("parse error"));
    }
}
