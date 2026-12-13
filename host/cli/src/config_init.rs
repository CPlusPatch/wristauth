//! `wristauth config init`: writes a template config.

use std::fs;
use std::path::Path;

use crate::Result;
use crate::util::{create_dir, write_new};

/// The URL in the template's `push.endpoint` and `response.url`.
pub const PLACEHOLDER_URL: &str = "https://ntfy.example/...";
/// The token in the template's `response` tokens.
pub const PLACEHOLDER_TOKEN: &str = "tk_...";
const HOSTNAME_PATH: &str = "/proc/sys/kernel/hostname";

/// The kernel hostname, or "host" when it is unreadable or not a plain name.
pub fn host_id() -> String {
    let name = fs::read_to_string(HOSTNAME_PATH).unwrap_or_default();
    let name = name.trim();
    let plain = name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));

    if name.is_empty() || !plain {
        return "host".into();
    }

    name.into()
}

/// Writes the template to `config_path` (0600) and creates `keys_dir`. Never overwrites.
pub fn init(config_path: &Path, keys_dir: &Path, host_id: &str) -> Result<()> {
    if config_path.try_exists()? {
        return Err(format!("{} already exists", config_path.display()).into());
    }

    if let Some(dir) = config_path.parent() {
        create_dir(dir, 0o755)?;
    }

    create_dir(keys_dir, 0o755)?;
    write_new(config_path, template(host_id).as_bytes(), 0o600)
}

fn template(host_id: &str) -> String {
    format!(
        r#"# Name of this host, shown on the watch and bound into every request.
host_id = "{host_id}"
# Seconds to wait for an approval, 1 to 300.
timeout_secs = 30
# Only ask for approval when the session is on a local seat.
require_local_seat = true

[push]
# The phone's UnifiedPush endpoint. Set by `wristauth enroll`.
endpoint = "{PLACEHOLDER_URL}"
# Token for publishing to the endpoint, if it needs one.
# token = "tk_..."

[response]
# Topic the watch answers on.
url = "{PLACEHOLDER_URL}"
# Token this host uses to read the topic.
read_token = "{PLACEHOLDER_TOKEN}"
# Token handed to the watch at enrollment so it can write to the topic.
write_token = "{PLACEHOLDER_TOKEN}"

# SHA-256 of the watch app's signing certificate, in hex. Enrolling checks the watch's key
# attestation against it.
# [attestation]
# app_cert_sha256 = "..."
"#
    )
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use wristauth_pam::Config;

    use super::*;
    use crate::util::temp_dir;

    #[test]
    fn template_parses_as_a_config() {
        let cfg = Config::parse(&template("desktop")).unwrap();

        assert_eq!(cfg.host_id, "desktop");
        assert_eq!(cfg.timeout_secs, 30);
        assert!(cfg.require_local_seat);
        assert!(cfg.attestation.is_none());
    }

    #[test]
    fn writes_a_private_config_and_the_keys_dir() {
        let dir = temp_dir("init");
        let config = dir.join("etc/config.toml");
        let keys = dir.join("etc/keys");

        init(&config, &keys, "desktop").unwrap();

        let mode = fs::metadata(&config).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert!(keys.is_dir());
        assert!(Config::load(&config).is_ok());
    }

    #[test]
    fn refuses_to_overwrite() {
        let dir = temp_dir("exists");
        let config = dir.join("config.toml");
        fs::write(&config, "mine").unwrap();

        let err = init(&config, &dir.join("keys"), "desktop").unwrap_err();

        assert!(err.to_string().contains("already exists"));
        assert_eq!(fs::read_to_string(&config).unwrap(), "mine");
    }

    #[test]
    fn host_id_is_a_plain_name() {
        let name = host_id();

        assert!(!name.is_empty());
        assert!(!name.contains(['"', '\n', '\\']));
    }
}
