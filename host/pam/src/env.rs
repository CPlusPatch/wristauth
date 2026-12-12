use std::ffi::OsString;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PamEnv {
    pub user: String,
    pub service: String,
    pub tty: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvError {
    /// `PAM_TYPE` is missing or isn't `auth`.
    WrongType,
    /// `PAM_RHOST` is set, so the request isn't local.
    Remote,
    Missing(&'static str),
    NotUtf8(&'static str),
    /// `PAM_USER` can't be used as a file name.
    UnsafeUser,
}

impl fmt::Display for EnvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongType => f.write_str("PAM_TYPE is not auth"),
            Self::Remote => f.write_str("PAM_RHOST is set"),
            Self::Missing(name) => write!(f, "{name} is missing or empty"),
            Self::NotUtf8(name) => write!(f, "{name} is not UTF-8"),
            Self::UnsafeUser => f.write_str("PAM_USER is not a safe file name"),
        }
    }
}

impl std::error::Error for EnvError {}

const MAX_USER_BYTES: usize = 32;

/// Whether `user` is usable as a key file name.
pub fn safe_user(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= MAX_USER_BYTES
        && !user.starts_with(['-', '.'])
        && user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

impl PamEnv {
    /// Reads only the `PAM_*` variables `pam_exec` sets and ignores the rest.
    pub fn from_vars(
        vars: impl IntoIterator<Item = (OsString, OsString)>,
    ) -> Result<Self, EnvError> {
        let (mut user, mut service, mut tty, mut rhost, mut kind) = (None, None, None, None, None);

        for (key, value) in vars {
            let (name, slot) = match key.to_str() {
                Some("PAM_USER") => ("PAM_USER", &mut user),
                Some("PAM_SERVICE") => ("PAM_SERVICE", &mut service),
                Some("PAM_TTY") => ("PAM_TTY", &mut tty),
                Some("PAM_RHOST") => ("PAM_RHOST", &mut rhost),
                Some("PAM_TYPE") => ("PAM_TYPE", &mut kind),
                _ => continue,
            };

            *slot = Some(value.into_string().map_err(|_| EnvError::NotUtf8(name))?);
        }

        if kind.as_deref() != Some("auth") {
            return Err(EnvError::WrongType);
        }

        if rhost.is_some_and(|host| !host.is_empty()) {
            return Err(EnvError::Remote);
        }

        let user = user
            .filter(|v| !v.is_empty())
            .ok_or(EnvError::Missing("PAM_USER"))?;
        let service = service
            .filter(|v| !v.is_empty())
            .ok_or(EnvError::Missing("PAM_SERVICE"))?;

        if !safe_user(&user) {
            return Err(EnvError::UnsafeUser);
        }

        Ok(Self {
            user,
            service,
            tty: tty.filter(|v| !v.is_empty()),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::ffi::OsStringExt;

    use super::*;

    type Pairs = Vec<(&'static str, &'static str)>;

    fn vars(pairs: &Pairs) -> Vec<(OsString, OsString)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).into(), (*v).into()))
            .collect()
    }

    fn base() -> Pairs {
        vec![
            ("PAM_TYPE", "auth"),
            ("PAM_USER", "jesse"),
            ("PAM_SERVICE", "sudo"),
            ("PAM_TTY", "/dev/pts/3"),
            ("PAM_RHOST", ""),
        ]
    }

    fn without(name: &str) -> Pairs {
        base().into_iter().filter(|(k, _)| *k != name).collect()
    }

    fn with(name: &'static str, value: &'static str) -> Pairs {
        let mut pairs = without(name);
        pairs.push((name, value));

        pairs
    }

    #[test]
    fn reads_the_pam_variables() {
        let env = PamEnv::from_vars(vars(&base())).unwrap();

        assert_eq!(env.user, "jesse");
        assert_eq!(env.service, "sudo");
        assert_eq!(env.tty.as_deref(), Some("/dev/pts/3"));
    }

    #[test]
    fn ignores_unrelated_variables() {
        let mut pairs = base();
        pairs.push(("HOME", "/root"));
        pairs.push(("PAM_AUTHTOK", "secret"));
        let mut all = vars(&pairs);
        all.push((OsString::from_vec(vec![0xff]), "x".into()));

        assert!(PamEnv::from_vars(all).is_ok());
    }

    #[test]
    fn empty_or_missing_tty_is_none() {
        let empty = PamEnv::from_vars(vars(&with("PAM_TTY", ""))).unwrap();
        let missing = PamEnv::from_vars(vars(&without("PAM_TTY"))).unwrap();

        assert_eq!(empty.tty, None);
        assert_eq!(missing.tty, None);
    }

    #[test]
    fn missing_rhost_is_local() {
        assert!(PamEnv::from_vars(vars(&without("PAM_RHOST"))).is_ok());
    }

    #[test]
    fn rejects_wrong_or_missing_type() {
        let wrong = with("PAM_TYPE", "account");

        assert_eq!(PamEnv::from_vars(vars(&wrong)), Err(EnvError::WrongType));
        assert_eq!(
            PamEnv::from_vars(vars(&without("PAM_TYPE"))),
            Err(EnvError::WrongType)
        );
    }

    #[test]
    fn rejects_remote_hosts() {
        let remote = with("PAM_RHOST", "10.0.0.1");

        assert_eq!(PamEnv::from_vars(vars(&remote)), Err(EnvError::Remote));
    }

    #[test]
    fn rejects_missing_or_empty_user_and_service() {
        for name in ["PAM_USER", "PAM_SERVICE"] {
            let expected = Err(EnvError::Missing(name));

            assert_eq!(PamEnv::from_vars(vars(&without(name))), expected);
            assert_eq!(PamEnv::from_vars(vars(&with(name, ""))), expected);
        }
    }

    #[test]
    fn rejects_non_utf8_values() {
        let mut all = vars(&without("PAM_USER"));
        all.push(("PAM_USER".into(), OsString::from_vec(vec![b'a', 0xff])));

        assert_eq!(PamEnv::from_vars(all), Err(EnvError::NotUtf8("PAM_USER")));
    }

    #[test]
    fn accepts_safe_users() {
        for user in ["jesse", "a", "j.doe", "j_doe-2", "x".repeat(32).as_str()] {
            assert!(safe_user(user), "{user}");
        }
    }

    #[test]
    fn rejects_unsafe_users() {
        let long = "x".repeat(33);
        let bad = [
            "", ".", "..", "-rf", ".hid", "a/b", "../etc", "a\0b", "a b", "jé", "a$",
        ];

        for user in bad.into_iter().chain([long.as_str()]) {
            assert!(!safe_user(user), "{user:?}");
        }
    }

    #[test]
    fn unsafe_user_is_rejected_from_env() {
        let env = with("PAM_USER", "../etc");

        assert_eq!(PamEnv::from_vars(vars(&env)), Err(EnvError::UnsafeUser));
    }
}
