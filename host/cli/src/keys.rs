//! `wristauth keys list` and `keys remove`.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use wristauth_proto::{check_key, fingerprint};

use crate::Result;

const EXTENSION: &str = "spki";

/// One line per enrolled user, sorted: `<user>  <fingerprint>`. A key that can't be read or
/// isn't a valid P-256 key gets an error note in place of the fingerprint.
pub fn list(keys_dir: &Path) -> Result<Vec<String>> {
    let entries = match fs::read_dir(keys_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(format!("cannot read {}: {err}", keys_dir.display()).into()),
    };
    let mut users = Vec::new();
    let mut bad_names = Vec::new();

    for entry in entries {
        let path = entry
            .map_err(|err| format!("cannot read {}: {err}", keys_dir.display()))?
            .path();

        if path.extension().is_some_and(|ext| ext == EXTENSION)
            && let Some(stem) = path.file_stem()
        {
            match stem.to_str() {
                Some(user) => users.push(user.to_owned()),
                None => bad_names.push(format!(
                    "{}  error: non-UTF-8 file name",
                    stem.to_string_lossy()
                )),
            }
        }
    }

    users.sort();

    let mut lines: Vec<String> = users
        .into_iter()
        .map(|user| {
            let note = match describe(&key_path(keys_dir, &user)) {
                Ok(fingerprint) => fingerprint,
                Err(why) => format!("error: {why}"),
            };

            format!("{user}  {note}")
        })
        .collect();

    bad_names.sort();
    lines.extend(bad_names);

    Ok(lines)
}

/// Deletes the key for `user` and returns its fingerprint.
pub fn remove(keys_dir: &Path, user: &str) -> Result<String> {
    if !wristauth_pam::safe_user(user) {
        return Err(format!("{user:?} is not a valid user name").into());
    }

    let path = key_path(keys_dir, user);
    let spki = match fs::read(&path) {
        Ok(spki) => spki,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(format!("no enrolled key for {user}").into());
        }
        Err(err) => return Err(format!("cannot read {}: {err}", path.display()).into()),
    };

    fs::remove_file(&path).map_err(|err| format!("cannot remove {}: {err}", path.display()))?;

    Ok(fingerprint(&spki))
}

fn key_path(keys_dir: &Path, user: &str) -> PathBuf {
    keys_dir.join(format!("{user}.{EXTENSION}"))
}

fn describe(path: &Path) -> std::result::Result<String, String> {
    let spki = fs::read(path).map_err(|err| format!("cannot read: {}", err.kind()))?;

    check_key(&spki).map_err(|err| err.to_string())?;

    Ok(fingerprint(&spki))
}

#[cfg(test)]
mod tests {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    use super::*;
    use crate::util::temp_dir;

    const SPKI: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEuy6XtZyzCzkHj7Gbp2jD1gfInPxS5msbYN5VfyzymeA4TZ2A0WbA2cjGEIEIWzR9J5KrDpvFtKm9aNpiURtdJA";

    fn valid_key() -> Vec<u8> {
        URL_SAFE_NO_PAD.decode(SPKI).unwrap()
    }

    #[test]
    fn lists_sorted_users_and_flags_bad_keys() {
        let dir = temp_dir("list");
        fs::write(dir.join("zed.spki"), valid_key()).unwrap();
        fs::write(dir.join("amy.spki"), b"garbage").unwrap();
        fs::write(dir.join("notes.txt"), "ignored").unwrap();
        fs::create_dir(dir.join("dir.spki")).unwrap();

        let lines = list(&dir).unwrap();

        assert_eq!(lines.len(), 3);
        assert!(lines[0].starts_with("amy  error: "), "{}", lines[0]);
        assert!(
            lines[1].starts_with("dir  error: cannot read"),
            "{}",
            lines[1]
        );
        assert_eq!(lines[2], format!("zed  {}", fingerprint(&valid_key())));
    }

    #[test]
    fn non_utf8_names_are_reported() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let dir = temp_dir("non-utf8");
        fs::write(dir.join(OsStr::from_bytes(b"bad\xff.spki")), valid_key()).unwrap();

        let lines = list(&dir).unwrap();

        assert_eq!(lines, ["bad\u{fffd}  error: non-UTF-8 file name"]);
    }

    #[test]
    fn empty_and_missing_dirs_list_nothing() {
        let dir = temp_dir("empty");

        assert!(list(&dir).unwrap().is_empty());
        assert!(list(&dir.join("missing")).unwrap().is_empty());
    }

    #[test]
    fn remove_deletes_the_key_and_reports_its_fingerprint() {
        let dir = temp_dir("remove");
        fs::write(dir.join("jesse.spki"), valid_key()).unwrap();

        let print = remove(&dir, "jesse").unwrap();

        assert_eq!(print, fingerprint(&valid_key()));
        assert!(!dir.join("jesse.spki").exists());
    }

    #[test]
    fn remove_rejects_a_missing_key_and_unsafe_names() {
        let dir = temp_dir("remove-bad");
        fs::write(dir.join("x.spki"), valid_key()).unwrap();

        let missing = remove(&dir, "jesse").unwrap_err();
        let unsafe_name = remove(&dir, "../x").unwrap_err();

        assert!(missing.to_string().contains("no enrolled key for jesse"));
        assert!(unsafe_name.to_string().contains("not a valid user name"));
        assert!(dir.join("x.spki").exists());
    }
}
