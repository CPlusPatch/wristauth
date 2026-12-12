//! Helpers shared by the subcommands.

use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{BufRead, ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use wristauth_pam::safe_user;

use crate::Result;

/// Fails unless the effective UID is 0.
pub fn require_root() -> Result<()> {
    let status = fs::read_to_string("/proc/self/status")
        .map_err(|err| format!("cannot read /proc/self/status: {err}"))?;

    match effective_uid(&status) {
        Some(0) => Ok(()),
        Some(_) => Err("must run as root (try sudo)".into()),
        None => Err("cannot determine the effective user".into()),
    }
}

/// The second field of the `Uid:` line (real, effective, saved, filesystem).
fn effective_uid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

/// The user an `enroll` or `test` is for: `--user`, else `SUDO_USER`, else `login`.
/// An inferred "root" is refused, since it is almost never what was meant.
pub fn resolve_user(
    flag: Option<&str>,
    sudo_user: Option<&str>,
    login: Option<&str>,
) -> Result<String> {
    let user = match flag.or(sudo_user.or(login).filter(|user| *user != "root")) {
        Some(user) => user,
        None => return Err("cannot tell which user this is for, pass --user".into()),
    };

    if !safe_user(user) {
        return Err(format!("{user:?} is not a valid user name").into());
    }

    Ok(user.into())
}

/// Asks a yes/no question. Only "y" or "yes" in any case is yes, and end of input is no.
pub fn confirm(input: &mut impl BufRead, output: &mut impl Write, question: &str) -> Result<bool> {
    write!(output, "{question} [y/N] ")?;
    output.flush()?;

    let mut answer = String::new();

    input.read_line(&mut answer)?;

    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

/// Seconds since the Unix epoch.
pub fn unix_now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

/// Creates `dir` and any missing parents, and sets `dir` itself to exactly `mode`.
pub fn create_dir(dir: &Path, mode: u32) -> Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(mode)
        .create(dir)
        .and_then(|()| fs::set_permissions(dir, Permissions::from_mode(mode)))
        .map_err(|err| format!("cannot create {}: {err}", dir.display()))?;

    Ok(())
}

/// Writes `bytes` to a temp file next to `path` and renames it over `path`.
pub fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    write_via_temp(path, bytes, mode, |temp, to| fs::rename(temp, to))
        .map_err(|err| format!("cannot write {}: {err}", path.display()).into())
}

/// Like `write_atomic`, but fails if `path` already exists.
pub fn write_new(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    write_via_temp(path, bytes, mode, |temp, to| fs::hard_link(temp, to)).map_err(|err| {
        if err.kind() == ErrorKind::AlreadyExists {
            format!("{} already exists", path.display())
        } else {
            format!("cannot write {}: {err}", path.display())
        }
        .into()
    })
}

/// Writes a temp file, hands it to `publish(temp, path)`, then removes the temp name.
fn write_via_temp(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    publish: impl FnOnce(&Path, &Path) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let name = path
        .file_name()
        .ok_or_else(|| std::io::Error::other("path has no file name"))?;
    let temp = path.with_file_name(format!(
        ".{}.{}.tmp",
        name.to_string_lossy(),
        std::process::id()
    ));
    let result = write_temp(&temp, bytes, mode).and_then(|()| publish(&temp, path));

    // After a rename the temp is gone. After a link or a failure it must go. A failed
    // removal here must not hide the write error.
    let _ = fs::remove_file(&temp);

    result
}

fn write_temp(temp: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    let mut file: File = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(temp)?;

    // The umask applied at open can only have removed bits.
    file.set_permissions(Permissions::from_mode(mode))?;
    file.write_all(bytes)?;

    file.sync_all()
}

#[cfg(test)]
pub(crate) fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("wristauth-cli-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    dir
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_effective_uid() {
        let status = "Name:\tcat\nUid:\t1000\t0\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n";

        assert_eq!(effective_uid(status), Some(0));
        assert_eq!(effective_uid("Uid:\t0\t1000\t0\t0\n"), Some(1000));
        assert_eq!(effective_uid("Name:\tcat\n"), None);
        assert_eq!(effective_uid("Uid:\t0\n"), None);
    }

    #[test]
    fn resolves_the_user_in_order() {
        let pick = |flag, sudo, login| resolve_user(flag, sudo, login).map_err(|e| e.to_string());

        assert_eq!(pick(Some("amy"), Some("bob"), None), Ok("amy".into()));
        assert_eq!(pick(None, Some("bob"), Some("cy")), Ok("bob".into()));
        assert_eq!(pick(None, None, Some("cy")), Ok("cy".into()));
        assert_eq!(pick(Some("root"), None, None), Ok("root".into()));
    }

    #[test]
    fn refuses_an_unknown_inferred_root_or_unsafe_user() {
        assert!(resolve_user(None, None, None).is_err());
        assert!(resolve_user(None, Some("root"), None).is_err());
        assert!(resolve_user(None, Some("root"), Some("root")).is_err());
        assert!(resolve_user(Some("../x"), None, None).is_err());
        assert!(resolve_user(None, Some("a b"), None).is_err());
    }

    #[test]
    fn only_yes_answers_confirm() {
        let ask = |input: &str| confirm(&mut input.as_bytes(), &mut Vec::new(), "Go?").unwrap();

        assert!(ask("y\n"));
        assert!(ask("YES\n"));
        assert!(ask(" Yes \n"));
        assert!(!ask("\n"));
        assert!(!ask("n\n"));
        assert!(!ask("yep\n"));
        assert!(!ask(""));
    }

    #[test]
    fn confirm_prints_the_question() {
        let mut out = Vec::new();

        confirm(&mut "".as_bytes(), &mut out, "Go?").unwrap();

        assert_eq!(out, b"Go? [y/N] ");
    }

    #[test]
    fn writes_with_the_mode_and_replaces_the_file() {
        let dir = temp_dir("write");
        let path = dir.join("out");
        fs::write(&path, "old").unwrap();

        write_atomic(&path, b"new", 0o600).unwrap();

        assert_eq!(fs::read(&path).unwrap(), b"new");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    }

    #[test]
    fn write_new_creates_but_never_overwrites() {
        let dir = temp_dir("new");
        let path = dir.join("out");

        write_new(&path, b"first", 0o600).unwrap();
        let err = write_new(&path, b"second", 0o600).unwrap_err();

        assert!(err.to_string().contains("already exists"));
        assert_eq!(fs::read(&path).unwrap(), b"first");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    }

    #[test]
    fn failed_write_leaves_no_temp_file() {
        let dir = temp_dir("fail");
        let path = dir.join("out");
        fs::create_dir(&path).unwrap();

        assert!(write_atomic(&path, b"new", 0o600).is_err());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    }

    #[test]
    fn creates_nested_dirs_with_the_mode() {
        let dir = temp_dir("dirs").join("a/b");

        create_dir(&dir, 0o751).unwrap();

        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o751
        );
    }
}
