//! The command line of the parent process, shown on the watch for sudo requests.

use std::fs;

use crate::log;

const MAX_BYTES: usize = 512;

/// Turns the NUL-separated `/proc/<pid>/cmdline` bytes into one line of at most 512 bytes.
pub fn format(raw: &[u8]) -> String {
    let end = raw
        .iter()
        .rposition(|b| !matches!(b, 0 | b' '))
        .map_or(0, |last| last + 1);
    let spaced: Vec<u8> = raw[..end]
        .iter()
        .map(|&b| if b == 0 { b' ' } else { b })
        .collect();
    let mut line = String::from_utf8_lossy(&spaced).into_owned();

    if line.len() > MAX_BYTES {
        let cut = (0..=MAX_BYTES)
            .rev()
            .find(|&i| line.is_char_boundary(i))
            .unwrap_or(0);

        line.truncate(cut);
        line.truncate(line.trim_end().len());
    }

    line
}

/// The parent's command line, or `None` with a warning when it can't be read.
pub fn of_parent() -> Option<String> {
    let ppid = std::os::unix::process::parent_id();

    match fs::read(format!("/proc/{ppid}/cmdline")) {
        Ok(raw) => Some(format(&raw)),
        Err(err) => {
            log::warn(format_args!(
                "cannot read the command of process {ppid}: {err}"
            ));

            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nul_separators_become_spaces() {
        assert_eq!(format(b"sudo\0apt\0update\0"), "sudo apt update");
    }

    #[test]
    fn trailing_nuls_and_spaces_are_trimmed() {
        assert_eq!(format(b"sudo\0ls \0\0 "), "sudo ls");
    }

    #[test]
    fn empty_input_is_empty() {
        assert_eq!(format(b""), "");
        assert_eq!(format(b"\0\0"), "");
    }

    #[test]
    fn long_commands_are_cut_at_512_bytes() {
        let raw = vec![b'a'; 600];

        assert_eq!(format(&raw).len(), 512);
    }

    #[test]
    fn truncation_keeps_whole_characters() {
        // 511 ASCII bytes then a 3-byte character that would end at byte 514.
        let mut raw = vec![b'a'; 511];
        raw.extend("€".as_bytes());

        let line = format(&raw);

        assert_eq!(line, "a".repeat(511));
    }

    #[test]
    fn truncation_trims_a_trailing_space() {
        let mut raw = vec![b'a'; 511];
        raw.extend(b"\0bbb");

        assert_eq!(format(&raw), "a".repeat(511));
    }

    #[test]
    fn invalid_utf8_is_replaced() {
        assert_eq!(format(b"echo\0\xff"), "echo \u{fffd}");
    }
}
