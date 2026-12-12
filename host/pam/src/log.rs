//! Logs to syslog (journald reads `/dev/log`), falling back to stderr.

use std::fmt::Display;
use std::io::Write;
use std::os::unix::net::UnixDatagram;

const SOCKET: &str = "/dev/log";
const FACILITY_AUTHPRIV: u8 = 10;
const SEVERITY_WARNING: u8 = 4;
const SEVERITY_INFO: u8 = 6;

/// An RFC 3164 message: `<PRI>tag[pid]: msg`.
fn datagram(severity: u8, pid: u32, msg: impl Display) -> String {
    let pri = FACILITY_AUTHPRIV * 8 + severity;

    format!("<{pri}>wristauth-pam[{pid}]: {msg}")
}

fn send(severity: u8, prefix: &str, msg: impl Display) {
    // Messages carry PAM values such as PAM_TTY, which could otherwise forge extra log lines.
    let msg = msg.to_string().replace(char::is_control, " ");
    let sent = UnixDatagram::unbound().and_then(|socket| {
        socket.send_to(
            datagram(severity, std::process::id(), &msg).as_bytes(),
            SOCKET,
        )
    });

    if sent.is_err() {
        // A closed stderr leaves nowhere to report the failure.
        let _ = writeln!(std::io::stderr(), "wristauth-pam: {prefix}{msg}");
    }
}

pub fn info(msg: impl Display) {
    send(SEVERITY_INFO, "", msg);
}

pub fn warn(msg: impl Display) {
    send(SEVERITY_WARNING, "warning: ", msg);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn info_is_authpriv_info() {
        assert_eq!(
            datagram(SEVERITY_INFO, 42, "request abc sent"),
            "<86>wristauth-pam[42]: request abc sent"
        );
    }

    #[test]
    fn warning_is_authpriv_warning() {
        assert_eq!(
            datagram(SEVERITY_WARNING, 7, "bad"),
            "<84>wristauth-pam[7]: bad"
        );
    }
}
