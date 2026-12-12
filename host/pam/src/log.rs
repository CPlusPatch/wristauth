use std::fmt::Display;
use std::io::Write;

fn line(level: &str, msg: impl Display) {
    // A closed stderr leaves nowhere to report the failure.
    let _ = writeln!(std::io::stderr(), "wristauth-pam: {level}{msg}");
}

pub fn info(msg: impl Display) {
    line("", msg);
}

pub fn warn(msg: impl Display) {
    line("warning: ", msg);
}
