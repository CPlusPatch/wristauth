use std::process::ExitCode;
use std::thread;

fn main() -> ExitCode {
    wristauth_pam::run(std::env::vars_os(), |limit| {
        thread::spawn(move || {
            thread::sleep(limit);
            // A non-zero exit makes PAM fall back to the password prompt.
            std::process::exit(1);
        });
    })
}
