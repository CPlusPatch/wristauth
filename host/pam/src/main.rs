fn main() {
    // A non-zero exit makes PAM fall back to the password prompt.
    std::process::exit(1);
}
