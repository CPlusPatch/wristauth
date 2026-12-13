use std::os::unix::fs::PermissionsExt;

use super::*;
use crate::util::temp_dir;

const CONFIG: &str = r#"# The host.
host_id = "desk" # inline
timeout_secs = 30

[push]
# The endpoint.
endpoint = "https://ntfy.example/..."
token = "tk_push"

[response]
url = "https://ntfy.example/resp"
read_token = "tk_read"
write_token = "tk_write"
"#;

fn setup(name: &str, text: &str) -> (std::path::PathBuf, Config) {
    let path = temp_dir(name).join("config.toml");

    fs::write(&path, text).unwrap();

    (path, Config::parse(text).unwrap())
}

fn args<'a>(endpoint: &'a str, host_id: Option<&'a str>) -> Args<'a> {
    Args {
        user: "jesse",
        endpoint,
        host_id,
        no_attestation: true,
    }
}

fn update(path: &Path, cfg: Config, args: &Args, answers: &str) -> (Result<Config>, String) {
    let mut out = Vec::new();
    let result = update_config(args, cfg, path, &mut answers.as_bytes(), &mut out);

    (result, String::from_utf8(out).unwrap())
}

fn nonce() -> Nonce {
    Nonce([4; 32])
}

fn resp(host_id: &str, nonce: Nonce, spki: Vec<u8>) -> String {
    let resp = wristauth_proto::EnrollResp {
        host_id: host_id.into(),
        nonce,
        spki,
        attestation: vec![],
    };

    String::from_utf8(Message::EnrollResp(resp).to_json()).unwrap()
}

fn valid_key() -> Vec<u8> {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    URL_SAFE_NO_PAD
        .decode("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEuy6XtZyzCzkHj7Gbp2jD1gfInPxS5msbYN5VfyzymeA4TZ2A0WbA2cjGEIEIWzR9J5KrDpvFtKm9aNpiURtdJA")
        .unwrap()
}

#[test]
fn set_values_changes_only_the_targeted_keys() {
    let changes = [
        (["push", "endpoint"].as_slice(), "https://new.example/up"),
        (["host_id"].as_slice(), "laptop"),
    ];

    let text = set_values(CONFIG, &changes).unwrap();

    let expected = CONFIG
        .replace("https://ntfy.example/...", "https://new.example/up")
        .replace("\"desk\"", "\"laptop\"");

    assert_eq!(text, expected);
}

#[test]
fn set_values_handles_dotted_keys_and_inline_tables() {
    let changes = [(["push", "endpoint"].as_slice(), "y")];

    let dotted = set_values("push.endpoint = \"x\" # note\n", &changes).unwrap();
    let inline = set_values("push = { endpoint = \"x\" } # note\n", &changes).unwrap();

    assert_eq!(dotted, "push.endpoint = \"y\" # note\n");
    assert_eq!(inline, "push = { endpoint = \"y\" } # note\n");
}

#[test]
fn set_values_rejects_a_missing_key_and_bad_toml() {
    assert!(set_values(CONFIG, &[(["push", "nope"].as_slice(), "x")]).is_err());
    assert!(set_values("= nonsense", &[]).is_err());
}

#[test]
fn placeholder_endpoint_is_replaced_without_asking() {
    let (path, cfg) = setup("placeholder", CONFIG);

    let (result, out) = update(&path, cfg, &args("https://new.example/up", None), "");

    assert_eq!(result.unwrap().push.endpoint, "https://new.example/up");
    assert_eq!(out, "");
    assert!(
        fs::read_to_string(&path)
            .unwrap()
            .contains("# The endpoint.\nendpoint = \"https://new.example/up\"")
    );
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn unchanged_values_leave_the_file_alone() {
    let (path, cfg) = setup("same", CONFIG);

    let (result, out) = update(
        &path,
        cfg,
        &args("https://ntfy.example/...", Some("desk")),
        "",
    );

    assert!(result.is_ok());
    assert_eq!(out, "");
    assert_eq!(fs::read_to_string(&path).unwrap(), CONFIG);
}

#[test]
fn replacing_a_set_endpoint_or_host_id_asks() {
    let text = CONFIG.replace("https://ntfy.example/...", "https://old.example/up");
    let (path, cfg) = setup("replace", &text);

    let (result, out) = update(
        &path,
        cfg,
        &args("https://new.example/up", Some("laptop")),
        "y\nyes\n",
    );

    let cfg = result.unwrap();

    assert_eq!(cfg.push.endpoint, "https://new.example/up");
    assert_eq!(cfg.host_id, "laptop");
    assert!(out.contains("Replace push endpoint? This affects every user on this host. [y/N]"));
    assert!(out.contains("Replace host id?"));
}

#[test]
fn declining_a_replacement_writes_nothing() {
    let text = CONFIG.replace("https://ntfy.example/...", "https://old.example/up");
    let (path, cfg) = setup("decline", &text);

    let (result, _) = update(&path, cfg, &args("https://new.example/up", None), "n\n");

    assert!(result.is_err());
    assert_eq!(fs::read_to_string(&path).unwrap(), text);
}

#[test]
fn plain_http_endpoint_is_refused() {
    let (path, cfg) = setup("http", CONFIG);

    let (result, _) = update(&path, cfg, &args("http://new.example/up", None), "");

    assert!(result.is_err());
    assert_eq!(fs::read_to_string(&path).unwrap(), CONFIG);
}

fn accepted(body: &str, host_id: &str, nonce: Nonce) -> Option<Vec<u8>> {
    match answer(body, host_id, nonce, None, &mut Vec::new()).unwrap() {
        Answer::Key(spki) => Some(spki),
        _ => None,
    }
}

#[test]
fn only_a_matching_valid_answer_is_accepted() {
    let key = valid_key();

    assert_eq!(
        accepted(&resp("desk", nonce(), key.clone()), "desk", nonce()),
        Some(key.clone())
    );
    assert_eq!(
        accepted(&resp("other", nonce(), key.clone()), "desk", nonce()),
        None
    );
    assert_eq!(
        accepted(&resp("desk", Nonce([5; 32]), key), "desk", nonce()),
        None
    );
    assert_eq!(
        accepted(&resp("desk", nonce(), vec![1, 2]), "desk", nonce()),
        None
    );
    assert_eq!(accepted("not json", "desk", nonce()), None);
}

#[test]
fn an_answer_with_a_bad_chain_is_ignored_when_attestation_is_required() {
    let body = resp("desk", nonce(), valid_key());
    let mut out = Vec::new();

    let found = answer(&body, "desk", nonce(), Some(&[0; 32]), &mut out).unwrap();

    assert_eq!(found, Answer::Rejected);
    assert!(
        String::from_utf8(out)
            .unwrap()
            .starts_with("ignored an answer: ")
    );
}

#[test]
fn an_answer_for_another_request_is_silently_skipped_when_attestation_is_required() {
    let body = resp("other", nonce(), valid_key());
    let mut out = Vec::new();

    let found = answer(&body, "desk", nonce(), Some(&[0; 32]), &mut out).unwrap();

    assert_eq!(found, Answer::Other);
    assert!(out.is_empty());
}

#[test]
fn the_timeout_error_depends_on_whether_an_answer_was_rejected() {
    assert_eq!(no_answer(true), "no valid answer from the watch");
    assert!(no_answer(false).contains("message-size-limit"));
}

#[test]
fn sha256_hex_is_64_plain_hex_digits() {
    let hex = "00ff".repeat(16);

    assert_eq!(parse_sha256(&hex).unwrap()[..2], [0x00, 0xff]);
    assert_eq!(parse_sha256(&hex.to_uppercase()), parse_sha256(&hex));
    assert_eq!(parse_sha256(&hex[1..]), None);
    assert_eq!(parse_sha256(&format!("{hex}00")), None);
    assert_eq!(parse_sha256(&"+f".repeat(32)), None);
    assert_eq!(parse_sha256(&"00:".repeat(21)), None);
    assert_eq!(parse_sha256(&"é".repeat(32)), None);
}

#[test]
fn attestation_must_be_configured_unless_skipped() {
    let (path, cfg) = setup("no-attestation", CONFIG);
    let required = Args {
        no_attestation: false,
        ..args("https://ntfy.example/...", None)
    };
    let mut out = Vec::new();

    let result = enroll(
        &required,
        cfg,
        &path,
        &path,
        &ntfy::agent(),
        &mut "".as_bytes(),
        &mut out,
    );

    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("set [attestation] app_cert_sha256")
    );
    assert!(out.is_empty());

    let skipped = app_cert_sha256(
        &args("x", None),
        &Config::parse(CONFIG).unwrap(),
        &path,
        &mut out,
    );

    assert_eq!(skipped.unwrap(), None);
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "warning: not checking the watch's key attestation\n"
    );
}

#[test]
fn store_warns_when_replacing_a_key() {
    let dir = temp_dir("store").join("keys");
    let mut out = Vec::new();

    store(&dir, "jesse", &valid_key(), &mut out).unwrap();

    assert!(out.is_empty());
    assert_eq!(fs::read(dir.join("jesse.spki")).unwrap(), valid_key());

    store(&dir, "jesse", b"new", &mut out).unwrap();

    let out = String::from_utf8(out).unwrap();

    assert!(
        out.contains(&format!("({})", fingerprint(&valid_key()))),
        "{out}"
    );
    assert_eq!(fs::read(dir.join("jesse.spki")).unwrap(), b"new");
}

#[test]
fn missing_config_names_the_fix() {
    let err = load_config(&temp_dir("noconfig").join("config.toml")).unwrap_err();

    assert!(err.to_string().contains("wristauth config init"));
}

#[test]
fn template_placeholders_refuse_enrolling_before_any_prompt() {
    for (from, to) in [
        (
            "url = \"https://ntfy.example/resp\"",
            "url = \"https://ntfy.example/...\"",
        ),
        ("read_token = \"tk_read\"", "read_token = \"tk_...\""),
        ("write_token = \"tk_write\"", "write_token = \"tk_...\""),
    ] {
        let text = CONFIG.replace(from, to);
        let (path, cfg) = setup("placeholder-refused", &text);
        let mut out = Vec::new();

        let result = enroll(
            &args("https://new.example/up", None),
            cfg,
            &path,
            &path,
            &ntfy::agent(),
            &mut "".as_bytes(),
            &mut out,
        );

        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("fill in [response]")
        );
        assert!(out.is_empty());
        assert_eq!(fs::read_to_string(&path).unwrap(), text);
    }
}

#[test]
fn bad_endpoint_or_host_id_errors_before_prompting() {
    let text = CONFIG.replace("https://ntfy.example/...", "https://old.example/up");

    let (path, cfg) = setup("bad-endpoint", &text);
    let (result, out) = update(&path, cfg, &args("http://new.example/up", None), "");
    assert!(result.unwrap_err().to_string().contains("https://"));
    assert_eq!(out, "");

    let (path, cfg) = setup("bad-host-id", &text);
    let (result, out) = update(&path, cfg, &args("https://old.example/up", Some("")), "");
    assert!(result.unwrap_err().to_string().contains("--host-id"));
    assert_eq!(out, "");
}
