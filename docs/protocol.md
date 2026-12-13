# Wire protocol v1

This page is normative. The Rust (`host/proto`) and Kotlin (`android/proto`) implementations must both match it, and `testvectors/v1.json` checks that they do.

## Encoding

- Every message is a UTF-8 JSON object.
- Binary fields are base64url without padding (`b64u` below).
- Times are Unix seconds.
- Signatures cover the exact bytes received. Receivers keep the raw bytes and never verify against a re-serialization.
- The domain separator is `DOMAIN = b"wristauth-v1\0"`: 13 bytes, including the trailing NUL.
- Signatures are ECDSA P-256 with SHA-256, DER-encoded. Both low-S and high-S signatures are valid (see [Signature malleability](#signature-malleability)).
- Receivers ignore unknown fields, and drop messages with an unknown `type` or with `v` other than `1`.

## Host to watch

The host POSTs these to the phone's UnifiedPush endpoint. The phone forwards the raw bytes to the watch on Data Layer path `/wristauth/msg`.

### `auth`

An approval request.

```json
{"v":1,"type":"auth","host_id":"desktop","nonce":"<32 bytes b64u>",
 "user":"jesse","service":"sudo","tty":"/dev/pts/3",
 "cmd":"sudo pacman -Syu","iat":1765558800,"exp":1765558830}
```

- `tty` and `cmd` can be `null` or left out, for example for polkit. The host truncates `cmd` to 512 bytes before serializing.
- `exp - iat` is `timeout_secs` from the host config, 30 by default.

### `cancel`

The host stopped waiting: it timed out, got an answer, or was interrupted. The watch dismisses its UI for that nonce.

```json
{"v":1,"type":"cancel","host_id":"desktop","nonce":"<b64u>"}
```

### `enroll`

A pairing request.

```json
{"v":1,"type":"enroll","host_id":"desktop","user":"jesse","nonce":"<32 bytes b64u>",
 "resp_url":"https://ntfy.example/wristauth-desktop-resp","resp_token":"tk_...",
 "exp":1765559100}
```

`exp` is 300 seconds after the request by default.

## Watch to host

The watch POSTs these to `resp_url` with `Authorization: Bearer <resp_token>`.

### `auth_resp`

```json
{"v":1,"type":"auth_resp","host_id":"desktop","nonce":"<b64u>",
 "verdict":"approve","sig":"<DER b64u>"}
```

- `verdict` is one of `approve`, `deny` or `password`.
- `sig` is present only when `verdict` is `approve`. It signs `DOMAIN || auth_message_bytes`, where `auth_message_bytes` are the raw bytes of the `auth` message.
- `deny` and `password` are unsigned. Anyone on the transport can already block a request, so forging them gains nothing.

### `enroll_resp`

```json
{"v":1,"type":"enroll_resp","host_id":"desktop","nonce":"<b64u>",
 "spki":"<SubjectPublicKeyInfo DER b64u>","attestation":["<cert DER b64u>", "..."]}
```

`attestation` is the Keystore certificate chain for the key, leaf first, with the enroll `nonce` as the attestation challenge. The host checks it as described in [Host verification of `enroll_resp`](#host-verification-of-enroll_resp).

## Fingerprint

The first 6 bytes of `SHA-256(spki_der)`, as lowercase hex grouped `xxxx-xxxx-xxxx`. The terminal and the watch both show it during enrollment.

## Host verification of `auth`

1. Stream the response topic from 60 s before `iat` (ntfy `since=<iat - 60>`) to tolerate clock skew with the ntfy server.
2. Parse each message. Ignore it if `type` isn't `auth_resp`, or if `host_id` or `nonce` doesn't match.
3. On `deny` or `password`, send `cancel` and exit non-zero.
4. On `approve`, verify `sig` over `DOMAIN || challenge_bytes` with the stored key for `PAM_USER`.
   - If it's valid, send `cancel` so other UIs dismiss, and exit 0.
   - If it's invalid, log it and keep waiting. A forged message must not end the wait early.
5. At `exp`, send `cancel` and exit non-zero.

Each invocation uses a fresh nonce and the host keeps no state between invocations, so an old response can't be replayed.

## Host verification of `enroll_resp`

`wristauth enroll` ignores an `enroll_resp` whose `host_id` or `nonce` doesn't match, or whose `attestation` fails any of these checks, and keeps waiting:

1. The last certificate's public key is a pinned [Google attestation root](https://developer.android.com/privacy-and-security/security-key-attestation#root_certificate) (the RSA root or the 2025 P-384 root).
2. Each certificate is signed by the next one.
3. The key attestation extension (`1.3.6.1.4.1.11129.2.1.17`) is in the leaf and in no other certificate.
4. The leaf's public key equals `spki`.
5. Both security levels are TEE or StrongBox, `attestationChallenge` equals the enroll `nonce` and `unlockedDeviceRequired` is set.
6. `attestationApplicationId` lists a signing certificate digest equal to `[attestation] app_cert_sha256`.

The extension format is in the [AOSP attestation docs](https://source.android.com/docs/security/features/keystore/attestation#schema). `--no-attestation` skips these checks.

## Signature malleability

Given a valid signature `(r, s)`, anyone can compute a second valid one, `(r, n - s)`. Both verify. This doesn't matter here: a signature only approves the one nonce it was made for, and the host accepts the first valid one. Android Keystore doesn't promise low-S output, so rejecting high-S would reject some genuine approvals.

## Message size

UnifiedPush and ntfy limit push payloads to about 4 KiB. An `auth` message with a 512-byte `cmd` stays under 3500 bytes, and the test vectors check this.

An `enroll_resp` with its attestation chain is about 5 KB. ntfy turns a body over [`message-size-limit`](https://docs.ntfy.sh/config/#message-limits) (4096 bytes by default) into an attachment, or rejects it when attachments are off. The host reads only inline messages, so raise the limit on the server that holds the response topic:

```yaml
# server.yml
message-size-limit: "16K"
```

Push payloads to the phone stay small, so UnifiedPush isn't affected.

## Test vectors

`testvectors/v1.json` holds messages, signatures and size checks that the Rust and Kotlin tests both run. Regenerate it with:

```sh
WRISTAUTH_WRITE_VECTORS=1 cargo test -p wristauth-proto --test gen_vectors
```

Signing is deterministic, so regenerating gives the same bytes.

The Kotlin parser accepts some JSON that Rust rejects: non-standard literals like `01` or `abc` in fields it ignores, lone surrogate escapes, and nesting deeper than 128 levels. Only the watch uses it, and the host checks signatures against its own bytes, so this can't approve anything.

| Key | Content |
| --- | --- |
| `version` | Protocol version, `1`. |
| `domain` | `DOMAIN`, b64u. |
| `private_key_pkcs8` | The test signing key, b64u. For tests only. |
| `spki` | The matching public key, b64u. |
| `fingerprint` | Fingerprint of `spki`. |
| `messages` | Each entry has the exact `raw` bytes, the `type`, the expected `fields` and `roundtrip`. When `roundtrip` is true, serializing the parsed message must give `raw` again. |
| `invalid_messages` | Raw messages that must fail to parse. Each has a `reason` and the expected `error`: `malformed`, `unsupported_version`, `unknown_type` or `sig_mismatch`. |
| `signatures` | Cases for `message` (b64u, without `DOMAIN`) and `sig_der`. `valid` says whether it must verify. `error` is `null` when valid, else `invalid_signature` (bad DER) or `verify_failed`. |
| `sizes` | The index of the largest `auth` message in `messages`, `max_cmd_bytes` and the size `limit`. |
