# Threat model

An approval is an ECDSA signature from a non-exportable Android Keystore key on the watch. The phone, ntfy and the network only carry bytes, so they can delay or drop a request but can't approve one.

## Trust model

| Compromised component | Worst case |
| --- | --- |
| ntfy server, VPS or network | Blocks requests (forces the password fallback) and reads request metadata. Can't forge an approval. |
| Phone | Same as ntfy. |
| Watch, worn and unlocked | Can approve. This is the intended authority. |
| Watch, off-wrist or locked | Nothing. The key is created with `setUnlockedDeviceRequired(true)`. |
| Malware running as the desktop user | Can trigger prompts. The watch shows the real command so you can spot one you didn't start. |

## Security invariants

Each of these needs a test where one is possible.

1. Approval requires a valid signature over `DOMAIN || exact challenge bytes` by the key stored for `PAM_USER`.
2. Each invocation uses a fresh 32-byte random nonce from `getrandom`. Responses for other nonces are ignored.
3. The host enforces `exp` with its own clock.
4. An invalid signature never causes success and never ends the wait early.
5. Any error, timeout, missing key, missing config, D-Bus failure or network failure exits non-zero, which falls back to the password. The PAM line is always `sufficient`, never `required` or `requisite`.
6. Remote sessions are refused: `PAM_RHOST` set, logind `Remote=true`, or no seat.
7. `wristauth-pam` reads config only from the compiled-in path and ignores every environment variable except `PAM_*`.
8. The watch key is non-exportable, hardware-backed and requires an unlocked device.
9. The phone app never parses, stores or shows message contents.
10. Tokens are never logged and never stored in the Nix store.

The wire format these depend on is in [protocol.md](protocol.md).

## Seat check

When `require_local_seat` is on, `wristauth-pam` asks logind (over the system bus) about the session of its parent process, which is `sudo` or `polkit-agent-helper-1`. The session must have `Remote=false` and a seat. A remote or seatless session is refused with no fallback.

The parent often has no session at all. polkit 127+ can run `polkit-agent-helper-1` as a socket-activated `polkit-agent-helper@.service`, and desktops like KDE Plasma start terminals in systemd user scopes under `user@.service`. When logind has no session for the parent, the request is accepted only if `PAM_USER` has a session that is active, local and seated. This can't tell which session started the request. Code running as the user outside any session (a user service, or `systemd-run --user` from SSH) passes the seat check while the user is logged in locally. The watch still shows the command and requires approval.

If logind can't be reached or answers anything else, the request is refused and PAM falls back to the password.

## Enrollment

The fingerprint check proves the host stored the key the watch shows. Key attestation also proves that this key lives in the watch's TEE or StrongBox, needs an unlocked device and belongs to a wristauth APK signed with your key ([checks](protocol.md#host-verification-of-enroll_resp)). Without it, someone who controls ntfy and shows you a matching fingerprint some other way could enroll a key they hold.

Enroll doesn't check boot state, the bootloader lock, certificate dates or Google's revocation list, so watches with custom ROMs or root still enroll. A watch whose OS you don't trust can sign whatever it's asked to.

## pam_faillock

The wristauth line sits above `pam_faillock.so preauth`, so a watch approval works while faillock has locked the account. Approving still needs the watch, so this doesn't help anyone guessing passwords.

## polkit sandbox

On systems that socket-activate `polkit-agent-helper@.service`, the unit sets `PrivateNetwork=yes` and `RestrictAddressFamilies=AF_UNIX`. `wristauth-pam` then can't reach ntfy, and polkit falls back to the password. To allow the network, add a drop-in at `/etc/systemd/system/polkit-agent-helper@.service.d/wristauth.conf`:

```ini
[Service]
PrivateNetwork=no
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
```

Then run `systemctl daemon-reload`. The rest of the sandbox stays in place. On Arch, `install-host-arch --apply-pam` adds it ([install-arch.md](install-arch.md)). The NixOS module adds it when `polkit-1` is in `security.wristauth.services` ([install-nixos.md](install-nixos.md)).

## Logs

`wristauth-pam` logs to syslog with facility `authpriv`. Read it with `journalctl -t wristauth-pam`. Logs never contain ntfy URLs or tokens.
