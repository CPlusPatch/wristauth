# Installing on Arch

These steps install the static build on a host without NixOS. They're written for Arch but work on any systemd distro with `/etc/pam.d/sudo` and `/etc/pam.d/polkit-1`. You need Nix with flakes enabled and `sudo` rights.

> [!WARNING]
> A broken PAM file can lock you out of `sudo`. Keep a root shell open (`sudo -i` in another terminal) until `sudo` works after the change.

## Install

From a checkout of this repo:

```sh
nix run .#install-host-arch
```

The script:

1. Installs `wristauth-pam` to `/usr/lib/wristauth/` and `wristauth` to `/usr/local/bin/`, both root-owned and `0755`. PAM never points into `/nix/store`, so garbage collection can't break it.
2. Runs `wristauth config init` if `/etc/wristauth/config.toml` doesn't exist.
3. Prints a diff for `/etc/pam.d/sudo` and `/etc/pam.d/polkit-1`, and the [polkit sandbox drop-in](threat-model.md#polkit-sandbox) if your polkit has `polkit-agent-helper@.service`.

It doesn't change PAM files unless you rerun it with `--apply-pam`:

```sh
nix run .#install-host-arch -- --apply-pam
```

This asks you to type `yes`, backs up each file to `<file>.wristauth.bak`, writes the changes and runs `systemctl daemon-reload`. If a file changed after the diff was printed, nothing is written.

On a rerun, the binaries are replaced. The config, the drop-in and PAM files that already run `wristauth-pam` are left alone.

## PAM lines

To edit PAM yourself, add this line above the first `auth` line in `/etc/pam.d/sudo` and `/etc/pam.d/polkit-1`:

```text
auth       sufficient   pam_exec.so quiet stdout seteuid /usr/lib/wristauth/wristauth-pam
```

`sufficient` means a watch approval skips the password, and anything else falls through to it. `stdout` shows "Waiting for your watch" in the terminal while the request is open. `seteuid` runs `wristauth-pam` as root, so it can read the `0600` config and the user can't ptrace it.

## Configure and enroll

1. Fill in `[response]` in `/etc/wristauth/config.toml` with your response topic URL, a token that can read it and a token the watch uses to write to it ([ntfy access control](https://docs.ntfy.sh/config/#access-control)).
2. Set `[attestation] app_cert_sha256` to the digest of the key that signed the watch app ([install-android.md](install-android.md#sign)).
3. Raise `message-size-limit` on the ntfy server so the watch's answer fits ([protocol.md](protocol.md#message-size)).
4. Open the phone app and copy its endpoint URL. If your server denies anonymous writes to `up*` topics, set `[push] token` to a token that can write to that topic.
5. Run `sudo wristauth enroll --endpoint <url>` and confirm the fingerprint matches the watch.
6. Run `sudo wristauth test` to try a round trip without PAM.

## Troubleshooting

When the watch request times out and you then cancel the password prompt, `pam_faillock` counts a failure. Three in a row lock the account for 10 minutes. Clear the count with:

```sh
faillock --user "$USER" --reset
```

## Uninstall

Remove the PAM line (or restore the `.wristauth.bak` files), then run the following. Removing `/etc/wristauth` also deletes the enrolled keys.

```sh
sudo rm -r /usr/lib/wristauth /usr/local/bin/wristauth /etc/wristauth
sudo rm -f /etc/systemd/system/polkit-agent-helper@.service.d/wristauth.conf
sudo systemctl daemon-reload
```
