# wristauth

Approve `sudo` and polkit prompts on Linux with a tap on your Pixel Watch.

```console
$ sudo pacman -Syu
Waiting for your watch (password prompt after 30 s)
```

The watch shows the host, user and full command. Tap **Approve** and `sudo` goes ahead without a password. Tap **Deny** or **Use password**, or ignore it, and you get the normal password prompt.

## How it works

```mermaid
flowchart LR
    A[sudo / polkit] -->|pam_exec| B[wristauth-pam]
    B -->|request| C[(ntfy)]
    C -->|UnifiedPush| D[Phone relay]
    D -->|Wear Data Layer| E[Watch]
    E -->|signed answer| C
    C -->|answer| B
```

An approval is an ECDSA signature from a key that lives in the watch's secure hardware and only signs while the watch is unlocked. The phone, ntfy and the network only carry bytes. They can delay or drop a request, but they can't approve one. Anything that goes wrong falls back to the password.

Details are in the [threat model](docs/threat-model.md) and the [wire protocol](docs/protocol.md).

## What you need

| Part   | Requirement                                                                                                 |
| ------ | ----------------------------------------------------------------------------------------------------------- |
| Watch  | Wear OS 5 or later (built for the Pixel Watch 3, but works on others)                                       |
| Phone  | Android 14 or later, paired with the watch, with the [ntfy app](https://ntfy.sh) as UnifiedPush distributor |
| Server | A self-hosted [ntfy](https://docs.ntfy.sh) server reachable from the host and the watch                     |
| Host   | Linux with systemd and PAM. A NixOS module is provided                                                      |
| Build  | [Nix](https://nixos.org) with flakes                                                                        |

## Getting started

1. Build, sign and install the apps on the phone and watch: [Installing the Android apps](docs/install-android.md).
2. Set up the phone relay and copy its endpoint URL: [Phone relay](docs/relay.md).
3. Install on the host: [Arch and other distros](docs/install-arch.md) or [NixOS](docs/install-nixos.md).
4. Pair the watch:

    ```sh
    sudo wristauth enroll --endpoint <url>
    ```

5. Try a round trip without PAM:

    ```sh
    sudo wristauth test
    ```

> [!WARNING]
> A broken PAM file can lock you out of `sudo`. Keep a root shell open until `sudo` works after you change PAM.

## Limitations

- While the watch request is open you can't type the password. Tap **Use password** on the watch or wait for the timeout.
- polkit requests show the service, not the action.
- Requests reach the watch through the phone, so the phone has to be nearby or online. Answers go out over the watch's own connection.
- Remote sessions (SSH) are always refused and use the password.

## Development

```sh
nix develop .#host     # Rust host tools, plus ntfy for local testing
nix develop .#android  # JDK, Gradle, Android SDK, adb
nix develop            # both
nix flake check        # tests, lints and an end-to-end NixOS VM test
```

## License

[AGPL-3.0-or-later](LICENSE)
