# Installing on NixOS

The flake provides a NixOS module that installs the static build, adds the PAM rule to `sudo` and `polkit-1`, writes `/etc/wristauth/config.toml` and applies the [polkit sandbox drop-in](threat-model.md#polkit-sandbox).

> [!WARNING]
> A broken PAM file can lock you out of `sudo`. Keep a root shell open (`sudo -i` in another terminal) until `sudo` works after the switch.

## Module

Add the flake as an input and import the module:

```nix
{
  inputs.wristauth.url = "github:CPlusPatch/wristauth";

  outputs = { nixpkgs, wristauth, ... }: {
    nixosConfigurations.laptop = nixpkgs.lib.nixosSystem {
      modules = [
        wristauth.nixosModules.wristauth
        ./configuration.nix
      ];
    };
  };
}
```

Then configure it. The URLs are examples. The read token reads the response topic and the write token, handed to the watch, writes to it ([ntfy access control](https://docs.ntfy.sh/config/#access-control)).

```nix
{
  security.wristauth = {
    enable = true;
    settings = {
      host_id = "laptop";
      push.endpoint = "https://ntfy.example/upAbCdEf";
      response.url = "https://ntfy.example/wristauth-laptop-resp";
    };
    responseReadTokenFile = "/run/secrets/wristauth-read-token";
    responseWriteTokenFile = "/run/secrets/wristauth-write-token";
  };
}
```

| Option | Default | Meaning |
| --- | --- | --- |
| `services` | `[ "sudo" ]`, plus `"polkit-1"` when polkit is enabled | PAM services that ask the watch first. |
| `settings.timeout_secs` | `30` | Seconds to wait for an approval. |
| `settings.require_local_seat` | `true` | Only ask for sessions on a local seat. |
| `pushTokenFile` | `null` | File with `push.token`, if the push endpoint needs one. |

Other keys go in `settings` and are written as given. Enroll needs `settings.attestation.app_cert_sha256`, the digest of the key that signed the watch app ([install-android.md](install-android.md#sign)), and a raised `message-size-limit` on the ntfy server ([protocol.md](protocol.md#message-size)).

## Config file

The `wristauth-config` unit writes `/etc/wristauth/config.toml` (`0600`, root) at boot and on a switch that changes the settings, so edit the Nix settings and not the file.

`push.endpoint` is the phone's URL from the relay app. Run `sudo wristauth enroll --endpoint <same url>` with that URL, and enroll changes nothing in the config. The endpoint ends up in the world-readable Nix store. Anyone who reads it can send the watch fake requests, but can't approve them.

Tokens are read from the `*TokenFile` options when the config is written, never at evaluation, so they stay out of the Nix store. Use a secrets manager like sops-nix. Each file holds one token of letters, digits, `_` and `-`. The module rejects `settings.push.token`, `settings.response.read_token` and `settings.response.write_token`. After changing a token file without a switch, run `sudo systemctl restart wristauth-config`.

## Keys

Enrolled keys live in `/etc/wristauth/keys`, outside the Nix config. To revoke a watch, run `sudo wristauth keys remove <user>` or delete its file.

## Enroll

1. Switch to the new configuration.
2. Run `sudo wristauth enroll --endpoint <url>` and confirm the fingerprint matches the watch.
3. Run `sudo wristauth test` to try a round trip without PAM.
