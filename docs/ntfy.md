# ntfy server

wristauth uses an ntfy server you already run, reachable over HTTPS by the phone, the watch and the host. Use your own server, since the topics carry request metadata ([threat-model.md](threat-model.md)).

## Topics and users

| Topic | Used for | Access |
| --- | --- | --- |
| `up*` | UnifiedPush endpoint of the phone | Anonymous write |
| `wristauth-<host_id>-resp` | The watch's answers for one host | `wristauth-host` reads, `wristauth-watch` writes |

Two users keep the tokens apart. The host's `response.read_token` is a token of `wristauth-host`. The `response.write_token` is a token of `wristauth-watch`, and enrollment hands it to the watch.

With `auth-default-access: deny-all`, create the users, access rules and tokens like this:

```sh
ntfy user add wristauth-host
ntfy user add wristauth-watch
ntfy access '*' 'up*' write-only
ntfy access wristauth-host 'wristauth-*-resp' read-only
ntfy access wristauth-watch 'wristauth-*-resp' write-only
ntfy token add wristauth-host
ntfy token add wristauth-watch
```

On NixOS, save the `wristauth-host` token as `responseReadTokenFile` and the `wristauth-watch` token as `responseWriteTokenFile` ([install-nixos.md](install-nixos.md)). On Arch, they go in `read_token` and `write_token` of `/etc/wristauth/config.toml`.
