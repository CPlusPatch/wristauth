{
  lib,
  pkgs,
  runCommand,
  python3,
}:
let
  # Stands in for the real package, so the check doesn't build Rust.
  stubPackage = runCommand "wristauth-stub" { } "mkdir -p $out/lib/wristauth $out/bin";

  evalSystem =
    extra:
    import (pkgs.path + "/nixos/lib/eval-config.nix") {
      system = null;
      modules = [
        ./module-nixos.nix
        {
          nixpkgs.pkgs = pkgs;
          fileSystems."/" = {
            device = "/dev/null";
            fsType = "ext4";
          };
          boot.loader.grub.enable = false;
          system.stateVersion = "25.05";
          security.polkit.enable = true;
          # Adds the unix-early rule to sudo, which wristauth must still precede.
          security.pam.services.sudo.failDelay.enable = true;
          security.wristauth = {
            enable = true;
            package = stubPackage;
            settings = {
              host_id = "test";
              push.endpoint = "https://ntfy.example/upTEST";
              response.url = "https://ntfy.example/wristauth-test-resp";
            };
            responseReadTokenFile = "/run/secrets/r";
            responseWriteTokenFile = "/run/secrets/w";
            pushTokenFile = "/run/secrets/p";
          };
        }
        extra
      ];
    };

  good = (evalSystem { }).config;

  # The same system with a token in the settings, which the module must reject.
  bad =
    (evalSystem {
      security.wristauth.settings.response.read_token = "tk_secret";
    }).config;

  failed = config: lib.filter (a: !a.assertion) config.assertions;

  pamFile = svc: good.environment.etc."pam.d/${svc}".source;

  helper = good.systemd.services."polkit-agent-helper@".serviceConfig;
in
{
  nixos-modules =
    assert lib.assertMsg (failed good == [ ]) "the good config fails an assertion";
    assert lib.assertMsg (
      lib.length (failed bad) == 1 && lib.hasInfix "response.read_token" (lib.head (failed bad)).message
    ) "settings.response.read_token must fail exactly one assertion";
    assert lib.assertMsg (
      helper.PrivateNetwork == false && lib.elem "AF_INET" helper.RestrictAddressFamilies
    ) "polkit-agent-helper@ must allow the network";
    runCommand "wristauth-nixos-modules"
      {
        nativeBuildInputs = [ python3 ];
        writer = lib.getExe good.security.wristauth.configWriter;
        pamSudo = pamFile "sudo";
        pamPolkit = pamFile "polkit-1";
        pamLine = "auth sufficient ${good.security.pam.package}/lib/security/pam_exec.so quiet stdout seteuid ${good.security.wristauth.package}/lib/wristauth/wristauth-pam";
      }
      ''
        for file in $pamSudo $pamPolkit; do
          grep -qF "$pamLine" "$file"
          wristauth=$(grep -nF "$pamLine" "$file" | head -n1 | cut -d: -f1)
          unix=$(grep -nE '^auth .*pam_unix\.so' "$file" | head -n1 | cut -d: -f1)
          [ "$wristauth" -lt "$unix" ]
        done

        mkdir out
        printf 'tk_readtoken123\n' >read
        printf 'tk_writetoken456\n' >write
        printf 'tk_pushtoken789\n' >push
        sed -e "s|/run/secrets/r|$PWD/read|; s|/run/secrets/w|$PWD/write|; s|/run/secrets/p|$PWD/push|" "$writer" >writer-test
        chmod +x writer-test

        ./writer-test out/config.toml
        [ "$(stat -c %a out/config.toml)" = 600 ]
        python3 - out/config.toml <<'PY'
        import sys, tomllib

        with open(sys.argv[1], "rb") as f:
            cfg = tomllib.load(f)

        assert cfg == {
            "host_id": "test",
            "timeout_secs": 30,
            "require_local_seat": True,
            "push": {"endpoint": "https://ntfy.example/upTEST", "token": "tk_pushtoken789"},
            "response": {
                "url": "https://ntfy.example/wristauth-test-resp",
                "read_token": "tk_readtoken123",
                "write_token": "tk_writetoken456",
            },
        }, cfg
        PY

        printf 'tk_bad"quote\n' >read
        if ./writer-test out/bad.toml 2>err; then
          echo "writer accepted a token with a quote" >&2
          exit 1
        fi
        grep -q responseReadTokenFile err
        [ ! -e out/bad.toml ]

        rm read
        if ./writer-test out/bad.toml 2>err; then
          echo "writer accepted a missing token file" >&2
          exit 1
        fi
        grep -q responseReadTokenFile err
        [ ! -e out/bad.toml ]

        template=$(grep -o '/nix/store/[^ ")]*wristauth-config.toml' "$writer" | head -n1)
        grep -q '@WRISTAUTH_READ_TOKEN@' "$template"
        ! grep -q 'tk_' "$template"

        touch $out
      '';
}
