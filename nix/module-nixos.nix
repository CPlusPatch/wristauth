{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.security.wristauth;

  tomlFormat = pkgs.formats.toml { };

  readPlaceholder = "@WRISTAUTH_READ_TOKEN@";
  writePlaceholder = "@WRISTAUTH_WRITE_TOKEN@";
  pushPlaceholder = "@WRISTAUTH_PUSH_TOKEN@";

  template = tomlFormat.generate "wristauth-config.toml" (
    lib.recursiveUpdate cfg.settings {
      response = {
        read_token = readPlaceholder;
        write_token = writePlaceholder;
      };
      push = lib.optionalAttrs (cfg.pushTokenFile != null) { token = pushPlaceholder; };
    }
  );

  writer = pkgs.writeShellApplication {
    name = "wristauth-write-config";
    runtimeInputs = [ pkgs.coreutils ];
    text = ''
      out=''${1:?usage: wristauth-write-config OUTPUT}
      template=$(<${template})

      # Tokens must be plain characters so they are safe inside a TOML string.
      load_token() {
        local option=$1 file=$2 value

        if ! value=$(<"$file"); then
          echo "wristauth: cannot read the file for $option" >&2
          return 1
        fi

        if [[ ! $value =~ ^[A-Za-z0-9_-]+$ ]]; then
          echo "wristauth: the file for $option must hold one token of letters, digits, _ and -" >&2
          return 1
        fi

        printf '%s' "$value"
      }

      read_token=$(load_token security.wristauth.responseReadTokenFile ${lib.escapeShellArg cfg.responseReadTokenFile})
      write_token=$(load_token security.wristauth.responseWriteTokenFile ${lib.escapeShellArg cfg.responseWriteTokenFile})
      template=''${template//${readPlaceholder}/"$read_token"}
      template=''${template//${writePlaceholder}/"$write_token"}
      ${lib.optionalString (cfg.pushTokenFile != null) ''
        push_token=$(load_token security.wristauth.pushTokenFile ${lib.escapeShellArg cfg.pushTokenFile})
        template=''${template//${pushPlaceholder}/"$push_token"}
      ''}
      tmp=$(umask 077; mktemp -- "$(dirname -- "$out")/.config.toml.XXXXXX")
      trap 'rm -f -- "$tmp"' EXIT

      printf '%s\n' "$template" >"$tmp"
      mv -- "$tmp" "$out"
    '';
  };
in
{
  options.security.wristauth = {
    enable = lib.mkEnableOption "wristauth, approving sudo and polkit prompts from a smartwatch";

    package = lib.mkOption {
      type = lib.types.package;
      default = (pkgs.callPackage ./host.nix { }).wristauth-static;
      defaultText = lib.literalExpression "(pkgs.callPackage ./host.nix { }).wristauth-static";
      description = "The wristauth package. It must provide `lib/wristauth/wristauth-pam`.";
    };

    services = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ "sudo" ] ++ lib.optional config.security.polkit.enable "polkit-1";
      defaultText = lib.literalExpression ''[ "sudo" ] ++ lib.optional config.security.polkit.enable "polkit-1"'';
      description = "PAM services that ask the watch before the password.";
    };

    settings = lib.mkOption {
      type = lib.types.submodule {
        freeformType = tomlFormat.type;
        options = {
          host_id = lib.mkOption {
            type = lib.types.str;
            description = "Name of this host, shown on the watch.";
          };

          timeout_secs = lib.mkOption {
            type = lib.types.int;
            default = 30;
            description = "Seconds to wait for an approval, 1 to 300.";
          };

          require_local_seat = lib.mkOption {
            type = lib.types.bool;
            default = true;
            description = "Only ask for approval when the session is on a local seat.";
          };

          push = lib.mkOption {
            type = lib.types.submodule {
              freeformType = tomlFormat.type;
              options.endpoint = lib.mkOption {
                type = lib.types.str;
                example = "https://ntfy.example/upAbCdEf";
                description = "The phone's UnifiedPush endpoint, shown in the relay app.";
              };
            };
            description = "Where requests are sent. Set the token with `pushTokenFile`.";
          };

          response = lib.mkOption {
            type = lib.types.submodule {
              freeformType = tomlFormat.type;
              options.url = lib.mkOption {
                type = lib.types.str;
                example = "https://ntfy.example/wristauth-laptop-resp";
                description = "Topic the watch answers on.";
              };
            };
            description = "Where responses are read. Set the tokens with `responseReadTokenFile` and `responseWriteTokenFile`.";
          };
        };
      };
      description = ''
        Contents of `/etc/wristauth/config.toml`, except for tokens. Other keys, like `attestation`, are
        written as given.
      '';
    };

    responseReadTokenFile = lib.mkOption {
      type = lib.types.str;
      example = "/run/secrets/wristauth-read-token";
      description = "File holding `response.read_token`. It is read when the config is written, not at evaluation.";
    };

    responseWriteTokenFile = lib.mkOption {
      type = lib.types.str;
      example = "/run/secrets/wristauth-write-token";
      description = "File holding `response.write_token`. It is read when the config is written, not at evaluation.";
    };

    pushTokenFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "/run/secrets/wristauth-push-token";
      description = "File holding `push.token`, if the push endpoint needs one.";
    };

    configWriter = lib.mkOption {
      type = lib.types.package;
      internal = true;
      readOnly = true;
      description = "Script that writes the config file given as its first argument.";
    };
  };

  config = lib.mkIf cfg.enable (
    lib.mkMerge [
      {
        assertions =
          map
            (path: {
              assertion = !(lib.hasAttrByPath path cfg.settings);
              message = "security.wristauth.settings.${lib.concatStringsSep "." path} must not be set. Use the *TokenFile options, since tokens must not be in the Nix store.";
            })
            [
              [
                "push"
                "token"
              ]
              [
                "response"
                "read_token"
              ]
              [
                "response"
                "write_token"
              ]
            ];

        security.wristauth.configWriter = writer;

        environment.systemPackages = [ cfg.package ];

        # The keys directory stays imperative, `wristauth enroll` writes into it.
        systemd.tmpfiles.rules = [
          "d /etc/wristauth 0755 root root -"
          "d /etc/wristauth/keys 0755 root root -"
        ];

        # The ExecStart path changes with the settings, so a switch restarts the unit.
        systemd.services.wristauth-config = {
          description = "Write /etc/wristauth/config.toml";
          wantedBy = [ "multi-user.target" ];
          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = true;
            ExecStart = "${lib.getExe writer} /etc/wristauth/config.toml";
          };
        };

        security.pam.services = lib.genAttrs cfg.services (svc: {
          rules.auth.wristauth = {
            # unix-early (keyrings, fscrypt, failDelay) already prompts for the password, so go before it.
            order =
              let
                auth = config.security.pam.services.${svc}.rules.auth;
                early = auth.unix-early or { enable = false; };
              in
              (if early.enable then early else auth.unix).order - 10;
            control = "sufficient";
            modulePath = "${config.security.pam.package}/lib/security/pam_exec.so";
            args = [
              "quiet"
              "stdout"
              "seteuid"
              "${cfg.package}/lib/wristauth/wristauth-pam"
            ];
          };
        });
      }

      (lib.mkIf (lib.elem "polkit-1" cfg.services && config.security.polkit.enable) {
        # polkit's sandbox blocks the network, so wristauth-pam couldn't reach ntfy (docs/threat-model.md).
        systemd.services."polkit-agent-helper@".serviceConfig = {
          PrivateNetwork = false;
          RestrictAddressFamilies = [
            "AF_UNIX"
            "AF_INET"
            "AF_INET6"
          ];
        };
      })
    ]
  );
}
