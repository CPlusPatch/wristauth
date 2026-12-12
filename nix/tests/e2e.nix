# Boots an ntfy server and a host with wristauth, and answers requests with sim-watch.
{ pkgs }:
let
  wristauth = (pkgs.callPackage ../host.nix { }).wristauth-e2e;

  pushUrl = "http://server/upE2E";
  respUrl = "http://server/wristauth-e2e-resp";

  # The fixed key pair from the protocol test vectors.
  keys =
    pkgs.runCommand "wristauth-e2e-keys"
      {
        nativeBuildInputs = [
          pkgs.jq
          pkgs.coreutils
        ];
        vectors = ../../testvectors/v1.json;
      }
      ''
        decode() {
          local b64=$(jq -r ".$1" "$vectors" | tr '_-' '/+')
          while ((''${#b64} % 4)); do b64+==; done
          printf '%s' "$b64" | base64 -d >"$out/$2"
        }

        mkdir $out
        decode spki alice.spki
        decode private_key_pkcs8 watch.der
      '';

  token = pkgs.writeText "wristauth-e2e-token" "e2etoken";

  simWatch = verdict: {
    description = "Simulated watch that ${verdict}s";
    serviceConfig.ExecStart = ''
      ${wristauth}/bin/wristauth sim-watch --key ${keys}/watch.der \
        --push-url ${pushUrl} --resp-url ${respUrl} --resp-token-file ${token} \
        --verdict ${verdict}
    '';
  };
in
{
  name = "wristauth-e2e";

  nodes.server = {
    services.ntfy-sh = {
      enable = true;
      settings = {
        base-url = "http://server";
        listen-http = ":80";
        # An open server: the module's user database would reject the dummy tokens.
        auth-file = pkgs.lib.mkForce "";
      };
    };
    networking.firewall.allowedTCPPorts = [ 80 ];
    environment.systemPackages = [ pkgs.sshpass ];
  };

  nodes.host = {
    imports = [ ../module-nixos.nix ];

    security.wristauth = {
      enable = true;
      package = wristauth;
      settings = {
        host_id = "e2e";
        timeout_secs = 10;
        require_local_seat = true;
        push.endpoint = pushUrl;
        response.url = respUrl;
      };
      responseReadTokenFile = "${token}";
      responseWriteTokenFile = "${token}";
    };

    users.users.alice = {
      isNormalUser = true;
      extraGroups = [ "wheel" ];
      password = "alicepw";
    };
    # A console login gives alice a local seat0 session, which the seat check needs.
    services.getty.autologinUser = "alice";

    environment.etc."wristauth/keys/alice.spki".source = "${keys}/alice.spki";

    services.openssh.enable = true;

    systemd.services.sim-watch-approve = simWatch "approve";
    systemd.services.sim-watch-deny = simWatch "deny";
  };

  testScript = builtins.readFile ./e2e.py;
}
