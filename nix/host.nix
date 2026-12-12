{
  lib,
  rustPlatform,
  pkgsStatic,
}:
let
  # Shared by the packages and the cargo checks in host-checks.nix.
  common = {
    version = "0.1.0";

    src = lib.fileset.toSource {
      root = ../.;
      fileset = lib.fileset.unions [
        ../host
        ../testvectors
      ];
    };
    cargoRoot = "host";
    buildAndTestSubdir = "host";
    cargoLock.lockFile = ../host/Cargo.lock;

    meta = {
      description = "Approve sudo and polkit prompts from a smartwatch";
      homepage = "https://github.com/CPlusPatch/wristauth";
      license = lib.licenses.agpl3Plus;
      platforms = lib.platforms.linux;
      mainProgram = "wristauth";
    };
  };

  package =
    platform: args:
    platform.buildRustPackage (
      common
      // {
        # The cargo-test check runs the tests once for the whole workspace.
        doCheck = false;
        # PAM configs point at lib/wristauth/wristauth-pam, as /usr/lib/wristauth on Arch.
        postInstall = ''
          mkdir -p $out/lib/wristauth
          mv $out/bin/wristauth-pam $out/lib/wristauth/
        '';
      }
      // args
    );
in
{
  inherit common;

  wristauth = package rustPlatform { pname = "wristauth"; };

  wristauth-static = package pkgsStatic.rustPlatform { pname = "wristauth-static"; };

  wristauth-sim = package rustPlatform {
    pname = "wristauth-sim";
    buildFeatures = [ "sim" ];
  };

  # For the VM test only: its ntfy server speaks plain http.
  wristauth-e2e = package rustPlatform {
    pname = "wristauth-e2e";
    buildFeatures = [
      "sim"
      "insecure-http"
    ];
  };
}
