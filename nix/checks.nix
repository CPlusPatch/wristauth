{ pkgs, buildToolsVersion }:
# callPackage adds override functions, which flake checks reject.
pkgs.lib.filterAttrs (_: pkgs.lib.isDerivation) (pkgs.callPackage ./host-checks.nix { })
// pkgs.lib.filterAttrs (_: pkgs.lib.isDerivation) (pkgs.callPackage ./module-checks.nix { })
//
  # The Android SDK's build-tools only run on x86_64 Linux.
  pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isx86_64 {
    proto-kotlin = (pkgs.callPackage ./android.nix { inherit buildToolsVersion; }).proto-test;

    # Needs KVM.
    e2e = pkgs.testers.runNixOSTest (import ./tests/e2e.nix { inherit pkgs; });
  }
