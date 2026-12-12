{ pkgs, buildToolsVersion }:
{
  proto-rust = (pkgs.callPackage ./host.nix { }).proto-test;
}
//
  # The Android SDK's build-tools only run on x86_64 Linux.
  pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isx86_64 {
    proto-kotlin = (pkgs.callPackage ./android.nix { inherit buildToolsVersion; }).proto-test;
  }
