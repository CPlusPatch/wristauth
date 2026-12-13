{ pkgs, buildToolsVersion }:
let
  hostShell = pkgs.mkShell {
    packages = with pkgs; [
      cargo
      rustc
      clippy
      rustfmt
      rust-analyzer
      ntfy-sh
    ];
  };

  androidShell =
    withEmulator:
    let
      sdk = (pkgs.callPackage ./android-sdk.nix { inherit buildToolsVersion withEmulator; }).androidsdk;
      sdkRoot = "${sdk}/libexec/android-sdk";
    in
    pkgs.mkShell {
      packages = [
        sdk
        pkgs.jdk21
        pkgs.gradle_9
      ];
      ANDROID_HOME = sdkRoot;
      ANDROID_SDK_ROOT = sdkRoot;
      JAVA_HOME = pkgs.jdk21.home;
      # Gradle's aapt2 from Maven is dynamically linked and does not run on NixOS or in the sandbox.
      shellHook = ''
        export PATH="${sdkRoot}/build-tools/${buildToolsVersion}:$PATH"
        export GRADLE_OPTS="''${GRADLE_OPTS:-} -Dorg.gradle.project.android.aapt2FromMavenOverride=${sdkRoot}/build-tools/${buildToolsVersion}/aapt2"
      '';
    };
in
# The Android SDK's build-tools only run on x86_64 Linux.
if !pkgs.stdenv.hostPlatform.isx86_64 then
  rec {
    host = hostShell;
    default = host;
  }
else
  rec {
    host = hostShell;

    android = androidShell false;
    android-emu = androidShell true;

    default = pkgs.mkShell {
      inputsFrom = [
        host
        android
      ];
      inherit (android) ANDROID_HOME ANDROID_SDK_ROOT JAVA_HOME;
    };
  }
