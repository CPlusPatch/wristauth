{
  lib,
  stdenv,
  callPackage,
  gradle_9,
  jdk21,
  buildToolsVersion,
}:
let
  sdk = (callPackage ./android-sdk.nix { inherit buildToolsVersion; }).androidsdk;
  sdkRoot = "${sdk}/libexec/android-sdk";
  gradle = gradle_9;
in
{
  proto-test = stdenv.mkDerivation (finalAttrs: {
    pname = "wristauth-android-proto-test";
    version = "0.1.0";

    src = lib.fileset.toSource {
      root = ../.;
      fileset = lib.fileset.unions [
        ../android
        ../testvectors
      ];
    };
    sourceRoot = "${finalAttrs.src.name}/android";

    nativeBuildInputs = [ gradle ];

    # Refresh after changing Gradle dependencies: nix run .#update-gradle-deps
    mitmCache = gradle.fetchDeps {
      pkg = finalAttrs.finalPackage;
      data = ./gradle-deps.json;
    };

    # AGP needs an SDK to configure :mobile and :wear, even when only :proto runs.
    env = {
      ANDROID_HOME = sdkRoot;
      ANDROID_SDK_ROOT = sdkRoot;
    };
    # AGP refuses to configure without a writable preferences directory.
    preConfigure = ''
      export ANDROID_USER_HOME="$(mktemp -d)"
    '';
    gradleFlags = [
      "-Dorg.gradle.java.home=${jdk21.home}"
      # nixpkgs' nixDownloadDeps task reads project state at execution time.
      "--no-configuration-cache"
    ];
    gradleBuildTask = ":proto:test";
    # nixDownloadDeps resolves every configuration, which AGP modules reject as ambiguous.
    gradleUpdateTask = finalAttrs.gradleBuildTask;

    installPhase = ''
      mkdir -p $out
      cp -r proto/build/test-results $out/
    '';
  });
}
