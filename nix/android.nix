{
  lib,
  stdenv,
  callPackage,
  runCommand,
  gradle_9,
  jdk21,
  buildToolsVersion,
}:
let
  sdk = (callPackage ./android-sdk.nix { inherit buildToolsVersion; }).androidsdk;
  sdkRoot = "${sdk}/libexec/android-sdk";
  gradle = gradle_9;

  gradleTasks = {
    proto = ":proto:test";
    apks = [
      ":wear:assembleDebug"
      ":wear:assembleRelease"
      ":mobile:assembleDebug"
      ":mobile:assembleRelease"
    ];
  };

  # Attributes shared by every Gradle derivation here.
  common = finalAttrs: {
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
  };

  apks = stdenv.mkDerivation (
    finalAttrs:
    common finalAttrs
    // {
      pname = "wristauth-android-apks";

      # Gradle's aapt2 from Maven is dynamically linked and does not run in the sandbox.
      gradleFlags = (common finalAttrs).gradleFlags ++ [
        "-Pandroid.aapt2FromMavenOverride=${sdkRoot}/build-tools/${buildToolsVersion}/aapt2"
      ];
      # One Gradle run, so :wear and :mobile debug APKs share the debug keystore AGP creates in ANDROID_USER_HOME.
      gradleBuildTask = gradleTasks.apks;
      # The update task must cover the proto tests too, so one gradle-deps.json serves both derivations.
      gradleUpdateTask = [ gradleTasks.proto ] ++ gradleTasks.apks;

      installPhase = ''
        mkdir -p $out
        cp wear/build/outputs/apk/*/*.apk mobile/build/outputs/apk/*/*.apk $out/
      '';
    }
  );

  # AGP names the files <module>-<variant>.apk.
  apkFor =
    module: variant:
    runCommand "wristauth-${module}-${variant}-apk" { } ''
      mkdir -p $out
      cp ${apks}/${module}-${variant}.apk $out/wristauth-${module}-${variant}.apk
    '';
in
{
  proto-test = stdenv.mkDerivation (
    finalAttrs:
    common finalAttrs
    // {
      pname = "wristauth-android-proto-test";

      gradleBuildTask = gradleTasks.proto;
      # nixDownloadDeps resolves every configuration, which AGP modules reject as ambiguous.
      gradleUpdateTask = finalAttrs.gradleBuildTask;

      installPhase = ''
        mkdir -p $out
        cp -r proto/build/test-results $out/
      '';
    }
  );

  inherit apks sdkRoot;

  apk-wear-debug = apkFor "wear" "debug";
  apk-mobile-debug = apkFor "mobile" "debug";
  apk-wear-release = apkFor "wear" "release-unsigned";
  apk-mobile-release = apkFor "mobile" "release-unsigned";
}
