{
  writeShellApplication,
  coreutils,
  jdk21,
  buildToolsVersion,
  androidSdkRoot,
  apk-wear-release,
  apk-mobile-release,
}:
writeShellApplication {
  name = "sign-apks";
  # apksigner is a script that needs java.
  runtimeInputs = [
    coreutils
    jdk21
  ];
  runtimeEnv = {
    APKSIGNER = "${androidSdkRoot}/build-tools/${buildToolsVersion}/apksigner";
    UNSIGNED_WEAR = "${apk-wear-release}/wristauth-wear-release-unsigned.apk";
    UNSIGNED_MOBILE = "${apk-mobile-release}/wristauth-mobile-release-unsigned.apk";
  };
  text = builtins.readFile ./sign-apks.sh;
}
