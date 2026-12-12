{
  androidenv,
  buildToolsVersion,
  withEmulator ? false,
}:
# platformVersions must match compileSdk in android/*/build.gradle.kts.
androidenv.composeAndroidPackages {
  platformVersions = [ "37.2" ];
  buildToolsVersions = [ buildToolsVersion ];
  includeCmake = false;
  includeEmulator = withEmulator;
  includeSystemImages = withEmulator;
  # nixpkgs names Wear images `android-wear-signed` from API 36 on.
  systemImageTypes = [ "android-wear-signed" ];
  abiVersions = [ "x86_64" ];
}
