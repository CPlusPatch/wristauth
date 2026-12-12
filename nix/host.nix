{ lib, rustPlatform }:
{
  proto-test = rustPlatform.buildRustPackage {
    pname = "wristauth-proto-test";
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

    cargoBuildFlags = [
      "-p"
      "wristauth-proto"
    ];
    cargoTestFlags = [
      "-p"
      "wristauth-proto"
    ];

    installPhase = ''
      touch $out
    '';
  };
}
