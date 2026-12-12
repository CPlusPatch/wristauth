{
  callPackage,
  rustPlatform,
  runCommand,
  glibc,
  clippy,
  rustfmt,
  ntfy-sh,
}:
let
  host = callPackage ./host.nix { };

  # Runs a cargo command over the vendored workspace instead of building packages.
  cargoCheck =
    name: args:
    rustPlatform.buildRustPackage (
      host.common
      // {
        pname = "wristauth-${name}";
        dontCargoBuild = true;
        doCheck = false;
        installPhase = ''
          touch $out
        '';
      }
      // args
    );
in
{
  cargo-test = cargoCheck "cargo-test" {
    doCheck = true;
    # The sim feature enables the enroll and test integration tests. Not insecure-http: it
    # disables the https check under test.
    cargoTestFlags = [
      "--features"
      "sim"
    ];
    nativeCheckInputs = [ ntfy-sh ];
  };

  clippy = cargoCheck "clippy" {
    nativeBuildInputs = [ clippy ];
    buildPhase = ''
      runHook preBuild
      (cd host && cargo clippy --offline --workspace --all-targets --all-features -- -D warnings)
      runHook postBuild
    '';
  };

  rustfmt = cargoCheck "rustfmt" {
    nativeBuildInputs = [ rustfmt ];
    buildPhase = ''
      runHook preBuild
      (cd host && cargo fmt --all --check)
      runHook postBuild
    '';
  };

  static-linked = runCommand "wristauth-static-linked" { } ''
    for exe in ${host.wristauth-static}/bin/wristauth ${host.wristauth-static}/lib/wristauth/wristauth-pam; do
      result=$(${glibc.bin}/bin/ldd "$exe" 2>&1 || true)
      echo "$exe: $result"
      grep -Eq "not a dynamic executable|statically linked" <<<"$result"
    done
    touch $out
  '';
}
