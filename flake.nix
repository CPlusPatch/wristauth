{
  description = "wristauth: approve sudo from a smartwatch";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs, ... }:
    let
      forAllSystems = nixpkgs.lib.genAttrs [
        "x86_64-linux"
        "aarch64-linux"
      ];
      pkgsFor =
        system:
        import nixpkgs {
          inherit system;
          # The Android SDK needs unfree packages and an accepted license.
          config = {
            allowUnfree = true;
            android_sdk.accept_license = true;
          };
        };
      # AGP 9.5's default build-tools.
      buildToolsVersion = "36.0.0";
      androidFor = system: (pkgsFor system).callPackage ./nix/android.nix { inherit buildToolsVersion; };
    in
    {
      checks = forAllSystems (
        system:
        import ./nix/checks.nix {
          pkgs = pkgsFor system;
          inherit buildToolsVersion;
        }
      );

      nixosModules.wristauth = import ./nix/module-nixos.nix;

      packages = forAllSystems (
        system:
        let
          pkgs = pkgsFor system;
          host = pkgs.callPackage ./nix/host.nix { };
        in
        {
          inherit (host) wristauth wristauth-static wristauth-sim;
          testvectors-check = pkgs.linkFarm "wristauth-testvectors-check" (
            # cargo-test runs the Rust vector tests along with the rest of the workspace.
            pkgs.lib.filterAttrs (name: _: name == "cargo-test" || name == "proto-kotlin") self.checks.${system}
          );
        }
        // nixpkgs.lib.optionalAttrs (system == "x86_64-linux") {
          inherit (androidFor system)
            apk-wear-debug
            apk-mobile-debug
            apk-wear-release
            apk-mobile-release
            ;
        }
      );

      apps = forAllSystems (
        system:
        {
          install-host-arch = {
            type = "app";
            program = nixpkgs.lib.getExe (
              (pkgsFor system).callPackage ./nix/install-host-arch.nix {
                inherit (self.packages.${system}) wristauth-static;
              }
            );
          };
        }
        // nixpkgs.lib.optionalAttrs (system == "x86_64-linux") {
          # Run from the repo root: the script writes nix/gradle-deps.json relative to the working directory.
          update-gradle-deps = {
            type = "app";
            program = "${(androidFor system).apks.mitmCache.updateScript}";
          };

          sign-apks = {
            type = "app";
            program = nixpkgs.lib.getExe (
              (pkgsFor system).callPackage ./nix/sign-apks.nix {
                inherit buildToolsVersion;
                inherit (androidFor system)
                  apk-wear-release
                  apk-mobile-release
                  ;
                androidSdkRoot = (androidFor system).sdkRoot;
              }
            );
          };
        }
      );

      devShells = forAllSystems (
        system:
        import ./nix/devshells.nix {
          pkgs = pkgsFor system;
          inherit buildToolsVersion;
        }
      );
      formatter = forAllSystems (system: (pkgsFor system).nixfmt-tree);
    };
}
