{
  description = "wristauth: approve sudo from a smartwatch";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { nixpkgs, ... }:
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
    in
    {
      devShells = forAllSystems (system: import ./nix/devshells.nix { pkgs = pkgsFor system; });
      formatter = forAllSystems (system: (pkgsFor system).nixfmt-tree);
    };
}
