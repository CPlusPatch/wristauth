{ pkgs }:
rec {
  host = pkgs.mkShell {
    packages = with pkgs; [
      cargo
      rustc
      clippy
      rustfmt
      rust-analyzer
      ntfy-sh
    ];
  };

  default = host;
}
