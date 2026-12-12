{
  writeShellApplication,
  coreutils,
  diffutils,
  gawk,
  gnugrep,
  wristauth-static,
}:
writeShellApplication {
  name = "install-host-arch";
  # sudo and systemctl come from the host's PATH: sudo must be the setuid system one.
  runtimeInputs = [
    coreutils
    diffutils
    gawk
    gnugrep
  ];
  runtimeEnv.WRISTAUTH_STATIC = wristauth-static;
  text = builtins.readFile ./install-host-arch.sh;
}
