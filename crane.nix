{ pkgs, craneLib, extra ? { } }:
let
  src = pkgs.lib.cleanSourceWith {
    src = ./.;
    filter = path: type:
      (craneLib.filterCargoSources path type)
      || pkgs.lib.hasSuffix ".sql" path
      || pkgs.lib.hasSuffix ".toml" path;
  };
  nativeBuildInputs = [
    pkgs.buildPackages.pkg-config
    pkgs.installShellFiles
  ];
  buildInputs = [ ];
  common = {
    inherit src nativeBuildInputs buildInputs;
    pname = "warp";
    version = "0.9.1";
    strictDeps = true;
    installCargoArtifactsMode = "use-zstd";
  } // extra;
  cargoArtifacts = craneLib.buildDepsOnly common;
in {
  package = craneLib.buildPackage (common // {
    inherit cargoArtifacts;
    doCheck = false;
    postInstall = pkgs.lib.optionalString (pkgs.stdenv.hostPlatform == pkgs.stdenv.buildPlatform) ''
      installShellCompletion --cmd warp \
        --bash <($out/bin/warp gen-completions bash) \
        --zsh <($out/bin/warp gen-completions zsh) \
        --fish <($out/bin/warp gen-completions fish)
    '';
    meta.mainProgram = "warp";
  });
  clippy = craneLib.cargoClippy (common // {
    inherit cargoArtifacts;
    cargoClippyExtraArgs = "--all-targets -- -D warnings";
  });
  fmt = craneLib.cargoFmt { inherit src; };
}
