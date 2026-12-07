{
  description = "warp: mesh networking, public edges, relays, and control plane";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    crane.url = "github:ipetkov/crane";
  };

  outputs = { self, nixpkgs, crane }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" "x86_64-darwin" ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
      buildFor = pkgs: import ./crane.nix { inherit pkgs; craneLib = crane.mkLib pkgs; };
    in {
      packages = forAllSystems (system:
        let
          pkgs = import nixpkgs { inherit system; };
          native = buildFor pkgs;
        in {
          default = native.package;
          warp = native.package;
        });

      checks = forAllSystems (system:
        let
          pkgs = import nixpkgs { inherit system; };
          build = buildFor pkgs;
        in {
          inherit (build) clippy fmt;
        });

      nixosModules.warp = import ./nixos/warp.nix self;
      nixosModules.default = self.nixosModules.warp;

      devShells = forAllSystems (system:
        let pkgs = import nixpkgs { inherit system; };
        in {
          default = pkgs.mkShell {
            packages = with pkgs; [
              cargo
              rustc
              rustfmt
              clippy
              rust-analyzer
              pkg-config
              postgresql
              jq
            ];
          };
        });
    };
}
