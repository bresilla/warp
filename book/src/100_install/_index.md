# Installation & Deployment

Warp is packaged as a Nix flake with Crane-cached Rust builds and a ready-to-use NixOS module (`nixos/warp.nix`). It can also be built directly with standard Cargo toolchains.

## Supported Targets

The Nix flake defines packages, checks, and dev shells for:

- `x86_64-linux`
- `aarch64-linux`
- `x86_64-darwin`
- `aarch64-darwin`

## Local Build Without Nix

```sh
cargo build --release
./target/release/warp --version
```

Continue to [Nix Flake & Development](./100_nix.md) for reproducible builds and checks, or [NixOS Service Module](./200_nixos.md) for production deployment.
