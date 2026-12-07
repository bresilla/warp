# Warp

Single-binary Rust mesh networking (`warp`) with central managed meshes, zero-server direct P2P meshes, public HTTPS/TCP edges, connectivity relays, zero-trust SSH, and a PostgreSQL control plane.

## Quick Start

```sh
# Build with Nix or Cargo
nix build .#warp
nix develop -c oslo make verify

# Bootstrap control plane
warp admin gen-key --json
warp admin db migrate --json
warp serve

# Enroll a managed node or start a direct P2P mesh
sudo warp enroll --control-url https://gate.example.com --token <TOKEN>
sudo warp create lab --cidr 10.88.0.0/24
```

## Documentation

Full architecture, CLI reference, NixOS deployment, and security guides live in [`book/`](./book/src/SUMMARY.md).
