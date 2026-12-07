# Warp

Single-crate, single-binary Rust mesh networking, public reverse-tunnel edge, connectivity relay, and PostgreSQL control plane.

## Layout

- `src/server/` — control plane (`serve`), public HTTPS edge (`edge`), connectivity relay (`relay`), native PostgreSQL admin CLI + embedded SQL migrations (`admin`), audit chain, policy engine, posture evaluator, shared protocol types (`common`).
- `src/client/` — mesh runtime (`core`), local management API client (`api`), OS service manager (`service`), mesh daemon (`agent`), and CLI commands (`cli`).
- `nixos/warp.nix` — NixOS module running `warp admin db migrate`, `warp serve`, and optional `warp edge` / `warp relay`.
- `flake.nix`, `crane.nix`, `.make.lua` — reproducible Nix build, checks, dev shell, and `oslo make` recipes.

## Usage

```sh
# Control plane & database administration
warp admin gen-key --json
warp admin db migrate --json
warp admin snapshot --json
warp admin org create --name Home --slug home --json
warp admin network create --org home --name default --cidr 10.7.0.0/24 --json
warp admin edge create --org home --name edge-1 --domain bresilla.app --json
warp admin token create --network <network-uuid> --json

# Daemons
warp serve
warp edge run --cert wildcard.crt --key wildcard.key
warp relay run
warp agent

# Client CLI
warp enroll --token <token>
warp up
warp status --json
warp tunnel 8080 --subdomain app
warp share 3000
```

## Development

```sh
nix build .#warp
nix flake check
nix develop -c oslo make verify
```
