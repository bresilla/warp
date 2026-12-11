# Repository & Module Layout

Warp uses a single Cargo crate rooted at `Cargo.toml` with one library target (`src/lib.rs`) and one binary entrypoint (`src/main.rs`).

## Directory Structure

```text
warp/
├── Cargo.toml               # Single crate definition
├── flake.nix                # Linux-only Nix packages, checks, NixOS module, devShell
├── .cast.lua                # Cast CI release recipe
├── .make.lua                # oslo make recipes (build, test, clippy, fmt, verify)
├── config/
│   └── server.example.toml  # Example control-plane server configuration
├── nix/
│   ├── crane.nix            # Crane Rust package derivation
│   └── module.nix           # NixOS module for control plane, migrations, edge, relay
├── book/                    # mdBook documentation source
└── src/
    ├── lib.rs               # Exposes `client` and `server` modules
    ├── main.rs              # Unified `warp` CLI dispatcher
    ├── server/
    │   ├── admin/           # Native PostgreSQL admin CLI + embedded SQL migrations
    │   ├── audit/           # HMAC-chained audit log writer, verifier, webhook stream
    │   ├── common/          # Shared wire protocol, packets, signing, policy & posture types
    │   ├── control/         # Control plane HTTP/WS server, IPAM, presence, snapshots, SSH/CA
    │   ├── edge/            # Public HTTPS/TCP reverse-tunnel edge & ACME HTTP-01
    │   ├── migrations/      # 19 embedded SQL migrations (0000..0019)
    │   ├── policy_engine/   # ACL policy parser, compiler, diff, and evaluator
    │   ├── posture/         # Device posture collectors, expression evaluator, scoring
    │   └── relay/           # Connectivity relay wrapping `iroh-relay`
    └── client/
        ├── agent/           # Background mesh daemon, TUN/dataplane, DNS, firewall, SSH
        ├── api/             # Local Unix/TCP management API client
        ├── cli/             # User-facing CLI subcommands (managed + direct P2P)
        ├── core/            # Mesh state, QUIC stream/datagram transport, serve, tunnel, send
        └── service/         # OS service install/start/stop/status lifecycle
```

## Subcommand Dispatch

`src/main.rs` routes top-level commands directly to their modules:

| Command | Module | Purpose |
| --- | --- | --- |
| `warp serve` | `server::control` | Control plane HTTP/WebSocket & internal admin servers |
| `warp edge` | `server::edge` | Public HTTPS/TCP reverse-tunnel edge terminator |
| `warp relay` | `server::relay` | Connectivity relay (`iroh-relay`) |
| `warp admin` | `server::admin` | PostgreSQL migrations, keygen, and JSON admin CRUD |
| `warp agent` | `client::agent` | Local mesh daemon managing TUN, routes, and QUIC peers |
| `warp <client>` | `client::cli` | Interactive client commands talking to `warp agent` |
| `warp gen-completions` | `main.rs` | Generate `bash`, `zsh`, or `fish` shell completions |
