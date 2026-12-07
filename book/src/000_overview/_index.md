# Overview

Warp consolidates control plane, public ingress, NAT relay, administration, and client mesh networking into a single Cargo crate and binary (`bin/warp`).

## Core Design Principles

- **Single binary** — deploy the exact same `warp` executable as a control plane, public edge, connectivity relay, systemd mesh agent, or interactive CLI.
- **Dual mesh planes** — run centrally managed multi-tenant meshes backed by PostgreSQL, or spin up zero-server direct P2P meshes with invite codes and later graduate them with `warp upgrade-to-managed`.
- **Direct encrypted QUIC data plane** — peers establish direct hole-punched QUIC tunnels over `iroh`, falling back transparently to connectivity relays when symmetric NAT prevents direct paths.
- **Cryptographic control** — network snapshots and ACL policies are signed with Ed25519 (`WARP_POLICY_KEY`), and control-plane audit logs are tamper-evident via HMAC-SHA256 hash chaining (`WARP_AUDIT_HMAC_KEY`).
- **Headless & machine-readable** — every operational command supports `--json` output for automation and external web frontends.
