# Warp

Warp is a single-crate, single-binary Rust mesh networking system built on QUIC/iroh transport. One `warp` executable provides the entire stack:

- **Control Plane (`warp serve`)** — multi-tenant PostgreSQL-backed coordinator serving HTTP/WebSocket control channels, signed network snapshots, IPAM, and an HMAC-protected internal admin API.
- **Public Edge (`warp edge`)** — reverse-tunnel HTTPS and TCP ingress terminator supporting wildcard TLS certificates and ACME HTTP-01.
- **Connectivity Relay (`warp relay`)** — `iroh-relay`-based NAT traversal fallback with optional QUIC Address Discovery (QAD).
- **Native Admin CLI (`warp admin`)** — embedded SQL migrations, key generation, inventory snapshots, and CRUD operations with `--json` output.
- **Mesh Agent & Client CLI (`warp agent`, `warp ...`)** — runs both centrally managed meshes and zero-server direct P2P meshes, plus private service sharing (`warp share`), public tunnels (`warp tunnel`), zero-trust SSH (`warp ssh`), and P2P file transfer (`warp send`).

## How This Book Is Organized

1. [Overview](./000_overview/_index.md) — architecture, module map, and managed vs direct P2P comparison.
2. [Installation & Deployment](./100_install/_index.md) — Nix flake outputs, `oslo make` workflows, and the NixOS service module.
3. [Control Plane](./200_control_plane/_index.md) — environment configuration, PostgreSQL embedded migrations, and the `warp admin` CLI.
4. [Public Edges & Relays](./300_edge_relay/_index.md) — running self-hosted HTTPS/TCP edge terminators and connectivity relays.
5. [Client Agent & CLI](./400_client/_index.md) — enrolling machines, routing, exposing services, SSH, file send, and direct P2P workflows.
6. [Security & Auditing](./500_security/_index.md) — Ed25519-signed ACL policies, posture checks, and HMAC-chained audit logs.
