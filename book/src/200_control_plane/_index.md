# Control Plane

The Warp control plane (`warp serve`) coordinates enrolled devices, public edges, and connectivity relays across one or more organizations backed by PostgreSQL.

## Responsibilities

- **Device enrollment & presence** — verifies single-use tokens or quick-enroll approvals, assigns deterministic IPv4/IPv6 addresses, and tracks live WebSocket heartbeats.
- **Signed snapshot fan-out** — listens to PostgreSQL `NOTIFY` channels (`pg_notify`), compiles signed Ed25519 network snapshots (peers, routes, ACLs, relays, SSH rules, posture requirements), and pushes updates to connected agents.
- **Public tunnel orchestration** — authorizes agents against healthy edges and manages wildcard/custom domain tunnel bindings.
- **Internal CA & SSH** — manages organization internal certificate authorities and SSH access policies.
- **HMAC-chained audit logging** — writes tamper-evident audit records to PostgreSQL and optional webhook streams.
- **Three separate listeners** — isolates public agent/edge traffic (`WARP_BIND`), Prometheus/readiness probes (`WARP_INTERNAL_BIND`), and the HMAC-authenticated internal management API (`WARP_ADMIN_BIND`).
