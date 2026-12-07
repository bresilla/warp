# Security & Auditing

Warp enforces defense-in-depth at both the control plane and each endpoint agent:

- **End-to-end encrypted transport** — peer traffic flows over mutually authenticated QUIC connections keyed by endpoint cryptographic identities.
- **Ed25519-signed snapshots & ACL policies** — agents verify the control plane's signature (`WARP_POLICY_KEY`) before applying peer maps, routes, or firewall policies.
- **Device posture evaluation** — agents evaluate host security properties and report compliance scores to enforce access gates.
- **Tamper-evident audit logs** — control-plane mutations and access events are linked in a per-organization HMAC-SHA256 hash chain verifiable offline via `warp admin audit verify`.
