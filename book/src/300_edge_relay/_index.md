# Public Edges & Relays

Warp separates public service ingress from peer-to-peer NAT traversal fallback into two dedicated server roles built into the same `warp` binary:

- **Public Edge (`warp edge`)** — terminates public HTTPS and TCP traffic on a public IP/domain and forwards requests over authenticated reverse QUIC tunnels back to mesh agents without opening inbound ports on the agent host.
- **Connectivity Relay (`warp relay`)** — wraps `iroh-relay` to assist peers behind symmetric NATs or restrictive firewalls with QUIC hole-punching (QAD) and encrypted relay fallback when direct paths cannot be formed.
