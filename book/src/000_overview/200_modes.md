# Central Managed vs Direct P2P

Warp supports two complementary networking models inside the same agent and CLI. A single host can even participate in managed networks and direct P2P meshes simultaneously.

## Comparison

| Capability | Central Managed Mesh | Direct P2P Mesh |
| --- | --- | --- |
| Coordinator | PostgreSQL control plane (`warp serve`) | Coordinator peer (`warp create`) |
| Onboarding | Single-use enrollment tokens (`warp enroll`) or quick-enroll approval | Signed invite codes (`warp invite` / `warp join`) |
| IPAM | Central IPv4 CIDR + deterministic tenant IPv6 | Coordinator-assigned IPv4 CIDR |
| Access Control | Org & network Ed25519-signed ACL policies + tags/groups | Per-mesh inbound/outbound firewall & coordinator policy |
| Public Ingress | Public HTTPS/TCP tunnels via `warp edge` | Upgrade to managed first (`warp upgrade-to-managed`) |
| Private Sharing | `warp share` with tag/machine scoping | Direct peer reachability over mesh IP |
| Device Posture | Centralized posture definitions, scores & enforcement | Local host posture checks |
| Audit Trail | HMAC-SHA256 hash-chained PostgreSQL audit log | Local daemon logs |

## Choosing a Mode

- Use **Direct P2P** for ad-hoc clusters, field labs, or zero-infrastructure peer meshes where you do not want to operate PostgreSQL or a control plane server.
- Use **Central Managed** when you need multi-tenant organizations, centralized ACLs, public wildcard HTTPS edges, custom domains, internal CA certificates, posture enforcement, or tamper-evident audit logs.
- Start in Direct P2P and transition later with `warp upgrade-to-managed --control-url <URL> --token <TOKEN>`, preserving your workflow as the mesh grows.
