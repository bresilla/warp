# Native Admin CLI

`warp admin` operates directly against PostgreSQL using `DATABASE_URL` (or `--database-url <URL>`). Pass `--json` on any command for machine-readable output suitable for scripts or web frontends.

## Bootstrap & Diagnostics

```sh
# Generate deployment keys (does not require DATABASE_URL)
warp admin gen-key --json

# Apply embedded SQL migrations
warp admin db migrate --json

# Summary counters across orgs, networks, devices, edges, relays, tunnels, tokens, policies
warp admin stats --json

# Full control-plane inventory snapshot
warp admin snapshot --json

# Verify HMAC-SHA256 audit log hash chain for an organization
warp admin audit verify --org home --json
```

## Organizations & Networks

```sh
warp admin org list --json
warp admin org create --name Home --slug home --quick-enroll --json
warp admin org delete home --json

warp admin network list --org home --json
warp admin network create --org home --name core --cidr 10.70.0.0/24 --mtu 1280 --default-action allow --json
warp admin network delete <network-uuid> --json
```

## Enrollment Tokens & Devices

```sh
# Mint a single-use enrollment token with optional auto-assigned tags
warp admin token list --network <network-uuid> --json
warp admin token create --network <network-uuid> --ttl-minutes 60 --tag server --tag eu --json
warp admin token revoke <token-hash-prefix> --json

# Device lifecycle
warp admin device list --org home --json
warp admin device approve <endpoint-id> --json
warp admin device suspend <endpoint-id> --json
warp admin device delete <endpoint-id> --json
```

## Public Edges, Relays & Tunnels

```sh
# Edges
warp admin edge list --org home --json
warp admin edge create --org home --name edge-eu-1 --domain apps.example.com --region eu-central --capacity-limit 200 --token-ttl-minutes 60 --json
warp admin edge token <edge-uuid> --ttl-minutes 60 --json
warp admin edge delete <edge-uuid> --json

# Relays
warp admin relay list --org home --json
warp admin relay create --org home --name relay-fsn --url https://relay.example.com --region eu-central --token-ttl-minutes 60 --json
warp admin relay token <relay-uuid> --ttl-minutes 60 --json
warp admin relay delete <relay-uuid> --json

# Tunnels
warp admin tunnel list --org home --active-only --json
warp admin tunnel delete <tunnel-uuid> --json
```
