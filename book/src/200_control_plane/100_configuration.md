# Configuration & Secrets

`warp serve` reads configuration from CLI flags or environment variables (and optionally a `.env` file via `dotenvy`).

## Generating Secrets

Generate all required cryptographic keys in one command:

```sh
warp admin gen-key --json
```

This outputs:

- `policy_key_base64` (`WARP_POLICY_KEY`) — 32-byte Ed25519 private key signing network snapshots and policies (share across control-plane replicas).
- `policy_pubkey_hex` — corresponding public key for external verification.
- `service_secret_hex` (`WARP_SERVICE_SECRET`) — shared HMAC secret guarding `/internal/v1` on `WARP_ADMIN_BIND`.
- `audit_hmac_key_hex` (`WARP_AUDIT_HMAC_KEY`) — HMAC-SHA256 key chaining audit log entries.

## Environment Variables & Flags

| Flag | Environment Variable | Default | Description |
| --- | --- | --- | --- |
| `--database-url` | `DATABASE_URL` | *(required)* | PostgreSQL connection URL |
| `--service-secret` | `WARP_SERVICE_SECRET` | *(required)* | Shared HMAC secret for `/internal/v1` |
| `--policy-key-env` | `WARP_POLICY_KEY` | — | Base64 Ed25519 policy signing key |
| `--policy-key-path` | `WARP_POLICY_KEY_PATH` | `./policy.key` | Fallback key file when `WARP_POLICY_KEY` is unset |
| `--ca-encryption-key` | `WARP_CA_ENCRYPTION_KEY` | — | AES-256 key (64-char hex or 32-byte base64) for internal CA private keys |
| `--bind` | `WARP_BIND` | `0.0.0.0:8080` | Agent/edge HTTP and WebSocket listener |
| `--internal-bind` | `WARP_INTERNAL_BIND` | `127.0.0.1:9090` | Internal `/metrics` and `/ready` listener |
| `--admin-bind` | `WARP_ADMIN_BIND` | `127.0.0.1:9091` | Internal HMAC `/internal/v1` listener |
| `--json-logs` | `WARP_JSON_LOGS` | `false` | Emit structured JSON logs |
| `--otlp-endpoint` | `WARP_OTLP_ENDPOINT` | — | Optional OpenTelemetry OTLP collector URL |
| `--stale-ttl-secs` | `WARP_STALE_TTL_SECS` | `90` | Heartbeat timeout before evicting stale presence |
| `--rl-enroll-per-min` | `WARP_RL_ENROLL` | `10` | Per-source enrollment rate limit (req/min) |
| `--rl-default-per-min` | `WARP_RL_DEFAULT` | `60` | Per-source rate limit for authenticated endpoints |
| — | `WARP_DEPLOYMENT_RELAY_MODE` | `n0` | Deployment relay policy (`n0`, `custom`, `disabled`) |
| — | `WARP_AUDIT_HMAC_KEY` | — | Hex HMAC key for audit chain signing |
| — | `WARP_AUDIT_WEBHOOK_URL` | — | Optional webhook URL for real-time audit streaming |

Keep `WARP_INTERNAL_BIND` and `WARP_ADMIN_BIND` bound to loopback or a private management interface—never expose them publicly.
