# HMAC Audit Hash Chain

Every security-relevant control-plane event (organization changes, enrollment token issuance, device approvals, tunnel openings, SSH sessions, policy changes, and edge/relay registrations) is persisted to PostgreSQL in a per-organization sequential hash chain (`src/server/audit/`).

## How Chaining Works

Each audit entry carries:

- A monotonically increasing `sequence` number per organization.
- Actor, action, resource, outcome, timestamp, and metadata payload.
- An HMAC-SHA256 digest computed with `WARP_AUDIT_HMAC_KEY` over the canonical entry fields and the previous entry's digest.

Any deletion, reordering, or modification of historical rows invalidates all subsequent digests in the chain.

## Verifying Chain Integrity

Verify an organization's full audit chain directly against PostgreSQL:

```sh
warp admin audit verify --org home --json
```

Example output:

```json
{
  "org": "home",
  "ok": true,
  "events_verified": 1482,
  "first_sequence": 1,
  "last_sequence": 1482,
  "error": null
}
```

## Real-Time Streaming

Set `WARP_AUDIT_WEBHOOK_URL` on `warp serve` to stream audit events asynchronously to an external SIEM or webhook endpoint in addition to PostgreSQL persistence.
