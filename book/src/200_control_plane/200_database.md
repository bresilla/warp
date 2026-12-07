# PostgreSQL & Migrations

Warp embeds all 19 SQL schema migrations (`0000_past_vulture.sql` through `0019_oauth_primary_keys.sql`) directly inside the `warp` binary. No external migration runner, Node.js toolchain, or Drizzle CLI is required.

## Running Migrations

```sh
export DATABASE_URL="postgres://warp@localhost/warp"
warp admin db migrate --json
```

Example JSON output on a fresh database:

```json
{
  "applied": [
    "0000_past_vulture.sql",
    "0001_stormy_bill_hollister.sql",
    "..."
  ],
  "skipped": [],
  "total": 19
}
```

Re-running `warp admin db migrate` is idempotent: already-applied migrations are recorded in PostgreSQL and reported in `skipped`.

## High Availability & Multi-Replica Behavior

- Multiple `warp serve` replicas can point at the same PostgreSQL database as long as they share the same `WARP_POLICY_KEY`, `WARP_SERVICE_SECRET`, and `WARP_AUDIT_HMAC_KEY`.
- Each replica runs a dedicated PostgreSQL `LISTEN` worker (`pg_notify`) so changes committed through `warp admin` or another replica trigger immediate snapshot recomputation and WebSocket push to connected agents.
- The NixOS module runs `warp-migrate.service` automatically before starting `warp.service` when `services.warp.autoMigrate = true`.
