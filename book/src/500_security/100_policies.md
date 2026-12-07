# Signed ACL Policy Engine

Warp compiles organization-wide and network-scoped ACL rules inside `src/server/policy_engine/` and distributes them inside Ed25519-signed snapshots enforced locally by every mesh agent.

## Rule Structure

Each ACL rule specifies:

- **Scope** — organization-wide (`network_id = null`) or scoped to a single managed network.
- **Action** — `allow` or `deny`.
- **Selectors (`src`, `dst`)** — `*`, `tag:<name>`, `group:<name>`, device hostname, or endpoint ID prefix.
- **Traffic match** — protocol (`any`, `tcp`, `udp`, `icmp`) and port list/ranges (`*`, `443`, `22,443,8000-8080`).
- **Priority** — lower numerical priority evaluates first.

## Precedence Rules

1. **Membership check** — both source and destination devices must be `active` (pending or suspended nodes cannot pass traffic).
2. **Organization-wide `deny` rules** — any matching org-wide `deny` takes absolute precedence and cannot be overridden by network `allow` rules.
3. **Priority-ordered matching rules** — the lowest-priority matching rule determines `allow` or `deny`.
4. **Network default policy** — if no explicit rule matches, traffic falls back to the destination network's `default_action` (`allow` for open mesh, `deny` for zero-trust).

## Local CLI Inspection

```sh
warp policy list
warp policy check
```
