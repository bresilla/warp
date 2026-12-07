# Device Posture & Compliance

Warp's posture subsystem (`src/server/posture/` and `warp posture`) collects host security signals on endpoints, evaluates declarative check expressions, computes a per-device compliance score (`0–100%`), and enforces organization posture policy.

## Posture Check Definitions

A posture definition contains:

- **Name** — identifier such as `disk-encryption`, `warp-min-version`, or `host-firewall`.
- **Scope** — organization-wide or restricted to a specific managed network.
- **Expression** — predicate evaluated against collected host facts (e.g. `disk_encrypted == true`, `warp_version >= 0.9.0`, `firewall_enabled == true`).
- **Enforcement mode**:
  - `monitor` — evaluate and record scores without warning or blocking.
  - `warn` — flag non-compliant devices in control-plane telemetry and audit logs.
  - `enforce` — restrict non-compliant devices from protected networks or resources.
- **Remediation** — operator guidance shown to users on failing checks.

## Inspecting Local Posture

```sh
warp posture status
```
