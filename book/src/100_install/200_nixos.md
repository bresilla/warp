# NixOS Service Module

The flake exports `nixosModules.warp` (`nixos/warp.nix`), which configures systemd services for:

1. `warp-migrate.service` — oneshot service running `warp admin db migrate` after PostgreSQL starts (controlled by `autoMigrate`).
2. `warp.service` — main control plane (`warp serve`) with persistent `StateDirectory = "warp"`.
3. `warp-edge.service` — optional public HTTPS/TCP edge terminator (`warp edge run`).
4. `warp-relay.service` — optional connectivity relay (`warp relay run`).

## Example Configuration

```nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    warp.url = "github:bresilla/warp";
  };

  outputs = { nixpkgs, warp, ... }: {
    nixosConfigurations.gate = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        warp.nixosModules.warp
        ({
          services.postgresql = {
            enable = true;
            ensureDatabases = [ "warp" ];
            ensureUsers = [{
              name = "warp";
              ensureDBOwnership = true;
            }];
          };

          services.warp = {
            enable = true;
            databaseUrl = "postgresql:///warp?host=/run/postgresql";
            environmentFile = "/run/secrets/warp.env";
            bind = "127.0.0.1:8080";
            internalBind = "127.0.0.1:9090";
            adminBind = "127.0.0.1:9091";
            deploymentRelayMode = "custom";
            autoMigrate = true;

            edge = {
              enable = true;
              environmentFile = "/run/secrets/warp-edge.env";
              controlUrl = "http://127.0.0.1:8080";
              httpsBind = "0.0.0.0:443";
              metricsBind = "127.0.0.1:9092";
              certFile = "/var/lib/acme/wildcard/fullchain.pem";
              keyFile = "/var/lib/acme/wildcard/key.pem";
            };

            relay = {
              enable = true;
              environmentFile = "/run/secrets/warp-relay.env";
              httpsBind = "0.0.0.0:3340";
              metricsBind = "127.0.0.1:9093";
            };
          };
        })
      ];
    };
  };
}
```

## Module Options Reference

| Option | Default | Purpose |
| --- | --- | --- |
| `services.warp.enable` | `false` | Enable the control plane service |
| `services.warp.package` | `self.packages.<sys>.warp` | Package providing `bin/warp` |
| `services.warp.user` / `group` | `"warp"` | System user/group owning state directories |
| `services.warp.databaseUrl` | `"postgresql:///warp?host=/run/postgresql"` | PostgreSQL connection URL |
| `services.warp.environmentFile` | `null` | File containing `WARP_SERVICE_SECRET`, `WARP_AUDIT_HMAC_KEY`, `WARP_POLICY_KEY` |
| `services.warp.bind` | `"127.0.0.1:8080"` | Public control plane HTTP/WebSocket bind |
| `services.warp.internalBind` | `"127.0.0.1:9090"` | Internal `/metrics` and `/ready` bind |
| `services.warp.adminBind` | `"127.0.0.1:9091"` | HMAC-protected `/internal/v1` bind |
| `services.warp.deploymentRelayMode` | `"n0"` | `"n0"`, `"custom"`, or `"disabled"` |
| `services.warp.autoMigrate` | `true` | Run `warp admin db migrate` before `warp serve` |
| `services.warp.edge.*` | disabled | Public HTTPS edge (`environmentFile`, `controlUrl`, `httpsBind`, `metricsBind`, `certFile`, `keyFile`) |
| `services.warp.relay.*` | disabled | Connectivity relay (`environmentFile`, `httpBind`, `httpsBind`, `metricsBind`) |
