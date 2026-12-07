self:
{
  lib,
  pkgs,
  config,
  ...
}:

let
  inherit (lib) types;
  cfg = config.services.warp;
  warpBin = "${cfg.package}/bin/warp";
in
{
  options.services.warp = {
    enable = lib.mkEnableOption "Warp control plane and optional edge/relay services";

    package = lib.mkOption {
      type = types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.warp;
      description = "Package containing the unified warp binary.";
    };

    user = lib.mkOption {
      type = types.str;
      default = "warp";
      description = "System user running Warp services.";
    };

    group = lib.mkOption {
      type = types.str;
      default = "warp";
      description = "System group running Warp services.";
    };

    databaseUrl = lib.mkOption {
      type = types.str;
      default = "postgresql:///warp?host=/run/postgresql";
      description = "PostgreSQL connection URL.";
    };

    environmentFile = lib.mkOption {
      type = types.nullOr types.path;
      default = null;
      description = "EnvironmentFile with WARP_SERVICE_SECRET, WARP_AUDIT_HMAC_KEY, and WARP_POLICY_KEY.";
    };

    bind = lib.mkOption {
      type = types.str;
      default = "127.0.0.1:8080";
      description = "Control plane HTTP/WebSocket listen address.";
    };

    internalBind = lib.mkOption {
      type = types.str;
      default = "127.0.0.1:9090";
      description = "Internal metrics and readiness listen address.";
    };

    adminBind = lib.mkOption {
      type = types.str;
      default = "127.0.0.1:9091";
      description = "Internal HMAC admin API listen address.";
    };

    deploymentRelayMode = lib.mkOption {
      type = types.enum [ "n0" "custom" "disabled" ];
      default = "n0";
      description = "Deployment-wide connectivity relay mode.";
    };

    autoMigrate = lib.mkOption {
      type = types.bool;
      default = true;
      description = "Run embedded PostgreSQL migrations before starting warp serve.";
    };

    edge = {
      enable = lib.mkEnableOption "Warp public HTTPS edge terminator";

      environmentFile = lib.mkOption {
        type = types.nullOr types.path;
        default = null;
        description = "EnvironmentFile with WARP_EDGE_TOKEN.";
      };

      controlUrl = lib.mkOption {
        type = types.str;
        default = "http://127.0.0.1:8080";
        description = "Control plane URL used by the edge.";
      };

      httpsBind = lib.mkOption {
        type = types.str;
        default = "127.0.0.1:8443";
        description = "HTTPS listen address for public tunnel termination.";
      };

      metricsBind = lib.mkOption {
        type = types.str;
        default = "127.0.0.1:9092";
        description = "Edge metrics listen address.";
      };

      certFile = lib.mkOption {
        type = types.nullOr types.path;
        default = null;
        description = "TLS certificate PEM path for wildcard tunnels.";
      };

      keyFile = lib.mkOption {
        type = types.nullOr types.path;
        default = null;
        description = "TLS private key PEM path for wildcard tunnels.";
      };
    };

    relay = {
      enable = lib.mkEnableOption "Warp connectivity relay";

      environmentFile = lib.mkOption {
        type = types.nullOr types.path;
        default = null;
        description = "EnvironmentFile with WARP_RELAY_TOKEN and optional IROH_RELAY_ACCESS_TOKEN.";
      };

      httpBind = lib.mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Plaintext HTTP relay bind address.";
      };

      httpsBind = lib.mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "HTTPS relay bind address.";
      };

      metricsBind = lib.mkOption {
        type = types.str;
        default = "127.0.0.1:9093";
        description = "Relay Prometheus metrics bind address.";
      };
    };
  };

  config = lib.mkIf cfg.enable {
    users.users.${cfg.user} = lib.mkIf (cfg.user == "warp") {
      isSystemUser = true;
      group = cfg.group;
      home = "/var/lib/warp";
    };

    users.groups.${cfg.group} = lib.mkIf (cfg.group == "warp") { };

    environment.systemPackages = [ cfg.package ];

    systemd.services.warp-migrate = lib.mkIf cfg.autoMigrate {
      description = "Warp database migrations";
      after = [ "postgresql.service" ];
      requires = [ "postgresql.service" ];
      wantedBy = [ "multi-user.target" ];
      environment.DATABASE_URL = cfg.databaseUrl;
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        User = cfg.user;
        Group = cfg.group;
        ExecStart = "${warpBin} admin db migrate";
      };
    };

    systemd.services.warp = {
      description = "Warp control plane";
      after = [ "network-online.target" "postgresql.service" ]
        ++ lib.optional cfg.autoMigrate "warp-migrate.service";
      wants = [ "network-online.target" ];
      requires = [ "postgresql.service" ]
        ++ lib.optional cfg.autoMigrate "warp-migrate.service";
      wantedBy = [ "multi-user.target" ];
      environment = {
        DATABASE_URL = cfg.databaseUrl;
        WARP_BIND = cfg.bind;
        WARP_INTERNAL_BIND = cfg.internalBind;
        WARP_ADMIN_BIND = cfg.adminBind;
        WARP_POLICY_KEY_PATH = "/var/lib/warp/policy.key";
        WARP_DEPLOYMENT_RELAY_MODE = cfg.deploymentRelayMode;
        WARP_JSON_LOGS = "true";
      };
      serviceConfig = {
        User = cfg.user;
        Group = cfg.group;
        StateDirectory = "warp";
        StateDirectoryMode = "0750";
        EnvironmentFile = lib.optional (cfg.environmentFile != null) cfg.environmentFile;
        ExecStart = "${warpBin} serve";
        Restart = "on-failure";
        RestartSec = "5s";
      };
    };

    systemd.services.warp-edge = lib.mkIf cfg.edge.enable {
      description = "Warp public edge";
      after = [ "network-online.target" "warp.service" ];
      wants = [ "network-online.target" "warp.service" ];
      wantedBy = [ "multi-user.target" ];
      environment = {
        CONTROL_PLANE_URL = cfg.edge.controlUrl;
        WARP_EDGE_HTTPS_BIND = cfg.edge.httpsBind;
        WARP_EDGE_METRICS_BIND = cfg.edge.metricsBind;
        WARP_EDGE_STATE_DIR = "/var/lib/warp-edge";
        WARP_JSON_LOGS = "true";
      };
      serviceConfig = {
        User = cfg.user;
        Group = cfg.group;
        StateDirectory = "warp-edge";
        StateDirectoryMode = "0750";
        EnvironmentFile = lib.optional (cfg.edge.environmentFile != null) cfg.edge.environmentFile;
        ExecStart = lib.concatStringsSep " " (
          [ "${warpBin} edge run" ]
          ++ lib.optionals (cfg.edge.certFile != null) [ "--cert ${cfg.edge.certFile}" ]
          ++ lib.optionals (cfg.edge.keyFile != null) [ "--key ${cfg.edge.keyFile}" ]
        );
        Restart = "on-failure";
        RestartSec = "5s";
      };
    };

    systemd.services.warp-relay = lib.mkIf cfg.relay.enable {
      description = "Warp connectivity relay";
      after = [ "network-online.target" "warp.service" ];
      wants = [ "network-online.target" "warp.service" ];
      wantedBy = [ "multi-user.target" ];
      environment =
        {
          WARP_RELAY_METRICS_BIND = cfg.relay.metricsBind;
        }
        // lib.optionalAttrs (cfg.relay.httpBind != null) {
          WARP_RELAY_HTTP_BIND = cfg.relay.httpBind;
        }
        // lib.optionalAttrs (cfg.relay.httpsBind != null) {
          WARP_RELAY_HTTPS_BIND = cfg.relay.httpsBind;
        };
      serviceConfig = {
        User = cfg.user;
        Group = cfg.group;
        EnvironmentFile = lib.optional (cfg.relay.environmentFile != null) cfg.relay.environmentFile;
        ExecStart = "${warpBin} relay run";
        Restart = "on-failure";
        RestartSec = "5s";
      };
    };
  };
}
