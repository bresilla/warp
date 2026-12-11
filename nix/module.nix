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
  tomlFormat = pkgs.formats.toml { };
  generatedConfigFile =
    if cfg.configFile != null then
      cfg.configFile
    else if cfg.settings != { } then
      tomlFormat.generate "warp-server.toml" cfg.settings
    else
      null;
  notInNixStore = p: !(lib.hasPrefix "/nix/store/" p);
  systemdHardening = {
    NoNewPrivileges = true;
    PrivateTmp = true;
    ProtectSystem = "strict";
    ProtectHome = true;
    PrivateDevices = true;
    ProtectKernelTunables = true;
    ProtectKernelModules = true;
    ProtectControlGroups = true;
    CapabilityBoundingSet = "";
    LockPersonality = true;
    RestrictRealtime = true;
    RestrictNamespaces = true;
    UMask = "0077";
  };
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
      default = "sqlite:///var/lib/warp/warp.db?mode=rwc";
      description = "SQLite database path or URL.";
    };

    environmentFile = lib.mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Host path to EnvironmentFile with WARP_SERVICE_SECRET, WARP_AUDIT_HMAC_KEY, and WARP_POLICY_KEY.";
    };

    configFile = lib.mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Optional host path to TOML server configuration file (supports [auth.token] and [auth.proxy]).";
    };

    settings = lib.mkOption {
      type = tomlFormat.type;
      default = { };
      description = "Structured TOML server settings (e.g. auth.token and auth.proxy) used when configFile is null.";
    };

    credentials = lib.mkOption {
      type = types.attrsOf types.str;
      default = { };
      description = "systemd LoadCredential entries (name -> host path) exposed under /run/credentials/warp.service/<name>.";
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
      description = "Run embedded SQLite migrations before starting warp serve.";
    };

    edge = {
      enable = lib.mkEnableOption "Warp public HTTPS edge terminator";

      environmentFile = lib.mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Host path to EnvironmentFile with WARP_EDGE_TOKEN.";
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
        type = types.nullOr types.str;
        default = null;
        description = "Host path to TLS private key PEM for wildcard tunnels.";
      };
    };

    relay = {
      enable = lib.mkEnableOption "Warp connectivity relay";

      environmentFile = lib.mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Host path to EnvironmentFile with WARP_RELAY_TOKEN and optional IROH_RELAY_ACCESS_TOKEN.";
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

      tlsCert = lib.mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Host path to TLS certificate PEM for relay HTTPS/QUIC.";
      };

      tlsKey = lib.mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Host path to TLS private key PEM for relay HTTPS/QUIC.";
      };

      configFile = lib.mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Optional host path to TOML relay configuration file.";
      };

      controlUrl = lib.mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Optional control plane URL for relay registration and heartbeat.";
      };

      relayUrl = lib.mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Optional public relay URL advertised to the control plane.";
      };
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.environmentFile == null || notInNixStore cfg.environmentFile;
        message = "services.warp.environmentFile must not be a /nix/store/ path";
      }
      {
        assertion = cfg.configFile == null || notInNixStore cfg.configFile;
        message = "services.warp.configFile must not be a /nix/store/ path";
      }
      {
        assertion = lib.all notInNixStore (lib.attrValues cfg.credentials);
        message = "services.warp.credentials values must not be /nix/store/ paths";
      }
      {
        assertion = cfg.edge.environmentFile == null || notInNixStore cfg.edge.environmentFile;
        message = "services.warp.edge.environmentFile must not be a /nix/store/ path";
      }
      {
        assertion = cfg.edge.keyFile == null || notInNixStore cfg.edge.keyFile;
        message = "services.warp.edge.keyFile must not be a /nix/store/ path";
      }
      {
        assertion = cfg.relay.environmentFile == null || notInNixStore cfg.relay.environmentFile;
        message = "services.warp.relay.environmentFile must not be a /nix/store/ path";
      }
      {
        assertion = cfg.relay.tlsKey == null || notInNixStore cfg.relay.tlsKey;
        message = "services.warp.relay.tlsKey must not be a /nix/store/ path";
      }
      {
        assertion = cfg.relay.configFile == null || notInNixStore cfg.relay.configFile;
        message = "services.warp.relay.configFile must not be a /nix/store/ path";
      }
    ];

    users.users.${cfg.user} = lib.mkIf (cfg.user == "warp") {
      isSystemUser = true;
      group = cfg.group;
      home = "/var/lib/warp";
    };

    users.groups.${cfg.group} = lib.mkIf (cfg.group == "warp") { };

    environment.systemPackages = [ cfg.package ];

    systemd.services.warp-migrate = lib.mkIf cfg.autoMigrate {
      description = "Warp database migrations";
      wantedBy = [ "multi-user.target" ];
      environment =
        {
          DATABASE_URL = cfg.databaseUrl;
        }
        // lib.optionalAttrs (generatedConfigFile != null) {
          WARP_SERVER_CONFIG = toString generatedConfigFile;
        };
      serviceConfig = systemdHardening // {
        Type = "oneshot";
        RemainAfterExit = true;
        User = cfg.user;
        Group = cfg.group;
        StateDirectory = "warp";
        StateDirectoryMode = "0750";
        ExecStart = "${lib.escapeShellArg warpBin} admin db migrate";
      };
    };

    systemd.services.warp = {
      description = "Warp control plane";
      after = [ "network-online.target" ]
        ++ lib.optional cfg.autoMigrate "warp-migrate.service";
      wants = [ "network-online.target" ];
      requires = lib.optional cfg.autoMigrate "warp-migrate.service";
      wantedBy = [ "multi-user.target" ];
      environment =
        {
          DATABASE_URL = cfg.databaseUrl;
          WARP_BIND = cfg.bind;
          WARP_INTERNAL_BIND = cfg.internalBind;
          WARP_ADMIN_BIND = cfg.adminBind;
          WARP_POLICY_KEY_PATH = "/var/lib/warp/policy.key";
          WARP_DEPLOYMENT_RELAY_MODE = cfg.deploymentRelayMode;
          WARP_JSON_LOGS = "true";
        }
        // lib.optionalAttrs (generatedConfigFile != null) {
          WARP_SERVER_CONFIG = toString generatedConfigFile;
        };
      serviceConfig = systemdHardening // {
        User = cfg.user;
        Group = cfg.group;
        StateDirectory = "warp";
        StateDirectoryMode = "0750";
        EnvironmentFile = lib.optional (cfg.environmentFile != null) cfg.environmentFile;
        LoadCredential = lib.mapAttrsToList (name: path: "${name}:${path}") cfg.credentials;
        ExecStart =
          if generatedConfigFile != null then
            "${lib.escapeShellArg warpBin} serve --config ${lib.escapeShellArg (toString generatedConfigFile)}"
          else
            "${lib.escapeShellArg warpBin} serve";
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
      serviceConfig = systemdHardening // {
        AmbientCapabilities = [ "CAP_NET_BIND_SERVICE" ];
        CapabilityBoundingSet = [ "CAP_NET_BIND_SERVICE" ];
        User = cfg.user;
        Group = cfg.group;
        StateDirectory = "warp-edge";
        StateDirectoryMode = "0750";
        EnvironmentFile = lib.optional (cfg.edge.environmentFile != null) cfg.edge.environmentFile;
        ExecStart = lib.concatStringsSep " " (
          [ "${lib.escapeShellArg warpBin} edge run" ]
          ++ lib.optionals (cfg.edge.certFile != null) [
            "--cert"
            (lib.escapeShellArg (toString cfg.edge.certFile))
          ]
          ++ lib.optionals (cfg.edge.keyFile != null) [
            "--key"
            (lib.escapeShellArg cfg.edge.keyFile)
          ]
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
        }
        // lib.optionalAttrs (cfg.relay.controlUrl != null) {
          WARP_CONTROL_URL = cfg.relay.controlUrl;
        }
        // lib.optionalAttrs (cfg.relay.relayUrl != null) {
          WARP_RELAY_URL = cfg.relay.relayUrl;
        };
      serviceConfig = systemdHardening // {
        AmbientCapabilities = [ "CAP_NET_BIND_SERVICE" ];
        CapabilityBoundingSet = [ "CAP_NET_BIND_SERVICE" ];
        User = cfg.user;
        Group = cfg.group;
        EnvironmentFile = lib.optional (cfg.relay.environmentFile != null) cfg.relay.environmentFile;
        ExecStart = lib.concatStringsSep " " (
          [ "${lib.escapeShellArg warpBin} relay run" ]
          ++ lib.optionals (cfg.relay.configFile != null) [
            "--config"
            (lib.escapeShellArg cfg.relay.configFile)
          ]
          ++ lib.optionals (cfg.relay.tlsCert != null) [
            "--tls-cert"
            (lib.escapeShellArg cfg.relay.tlsCert)
          ]
          ++ lib.optionals (cfg.relay.tlsKey != null) [
            "--tls-key"
            (lib.escapeShellArg cfg.relay.tlsKey)
          ]
        );
        Restart = "on-failure";
        RestartSec = "5s";
      };
    };
  };
}
