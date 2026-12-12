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
  jsonFormat = pkgs.formats.json { };
  rawSettingsConfig = tomlFormat.generate "warp-server-raw.toml" cfg.settings;
  checkedSettingsConfig =
    pkgs.runCommand "warp-server.toml" { } ''
      ${lib.escapeShellArg warpBin} check-config --config ${rawSettingsConfig}
      cp ${rawSettingsConfig} $out
    '';
  generatedConfigFile =
    if cfg.configFile != null then
      cfg.configFile
    else if cfg.settings != { } then
      checkedSettingsConfig
    else
      null;
  warpAdminWrapper = pkgs.writeShellScriptBin "warp-admin" ''
    exec /run/current-system/sw/bin/systemd-run \
      --wait --pipe --collect --quiet \
      -p User=${lib.escapeShellArg cfg.user} \
      -p Group=${lib.escapeShellArg cfg.group} \
      -p ReadWritePaths=/var/lib/warp \
      -E DATABASE_URL=${lib.escapeShellArg cfg.databaseUrl} \
      ${lib.optionalString (generatedConfigFile != null) ''
        -E WARP_SERVER_CONFIG=${lib.escapeShellArg (toString generatedConfigFile)} \
      ''} \
      ${lib.optionalString (cfg.environmentFile != null) ''
        -p EnvironmentFile=${lib.escapeShellArg cfg.environmentFile} \
      ''} \
      ${lib.concatMapStringsSep " " (c: "-p LoadCredential=${lib.escapeShellArg c}") (lib.mapAttrsToList (name: path: "${name}:${path}") cfg.credentials)} \
      ${lib.escapeShellArg warpBin} admin "$@"
  '';
  agentDeclarativeConfig = jsonFormat.generate "warp-agent.json" {
    control_url = cfg.agent.controlUrl;
    serves = cfg.agent.serves;
    dns_records = cfg.agent.dnsRecords;
  };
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
      description = "Optional host path to TOML server configuration file (supports [auth.token], [auth.proxy], [tls], and [storage.s3]).";
    };

    settings = lib.mkOption {
      type = tomlFormat.type;
      default = { };
      description = "Structured TOML server settings validated at build time via `warp check-config` when configFile is null.";
    };

    credentials = lib.mkOption {
      type = types.attrsOf types.str;
      default = { };
      description = "systemd LoadCredential entries (name -> host path) exposed under $CREDENTIALS_DIRECTORY/<name>.";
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

      credentials = lib.mkOption {
        type = types.attrsOf types.str;
        default = { };
        description = "systemd LoadCredential entries (name -> host path) for warp-edge.";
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

      acmeEmail = lib.mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Optional contact email for ACME HTTP-01 provisioning and background renewal.";
      };

      acmeDomain = lib.mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Optional comma-separated hostnames for ACME HTTP-01 TLS.";
      };

      acmeStaging = lib.mkOption {
        type = types.bool;
        default = false;
        description = "Use ACME staging directory.";
      };

      forwardAuth = {
        url = lib.mkOption {
          type = types.nullOr types.str;
          default = null;
          description = "Optional external HTTP forward_auth URL (enables HTTP-aware reverse proxy mode).";
        };

        copyHeaders = lib.mkOption {
          type = types.listOf types.str;
          default = [
            "X-Forwarded-Preferred-Username"
            "X-Forwarded-User"
            "X-Forwarded-Groups"
            "X-Proxy-Secret"
          ];
          description = "Response headers copied from forward_auth 2xx replies onto upstream requests.";
        };

        sharedSecretFile = lib.mkOption {
          type = types.nullOr types.str;
          default = null;
          description = "Optional host or $CREDENTIALS_DIRECTORY secret file injected as X-Proxy-Secret.";
        };

        loginRedirect = lib.mkOption {
          type = types.nullOr types.str;
          default = null;
          description = "Optional login redirect URL for browser 401 responses.";
        };

        jwksUrl = lib.mkOption {
          type = types.nullOr types.str;
          default = null;
          description = "Optional PQ JWKS URL for local Bearer JWT verification on edge routes.";
        };

        jwksIssuer = lib.mkOption {
          type = types.nullOr types.str;
          default = null;
          description = "Optional expected JWT issuer for local edge verification.";
        };

        jwksAudience = lib.mkOption {
          type = types.nullOr types.str;
          default = null;
          description = "Optional expected JWT audience for local edge verification.";
        };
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

    agent = {
      enable = lib.mkEnableOption "Warp mesh agent daemon";

      controlUrl = lib.mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Control plane URL for the mesh agent.";
      };

      environmentFile = lib.mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Optional host path to EnvironmentFile for warp-agent.";
      };

      interface = lib.mkOption {
        type = types.str;
        default = "warp0";
        description = "TUN interface name used by the mesh agent.";
      };

      metricsBind = lib.mkOption {
        type = types.str;
        default = "127.0.0.1:9100";
        description = "Agent metrics listen address.";
      };

      serves = lib.mkOption {
        type = types.attrsOf (
          types.submodule {
            options = {
              target = lib.mkOption {
                type = types.str;
                description = "Local upstream target address (host:port) exposed over the mesh.";
              };
              acl = lib.mkOption {
                type = types.str;
                default = "all_peers";
                description = "Access policy mode for peers connecting to this serve.";
              };
              tls = lib.mkOption {
                type = types.bool;
                default = false;
                description = "Enable TLS termination for this mesh serve.";
              };
            };
          }
        );
        default = { };
        description = "Declarative private mesh services served by this agent.";
      };

      dnsRecords = lib.mkOption {
        type = types.attrsOf types.str;
        default = { };
        description = "Declarative mesh DNS records (hostname -> target address).";
      };
    };
  };

  config = lib.mkMerge [
    (lib.mkIf (cfg.enable || cfg.agent.enable) {
      users.users.${cfg.user} = lib.mkIf (cfg.user == "warp") {
        isSystemUser = true;
        group = cfg.group;
        home = "/var/lib/warp";
      };

      users.groups.${cfg.group} = lib.mkIf (cfg.group == "warp") { };
    })

    (lib.mkIf cfg.enable {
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
          assertion = lib.all notInNixStore (lib.attrValues cfg.edge.credentials);
          message = "services.warp.edge.credentials values must not be /nix/store/ paths";
        }
        {
          assertion = cfg.edge.keyFile == null || notInNixStore cfg.edge.keyFile;
          message = "services.warp.edge.keyFile must not be a /nix/store/ path";
        }
        {
          assertion =
            cfg.edge.forwardAuth.sharedSecretFile == null
            || notInNixStore cfg.edge.forwardAuth.sharedSecretFile;
          message = "services.warp.edge.forwardAuth.sharedSecretFile must not be a /nix/store/ path";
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

      environment.systemPackages = [
        cfg.package
        warpAdminWrapper
      ];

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
          EnvironmentFile = lib.optional (cfg.environmentFile != null) cfg.environmentFile;
          LoadCredential = lib.mapAttrsToList (name: path: "${name}:${path}") cfg.credentials;
          ExecStart = "${lib.escapeShellArg warpBin} admin db migrate";
        };
      };

      systemd.services.warp = {
        description = "Warp control plane";
        after = [ "network-online.target" ] ++ lib.optional cfg.autoMigrate "warp-migrate.service";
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
            WARP_LOG_FORMAT = "json";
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
        after = [
          "network-online.target"
          "warp.service"
        ];
        wants = [
          "network-online.target"
          "warp.service"
        ];
        wantedBy = [ "multi-user.target" ];
        environment =
          {
            CONTROL_PLANE_URL = cfg.edge.controlUrl;
            WARP_EDGE_HTTPS_BIND = cfg.edge.httpsBind;
            WARP_EDGE_METRICS_BIND = cfg.edge.metricsBind;
            WARP_EDGE_STATE_DIR = "/var/lib/warp-edge";
            WARP_LOG_FORMAT = "json";
            WARP_JSON_LOGS = "true";
          }
          // lib.optionalAttrs (cfg.edge.acmeEmail != null) {
            WARP_EDGE_ACME_EMAIL = cfg.edge.acmeEmail;
          }
          // lib.optionalAttrs (cfg.edge.acmeDomain != null) {
            WARP_EDGE_ACME_DOMAIN = cfg.edge.acmeDomain;
          }
          // lib.optionalAttrs cfg.edge.acmeStaging {
            WARP_EDGE_ACME_STAGING = "true";
          }
          // lib.optionalAttrs (cfg.edge.forwardAuth.url != null) {
            WARP_EDGE_FORWARD_AUTH_URL = cfg.edge.forwardAuth.url;
            WARP_EDGE_FORWARD_AUTH_COPY_HEADERS = lib.concatStringsSep "," cfg.edge.forwardAuth.copyHeaders;
          }
          // lib.optionalAttrs (cfg.edge.forwardAuth.sharedSecretFile != null) {
            WARP_EDGE_FORWARD_AUTH_SECRET_FILE = cfg.edge.forwardAuth.sharedSecretFile;
          }
          // lib.optionalAttrs (cfg.edge.forwardAuth.loginRedirect != null) {
            WARP_EDGE_FORWARD_AUTH_LOGIN_REDIRECT = cfg.edge.forwardAuth.loginRedirect;
          }
          // lib.optionalAttrs (cfg.edge.forwardAuth.jwksUrl != null) {
            WARP_EDGE_JWKS_URL = cfg.edge.forwardAuth.jwksUrl;
          }
          // lib.optionalAttrs (cfg.edge.forwardAuth.jwksIssuer != null) {
            WARP_EDGE_JWKS_ISSUER = cfg.edge.forwardAuth.jwksIssuer;
          }
          // lib.optionalAttrs (cfg.edge.forwardAuth.jwksAudience != null) {
            WARP_EDGE_JWKS_AUDIENCE = cfg.edge.forwardAuth.jwksAudience;
          };
        serviceConfig = systemdHardening // {
          AmbientCapabilities = [ "CAP_NET_BIND_SERVICE" ];
          CapabilityBoundingSet = [ "CAP_NET_BIND_SERVICE" ];
          User = cfg.user;
          Group = cfg.group;
          StateDirectory = "warp-edge";
          StateDirectoryMode = "0750";
          EnvironmentFile = lib.optional (cfg.edge.environmentFile != null) cfg.edge.environmentFile;
          LoadCredential = lib.mapAttrsToList (name: path: "${name}:${path}") cfg.edge.credentials;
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
        after = [
          "network-online.target"
          "warp.service"
        ];
        wants = [
          "network-online.target"
          "warp.service"
        ];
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
    })

    (lib.mkIf cfg.agent.enable {
      assertions = [
        {
          assertion = cfg.agent.environmentFile == null || notInNixStore cfg.agent.environmentFile;
          message = "services.warp.agent.environmentFile must not be a /nix/store/ path";
        }
      ];

      environment.systemPackages = [ cfg.package ];

      environment.etc."warp/agent.json".source = agentDeclarativeConfig;

      systemd.services.warp-agent = {
        description = "Warp mesh agent daemon";
        after = [ "network-online.target" ];
        wants = [ "network-online.target" ];
        wantedBy = [ "multi-user.target" ];
        environment =
          {
            WARP_STATE_DIR = "/var/lib/warp-agent";
            WARP_IFNAME = cfg.agent.interface;
            WARP_METRICS_BIND = cfg.agent.metricsBind;
            WARP_AGENT_CONFIG = "/etc/warp/agent.json";
            WARP_LOG_FORMAT = "json";
            WARP_JSON_LOGS = "true";
          }
          // lib.optionalAttrs (cfg.agent.controlUrl != null) {
            WARP_CONTROL_URL = cfg.agent.controlUrl;
          };
        serviceConfig = {
          NoNewPrivileges = true;
          PrivateTmp = true;
          ProtectSystem = "strict";
          ProtectHome = true;
          ProtectKernelModules = true;
          ProtectControlGroups = true;
          AmbientCapabilities = [
            "CAP_NET_ADMIN"
            "CAP_NET_BIND_SERVICE"
          ];
          CapabilityBoundingSet = [
            "CAP_NET_ADMIN"
            "CAP_NET_BIND_SERVICE"
          ];
          StateDirectory = "warp-agent";
          StateDirectoryMode = "0750";
          EnvironmentFile = lib.optional (cfg.agent.environmentFile != null) cfg.agent.environmentFile;
          ExecStart = "${lib.escapeShellArg warpBin} agent";
          Restart = "on-failure";
          RestartSec = "5s";
        };
      };
    })
  ];
}
