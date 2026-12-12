mod extended;

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::Engine;
use clap::{Args, Subcommand};
use ed25519_dalek::SigningKey;
use jiff::Timestamp;
use rand::RngExt;
use serde::Serialize;
use sqlx::SqlitePool;
use uuid::Uuid;

use crate::client::cli::server_config::write_private_file_atomic;
use crate::server::control::config::ServerFileConfig;
use crate::server::control::db::{connect_url, now_rfc3339, offset_rfc3339};
use crate::server::control::jwt::{
    HS512_MIN_KEY_LEN, ReadWriteAdmin, ServworksClaims, TokenAlg, TokenVerifier, WarpAccess,
    generate_hs512_key_b64, generate_mldsa65_keypair_b64, load_hmac_key_file,
    load_mldsa65_secret_file,
};
use crate::server::control::token_hash::hash_token;
use extended::{
    ApiKeyAdminCommand, ApiKeySummary, AuditLogSummary, CaAdminCommand, DomainAdminCommand,
    DomainSummary, GroupAdminCommand, HostnameRouteSummary, InternalCaSummary, NodeGroupSummary,
    OpsSnapshotSummary, PolicyAdminCommand, PolicyRuleSummary, PostureAdminCommand,
    PostureDefinitionSummary, PostureEvaluationSummary, RoleAdminCommand, RoleSummary,
    RouteAdminCommand, ServeAdminCommand, ServeSummary, SshAdminCommand, SshPolicySummary,
    SshSessionSummary, SubnetRouteSummary, TagAdminCommand, TagDefinitionSummary,
    TransferAdminCommand, TransferSummary, TunnelRuleSummary, UserAdminCommand, UserSummary,
};

pub const MIGRATIONS: &[(&str, &str)] = &[
    ("0001_init.sql", include_str!("../migrations/0001_init.sql")),
    (
        "0002_unified_auth.sql",
        include_str!("../migrations/0002_unified_auth.sql"),
    ),
    (
        "0003_s3_offload.sql",
        include_str!("../migrations/0003_s3_offload.sql"),
    ),
];

const SYSTEM_USER_ID: &str = "warp-system";
const DEFAULT_DATABASE_URL: &str = "sqlite:///var/lib/warp/warp.db?mode=rwc";

#[derive(Args, Debug)]
pub struct AdminArgs {
    /// SQLite database path or URL
    #[arg(long, env = "DATABASE_URL")]
    pub database_url: Option<String>,

    /// Optional server TOML config file (used by `admin token create`)
    #[arg(long, env = "WARP_SERVER_CONFIG", global = true)]
    pub config: Option<PathBuf>,

    /// Emit machine-readable JSON output
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: AdminCommand,
}

#[derive(Subcommand, Debug)]
pub enum AdminCommand {
    /// Database schema management
    Db {
        #[command(subcommand)]
        command: DbCommand,
    },
    /// Generate cryptographic secrets for a Warp deployment
    GenKey,
    /// Summary counts across the control plane
    Stats,
    /// Full control-plane inventory snapshot
    Snapshot,
    /// Manage organizations
    Org {
        #[command(subcommand)]
        command: OrgCommand,
    },
    /// Manage overlay networks
    Network {
        #[command(subcommand)]
        command: NetworkCommand,
    },
    /// Manage public edge nodes
    Edge {
        #[command(subcommand)]
        command: EdgeAdminCommand,
    },
    /// Manage connectivity relays
    Relay {
        #[command(subcommand)]
        command: RelayAdminCommand,
    },
    /// Manage enrolled devices
    Device {
        #[command(subcommand)]
        command: DeviceAdminCommand,
    },
    /// Inspect, create, or delete public tunnels and routing rules
    Tunnel {
        #[command(subcommand)]
        command: TunnelAdminCommand,
    },
    /// Manage subnet and internal hostname routes
    Route {
        #[command(subcommand)]
        command: RouteAdminCommand,
    },
    /// Manage private mesh serves
    Serve {
        #[command(subcommand)]
        command: ServeAdminCommand,
    },
    /// Manage SSH sessions and access policies
    Ssh {
        #[command(subcommand)]
        command: SshAdminCommand,
    },
    /// Manage peer file transfers
    Transfer {
        #[command(subcommand)]
        command: TransferAdminCommand,
    },
    /// Manage custom domains
    Domain {
        #[command(subcommand)]
        command: DomainAdminCommand,
    },
    /// Manage organization internal CAs
    Ca {
        #[command(subcommand)]
        command: CaAdminCommand,
    },
    /// Manage ACL policy rules
    Policy {
        #[command(subcommand)]
        command: PolicyAdminCommand,
    },
    /// Manage posture definitions and enforcement
    Posture {
        #[command(subcommand)]
        command: PostureAdminCommand,
    },
    /// Manage organization tag definitions
    Tag {
        #[command(subcommand)]
        command: TagAdminCommand,
    },
    /// Manage node groups
    Group {
        #[command(subcommand)]
        command: GroupAdminCommand,
    },
    /// Manage users
    User {
        #[command(subcommand)]
        command: UserAdminCommand,
    },
    /// Manage organization roles
    Role {
        #[command(subcommand)]
        command: RoleAdminCommand,
    },
    /// Manage scoped API keys
    ApiKey {
        #[command(subcommand)]
        command: ApiKeyAdminCommand,
    },
    /// Manage post-quantum auth tokens and signing keys
    Token {
        #[command(subcommand)]
        command: TokenAdminCommand,
    },
    /// Manage device enrollment tokens
    EnrollToken {
        #[command(subcommand)]
        command: EnrollTokenAdminCommand,
    },
    /// Audit log utilities
    Audit {
        #[command(subcommand)]
        command: AuditAdminCommand,
    },
}

#[derive(Subcommand, Debug)]
pub enum DbCommand {
    /// Apply pending embedded SQLite migrations
    Migrate,
}

#[derive(Subcommand, Debug)]
pub enum OrgCommand {
    /// List organizations
    List,
    /// Create an organization
    Create {
        #[arg(long)]
        name: String,
        #[arg(long)]
        slug: String,
        #[arg(long)]
        id: Option<String>,
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        quick_enroll: bool,
    },
    /// Delete an organization by id or slug
    Delete { org: String },
}

#[derive(Subcommand, Debug)]
pub enum NetworkCommand {
    /// List networks
    List {
        #[arg(long)]
        org: Option<String>,
    },
    /// Create a network in an organization
    Create {
        #[arg(long)]
        org: String,
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "10.7.0.0/24")]
        cidr: String,
        #[arg(long, default_value_t = 1280)]
        mtu: i32,
        #[arg(long, default_value = "allow")]
        default_action: String,
    },
    /// Delete a network by UUID
    Delete { id: Uuid },
}

#[derive(Subcommand, Debug)]
pub enum EdgeAdminCommand {
    /// List registered edges
    List {
        #[arg(long)]
        org: Option<String>,
    },
    /// Create an edge and issue a one-time registration token
    Create {
        #[arg(long)]
        org: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        domain: String,
        #[arg(long, default_value = "unknown")]
        region: String,
        #[arg(long, default_value_t = 100)]
        capacity_limit: i32,
        #[arg(long, default_value_t = 60)]
        token_ttl_minutes: i64,
    },
    /// Issue a fresh one-time registration token for an edge
    Token {
        edge_id: Uuid,
        #[arg(long, default_value_t = 60)]
        ttl_minutes: i64,
    },
    /// Delete an edge by UUID
    Delete { id: Uuid },
}

#[derive(Subcommand, Debug)]
pub enum RelayAdminCommand {
    /// List connectivity relays
    List {
        #[arg(long)]
        org: Option<String>,
    },
    /// Create a relay and issue a one-time registration token
    Create {
        #[arg(long)]
        org: Option<String>,
        #[arg(long)]
        name: String,
        #[arg(long)]
        url: String,
        #[arg(long, default_value = "unknown")]
        region: String,
        #[arg(long, default_value_t = 60)]
        token_ttl_minutes: i64,
    },
    /// Issue a fresh one-time registration token for a relay
    Token {
        relay_id: Uuid,
        #[arg(long, default_value_t = 60)]
        ttl_minutes: i64,
    },
    /// Delete a relay by UUID
    Delete { id: Uuid },
}

#[derive(Subcommand, Debug)]
pub enum DeviceAdminCommand {
    /// List devices and network memberships
    List {
        #[arg(long)]
        org: Option<String>,
    },
    /// Activate pending memberships for a device
    Approve { endpoint_id: String },
    /// Suspend all memberships for a device
    Suspend { endpoint_id: String },
    /// Delete a device by endpoint_id
    Delete { endpoint_id: String },
    /// Attach a tag to a device
    TagAdd { endpoint_id: String, tag: String },
    /// Remove a tag from a device
    TagRemove { endpoint_id: String, tag: String },
    /// Set a key/value label on a device
    LabelSet {
        endpoint_id: String,
        key: String,
        value: String,
    },
    /// Delete a label key from a device
    LabelDelete { endpoint_id: String, key: String },
    /// Enable or disable exit-node routing on a device
    ExitNode {
        endpoint_id: String,
        #[arg(long, action = clap::ArgAction::Set)]
        enabled: bool,
    },
    /// Set peer file-send consent mode for a device
    SendConsent {
        endpoint_id: String,
        #[arg(long)]
        mode: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum TunnelAdminCommand {
    /// List tunnels
    List {
        #[arg(long)]
        org: Option<String>,
        #[arg(long)]
        active_only: bool,
    },
    /// Create a public tunnel for an endpoint
    Create {
        #[arg(long)]
        endpoint: String,
        #[arg(long)]
        local_port: i32,
        #[arg(long, default_value = "https")]
        protocol: String,
        #[arg(long)]
        subdomain: String,
        #[arg(long)]
        edge: Option<Uuid>,
        #[arg(long)]
        basic_auth_user: Option<String>,
        #[arg(long, default_value = "warp.local")]
        domain: String,
    },
    /// Delete a tunnel by UUID
    Delete { id: Uuid },
    /// Add a path or port routing rule to a tunnel
    RuleAdd {
        #[arg(long)]
        tunnel: Uuid,
        #[arg(long)]
        kind: String,
        #[arg(long = "match")]
        match_pattern: String,
        #[arg(long)]
        target_port: i32,
        #[arg(long, default_value_t = false)]
        strip_prefix: bool,
    },
    /// Delete a tunnel routing rule by UUID
    RuleDelete { id: Uuid },
}

#[derive(Subcommand, Debug)]
pub enum TokenAdminCommand {
    /// Generate an HS512 or ML-DSA-65 signing key
    Keygen {
        #[arg(long, default_value = "hs512")]
        alg: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Mint a signed PQ JWT and record its jti in auth_tokens
    Create {
        #[arg(long)]
        sub: String,
        #[arg(long, default_value = "admin-cli")]
        name: String,
        #[arg(long)]
        alg: Option<String>,
        #[arg(long, default_value = "30d")]
        ttl: String,
        #[arg(long, default_value_t = false)]
        admin: bool,
        #[arg(long = "org")]
        orgs: Vec<String>,
        #[arg(long = "network")]
        networks: Vec<String>,
        #[arg(long = "aud")]
        audiences: Vec<String>,
        #[arg(long)]
        issuer: Option<String>,
        #[arg(long)]
        key_file: Option<PathBuf>,
    },
    /// List recorded PQ auth tokens
    List {
        #[arg(long)]
        subject: Option<String>,
    },
    /// Revoke a token by jti (upserts a tombstone even for externally minted jtis)
    Revoke { jti: String },
}

#[derive(Subcommand, Debug)]
pub enum EnrollTokenAdminCommand {
    /// List enrollment tokens
    List {
        #[arg(long)]
        network: Option<Uuid>,
    },
    /// Create a single-use device enrollment token
    Create {
        #[arg(long)]
        network: Uuid,
        #[arg(long, default_value_t = 60)]
        ttl_minutes: i64,
        #[arg(long = "tag")]
        tags: Vec<String>,
    },
    /// Revoke an enrollment token by hash prefix or full hash
    Revoke { token_hash: String },
}

#[derive(Subcommand, Debug)]
pub enum AuditAdminCommand {
    /// Verify the HMAC hash chain for an organization
    Verify {
        #[arg(long)]
        org: String,
    },
}

#[derive(Debug, Serialize)]
pub struct GenKeyOutput {
    pub policy_key_base64: String,
    pub policy_pubkey_hex: String,
    pub service_secret_hex: String,
    pub audit_hmac_key_hex: String,
}

#[derive(Debug, Serialize)]
pub struct MigrateOutput {
    pub applied: Vec<String>,
    pub skipped: Vec<String>,
    pub total: usize,
}

#[derive(Debug, Serialize)]
pub struct ControlStats {
    pub organizations: i64,
    pub networks: i64,
    pub devices_total: i64,
    pub devices_online: i64,
    pub edges_total: i64,
    pub edges_healthy: i64,
    pub relays_total: i64,
    pub relays_healthy: i64,
    pub tunnels_total: i64,
    pub tunnels_active: i64,
    pub enrollment_tokens_active: i64,
    pub policies: i64,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct OrgSummary {
    pub id: String,
    pub name: String,
    pub slug: String,
    pub quick_enroll_enabled: bool,
    pub snapshot_version: i64,
    pub created_at: String,
}

#[derive(Debug, Serialize)]
pub struct NetworkSummary {
    pub id: Uuid,
    pub organization_id: String,
    pub name: String,
    pub cidr: String,
    pub mtu: i32,
    pub default_action: String,
    pub version: i64,
    pub created_at: String,
}

#[derive(sqlx::FromRow)]
struct NetworkRow {
    id: String,
    organization_id: String,
    name: String,
    cidr: String,
    mtu: i32,
    default_action: String,
    version: i64,
    created_at: String,
}

impl NetworkRow {
    fn into_summary(self) -> Result<NetworkSummary> {
        Ok(NetworkSummary {
            id: parse_uuid(&self.id)?,
            organization_id: self.organization_id,
            name: self.name,
            cidr: self.cidr,
            mtu: self.mtu,
            default_action: self.default_action,
            version: self.version,
            created_at: self.created_at,
        })
    }
}

#[derive(Debug, Serialize)]
pub struct EdgeSummary {
    pub id: Uuid,
    pub organization_id: String,
    pub name: String,
    pub kind: String,
    pub region: String,
    pub domain: String,
    pub public_ip: Option<String>,
    pub capacity_limit: i32,
    pub active_tunnels: i32,
    pub status: String,
    pub last_heartbeat_at: Option<String>,
    pub created_at: String,
}

#[derive(sqlx::FromRow)]
struct EdgeRow {
    id: String,
    organization_id: String,
    name: String,
    kind: String,
    region: String,
    domain: String,
    public_ip: Option<String>,
    capacity_limit: i32,
    active_tunnels: i32,
    status: String,
    last_heartbeat_at: Option<String>,
    created_at: String,
}

impl EdgeRow {
    fn into_summary(self) -> Result<EdgeSummary> {
        Ok(EdgeSummary {
            id: parse_uuid(&self.id)?,
            organization_id: self.organization_id,
            name: self.name,
            kind: self.kind,
            region: self.region,
            domain: self.domain,
            public_ip: self.public_ip,
            capacity_limit: self.capacity_limit,
            active_tunnels: self.active_tunnels,
            status: self.status,
            last_heartbeat_at: self.last_heartbeat_at,
            created_at: self.created_at,
        })
    }
}

#[derive(Debug, Serialize)]
pub struct RelaySummary {
    pub id: Uuid,
    pub organization_id: Option<String>,
    pub name: String,
    pub url: String,
    pub region: String,
    pub status: String,
    pub qad_enabled: bool,
    pub access_mode: String,
    pub last_heartbeat_at: Option<String>,
    pub created_at: String,
}

#[derive(sqlx::FromRow)]
struct RelayRow {
    id: String,
    organization_id: Option<String>,
    name: String,
    url: String,
    region: String,
    status: String,
    qad_enabled: bool,
    access_mode: String,
    last_heartbeat_at: Option<String>,
    created_at: String,
}

impl RelayRow {
    fn into_summary(self) -> Result<RelaySummary> {
        Ok(RelaySummary {
            id: parse_uuid(&self.id)?,
            organization_id: self.organization_id,
            name: self.name,
            url: self.url,
            region: self.region,
            status: self.status,
            qad_enabled: self.qad_enabled,
            access_mode: self.access_mode,
            last_heartbeat_at: self.last_heartbeat_at,
            created_at: self.created_at,
        })
    }
}

#[derive(Debug, Serialize)]
pub struct DeviceSummary {
    pub endpoint_id: String,
    pub organization_id: String,
    pub name: String,
    pub device_type: String,
    pub tenant_ipv6: String,
    pub public_ip: Option<String>,
    pub agent_connected: bool,
    pub last_seen: String,
    pub network_id: Option<Uuid>,
    pub assigned_ip: Option<String>,
    pub membership_status: Option<String>,
    pub tags: Vec<String>,
    pub labels: HashMap<String, String>,
    pub os: Option<String>,
    pub exit_node: bool,
    pub inactivity_ttl: Option<String>,
    pub send_consent: String,
}

#[derive(sqlx::FromRow)]
struct DeviceRow {
    endpoint_id: String,
    organization_id: String,
    name: String,
    device_type: String,
    tenant_ipv6: String,
    public_ip: Option<String>,
    agent_connected: bool,
    last_seen: String,
    network_id: Option<String>,
    assigned_ip: Option<String>,
    membership_status: Option<String>,
}

impl DeviceRow {
    fn into_summary(self) -> Result<DeviceSummary> {
        Ok(DeviceSummary {
            endpoint_id: self.endpoint_id,
            organization_id: self.organization_id,
            name: self.name,
            device_type: self.device_type,
            tenant_ipv6: self.tenant_ipv6,
            public_ip: self.public_ip,
            agent_connected: self.agent_connected,
            last_seen: self.last_seen,
            network_id: parse_opt_uuid(self.network_id)?,
            assigned_ip: self.assigned_ip,
            membership_status: self.membership_status,
            tags: Vec::new(),
            labels: HashMap::new(),
            os: None,
            exit_node: false,
            inactivity_ttl: None,
            send_consent: String::new(),
        })
    }
}

#[derive(Debug, Serialize)]
pub struct TunnelSummary {
    pub id: Uuid,
    pub organization_id: String,
    pub network_id: Uuid,
    pub endpoint_id: String,
    pub edge_id: Option<Uuid>,
    pub local_port: i32,
    pub protocol: String,
    pub subdomain: String,
    pub public_hostname: String,
    pub status: String,
    pub basic_auth_user: Option<String>,
    pub error_message: Option<String>,
    pub expires_at: Option<String>,
    pub created_at: String,
}

#[derive(sqlx::FromRow)]
struct TunnelRow {
    id: String,
    organization_id: String,
    network_id: String,
    endpoint_id: String,
    edge_id: Option<String>,
    local_port: i32,
    protocol: String,
    subdomain: String,
    public_hostname: String,
    status: String,
    basic_auth_user: Option<String>,
    error_message: Option<String>,
    expires_at: Option<String>,
    created_at: String,
}

impl TunnelRow {
    fn into_summary(self) -> Result<TunnelSummary> {
        Ok(TunnelSummary {
            id: parse_uuid(&self.id)?,
            organization_id: self.organization_id,
            network_id: parse_uuid(&self.network_id)?,
            endpoint_id: self.endpoint_id,
            edge_id: parse_opt_uuid(self.edge_id)?,
            local_port: self.local_port,
            protocol: self.protocol,
            subdomain: self.subdomain,
            public_hostname: self.public_hostname,
            status: self.status,
            basic_auth_user: self.basic_auth_user,
            error_message: self.error_message,
            expires_at: self.expires_at,
            created_at: self.created_at,
        })
    }
}

#[derive(Debug, Serialize)]
pub struct EnrollmentTokenSummary {
    pub token_hash: String,
    pub organization_id: String,
    pub network_id: Uuid,
    pub tags: Vec<String>,
    pub expires_at: String,
    pub used_at: Option<String>,
    pub created_at: String,
}

#[derive(sqlx::FromRow)]
struct EnrollmentTokenRow {
    token_hash: String,
    organization_id: String,
    network_id: String,
    tags: String,
    expires_at: String,
    used_at: Option<String>,
    created_at: String,
}

impl EnrollmentTokenRow {
    fn into_summary(self) -> Result<EnrollmentTokenSummary> {
        Ok(EnrollmentTokenSummary {
            token_hash: self.token_hash,
            organization_id: self.organization_id,
            network_id: parse_uuid(&self.network_id)?,
            tags: serde_json::from_str(&self.tags).unwrap_or_default(),
            expires_at: self.expires_at,
            used_at: self.used_at,
            created_at: self.created_at,
        })
    }
}

#[derive(Debug, Serialize)]
pub struct ControlSnapshot {
    pub stats: ControlStats,
    pub organizations: Vec<OrgSummary>,
    pub networks: Vec<NetworkSummary>,
    pub edges: Vec<EdgeSummary>,
    pub relays: Vec<RelaySummary>,
    pub devices: Vec<DeviceSummary>,
    pub tunnels: Vec<TunnelSummary>,
    pub tunnel_rules: Vec<TunnelRuleSummary>,
    pub serves: Vec<ServeSummary>,
    pub subnet_routes: Vec<SubnetRouteSummary>,
    pub hostname_routes: Vec<HostnameRouteSummary>,
    pub domains: Vec<DomainSummary>,
    pub internal_cas: Vec<InternalCaSummary>,
    pub ssh_sessions: Vec<SshSessionSummary>,
    pub ssh_policies: Vec<SshPolicySummary>,
    pub transfers: Vec<TransferSummary>,
    pub tags: Vec<TagDefinitionSummary>,
    pub node_groups: Vec<NodeGroupSummary>,
    pub posture_definitions: Vec<PostureDefinitionSummary>,
    pub posture_evaluations: Vec<PostureEvaluationSummary>,
    pub users: Vec<UserSummary>,
    pub roles: Vec<RoleSummary>,
    pub api_keys: Vec<ApiKeySummary>,
    pub audit_logs: Vec<AuditLogSummary>,
    pub enrollment_tokens: Vec<EnrollmentTokenSummary>,
    pub policies: Vec<PolicyRuleSummary>,
    pub ops: OpsSnapshotSummary,
}

#[derive(Debug, Serialize)]
pub struct IssuedToken {
    pub id: Uuid,
    pub token: String,
    pub token_hash: String,
    pub expires_at: String,
}

pub async fn run(args: AdminArgs) -> Result<()> {
    let json = args.json;
    let server_config_path = args.config.clone();
    if matches!(args.command, AdminCommand::GenKey) {
        let keys = generate_keys();
        if json {
            println!("{}", serde_json::to_string_pretty(&keys)?);
        } else {
            println!("WARP_POLICY_KEY={}", keys.policy_key_base64);
            println!("WARP_POLICY_PUBKEY={}", keys.policy_pubkey_hex);
            println!("WARP_SERVICE_SECRET={}", keys.service_secret_hex);
            println!("WARP_AUDIT_HMAC_KEY={}", keys.audit_hmac_key_hex);
        }
        return Ok(());
    }
    if let AdminCommand::Token {
        command: TokenAdminCommand::Keygen { alg, out },
    } = args.command
    {
        return run_token_keygen(&alg, out.as_deref(), json);
    }

    let database_url = args
        .database_url
        .unwrap_or_else(|| DEFAULT_DATABASE_URL.to_string());
    let pool = connect_url(&database_url)
        .await
        .context("connect to SQLite")?;

    match args.command {
        AdminCommand::GenKey => unreachable!(),
        AdminCommand::Db {
            command: DbCommand::Migrate,
        } => {
            let out = run_migrations(&pool).await?;
            print_output(json, &out, || {
                println!(
                    "migrations complete: {} applied, {} skipped ({} total)",
                    out.applied.len(),
                    out.skipped.len(),
                    out.total
                );
            })?;
        }
        AdminCommand::Stats => {
            let stats = query_stats(&pool).await?;
            print_output(json, &stats, || {
                println!("organizations: {}", stats.organizations);
                println!("networks:      {}", stats.networks);
                println!(
                    "devices:       {} ({} online)",
                    stats.devices_total, stats.devices_online
                );
                println!(
                    "edges:         {} ({} healthy)",
                    stats.edges_total, stats.edges_healthy
                );
                println!(
                    "relays:        {} ({} healthy)",
                    stats.relays_total, stats.relays_healthy
                );
                println!(
                    "tunnels:       {} ({} active)",
                    stats.tunnels_total, stats.tunnels_active
                );
                println!("tokens active: {}", stats.enrollment_tokens_active);
                println!("policies:      {}", stats.policies);
            })?;
        }
        AdminCommand::Snapshot => {
            let mut devices = list_devices(&pool, None).await?;
            extended::enrich_devices(&pool, &mut devices).await?;
            let snapshot = ControlSnapshot {
                stats: query_stats(&pool).await?,
                organizations: list_orgs(&pool).await?,
                networks: list_networks(&pool, None).await?,
                edges: list_edges(&pool, None).await?,
                relays: list_relays(&pool, None).await?,
                devices,
                tunnels: list_tunnels(&pool, None, false).await?,
                tunnel_rules: extended::list_tunnel_rules(&pool).await?,
                serves: extended::list_serves(&pool).await?,
                subnet_routes: extended::list_subnet_routes(&pool).await?,
                hostname_routes: extended::list_hostname_routes(&pool).await?,
                domains: extended::list_domains(&pool).await?,
                internal_cas: extended::list_internal_cas(&pool).await?,
                ssh_sessions: extended::list_ssh_sessions(&pool).await?,
                ssh_policies: extended::list_ssh_policies(&pool).await?,
                transfers: extended::list_transfers(&pool).await?,
                tags: extended::list_tags(&pool).await?,
                node_groups: extended::list_node_groups(&pool).await?,
                posture_definitions: extended::list_posture_definitions(&pool).await?,
                posture_evaluations: extended::list_posture_evaluations(&pool).await?,
                users: extended::list_users(&pool).await?,
                roles: extended::list_roles(&pool).await?,
                api_keys: extended::list_api_keys(&pool).await?,
                audit_logs: extended::list_audit_logs(&pool).await?,
                enrollment_tokens: list_tokens(&pool, None).await?,
                policies: extended::list_policies(&pool).await?,
                ops: extended::query_ops_summary(&pool).await?,
            };
            println!("{}", serde_json::to_string_pretty(&snapshot)?);
        }
        AdminCommand::Org { command } => run_org(&pool, command, json).await?,
        AdminCommand::Network { command } => run_network(&pool, command, json).await?,
        AdminCommand::Edge { command } => run_edge(&pool, command, json).await?,
        AdminCommand::Relay { command } => run_relay(&pool, command, json).await?,
        AdminCommand::Device { command } => run_device(&pool, command, json).await?,
        AdminCommand::Tunnel { command } => run_tunnel(&pool, command, json).await?,
        AdminCommand::Route { command } => extended::run_route(&pool, command, json).await?,
        AdminCommand::Serve { command } => extended::run_serve(&pool, command, json).await?,
        AdminCommand::Ssh { command } => extended::run_ssh(&pool, command, json).await?,
        AdminCommand::Transfer { command } => extended::run_transfer(&pool, command, json).await?,
        AdminCommand::Domain { command } => extended::run_domain(&pool, command, json).await?,
        AdminCommand::Ca { command } => extended::run_ca(&pool, command, json).await?,
        AdminCommand::Policy { command } => extended::run_policy(&pool, command, json).await?,
        AdminCommand::Posture { command } => extended::run_posture(&pool, command, json).await?,
        AdminCommand::Tag { command } => extended::run_tag(&pool, command, json).await?,
        AdminCommand::Group { command } => extended::run_group(&pool, command, json).await?,
        AdminCommand::User { command } => extended::run_user(&pool, command, json).await?,
        AdminCommand::Role { command } => extended::run_role(&pool, command, json).await?,
        AdminCommand::ApiKey { command } => extended::run_api_key(&pool, command, json).await?,
        AdminCommand::Token { command } => {
            run_auth_token(&pool, command, server_config_path.as_deref(), json).await?
        }
        AdminCommand::EnrollToken { command } => run_enroll_token(&pool, command, json).await?,
        AdminCommand::Audit {
            command: AuditAdminCommand::Verify { org },
        } => {
            let hmac_key = std::env::var("WARP_AUDIT_HMAC_KEY")
                .context("WARP_AUDIT_HMAC_KEY is required for audit verify")?;
            if hmac_key.len() < 32 {
                bail!("WARP_AUDIT_HMAC_KEY must be at least 32 characters");
            }
            let report =
                crate::server::audit::verify_org_chain(&pool, hmac_key.as_bytes(), &org).await?;
            let ok = report.error.is_none();
            if json {
                let payload = serde_json::json!({
                    "org": org,
                    "ok": ok,
                    "events_verified": report.events_verified,
                    "first_sequence": report.first_sequence,
                    "last_sequence": report.last_sequence,
                    "broken_at": report.broken_at,
                    "error": report.error,
                });
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else if let Some(err) = &report.error {
                eprintln!(
                    "Organization {org}: chain broken at {:?}: {err} ({} verified)",
                    report.broken_at, report.events_verified
                );
            } else {
                println!(
                    "Organization {org}: {} events verified",
                    report.events_verified
                );
            }
            if !ok {
                bail!("audit chain verification failed for organization {org}");
            }
        }
    }
    Ok(())
}

pub fn generate_keys() -> GenKeyOutput {
    let mut rng = rand::rng();
    let mut policy_bytes = [0u8; 32];
    let mut service_bytes = [0u8; 32];
    let mut audit_bytes = [0u8; 32];
    rng.fill(&mut policy_bytes);
    rng.fill(&mut service_bytes);
    rng.fill(&mut audit_bytes);

    let signing = SigningKey::from_bytes(&policy_bytes);
    GenKeyOutput {
        policy_key_base64: base64::engine::general_purpose::STANDARD.encode(policy_bytes),
        policy_pubkey_hex: hex::encode(signing.verifying_key().to_bytes()),
        service_secret_hex: hex::encode(service_bytes),
        audit_hmac_key_hex: hex::encode(audit_bytes),
    }
}

fn generate_secret_token(prefix: &str) -> String {
    let mut bytes = [0u8; 24];
    rand::rng().fill(&mut bytes);
    format!(
        "{prefix}_{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    )
}

fn parse_uuid(raw: &str) -> Result<Uuid> {
    Uuid::parse_str(raw).with_context(|| format!("invalid uuid in database: {raw}"))
}

fn parse_opt_uuid(raw: Option<String>) -> Result<Option<Uuid>> {
    raw.map(|s| parse_uuid(&s)).transpose()
}

async fn ensure_system_user(pool: &SqlitePool) -> Result<()> {
    sqlx::query(
        r#"INSERT INTO "user" (id, name, email, email_verified, role)
           VALUES ($1, 'Warp System', 'system@warp.local', 1, 'admin')
           ON CONFLICT (id) DO NOTHING"#,
    )
    .bind(SYSTEM_USER_ID)
    .execute(pool)
    .await
    .context("ensure system user")?;
    Ok(())
}

async fn resolve_org_id(pool: &SqlitePool, org: &str) -> Result<String> {
    let found: Option<(String,)> = sqlx::query_as(
        "SELECT id FROM organization WHERE (id = $1 OR slug = $1) AND deleted_at IS NULL LIMIT 1",
    )
    .bind(org)
    .fetch_optional(pool)
    .await?;
    found
        .map(|(id,)| id)
        .ok_or_else(|| anyhow::anyhow!("organization not found: {org}"))
}

pub async fn run_migrations(pool: &SqlitePool) -> Result<MigrateOutput> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS _warp_migrations (
             name TEXT PRIMARY KEY,
             applied_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
         )",
    )
    .execute(pool)
    .await
    .context("create _warp_migrations table")?;

    let applied_rows: Vec<(String,)> =
        sqlx::query_as("SELECT name FROM _warp_migrations ORDER BY name")
            .fetch_all(pool)
            .await?;
    let already: std::collections::HashSet<String> =
        applied_rows.into_iter().map(|(n,)| n).collect();

    let mut applied = Vec::new();
    let mut skipped = Vec::new();
    for (name, sql) in MIGRATIONS {
        if already.contains(*name) {
            skipped.push((*name).to_string());
            continue;
        }
        let mut tx = pool.begin().await?;
        sqlx::raw_sql(*sql)
            .execute(&mut *tx)
            .await
            .with_context(|| format!("apply migration {name}"))?;
        sqlx::query("INSERT INTO _warp_migrations (name) VALUES ($1)")
            .bind(name)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        applied.push((*name).to_string());
    }

    Ok(MigrateOutput {
        applied,
        skipped,
        total: MIGRATIONS.len(),
    })
}

async fn query_stats(pool: &SqlitePool) -> Result<ControlStats> {
    let now = now_rfc3339();
    let organizations: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM organization WHERE deleted_at IS NULL")
            .fetch_one(pool)
            .await?;
    let networks: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM networks")
        .fetch_one(pool)
        .await?;
    let devices: (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), COALESCE(SUM(CASE WHEN agent_connected != 0 THEN 1 ELSE 0 END), 0) FROM devices",
    )
    .fetch_one(pool)
    .await?;
    let edges: (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), COALESCE(SUM(CASE WHEN status = 'healthy' THEN 1 ELSE 0 END), 0) FROM edges",
    )
    .fetch_one(pool)
    .await?;
    let relays: (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), COALESCE(SUM(CASE WHEN status = 'healthy' THEN 1 ELSE 0 END), 0) FROM relays",
    )
    .fetch_one(pool)
    .await?;
    let tunnels: (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), COALESCE(SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END), 0) FROM tunnels",
    )
    .fetch_one(pool)
    .await?;
    let enrollment_tokens_active: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM enrollment_tokens WHERE used_at IS NULL AND expires_at > $1",
    )
    .bind(&now)
    .fetch_one(pool)
    .await?;
    let policies: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM policies")
        .fetch_one(pool)
        .await?;

    Ok(ControlStats {
        organizations: organizations.0,
        networks: networks.0,
        devices_total: devices.0,
        devices_online: devices.1,
        edges_total: edges.0,
        edges_healthy: edges.1,
        relays_total: relays.0,
        relays_healthy: relays.1,
        tunnels_total: tunnels.0,
        tunnels_active: tunnels.1,
        enrollment_tokens_active: enrollment_tokens_active.0,
        policies: policies.0,
    })
}

async fn list_orgs(pool: &SqlitePool) -> Result<Vec<OrgSummary>> {
    Ok(sqlx::query_as(
        "SELECT id, name, slug, quick_enroll_enabled, snapshot_version, created_at \
         FROM organization WHERE deleted_at IS NULL ORDER BY created_at ASC",
    )
    .fetch_all(pool)
    .await?)
}

async fn list_networks(pool: &SqlitePool, org_id: Option<&str>) -> Result<Vec<NetworkSummary>> {
    let sql = if org_id.is_some() {
        "SELECT id, organization_id, name, cidr, mtu, default_action, version, created_at \
         FROM networks WHERE organization_id = $1 ORDER BY created_at ASC"
    } else {
        "SELECT id, organization_id, name, cidr, mtu, default_action, version, created_at \
         FROM networks ORDER BY created_at ASC"
    };
    let mut q = sqlx::query_as::<_, NetworkRow>(sql);
    if let Some(id) = org_id {
        q = q.bind(id);
    }
    q.fetch_all(pool)
        .await?
        .into_iter()
        .map(NetworkRow::into_summary)
        .collect()
}

async fn list_edges(pool: &SqlitePool, org_id: Option<&str>) -> Result<Vec<EdgeSummary>> {
    let sql = if org_id.is_some() {
        "SELECT id, organization_id, name, kind, region, domain, public_ip, \
                capacity_limit, active_tunnels, status, last_heartbeat_at, created_at \
         FROM edges WHERE organization_id = $1 ORDER BY created_at ASC"
    } else {
        "SELECT id, organization_id, name, kind, region, domain, public_ip, \
                capacity_limit, active_tunnels, status, last_heartbeat_at, created_at \
         FROM edges ORDER BY created_at ASC"
    };
    let mut q = sqlx::query_as::<_, EdgeRow>(sql);
    if let Some(id) = org_id {
        q = q.bind(id);
    }
    q.fetch_all(pool)
        .await?
        .into_iter()
        .map(EdgeRow::into_summary)
        .collect()
}

async fn list_relays(pool: &SqlitePool, org_id: Option<&str>) -> Result<Vec<RelaySummary>> {
    let sql = if org_id.is_some() {
        "SELECT id, organization_id, name, url, region, status, qad_enabled, access_mode, \
                last_heartbeat_at, created_at \
         FROM relays WHERE organization_id = $1 ORDER BY created_at ASC"
    } else {
        "SELECT id, organization_id, name, url, region, status, qad_enabled, access_mode, \
                last_heartbeat_at, created_at \
         FROM relays ORDER BY created_at ASC"
    };
    let mut q = sqlx::query_as::<_, RelayRow>(sql);
    if let Some(id) = org_id {
        q = q.bind(id);
    }
    q.fetch_all(pool)
        .await?
        .into_iter()
        .map(RelayRow::into_summary)
        .collect()
}

async fn list_devices(pool: &SqlitePool, org_id: Option<&str>) -> Result<Vec<DeviceSummary>> {
    let sql = if org_id.is_some() {
        "SELECT d.endpoint_id, d.organization_id, d.name, d.type AS device_type, \
                d.tenant_ipv6, d.public_ip, d.agent_connected, d.last_seen, \
                nm.network_id, nm.assigned_ip, nm.status AS membership_status \
         FROM devices d \
         LEFT JOIN network_memberships nm ON nm.endpoint_id = d.endpoint_id \
         WHERE d.organization_id = $1 ORDER BY d.last_seen DESC"
    } else {
        "SELECT d.endpoint_id, d.organization_id, d.name, d.type AS device_type, \
                d.tenant_ipv6, d.public_ip, d.agent_connected, d.last_seen, \
                nm.network_id, nm.assigned_ip, nm.status AS membership_status \
         FROM devices d \
         LEFT JOIN network_memberships nm ON nm.endpoint_id = d.endpoint_id \
         ORDER BY d.last_seen DESC"
    };
    let mut q = sqlx::query_as::<_, DeviceRow>(sql);
    if let Some(id) = org_id {
        q = q.bind(id);
    }
    q.fetch_all(pool)
        .await?
        .into_iter()
        .map(DeviceRow::into_summary)
        .collect()
}

async fn list_tunnels(
    pool: &SqlitePool,
    org_id: Option<&str>,
    active_only: bool,
) -> Result<Vec<TunnelSummary>> {
    let sql = match (org_id.is_some(), active_only) {
        (true, true) => {
            "SELECT id, organization_id, network_id, endpoint_id, edge_id, local_port, protocol, \
                    subdomain, public_hostname, status, basic_auth_user, error_message, \
                    expires_at, created_at \
             FROM tunnels WHERE organization_id = $1 AND status = 'active' ORDER BY created_at DESC"
        }
        (true, false) => {
            "SELECT id, organization_id, network_id, endpoint_id, edge_id, local_port, protocol, \
                    subdomain, public_hostname, status, basic_auth_user, error_message, \
                    expires_at, created_at \
             FROM tunnels WHERE organization_id = $1 ORDER BY created_at DESC"
        }
        (false, true) => {
            "SELECT id, organization_id, network_id, endpoint_id, edge_id, local_port, protocol, \
                    subdomain, public_hostname, status, basic_auth_user, error_message, \
                    expires_at, created_at \
             FROM tunnels WHERE status = 'active' ORDER BY created_at DESC"
        }
        (false, false) => {
            "SELECT id, organization_id, network_id, endpoint_id, edge_id, local_port, protocol, \
                    subdomain, public_hostname, status, basic_auth_user, error_message, \
                    expires_at, created_at \
             FROM tunnels ORDER BY created_at DESC"
        }
    };
    let mut q = sqlx::query_as::<_, TunnelRow>(sql);
    if let Some(id) = org_id {
        q = q.bind(id);
    }
    q.fetch_all(pool)
        .await?
        .into_iter()
        .map(TunnelRow::into_summary)
        .collect()
}

async fn list_tokens(
    pool: &SqlitePool,
    network_id: Option<Uuid>,
) -> Result<Vec<EnrollmentTokenSummary>> {
    let sql = if network_id.is_some() {
        "SELECT token_hash, organization_id, network_id, tags, expires_at, used_at, created_at \
         FROM enrollment_tokens WHERE network_id = $1 ORDER BY created_at DESC"
    } else {
        "SELECT token_hash, organization_id, network_id, tags, expires_at, used_at, created_at \
         FROM enrollment_tokens ORDER BY created_at DESC"
    };
    let mut q = sqlx::query_as::<_, EnrollmentTokenRow>(sql);
    if let Some(id) = network_id {
        q = q.bind(id.to_string());
    }
    q.fetch_all(pool)
        .await?
        .into_iter()
        .map(EnrollmentTokenRow::into_summary)
        .collect()
}

async fn run_org(pool: &SqlitePool, command: OrgCommand, json: bool) -> Result<()> {
    match command {
        OrgCommand::List => {
            let rows = list_orgs(pool).await?;
            print_output(json, &rows, || {
                for r in &rows {
                    println!("{}\t{}\t{}", r.id, r.slug, r.name);
                }
            })?;
        }
        OrgCommand::Create {
            name,
            slug,
            id,
            quick_enroll,
        } => {
            let org_id = id.unwrap_or_else(|| Uuid::now_v7().to_string());
            let row: OrgSummary = sqlx::query_as(
                "INSERT INTO organization (id, name, slug, quick_enroll_enabled) \
                 VALUES ($1, $2, $3, $4) \
                 RETURNING id, name, slug, quick_enroll_enabled, snapshot_version, created_at",
            )
            .bind(&org_id)
            .bind(&name)
            .bind(&slug)
            .bind(quick_enroll)
            .fetch_one(pool)
            .await?;
            print_output(json, &row, || {
                println!("created organization {} ({})", row.slug, row.id);
            })?;
        }
        OrgCommand::Delete { org } => {
            let org_id = resolve_org_id(pool, &org).await?;
            sqlx::query("DELETE FROM organization WHERE id = $1")
                .bind(&org_id)
                .execute(pool)
                .await?;
            let out = serde_json::json!({ "deleted": org_id });
            print_output(json, &out, || println!("deleted organization {org_id}"))?;
        }
    }
    Ok(())
}

async fn run_network(pool: &SqlitePool, command: NetworkCommand, json: bool) -> Result<()> {
    match command {
        NetworkCommand::List { org } => {
            let org_id = match org {
                Some(ref o) => Some(resolve_org_id(pool, o).await?),
                None => None,
            };
            let rows = list_networks(pool, org_id.as_deref()).await?;
            print_output(json, &rows, || {
                for r in &rows {
                    println!("{}\t{}\t{}\t{}", r.id, r.name, r.cidr, r.default_action);
                }
            })?;
        }
        NetworkCommand::Create {
            org,
            name,
            cidr,
            mtu,
            default_action,
        } => {
            let org_id = resolve_org_id(pool, &org).await?;
            let id = Uuid::now_v7().to_string();
            let row: NetworkRow = sqlx::query_as(
                "INSERT INTO networks (id, organization_id, name, cidr, mtu, default_action) \
                 VALUES ($1, $2, $3, $4, $5, $6) \
                 RETURNING id, organization_id, name, cidr, mtu, default_action, version, created_at",
            )
            .bind(&id)
            .bind(&org_id)
            .bind(&name)
            .bind(&cidr)
            .bind(mtu)
            .bind(&default_action)
            .fetch_one(pool)
            .await?;
            let row = row.into_summary()?;
            print_output(json, &row, || {
                println!("created network {} ({}) {}", row.name, row.id, row.cidr);
            })?;
        }
        NetworkCommand::Delete { id } => {
            sqlx::query("DELETE FROM networks WHERE id = $1")
                .bind(id.to_string())
                .execute(pool)
                .await?;
            let out = serde_json::json!({ "deleted": id });
            print_output(json, &out, || println!("deleted network {id}"))?;
        }
    }
    Ok(())
}

async fn run_edge(pool: &SqlitePool, command: EdgeAdminCommand, json: bool) -> Result<()> {
    match command {
        EdgeAdminCommand::List { org } => {
            let org_id = match org {
                Some(ref o) => Some(resolve_org_id(pool, o).await?),
                None => None,
            };
            let rows = list_edges(pool, org_id.as_deref()).await?;
            print_output(json, &rows, || {
                for r in &rows {
                    println!(
                        "{}\t{}\t{}\t{}\t{}/{}",
                        r.id, r.name, r.domain, r.status, r.active_tunnels, r.capacity_limit
                    );
                }
            })?;
        }
        EdgeAdminCommand::Create {
            org,
            name,
            domain,
            region,
            capacity_limit,
            token_ttl_minutes,
        } => {
            ensure_system_user(pool).await?;
            let org_id = resolve_org_id(pool, &org).await?;
            let id = Uuid::now_v7().to_string();
            let edge: EdgeRow = sqlx::query_as(
                "INSERT INTO edges (id, organization_id, name, kind, region, domain, capacity_limit) \
                 VALUES ($1, $2, $3, 'self_hosted', $4, $5, $6) \
                 RETURNING id, organization_id, name, kind, region, domain, public_ip, \
                           capacity_limit, active_tunnels, status, last_heartbeat_at, created_at",
            )
            .bind(&id)
            .bind(&org_id)
            .bind(&name)
            .bind(&region)
            .bind(&domain)
            .bind(capacity_limit)
            .fetch_one(pool)
            .await?;
            let edge = edge.into_summary()?;

            let token = issue_edge_token(pool, &org_id, edge.id, token_ttl_minutes).await?;
            let out = serde_json::json!({
                "edge": edge,
                "registration_token": token.token,
                "token_hash": token.token_hash,
                "expires_at": token.expires_at,
            });
            print_output(json, &out, || {
                println!(
                    "created edge {} ({}) domain={}",
                    edge.name, edge.id, edge.domain
                );
                println!("registration_token={}", token.token);
            })?;
        }
        EdgeAdminCommand::Token {
            edge_id,
            ttl_minutes,
        } => {
            ensure_system_user(pool).await?;
            let (org_id,): (String,) =
                sqlx::query_as("SELECT organization_id FROM edges WHERE id = $1")
                    .bind(edge_id.to_string())
                    .fetch_one(pool)
                    .await
                    .context("edge not found")?;
            let token = issue_edge_token(pool, &org_id, edge_id, ttl_minutes).await?;
            print_output(json, &token, || {
                println!("edge_id={}", token.id);
                println!("registration_token={}", token.token);
                println!("expires_at={}", token.expires_at);
            })?;
        }
        EdgeAdminCommand::Delete { id } => {
            sqlx::query("DELETE FROM edges WHERE id = $1")
                .bind(id.to_string())
                .execute(pool)
                .await?;
            let out = serde_json::json!({ "deleted": id });
            print_output(json, &out, || println!("deleted edge {id}"))?;
        }
    }
    Ok(())
}

async fn issue_edge_token(
    pool: &SqlitePool,
    org_id: &str,
    edge_id: Uuid,
    ttl_minutes: i64,
) -> Result<IssuedToken> {
    let raw = generate_secret_token("we");
    let token_hash = hash_token(&raw);
    let expires_at = offset_rfc3339(ttl_minutes * 60);
    sqlx::query(
        "INSERT INTO edge_registration_tokens (token_hash, organization_id, edge_id, created_by, expires_at) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&token_hash)
    .bind(org_id)
    .bind(edge_id.to_string())
    .bind(SYSTEM_USER_ID)
    .bind(&expires_at)
    .execute(pool)
    .await?;
    Ok(IssuedToken {
        id: edge_id,
        token: raw,
        token_hash,
        expires_at,
    })
}

async fn run_relay(pool: &SqlitePool, command: RelayAdminCommand, json: bool) -> Result<()> {
    match command {
        RelayAdminCommand::List { org } => {
            let org_id = match org {
                Some(ref o) => Some(resolve_org_id(pool, o).await?),
                None => None,
            };
            let rows = list_relays(pool, org_id.as_deref()).await?;
            print_output(json, &rows, || {
                for r in &rows {
                    println!("{}\t{}\t{}\t{}", r.id, r.name, r.url, r.status);
                }
            })?;
        }
        RelayAdminCommand::Create {
            org,
            name,
            url,
            region,
            token_ttl_minutes,
        } => {
            ensure_system_user(pool).await?;
            let org_id = match org {
                Some(ref o) => Some(resolve_org_id(pool, o).await?),
                None => None,
            };
            let id = Uuid::now_v7().to_string();
            let relay: RelayRow = sqlx::query_as(
                "INSERT INTO relays (id, organization_id, name, url, region) \
                 VALUES ($1, $2, $3, $4, $5) \
                 RETURNING id, organization_id, name, url, region, status, qad_enabled, access_mode, \
                           last_heartbeat_at, created_at",
            )
            .bind(&id)
            .bind(org_id.as_deref())
            .bind(&name)
            .bind(&url)
            .bind(&region)
            .fetch_one(pool)
            .await?;
            let relay = relay.into_summary()?;

            let token =
                issue_relay_token(pool, org_id.as_deref(), relay.id, token_ttl_minutes).await?;
            let out = serde_json::json!({
                "relay": relay,
                "registration_token": token.token,
                "token_hash": token.token_hash,
                "expires_at": token.expires_at,
            });
            print_output(json, &out, || {
                println!(
                    "created relay {} ({}) url={}",
                    relay.name, relay.id, relay.url
                );
                println!("registration_token={}", token.token);
            })?;
        }
        RelayAdminCommand::Token {
            relay_id,
            ttl_minutes,
        } => {
            ensure_system_user(pool).await?;
            let (org_id,): (Option<String>,) =
                sqlx::query_as("SELECT organization_id FROM relays WHERE id = $1")
                    .bind(relay_id.to_string())
                    .fetch_one(pool)
                    .await
                    .context("relay not found")?;
            let token = issue_relay_token(pool, org_id.as_deref(), relay_id, ttl_minutes).await?;
            print_output(json, &token, || {
                println!("relay_id={}", token.id);
                println!("registration_token={}", token.token);
                println!("expires_at={}", token.expires_at);
            })?;
        }
        RelayAdminCommand::Delete { id } => {
            sqlx::query("DELETE FROM relays WHERE id = $1")
                .bind(id.to_string())
                .execute(pool)
                .await?;
            let out = serde_json::json!({ "deleted": id });
            print_output(json, &out, || println!("deleted relay {id}"))?;
        }
    }
    Ok(())
}

async fn issue_relay_token(
    pool: &SqlitePool,
    org_id: Option<&str>,
    relay_id: Uuid,
    ttl_minutes: i64,
) -> Result<IssuedToken> {
    let raw = generate_secret_token("wr");
    let token_hash = hash_token(&raw);
    let expires_at = offset_rfc3339(ttl_minutes * 60);
    sqlx::query(
        "INSERT INTO relay_registration_tokens (token_hash, organization_id, relay_id, created_by, expires_at) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&token_hash)
    .bind(org_id)
    .bind(relay_id.to_string())
    .bind(SYSTEM_USER_ID)
    .bind(&expires_at)
    .execute(pool)
    .await?;
    Ok(IssuedToken {
        id: relay_id,
        token: raw,
        token_hash,
        expires_at,
    })
}

async fn run_device(pool: &SqlitePool, command: DeviceAdminCommand, json: bool) -> Result<()> {
    match command {
        DeviceAdminCommand::List { org } => {
            let org_id = match org {
                Some(ref o) => Some(resolve_org_id(pool, o).await?),
                None => None,
            };
            let mut rows = list_devices(pool, org_id.as_deref()).await?;
            extended::enrich_devices(pool, &mut rows).await?;
            print_output(json, &rows, || {
                for r in &rows {
                    println!(
                        "{}\t{}\t{}\t{}\t{}",
                        &r.endpoint_id[..r.endpoint_id.len().min(12)],
                        r.name,
                        r.assigned_ip.as_deref().unwrap_or("-"),
                        if r.agent_connected {
                            "online"
                        } else {
                            "offline"
                        },
                        r.membership_status.as_deref().unwrap_or("-"),
                    );
                }
            })?;
        }
        DeviceAdminCommand::Approve { endpoint_id } => {
            let res = sqlx::query(
                "UPDATE network_memberships SET status = 'active' \
                 WHERE endpoint_id = $1 AND status <> 'active'",
            )
            .bind(&endpoint_id)
            .execute(pool)
            .await?;
            let out = serde_json::json!({
                "endpoint_id": endpoint_id,
                "status": "active",
                "updated": res.rows_affected(),
            });
            print_output(json, &out, || println!("approved {endpoint_id}"))?;
        }
        DeviceAdminCommand::Suspend { endpoint_id } => {
            let res = sqlx::query(
                "UPDATE network_memberships SET status = 'suspended' WHERE endpoint_id = $1",
            )
            .bind(&endpoint_id)
            .execute(pool)
            .await?;
            let out = serde_json::json!({
                "endpoint_id": endpoint_id,
                "status": "suspended",
                "updated": res.rows_affected(),
            });
            print_output(json, &out, || println!("suspended {endpoint_id}"))?;
        }
        DeviceAdminCommand::Delete { endpoint_id } => {
            sqlx::query("DELETE FROM devices WHERE endpoint_id = $1")
                .bind(&endpoint_id)
                .execute(pool)
                .await?;
            let out = serde_json::json!({ "deleted": endpoint_id });
            print_output(json, &out, || println!("deleted device {endpoint_id}"))?;
        }
        DeviceAdminCommand::TagAdd { endpoint_id, tag } => {
            extended::run_device_tag_add(pool, endpoint_id, tag, json).await?;
        }
        DeviceAdminCommand::TagRemove { endpoint_id, tag } => {
            extended::run_device_tag_remove(pool, endpoint_id, tag, json).await?;
        }
        DeviceAdminCommand::LabelSet {
            endpoint_id,
            key,
            value,
        } => {
            extended::run_device_label_set(pool, endpoint_id, key, value, json).await?;
        }
        DeviceAdminCommand::LabelDelete { endpoint_id, key } => {
            extended::run_device_label_delete(pool, endpoint_id, key, json).await?;
        }
        DeviceAdminCommand::ExitNode {
            endpoint_id,
            enabled,
        } => {
            extended::run_device_exit_node(pool, endpoint_id, enabled, json).await?;
        }
        DeviceAdminCommand::SendConsent { endpoint_id, mode } => {
            extended::run_device_send_consent(pool, endpoint_id, mode, json).await?;
        }
    }
    Ok(())
}

async fn run_tunnel(pool: &SqlitePool, command: TunnelAdminCommand, json: bool) -> Result<()> {
    match command {
        TunnelAdminCommand::List { org, active_only } => {
            let org_id = match org {
                Some(ref o) => Some(resolve_org_id(pool, o).await?),
                None => None,
            };
            let rows = list_tunnels(pool, org_id.as_deref(), active_only).await?;
            print_output(json, &rows, || {
                for r in &rows {
                    println!(
                        "{}\t{}\t:{}\t{}\t{}",
                        r.id, r.public_hostname, r.local_port, r.protocol, r.status
                    );
                }
            })?;
        }
        TunnelAdminCommand::Create {
            endpoint,
            local_port,
            protocol,
            subdomain,
            edge,
            basic_auth_user,
            domain,
        } => {
            extended::run_tunnel_create(
                pool,
                endpoint,
                local_port,
                protocol,
                subdomain,
                edge,
                basic_auth_user,
                domain,
                json,
            )
            .await?;
        }
        TunnelAdminCommand::Delete { id } => {
            sqlx::query("DELETE FROM tunnels WHERE id = $1")
                .bind(id.to_string())
                .execute(pool)
                .await?;
            let out = serde_json::json!({ "deleted": id });
            print_output(json, &out, || println!("deleted tunnel {id}"))?;
        }
        TunnelAdminCommand::RuleAdd {
            tunnel,
            kind,
            match_pattern,
            target_port,
            strip_prefix,
        } => {
            extended::run_tunnel_rule_add(
                pool,
                tunnel,
                kind,
                match_pattern,
                target_port,
                strip_prefix,
                json,
            )
            .await?;
        }
        TunnelAdminCommand::RuleDelete { id } => {
            extended::run_tunnel_rule_delete(pool, id, json).await?;
        }
    }
    Ok(())
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct AuthTokenRow {
    pub jti: String,
    pub name: String,
    pub subject: String,
    pub expires_at: i64,
    pub revoked: i64,
    pub created_at: i64,
}

fn run_token_keygen(alg: &str, out: Option<&std::path::Path>, json: bool) -> Result<()> {
    match alg.to_ascii_lowercase().as_str() {
        "hs512" => {
            let secret = generate_hs512_key_b64();
            if let Some(path) = out {
                if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                    std::fs::create_dir_all(parent)?;
                }
                write_private_file_atomic(path, format!("{secret}\n").as_bytes())?;
                let payload = serde_json::json!({
                    "alg": "HS512",
                    "out": path.display().to_string(),
                });
                print_output(json, &payload, || {
                    println!("wrote HS512 key to {}", path.display());
                })?;
            } else {
                let payload = serde_json::json!({
                    "alg": "HS512",
                    "secret": secret,
                });
                print_output(json, &payload, || println!("{secret}"))?;
            }
            Ok(())
        }
        "mldsa65" | "ml-dsa-65" => {
            let (seed_b64, pubkey_b64) = generate_mldsa65_keypair_b64();
            if let Some(path) = out {
                if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                    std::fs::create_dir_all(parent)?;
                }
                let pub_path = PathBuf::from(format!("{}.pub", path.display()));
                write_private_file_atomic(path, format!("{seed_b64}\n").as_bytes())?;
                std::fs::write(&pub_path, format!("{pubkey_b64}\n"))
                    .with_context(|| format!("write {}", pub_path.display()))?;
                let payload = serde_json::json!({
                    "alg": "ML-DSA-65",
                    "secret_file": path.display().to_string(),
                    "pubkey_file": pub_path.display().to_string(),
                });
                print_output(json, &payload, || {
                    println!("wrote ML-DSA-65 secret to {}", path.display());
                    println!("wrote ML-DSA-65 pubkey to {}", pub_path.display());
                })?;
            } else {
                let payload = serde_json::json!({
                    "alg": "ML-DSA-65",
                    "secret": seed_b64,
                    "pubkey": pubkey_b64,
                });
                print_output(json, &payload, || {
                    println!("secret={seed_b64}");
                    println!("pubkey={pubkey_b64}");
                })?;
            }
            Ok(())
        }
        other => bail!("unsupported algorithm {other:?} (expected hs512 or mldsa65)"),
    }
}

fn parse_ttl_secs(raw: &str) -> Result<i64> {
    let trimmed = raw.trim();
    if let Some(v) = trimmed.strip_suffix('d') {
        return v
            .parse::<i64>()
            .context("invalid ttl days")?
            .checked_mul(86_400)
            .context("ttl days overflow");
    }
    if let Some(v) = trimmed.strip_suffix('h') {
        return v
            .parse::<i64>()
            .context("invalid ttl hours")?
            .checked_mul(3_600)
            .context("ttl hours overflow");
    }
    if let Some(v) = trimmed.strip_suffix('m') {
        return v
            .parse::<i64>()
            .context("invalid ttl minutes")?
            .checked_mul(60)
            .context("ttl minutes overflow");
    }
    if let Some(v) = trimmed.strip_suffix('s') {
        return v.parse::<i64>().context("invalid ttl seconds");
    }
    trimmed.parse::<i64>().context("invalid ttl seconds")
}

fn parse_resource_grant(spec: &str) -> Result<(String, ReadWriteAdmin)> {
    let (pattern, perms_str) = match spec.split_once(':') {
        Some((pat, p)) => (pat.trim(), p.trim()),
        None => (spec.trim(), "read"),
    };
    if pattern.is_empty() {
        bail!("empty resource pattern in {spec:?}");
    }
    let mut perms = ReadWriteAdmin::default();
    for tok in perms_str.split(',') {
        match tok.trim().to_ascii_lowercase().as_str() {
            "read" | "r" => perms.read = true,
            "write" | "w" => perms.write = true,
            "admin" | "a" => perms.admin = true,
            "rw" => {
                perms.read = true;
                perms.write = true;
            }
            "*" | "all" => {
                perms.read = true;
                perms.write = true;
                perms.admin = true;
            }
            other => bail!("unknown permission {other:?} in {spec:?}"),
        }
    }
    Ok((pattern.to_string(), perms))
}

async fn run_auth_token(
    pool: &SqlitePool,
    command: TokenAdminCommand,
    config_path: Option<&std::path::Path>,
    json: bool,
) -> Result<()> {
    match command {
        TokenAdminCommand::Keygen { .. } => unreachable!(),
        TokenAdminCommand::Create {
            sub,
            name,
            alg,
            ttl,
            admin,
            orgs,
            networks,
            audiences,
            issuer,
            key_file,
        } => {
            let file_cfg = match config_path {
                Some(p) => ServerFileConfig::load(p)?,
                None => ServerFileConfig::default(),
            };
            let chosen_alg = match alg.as_deref() {
                Some(raw) => match raw.parse::<TokenAlg>()? {
                    TokenAlg::Hs256 => bail!("HS256 is verify-only"),
                    other => Some(other),
                },
                None => None,
            };

            let mut hs512 = None;
            let mut mldsa65_sk = None;
            if let Some(path) = key_file.as_deref() {
                match chosen_alg.unwrap_or(TokenAlg::Hs512) {
                    TokenAlg::Hs512 => {
                        hs512 = Some(load_hmac_key_file(path, HS512_MIN_KEY_LEN)?);
                    }
                    TokenAlg::MlDsa65 => {
                        mldsa65_sk = Some(load_mldsa65_secret_file(path)?);
                    }
                    TokenAlg::Hs256 => bail!("HS256 is verify-only"),
                }
            } else {
                let hs512_file = file_cfg
                    .auth
                    .token
                    .as_ref()
                    .and_then(|t| t.hs512_secret_file.clone())
                    .or_else(|| {
                        std::env::var_os("WARP_TOKEN_HS512_SECRET_FILE").map(PathBuf::from)
                    });
                let mldsa_file = file_cfg
                    .auth
                    .token
                    .as_ref()
                    .and_then(|t| t.mldsa65_secret_file.clone())
                    .or_else(|| {
                        std::env::var_os("WARP_TOKEN_MLDSA65_SECRET_FILE").map(PathBuf::from)
                    });
                if let Some(p) = hs512_file {
                    hs512 = Some(load_hmac_key_file(&p, HS512_MIN_KEY_LEN)?);
                }
                if let Some(p) = mldsa_file {
                    mldsa65_sk = Some(load_mldsa65_secret_file(&p)?);
                }
            }

            let ttl_secs = parse_ttl_secs(&ttl)?;
            if ttl_secs <= 0 {
                bail!("ttl must be positive");
            }

            let mut org_map: BTreeMap<String, ReadWriteAdmin> = BTreeMap::new();
            for item in &orgs {
                let (pat, p) = parse_resource_grant(item)?;
                org_map.entry(pat).or_default().merge_or(&p);
            }
            let mut net_map: BTreeMap<String, ReadWriteAdmin> = BTreeMap::new();
            for item in &networks {
                let (pat, p) = parse_resource_grant(item)?;
                net_map.entry(pat).or_default().merge_or(&p);
            }
            let warp_perms = if org_map.is_empty() && net_map.is_empty() {
                None
            } else {
                Some(WarpAccess {
                    orgs: org_map,
                    networks: net_map,
                })
            };

            let resolved_issuer = issuer
                .or_else(|| file_cfg.auth.token.as_ref().and_then(|t| t.issuer.clone()))
                .or_else(|| {
                    std::env::var("WARP_TOKEN_ISSUER")
                        .ok()
                        .filter(|s| !s.is_empty())
                });
            let default_aud = file_cfg
                .auth
                .token
                .as_ref()
                .and_then(|t| t.audience.clone())
                .or_else(|| {
                    std::env::var("WARP_TOKEN_AUDIENCE")
                        .ok()
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or_else(|| "warp".to_string());

            let verifier = TokenVerifier::from_materials(
                hs512,
                mldsa65_sk,
                None,
                None,
                resolved_issuer,
                Some(default_aud),
            )?;
            let servworks = ServworksClaims {
                admin,
                warp: warp_perms,
                ..Default::default()
            };
            let (token, claims, sign_alg) = verifier
                .issue(
                    sub.clone(),
                    Duration::from_secs(ttl_secs as u64),
                    audiences,
                    servworks,
                    chosen_alg,
                )
                .context(
                    "no signing key configured; pass --config, --key-file, or WARP_TOKEN_*_SECRET_FILE",
                )?;

            sqlx::query(
                "INSERT INTO auth_tokens (jti, name, subject, expires_at, revoked, created_at) \
                 VALUES ($1, $2, $3, $4, 0, $5)",
            )
            .bind(&claims.jti)
            .bind(&name)
            .bind(&sub)
            .bind(claims.exp as i64)
            .bind(claims.iat as i64)
            .execute(pool)
            .await
            .context("insert auth_tokens row (run `warp admin db migrate` first)")?;

            let out = serde_json::json!({
                "token": token,
                "jti": claims.jti,
                "sub": sub,
                "name": name,
                "alg": sign_alg.as_str(),
                "expires_at": claims.exp,
            });
            print_output(json, &out, || {
                println!("{token}");
            })?;
        }
        TokenAdminCommand::List { subject } => {
            let rows: Vec<AuthTokenRow> = match subject {
                Some(sub) => {
                    sqlx::query_as(
                        "SELECT jti, name, subject, expires_at, revoked, created_at \
                         FROM auth_tokens WHERE subject = $1 ORDER BY created_at DESC",
                    )
                    .bind(sub)
                    .fetch_all(pool)
                    .await?
                }
                None => {
                    sqlx::query_as(
                        "SELECT jti, name, subject, expires_at, revoked, created_at \
                         FROM auth_tokens ORDER BY created_at DESC",
                    )
                    .fetch_all(pool)
                    .await?
                }
            };
            print_output(json, &rows, || {
                for r in &rows {
                    let status = if r.revoked != 0 { "revoked" } else { "active" };
                    println!(
                        "{}\t{}\t{}\t{}\t{}",
                        r.jti, r.subject, r.name, r.expires_at, status
                    );
                }
            })?;
        }
        TokenAdminCommand::Revoke { jti } => {
            let now = Timestamp::now().as_second();
            sqlx::query(
                "INSERT INTO auth_tokens (jti, name, subject, expires_at, revoked, created_at) \
                 VALUES ($1, 'revoked-tombstone', '', 0, 1, $2) \
                 ON CONFLICT(jti) DO UPDATE SET revoked = 1",
            )
            .bind(&jti)
            .bind(now)
            .execute(pool)
            .await?;
            let out = serde_json::json!({ "jti": jti, "revoked": true });
            print_output(json, &out, || println!("revoked token {jti}"))?;
        }
    }
    Ok(())
}

async fn run_enroll_token(
    pool: &SqlitePool,
    command: EnrollTokenAdminCommand,
    json: bool,
) -> Result<()> {
    match command {
        EnrollTokenAdminCommand::List { network } => {
            let rows = list_tokens(pool, network).await?;
            print_output(json, &rows, || {
                for r in &rows {
                    let prefix = &r.token_hash[..r.token_hash.len().min(12)];
                    println!(
                        "{}\t{}\t{}\t{}",
                        prefix,
                        r.network_id,
                        r.expires_at,
                        r.used_at.as_deref().unwrap_or("unused"),
                    );
                }
            })?;
        }
        EnrollTokenAdminCommand::Create {
            network,
            ttl_minutes,
            tags,
        } => {
            ensure_system_user(pool).await?;
            let (org_id,): (String,) =
                sqlx::query_as("SELECT organization_id FROM networks WHERE id = $1")
                    .bind(network.to_string())
                    .fetch_one(pool)
                    .await
                    .context("network not found")?;
            let raw = generate_secret_token("wt");
            let token_hash = hash_token(&raw);
            let expires_at = offset_rfc3339(ttl_minutes * 60);
            let tags_json = serde_json::to_string(&tags)?;
            sqlx::query(
                "INSERT INTO enrollment_tokens (token_hash, organization_id, network_id, created_by, tags, expires_at) \
                 VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(&token_hash)
            .bind(&org_id)
            .bind(network.to_string())
            .bind(SYSTEM_USER_ID)
            .bind(&tags_json)
            .bind(&expires_at)
            .execute(pool)
            .await?;

            let out = serde_json::json!({
                "token": raw,
                "token_hash": token_hash,
                "network_id": network,
                "organization_id": org_id,
                "tags": tags,
                "expires_at": expires_at,
            });
            print_output(json, &out, || {
                println!("enrollment_token={raw}");
                println!("expires_at={expires_at}");
            })?;
        }
        EnrollTokenAdminCommand::Revoke { token_hash } => {
            validate_enroll_token_hash_prefix(&token_hash)?;
            let normalized = token_hash.to_ascii_lowercase();
            let res = sqlx::query("DELETE FROM enrollment_tokens WHERE token_hash LIKE $1")
                .bind(format!("{normalized}%"))
                .execute(pool)
                .await?;
            let out = serde_json::json!({ "revoked": res.rows_affected() });
            print_output(json, &out, || {
                println!("revoked {} token(s)", res.rows_affected())
            })?;
        }
    }
    Ok(())
}

fn validate_enroll_token_hash_prefix(token_hash: &str) -> Result<()> {
    if !(8..=64).contains(&token_hash.len()) || !token_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("token_hash must be 8..=64 ASCII hexadecimal characters");
    }
    Ok(())
}

fn print_output<T: Serialize, F: FnOnce()>(json: bool, value: &T, human: F) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(value)?);
    } else {
        human();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_migrations_are_ordered_and_clean() {
        assert!(!MIGRATIONS.is_empty());
        for (name, sql) in MIGRATIONS {
            assert!(!sql.trim().is_empty(), "migration {name} is empty");
            assert!(
                !sql.contains("--> statement-breakpoint"),
                "migration {name} still contains drizzle breakpoint"
            );
        }
        let names: Vec<&str> = MIGRATIONS.iter().map(|(n, _)| *n).collect();
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted);
    }

    #[tokio::test]
    async fn migrations_apply_cleanly_to_in_memory_sqlite() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .expect("connect in-memory sqlite");
        let first = run_migrations(&pool).await.expect("apply migrations");
        assert_eq!(first.applied.len(), MIGRATIONS.len());
        assert!(first.skipped.is_empty());

        let second = run_migrations(&pool)
            .await
            .expect("re-run migrations idempotently");
        assert!(second.applied.is_empty());
        assert_eq!(second.skipped.len(), MIGRATIONS.len());
    }

    #[test]
    fn generate_keys_produces_valid_ed25519_and_secrets() {
        let keys = generate_keys();
        let raw = base64::engine::general_purpose::STANDARD
            .decode(&keys.policy_key_base64)
            .expect("base64 policy key");
        assert_eq!(raw.len(), 32);
        assert_eq!(keys.policy_pubkey_hex.len(), 64);
        assert_eq!(keys.service_secret_hex.len(), 64);
        assert_eq!(keys.audit_hmac_key_hex.len(), 64);
    }

    #[test]
    fn secret_tokens_hash_consistently() {
        let token = generate_secret_token("we");
        assert!(token.starts_with("we_"));
        let h = hash_token(&token);
        assert_eq!(h.len(), 64);
        assert_eq!(h, hash_token(&token));
    }

    #[test]
    fn parse_ttl_secs_rejects_overflow() {
        assert_eq!(parse_ttl_secs("2d").unwrap(), 2 * 86_400);
        assert_eq!(parse_ttl_secs("3h").unwrap(), 3 * 3_600);
        assert_eq!(parse_ttl_secs("5m").unwrap(), 300);
        assert!(parse_ttl_secs("9999999999999999d").is_err());
        assert!(parse_ttl_secs("99999999999999999h").is_err());
    }

    #[test]
    fn enroll_token_hash_prefix_validation() {
        assert!(validate_enroll_token_hash_prefix("abcdef01").is_ok());
        assert!(validate_enroll_token_hash_prefix(&"a".repeat(64)).is_ok());
        assert!(validate_enroll_token_hash_prefix("abc").is_err());
        assert!(validate_enroll_token_hash_prefix("abcdef01%").is_err());
        assert!(validate_enroll_token_hash_prefix("abcdef01_").is_err());
        assert!(validate_enroll_token_hash_prefix(&"a".repeat(65)).is_err());
    }
}
