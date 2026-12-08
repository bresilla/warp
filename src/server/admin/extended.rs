use std::collections::HashMap;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, Result, bail};
use base64::Engine;
use clap::Subcommand;
use rand::RngExt;
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

use crate::server::control::ca_crypto::resolve_ca_key;
use crate::server::control::token_hash::hash_token;

use super::{
    DeviceSummary, MIGRATIONS, TunnelSummary, generate_secret_token, print_output, resolve_org_id,
};

#[derive(Subcommand, Debug)]
pub enum RouteAdminCommand {
    /// Advertise a subnet route through an endpoint
    SubnetAdd {
        #[arg(long)]
        network: Uuid,
        #[arg(long)]
        endpoint: String,
        #[arg(long)]
        cidr: String,
        #[arg(long, default_value = "")]
        description: String,
    },
    /// Delete a subnet route by UUID
    SubnetDelete { id: Uuid },
    /// Add an internal DNS hostname route
    HostnameAdd {
        #[arg(long)]
        network: Uuid,
        #[arg(long)]
        endpoint: String,
        #[arg(long)]
        hostname: String,
        #[arg(long)]
        target_ip: String,
    },
    /// Delete a hostname route by UUID
    HostnameDelete { id: Uuid },
}

#[derive(Subcommand, Debug)]
pub enum ServeAdminCommand {
    /// Expose a local service privately over the mesh
    Create {
        #[arg(long)]
        endpoint: String,
        #[arg(long)]
        local_port: i32,
        #[arg(long, default_value = "https")]
        protocol: String,
        #[arg(long)]
        hostname: String,
        #[arg(long, default_value = "all_peers")]
        access_mode: String,
        #[arg(long = "allowed-tag")]
        allowed_tags: Vec<String>,
    },
    /// Delete a private serve by UUID
    Delete { id: Uuid },
}

#[derive(Subcommand, Debug)]
pub enum SshAdminCommand {
    /// Terminate an active SSH session by UUID
    Kill { id: Uuid },
    /// Add an SSH access policy rule
    PolicyAdd {
        #[arg(long)]
        org: String,
        #[arg(long)]
        network: Option<Uuid>,
        #[arg(long)]
        name: String,
        #[arg(long)]
        src: String,
        #[arg(long)]
        dst: String,
        #[arg(long = "user")]
        allowed_users: Vec<String>,
        #[arg(long, default_value_t = false)]
        record: bool,
        #[arg(long, default_value = "allow")]
        action: String,
    },
    /// Delete an SSH policy rule by UUID
    PolicyDelete { id: Uuid },
}

#[derive(Subcommand, Debug)]
pub enum TransferAdminCommand {
    /// Accept or reject a pending file transfer
    Decide {
        id: Uuid,
        #[arg(long)]
        decision: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum DomainAdminCommand {
    /// Add a custom domain for an organization
    Add {
        #[arg(long)]
        org: String,
        #[arg(long)]
        domain: String,
        #[arg(long)]
        edge: Option<Uuid>,
        #[arg(long, default_value = "acme_http01")]
        tls_mode: String,
    },
    /// Delete a custom domain by UUID
    Delete { id: Uuid },
}

#[derive(Subcommand, Debug)]
pub enum CaAdminCommand {
    /// Rotate the internal CA certificate for an organization
    Rotate {
        #[arg(long)]
        org: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum PolicyAdminCommand {
    /// Add an ACL policy rule
    Add {
        #[arg(long)]
        org: String,
        #[arg(long)]
        network: Option<Uuid>,
        #[arg(long)]
        name: String,
        #[arg(long)]
        action: String,
        #[arg(long)]
        src: String,
        #[arg(long)]
        dst: String,
        #[arg(long, default_value = "any")]
        protocol: String,
        #[arg(long, default_value = "*")]
        ports: String,
        #[arg(long, default_value_t = 100)]
        priority: i32,
    },
    /// Delete an ACL policy rule by UUID
    Delete { id: Uuid },
}

#[derive(Subcommand, Debug)]
pub enum PostureAdminCommand {
    /// Add a device posture definition
    Add {
        #[arg(long)]
        org: String,
        #[arg(long)]
        network: Option<Uuid>,
        #[arg(long)]
        name: String,
        #[arg(long)]
        expression: String,
        #[arg(long, default_value = "warn")]
        enforcement: String,
        #[arg(long, default_value = "")]
        remediation: String,
    },
    /// Delete a posture definition by UUID
    Delete { id: Uuid },
    /// Set organization posture enforcement mode
    Enforcement {
        #[arg(long)]
        mode: String,
        #[arg(long)]
        org: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum TagAdminCommand {
    /// Define an organization tag
    Add {
        #[arg(long)]
        org: String,
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "")]
        description: String,
        #[arg(long, default_value_t = false)]
        auto_approve: bool,
    },
    /// Delete a tag definition by UUID
    Delete { id: Uuid },
}

#[derive(Subcommand, Debug)]
pub enum GroupAdminCommand {
    /// Create a node group and assign endpoints
    Add {
        #[arg(long)]
        org: String,
        #[arg(long)]
        network: Option<Uuid>,
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "")]
        description: String,
        #[arg(long = "endpoint")]
        endpoints: Vec<String>,
    },
    /// Delete a node group by UUID
    Delete { id: Uuid },
}

#[derive(Subcommand, Debug)]
pub enum UserAdminCommand {
    /// Create or invite a user
    Invite {
        #[arg(long)]
        name: String,
        #[arg(long)]
        email: String,
        #[arg(long, default_value = "member")]
        role: String,
        #[arg(long)]
        org: Option<String>,
    },
    /// Update a user's role
    SetRole {
        user_id: String,
        #[arg(long)]
        role: String,
    },
    /// Delete a user by ID
    Delete { user_id: String },
}

#[derive(Subcommand, Debug)]
pub enum RoleAdminCommand {
    /// Create an organization role
    Add {
        #[arg(long)]
        org: String,
        #[arg(long)]
        name: String,
        #[arg(long, default_value_t = 50)]
        position: i32,
        #[arg(long = "permission")]
        permissions: Vec<String>,
    },
    /// Delete a role by ID
    Delete { id: String },
}

#[derive(Subcommand, Debug)]
pub enum ApiKeyAdminCommand {
    /// Mint a scoped API key
    Create {
        #[arg(long)]
        org: String,
        #[arg(long)]
        name: String,
        #[arg(long = "scope")]
        scopes: Vec<String>,
        #[arg(long, default_value_t = 90)]
        ttl_days: i64,
    },
    /// Revoke an API key by UUID
    Revoke { id: Uuid },
}

#[derive(Debug, Serialize)]
pub struct TunnelRuleSummary {
    pub id: Uuid,
    pub tunnel_id: Uuid,
    pub kind: String,
    pub match_pattern: String,
    pub target_port: i32,
    pub strip_prefix: bool,
    pub priority: i32,
    pub enabled: bool,
}

#[derive(Debug, Serialize)]
pub struct ServeSummary {
    pub id: Uuid,
    pub organization_id: String,
    pub network_id: Uuid,
    pub endpoint_id: String,
    pub local_port: i32,
    pub protocol: String,
    pub internal_hostname: String,
    pub access_mode: String,
    pub allowed_tags: Vec<String>,
    pub status: String,
    pub active_sessions: i64,
    pub created_at: String,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct SubnetRouteSummary {
    pub id: Uuid,
    pub network_id: Uuid,
    pub endpoint_id: String,
    pub cidr: String,
    pub description: String,
    pub enabled: bool,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct HostnameRouteSummary {
    pub id: Uuid,
    pub network_id: Uuid,
    pub endpoint_id: String,
    pub hostname: String,
    pub target_ip: String,
    pub enabled: bool,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct DomainSummary {
    pub id: Uuid,
    pub organization_id: String,
    pub domain: String,
    pub edge_id: Option<Uuid>,
    pub tls_mode: String,
    pub verified: bool,
    pub cert_valid_until: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Serialize)]
pub struct InternalCaSummary {
    pub id: Uuid,
    pub organization_id: String,
    pub common_name: String,
    pub fingerprint: String,
    pub status: String,
    pub not_after: String,
    pub issued_certs: i64,
    pub created_at: String,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct SshSessionSummary {
    pub id: Uuid,
    pub organization_id: String,
    pub source_endpoint_id: String,
    pub target_endpoint_id: String,
    pub target_user: String,
    pub status: String,
    pub recorded: bool,
    pub started_at: String,
    pub ended_at: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SshPolicySummary {
    pub id: Uuid,
    pub organization_id: String,
    pub network_id: Option<Uuid>,
    pub name: String,
    pub src: String,
    pub dst: String,
    pub allowed_users: Vec<String>,
    pub record_session: bool,
    pub action: String,
    pub priority: i32,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct TransferSummary {
    pub id: Uuid,
    pub organization_id: String,
    pub sender_endpoint_id: String,
    pub receiver_endpoint_id: String,
    pub filename: String,
    pub size_bytes: i64,
    pub status: String,
    pub created_at: String,
}

#[derive(Debug, Serialize)]
pub struct TagDefinitionSummary {
    pub id: Uuid,
    pub organization_id: String,
    pub name: String,
    pub description: String,
    pub auto_approve: bool,
    pub created_at: String,
}

#[derive(Debug, Serialize)]
pub struct NodeGroupSummary {
    pub id: Uuid,
    pub organization_id: String,
    pub name: String,
    pub description: String,
    pub endpoint_ids: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct PostureDefinitionSummary {
    pub id: Uuid,
    pub organization_id: String,
    pub network_id: Option<Uuid>,
    pub name: String,
    pub expression: String,
    pub enforcement: String,
    pub remediation: String,
    pub enabled: bool,
}

#[derive(Debug, Serialize)]
pub struct PostureEvaluationSummary {
    pub endpoint_id: String,
    pub score: i32,
    pub compliant: bool,
    pub passed: Vec<String>,
    pub failed: Vec<String>,
    pub evaluated_at: String,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct UserSummary {
    pub id: String,
    pub name: String,
    pub email: String,
    pub role: String,
    pub status: String,
    pub last_active_at: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Serialize)]
pub struct RoleSummary {
    pub id: String,
    pub organization_id: String,
    pub name: String,
    pub position: i32,
    pub permissions: Vec<String>,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct ApiKeySummary {
    pub id: Uuid,
    pub organization_id: String,
    pub name: String,
    pub prefix: String,
    pub scopes: Vec<String>,
    pub expires_at: Option<String>,
    pub revoked_at: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct AuditLogSummary {
    pub sequence: i64,
    pub time: String,
    pub actor: String,
    pub action: String,
    pub resource: String,
    pub outcome: String,
    pub detail: String,
}

#[derive(Debug, Serialize)]
pub struct PolicyRuleSummary {
    pub id: Uuid,
    pub organization_id: String,
    pub network_id: Option<Uuid>,
    pub name: String,
    pub action: String,
    pub src: String,
    pub dst: String,
    pub protocol: String,
    pub ports: String,
    pub priority: i32,
    pub enabled: bool,
}

#[derive(Debug, Serialize)]
pub struct OpsSnapshotSummary {
    pub posture_enforcement: String,
    pub migrations_applied: usize,
    pub migrations_total: usize,
    pub last_audit_verified_at: Option<String>,
    pub last_audit_events: i64,
    pub last_audit_ok: bool,
}

pub fn normalize_selector_str(val: &serde_json::Value) -> String {
    if let Some(s) = val.as_str() {
        return s.to_string();
    }
    if let Some(obj) = val.as_object() {
        if let Some(s) = obj.get("selector").and_then(|v| v.as_str()) {
            return s.to_string();
        }
        if let Some(t) = obj.get("tag").and_then(|v| v.as_str()) {
            return format!("tag:{t}");
        }
        if let Some(g) = obj.get("group").and_then(|v| v.as_str()) {
            return format!("group:{g}");
        }
        if let Some(a) = obj.get("any").and_then(|v| v.as_bool())
            && a
        {
            return "*".to_string();
        }
    }
    "*".to_string()
}

pub fn selector_to_json(selector: &str, name: Option<&str>) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert(
        "selector".to_string(),
        serde_json::Value::String(selector.to_string()),
    );
    if let Some(n) = name {
        map.insert("name".to_string(), serde_json::Value::String(n.to_string()));
    }
    serde_json::Value::Object(map)
}

pub fn ports_to_json(ports: &str) -> serde_json::Value {
    let trimmed = ports.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return serde_json::Value::Array(Vec::new());
    }
    let items: Vec<serde_json::Value> = trimmed
        .split(',')
        .map(|p| p.trim())
        .filter(|p| !p.is_empty())
        .map(|p| serde_json::Value::String(p.to_string()))
        .collect();
    serde_json::Value::Array(items)
}

pub fn ports_from_json(val: &serde_json::Value) -> String {
    match val {
        serde_json::Value::Array(arr) if !arr.is_empty() => arr
            .iter()
            .filter_map(|v| {
                v.as_str()
                    .map(|s| s.to_string())
                    .or_else(|| v.as_i64().map(|n| n.to_string()))
            })
            .collect::<Vec<_>>()
            .join(","),
        serde_json::Value::String(s) if !s.trim().is_empty() => s.clone(),
        _ => "*".to_string(),
    }
}

fn encrypt_pem_if_configured(pem: &str) -> Result<String> {
    let Ok(raw_key) = std::env::var("WARP_CA_ENCRYPTION_KEY") else {
        return Ok(pem.to_string());
    };
    if raw_key.trim().is_empty() {
        return Ok(pem.to_string());
    }
    let key = resolve_ca_key(Some(&raw_key))?;
    let mut iv = [0u8; 12];
    rand::rng().fill(&mut iv);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| anyhow::anyhow!("invalid AES key"))?;
    let nonce = Nonce::from(iv);
    let sealed = cipher
        .encrypt(&nonce, pem.as_bytes())
        .map_err(|_| anyhow::anyhow!("AES-GCM encrypt failed"))?;
    if sealed.len() < 16 {
        bail!("unexpected AES-GCM output length");
    }
    let split = sealed.len() - 16;
    let (ciphertext, tag) = sealed.split_at(split);
    let mut out = Vec::with_capacity(12 + 16 + ciphertext.len());
    out.extend_from_slice(&iv);
    out.extend_from_slice(tag);
    out.extend_from_slice(ciphertext);
    Ok(base64::engine::general_purpose::STANDARD.encode(out))
}

fn extract_cn_from_pem_or_default(pem: &str, fallback: &str) -> String {
    for line in pem.lines() {
        if let Some(rest) = line.strip_prefix("# CN=") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    fallback.to_string()
}

async fn ensure_domains_table(pool: &PgPool) -> Result<()> {
    sqlx::raw_sql(include_str!("../migrations/0020_organization_domains.sql"))
        .execute(pool)
        .await
        .context("ensure organization_domains table")?;
    Ok(())
}

async fn resolve_device_context(pool: &PgPool, endpoint_id: &str) -> Result<(String, Uuid)> {
    let row: Option<(String, Option<Uuid>)> = sqlx::query_as(
        "SELECT d.organization_id, nm.network_id \
         FROM devices d \
         LEFT JOIN network_memberships nm ON nm.endpoint_id = d.endpoint_id \
         WHERE d.endpoint_id = $1 LIMIT 1",
    )
    .bind(endpoint_id)
    .fetch_optional(pool)
    .await?;
    let (org_id, net_opt) = row.with_context(|| format!("device not found: {endpoint_id}"))?;
    let net_id = match net_opt {
        Some(id) => id,
        None => {
            let fallback: Option<(Uuid,)> = sqlx::query_as(
                "SELECT id FROM networks WHERE organization_id = $1 ORDER BY created_at ASC LIMIT 1",
            )
            .bind(&org_id)
            .fetch_optional(pool)
            .await?;
            fallback
                .map(|(id,)| id)
                .context("device is not assigned to a network")?
        }
    };
    Ok((org_id, net_id))
}

async fn resolve_org_network(pool: &PgPool, org_id: &str, network: Option<Uuid>) -> Result<Uuid> {
    if let Some(id) = network {
        return Ok(id);
    }
    let found: Option<(Uuid,)> = sqlx::query_as(
        "SELECT id FROM networks WHERE organization_id = $1 ORDER BY created_at ASC LIMIT 1",
    )
    .bind(org_id)
    .fetch_optional(pool)
    .await?;
    found
        .map(|(id,)| id)
        .ok_or_else(|| anyhow::anyhow!("no network found in organization {org_id}"))
}

pub async fn enrich_devices(pool: &PgPool, devices: &mut [DeviceSummary]) -> Result<()> {
    if devices.is_empty() {
        return Ok(());
    }
    let tag_rows: Vec<(String, String)> =
        sqlx::query_as("SELECT endpoint_id, tag FROM device_tags ORDER BY tag ASC")
            .fetch_all(pool)
            .await?;
    let mut tags_map: HashMap<String, Vec<String>> = HashMap::new();
    for (ep, tag) in tag_rows {
        tags_map.entry(ep).or_default().push(tag);
    }

    let meta_rows: Vec<(String, serde_json::Value, serde_json::Value, Option<String>)> =
        sqlx::query_as("SELECT endpoint_id, labels, metadata, inactivity_ttl::text FROM devices")
            .fetch_all(pool)
            .await?;
    let mut labels_map: HashMap<String, HashMap<String, String>> = HashMap::new();
    let mut os_map: HashMap<String, String> = HashMap::new();
    let mut ttl_map: HashMap<String, String> = HashMap::new();
    for (ep, labels_val, meta_val, ttl) in meta_rows {
        if let Some(obj) = labels_val.as_object() {
            let map = obj
                .iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect::<HashMap<_, _>>();
            labels_map.insert(ep.clone(), map);
        }
        if let Some(os) = meta_val.get("os").and_then(|v| v.as_str()) {
            os_map.insert(ep.clone(), os.to_string());
        }
        if let Some(t) = ttl {
            ttl_map.insert(ep, t);
        }
    }

    let exit_rows: Vec<(String, bool)> =
        sqlx::query_as("SELECT endpoint_id, enabled FROM exit_node_config")
            .fetch_all(pool)
            .await?;
    let exit_map: HashMap<String, bool> = exit_rows.into_iter().collect();

    let consent_rows: Vec<(String, String)> =
        sqlx::query_as("SELECT endpoint_id, consent_mode FROM endpoint_send_settings")
            .fetch_all(pool)
            .await?;
    let consent_map: HashMap<String, String> = consent_rows.into_iter().collect();

    for dev in devices.iter_mut() {
        dev.tags = tags_map.remove(&dev.endpoint_id).unwrap_or_default();
        dev.labels = labels_map.remove(&dev.endpoint_id).unwrap_or_default();
        dev.os = os_map.remove(&dev.endpoint_id);
        dev.inactivity_ttl = ttl_map.remove(&dev.endpoint_id);
        dev.exit_node = exit_map.get(&dev.endpoint_id).copied().unwrap_or(false);
        dev.send_consent = consent_map
            .get(&dev.endpoint_id)
            .cloned()
            .unwrap_or_else(|| "prompt".to_string());
    }
    Ok(())
}

pub async fn run_device_tag_add(
    pool: &PgPool,
    endpoint_id: String,
    tag: String,
    json: bool,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO device_tags (endpoint_id, tag) VALUES ($1, $2) ON CONFLICT DO NOTHING",
    )
    .bind(&endpoint_id)
    .bind(&tag)
    .execute(pool)
    .await?;
    let out = serde_json::json!({ "endpoint_id": endpoint_id, "tag": tag, "added": true });
    print_output(json, &out, || println!("added tag {tag} to {endpoint_id}"))?;
    Ok(())
}

pub async fn run_device_tag_remove(
    pool: &PgPool,
    endpoint_id: String,
    tag: String,
    json: bool,
) -> Result<()> {
    sqlx::query("DELETE FROM device_tags WHERE endpoint_id = $1 AND tag = $2")
        .bind(&endpoint_id)
        .bind(&tag)
        .execute(pool)
        .await?;
    let out = serde_json::json!({ "endpoint_id": endpoint_id, "tag": tag, "removed": true });
    print_output(json, &out, || {
        println!("removed tag {tag} from {endpoint_id}")
    })?;
    Ok(())
}

pub async fn run_device_label_set(
    pool: &PgPool,
    endpoint_id: String,
    key: String,
    value: String,
    json: bool,
) -> Result<()> {
    let res = sqlx::query(
        "UPDATE devices \
         SET labels = COALESCE(labels, '{}'::jsonb) || jsonb_build_object($2, to_jsonb($3::text)) \
         WHERE endpoint_id = $1",
    )
    .bind(&endpoint_id)
    .bind(&key)
    .bind(&value)
    .execute(pool)
    .await?;
    if res.rows_affected() == 0 {
        bail!("device not found: {endpoint_id}");
    }
    let out = serde_json::json!({ "endpoint_id": endpoint_id, "key": key, "value": value });
    print_output(json, &out, || {
        println!("set label {key}={value} on {endpoint_id}")
    })?;
    Ok(())
}

pub async fn run_device_label_delete(
    pool: &PgPool,
    endpoint_id: String,
    key: String,
    json: bool,
) -> Result<()> {
    let res = sqlx::query(
        "UPDATE devices SET labels = COALESCE(labels, '{}'::jsonb) - $2 WHERE endpoint_id = $1",
    )
    .bind(&endpoint_id)
    .bind(&key)
    .execute(pool)
    .await?;
    if res.rows_affected() == 0 {
        bail!("device not found: {endpoint_id}");
    }
    let out = serde_json::json!({ "endpoint_id": endpoint_id, "deleted_key": key });
    print_output(json, &out, || {
        println!("deleted label {key} from {endpoint_id}")
    })?;
    Ok(())
}

pub async fn run_device_exit_node(
    pool: &PgPool,
    endpoint_id: String,
    enabled: bool,
    json: bool,
) -> Result<()> {
    let (_org_id, net_id) = resolve_device_context(pool, &endpoint_id).await?;
    sqlx::query(
        "INSERT INTO exit_node_config (endpoint_id, network_id, enabled) \
         VALUES ($1, $2, $3) \
         ON CONFLICT (endpoint_id) DO UPDATE SET enabled = EXCLUDED.enabled, updated_at = now()",
    )
    .bind(&endpoint_id)
    .bind(net_id)
    .bind(enabled)
    .execute(pool)
    .await?;
    let out = serde_json::json!({ "endpoint_id": endpoint_id, "exit_node": enabled });
    print_output(json, &out, || {
        println!("exit node {endpoint_id} enabled={enabled}")
    })?;
    Ok(())
}

pub async fn run_device_send_consent(
    pool: &PgPool,
    endpoint_id: String,
    mode: String,
    json: bool,
) -> Result<()> {
    if !matches!(mode.as_str(), "auto_accept" | "prompt" | "deny") {
        bail!("invalid consent mode: {mode}");
    }
    let (org_id,): (String,) =
        sqlx::query_as("SELECT organization_id FROM devices WHERE endpoint_id = $1")
            .bind(&endpoint_id)
            .fetch_one(pool)
            .await
            .context("device not found")?;
    sqlx::query(
        "INSERT INTO endpoint_send_settings (endpoint_id, organization_id, consent_mode) \
         VALUES ($1, $2, $3) \
         ON CONFLICT (endpoint_id) DO UPDATE SET consent_mode = EXCLUDED.consent_mode, updated_at = now()",
    )
    .bind(&endpoint_id)
    .bind(&org_id)
    .bind(&mode)
    .execute(pool)
    .await?;
    let out = serde_json::json!({ "endpoint_id": endpoint_id, "consent_mode": mode });
    print_output(json, &out, || {
        println!("send consent {endpoint_id} mode={mode}")
    })?;
    Ok(())
}

pub async fn run_route(pool: &PgPool, command: RouteAdminCommand, json: bool) -> Result<()> {
    match command {
        RouteAdminCommand::SubnetAdd {
            network,
            endpoint,
            cidr,
            description,
        } => {
            let row: SubnetRouteSummary = sqlx::query_as(
                "INSERT INTO subnet_routes (endpoint_id, network_id, cidr, description, enabled) \
                 VALUES ($1, $2, $3::cidr, $4, true) \
                 RETURNING id, network_id, endpoint_id, cidr::text AS cidr, COALESCE(description, '') AS description, enabled",
            )
            .bind(&endpoint)
            .bind(network)
            .bind(&cidr)
            .bind(&description)
            .fetch_one(pool)
            .await?;
            print_output(json, &row, || {
                println!("added subnet route {} ({})", row.cidr, row.id)
            })?;
        }
        RouteAdminCommand::SubnetDelete { id } => {
            sqlx::query("DELETE FROM subnet_routes WHERE id = $1")
                .bind(id)
                .execute(pool)
                .await?;
            let out = serde_json::json!({ "deleted": id });
            print_output(json, &out, || println!("deleted subnet route {id}"))?;
        }
        RouteAdminCommand::HostnameAdd {
            network,
            endpoint,
            hostname,
            target_ip,
        } => {
            let row: HostnameRouteSummary = sqlx::query_as(
                "INSERT INTO hostname_routes (endpoint_id, network_id, hostname, target_ip, enabled) \
                 VALUES ($1, $2, $3, $4::inet, true) \
                 RETURNING id, network_id, endpoint_id, hostname, COALESCE(host(target_ip), '') AS target_ip, enabled",
            )
            .bind(&endpoint)
            .bind(network)
            .bind(&hostname)
            .bind(&target_ip)
            .fetch_one(pool)
            .await?;
            print_output(json, &row, || {
                println!("added hostname route {} -> {}", row.hostname, row.target_ip)
            })?;
        }
        RouteAdminCommand::HostnameDelete { id } => {
            sqlx::query("DELETE FROM hostname_routes WHERE id = $1")
                .bind(id)
                .execute(pool)
                .await?;
            let out = serde_json::json!({ "deleted": id });
            print_output(json, &out, || println!("deleted hostname route {id}"))?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn run_tunnel_create(
    pool: &PgPool,
    endpoint: String,
    local_port: i32,
    protocol: String,
    subdomain: String,
    edge: Option<Uuid>,
    basic_auth_user: Option<String>,
    domain: String,
    json: bool,
) -> Result<()> {
    let (org_id, net_id) = resolve_device_context(pool, &endpoint).await?;
    let edge_domain = if let Some(edge_id) = edge {
        let found: Option<(String,)> = sqlx::query_as("SELECT domain FROM edges WHERE id = $1")
            .bind(edge_id)
            .fetch_optional(pool)
            .await?;
        found.map(|(d,)| d).unwrap_or(domain)
    } else {
        domain
    };
    let public_hostname = format!("{subdomain}.{edge_domain}");
    let row: TunnelSummary = sqlx::query_as(
        "INSERT INTO tunnels (organization_id, network_id, endpoint_id, edge_id, local_port, protocol, subdomain, public_hostname, status, basic_auth_user) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'active', $9) \
         RETURNING id, organization_id, network_id, endpoint_id, edge_id, local_port, protocol, \
                   subdomain, public_hostname, status, basic_auth_user, error_message, \
                   to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS expires_at, \
                   to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS created_at",
    )
    .bind(&org_id)
    .bind(net_id)
    .bind(&endpoint)
    .bind(edge)
    .bind(local_port)
    .bind(&protocol)
    .bind(&subdomain)
    .bind(&public_hostname)
    .bind(basic_auth_user.as_deref())
    .fetch_one(pool)
    .await?;
    print_output(json, &row, || {
        println!("created tunnel {} ({})", row.public_hostname, row.id)
    })?;
    Ok(())
}

pub async fn run_tunnel_rule_add(
    pool: &PgPool,
    tunnel_id: Uuid,
    kind: String,
    match_pattern: String,
    target_port: i32,
    strip_prefix: bool,
    json: bool,
) -> Result<()> {
    let (org_id,): (String,) = sqlx::query_as("SELECT organization_id FROM tunnels WHERE id = $1")
        .bind(tunnel_id)
        .fetch_one(pool)
        .await
        .context("tunnel not found")?;
    let (path_pattern, external_port) = if kind == "port" {
        let port: i32 = match_pattern
            .trim()
            .parse()
            .context("port match pattern must be a valid port number")?;
        (None, Some(port))
    } else {
        (Some(match_pattern.clone()), None)
    };
    let (id, priority): (Uuid, i32) = sqlx::query_as(
        "INSERT INTO tunnel_routing_rules (tunnel_id, organization_id, kind, priority, path_pattern, external_port, target_port) \
         VALUES ($1, $2, $3, 100, $4, $5, $6) \
         RETURNING id, priority",
    )
    .bind(tunnel_id)
    .bind(&org_id)
    .bind(&kind)
    .bind(path_pattern.as_deref())
    .bind(external_port)
    .bind(target_port)
    .fetch_one(pool)
    .await?;
    let out = TunnelRuleSummary {
        id,
        tunnel_id,
        kind,
        match_pattern,
        target_port,
        strip_prefix,
        priority,
        enabled: true,
    };
    print_output(json, &out, || println!("added tunnel rule {}", out.id))?;
    Ok(())
}

pub async fn run_tunnel_rule_delete(pool: &PgPool, id: Uuid, json: bool) -> Result<()> {
    sqlx::query("DELETE FROM tunnel_routing_rules WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await?;
    let out = serde_json::json!({ "deleted": id });
    print_output(json, &out, || println!("deleted tunnel rule {id}"))?;
    Ok(())
}

pub async fn run_serve(pool: &PgPool, command: ServeAdminCommand, json: bool) -> Result<()> {
    match command {
        ServeAdminCommand::Create {
            endpoint,
            local_port,
            protocol,
            hostname,
            access_mode,
            allowed_tags,
        } => {
            let (org_id, net_id) = resolve_device_context(pool, &endpoint).await?;
            let (id, created_at): (Uuid, String) = sqlx::query_as(
                "INSERT INTO serves (organization_id, network_id, endpoint_id, local_port, protocol, internal_hostname, status, access_mode, allowed_tags) \
                 VALUES ($1, $2, $3, $4, $5, $6, 'active', $7, $8) \
                 RETURNING id, to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')",
            )
            .bind(&org_id)
            .bind(net_id)
            .bind(&endpoint)
            .bind(local_port)
            .bind(&protocol)
            .bind(&hostname)
            .bind(&access_mode)
            .bind(&allowed_tags)
            .fetch_one(pool)
            .await?;
            let out = ServeSummary {
                id,
                organization_id: org_id,
                network_id: net_id,
                endpoint_id: endpoint,
                local_port,
                protocol,
                internal_hostname: hostname,
                access_mode,
                allowed_tags,
                status: "active".to_string(),
                active_sessions: 0,
                created_at,
            };
            print_output(json, &out, || {
                println!("created serve {} ({})", out.internal_hostname, out.id)
            })?;
        }
        ServeAdminCommand::Delete { id } => {
            sqlx::query("DELETE FROM serves WHERE id = $1")
                .bind(id)
                .execute(pool)
                .await?;
            let out = serde_json::json!({ "deleted": id });
            print_output(json, &out, || println!("deleted serve {id}"))?;
        }
    }
    Ok(())
}

pub async fn run_ssh(pool: &PgPool, command: SshAdminCommand, json: bool) -> Result<()> {
    match command {
        SshAdminCommand::Kill { id } => {
            sqlx::query(
                "UPDATE ssh_sessions SET status = 'killed', ended_at = now() WHERE id = $1",
            )
            .bind(id)
            .execute(pool)
            .await?;
            let out = serde_json::json!({ "terminated": id });
            print_output(json, &out, || println!("terminated ssh session {id}"))?;
        }
        SshAdminCommand::PolicyAdd {
            org,
            network,
            name,
            src,
            dst,
            allowed_users,
            record,
            action,
        } => {
            let org_id = resolve_org_id(pool, &org).await?;
            let net_id = resolve_org_network(pool, &org_id, network).await?;
            let db_action = if action == "deny" { "deny" } else { "accept" };
            let src_json = selector_to_json(&src, Some(&name));
            let dst_json = selector_to_json(&dst, None);
            let users_json = serde_json::Value::Array(
                allowed_users
                    .iter()
                    .map(|u| serde_json::Value::String(u.clone()))
                    .collect(),
            );
            let (id, priority): (Uuid, i32) = sqlx::query_as(
                "INSERT INTO ssh_policies (network_id, src_selector, dst_selector, action, users, record, priority) \
                 VALUES ($1, $2, $3, $4, $5, $6, 100) \
                 RETURNING id, priority",
            )
            .bind(net_id)
            .bind(&src_json)
            .bind(&dst_json)
            .bind(db_action)
            .bind(&users_json)
            .bind(record)
            .fetch_one(pool)
            .await?;
            let out = SshPolicySummary {
                id,
                organization_id: org_id,
                network_id: Some(net_id),
                name,
                src,
                dst,
                allowed_users,
                record_session: record,
                action: if db_action == "deny" {
                    "deny".to_string()
                } else {
                    "allow".to_string()
                },
                priority,
            };
            print_output(json, &out, || println!("added ssh policy {}", out.id))?;
        }
        SshAdminCommand::PolicyDelete { id } => {
            sqlx::query("DELETE FROM ssh_policies WHERE id = $1")
                .bind(id)
                .execute(pool)
                .await?;
            let out = serde_json::json!({ "deleted": id });
            print_output(json, &out, || println!("deleted ssh policy {id}"))?;
        }
    }
    Ok(())
}

pub async fn run_transfer(pool: &PgPool, command: TransferAdminCommand, json: bool) -> Result<()> {
    match command {
        TransferAdminCommand::Decide { id, decision } => {
            let status = match decision.as_str() {
                "accept" => "transferring",
                "reject" => "rejected",
                _ => bail!("decision must be accept or reject"),
            };
            sqlx::query("UPDATE file_transfers SET status = $2 WHERE id = $1")
                .bind(id)
                .bind(status)
                .execute(pool)
                .await?;
            let out = serde_json::json!({ "id": id, "status": status });
            print_output(json, &out, || println!("transfer {id} -> {status}"))?;
        }
    }
    Ok(())
}

pub async fn run_domain(pool: &PgPool, command: DomainAdminCommand, json: bool) -> Result<()> {
    ensure_domains_table(pool).await?;
    match command {
        DomainAdminCommand::Add {
            org,
            domain,
            edge,
            tls_mode,
        } => {
            let org_id = resolve_org_id(pool, &org).await?;
            let row: DomainSummary = sqlx::query_as(
                "INSERT INTO organization_domains (organization_id, domain, edge_id, tls_mode, verified) \
                 VALUES ($1, $2, $3, $4, false) \
                 RETURNING id, organization_id, domain, edge_id, tls_mode, verified, \
                           to_char(cert_valid_until AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS cert_valid_until, \
                           to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS created_at",
            )
            .bind(&org_id)
            .bind(&domain)
            .bind(edge)
            .bind(&tls_mode)
            .fetch_one(pool)
            .await?;
            print_output(json, &row, || {
                println!("added domain {} ({})", row.domain, row.id)
            })?;
        }
        DomainAdminCommand::Delete { id } => {
            sqlx::query("DELETE FROM organization_domains WHERE id = $1")
                .bind(id)
                .execute(pool)
                .await?;
            let out = serde_json::json!({ "deleted": id });
            print_output(json, &out, || println!("deleted domain {id}"))?;
        }
    }
    Ok(())
}

pub async fn run_ca(pool: &PgPool, command: CaAdminCommand, json: bool) -> Result<()> {
    match command {
        CaAdminCommand::Rotate { org } => {
            let org_id = resolve_org_id(pool, &org).await?;
            let (slug,): (String,) = sqlx::query_as("SELECT slug FROM organization WHERE id = $1")
                .bind(&org_id)
                .fetch_one(pool)
                .await?;
            let common_name = format!("{slug} Internal CA");

            let mut params = rcgen::CertificateParams::new(Vec::<String>::new())?;
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, &common_name);
            let key = rcgen::KeyPair::generate()?;
            let cert = params.self_signed(&key)?;
            let cert_pem = format!("# CN={common_name}\n{}", cert.pem());
            let fingerprint = format!("sha256:{}", hex::encode(Sha256::digest(cert.der())));
            let encrypted_key = encrypt_pem_if_configured(&key.serialize_pem())?;

            let mut tx = pool.begin().await?;
            sqlx::query(
                "UPDATE organization_cas SET status = 'rotated', rotated_at = now() \
                 WHERE organization_id = $1 AND status = 'active'",
            )
            .bind(&org_id)
            .execute(&mut *tx)
            .await?;

            let (id, not_after, created_at): (Uuid, String, String) = sqlx::query_as(
                "INSERT INTO organization_cas (organization_id, status, certificate_pem, encrypted_private_key, fingerprint_sha256, not_before, not_after) \
                 VALUES ($1, 'active', $2, $3, $4, now(), now() + interval '5 years') \
                 RETURNING id, \
                           to_char(not_after AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), \
                           to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')",
            )
            .bind(&org_id)
            .bind(&cert_pem)
            .bind(&encrypted_key)
            .bind(&fingerprint)
            .fetch_one(&mut *tx)
            .await?;
            tx.commit().await?;

            let out = InternalCaSummary {
                id,
                organization_id: org_id,
                common_name,
                fingerprint,
                status: "active".to_string(),
                not_after,
                issued_certs: 0,
                created_at,
            };
            print_output(json, &out, || {
                println!("rotated internal CA {} ({})", out.common_name, out.id)
            })?;
        }
    }
    Ok(())
}

pub async fn run_policy(pool: &PgPool, command: PolicyAdminCommand, json: bool) -> Result<()> {
    match command {
        PolicyAdminCommand::Add {
            org,
            network,
            name,
            action,
            src,
            dst,
            protocol,
            ports,
            priority,
        } => {
            let org_id = resolve_org_id(pool, &org).await?;
            let scope = if network.is_some() {
                "network"
            } else {
                "organization"
            };
            let src_json = selector_to_json(&src, None);
            let dst_json = selector_to_json(&dst, None);
            let ports_json = ports_to_json(&ports);
            let (id,): (Uuid,) = sqlx::query_as(
                "INSERT INTO policies (organization_id, network_id, scope, slug, src_selector, dst_selector, action, ports, protocol, priority, enabled) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, true) \
                 RETURNING id",
            )
            .bind(&org_id)
            .bind(network)
            .bind(scope)
            .bind(&name)
            .bind(&src_json)
            .bind(&dst_json)
            .bind(&action)
            .bind(&ports_json)
            .bind(&protocol)
            .bind(priority)
            .fetch_one(pool)
            .await?;
            let out = PolicyRuleSummary {
                id,
                organization_id: org_id,
                network_id: network,
                name,
                action,
                src,
                dst,
                protocol,
                ports,
                priority,
                enabled: true,
            };
            print_output(json, &out, || {
                println!("added policy {} ({})", out.name, out.id)
            })?;
        }
        PolicyAdminCommand::Delete { id } => {
            sqlx::query("DELETE FROM policies WHERE id = $1")
                .bind(id)
                .execute(pool)
                .await?;
            let out = serde_json::json!({ "deleted": id });
            print_output(json, &out, || println!("deleted policy {id}"))?;
        }
    }
    Ok(())
}

pub async fn run_posture(pool: &PgPool, command: PostureAdminCommand, json: bool) -> Result<()> {
    match command {
        PostureAdminCommand::Add {
            org,
            network,
            name,
            expression,
            enforcement,
            remediation,
        } => {
            let org_id = resolve_org_id(pool, &org).await?;
            let assertions = serde_json::json!({
                "expression": expression,
                "enforcement": enforcement,
                "remediation": remediation,
                "enabled": true,
            });
            let (id,): (Uuid,) = sqlx::query_as(
                "INSERT INTO posture_definitions (organization_id, network_id, name, description, assertions) \
                 VALUES ($1, $2, $3, $4, $5) \
                 RETURNING id",
            )
            .bind(&org_id)
            .bind(network)
            .bind(&name)
            .bind(&remediation)
            .bind(&assertions)
            .fetch_one(pool)
            .await?;
            let out = PostureDefinitionSummary {
                id,
                organization_id: org_id,
                network_id: network,
                name,
                expression,
                enforcement,
                remediation,
                enabled: true,
            };
            print_output(json, &out, || {
                println!("added posture definition {} ({})", out.name, out.id)
            })?;
        }
        PostureAdminCommand::Delete { id } => {
            sqlx::query("DELETE FROM posture_definitions WHERE id = $1")
                .bind(id)
                .execute(pool)
                .await?;
            let out = serde_json::json!({ "deleted": id });
            print_output(json, &out, || println!("deleted posture definition {id}"))?;
        }
        PostureAdminCommand::Enforcement { mode, org } => {
            if !matches!(mode.as_str(), "monitor" | "warn" | "enforce") {
                bail!("posture enforcement mode must be monitor, warn, or enforce");
            }
            let org_ids: Vec<String> = match org {
                Some(ref o) => vec![resolve_org_id(pool, o).await?],
                None => {
                    let rows: Vec<(String,)> =
                        sqlx::query_as("SELECT id FROM organization WHERE deleted_at IS NULL")
                            .fetch_all(pool)
                            .await?;
                    rows.into_iter().map(|(id,)| id).collect()
                }
            };
            for org_id in &org_ids {
                sqlx::query(
                    "INSERT INTO posture_org_settings (organization_id, mode) \
                     VALUES ($1, $2) \
                     ON CONFLICT (organization_id) DO UPDATE SET mode = EXCLUDED.mode, updated_at = now()",
                )
                .bind(org_id)
                .bind(&mode)
                .execute(pool)
                .await?;
            }
            let out = serde_json::json!({ "mode": mode, "organizations": org_ids.len() });
            print_output(json, &out, || {
                println!("set posture enforcement mode={mode}")
            })?;
        }
    }
    Ok(())
}

pub async fn run_tag(pool: &PgPool, command: TagAdminCommand, json: bool) -> Result<()> {
    match command {
        TagAdminCommand::Add {
            org,
            name,
            description,
            auto_approve,
        } => {
            let org_id = resolve_org_id(pool, &org).await?;
            let meta = serde_json::json!({
                "description": description,
                "auto_approve": auto_approve,
            });
            let (id, created_at): (Uuid, String) = sqlx::query_as(
                "INSERT INTO tag_definitions (organization_id, name, owners) \
                 VALUES ($1, $2, $3) \
                 RETURNING id, to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')",
            )
            .bind(&org_id)
            .bind(&name)
            .bind(&meta)
            .fetch_one(pool)
            .await?;
            let out = TagDefinitionSummary {
                id,
                organization_id: org_id,
                name,
                description,
                auto_approve,
                created_at,
            };
            print_output(json, &out, || {
                println!("added tag {} ({})", out.name, out.id)
            })?;
        }
        TagAdminCommand::Delete { id } => {
            sqlx::query("DELETE FROM tag_definitions WHERE id = $1")
                .bind(id)
                .execute(pool)
                .await?;
            let out = serde_json::json!({ "deleted": id });
            print_output(json, &out, || println!("deleted tag {id}"))?;
        }
    }
    Ok(())
}

pub async fn run_group(pool: &PgPool, command: GroupAdminCommand, json: bool) -> Result<()> {
    match command {
        GroupAdminCommand::Add {
            org,
            network,
            name,
            description,
            endpoints,
        } => {
            let org_id = resolve_org_id(pool, &org).await?;
            let net_id = resolve_org_network(pool, &org_id, network).await?;
            let mut tx = pool.begin().await?;
            let (id,): (Uuid,) = sqlx::query_as(
                "INSERT INTO node_groups (network_id, name, ha_enabled) \
                 VALUES ($1, $2, true) \
                 RETURNING id",
            )
            .bind(net_id)
            .bind(&name)
            .fetch_one(&mut *tx)
            .await?;
            for ep in &endpoints {
                sqlx::query(
                    "INSERT INTO node_group_members (group_id, endpoint_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                )
                .bind(id)
                .bind(ep)
                .execute(&mut *tx)
                .await?;
            }
            tx.commit().await?;
            let out = NodeGroupSummary {
                id,
                organization_id: org_id,
                name,
                description,
                endpoint_ids: endpoints,
            };
            print_output(json, &out, || {
                println!("added node group {} ({})", out.name, out.id)
            })?;
        }
        GroupAdminCommand::Delete { id } => {
            sqlx::query("DELETE FROM node_groups WHERE id = $1")
                .bind(id)
                .execute(pool)
                .await?;
            let out = serde_json::json!({ "deleted": id });
            print_output(json, &out, || println!("deleted node group {id}"))?;
        }
    }
    Ok(())
}

pub async fn run_user(pool: &PgPool, command: UserAdminCommand, json: bool) -> Result<()> {
    match command {
        UserAdminCommand::Invite {
            name,
            email,
            role,
            org,
        } => {
            let id = format!("usr_{}", Uuid::new_v4().simple());
            let (created_at,): (String,) = sqlx::query_as(
                r#"INSERT INTO "user" (id, name, email, email_verified, role)
                   VALUES ($1, $2, $3, false, $4)
                   RETURNING to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')"#,
            )
            .bind(&id)
            .bind(&name)
            .bind(&email)
            .bind(&role)
            .fetch_one(pool)
            .await?;
            if let Some(org_ref) = org {
                let org_id = resolve_org_id(pool, &org_ref).await?;
                let member_id = format!("mem_{}", Uuid::new_v4().simple());
                sqlx::query(
                    "INSERT INTO member (id, organization_id, user_id, role) \
                     VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
                )
                .bind(&member_id)
                .bind(&org_id)
                .bind(&id)
                .bind(&role)
                .execute(pool)
                .await?;
            }
            let out = UserSummary {
                id,
                name,
                email,
                role,
                status: "invited".to_string(),
                last_active_at: None,
                created_at,
            };
            print_output(json, &out, || {
                println!("invited user {} ({})", out.email, out.id)
            })?;
        }
        UserAdminCommand::SetRole { user_id, role } => {
            let res =
                sqlx::query(r#"UPDATE "user" SET role = $2, updated_at = now() WHERE id = $1"#)
                    .bind(&user_id)
                    .bind(&role)
                    .execute(pool)
                    .await?;
            if res.rows_affected() == 0 {
                bail!("user not found: {user_id}");
            }
            sqlx::query("UPDATE member SET role = $2 WHERE user_id = $1")
                .bind(&user_id)
                .bind(&role)
                .execute(pool)
                .await?;
            let out = serde_json::json!({ "user_id": user_id, "role": role });
            print_output(json, &out, || {
                println!("updated role for {user_id} -> {role}")
            })?;
        }
        UserAdminCommand::Delete { user_id } => {
            sqlx::query(r#"DELETE FROM "user" WHERE id = $1"#)
                .bind(&user_id)
                .execute(pool)
                .await?;
            let out = serde_json::json!({ "deleted": user_id });
            print_output(json, &out, || println!("deleted user {user_id}"))?;
        }
    }
    Ok(())
}

pub async fn run_role(pool: &PgPool, command: RoleAdminCommand, json: bool) -> Result<()> {
    match command {
        RoleAdminCommand::Add {
            org,
            name,
            position,
            permissions,
        } => {
            let org_id = resolve_org_id(pool, &org).await?;
            let id = format!("role_{}", Uuid::new_v4().simple());
            let perm_json = serde_json::to_string(&permissions)?;
            sqlx::query(
                "INSERT INTO organization_role (id, organization_id, role, permission, position) \
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(&id)
            .bind(&org_id)
            .bind(&name)
            .bind(&perm_json)
            .bind(position)
            .execute(pool)
            .await?;
            let out = RoleSummary {
                id,
                organization_id: org_id,
                name,
                position,
                permissions,
            };
            print_output(json, &out, || {
                println!("added role {} ({})", out.name, out.id)
            })?;
        }
        RoleAdminCommand::Delete { id } => {
            sqlx::query("DELETE FROM organization_role WHERE id = $1")
                .bind(&id)
                .execute(pool)
                .await?;
            let out = serde_json::json!({ "deleted": id });
            print_output(json, &out, || println!("deleted role {id}"))?;
        }
    }
    Ok(())
}

pub async fn run_api_key(pool: &PgPool, command: ApiKeyAdminCommand, json: bool) -> Result<()> {
    match command {
        ApiKeyAdminCommand::Create {
            org,
            name,
            scopes,
            ttl_days,
        } => {
            let org_id = resolve_org_id(pool, &org).await?;
            let secret = generate_secret_token("wk");
            let prefix = secret.chars().take(12).collect::<String>();
            let hashed = hash_token(&secret);
            let row: ApiKeySummary = sqlx::query_as(
                "INSERT INTO api_keys (organization_id, name, secret_prefix, hashed_secret, scopes, expires_at) \
                 VALUES ($1, $2, $3, $4, $5, now() + make_interval(days => $6)) \
                 RETURNING id, organization_id, name, COALESCE(secret_prefix, '') AS prefix, scopes, \
                           to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS expires_at, \
                           to_char(revoked_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS revoked_at, \
                           to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS created_at",
            )
            .bind(&org_id)
            .bind(&name)
            .bind(&prefix)
            .bind(&hashed)
            .bind(&scopes)
            .bind(ttl_days.max(1) as i32)
            .fetch_one(pool)
            .await?;
            let out = serde_json::json!({
                "api_key": row,
                "secret": secret,
                "expires_at": row.expires_at,
            });
            print_output(json, &out, || {
                println!("created api key {} ({})", row.name, row.id);
                println!("secret={secret}");
            })?;
        }
        ApiKeyAdminCommand::Revoke { id } => {
            sqlx::query("UPDATE api_keys SET revoked_at = now() WHERE id = $1")
                .bind(id)
                .execute(pool)
                .await?;
            let out = serde_json::json!({ "revoked": id });
            print_output(json, &out, || println!("revoked api key {id}"))?;
        }
    }
    Ok(())
}

#[derive(sqlx::FromRow)]
struct TunnelRuleRow {
    id: Uuid,
    tunnel_id: Uuid,
    kind: String,
    path_pattern: Option<String>,
    external_port: Option<i32>,
    target_port: i32,
    priority: i32,
}

pub async fn list_tunnel_rules(pool: &PgPool) -> Result<Vec<TunnelRuleSummary>> {
    let rows: Vec<TunnelRuleRow> = sqlx::query_as(
        "SELECT id, tunnel_id, kind, path_pattern, external_port, target_port, priority \
         FROM tunnel_routing_rules ORDER BY priority ASC, created_at ASC",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let match_pattern = r
                .path_pattern
                .or_else(|| r.external_port.map(|p| p.to_string()))
                .unwrap_or_default();
            TunnelRuleSummary {
                id: r.id,
                tunnel_id: r.tunnel_id,
                kind: r.kind,
                match_pattern,
                target_port: r.target_port,
                strip_prefix: false,
                priority: r.priority,
                enabled: true,
            }
        })
        .collect())
}

#[derive(sqlx::FromRow)]
struct ServeRow {
    id: Uuid,
    organization_id: String,
    network_id: Uuid,
    endpoint_id: String,
    local_port: i32,
    protocol: String,
    internal_hostname: String,
    access_mode: String,
    allowed_tags: Vec<String>,
    status: String,
    active_sessions: i64,
    created_at: String,
}

pub async fn list_serves(pool: &PgPool) -> Result<Vec<ServeSummary>> {
    let rows: Vec<ServeRow> = sqlx::query_as(
        "SELECT s.id, s.organization_id, s.network_id, s.endpoint_id, s.local_port, s.protocol, \
                s.internal_hostname, s.access_mode, s.allowed_tags, s.status, \
                (SELECT COUNT(*)::bigint FROM serve_sessions ss WHERE ss.serve_id = s.id) AS active_sessions, \
                to_char(s.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS created_at \
         FROM serves s ORDER BY s.created_at DESC",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| ServeSummary {
            id: r.id,
            organization_id: r.organization_id,
            network_id: r.network_id,
            endpoint_id: r.endpoint_id,
            local_port: r.local_port,
            protocol: r.protocol,
            internal_hostname: r.internal_hostname,
            access_mode: r.access_mode,
            allowed_tags: r.allowed_tags,
            status: if r.status == "stopped" {
                "stopped".to_string()
            } else {
                "active".to_string()
            },
            active_sessions: r.active_sessions,
            created_at: r.created_at,
        })
        .collect())
}

pub async fn list_subnet_routes(pool: &PgPool) -> Result<Vec<SubnetRouteSummary>> {
    Ok(sqlx::query_as(
        "SELECT id, network_id, endpoint_id, cidr::text AS cidr, COALESCE(description, '') AS description, enabled \
         FROM subnet_routes ORDER BY created_at ASC",
    )
    .fetch_all(pool)
    .await?)
}

pub async fn list_hostname_routes(pool: &PgPool) -> Result<Vec<HostnameRouteSummary>> {
    Ok(sqlx::query_as(
        "SELECT id, network_id, endpoint_id, hostname, COALESCE(host(target_ip), '') AS target_ip, enabled \
         FROM hostname_routes ORDER BY created_at ASC",
    )
    .fetch_all(pool)
    .await?)
}

pub async fn list_domains(pool: &PgPool) -> Result<Vec<DomainSummary>> {
    let exists: Option<(Option<String>,)> =
        sqlx::query_as("SELECT to_regclass('public.organization_domains')::text")
            .fetch_optional(pool)
            .await?;
    if exists.and_then(|(v,)| v).is_none() {
        return Ok(Vec::new());
    }
    Ok(sqlx::query_as(
        "SELECT id, organization_id, domain, edge_id, tls_mode, verified, \
                to_char(cert_valid_until AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS cert_valid_until, \
                to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS created_at \
         FROM organization_domains ORDER BY created_at ASC",
    )
    .fetch_all(pool)
    .await?)
}

#[derive(sqlx::FromRow)]
struct InternalCaRow {
    id: Uuid,
    organization_id: String,
    certificate_pem: String,
    fingerprint_sha256: String,
    status: String,
    not_after: String,
    issued_certs: i64,
    created_at: String,
}

pub async fn list_internal_cas(pool: &PgPool) -> Result<Vec<InternalCaSummary>> {
    let rows: Vec<InternalCaRow> = sqlx::query_as(
        "SELECT ca.id, ca.organization_id, ca.certificate_pem, ca.fingerprint_sha256, ca.status, \
                to_char(ca.not_after AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS not_after, \
                (SELECT COUNT(*)::bigint FROM internal_certificates ic WHERE ic.ca_id = ca.id) AS issued_certs, \
                to_char(ca.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS created_at \
         FROM organization_cas ca ORDER BY ca.created_at DESC",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let common_name = extract_cn_from_pem_or_default(
                &r.certificate_pem,
                &format!("{} Internal CA", r.organization_id),
            );
            InternalCaSummary {
                id: r.id,
                organization_id: r.organization_id,
                common_name,
                fingerprint: r.fingerprint_sha256,
                status: r.status,
                not_after: r.not_after,
                issued_certs: r.issued_certs,
                created_at: r.created_at,
            }
        })
        .collect())
}

pub async fn list_ssh_sessions(pool: &PgPool) -> Result<Vec<SshSessionSummary>> {
    Ok(sqlx::query_as(
        "SELECT id, organization_id, src_endpoint_id AS source_endpoint_id, dst_endpoint_id AS target_endpoint_id, \
                target_user, \
                CASE status WHEN 'ended' THEN 'closed' WHEN 'killed' THEN 'terminated' ELSE status END AS status, \
                recorded, \
                to_char(started_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS started_at, \
                to_char(ended_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS ended_at \
         FROM ssh_sessions ORDER BY started_at DESC LIMIT 200",
    )
    .fetch_all(pool)
    .await?)
}

#[derive(sqlx::FromRow)]
struct SshPolicyRow {
    id: Uuid,
    organization_id: String,
    network_id: Uuid,
    src_selector: serde_json::Value,
    dst_selector: serde_json::Value,
    action: String,
    users: serde_json::Value,
    record: bool,
    priority: i32,
}

pub async fn list_ssh_policies(pool: &PgPool) -> Result<Vec<SshPolicySummary>> {
    let rows: Vec<SshPolicyRow> = sqlx::query_as(
        "SELECT sp.id, n.organization_id, sp.network_id, sp.src_selector, sp.dst_selector, \
                sp.action, sp.users, sp.record, sp.priority \
         FROM ssh_policies sp \
         JOIN networks n ON n.id = sp.network_id \
         ORDER BY sp.priority ASC, sp.created_at ASC",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let name = r
                .src_selector
                .get("name")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("ssh-{}", &r.id.to_string()[..8]));
            let allowed_users = r
                .users
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            SshPolicySummary {
                id: r.id,
                organization_id: r.organization_id,
                network_id: Some(r.network_id),
                name,
                src: normalize_selector_str(&r.src_selector),
                dst: normalize_selector_str(&r.dst_selector),
                allowed_users,
                record_session: r.record,
                action: if r.action == "deny" {
                    "deny".to_string()
                } else {
                    "allow".to_string()
                },
                priority: r.priority,
            }
        })
        .collect())
}

pub async fn list_transfers(pool: &PgPool) -> Result<Vec<TransferSummary>> {
    Ok(sqlx::query_as(
        "SELECT id, organization_id, sender_endpoint_id, COALESCE(receiver_endpoint_id, '') AS receiver_endpoint_id, \
                file_name AS filename, size_bytes, \
                CASE status WHEN 'offered' THEN 'pending' ELSE status END AS status, \
                to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS created_at \
         FROM file_transfers ORDER BY created_at DESC LIMIT 200",
    )
    .fetch_all(pool)
    .await?)
}

pub async fn list_tags(pool: &PgPool) -> Result<Vec<TagDefinitionSummary>> {
    let rows: Vec<(Uuid, String, String, serde_json::Value, String)> = sqlx::query_as(
        "SELECT id, organization_id, name, owners, \
                to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') \
         FROM tag_definitions ORDER BY name ASC",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, organization_id, name, owners, created_at)| {
            let description = owners
                .get("description")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let auto_approve = owners
                .get("auto_approve")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            TagDefinitionSummary {
                id,
                organization_id,
                name,
                description,
                auto_approve,
                created_at,
            }
        })
        .collect())
}

pub async fn list_node_groups(pool: &PgPool) -> Result<Vec<NodeGroupSummary>> {
    let groups: Vec<(Uuid, String, String)> = sqlx::query_as(
        "SELECT ng.id, n.organization_id, ng.name \
         FROM node_groups ng JOIN networks n ON n.id = ng.network_id \
         ORDER BY ng.name ASC",
    )
    .fetch_all(pool)
    .await?;
    let members: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT group_id, endpoint_id FROM node_group_members ORDER BY priority ASC, joined_at ASC",
    )
    .fetch_all(pool)
    .await?;
    let mut map: HashMap<Uuid, Vec<String>> = HashMap::new();
    for (gid, ep) in members {
        map.entry(gid).or_default().push(ep);
    }
    Ok(groups
        .into_iter()
        .map(|(id, organization_id, name)| NodeGroupSummary {
            id,
            organization_id,
            name,
            description: String::new(),
            endpoint_ids: map.remove(&id).unwrap_or_default(),
        })
        .collect())
}

#[derive(sqlx::FromRow)]
struct PostureDefinitionRow {
    id: Uuid,
    organization_id: String,
    network_id: Option<Uuid>,
    name: String,
    description: Option<String>,
    assertions: serde_json::Value,
}

pub async fn list_posture_definitions(pool: &PgPool) -> Result<Vec<PostureDefinitionSummary>> {
    let rows: Vec<PostureDefinitionRow> = sqlx::query_as(
        "SELECT id, organization_id, network_id, name, description, assertions \
         FROM posture_definitions ORDER BY created_at ASC",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let expression = r
                .assertions
                .get("expression")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| r.assertions.to_string());
            let enforcement = r
                .assertions
                .get("enforcement")
                .and_then(|v| v.as_str())
                .unwrap_or("warn")
                .to_string();
            let remediation = r
                .assertions
                .get("remediation")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .or(r.description)
                .unwrap_or_default();
            let enabled = r
                .assertions
                .get("enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            PostureDefinitionSummary {
                id: r.id,
                organization_id: r.organization_id,
                network_id: r.network_id,
                name: r.name,
                expression,
                enforcement,
                remediation,
                enabled,
            }
        })
        .collect())
}

pub async fn list_posture_evaluations(pool: &PgPool) -> Result<Vec<PostureEvaluationSummary>> {
    let rows: Vec<(String, String, bool, Option<i32>, String)> = sqlx::query_as(
        "SELECT pe.endpoint_id, pd.name, pe.passed, pe.score, \
                to_char(pe.evaluated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') \
         FROM posture_evaluations pe \
         JOIN posture_definitions pd ON pd.id = pe.posture_definition_id \
         ORDER BY pe.evaluated_at DESC",
    )
    .fetch_all(pool)
    .await?;
    let mut by_ep: HashMap<String, PostureEvaluationSummary> = HashMap::new();
    for (endpoint_id, def_name, passed, score, evaluated_at) in rows {
        let entry = by_ep
            .entry(endpoint_id.clone())
            .or_insert_with(|| PostureEvaluationSummary {
                endpoint_id,
                score: score.unwrap_or(100),
                compliant: true,
                passed: Vec::new(),
                failed: Vec::new(),
                evaluated_at,
            });
        if passed {
            if !entry.passed.contains(&def_name) {
                entry.passed.push(def_name);
            }
        } else {
            entry.compliant = false;
            if !entry.failed.contains(&def_name) {
                entry.failed.push(def_name);
            }
        }
    }
    Ok(by_ep.into_values().collect())
}

pub async fn list_users(pool: &PgPool) -> Result<Vec<UserSummary>> {
    Ok(sqlx::query_as(
        r#"SELECT id, name, email, COALESCE(role, 'member') AS role,
                  CASE WHEN COALESCE(banned, false) THEN 'banned'
                       WHEN email_verified THEN 'active'
                       ELSE 'invited' END AS status,
                  to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS last_active_at,
                  to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at
           FROM "user" ORDER BY created_at ASC"#,
    )
    .fetch_all(pool)
    .await?)
}

pub async fn list_roles(pool: &PgPool) -> Result<Vec<RoleSummary>> {
    let rows: Vec<(String, String, String, i32, String)> = sqlx::query_as(
        "SELECT id, organization_id, role, position, permission \
         FROM organization_role ORDER BY position ASC, role ASC",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, organization_id, name, position, perm)| {
            let permissions: Vec<String> = serde_json::from_str(&perm).unwrap_or_else(|_| {
                perm.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            });
            RoleSummary {
                id,
                organization_id,
                name,
                position,
                permissions,
            }
        })
        .collect())
}

pub async fn list_api_keys(pool: &PgPool) -> Result<Vec<ApiKeySummary>> {
    Ok(sqlx::query_as(
        "SELECT id, organization_id, name, COALESCE(secret_prefix, '') AS prefix, scopes, \
                to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS expires_at, \
                to_char(revoked_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS revoked_at, \
                to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS created_at \
         FROM api_keys ORDER BY created_at DESC",
    )
    .fetch_all(pool)
    .await?)
}

pub async fn list_audit_logs(pool: &PgPool) -> Result<Vec<AuditLogSummary>> {
    Ok(sqlx::query_as(
        "SELECT sequence_number AS sequence, \
                to_char(time AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS time, \
                COALESCE(actor_name, actor_email, actor_id) AS actor, \
                COALESCE(target_type || '.' || activity_id::text, 'audit') AS action, \
                COALESCE(target_name, target_id) AS resource, \
                CASE WHEN status_id = 1 THEN 'ok' WHEN status_id = 2 THEN 'denied' ELSE 'error' END AS outcome, \
                message AS detail \
         FROM audit_events ORDER BY sequence_number DESC LIMIT 200",
    )
    .fetch_all(pool)
    .await?)
}

#[derive(sqlx::FromRow)]
struct PolicyRow {
    id: Uuid,
    organization_id: String,
    network_id: Option<Uuid>,
    slug: Option<String>,
    action: String,
    src_selector: serde_json::Value,
    dst_selector: serde_json::Value,
    protocol: Option<String>,
    ports: serde_json::Value,
    priority: i32,
    enabled: bool,
}

pub async fn list_policies(pool: &PgPool) -> Result<Vec<PolicyRuleSummary>> {
    let rows: Vec<PolicyRow> = sqlx::query_as(
        "SELECT id, organization_id, network_id, slug, action, src_selector, dst_selector, \
                protocol, ports, priority, enabled \
         FROM policies ORDER BY priority ASC, created_at ASC",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| PolicyRuleSummary {
            id: r.id,
            organization_id: r.organization_id,
            network_id: r.network_id,
            name: r
                .slug
                .unwrap_or_else(|| format!("rule-{}", &r.id.to_string()[..8])),
            action: r.action,
            src: normalize_selector_str(&r.src_selector),
            dst: normalize_selector_str(&r.dst_selector),
            protocol: r.protocol.unwrap_or_else(|| "any".to_string()),
            ports: ports_from_json(&r.ports),
            priority: r.priority,
            enabled: r.enabled,
        })
        .collect())
}

pub async fn query_ops_summary(pool: &PgPool) -> Result<OpsSnapshotSummary> {
    let mode_row: Option<(String,)> =
        sqlx::query_as("SELECT mode FROM posture_org_settings ORDER BY updated_at DESC LIMIT 1")
            .fetch_optional(pool)
            .await?;
    let posture_enforcement = mode_row
        .map(|(m,)| m)
        .unwrap_or_else(|| "monitor".to_string());

    let mig_exists: Option<(Option<String>,)> =
        sqlx::query_as("SELECT to_regclass('public._warp_migrations')::text")
            .fetch_optional(pool)
            .await?;
    let migrations_applied = if mig_exists.and_then(|(v,)| v).is_some() {
        let (cnt,): (i64,) = sqlx::query_as("SELECT COUNT(*)::bigint FROM _warp_migrations")
            .fetch_one(pool)
            .await?;
        cnt as usize
    } else {
        0
    };

    let (audit_count,): (i64,) = sqlx::query_as("SELECT COUNT(*)::bigint FROM audit_events")
        .fetch_one(pool)
        .await?;

    Ok(OpsSnapshotSummary {
        posture_enforcement,
        migrations_applied,
        migrations_total: MIGRATIONS.len(),
        last_audit_verified_at: None,
        last_audit_events: audit_count,
        last_audit_ok: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selector_and_ports_round_trip() {
        let sel = selector_to_json("tag:infra", Some("ssh-admin"));
        assert_eq!(normalize_selector_str(&sel), "tag:infra");
        assert_eq!(sel.get("name").and_then(|v| v.as_str()), Some("ssh-admin"));

        let star = ports_to_json("*");
        assert_eq!(ports_from_json(&star), "*");

        let list = ports_to_json("22, 443, 8000-8080");
        assert_eq!(ports_from_json(&list), "22,443,8000-8080");
    }

    #[test]
    fn ca_cn_extraction_reads_comment_header() {
        assert_eq!(
            extract_cn_from_pem_or_default(
                "# CN=home Internal CA\n-----BEGIN CERTIFICATE-----",
                "fallback"
            ),
            "home Internal CA"
        );
        assert_eq!(
            extract_cn_from_pem_or_default("-----BEGIN CERTIFICATE-----", "fallback"),
            "fallback"
        );
    }

    #[test]
    fn clap_parses_all_extended_admin_subcommands() {
        use crate::server::admin::AdminArgs;
        use clap::Parser;

        #[derive(Parser)]
        struct TestCli {
            #[command(flatten)]
            admin: AdminArgs,
        }

        let id = "11111111-1111-7111-8111-000000000001";
        let cases: &[&[&str]] = &[
            &["admin", "--json", "snapshot"],
            &[
                "admin",
                "--json",
                "org",
                "create",
                "--name",
                "Home",
                "--slug",
                "home",
                "--quick-enroll=false",
            ],
            &["admin", "--json", "device", "tag-add", "ep-1", "gpu"],
            &["admin", "--json", "device", "tag-remove", "ep-1", "gpu"],
            &[
                "admin",
                "--json",
                "device",
                "label-set",
                "ep-1",
                "tier",
                "core",
            ],
            &["admin", "--json", "device", "label-delete", "ep-1", "tier"],
            &[
                "admin",
                "--json",
                "device",
                "exit-node",
                "ep-1",
                "--enabled=true",
            ],
            &[
                "admin",
                "--json",
                "device",
                "exit-node",
                "ep-1",
                "--enabled=false",
            ],
            &[
                "admin",
                "--json",
                "device",
                "send-consent",
                "ep-1",
                "--mode",
                "auto_accept",
            ],
            &[
                "admin",
                "--json",
                "route",
                "subnet-add",
                "--network",
                id,
                "--endpoint",
                "ep-1",
                "--cidr",
                "192.168.10.0/24",
                "--description",
                "lan",
            ],
            &["admin", "--json", "route", "subnet-delete", id],
            &[
                "admin",
                "--json",
                "route",
                "hostname-add",
                "--network",
                id,
                "--endpoint",
                "ep-1",
                "--hostname",
                "nas.internal",
                "--target-ip",
                "10.70.0.10",
            ],
            &["admin", "--json", "route", "hostname-delete", id],
            &[
                "admin",
                "--json",
                "tunnel",
                "create",
                "--endpoint",
                "ep-1",
                "--local-port",
                "8080",
                "--protocol",
                "https",
                "--subdomain",
                "app",
                "--domain",
                "bresilla.app",
                "--edge",
                id,
                "--basic-auth-user",
                "admin",
            ],
            &[
                "admin",
                "--json",
                "tunnel",
                "rule-add",
                "--tunnel",
                id,
                "--kind",
                "path",
                "--match",
                "/api/*",
                "--target-port",
                "9090",
                "--strip-prefix",
            ],
            &["admin", "--json", "tunnel", "rule-delete", id],
            &[
                "admin",
                "--json",
                "serve",
                "create",
                "--endpoint",
                "ep-1",
                "--local-port",
                "3000",
                "--protocol",
                "https",
                "--hostname",
                "metrics.internal",
                "--access-mode",
                "tags",
                "--allowed-tag",
                "infra",
            ],
            &["admin", "--json", "serve", "delete", id],
            &["admin", "--json", "ssh", "kill", id],
            &[
                "admin",
                "--json",
                "ssh",
                "policy-add",
                "--org",
                "org-1",
                "--name",
                "ops-ssh",
                "--src",
                "tag:ops",
                "--dst",
                "tag:infra",
                "--action",
                "allow",
                "--user",
                "root",
                "--user",
                "admin",
                "--record",
            ],
            &["admin", "--json", "ssh", "policy-delete", id],
            &[
                "admin",
                "--json",
                "transfer",
                "decide",
                id,
                "--decision",
                "accept",
            ],
            &[
                "admin",
                "--json",
                "domain",
                "add",
                "--org",
                "org-1",
                "--domain",
                "apps.example.com",
                "--tls-mode",
                "acme_http01",
                "--edge",
                id,
            ],
            &["admin", "--json", "domain", "delete", id],
            &["admin", "--json", "ca", "rotate", "--org", "org-1"],
            &[
                "admin",
                "--json",
                "policy",
                "add",
                "--org",
                "org-1",
                "--name",
                "allow-https",
                "--action",
                "allow",
                "--src",
                "tag:infra",
                "--dst",
                "*",
                "--protocol",
                "tcp",
                "--ports",
                "443",
                "--priority",
                "50",
                "--network",
                id,
            ],
            &["admin", "--json", "policy", "delete", id],
            &[
                "admin",
                "--json",
                "posture",
                "add",
                "--org",
                "org-1",
                "--name",
                "disk-enc",
                "--expression",
                "disk.encrypted == true",
                "--enforcement",
                "enforce",
                "--remediation",
                "enable LUKS",
            ],
            &["admin", "--json", "posture", "delete", id],
            &[
                "admin",
                "--json",
                "posture",
                "enforcement",
                "--mode",
                "enforce",
            ],
            &[
                "admin",
                "--json",
                "tag",
                "add",
                "--org",
                "org-1",
                "--name",
                "infra",
                "--description",
                "core",
                "--auto-approve",
            ],
            &["admin", "--json", "tag", "delete", id],
            &[
                "admin",
                "--json",
                "group",
                "add",
                "--org",
                "org-1",
                "--name",
                "edge-pool",
                "--description",
                "ha",
                "--endpoint",
                "ep-1",
                "--endpoint",
                "ep-2",
            ],
            &["admin", "--json", "group", "delete", id],
            &[
                "admin",
                "--json",
                "user",
                "invite",
                "--name",
                "Alice",
                "--email",
                "alice@example.com",
                "--role",
                "admin",
            ],
            &[
                "admin", "--json", "user", "set-role", "usr-1", "--role", "owner",
            ],
            &["admin", "--json", "user", "delete", "usr-1"],
            &[
                "admin",
                "--json",
                "role",
                "add",
                "--org",
                "org-1",
                "--name",
                "operator",
                "--position",
                "20",
                "--permission",
                "devices:read",
            ],
            &["admin", "--json", "role", "delete", "role-1"],
            &[
                "admin",
                "--json",
                "api-key",
                "create",
                "--org",
                "org-1",
                "--name",
                "ci",
                "--ttl-days",
                "90",
                "--scope",
                "devices:read",
            ],
            &["admin", "--json", "api-key", "revoke", id],
        ];
        for argv in cases {
            TestCli::try_parse_from(*argv)
                .unwrap_or_else(|e| panic!("failed to parse {:?}: {e}", argv));
        }
    }
}
