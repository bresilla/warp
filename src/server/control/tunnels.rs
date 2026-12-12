//! Agent-facing tunnel create / lifecycle + edge register / heartbeat.

use axum::Json;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::server::control::auth::{AuthError, authenticate};
use crate::server::control::db;
use crate::server::control::device_handlers::authenticate_device_or_user;
use crate::server::control::pg_inet;
use crate::server::control::state::SharedState;
use crate::server::control::token_hash::hash_token;

fn err(code: StatusCode, msg: &str) -> Response {
    (code, Json(json!({ "error": msg }))).into_response()
}

fn internal_err(ctx: &str, e: impl std::fmt::Display) -> Response {
    tracing::error!(error = %e, context = ctx, "internal error in tunnels handler");
    err(StatusCode::INTERNAL_SERVER_ERROR, "internal server error")
}

fn validate_subdomain_label(raw: &str) -> Result<String, &'static str> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() || s.len() > 63 {
        return Err("subdomain must be 1..=63 characters");
    }
    if s.starts_with('-') || s.ends_with('-') {
        return Err("subdomain must not start or end with '-'");
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err("subdomain must contain only [a-z0-9-]");
    }
    Ok(s)
}

type ActiveTunnelRow = (
    String,
    String,
    String,
    i32,
    String,
    Option<String>,
    Option<String>,
    String,
);

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EdgeRegisterBody {
    pub endpoint_id: String,
    pub public_ip: Option<String>,
    #[serde(default)]
    pub agent_version: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EdgeRegisterResponse {
    pub edge_id: String,
    pub name: String,
    pub domain: String,
    /// True only for Warp Cloud hosted edges (not self-hosted customer edges).
    pub metering_enabled: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EdgeHeartbeatBody {
    pub endpoint_id: String,
    #[serde(default)]
    pub active_tunnels: u32,
    /// ISO-8601 cert notAfter from the edge TLS cert, when known.
    #[serde(default)]
    pub cert_valid_until: Option<String>,
}

fn bearer_token(req: &Request<Body>) -> Option<String> {
    req.headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer ").map(str::to_string))
}

#[allow(clippy::type_complexity)]
pub async fn edge_register_handler(
    State(state): State<SharedState>,
    req: Request<Body>,
) -> Response {
    let token = match bearer_token(&req) {
        Some(t) => t,
        None => return err(StatusCode::UNAUTHORIZED, "missing Bearer token"),
    };
    let body_bytes = match axum::body::to_bytes(req.into_body(), 64 * 1024).await {
        Ok(b) => b,
        Err(_) => return err(StatusCode::BAD_REQUEST, "invalid body"),
    };
    let body: EdgeRegisterBody = match serde_json::from_slice(&body_bytes) {
        Ok(v) => v,
        Err(_) => return err(StatusCode::BAD_REQUEST, "invalid json"),
    };
    if body.endpoint_id.len() != 64 || !body.endpoint_id.chars().all(|c| c.is_ascii_hexdigit()) {
        return err(StatusCode::BAD_REQUEST, "invalid endpoint_id");
    }

    let token_hash = hash_token(&token);
    let now = db::now_rfc3339();
    let mut tx = match db::begin_write(&state.pool).await {
        Ok(t) => t,
        Err(e) => return internal_err("edge_register_begin", e),
    };

    let row: Option<(String, String, String, String, bool)> = match sqlx::query_as(
        "SELECT t.edge_id, e.name, e.domain, e.kind, t.used_at IS NOT NULL \
             FROM edge_registration_tokens t \
             JOIN edges e ON e.id = t.edge_id \
             WHERE t.token_hash = $1 AND t.expires_at > $2",
    )
    .bind(&token_hash)
    .bind(&now)
    .fetch_optional(&mut *tx)
    .await
    {
        Ok(r) => r,
        Err(e) => return internal_err("edge_register_lookup", e),
    };

    let Some((edge_id, name, domain, kind, was_used)) = row else {
        return err(StatusCode::UNAUTHORIZED, "invalid or expired edge token");
    };

    // First use claims the token; reconnects with the same token are allowed
    // when the endpoint id matches the stored public_key.
    if was_used {
        let existing: Option<(Option<String>,)> =
            match sqlx::query_as("SELECT public_key FROM edges WHERE id = $1")
                .bind(&edge_id)
                .fetch_optional(&mut *tx)
                .await
            {
                Ok(r) => r,
                Err(e) => return internal_err("edge_register_existing_pk", e),
            };
        if existing.and_then(|(pk,)| pk).as_deref() != Some(body.endpoint_id.as_str()) {
            return err(StatusCode::UNAUTHORIZED, "edge token already used");
        }
    }

    if let Err(e) = sqlx::query(
        "UPDATE edges SET public_key = $2, status = 'healthy', \
         last_heartbeat_at = $4, updated_at = $4, \
         public_ip = COALESCE($3, public_ip) \
         WHERE id = $1",
    )
    .bind(&edge_id)
    .bind(&body.endpoint_id)
    .bind(body.public_ip.as_deref())
    .bind(&now)
    .execute(&mut *tx)
    .await
    {
        return internal_err("edge_register_update", e);
    }

    if !was_used
        && let Err(e) =
            sqlx::query("UPDATE edge_registration_tokens SET used_at = $2 WHERE token_hash = $1")
                .bind(&token_hash)
                .bind(&now)
                .execute(&mut *tx)
                .await
    {
        return internal_err("edge_register_mark_used", e);
    }

    if let Err(e) = tx.commit().await {
        return internal_err("edge_register_commit", e);
    }

    let _ = (&body.agent_version, &kind);
    let metering_enabled = false;
    (
        StatusCode::OK,
        Json(EdgeRegisterResponse {
            edge_id,
            name,
            domain,
            metering_enabled,
        }),
    )
        .into_response()
}

pub async fn edge_heartbeat_handler(
    State(state): State<SharedState>,
    req: Request<Body>,
) -> Response {
    let token = match bearer_token(&req) {
        Some(t) => t,
        None => return err(StatusCode::UNAUTHORIZED, "missing Bearer token"),
    };
    let body_bytes = match axum::body::to_bytes(req.into_body(), 64 * 1024).await {
        Ok(b) => b,
        Err(_) => return err(StatusCode::BAD_REQUEST, "invalid body"),
    };
    let body: EdgeHeartbeatBody = match serde_json::from_slice(&body_bytes) {
        Ok(v) => v,
        Err(_) => return err(StatusCode::BAD_REQUEST, "invalid json"),
    };

    let token_hash = hash_token(&token);
    let edge_id: Option<String> = match sqlx::query_scalar(
        "SELECT e.id FROM edges e \
         JOIN edge_registration_tokens t ON t.edge_id = e.id \
         WHERE t.token_hash = $1 AND e.public_key = $2 \
           AND e.status <> 'disabled'",
    )
    .bind(&token_hash)
    .bind(&body.endpoint_id)
    .fetch_optional(&state.pool)
    .await
    {
        Ok(r) => r,
        Err(e) => return internal_err("edge_heartbeat_lookup", e),
    };

    let Some(edge_id) = edge_id else {
        return err(StatusCode::UNAUTHORIZED, "unknown edge");
    };

    let now = db::now_rfc3339();
    if let Some(cert_valid_until) = body.cert_valid_until.as_deref() {
        let existing_meta: Option<String> =
            sqlx::query_scalar("SELECT metadata FROM edges WHERE id = $1")
                .bind(&edge_id)
                .fetch_optional(&state.pool)
                .await
                .unwrap_or(None);
        let mut obj = existing_meta
            .as_deref()
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok())
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
        obj.insert(
            "certValidUntil".into(),
            serde_json::Value::String(cert_valid_until.to_string()),
        );
        let meta_str = serde_json::to_string(&serde_json::Value::Object(obj))
            .unwrap_or_else(|_| "{}".to_string());
        if let Err(e) = sqlx::query(
            "UPDATE edges SET last_heartbeat_at = $3, active_tunnels = $2, \
             status = 'healthy', updated_at = $3, metadata = $4 \
             WHERE id = $1",
        )
        .bind(&edge_id)
        .bind(body.active_tunnels as i32)
        .bind(&now)
        .bind(&meta_str)
        .execute(&state.pool)
        .await
        {
            return internal_err("edge_heartbeat_update_meta", e);
        }
    } else if let Err(e) = sqlx::query(
        "UPDATE edges SET last_heartbeat_at = $3, active_tunnels = $2, \
         status = 'healthy', updated_at = $3 \
         WHERE id = $1",
    )
    .bind(&edge_id)
    .bind(body.active_tunnels as i32)
    .bind(&now)
    .execute(&state.pool)
    .await
    {
        return internal_err("edge_heartbeat_update", e);
    }

    let hb_id = Uuid::new_v4().to_string();
    if let Err(e) = sqlx::query(
        "INSERT INTO edge_heartbeats (id, edge_id, active_tunnels, recorded_at) \
         VALUES ($1, $2, $3, $4)",
    )
    .bind(&hb_id)
    .bind(&edge_id)
    .bind(body.active_tunnels as i32)
    .bind(&now)
    .execute(&state.pool)
    .await
    {
        tracing::warn!(?e, %edge_id, "failed to record edge heartbeat history");
    }

    if let Ok(Some(org_id)) =
        sqlx::query_scalar::<_, String>("SELECT organization_id FROM edges WHERE id = $1")
            .bind(&edge_id)
            .fetch_optional(&state.pool)
            .await
    {
        let _ = crate::server::control::entity_notify::emit_edge_changed(
            &state.pool,
            &org_id,
            &edge_id,
        )
        .await;
    }

    let tunnels: Vec<ActiveTunnelRow> = match sqlx::query_as(
        "SELECT t.id, t.subdomain, s.edge_auth_token, t.local_port, t.protocol, \
                t.basic_auth_user, t.basic_auth_password_hash, t.network_id \
         FROM tunnels t \
         JOIN tunnel_secrets s ON s.tunnel_id = t.id \
         WHERE t.edge_id = $1 AND t.status IN ('connecting', 'active')",
    )
    .bind(&edge_id)
    .fetch_all(&state.pool)
    .await
    {
        Ok(rows) => rows,
        Err(e) => return internal_err("edge_heartbeat_tunnels", e),
    };

    let mut tunnel_auth: Vec<serde_json::Value> = Vec::with_capacity(tunnels.len());
    for (
        tunnel_id,
        subdomain,
        auth_token,
        local_port,
        protocol,
        basic_auth_user,
        basic_auth_password_hash,
        network_id,
    ) in tunnels
    {
        let redirect_rules: Vec<(String, i32, Option<String>, Option<String>)> =
            match sqlx::query_as(
                "SELECT r.path_pattern, r.target_port, r.target_endpoint_id, m.assigned_ip \
                 FROM tunnel_routing_rules r \
                 LEFT JOIN network_memberships m \
                   ON m.endpoint_id = r.target_endpoint_id \
                  AND m.network_id = $2 \
                  AND m.status = 'active' \
                 WHERE r.tunnel_id = $1 AND r.kind = 'path' \
                 ORDER BY r.priority DESC, r.created_at ASC",
            )
            .bind(&tunnel_id)
            .bind(&network_id)
            .fetch_all(&state.pool)
            .await
            {
                Ok(rows) => rows,
                Err(e) => {
                    tracing::warn!(?e, %tunnel_id, "failed to load redirect rules for heartbeat");
                    Vec::new()
                }
            };

        let port_mappings: Vec<(i32, i32, Option<String>, Option<String>)> = match sqlx::query_as(
            "SELECT r.external_port, r.target_port, r.target_endpoint_id, m.assigned_ip \
             FROM tunnel_routing_rules r \
             LEFT JOIN network_memberships m \
               ON m.endpoint_id = r.target_endpoint_id \
              AND m.network_id = $2 \
              AND m.status = 'active' \
             WHERE r.tunnel_id = $1 AND r.kind = 'port' \
             ORDER BY r.external_port ASC",
        )
        .bind(&tunnel_id)
        .bind(&network_id)
        .fetch_all(&state.pool)
        .await
        {
            Ok(rows) => rows,
            Err(e) => {
                tracing::warn!(?e, %tunnel_id, "failed to load port mappings for heartbeat");
                Vec::new()
            }
        };

        tunnel_auth.push(json!({
            "tunnelId": tunnel_id,
            "subdomain": subdomain,
            "authToken": auth_token,
            "localPort": local_port,
            "protocol": protocol,
            "basicAuthUser": basic_auth_user,
            "basicAuthPasswordHash": basic_auth_password_hash,
            "redirectRules": redirect_rules.into_iter().map(|(path_pattern, target_port, _endpoint, assigned_ip)| {
                let mut rule = json!({
                    "pathPattern": path_pattern,
                    "targetPort": target_port,
                });
                if let Some(ip) = assigned_ip
                    .as_deref()
                    .and_then(|raw| pg_inet::parse_ipv4_addr(raw).ok())
                {
                    rule["targetIpv4"] = json!(ip.to_string());
                }
                rule
            }).collect::<Vec<_>>(),
            "portMappings": port_mappings.into_iter().map(|(external_port, target_port, _endpoint, assigned_ip)| {
                let mut mapping = json!({
                    "externalPort": external_port,
                    "targetPort": target_port,
                });
                if let Some(ip) = assigned_ip
                    .as_deref()
                    .and_then(|raw| pg_inet::parse_ipv4_addr(raw).ok())
                {
                    mapping["targetIpv4"] = json!(ip.to_string());
                }
                mapping
            }).collect::<Vec<_>>(),
        }));
    }

    (
        StatusCode::OK,
        Json(json!({ "ok": true, "tunnels": tunnel_auth })),
    )
        .into_response()
}

// ---------- Agent tunnel create / lifecycle ----------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateTunnelBody {
    pub local_port: u16,
    #[serde(default = "default_https")]
    pub protocol: String,
    pub subdomain: Option<String>,
    /// Edge UUID, name, or omit for auto.
    pub edge: Option<String>,
}

fn default_https() -> String {
    "https".into()
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateTunnelResponse {
    pub tunnel_id: String,
    pub subdomain: String,
    pub public_hostname: String,
    pub protocol: String,
    pub local_port: u16,
    pub edge_endpoint_id: String,
    pub edge_domain: String,
    pub auth_token: String,
    #[serde(default)]
    pub redirect_rules: Vec<crate::server::common::RedirectRule>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelLifecycleBody {
    pub tunnel_id: String,
    #[serde(default)]
    pub error: Option<String>,
}

pub async fn create_tunnel_handler(
    State(state): State<SharedState>,
    req: Request<Body>,
) -> Response {
    let path = req.uri().path().to_string();
    let method = req.method().as_str().to_string();
    let auth = match authenticate_device_or_user(&state, req, &method, &path, true).await {
        Ok(a) => a,
        Err((c, m)) => return err(c, &m),
    };
    let body: CreateTunnelBody = match serde_json::from_slice(&auth.body) {
        Ok(v) => v,
        Err(_) => return err(StatusCode::BAD_REQUEST, "invalid json"),
    };
    if body.local_port == 0 {
        return err(StatusCode::BAD_REQUEST, "invalid local_port");
    }
    if body.protocol != "https" && body.protocol != "tcp" {
        return err(StatusCode::BAD_REQUEST, "protocol must be https or tcp");
    }

    let membership: Option<(String,)> = match sqlx::query_as(
        "SELECT network_id FROM network_memberships \
         WHERE endpoint_id = $1 AND status = 'active' LIMIT 1",
    )
    .bind(&auth.endpoint_id)
    .fetch_optional(&state.pool)
    .await
    {
        Ok(r) => r,
        Err(e) => return internal_err("create_tunnel_membership", e),
    };
    let Some((network_id_str,)) = membership else {
        return err(StatusCode::FORBIDDEN, "no active network membership");
    };
    let network_id = match Uuid::parse_str(&network_id_str) {
        Ok(id) => id,
        Err(e) => return internal_err("create_tunnel_network_uuid", e),
    };

    let metadata_raw: String =
        match sqlx::query_scalar("SELECT metadata FROM devices WHERE endpoint_id = $1")
            .bind(&auth.endpoint_id)
            .fetch_one(&state.pool)
            .await
        {
            Ok(m) => m,
            Err(e) => return internal_err("create_tunnel_metadata", e),
        };
    let hostname = serde_json::from_str::<serde_json::Value>(&metadata_raw)
        .ok()
        .and_then(|v| v.get("hostname")?.as_str().map(str::to_string))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "app".to_string());

    let edge_row: Option<(String, String, Option<String>)> = match &body.edge {
        Some(spec) if Uuid::parse_str(spec).is_ok() => {
            let id = Uuid::parse_str(spec).unwrap().to_string();
            match sqlx::query_as(
                "SELECT id, domain, public_key FROM edges \
                 WHERE id = $1 AND organization_id = $2 \
                   AND status IN ('healthy', 'pending')",
            )
            .bind(&id)
            .bind(&auth.organization_id)
            .fetch_optional(&state.pool)
            .await
            {
                Ok(r) => r,
                Err(e) => return internal_err("create_tunnel_edge_id", e),
            }
        }
        Some(name) => match sqlx::query_as(
            "SELECT id, domain, public_key FROM edges \
             WHERE organization_id = $1 AND name = $2 \
               AND status IN ('healthy', 'pending')",
        )
        .bind(&auth.organization_id)
        .bind(name)
        .fetch_optional(&state.pool)
        .await
        {
            Ok(r) => r,
            Err(e) => return internal_err("create_tunnel_edge_name", e),
        },
        None => match sqlx::query_as(
            "SELECT id, domain, public_key FROM edges \
             WHERE organization_id = $1 AND status = 'healthy' \
             ORDER BY last_heartbeat_at DESC NULLS LAST LIMIT 1",
        )
        .bind(&auth.organization_id)
        .fetch_optional(&state.pool)
        .await
        {
            Ok(r) => r,
            Err(e) => return internal_err("create_tunnel_edge_auto", e),
        },
    };

    let Some((edge_id, edge_domain, edge_endpoint)) = edge_row else {
        return err(
            StatusCode::CONFLICT,
            "no healthy edge - register one with warp-edge register",
        );
    };
    let Some(edge_endpoint_id) = edge_endpoint.filter(|s| !s.is_empty()) else {
        return err(
            StatusCode::CONFLICT,
            "edge has not registered yet (missing public key)",
        );
    };

    let settings: Option<(Option<i32>, Option<String>)> = match sqlx::query_as(
        "SELECT max_tunnels_per_machine, custom_tunnel_domain \
         FROM organization_tunnel_settings WHERE organization_id = $1",
    )
    .bind(&auth.organization_id)
    .fetch_optional(&state.pool)
    .await
    {
        Ok(r) => r,
        Err(e) => return internal_err("create_tunnel_settings", e),
    };
    let max_tunnels = settings.as_ref().and_then(|(m, _)| *m).unwrap_or(10).max(1) as i64;
    let active_count: i64 = match sqlx::query_scalar(
        "SELECT count(*) FROM tunnels \
         WHERE endpoint_id = $1 AND status IN ('active', 'connecting')",
    )
    .bind(&auth.endpoint_id)
    .fetch_one(&state.pool)
    .await
    {
        Ok(c) => c,
        Err(e) => return internal_err("create_tunnel_active_count", e),
    };
    if active_count >= max_tunnels {
        return err(
            StatusCode::CONFLICT,
            &format!(
                "machine already has {active_count} tunnels (limit {max_tunnels} per machine)"
            ),
        );
    }

    let host = hostname
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .chars()
        .take(40)
        .collect::<String>();
    let subdomain = match body.subdomain.as_deref() {
        Some(raw) => match validate_subdomain_label(raw) {
            Ok(valid) => valid,
            Err(msg) => return err(StatusCode::BAD_REQUEST, msg),
        },
        None => {
            if host.is_empty() {
                "app".into()
            } else {
                host
            }
        }
    };
    let base_domain = settings
        .as_ref()
        .and_then(|(_, d)| d.as_ref())
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or(edge_domain);
    let public_hostname = format!("{subdomain}.{base_domain}");

    let mut token_bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut token_bytes);
    let auth_token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(token_bytes);
    let auth_hash = hash_token(&auth_token);

    let tunnel_id = Uuid::new_v4();
    let tunnel_id_str = tunnel_id.to_string();
    if let Err(e) = sqlx::query(
        "INSERT INTO tunnels \
           (id, organization_id, network_id, endpoint_id, edge_id, local_port, protocol, \
            subdomain, public_hostname, status, edge_auth_hash) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'connecting', $10)",
    )
    .bind(&tunnel_id_str)
    .bind(&auth.organization_id)
    .bind(&network_id_str)
    .bind(&auth.endpoint_id)
    .bind(&edge_id)
    .bind(body.local_port as i32)
    .bind(&body.protocol)
    .bind(&subdomain)
    .bind(&public_hostname)
    .bind(&auth_hash)
    .execute(&state.pool)
    .await
    {
        let msg = e.to_string();
        if msg.contains("tunnels_organization_subdomain_unique")
            || msg.contains("tunnels.organization_id, tunnels.subdomain")
        {
            return err(StatusCode::CONFLICT, "subdomain already in use");
        }
        return internal_err("create_tunnel_insert", e);
    }

    if let Err(e) =
        sqlx::query("INSERT INTO tunnel_secrets (tunnel_id, edge_auth_token) VALUES ($1, $2)")
            .bind(&tunnel_id_str)
            .bind(&auth_token)
            .execute(&state.pool)
            .await
    {
        let _ = sqlx::query("DELETE FROM tunnels WHERE id = $1")
            .bind(&tunnel_id_str)
            .execute(&state.pool)
            .await;
        return internal_err("create_tunnel_secret_insert", e);
    }

    let _ = crate::server::control::pg_notify::emit_network_changed(&state.pool, network_id).await;

    let redirect_rules = load_redirect_rules(&state.pool, tunnel_id).await;

    (
        StatusCode::OK,
        Json(CreateTunnelResponse {
            tunnel_id: tunnel_id_str,
            subdomain,
            public_hostname,
            protocol: body.protocol,
            local_port: body.local_port,
            edge_endpoint_id,
            edge_domain: base_domain,
            auth_token,
            redirect_rules,
        }),
    )
        .into_response()
}

async fn load_redirect_rules(
    pool: &sqlx::SqlitePool,
    tunnel_id: Uuid,
) -> Vec<crate::server::common::RedirectRule> {
    let rows: Vec<(String, i32, Option<String>)> = match sqlx::query_as(
        "SELECT r.path_pattern, r.target_port, m.assigned_ip \
         FROM tunnel_routing_rules r \
         JOIN tunnels t ON t.id = r.tunnel_id \
         LEFT JOIN network_memberships m \
           ON m.endpoint_id = r.target_endpoint_id \
          AND m.network_id = t.network_id \
          AND m.status = 'active' \
         WHERE r.tunnel_id = $1 AND r.kind = 'path' \
         ORDER BY r.priority DESC, r.created_at ASC",
    )
    .bind(tunnel_id.to_string())
    .fetch_all(pool)
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!(?e, %tunnel_id, "failed to load redirect rules");
            return Vec::new();
        }
    };
    rows.into_iter()
        .filter_map(|(path_pattern, target_port, assigned_ip)| {
            u16::try_from(target_port).ok().map(|target_port| {
                let target_ipv4 = assigned_ip
                    .as_deref()
                    .and_then(|raw| pg_inet::parse_ipv4_addr(raw).ok());
                crate::server::common::RedirectRule {
                    path_pattern,
                    target_port,
                    target_ipv4,
                }
            })
        })
        .collect()
}

// ---------- Agent subnet route advertise ----------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateSubnetRouteBody {
    pub cidr: String,
    #[serde(default)]
    pub description: Option<String>,
}

pub async fn create_subnet_route_handler(
    State(state): State<SharedState>,
    req: Request<Body>,
) -> Response {
    let path = req.uri().path().to_string();
    let method = req.method().as_str().to_string();
    let auth = match authenticate_device_or_user(&state, req, &method, &path, true).await {
        Ok(a) => a,
        Err((c, m)) => return err(c, &m),
    };
    let body: CreateSubnetRouteBody = match serde_json::from_slice(&auth.body) {
        Ok(v) => v,
        Err(_) => return err(StatusCode::BAD_REQUEST, "invalid json"),
    };

    let cidr: ipnet::Ipv4Net = match body.cidr.parse() {
        Ok(c) => c,
        Err(_) => return err(StatusCode::BAD_REQUEST, "invalid cidr"),
    };

    let membership: Option<(String,)> = match sqlx::query_as(
        "SELECT network_id FROM network_memberships \
         WHERE endpoint_id = $1 AND status = 'active' LIMIT 1",
    )
    .bind(&auth.endpoint_id)
    .fetch_optional(&state.pool)
    .await
    {
        Ok(r) => r,
        Err(e) => return internal_err("create_subnet_route_membership", e),
    };
    let Some((network_id_str,)) = membership else {
        return err(StatusCode::FORBIDDEN, "no active network membership");
    };
    let network_id = match Uuid::parse_str(&network_id_str) {
        Ok(id) => id,
        Err(e) => return internal_err("create_subnet_route_uuid", e),
    };

    let new_route_id = Uuid::new_v4().to_string();
    let route_id: Option<String> = match sqlx::query_scalar(
        "INSERT INTO subnet_routes (id, endpoint_id, network_id, cidr, description, enabled) \
         VALUES ($1, $2, $3, $4, $5, 1) \
         ON CONFLICT (network_id, cidr) DO UPDATE \
           SET description = COALESCE(EXCLUDED.description, subnet_routes.description), \
               enabled = 1 \
           WHERE lower(subnet_routes.endpoint_id) = lower(EXCLUDED.endpoint_id) \
         RETURNING id",
    )
    .bind(&new_route_id)
    .bind(&auth.endpoint_id)
    .bind(&network_id_str)
    .bind(cidr.to_string())
    .bind(body.description.as_deref())
    .fetch_optional(&state.pool)
    .await
    {
        Ok(id) => id,
        Err(e) => return internal_err("create_subnet_route_upsert", e),
    };
    let Some(route_id) = route_id else {
        return err(
            StatusCode::CONFLICT,
            "subnet route already advertised by another endpoint",
        );
    };

    let _ = crate::server::control::pg_notify::emit_network_changed(&state.pool, network_id).await;

    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "id": route_id,
            "cidr": cidr.to_string(),
            "networkId": network_id_str,
        })),
    )
        .into_response()
}

pub async fn tunnel_ready_handler(
    State(state): State<SharedState>,
    req: Request<Body>,
) -> Response {
    tunnel_status_update(state, req, "active", None).await
}

pub async fn tunnel_stopped_handler(
    State(state): State<SharedState>,
    req: Request<Body>,
) -> Response {
    tunnel_status_update(state, req, "stopped", None).await
}

pub async fn tunnel_failed_handler(
    State(state): State<SharedState>,
    req: Request<Body>,
) -> Response {
    let path = req.uri().path().to_string();
    let method = req.method().as_str().to_string();
    let auth = match authenticate(&state, req, &method, &path).await {
        Ok(a) => a,
        Err(AuthError(c, m)) => return err(c, m),
    };
    let body: TunnelLifecycleBody = match serde_json::from_slice(&auth.body) {
        Ok(v) => v,
        Err(_) => return err(StatusCode::BAD_REQUEST, "invalid json"),
    };
    tunnel_status_update_inner(
        &state,
        &auth.endpoint_id,
        &body.tunnel_id,
        "error",
        body.error.as_deref(),
    )
    .await
}

async fn tunnel_status_update(
    state: SharedState,
    req: Request<Body>,
    status: &str,
    error: Option<&str>,
) -> Response {
    let path = req.uri().path().to_string();
    let method = req.method().as_str().to_string();
    let auth = match authenticate(&state, req, &method, &path).await {
        Ok(a) => a,
        Err(AuthError(c, m)) => return err(c, m),
    };
    let body: TunnelLifecycleBody = match serde_json::from_slice(&auth.body) {
        Ok(v) => v,
        Err(_) => return err(StatusCode::BAD_REQUEST, "invalid json"),
    };
    tunnel_status_update_inner(&state, &auth.endpoint_id, &body.tunnel_id, status, error).await
}

async fn tunnel_status_update_inner(
    state: &SharedState,
    endpoint_id: &str,
    tunnel_id: &str,
    status: &str,
    error: Option<&str>,
) -> Response {
    let now = db::now_rfc3339();
    let res = sqlx::query(
        "UPDATE tunnels SET status = $3, error_message = $4, updated_at = $5 \
         WHERE id = $1 AND endpoint_id = $2",
    )
    .bind(tunnel_id)
    .bind(endpoint_id)
    .bind(status)
    .bind(error)
    .bind(&now)
    .execute(&state.pool)
    .await;

    match res {
        Ok(r) if r.rows_affected() == 0 => err(StatusCode::NOT_FOUND, "tunnel not found"),
        Ok(_) => {
            let _ =
                crate::server::control::entity_notify::notify_tunnel_status(&state.pool, tunnel_id)
                    .await;
            (StatusCode::OK, Json(json!({ "ok": true }))).into_response()
        }
        Err(e) => internal_err("tunnel_status_update", e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EdgeTrafficLogLine {
    pub tunnel_id: String,
    pub method: String,
    pub path: String,
    pub status_code: i32,
    pub latency_ms: i32,
    pub source_ip: Option<String>,
    #[serde(default)]
    pub request_headers: serde_json::Value,
    #[serde(default)]
    pub response_headers: serde_json::Value,
    pub created_at: Option<jiff::Timestamp>,
    #[serde(default)]
    pub bytes: Option<i64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EdgeTrafficIngestBody {
    pub logs: Vec<EdgeTrafficLogLine>,
}

pub async fn edge_traffic_handler(
    State(state): State<SharedState>,
    req: Request<Body>,
) -> Response {
    let token = match bearer_token(&req) {
        Some(t) => t,
        None => return err(StatusCode::UNAUTHORIZED, "missing Bearer token"),
    };
    let token_hash = hash_token(&token);
    let edge_row: Option<(String, String, String)> = match sqlx::query_as(
        "SELECT e.id, e.organization_id, e.kind FROM edges e \
         JOIN edge_registration_tokens t ON t.edge_id = e.id \
         WHERE t.token_hash = $1 AND e.status <> 'disabled' \
         LIMIT 1",
    )
    .bind(&token_hash)
    .fetch_optional(&state.pool)
    .await
    {
        Ok(r) => r,
        Err(e) => return internal_err("edge_traffic_auth", e),
    };
    let Some((edge_id, organization_id, kind)) = edge_row else {
        return err(StatusCode::UNAUTHORIZED, "unknown edge");
    };

    let body_bytes = match axum::body::to_bytes(req.into_body(), 2 * 1024 * 1024).await {
        Ok(b) => b,
        Err(_) => return err(StatusCode::BAD_REQUEST, "invalid body"),
    };
    let body: EdgeTrafficIngestBody = match serde_json::from_slice(&body_bytes) {
        Ok(v) => v,
        Err(_) => return err(StatusCode::BAD_REQUEST, "invalid json"),
    };
    if body.logs.is_empty() {
        return err(StatusCode::BAD_REQUEST, "logs must not be empty");
    }
    if body.logs.len() > 500 {
        return err(StatusCode::BAD_REQUEST, "too many log lines (max 500)");
    }

    let _ = &kind;
    let meter_usage = false;

    let mut inserted = 0u32;
    for line in &body.logs {
        let tunnel_id = match Uuid::parse_str(&line.tunnel_id) {
            Ok(id) => id,
            Err(_) => continue,
        };
        let tunnel_id_str = tunnel_id.to_string();
        let ok: Option<(i32,)> = match sqlx::query_as(
            "SELECT 1 FROM tunnels \
             WHERE id = $1 AND organization_id = $2 \
               AND (edge_id = $3 OR edge_id IS NULL)",
        )
        .bind(&tunnel_id_str)
        .bind(&organization_id)
        .bind(&edge_id)
        .fetch_optional(&state.pool)
        .await
        {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(?e, "traffic ingest tunnel lookup failed");
                continue;
            }
        };
        if ok.is_none() {
            continue;
        }

        let req_headers = if line.request_headers.is_null() {
            "{}".to_string()
        } else {
            serde_json::to_string(&line.request_headers).unwrap_or_else(|_| "{}".to_string())
        };
        let res_headers = if line.response_headers.is_null() {
            "{}".to_string()
        } else {
            serde_json::to_string(&line.response_headers).unwrap_or_else(|_| "{}".to_string())
        };
        let log_id = Uuid::new_v4().to_string();
        let created_at = line
            .created_at
            .map(|at| at.strftime("%Y-%m-%dT%H:%M:%SZ").to_string())
            .unwrap_or_else(db::now_rfc3339);

        let res = sqlx::query(
            "INSERT INTO tunnel_request_logs \
               (id, tunnel_id, organization_id, method, path, status_code, latency_ms, \
                source_ip, request_headers, response_headers, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(&log_id)
        .bind(&tunnel_id_str)
        .bind(&organization_id)
        .bind(&line.method)
        .bind(&line.path)
        .bind(line.status_code)
        .bind(line.latency_ms)
        .bind(line.source_ip.as_deref())
        .bind(&req_headers)
        .bind(&res_headers)
        .bind(&created_at)
        .execute(&state.pool)
        .await;

        match res {
            Ok(_) => {
                inserted += 1;
                if meter_usage {
                    let bytes = line.bytes.unwrap_or(0).max(0);
                    if bytes > 0 {
                        let month = jiff::Timestamp::now().strftime("%Y%m").to_string();
                        let month_i: i32 = month.parse().unwrap_or(0);
                        let now = db::now_rfc3339();
                        if let Err(e) = sqlx::query(
                            "INSERT INTO org_usage_monthly \
                               (organization_id, month, relay_bytes, public_tunnel_bytes, updated_at) \
                             VALUES ($1, $2, 0, $3, $4) \
                             ON CONFLICT (organization_id, month) DO UPDATE SET \
                               public_tunnel_bytes = org_usage_monthly.public_tunnel_bytes + EXCLUDED.public_tunnel_bytes, \
                               updated_at = EXCLUDED.updated_at",
                        )
                        .bind(&organization_id)
                        .bind(month_i)
                        .bind(bytes)
                        .bind(&now)
                        .execute(&state.pool)
                        .await
                        {
                            tracing::warn!(?e, %organization_id, "failed to increment tunnel usage");
                        }
                    }
                }
            }
            Err(e) => tracing::warn!(?e, %tunnel_id, "failed to insert traffic log"),
        }
    }

    (
        StatusCode::OK,
        Json(json!({ "ok": true, "inserted": inserted })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub struct EdgeUsageEntry {
    pub tunnel_id: String,
    pub bytes: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EdgeUsageIngestBody {
    pub entries: Vec<EdgeUsageEntry>,
}

pub async fn edge_usage_handler(State(state): State<SharedState>, req: Request<Body>) -> Response {
    let token = match bearer_token(&req) {
        Some(t) => t,
        None => return err(StatusCode::UNAUTHORIZED, "missing Bearer token"),
    };
    let token_hash = hash_token(&token);
    let edge: Option<(String,)> = match sqlx::query_as(
        "SELECT e.id FROM edges e \
         JOIN edge_registration_tokens t ON t.edge_id = e.id \
         WHERE t.token_hash = $1 AND e.status <> 'disabled' \
         LIMIT 1",
    )
    .bind(&token_hash)
    .fetch_optional(&state.pool)
    .await
    {
        Ok(r) => r,
        Err(e) => return internal_err("edge_usage_auth", e),
    };
    if edge.is_none() {
        return err(StatusCode::UNAUTHORIZED, "unknown edge");
    }

    let body_bytes = match axum::body::to_bytes(req.into_body(), 2 * 1024 * 1024).await {
        Ok(b) => b,
        Err(_) => return err(StatusCode::BAD_REQUEST, "invalid body"),
    };
    let body: EdgeUsageIngestBody = match serde_json::from_slice(&body_bytes) {
        Ok(v) => v,
        Err(_) => return err(StatusCode::BAD_REQUEST, "invalid json"),
    };
    if body.entries.is_empty() {
        return err(StatusCode::BAD_REQUEST, "entries must not be empty");
    }
    if body.entries.len() > 500 {
        return err(StatusCode::BAD_REQUEST, "too many entries (max 500)");
    }

    (
        StatusCode::OK,
        Json(json!({ "ok": true, "accepted": 0, "metering": false })),
    )
        .into_response()
}

/// Expire tunnels past TTL and push StopTunnel to agents.
pub async fn expire_tunnels(state: &SharedState) -> anyhow::Result<()> {
    let now = db::now_rfc3339();
    let expired: Vec<(String, String, String)> = sqlx::query_as(
        "UPDATE tunnels SET status = 'expired', updated_at = $1 \
         WHERE expires_at IS NOT NULL AND expires_at < $1 \
           AND status IN ('connecting', 'active') \
         RETURNING id, endpoint_id, network_id",
    )
    .bind(&now)
    .fetch_all(&state.pool)
    .await?;

    for (tunnel_id, endpoint_id, network_id_str) in expired {
        state
            .ws_hub
            .push_to(
                &endpoint_id,
                crate::server::common::ws::ServerMsg::StopTunnel {
                    tunnel_id: tunnel_id.clone(),
                },
            )
            .await;
        if let Ok(network_id) = Uuid::parse_str(&network_id_str) {
            let _ =
                crate::server::control::pg_notify::emit_network_changed(&state.pool, network_id)
                    .await;
        }
        let _ =
            crate::server::control::entity_notify::notify_tunnel_status(&state.pool, &tunnel_id)
                .await;
        tracing::info!(%tunnel_id, %endpoint_id, "tunnel expired by TTL");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::validate_subdomain_label;

    #[test]
    fn subdomain_label_validation_enforces_rfc1035_label() {
        assert_eq!(validate_subdomain_label("My-App-1"), Ok("my-app-1".into()));
        assert_eq!(validate_subdomain_label("a"), Ok("a".into()));
        assert!(validate_subdomain_label("").is_err());
        assert!(validate_subdomain_label("-bad").is_err());
        assert!(validate_subdomain_label("bad-").is_err());
        assert!(validate_subdomain_label("a.b").is_err());
        assert!(validate_subdomain_label("a/b").is_err());
        assert!(validate_subdomain_label("a_b").is_err());
        assert!(validate_subdomain_label(&"a".repeat(64)).is_err());
    }
}
