//! Re-issue OpenTunnel / StartServe when an agent WebSocket reconnects.
//!
//! Snapshot deliberately omits `edge_auth_token`; TunnelManager only starts
//! connections when it receives `ServerMsg::OpenTunnel` with the real token
//! loaded from `tunnel_secrets`.

use crate::server::common::ws::ServerMsg;
use sqlx::SqlitePool;
use uuid::Uuid;

use crate::server::control::ca_crypto;
use crate::server::control::db;
use crate::server::control::pg_inet;
use crate::server::control::state::SharedState;
use crate::server::control::ws_hub::WsHub;

pub async fn replay_endpoint_workloads(state: &SharedState, endpoint_id: &str) {
    if let Err(e) = replay_tunnels(&state.pool, &state.ws_hub, endpoint_id).await {
        tracing::warn!(?e, %endpoint_id, "tunnel replay on reconnect failed");
    }
    match ca_crypto::resolve_ca_key(state.args.ca_encryption_key.as_deref()) {
        Ok(ca_key) => {
            if let Err(e) = replay_serves(&state.pool, &state.ws_hub, endpoint_id, &ca_key).await {
                tracing::warn!(?e, %endpoint_id, "serve replay on reconnect failed");
            }
        }
        Err(e) => {
            tracing::error!(?e, %endpoint_id, "serve replay disabled: CA encryption key unavailable");
        }
    }
}

#[allow(clippy::type_complexity)]
async fn replay_tunnels(pool: &SqlitePool, hub: &WsHub, endpoint_id: &str) -> anyhow::Result<()> {
    let rows: Vec<(
        String,
        i32,
        String,
        String,
        String,
        Option<String>,
        Option<String>,
    )> = sqlx::query_as(
        "SELECT t.id, t.local_port, t.protocol, t.subdomain, t.public_hostname, \
                s.edge_auth_token, e.public_key \
         FROM tunnels t \
         LEFT JOIN tunnel_secrets s ON s.tunnel_id = t.id \
         LEFT JOIN edges e ON e.id = t.edge_id \
         WHERE t.endpoint_id = $1 AND t.status IN ('active', 'connecting')",
    )
    .bind(endpoint_id)
    .fetch_all(pool)
    .await?;

    for (tunnel_id_str, local_port, protocol, subdomain, public_hostname, auth_token, edge_addr) in
        rows
    {
        let Ok(tunnel_id) = Uuid::parse_str(&tunnel_id_str) else {
            tracing::warn!(%tunnel_id_str, %endpoint_id, "skip OpenTunnel replay: invalid tunnel_id");
            continue;
        };
        let Some(auth_token) = auth_token.filter(|t| !t.is_empty()) else {
            tracing::warn!(%tunnel_id, %endpoint_id, "skip OpenTunnel replay: missing edge_auth_token");
            continue;
        };
        let Some(edge_addr) = edge_addr.filter(|a| !a.is_empty()) else {
            tracing::warn!(%tunnel_id, %endpoint_id, "skip OpenTunnel replay: edge missing public_key");
            let now = db::now_rfc3339();
            let _ = sqlx::query(
                "UPDATE tunnels SET status = 'error', \
                 error_message = $2, updated_at = $3 \
                 WHERE id = $1",
            )
            .bind(&tunnel_id_str)
            .bind("Edge has no public key - cannot re-open tunnel on reconnect")
            .bind(&now)
            .execute(pool)
            .await;
            continue;
        };

        let redirect_rules = load_redirect_rules(pool, tunnel_id).await;
        let local_port = match u16::try_from(local_port) {
            Ok(p) => p,
            Err(_) => {
                tracing::warn!(%tunnel_id, local_port, "skip OpenTunnel replay: invalid port");
                continue;
            }
        };

        hub.push_to(
            endpoint_id,
            ServerMsg::OpenTunnel {
                tunnel_id: tunnel_id_str,
                edge_addr,
                subdomain,
                public_hostname,
                local_port,
                protocol,
                auth_token,
                redirect_rules,
                target_addr: None,
            },
        )
        .await;
        tracing::info!(%tunnel_id, %endpoint_id, "re-pushed OpenTunnel on reconnect");
    }
    Ok(())
}

async fn load_redirect_rules(
    pool: &SqlitePool,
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
            tracing::warn!(?e, %tunnel_id, "failed to load redirect rules for replay");
            return Vec::new();
        }
    };
    rows.into_iter()
        .filter_map(|(path_pattern, target_port, assigned_ip)| {
            u16::try_from(target_port).ok().map(|target_port| {
                let target_ipv4 = assigned_ip
                    .as_deref()
                    .and_then(|ip| pg_inet::parse_ipv4_addr(ip).ok());
                crate::server::common::RedirectRule {
                    path_pattern,
                    target_port,
                    target_ipv4,
                }
            })
        })
        .collect()
}

#[allow(clippy::type_complexity)]
async fn replay_serves(
    pool: &SqlitePool,
    hub: &WsHub,
    endpoint_id: &str,
    ca_key: &[u8; 32],
) -> anyhow::Result<()> {
    let rows: Vec<(
        String,
        i32,
        String,
        String,
        String,
        String,
        String,
        Option<String>,
        Option<String>,
    )> = sqlx::query_as(
        "SELECT s.id, s.local_port, s.protocol, s.internal_hostname, s.access_mode, \
                s.allowed_tags, s.allowed_endpoint_ids, \
                c.certificate_pem, c.encrypted_private_key \
         FROM serves s \
         LEFT JOIN internal_certificates c ON c.id = s.certificate_id \
         WHERE s.endpoint_id = $1 AND s.status IN ('active', 'starting')",
    )
    .bind(endpoint_id)
    .fetch_all(pool)
    .await?;

    let desired_ids: Vec<String> = rows.iter().map(|(id, ..)| id.clone()).collect();
    hub.push_to(
        endpoint_id,
        ServerMsg::ReconcileServes {
            serve_ids: desired_ids,
        },
    )
    .await;

    for (
        serve_id,
        port,
        protocol,
        internal_hostname,
        access_mode,
        allowed_tags_raw,
        allowed_endpoint_ids_raw,
        certificate_pem,
        encrypted_private_key,
    ) in rows
    {
        let port = match u16::try_from(port) {
            Ok(p) => p,
            Err(_) => {
                tracing::warn!(%serve_id, port, "skip StartServe replay: invalid port");
                continue;
            }
        };

        let private_key_pem = match (&protocol, &encrypted_private_key) {
            (p, Some(blob)) if p != "tcp" => match ca_crypto::decrypt_pem(ca_key, blob) {
                Ok(pem) => Some(pem),
                Err(e) => {
                    tracing::warn!(?e, %serve_id, "skip StartServe replay: decrypt private key failed");
                    continue;
                }
            },
            _ => None,
        };

        if protocol != "tcp" && (certificate_pem.is_none() || private_key_pem.is_none()) {
            tracing::warn!(%serve_id, %endpoint_id, "skip StartServe replay: missing cert material");
            continue;
        }

        let allowed_tags: Vec<String> = serde_json::from_str(&allowed_tags_raw).unwrap_or_default();
        let allowed_endpoint_ids: Vec<String> =
            serde_json::from_str(&allowed_endpoint_ids_raw).unwrap_or_default();

        hub.push_to(
            endpoint_id,
            ServerMsg::StartServe {
                serve_id: serve_id.clone(),
                port,
                protocol,
                internal_hostname,
                certificate_pem,
                private_key_pem,
                access_mode,
                allowed_tags,
                allowed_endpoint_ids,
                target_addr: None,
            },
        )
        .await;
        tracing::info!(%serve_id, %endpoint_id, "re-pushed StartServe on reconnect");
    }
    Ok(())
}
