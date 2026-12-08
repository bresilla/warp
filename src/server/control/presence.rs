//! Device agent presence: WebSocket connect/disconnect and heartbeats.

use std::net::IpAddr;

use sqlx::SqlitePool;
use uuid::Uuid;

use crate::server::control::db;

pub const PRESENCE_CHANNEL: &str = "warp:device_presence";

pub const HEARTBEAT_STALE_SECS: i64 = 90;

struct DeviceRow {
    organization_id: String,
    network_id: Uuid,
}

async fn load_device(pool: &SqlitePool, endpoint_id: &str) -> anyhow::Result<Option<DeviceRow>> {
    let org: Option<String> =
        sqlx::query_scalar("SELECT organization_id FROM devices WHERE endpoint_id = $1")
            .bind(endpoint_id)
            .fetch_optional(pool)
            .await?;

    let Some(organization_id) = org else {
        return Ok(None);
    };

    let network_id_str: Option<String> = sqlx::query_scalar(
        "SELECT network_id FROM network_memberships \
         WHERE endpoint_id = $1 AND status = 'active' \
         ORDER BY first_seen ASC LIMIT 1",
    )
    .bind(endpoint_id)
    .fetch_optional(pool)
    .await?;

    let network_id = match network_id_str {
        Some(raw) => Some(Uuid::parse_str(&raw)?),
        None => None,
    };

    Ok(network_id.map(|network_id| DeviceRow {
        organization_id,
        network_id,
    }))
}

fn ip_to_text(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4() {
                v4.to_string()
            } else {
                v6.to_string()
            }
        }
    }
}

pub async fn emit_presence_changed(
    pool: &SqlitePool,
    organization_id: &str,
    endpoint_id: &str,
) -> anyhow::Result<()> {
    let payload = serde_json::json!({
        "organizationId": organization_id,
        "endpointId": endpoint_id,
    })
    .to_string();

    sqlx::query("INSERT INTO _warp_events (channel, payload) VALUES ($1, $2)")
        .bind(PRESENCE_CHANNEL)
        .bind(payload)
        .execute(pool)
        .await?;
    Ok(())
}

async fn insert_presence_event(
    pool: &SqlitePool,
    endpoint_id: &str,
    organization_id: &str,
    network_id: Uuid,
    event: &str,
    public_ip: Option<&str>,
) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO device_presence_events (endpoint_id, organization_id, network_id, event, public_ip) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(endpoint_id)
    .bind(organization_id)
    .bind(network_id.to_string())
    .bind(event)
    .bind(public_ip)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn mark_agent_connected(
    pool: &SqlitePool,
    endpoint_id: &str,
    public_ip: Option<IpAddr>,
) -> anyhow::Result<()> {
    let Some(device) = load_device(pool, endpoint_id).await? else {
        return Ok(());
    };

    let ip_text = public_ip.map(ip_to_text);
    let now = db::now_rfc3339();

    sqlx::query(crate::server::control::device_expiry_sql::SLIDE_ON_CONNECT)
        .bind(endpoint_id)
        .bind(ip_text.as_deref())
        .execute(pool)
        .await?;

    sqlx::query("UPDATE network_memberships SET last_seen = $2 WHERE endpoint_id = $1")
        .bind(endpoint_id)
        .bind(&now)
        .execute(pool)
        .await?;

    insert_presence_event(
        pool,
        endpoint_id,
        &device.organization_id,
        device.network_id,
        "connected",
        ip_text.as_deref(),
    )
    .await?;

    emit_presence_changed(pool, &device.organization_id, endpoint_id).await?;
    tracing::info!(%endpoint_id, ?public_ip, "agent connected");
    Ok(())
}

/// Mark the agent disconnected. When `session_connected_at` is set, only clear
/// presence if that WebSocket session is still the current one (avoids a
/// reconnect race where an older session's cleanup flips a live agent offline).
pub async fn mark_agent_disconnected(
    pool: &SqlitePool,
    endpoint_id: &str,
    session_connected_at_micros: Option<i64>,
) -> anyhow::Result<()> {
    let Some(device) = load_device(pool, endpoint_id).await? else {
        return Ok(());
    };

    let now = db::now_rfc3339();
    let updated = if let Some(connected_at_micros) = session_connected_at_micros {
        let connected_at_str = jiff::Timestamp::from_microsecond(connected_at_micros)
            .ok()
            .map(|ts| ts.strftime("%Y-%m-%dT%H:%M:%SZ").to_string());
        sqlx::query(
            "UPDATE devices \
             SET agent_connected = 0, disconnected_at = $2 \
             WHERE endpoint_id = $1 AND agent_connected = 1 \
               AND connected_at IS $3",
        )
        .bind(endpoint_id)
        .bind(&now)
        .bind(connected_at_str)
        .execute(pool)
        .await?
    } else {
        sqlx::query(
            "UPDATE devices \
             SET agent_connected = 0, disconnected_at = $2 \
             WHERE endpoint_id = $1 AND agent_connected = 1",
        )
        .bind(endpoint_id)
        .bind(&now)
        .execute(pool)
        .await?
    };

    if updated.rows_affected() == 0 {
        return Ok(());
    }

    insert_presence_event(
        pool,
        endpoint_id,
        &device.organization_id,
        device.network_id,
        "disconnected",
        None,
    )
    .await?;

    emit_presence_changed(pool, &device.organization_id, endpoint_id).await?;
    // Do not remove peers or storm Snapshots: mesh routes include offline members.
    // Use `notify_peer_left` only when membership is actually revoked.
    tracing::info!(%endpoint_id, "agent disconnected");
    Ok(())
}

pub async fn record_heartbeat(pool: &SqlitePool, endpoint_id: &str) -> anyhow::Result<()> {
    let _result = sqlx::query(crate::server::control::device_expiry_sql::SLIDE_ON_HEARTBEAT)
        .bind(endpoint_id)
        .execute(pool)
        .await?;

    let now = db::now_rfc3339();
    sqlx::query("UPDATE network_memberships SET last_seen = $2 WHERE endpoint_id = $1")
        .bind(endpoint_id)
        .bind(&now)
        .execute(pool)
        .await?;

    Ok(())
}

pub async fn set_public_ip(
    pool: &SqlitePool,
    endpoint_id: &str,
    public_ip: IpAddr,
) -> anyhow::Result<()> {
    let ip_text = ip_to_text(public_ip);
    sqlx::query("UPDATE devices SET public_ip = $2 WHERE endpoint_id = $1")
        .bind(endpoint_id)
        .bind(&ip_text)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn sweep_stale_connections(pool: &SqlitePool) -> anyhow::Result<()> {
    // NULL last_heartbeat_at never compares true in `<`, so include it explicitly.
    let now = db::now_rfc3339();
    let cutoff = db::offset_rfc3339(-HEARTBEAT_STALE_SECS);
    let rows: Vec<(String, String)> = sqlx::query_as(
        "UPDATE devices \
         SET agent_connected = 0, disconnected_at = $1 \
         WHERE agent_connected = 1 \
           AND ( \
             last_heartbeat_at IS NULL \
             OR last_heartbeat_at < $2 \
           ) \
         RETURNING endpoint_id, organization_id",
    )
    .bind(&now)
    .bind(&cutoff)
    .fetch_all(pool)
    .await?;

    for (endpoint_id, organization_id) in rows {
        if let Some(device) = load_device(pool, &endpoint_id).await? {
            insert_presence_event(
                pool,
                &endpoint_id,
                &device.organization_id,
                device.network_id,
                "heartbeat_missed",
                None,
            )
            .await?;
        }
        emit_presence_changed(pool, &organization_id, &endpoint_id).await?;
        tracing::warn!(%endpoint_id, "agent marked disconnected (stale heartbeat)");
    }

    if let Err(e) = crate::server::control::ha::reconcile_failover(pool).await {
        tracing::warn!(?e, "HA failover reconcile failed");
    }

    Ok(())
}
