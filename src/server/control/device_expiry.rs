//! Machine inactivity auto-cleanup: soft-expire, hard-delete, or soft then hard.
//!
//! Deadline is derived as `last_seen + effective_ttl` (device override or org policy).
//! There is no stored `expires_at` column.

use sqlx::SqlitePool;
use uuid::Uuid;

use crate::server::control::db;
use crate::server::control::pg_notify;
use crate::server::control::ws_hub::WsHub;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CleanupMode {
    Hard,
    Soft,
    SoftThenHard,
}

impl CleanupMode {
    fn parse(raw: Option<&str>) -> Self {
        match raw {
            Some("hard") => Self::Hard,
            Some("soft_then_hard") => Self::SoftThenHard,
            _ => Self::Soft,
        }
    }
}

struct AutoCleanupSettings {
    enabled: bool,
    mode: CleanupMode,
    inactivity_after_secs: Option<i64>,
    hard_delete_after_secs: Option<i64>,
}

fn parse_ttl_secs(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(secs) = trimmed.parse::<i64>() {
        return (secs > 0).then_some(secs);
    }
    let span = jiff::fmt::friendly::SpanParser::new()
        .parse_span(trimmed)
        .or_else(|_| trimmed.parse::<jiff::Span>())
        .ok()?;
    if !span.is_positive() || span.get_years() != 0 || span.get_months() != 0 {
        return None;
    }
    let duration = span
        .to_duration(jiff::SpanRelativeTo::days_are_24_hours())
        .ok()?;
    if duration.subsec_nanos() != 0 {
        return None;
    }
    let secs = duration.as_secs();
    (secs > 0).then_some(secs)
}

fn parse_timestamp(raw: &str) -> Option<jiff::Timestamp> {
    raw.parse::<jiff::Timestamp>().ok().or_else(|| {
        let normalized = format!("{}Z", raw.trim().replace(' ', "T"));
        normalized.parse::<jiff::Timestamp>().ok()
    })
}

fn parse_auto_cleanup(settings_raw: &str) -> AutoCleanupSettings {
    let val: serde_json::Value = serde_json::from_str(settings_raw).unwrap_or_default();
    let ac = val.pointer("/machines/autoCleanup");
    let enabled = ac
        .and_then(|v| v.get("enabled"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let mode = CleanupMode::parse(ac.and_then(|v| v.get("mode")).and_then(|v| v.as_str()));
    let inactivity_after_secs = ac
        .and_then(|v| v.get("inactivityAfter"))
        .and_then(|v| v.as_str())
        .and_then(parse_ttl_secs);
    let hard_delete_after_secs = ac
        .and_then(|v| v.get("hardDeleteAfter"))
        .and_then(|v| v.as_str())
        .and_then(parse_ttl_secs);
    AutoCleanupSettings {
        enabled,
        mode,
        inactivity_after_secs,
        hard_delete_after_secs,
    }
}

fn is_past_deadline(ts_str: &str, ttl_secs: i64, now: jiff::Timestamp) -> bool {
    let Some(ts) = parse_timestamp(ts_str) else {
        return false;
    };
    let Ok(deadline) = ts.checked_add(jiff::SignedDuration::from_secs(ttl_secs)) else {
        return false;
    };
    deadline < now
}

/// Run one cleanup pass.
pub async fn run_cleanup(
    pool: &SqlitePool,
    ws_hub: &WsHub,
    audit: &crate::server::audit::AuditEmitter,
) -> anyhow::Result<(u64, u64)> {
    let soft = soft_expire_due_devices(pool, ws_hub, audit).await?;
    let hard = hard_delete_due_devices(pool, ws_hub, audit).await?;
    if soft > 0 || hard > 0 {
        tracing::info!(soft, hard, "machine auto-cleanup pass complete");
    }
    Ok((soft, hard))
}

async fn soft_expire_due_devices(
    pool: &SqlitePool,
    ws_hub: &WsHub,
    audit: &crate::server::audit::AuditEmitter,
) -> anyhow::Result<u64> {
    let rows: Vec<(String, String, String, Option<String>, String)> = sqlx::query_as(
        "SELECT d.endpoint_id, d.organization_id, d.last_seen, \
                CAST(d.inactivity_ttl AS TEXT), o.settings \
         FROM devices d \
         INNER JOIN organization o ON o.id = d.organization_id \
         WHERE d.expired_at IS NULL",
    )
    .fetch_all(pool)
    .await?;

    let now = jiff::Timestamp::now();
    let mut count = 0u64;
    for (endpoint_id, organization_id, last_seen, ttl_raw, settings_raw) in rows {
        let ac = parse_auto_cleanup(&settings_raw);
        if ac.enabled && ac.mode == CleanupMode::Hard {
            continue;
        }
        let effective_ttl = ttl_raw
            .as_deref()
            .and_then(parse_ttl_secs)
            .or(if ac.enabled {
                ac.inactivity_after_secs
            } else {
                None
            });
        let Some(ttl_secs) = effective_ttl else {
            continue;
        };
        if !is_past_deadline(&last_seen, ttl_secs, now) {
            continue;
        }
        if soft_expire_device(pool, ws_hub, audit, &endpoint_id, &organization_id).await? {
            count += 1;
        }
    }
    Ok(count)
}

type CleanupDeviceRow = (
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    String,
);

async fn hard_delete_due_devices(
    pool: &SqlitePool,
    ws_hub: &WsHub,
    audit: &crate::server::audit::AuditEmitter,
) -> anyhow::Result<u64> {
    let rows: Vec<CleanupDeviceRow> = sqlx::query_as(
        "SELECT d.endpoint_id, d.organization_id, d.last_seen, \
                    d.expired_at, CAST(d.inactivity_ttl AS TEXT), o.settings \
             FROM devices d \
             INNER JOIN organization o ON o.id = d.organization_id",
    )
    .fetch_all(pool)
    .await?;

    let now = jiff::Timestamp::now();
    let mut count = 0u64;
    for (endpoint_id, organization_id, last_seen, expired_at, ttl_raw, settings_raw) in rows {
        let ac = parse_auto_cleanup(&settings_raw);
        if !ac.enabled {
            continue;
        }
        let should_delete = match ac.mode {
            CleanupMode::Hard => {
                let effective_ttl = ttl_raw
                    .as_deref()
                    .and_then(parse_ttl_secs)
                    .or(ac.inactivity_after_secs);
                effective_ttl.is_some_and(|secs| is_past_deadline(&last_seen, secs, now))
            }
            CleanupMode::SoftThenHard => match (expired_at.as_deref(), ac.hard_delete_after_secs) {
                (Some(exp), Some(grace_secs)) => is_past_deadline(exp, grace_secs, now),
                _ => false,
            },
            CleanupMode::Soft => false,
        };
        if should_delete
            && hard_delete_device(pool, ws_hub, audit, &endpoint_id, &organization_id).await?
        {
            count += 1;
        }
    }
    Ok(count)
}

async fn soft_expire_device(
    pool: &SqlitePool,
    ws_hub: &WsHub,
    audit: &crate::server::audit::AuditEmitter,
    endpoint_id: &str,
    organization_id: &str,
) -> anyhow::Result<bool> {
    let mut tx = db::begin_write(pool).await?;
    let now = db::now_rfc3339();

    let updated = sqlx::query(
        "UPDATE devices \
         SET expired_at = $2, \
             agent_connected = 0, \
             disconnected_at = $2 \
         WHERE endpoint_id = $1 AND expired_at IS NULL",
    )
    .bind(endpoint_id)
    .bind(&now)
    .execute(&mut *tx)
    .await?
    .rows_affected();

    if updated == 0 {
        return Ok(false);
    }

    let memberships: Vec<(String,)> = sqlx::query_as(
        "UPDATE network_memberships SET status = 'expired' \
         WHERE endpoint_id = $1 AND status <> 'expired' \
         RETURNING network_id",
    )
    .bind(endpoint_id)
    .fetch_all(&mut *tx)
    .await?;

    let mut network_versions = Vec::with_capacity(memberships.len());
    for (network_id_str,) in &memberships {
        let network_id = Uuid::parse_str(network_id_str)?;
        let version: i64 = sqlx::query_scalar(
            "UPDATE networks SET version = version + 1 WHERE id = $1 RETURNING version",
        )
        .bind(network_id_str)
        .fetch_one(&mut *tx)
        .await?;
        network_versions.push((network_id, version as u64));
    }

    let org_revision: i64 = sqlx::query_scalar(
        "UPDATE organization SET snapshot_version = snapshot_version + 1 WHERE id = $1 RETURNING snapshot_version",
    )
    .bind(organization_id)
    .fetch_one(&mut *tx)
    .await?;

    tx.commit().await?;

    crate::server::control::audit::log(
        audit,
        Some(organization_id),
        None,
        "device.expired",
        Some(endpoint_id),
        serde_json::json!({ "reason": "inactivity_ttl", "mode": "soft" }),
        None,
    );

    for (network_id, network_revision) in &network_versions {
        ws_hub
            .push_to(
                endpoint_id,
                crate::server::common::ws::ServerMsg::MembershipRevoked {
                    network_id: *network_id,
                    org_revision: org_revision as u64,
                    network_revision: *network_revision,
                    reason: "membership expired".into(),
                },
            )
            .await;
    }
    ws_hub
        .disconnect(
            endpoint_id,
            "machine expired due to inactivity; re-enroll to reconnect",
        )
        .await;

    for (network_id, version) in network_versions {
        ws_hub
            .notify_peer_left(network_id, endpoint_id, version)
            .await;
    }
    pg_notify::emit_org_changed(pool, organization_id).await?;

    Ok(true)
}

async fn hard_delete_device(
    pool: &SqlitePool,
    ws_hub: &WsHub,
    audit: &crate::server::audit::AuditEmitter,
    endpoint_id: &str,
    organization_id: &str,
) -> anyhow::Result<bool> {
    let mut tx = db::begin_write(pool).await?;

    let memberships: Vec<(String,)> =
        sqlx::query_as("SELECT network_id FROM network_memberships WHERE endpoint_id = $1")
            .bind(endpoint_id)
            .fetch_all(&mut *tx)
            .await?;

    let mut network_versions = Vec::with_capacity(memberships.len());
    for (network_id_str,) in &memberships {
        let network_id = Uuid::parse_str(network_id_str)?;
        sqlx::query("DELETE FROM network_memberships WHERE endpoint_id = $1 AND network_id = $2")
            .bind(endpoint_id)
            .bind(network_id_str)
            .execute(&mut *tx)
            .await?;

        let version: i64 = sqlx::query_scalar(
            "UPDATE networks SET version = version + 1 WHERE id = $1 RETURNING version",
        )
        .bind(network_id_str)
        .fetch_one(&mut *tx)
        .await?;
        network_versions.push((network_id, version as u64));
    }

    let deleted = sqlx::query("DELETE FROM devices WHERE endpoint_id = $1")
        .bind(endpoint_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();

    if deleted == 0 {
        return Ok(false);
    }

    let org_revision: i64 = sqlx::query_scalar(
        "UPDATE organization SET snapshot_version = snapshot_version + 1 WHERE id = $1 RETURNING snapshot_version",
    )
    .bind(organization_id)
    .fetch_one(&mut *tx)
    .await?;

    tx.commit().await?;

    crate::server::control::audit::log(
        audit,
        Some(organization_id),
        None,
        "device.purged",
        Some(endpoint_id),
        serde_json::json!({ "reason": "inactivity_ttl", "mode": "hard" }),
        None,
    );

    for (network_id, network_revision) in &network_versions {
        ws_hub
            .push_to(
                endpoint_id,
                crate::server::common::ws::ServerMsg::MembershipRevoked {
                    network_id: *network_id,
                    org_revision: org_revision as u64,
                    network_revision: *network_revision,
                    reason: "membership removed".into(),
                },
            )
            .await;
    }
    ws_hub
        .disconnect(
            endpoint_id,
            "machine deleted due to inactivity; re-enroll to reconnect",
        )
        .await;

    for (network_id, version) in network_versions {
        ws_hub
            .notify_peer_left(network_id, endpoint_id, version)
            .await;
    }
    pg_notify::emit_org_changed(pool, organization_id).await?;

    Ok(true)
}

/// True when soft-expired or past `last_seen + effective_ttl`.
pub async fn is_device_expired(pool: &SqlitePool, endpoint_id: &str) -> Result<bool, sqlx::Error> {
    let row: Option<(Option<String>, String, Option<String>, String)> = sqlx::query_as(
        "SELECT d.expired_at, d.last_seen, CAST(d.inactivity_ttl AS TEXT), o.settings \
         FROM devices d \
         INNER JOIN organization o ON o.id = d.organization_id \
         WHERE d.endpoint_id = $1",
    )
    .bind(endpoint_id)
    .fetch_optional(pool)
    .await?;

    let Some((expired_at, last_seen, ttl_raw, settings_raw)) = row else {
        return Ok(false);
    };
    if expired_at.is_some() {
        return Ok(true);
    }
    let ac = parse_auto_cleanup(&settings_raw);
    let effective_ttl = ttl_raw
        .as_deref()
        .and_then(parse_ttl_secs)
        .or(if ac.enabled {
            ac.inactivity_after_secs
        } else {
            None
        });
    let Some(ttl_secs) = effective_ttl else {
        return Ok(false);
    };
    Ok(is_past_deadline(
        &last_seen,
        ttl_secs,
        jiff::Timestamp::now(),
    ))
}
