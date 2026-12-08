//! Persist agent-reported effective configuration for the dashboard.

use crate::server::common::EffectiveAgentConfig;
use crate::server::control::db;
use jiff::Timestamp;
use sqlx::SqlitePool;

pub async fn store_effective_config(
    pool: &SqlitePool,
    endpoint_id: &str,
    config: &EffectiveAgentConfig,
    reported_at: Timestamp,
) -> anyhow::Result<()> {
    let existing: Option<String> =
        sqlx::query_scalar("SELECT metadata FROM devices WHERE endpoint_id = $1")
            .bind(endpoint_id)
            .fetch_optional(pool)
            .await?;

    let Some(raw) = existing else {
        return Ok(());
    };

    let mut obj = match serde_json::from_str::<serde_json::Value>(&raw) {
        Ok(serde_json::Value::Object(map)) => map,
        _ => serde_json::Map::new(),
    };
    obj.insert("effectiveConfig".into(), serde_json::to_value(config)?);
    obj.insert(
        "effectiveConfigReportedAt".into(),
        serde_json::Value::String(reported_at.to_string()),
    );
    let updated_json = serde_json::to_string(&serde_json::Value::Object(obj))?;
    let now = db::now_rfc3339();

    sqlx::query("UPDATE devices SET metadata = $2, last_seen = $3 WHERE endpoint_id = $1")
        .bind(endpoint_id)
        .bind(&updated_json)
        .bind(&now)
        .execute(pool)
        .await?;
    Ok(())
}
