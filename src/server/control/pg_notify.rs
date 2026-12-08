use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use sqlx::SqlitePool;
use tokio::sync::Notify;
use uuid::Uuid;

use crate::server::control::ws_hub::WsHub;

pub const CHANNEL: &str = "warp:network_changed";
pub const ORG_CHANNEL: &str = "warp:org_changed";

static WAKEUP: OnceLock<Arc<Notify>> = OnceLock::new();

fn wakeup() -> &'static Arc<Notify> {
    WAKEUP.get_or_init(|| Arc::new(Notify::new()))
}

pub async fn emit_network_changed(pool: &SqlitePool, network_id: Uuid) -> anyhow::Result<()> {
    sqlx::query("INSERT INTO _warp_events (channel, payload) VALUES ($1, $2)")
        .bind(CHANNEL)
        .bind(network_id.to_string())
        .execute(pool)
        .await?;
    wakeup().notify_one();
    Ok(())
}

pub async fn emit_org_changed(pool: &SqlitePool, organization_id: &str) -> anyhow::Result<()> {
    sqlx::query("INSERT INTO _warp_events (channel, payload) VALUES ($1, $2)")
        .bind(ORG_CHANNEL)
        .bind(organization_id)
        .execute(pool)
        .await?;
    wakeup().notify_one();
    Ok(())
}

pub async fn run_listener(
    _database_url: &str,
    pool: SqlitePool,
    policy_key: ed25519_dalek::SigningKey,
    ws_hub: WsHub,
    connected: Arc<AtomicBool>,
) -> anyhow::Result<()> {
    connected.store(true, Ordering::Relaxed);
    let mut last_id: i64 = sqlx::query_scalar("SELECT COALESCE(MAX(id), 0) FROM _warp_events")
        .fetch_one(&pool)
        .await
        .unwrap_or(0);

    tracing::info!(
        network = CHANNEL,
        org = ORG_CHANNEL,
        last_id,
        "sqlite event listener started"
    );

    let notify = wakeup().clone();
    loop {
        let rows: Vec<(i64, String, String)> = match sqlx::query_as(
            "SELECT id, channel, payload FROM _warp_events WHERE id > $1 ORDER BY id ASC LIMIT 256",
        )
        .bind(last_id)
        .fetch_all(&pool)
        .await
        {
            Ok(r) => {
                connected.store(true, Ordering::Relaxed);
                r
            }
            Err(e) => {
                tracing::warn!(?e, "sqlite event poll error");
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };

        for (id, channel, payload) in rows {
            last_id = id;
            match channel.as_str() {
                CHANNEL => match Uuid::parse_str(&payload) {
                    Ok(network_id) => {
                        ws_hub
                            .notify_network_changed(network_id, &pool, &policy_key)
                            .await;
                    }
                    Err(e) => {
                        tracing::warn!(?e, payload, "invalid network_id in event payload");
                    }
                },
                ORG_CHANNEL => {
                    if !payload.is_empty() {
                        ws_hub
                            .notify_org_changed(&payload, &pool, &policy_key)
                            .await;
                    }
                }
                other => {
                    tracing::warn!(channel = other, payload, "unexpected event channel");
                }
            }
        }

        if last_id > 1000 && last_id % 100 == 0 {
            let _ = sqlx::query("DELETE FROM _warp_events WHERE id <= $1")
                .bind(last_id - 500)
                .execute(&pool)
                .await;
        }

        let _ = tokio::time::timeout(Duration::from_millis(500), notify.notified()).await;
    }
}
