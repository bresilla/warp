use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use crate::server::audit::AuditEmitter;
use ed25519_dalek::SigningKey;
use sqlx::SqlitePool;

use crate::server::control::config::{Args, TlsConfig};
use crate::server::control::pg_notify;
use crate::server::control::posture::PostureGraceMap;
use crate::server::control::s3::S3Client;
use crate::server::control::service_auth::ServiceAuth;
use crate::server::control::user_auth::UserAuthState;
use crate::server::control::ws_hub::WsHub;

pub struct AppState {
    pub args: Args,
    pub pool: SqlitePool,
    pub policy_key: SigningKey,
    pub ws_hub: WsHub,
    pub metrics: crate::server::control::metrics::Metrics,
    pub service_auth: ServiceAuth,
    pub user_auth: Arc<UserAuthState>,
    pub listen_connected: Arc<AtomicBool>,
    pub posture_grace: PostureGraceMap,
    pub audit: AuditEmitter,
    pub s3: Option<Arc<S3Client>>,
    pub tls: Option<TlsConfig>,
}

impl AppState {
    pub fn new(
        args: Args,
        pool: SqlitePool,
        policy_key: SigningKey,
        service_auth: ServiceAuth,
        user_auth: Arc<UserAuthState>,
        audit: AuditEmitter,
    ) -> Self {
        let metrics =
            crate::server::control::metrics::Metrics::new().expect("metrics registration");
        Self {
            ws_hub: WsHub::new(metrics.clone()),
            args,
            pool,
            policy_key,
            metrics,
            service_auth,
            user_auth,
            listen_connected: Arc::new(AtomicBool::new(false)),
            posture_grace: crate::server::control::posture::grace_map(),
            audit,
            s3: None,
            tls: None,
        }
    }

    pub fn with_s3(mut self, s3: Option<Arc<S3Client>>) -> Self {
        self.s3 = s3;
        self
    }

    pub fn with_tls(mut self, tls: Option<TlsConfig>) -> Self {
        self.tls = tls;
        self
    }

    pub async fn evict_stale_devices(self: &Arc<Self>) -> anyhow::Result<()> {
        let ttl = self.args.stale_ttl_secs as i64;
        let cutoff = crate::server::control::db::offset_rfc3339(-ttl);
        let rows: Vec<(String,)> = sqlx::query_as(
            "SELECT DISTINCT nm.network_id FROM network_memberships nm \
             JOIN devices d ON d.endpoint_id = nm.endpoint_id \
             WHERE d.last_seen < $1",
        )
        .bind(&cutoff)
        .fetch_all(&self.pool)
        .await?;

        for (network_id_str,) in rows {
            let network_id = uuid::Uuid::parse_str(&network_id_str)?;
            sqlx::query("UPDATE networks SET version = version + 1 WHERE id = $1")
                .bind(&network_id_str)
                .execute(&self.pool)
                .await?;
            pg_notify::emit_network_changed(&self.pool, network_id).await?;
        }
        Ok(())
    }

    /// Delete expired / consumed short-lived auth material.
    pub async fn purge_expired_ephemera(self: &Arc<Self>) -> anyhow::Result<()> {
        let now = crate::server::control::db::now_rfc3339();
        let seven_days_ago = crate::server::control::db::offset_rfc3339(-7 * 86_400);

        let challenges = sqlx::query(
            "DELETE FROM ssh_auth_challenges \
             WHERE expires_at < $1 \
                OR (status <> 'pending' AND created_at < $2) \
                OR (proof_expires_at IS NOT NULL AND proof_expires_at < $1 \
                    AND proof_consumed_at IS NOT NULL)",
        )
        .bind(&now)
        .bind(&seven_days_ago)
        .execute(&self.pool)
        .await?
        .rows_affected();

        let enrollment = sqlx::query(
            "DELETE FROM enrollment_tokens \
             WHERE expires_at < $1 OR used_at IS NOT NULL",
        )
        .bind(&now)
        .execute(&self.pool)
        .await?
        .rows_affected();

        let edge_tokens = sqlx::query(
            "DELETE FROM edge_registration_tokens \
             WHERE used_at IS NULL AND expires_at < $1",
        )
        .bind(&now)
        .execute(&self.pool)
        .await?
        .rows_affected();

        let now_unix = jiff::Timestamp::now().as_second();
        let auth_tokens = sqlx::query(
            "DELETE FROM auth_tokens \
             WHERE expires_at > 0 AND expires_at < $1",
        )
        .bind(now_unix)
        .execute(&self.pool)
        .await?
        .rows_affected();

        if challenges + enrollment + edge_tokens + auth_tokens > 0 {
            tracing::info!(
                challenges,
                enrollment,
                edge_tokens,
                auth_tokens,
                "purged expired ephemeral tokens"
            );
        }
        Ok(())
    }
}

pub type SharedState = Arc<AppState>;
