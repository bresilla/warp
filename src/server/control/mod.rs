pub mod admin;
mod audit;
mod auth;
pub mod ca_crypto;
pub mod config;
mod connectivity_relay;
pub mod db;
mod device_expiry;
mod device_expiry_sql;
mod device_handlers;
mod device_labels;
mod device_metadata;
mod entity_notify;
mod ha;
pub mod http;
mod ip_alloc;
pub mod jwt;
mod metrics;
mod observability;
mod org_agent_policy;
mod pg_inet;
mod pg_notify;
mod policy_store;
pub mod posture;
mod presence;
mod reconnect;
mod register;
mod relay_map;
pub mod service_auth;
mod signing_key;
mod snapshot;
mod ssh;
mod ssh_auth;
pub mod state;
pub mod token_hash;
mod tunnels;
pub mod user_auth;
mod ws;
mod ws_hub;

use std::sync::Arc;

use anyhow::Context;
use secrecy::ExposeSecret;

use crate::server::audit::{
    AuditConfig, AuditSink, AuditStream, PostgresPgSink, WebhookStream, start_worker,
};
use crate::server::control::admin::AdminState;
pub use crate::server::control::config::Args as ServeArgs;
use crate::server::control::config::ServerFileConfig;
use crate::server::control::service_auth::ServiceAuth;
use crate::server::control::state::AppState;
use crate::server::control::user_auth::UserAuthState;

/// Run the Warp control plane HTTP, WebSocket, and internal admin servers.
pub async fn run_serve(mut args: ServeArgs) -> anyhow::Result<()> {
    observability::init(&args)?;

    let mut file_cfg = match &args.config {
        Some(path) => ServerFileConfig::load(path).context("load server config")?,
        None => ServerFileConfig::default(),
    };
    file_cfg.merge_env_fallbacks(&args);
    args.apply_file_defaults(&file_cfg);
    let user_auth = Arc::new(UserAuthState::from_config(&file_cfg.auth).context("load [auth]")?);

    tracing::info!(
        bind = %args.bind_addr(),
        deployment_relay_mode = ?crate::server::control::relay_map::deployment_relay_mode(),
        "starting warp control plane"
    );

    let pool = db::connect(&args).await.context("connect to database")?;

    let policy_key = signing_key::load(args.policy_key_env.as_deref(), &args.policy_key_path)?;
    tracing::info!(
        pubkey = %hex::encode(policy_key.verifying_key().to_bytes()),
        "policy signing key loaded"
    );

    let service_secret = args
        .service_secret
        .as_ref()
        .context("WARP_SERVICE_SECRET is required")?;
    let service_auth = ServiceAuth::new(service_secret.expose_secret())?;

    let audit_config = AuditConfig::from_env().context("audit config")?;
    let hmac_key = audit_config.hmac_key.clone();

    let sinks: Vec<Box<dyn AuditSink>> =
        vec![Box::new(PostgresPgSink::new(pool.clone(), hmac_key))];

    let mut streams: Vec<Box<dyn AuditStream>> = Vec::new();
    if let Some(url) = audit_config.webhook_url.clone() {
        streams.push(Box::new(WebhookStream::new(
            url,
            audit_config.webhook_headers.clone(),
        )));
    }

    let audit = start_worker(audit_config, sinks, streams);

    let state = Arc::new(AppState::new(
        args.clone(),
        pool,
        policy_key,
        service_auth,
        user_auth,
        audit,
    ));

    let database_url = args.database_url_str().to_string();
    let listener_state = state.clone();
    tokio::spawn(async move {
        if let Err(e) = pg_notify::run_listener(
            &database_url,
            listener_state.pool.clone(),
            listener_state.policy_key.clone(),
            listener_state.ws_hub.clone(),
            listener_state.listen_connected.clone(),
        )
        .await
        {
            tracing::error!(?e, "sqlite event listener terminated");
        }
    });

    let evictor_state = state.clone();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            ticker.tick().await;
            if let Err(e) = evictor_state.evict_stale_devices().await {
                tracing::warn!(?e, "evict_stale_devices failed");
            }
            if let Err(e) = evictor_state.purge_expired_ephemera().await {
                tracing::warn!(?e, "purge_expired_ephemera failed");
            }
        }
    });

    let presence_state = state.clone();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(30));
        loop {
            ticker.tick().await;
            if let Err(e) = presence::sweep_stale_connections(&presence_state.pool).await {
                tracing::warn!(?e, "sweep_stale_connections failed");
            }
        }
    });

    let ttl_state = state.clone();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(30));
        loop {
            ticker.tick().await;
            if let Err(e) = tunnels::expire_tunnels(&ttl_state).await {
                tracing::warn!(?e, "expire_tunnels failed");
            }
        }
    });

    let expiry_state = state.clone();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            ticker.tick().await;
            if let Err(e) = device_expiry::run_cleanup(
                &expiry_state.pool,
                &expiry_state.ws_hub,
                &expiry_state.audit,
            )
            .await
            {
                tracing::warn!(?e, "device auto-cleanup failed");
            }
        }
    });

    let admin_state = AdminState::new(state.clone(), env!("CARGO_PKG_VERSION"));
    let admin_bind = args.admin_bind_addr().to_string();
    tokio::spawn(async move {
        if let Err(e) = admin::serve(&admin_bind, admin_state).await {
            tracing::error!(?e, "admin API server failed");
        }
    });

    http::serve(state).await
}
