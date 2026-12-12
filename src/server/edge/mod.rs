pub mod acme;
mod agent_accept;
mod control;
pub mod https;
mod metrics;
mod registry;
mod tcp;
mod transport;
mod usage;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use crate::server::common::EDGE_ALPN;
use anyhow::Context;
use clap::Subcommand;
use iroh::{Endpoint, SecretKey, endpoint::presets};

use crate::server::edge::agent_accept::AuthStore;
use crate::server::edge::https::{
    EdgeProxyAuth, ForwardAuthConfig, LoadedForwardAuth, SharedTlsAcceptor,
};
use crate::server::edge::metrics::EdgeMetrics;
use crate::server::edge::registry::TunnelRegistry;
use crate::server::edge::tcp::TcpMappingManager;

#[derive(clap::Args, Debug)]
pub struct EdgeArgs {
    #[arg(long, env = "WARP_JSON_LOGS")]
    pub json_logs: bool,
    #[command(subcommand)]
    pub command: EdgeCommand,
}

#[derive(Subcommand, Debug)]
pub enum EdgeCommand {
    /// Run the edge (HTTPS termination + agent reverse-tunnel acceptor)
    Run(RunArgs),
    /// Register with the control plane using a one-time token, then run
    Register(RegisterArgs),
}

#[derive(clap::Args, Debug)]
pub struct RunArgs {
    #[arg(long, env = "CONTROL_PLANE_URL")]
    control_url: Option<String>,
    /// Edge auth / registration token (Bearer)
    #[arg(long, env = "WARP_EDGE_TOKEN")]
    token: Option<String>,
    #[arg(long, env = "WARP_EDGE_HTTPS_BIND", default_value = "0.0.0.0:443")]
    https_bind: String,
    #[arg(long, env = "WARP_EDGE_CERT")]
    cert: Option<PathBuf>,
    #[arg(long, env = "WARP_EDGE_KEY")]
    key: Option<PathBuf>,
    /// Persist identity across restarts
    #[arg(long, env = "WARP_EDGE_STATE_DIR")]
    state_dir: Option<PathBuf>,
    /// Allow any auth token when AuthStore is empty (dev only)
    #[arg(long, env = "WARP_EDGE_OPEN_AUTH")]
    open_auth: bool,
    /// Let's Encrypt contact email (optional but recommended)
    #[arg(long, env = "WARP_EDGE_ACME_EMAIL")]
    acme_email: Option<String>,
    /// Comma-separated hostnames for ACME HTTP-01 (not wildcards - use --cert/--key for those)
    #[arg(long, env = "WARP_EDGE_ACME_DOMAIN")]
    acme_domain: Option<String>,
    /// Directory for ACME account + cert cache (default: <state_dir>/acme)
    #[arg(long, env = "WARP_EDGE_ACME_DIR")]
    acme_dir: Option<PathBuf>,
    /// Use Let's Encrypt staging environment
    #[arg(long, env = "WARP_EDGE_ACME_STAGING")]
    acme_staging: bool,
    /// Internal bind for /metrics and /ready
    #[arg(long, env = "WARP_EDGE_METRICS_BIND", default_value = "127.0.0.1:9090")]
    metrics_bind: String,
    /// Optional external HTTP forward_auth endpoint URL (enables HTTP-aware reverse proxy mode)
    #[arg(long, env = "WARP_EDGE_FORWARD_AUTH_URL")]
    forward_auth_url: Option<String>,
    /// Comma-separated response headers copied from forward_auth 2xx responses onto upstream requests
    #[arg(
        long,
        env = "WARP_EDGE_FORWARD_AUTH_COPY_HEADERS",
        default_value = "X-Forwarded-Preferred-Username,X-Forwarded-User,X-Forwarded-Groups,X-Proxy-Secret"
    )]
    forward_auth_copy_headers: String,
    /// Optional shared secret file injected as X-Proxy-Secret on authenticated upstream requests
    #[arg(long, env = "WARP_EDGE_FORWARD_AUTH_SECRET_FILE")]
    forward_auth_secret_file: Option<PathBuf>,
    /// Optional browser login redirect URL used when forward_auth returns 401 to HTML clients
    #[arg(long, env = "WARP_EDGE_FORWARD_AUTH_LOGIN_REDIRECT")]
    forward_auth_login_redirect: Option<String>,
    /// Optional PQ JWKS URL for local Bearer JWT verification on edge routes
    #[arg(long, env = "WARP_EDGE_JWKS_URL")]
    jwks_url: Option<String>,
    /// Optional expected JWT issuer when --jwks-url is set
    #[arg(long, env = "WARP_EDGE_JWKS_ISSUER")]
    jwks_issuer: Option<String>,
    /// Optional expected JWT audience when --jwks-url is set
    #[arg(long, env = "WARP_EDGE_JWKS_AUDIENCE")]
    jwks_audience: Option<String>,
}

#[derive(clap::Args, Debug)]
pub struct RegisterArgs {
    #[arg(long, env = "CONTROL_PLANE_URL")]
    control_url: String,
    #[arg(long, env = "WARP_EDGE_TOKEN")]
    token: String,
    #[arg(long, env = "WARP_EDGE_HTTPS_BIND", default_value = "0.0.0.0:443")]
    https_bind: String,
    #[arg(long, env = "WARP_EDGE_CERT")]
    cert: Option<PathBuf>,
    #[arg(long, env = "WARP_EDGE_KEY")]
    key: Option<PathBuf>,
    #[arg(long, env = "WARP_EDGE_STATE_DIR")]
    state_dir: Option<PathBuf>,
    #[arg(long, env = "WARP_EDGE_ACME_EMAIL")]
    acme_email: Option<String>,
    /// Comma-separated hostnames for ACME HTTP-01 (not wildcards - use --cert/--key for those)
    #[arg(long, env = "WARP_EDGE_ACME_DOMAIN")]
    acme_domain: Option<String>,
    #[arg(long, env = "WARP_EDGE_ACME_DIR")]
    acme_dir: Option<PathBuf>,
    #[arg(long, env = "WARP_EDGE_ACME_STAGING")]
    acme_staging: bool,
    #[arg(long, env = "WARP_EDGE_METRICS_BIND", default_value = "127.0.0.1:9090")]
    metrics_bind: String,
    #[arg(long, env = "WARP_EDGE_FORWARD_AUTH_URL")]
    forward_auth_url: Option<String>,
    #[arg(
        long,
        env = "WARP_EDGE_FORWARD_AUTH_COPY_HEADERS",
        default_value = "X-Forwarded-Preferred-Username,X-Forwarded-User,X-Forwarded-Groups,X-Proxy-Secret"
    )]
    forward_auth_copy_headers: String,
    #[arg(long, env = "WARP_EDGE_FORWARD_AUTH_SECRET_FILE")]
    forward_auth_secret_file: Option<PathBuf>,
    #[arg(long, env = "WARP_EDGE_FORWARD_AUTH_LOGIN_REDIRECT")]
    forward_auth_login_redirect: Option<String>,
    #[arg(long, env = "WARP_EDGE_JWKS_URL")]
    jwks_url: Option<String>,
    #[arg(long, env = "WARP_EDGE_JWKS_ISSUER")]
    jwks_issuer: Option<String>,
    #[arg(long, env = "WARP_EDGE_JWKS_AUDIENCE")]
    jwks_audience: Option<String>,
}

pub async fn run_cli(cli: EdgeArgs) -> anyhow::Result<()> {
    init_logging(cli.json_logs);

    match cli.command {
        EdgeCommand::Run(args) => run(RunConfig::from_run(args)).await,
        EdgeCommand::Register(args) => {
            run(RunConfig {
                control_url: Some(args.control_url),
                token: Some(args.token),
                https_bind: args.https_bind,
                cert: args.cert,
                key: args.key,
                state_dir: args.state_dir,
                open_auth: false,
                acme_email: args.acme_email,
                acme_domain: args.acme_domain,
                acme_dir: args.acme_dir,
                acme_staging: args.acme_staging,
                metrics_bind: args.metrics_bind,
                forward_auth_url: args.forward_auth_url,
                forward_auth_copy_headers: args.forward_auth_copy_headers,
                forward_auth_secret_file: args.forward_auth_secret_file,
                forward_auth_login_redirect: args.forward_auth_login_redirect,
                jwks_url: args.jwks_url,
                jwks_issuer: args.jwks_issuer,
                jwks_audience: args.jwks_audience,
            })
            .await
        }
    }
}

struct RunConfig {
    control_url: Option<String>,
    token: Option<String>,
    https_bind: String,
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
    state_dir: Option<PathBuf>,
    open_auth: bool,
    acme_email: Option<String>,
    acme_domain: Option<String>,
    acme_dir: Option<PathBuf>,
    acme_staging: bool,
    metrics_bind: String,
    forward_auth_url: Option<String>,
    forward_auth_copy_headers: String,
    forward_auth_secret_file: Option<PathBuf>,
    forward_auth_login_redirect: Option<String>,
    jwks_url: Option<String>,
    jwks_issuer: Option<String>,
    jwks_audience: Option<String>,
}

impl RunConfig {
    fn from_run(a: RunArgs) -> Self {
        Self {
            control_url: a.control_url,
            token: a.token,
            https_bind: a.https_bind,
            cert: a.cert,
            key: a.key,
            state_dir: a.state_dir,
            open_auth: a.open_auth,
            acme_email: a.acme_email,
            acme_domain: a.acme_domain,
            acme_dir: a.acme_dir,
            acme_staging: a.acme_staging,
            metrics_bind: a.metrics_bind,
            forward_auth_url: a.forward_auth_url,
            forward_auth_copy_headers: a.forward_auth_copy_headers,
            forward_auth_secret_file: a.forward_auth_secret_file,
            forward_auth_login_redirect: a.forward_auth_login_redirect,
            jwks_url: a.jwks_url,
            jwks_issuer: a.jwks_issuer,
            jwks_audience: a.jwks_audience,
        }
    }

    fn build_proxy_auth(&self) -> anyhow::Result<EdgeProxyAuth> {
        let forward_auth = match self.forward_auth_url.as_deref().map(str::trim) {
            Some(url) if !url.is_empty() => {
                let copy_headers: Vec<String> = self
                    .forward_auth_copy_headers
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                let cfg = ForwardAuthConfig {
                    url: url.to_string(),
                    copy_headers,
                    shared_secret_file: self.forward_auth_secret_file.clone(),
                    login_redirect: self.forward_auth_login_redirect.clone(),
                };
                Some(Arc::new(LoadedForwardAuth::from_config(&cfg)?))
            }
            _ => None,
        };
        let (token_verifier, jwks_url) = match self.jwks_url.as_deref().map(str::trim) {
            Some(url) if !url.is_empty() => {
                let verifier = oath::token::TokenVerifier::from_materials(
                    None,
                    None,
                    None,
                    None,
                    self.jwks_issuer.clone(),
                    self.jwks_audience.clone(),
                )?;
                verifier.spawn_jwks_refresher(url.to_string(), Duration::from_secs(300));
                (Some(Arc::new(verifier)), Some(url.to_string()))
            }
            _ => (None, None),
        };
        Ok(EdgeProxyAuth {
            forward_auth,
            token_verifier,
            jwks_url,
        })
    }
}

fn init_logging(json: bool) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info,warp_edge=debug"));
    let sub = tracing_subscriber::fmt().with_env_filter(filter);
    let use_json = json
        || oath::observability::resolve_log_format("WARP") == oath::observability::LogFormat::Json;
    if use_json {
        sub.json().init();
    } else {
        sub.init();
    }
}

async fn run(cfg: RunConfig) -> anyhow::Result<()> {
    let metrics = EdgeMetrics::new().context("edge metrics")?;
    metrics::spawn_metrics_server(metrics.clone(), cfg.metrics_bind.clone());

    let state_dir = cfg.state_dir.clone().unwrap_or_else(|| {
        let base = std::env::var("LOCALAPPDATA")
            .or_else(|_| std::env::var("HOME"))
            .unwrap_or_else(|_| ".".into());
        PathBuf::from(base).join("warp-edge")
    });
    std::fs::create_dir_all(&state_dir)?;
    let key_path = state_dir.join("edge.key");

    let secret = load_or_create_secret(&key_path)?;
    let endpoint = Endpoint::builder(presets::N0)
        .secret_key(secret)
        .alpns(vec![EDGE_ALPN.to_vec()])
        .bind()
        .await
        .context("bind iroh endpoint")?;

    let endpoint_id = format!("{}", endpoint.id());
    tracing::info!(%endpoint_id, "edge iroh endpoint online");

    let registry = TunnelRegistry::new();
    let auth = AuthStore::new(cfg.open_auth);
    let tcp_mgr = TcpMappingManager::new();
    if cfg.open_auth {
        tracing::warn!("open-auth enabled - accepting first-seen tokens (dev only)");
    }

    let _router = agent_accept::spawn_acceptor(
        endpoint.clone(),
        registry.clone(),
        auth.clone(),
        metrics.clone(),
    );

    let proxy_auth = cfg
        .build_proxy_auth()
        .context("configure edge proxy auth")?;

    let (cert_pem, key_pem, acme_handle) = match load_tls_material(&cfg, &state_dir, &metrics).await
    {
        Ok(v) => v,
        Err(e) => {
            if cfg.acme_domain.is_some() {
                metrics.acme_failure();
            }
            return Err(e);
        }
    };
    let cert_valid_until = Arc::new(parking_lot::RwLock::new(https::cert_valid_until(&cert_pem)));
    if let Some(ref until) = *cert_valid_until.read() {
        tracing::info!(cert_valid_until = %until, "TLS certificate loaded");
    }
    let enable_h2 = proxy_auth.is_http_proxy_enabled();
    let acceptor =
        SharedTlsAcceptor::new(https::build_tls_acceptor(&cert_pem, &key_pem, enable_h2)?);
    if let Some((acme_cfg, challenges)) = acme_handle {
        let renew_acceptor = acceptor.clone();
        let renew_valid_until = cert_valid_until.clone();
        let renew_metrics = metrics.clone();
        acme::spawn_renewal_loop(
            acme_cfg,
            challenges,
            Duration::from_secs(12 * 3600),
            move |new_cert, new_key| match https::build_tls_acceptor(&new_cert, &new_key, enable_h2)
            {
                Ok(new_acceptor) => {
                    *renew_valid_until.write() = https::cert_valid_until(&new_cert);
                    renew_acceptor.swap(new_acceptor);
                }
                Err(e) => {
                    renew_metrics.acme_failure();
                    tracing::error!(?e, "failed to build TLS acceptor for renewed ACME cert");
                }
            },
        );
    }
    let bind: SocketAddr = cfg.https_bind.parse().context("parse https-bind")?;

    let control_client = if let (Some(control_url), Some(token)) = (&cfg.control_url, &cfg.token) {
        let client =
            control::ControlClient::new(control_url.clone(), token.clone(), metrics.clone())?;
        match client.register(&endpoint_id, None).await {
            Ok(reg) => {
                metrics.registration_ok(true);
                tracing::info!(
                    edge_id = %reg.edge_id,
                    name = %reg.name,
                    domain = %reg.domain,
                    metering = reg.metering_enabled,
                    "registered with control plane"
                );
            }
            Err(e) => {
                metrics.registration_ok(false);
                tracing::warn!(?e, "control plane register failed - continuing offline");
            }
        }
        tcp_mgr.set_control(Some(client.clone()));
        control::spawn_heartbeat_loop(
            client.clone(),
            endpoint_id.clone(),
            registry.clone(),
            auth.clone(),
            tcp_mgr.clone(),
            cert_valid_until,
            metrics.clone(),
        );
        Some(client)
    } else {
        tracing::info!("no control URL/token - running without CP registration");
        None
    };

    println!("Warp edge ready");
    println!("  endpoint  {endpoint_id}");
    println!("  https     {bind}");
    println!("  metrics   {}", cfg.metrics_bind);
    println!("  state     {}", state_dir.display());
    if cfg.acme_domain.is_some() {
        println!("  acme      HTTP-01 (port 80)");
    }

    tokio::select! {
        r = https::serve_https(bind, acceptor, registry, auth, control_client, proxy_auth, metrics) => r?,
        _ = tokio::signal::ctrl_c() => tracing::info!("ctrl-c, shutting down"),
    }

    endpoint.close().await;
    Ok(())
}

fn load_or_create_secret(path: &PathBuf) -> anyhow::Result<SecretKey> {
    if path.exists() {
        let bytes = std::fs::read(path)?;
        if bytes.len() != 32 {
            anyhow::bail!("edge.key must be 32 bytes");
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        return Ok(SecretKey::from_bytes(&arr));
    }
    let secret = SecretKey::generate();
    crate::server::common::persistence::atomic_write_private(path, secret.to_bytes())?;
    Ok(secret)
}

async fn load_tls_material(
    cfg: &RunConfig,
    state_dir: &std::path::Path,
    metrics: &EdgeMetrics,
) -> anyhow::Result<(
    String,
    String,
    Option<(acme::AcmeConfig, acme::ChallengeMap)>,
)> {
    match (&cfg.cert, &cfg.key, &cfg.acme_domain) {
        (Some(c), Some(k), _) => {
            let cert =
                std::fs::read_to_string(c).with_context(|| format!("read cert {}", c.display()))?;
            let key =
                std::fs::read_to_string(k).with_context(|| format!("read key {}", k.display()))?;
            Ok((cert, key, None))
        }
        (None, None, Some(domains_raw)) => {
            let domains = acme::AcmeConfig::parse_domains(domains_raw)?;
            let dir = cfg
                .acme_dir
                .clone()
                .unwrap_or_else(|| acme::default_acme_dir(state_dir));
            let acme_cfg = acme::AcmeConfig {
                email: cfg.acme_email.clone(),
                domains,
                dir,
                staging: cfg.acme_staging,
                http_bind: "0.0.0.0:80".parse()?,
            };
            match acme::obtain_or_load_with_challenges(&acme_cfg).await {
                Ok((cert, key, challenges)) => Ok((cert, key, Some((acme_cfg, challenges)))),
                Err(e) => {
                    metrics.acme_failure();
                    Err(e)
                }
            }
        }
        (None, None, None) => {
            tracing::warn!(
                "no --cert/--key or --acme-domain - generating ephemeral self-signed cert"
            );
            let (cert, key) = https::generate_dev_cert("warp-edge.local")?;
            Ok((cert, key, None))
        }
        _ => {
            anyhow::bail!(
                "both --cert and --key are required together (or use --acme-domain alone)"
            )
        }
    }
}
