use crate::server::common::{
    EndpointSnapshot, EnrollRequest, EnrollResponse, EnrollStatusRequest, EnrollStatusResponse,
    PollRequest, RegisterRequest,
};
use axum::body::Body;
use axum::extract::{ConnectInfo, DefaultBodyLimit, FromRequest, State, WebSocketUpgrade};
use axum::http::{Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use serde_json::json;
use std::net::SocketAddr;
use std::time::Duration;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;

use crate::server::control::auth::{AuthError, authenticate};
use crate::server::control::db;
use crate::server::control::state::SharedState;
use crate::server::control::ws::run_ws;

pub fn public_router(state: SharedState) -> Router {
    let standard = Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/healthz", get(healthz_handler))
        .route("/readyz", get(readyz_handler))
        .route(
            "/api/v1/internal/revocations",
            post(crate::server::control::user_auth::revocation_webhook_handler),
        )
        .route(
            "/api/v1/auth/whoami",
            get(crate::server::control::user_auth::whoami_handler),
        )
        .route(
            "/api/v1/auth/cli-login",
            get(crate::server::control::user_auth::cli_login_handler),
        )
        .route(
            "/api/v1/auth/cli-exchange",
            post(crate::server::control::user_auth::cli_exchange_handler),
        )
        .route(
            "/api/v1/auth/ssh-keys",
            post(crate::server::control::user_auth::add_ssh_key_handler)
                .get(crate::server::control::user_auth::list_ssh_keys_handler),
        )
        .route(
            "/api/v1/auth/ssh-keys/{id}",
            delete(crate::server::control::user_auth::delete_ssh_key_handler),
        )
        .route(
            "/api/v1/auth/ssh/challenge",
            post(crate::server::control::user_auth::ssh_challenge_handler),
        )
        .route(
            "/api/v1/auth/ssh/verify",
            post(crate::server::control::user_auth::ssh_verify_handler),
        )
        .route("/v1/enroll", post(enroll_handler))
        .route("/v1/enroll/status", post(enroll_status_handler))
        .route("/v1/register", post(register_handler))
        .route("/v1/poll", post(poll_handler))
        .route(
            "/v1/device/labels",
            get(crate::server::control::device_handlers::get_device_labels_handler),
        )
        .route(
            "/v1/device/labels",
            patch(crate::server::control::device_handlers::patch_device_labels_handler),
        )
        .route(
            "/v1/device/tags",
            get(crate::server::control::device_handlers::get_device_tags_handler),
        )
        .route(
            "/v1/device/tags",
            patch(crate::server::control::device_handlers::patch_device_tags_handler),
        )
        .route(
            "/v1/device/expiry",
            patch(crate::server::control::device_handlers::patch_device_expiry_handler),
        )
        .route("/v1/ws", get(ws_handler))
        .route(
            "/v1/edge/register",
            post(crate::server::control::tunnels::edge_register_handler),
        )
        .route(
            "/v1/edge/heartbeat",
            post(crate::server::control::tunnels::edge_heartbeat_handler),
        )
        .route(
            "/v1/edge/traffic",
            post(crate::server::control::tunnels::edge_traffic_handler),
        )
        .route(
            "/v1/edge/usage",
            post(crate::server::control::tunnels::edge_usage_handler),
        )
        .route(
            "/v1/connectivity-relay/register",
            post(crate::server::control::connectivity_relay::connectivity_relay_register_handler),
        )
        .route(
            "/v1/connectivity-relay/heartbeat",
            post(crate::server::control::connectivity_relay::connectivity_relay_heartbeat_handler),
        )
        .route(
            "/v1/connectivity-relay/usage",
            post(crate::server::control::connectivity_relay::connectivity_relay_usage_handler),
        )
        .route(
            "/v1/tunnels",
            post(crate::server::control::tunnels::create_tunnel_handler),
        )
        .route(
            "/v1/tunnels/ready",
            post(crate::server::control::tunnels::tunnel_ready_handler),
        )
        .route(
            "/v1/tunnels/stopped",
            post(crate::server::control::tunnels::tunnel_stopped_handler),
        )
        .route(
            "/v1/tunnels/failed",
            post(crate::server::control::tunnels::tunnel_failed_handler),
        )
        .route(
            "/v1/subnet-routes",
            post(crate::server::control::tunnels::create_subnet_route_handler),
        )
        .route(
            "/v1/ssh-sessions",
            get(crate::server::control::ssh::list_ssh_sessions_handler),
        )
        .route(
            "/v1/ssh-recordings/list",
            get(crate::server::control::ssh::list_ssh_recordings_handler),
        )
        .route(
            "/v1/ssh-recordings/{session_id}/cast",
            get(crate::server::control::ssh::get_ssh_recording_cast_handler),
        )
        .route(
            "/v1/ssh/auth/evaluate",
            post(crate::server::control::ssh_auth::evaluate_ssh_auth_handler),
        )
        .route(
            "/v1/ssh/auth/poll",
            post(crate::server::control::ssh_auth::poll_ssh_auth_handler),
        )
        .route(
            "/v1/ssh/auth/verify",
            post(crate::server::control::ssh_auth::verify_ssh_auth_handler),
        )
        .layer(DefaultBodyLimit::max(2 * 1024 * 1024))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(30),
        ));

    let uploads = Router::new()
        .route(
            "/v1/ssh-recordings",
            post(crate::server::control::ssh::upload_ssh_recording_handler),
        )
        .layer(DefaultBodyLimit::max(18 * 1024 * 1024))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(120),
        ));

    standard
        .merge(uploads)
        .with_state(state)
        .layer(TraceLayer::new_for_http())
}

pub async fn serve(state: SharedState) -> anyhow::Result<()> {
    let public = public_router(state.clone());

    let internal = Router::new()
        .route("/metrics", get(metrics_handler))
        .route("/ready", get(ready_handler))
        .route("/healthz", get(healthz_handler))
        .route("/readyz", get(readyz_handler))
        .with_state(state.clone());

    let public_listener = tokio::net::TcpListener::bind(state.args.bind_addr()).await?;
    let internal_listener = tokio::net::TcpListener::bind(state.args.internal_bind_addr()).await?;

    tracing::info!(
        bind = %state.args.bind_addr(),
        internal = %state.args.internal_bind_addr(),
        tls = state.tls.is_some(),
        "listening"
    );

    let internal_srv = axum::serve(internal_listener, internal);

    if let Some(ref tls_cfg) = state.tls {
        let cert = crate::server::control::config::resolve_credential_path(&tls_cfg.cert_file);
        let key = crate::server::control::config::resolve_credential_path(&tls_cfg.key_file);
        let acceptor = oath::tls::load_tls_acceptor(&cert, &key)?;
        let public_srv = serve_tls(public_listener, acceptor, public);
        tokio::try_join!(public_srv, async {
            internal_srv.await.map_err(anyhow::Error::from)
        })?;
    } else {
        let public_srv = axum::serve(
            public_listener,
            public.into_make_service_with_connect_info::<SocketAddr>(),
        );
        tokio::try_join!(public_srv, internal_srv)?;
    }
    Ok(())
}

async fn serve_tls(
    listener: tokio::net::TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    router: Router,
) -> anyhow::Result<()> {
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder as AutoBuilder;
    use tower::ServiceExt;

    loop {
        let (stream, peer) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let app = router.clone();
        tokio::spawn(async move {
            let Ok(tls) = acceptor.accept(stream).await else {
                return;
            };
            let io = TokioIo::new(tls);
            let svc = hyper::service::service_fn(
                move |mut req: hyper::Request<hyper::body::Incoming>| {
                    let app = app.clone();
                    async move {
                        req.extensions_mut().insert(ConnectInfo(peer));
                        let req = req.map(Body::new);
                        app.oneshot(req).await
                    }
                },
            );
            let _ = AutoBuilder::new(TokioExecutor::new())
                .serve_connection_with_upgrades(io, svc)
                .await;
        });
    }
}

// ---------- helpers ----------

pub(crate) fn error_code_for_status(status: StatusCode) -> &'static str {
    match status {
        StatusCode::BAD_REQUEST => "bad_request",
        StatusCode::UNAUTHORIZED => "unauthorized",
        StatusCode::FORBIDDEN => "forbidden",
        StatusCode::NOT_FOUND => "not_found",
        StatusCode::CONFLICT => "conflict",
        StatusCode::PAYLOAD_TOO_LARGE => "payload_too_large",
        StatusCode::REQUEST_TIMEOUT => "request_timeout",
        StatusCode::TOO_MANY_REQUESTS => "too_many_requests",
        StatusCode::INTERNAL_SERVER_ERROR => "internal_error",
        StatusCode::BAD_GATEWAY => "bad_gateway",
        StatusCode::SERVICE_UNAVAILABLE => "service_unavailable",
        _ => "error",
    }
}

pub(crate) fn json_error(status: StatusCode, msg: impl Into<String>) -> Response {
    (
        status,
        Json(oath::observability::ErrorEnvelope::new(
            error_code_for_status(status),
            msg.into(),
        )),
    )
        .into_response()
}

fn err(code: StatusCode, msg: &str) -> Response {
    json_error(code, msg)
}

fn internal_err(ctx: &str, e: impl std::fmt::Display) -> (StatusCode, String) {
    tracing::error!(error = %e, context = ctx, "internal error");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal server error".into(),
    )
}

fn internal_err_resp(ctx: &str, e: impl std::fmt::Display) -> Response {
    tracing::error!(error = %e, context = ctx, "internal error");
    err(StatusCode::INTERNAL_SERVER_ERROR, "internal server error")
}

// ---------- enroll ----------

const DEFAULT_NETWORK_NAME: &str = "default";
const DEFAULT_NETWORK_CIDR: &str = "10.7.0.0/24";
const DEFAULT_NETWORK_MTU: i32 = 1280;

async fn verify_signed_endpoint_request(
    state: &SharedState,
    req: Request<Body>,
    max_body: usize,
) -> Result<(String, axum::body::Bytes, Option<std::net::IpAddr>), Box<Response>> {
    let path = req.uri().path().to_string();
    let method = req.method().as_str().to_string();
    let peer_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip());
    let (parts, body) = req.into_parts();

    let header_endpoint_id = match parts
        .headers
        .get(crate::server::common::HDR_ENDPOINT_ID)
        .and_then(|v| v.to_str().ok())
    {
        Some(v) => v.to_string(),
        None => {
            state.metrics.auth_failure("missing_id");
            return Err(Box::new(err(
                StatusCode::UNAUTHORIZED,
                "missing X-Endpoint-Id",
            )));
        }
    };
    if crate::server::common::validate_endpoint_id(&header_endpoint_id).is_err() {
        state.metrics.auth_failure("bad_id");
        return Err(Box::new(err(
            StatusCode::BAD_REQUEST,
            "invalid X-Endpoint-Id",
        )));
    }
    let ts: i64 = match parts
        .headers
        .get(crate::server::common::HDR_TIMESTAMP)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok())
    {
        Some(t) => t,
        None => {
            state.metrics.auth_failure("bad_ts");
            return Err(Box::new(err(
                StatusCode::UNAUTHORIZED,
                "missing X-Timestamp",
            )));
        }
    };
    if (jiff::Timestamp::now().as_second() - ts).abs() > crate::server::common::MAX_SKEW_SECS {
        state.metrics.auth_failure("stale_ts");
        return Err(Box::new(err(StatusCode::UNAUTHORIZED, "stale timestamp")));
    }
    let sig = match parts
        .headers
        .get(crate::server::common::HDR_SIGNATURE)
        .and_then(|v| v.to_str().ok())
    {
        Some(s) => s.to_string(),
        None => {
            state.metrics.auth_failure("missing_sig");
            return Err(Box::new(err(
                StatusCode::UNAUTHORIZED,
                "missing X-Endpoint-Signature",
            )));
        }
    };

    let body_bytes = match axum::body::to_bytes(body, max_body).await {
        Ok(b) => b,
        Err(_) => {
            return Err(Box::new(err(
                StatusCode::PAYLOAD_TOO_LARGE,
                "body too large",
            )));
        }
    };
    let vk = match crate::server::common::signing::verifying_key_from_hex(&header_endpoint_id) {
        Ok(v) => v,
        Err(_) => return Err(Box::new(err(StatusCode::BAD_REQUEST, "invalid pubkey"))),
    };
    if crate::server::common::signing::verify(&vk, &method, &path, ts, &body_bytes, &sig).is_err() {
        state.metrics.auth_failure("bad_sig");
        return Err(Box::new(err(StatusCode::UNAUTHORIZED, "bad signature")));
    }

    Ok((header_endpoint_id, body_bytes, peer_ip))
}

async fn enroll_handler(State(state): State<SharedState>, req: Request<Body>) -> Response {
    let (header_endpoint_id, body_bytes, peer_ip) =
        match verify_signed_endpoint_request(&state, req, 256 * 1024).await {
            Ok(v) => v,
            Err(resp) => return *resp,
        };
    let parsed: EnrollRequest = match serde_json::from_slice(&body_bytes) {
        Ok(v) => v,
        Err(_) => return err(StatusCode::BAD_REQUEST, "invalid json"),
    };
    if parsed.endpoint_id != header_endpoint_id {
        return err(StatusCode::FORBIDDEN, "endpoint_id mismatch");
    }

    let outcome = enroll_inner(&state, parsed, peer_ip).await;
    match outcome {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err((code, msg)) => {
            state.metrics.http_request("enroll", code.as_str());
            tracing::warn!(status = %code, error = %msg, "enrollment failed");
            err(code, &msg)
        }
    }
}

async fn enroll_status_handler(State(state): State<SharedState>, req: Request<Body>) -> Response {
    let (header_endpoint_id, body_bytes, _peer_ip) =
        match verify_signed_endpoint_request(&state, req, 64 * 1024).await {
            Ok(v) => v,
            Err(resp) => return *resp,
        };

    let parsed: EnrollStatusRequest = match serde_json::from_slice(&body_bytes) {
        Ok(v) => v,
        Err(_) => return err(StatusCode::BAD_REQUEST, "invalid json"),
    };
    if parsed.endpoint_id != header_endpoint_id {
        return err(StatusCode::FORBIDDEN, "endpoint_id mismatch");
    }

    match enroll_status_inner(&state, parsed).await {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err((code, msg)) => err(code, &msg),
    }
}

async fn enroll_inner(
    state: &SharedState,
    req: EnrollRequest,
    public_ip: Option<std::net::IpAddr>,
) -> Result<EnrollResponse, (StatusCode, String)> {
    crate::server::common::validate_endpoint_id(&req.endpoint_id)
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid endpoint_id".into()))?;
    if req.hostname.len() > 253 {
        return Err((StatusCode::BAD_REQUEST, "hostname too long".into()));
    }

    if let Some(meta) = &req.metadata
        && meta.get("direct_upgrade").is_some()
    {
        tracing::info!(
            endpoint_id = %req.endpoint_id,
            "direct → managed upgrade enroll"
        );
    }

    let token = req
        .enrollment_token
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty());
    let org_slug = req
        .organization_slug
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let (organization_id, network_id, membership_status, enroll_tags) = match (token, org_slug) {
        (Some(token), None) => {
            let (org_id, net_id, tags) = lookup_enrollment_token(state, token).await?;
            (org_id, net_id, "active".to_string(), tags)
        }
        (None, Some(slug)) => {
            let (org_id, net_id, status) = resolve_quick_enroll(state, slug, &req).await?;
            (org_id, net_id, status, Vec::new())
        }
        (Some(_), Some(_)) => {
            return Err((
                StatusCode::BAD_REQUEST,
                "provide either enrollment_token or organization_slug, not both".into(),
            ));
        }
        (None, None) => {
            return Err((
                StatusCode::BAD_REQUEST,
                "enrollment_token or organization_slug is required".into(),
            ));
        }
    };

    let device_type = req
        .metadata
        .as_ref()
        .and_then(|m| m.get("kind"))
        .and_then(|k| k.as_str())
        .unwrap_or("agent")
        .to_string();

    let expires_in = crate::server::control::device_handlers::resolve_enroll_expires_in(
        &state.pool,
        &organization_id,
        req.expires_in.as_deref(),
    )
    .await?;

    let resp = crate::server::control::register::register_device(
        &state.pool,
        &state.policy_key,
        &state.audit,
        crate::server::control::register::RegisterDeviceParams {
            endpoint_id: req.endpoint_id.clone(),
            organization_id: organization_id.clone(),
            network_id,
            hostname: req.hostname.clone(),
            os: req.os.clone(),
            agent_version: req.agent_version.clone(),
            device_type,
            metadata: req.metadata.clone(),
            labels: req.labels.clone(),
            expires_in,
            public_ip,
            membership_status,
            enrollment_token_hash: token.map(crate::server::control::token_hash::hash_token),
        },
    )
    .await?;

    if !enroll_tags.is_empty() {
        apply_enrollment_tags(&state.pool, &req.endpoint_id, &enroll_tags).await?;
        let _ = sqlx::query(
            "UPDATE organization SET snapshot_version = snapshot_version + 1 WHERE id = $1",
        )
        .bind(&organization_id)
        .execute(&state.pool)
        .await;
        let _ = crate::server::control::pg_notify::emit_org_changed(&state.pool, &organization_id)
            .await;
    }

    state.metrics.http_request("enroll", "200");
    Ok(resp)
}

async fn apply_enrollment_tags(
    pool: &sqlx::SqlitePool,
    endpoint_id: &str,
    tags: &[String],
) -> Result<(), (StatusCode, String)> {
    for tag in tags {
        let tag = tag.trim().to_lowercase();
        if tag.is_empty() {
            continue;
        }
        sqlx::query(
            "INSERT INTO device_tags (endpoint_id, tag) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(endpoint_id)
        .bind(&tag)
        .execute(pool)
        .await
        .map_err(|e| internal_err("apply_enrollment_tags", e))?;
    }
    Ok(())
}

async fn lookup_enrollment_token(
    state: &SharedState,
    token: &str,
) -> Result<(String, uuid::Uuid, Vec<String>), (StatusCode, String)> {
    let token_hash = crate::server::control::token_hash::hash_token(token);
    let now = db::now_rfc3339();

    let row: Option<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT n.organization_id, et.network_id, et.tags \
         FROM enrollment_tokens et \
         JOIN networks n ON n.id = et.network_id \
         WHERE et.token_hash = $1 \
           AND et.used_at IS NULL AND et.expires_at > $2",
    )
    .bind(&token_hash)
    .bind(&now)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| internal_err("lookup_enrollment_token", e))?;

    let (organization_id, network_id_str, tags_raw) = row.ok_or_else(|| {
        state.metrics.auth_failure("bad_enroll_token");
        (
            StatusCode::UNAUTHORIZED,
            "invalid or expired enrollment token".into(),
        )
    })?;

    let network_id =
        uuid::Uuid::parse_str(&network_id_str).map_err(|e| internal_err("parse_network_id", e))?;
    let tags: Vec<String> = tags_raw
        .as_deref()
        .and_then(|raw| serde_json::from_str(raw).ok())
        .unwrap_or_default();

    Ok((organization_id, network_id, tags))
}

async fn resolve_quick_enroll(
    state: &SharedState,
    slug: &str,
    req: &EnrollRequest,
) -> Result<(String, uuid::Uuid, String), (StatusCode, String)> {
    if slug.len() > 128 {
        return Err((StatusCode::BAD_REQUEST, "organization_slug too long".into()));
    }

    let org: Option<(String, bool)> =
        sqlx::query_as("SELECT id, quick_enroll_enabled FROM organization WHERE slug = $1")
            .bind(slug)
            .fetch_optional(&state.pool)
            .await
            .map_err(|e| internal_err("resolve_quick_enroll", e))?;

    let (organization_id, quick_enroll_enabled) = org.ok_or_else(|| {
        state.metrics.auth_failure("bad_quick_enroll");
        (StatusCode::NOT_FOUND, "organization not found".into())
    })?;

    if !quick_enroll_enabled {
        return Err((
            StatusCode::FORBIDDEN,
            "quick enroll is disabled for this organization".into(),
        ));
    }

    let network_id = resolve_quick_enroll_network(state, &organization_id, req).await?;
    Ok((organization_id, network_id, "pending".to_string()))
}

async fn resolve_quick_enroll_network(
    state: &SharedState,
    organization_id: &str,
    req: &EnrollRequest,
) -> Result<uuid::Uuid, (StatusCode, String)> {
    if let Some(network_id) = req.network_id {
        let exists: Option<(String,)> =
            sqlx::query_as("SELECT id FROM networks WHERE id = $1 AND organization_id = $2")
                .bind(network_id.to_string())
                .bind(organization_id)
                .fetch_optional(&state.pool)
                .await
                .map_err(|e| internal_err("resolve_quick_enroll_network_id", e))?;
        return exists
            .map(|_| network_id)
            .ok_or_else(|| (StatusCode::NOT_FOUND, "network not found".into()));
    }

    let name = req
        .network_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_NETWORK_NAME);

    if let Some((id_str,)) = sqlx::query_as::<_, (String,)>(
        "SELECT id FROM networks WHERE organization_id = $1 AND name = $2",
    )
    .bind(organization_id)
    .bind(name)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| internal_err("resolve_quick_enroll_network_name", e))?
    {
        let id = uuid::Uuid::parse_str(&id_str).map_err(|e| internal_err("parse_network_id", e))?;
        return Ok(id);
    }

    if name != DEFAULT_NETWORK_NAME {
        return Err((StatusCode::NOT_FOUND, "network not found".into()));
    }

    ensure_default_network(&state.pool, organization_id).await
}

async fn ensure_default_network(
    pool: &sqlx::SqlitePool,
    organization_id: &str,
) -> Result<uuid::Uuid, (StatusCode, String)> {
    let mut tx = db::begin_write(pool)
        .await
        .map_err(|e| internal_err("ensure_default_network_begin", e))?;

    let existing: Option<(String,)> =
        sqlx::query_as("SELECT id FROM networks WHERE organization_id = $1 AND name = $2")
            .bind(organization_id)
            .bind(DEFAULT_NETWORK_NAME)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| internal_err("ensure_default_network_select", e))?;

    if let Some((id_str,)) = existing {
        tx.commit()
            .await
            .map_err(|e| internal_err("ensure_default_network_commit", e))?;
        let id = uuid::Uuid::parse_str(&id_str)
            .map_err(|e| internal_err("ensure_default_network_uuid", e))?;
        return Ok(id);
    }

    let id = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO networks (id, organization_id, name, cidr, mtu) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(id.to_string())
    .bind(organization_id)
    .bind(DEFAULT_NETWORK_NAME)
    .bind(DEFAULT_NETWORK_CIDR)
    .bind(DEFAULT_NETWORK_MTU)
    .execute(&mut *tx)
    .await
    .map_err(|e| internal_err("ensure_default_network_insert", e))?;

    tx.commit()
        .await
        .map_err(|e| internal_err("ensure_default_network_commit", e))?;

    Ok(id)
}

async fn enroll_status_inner(
    state: &SharedState,
    req: EnrollStatusRequest,
) -> Result<EnrollStatusResponse, (StatusCode, String)> {
    crate::server::common::validate_endpoint_id(&req.endpoint_id)
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid endpoint_id".into()))?;

    let row: Option<(String, String, String)> = sqlx::query_as(
        "SELECT d.organization_id, n.name, nm.status \
         FROM network_memberships nm \
         JOIN devices d ON d.endpoint_id = nm.endpoint_id \
         JOIN networks n ON n.id = nm.network_id \
         WHERE nm.endpoint_id = $1 AND nm.network_id = $2",
    )
    .bind(&req.endpoint_id)
    .bind(req.network_id.to_string())
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| {
        tracing::error!(?e, "enroll_status db lookup failed");
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal server error".into(),
        )
    })?;

    let Some((organization_id, network_name, status)) = row else {
        return Ok(EnrollStatusResponse::Rejected);
    };

    match status.as_str() {
        "pending" => Ok(EnrollStatusResponse::Pending {
            organization_id,
            network_id: req.network_id,
            network_name,
        }),
        "active" => {
            let snapshot = crate::server::control::snapshot::build_endpoint_snapshot(
                &state.pool,
                &state.policy_key,
                &req.endpoint_id,
            )
            .await
            .map_err(|e| {
                tracing::error!(?e, "enroll_status snapshot build failed");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal server error".into(),
                )
            })?;
            Ok(EnrollStatusResponse::Active {
                organization_id,
                network_id: req.network_id,
                network_name,
                snapshot: Box::new(snapshot),
            })
        }
        "suspended" => Err((
            StatusCode::FORBIDDEN,
            "device membership is suspended".into(),
        )),
        "expired" => Err((
            StatusCode::FORBIDDEN,
            "device expired; re-enroll required".into(),
        )),
        _ => Ok(EnrollStatusResponse::Rejected),
    }
}

async fn register_handler(State(state): State<SharedState>, req: Request<Body>) -> Response {
    let path = req.uri().path().to_string();
    let method = req.method().as_str().to_string();
    let auth = match authenticate(&state, req, &method, &path).await {
        Ok(a) => a,
        Err(AuthError(c, m)) => return err(c, m),
    };
    let parsed: RegisterRequest = match serde_json::from_slice(&auth.body) {
        Ok(v) => v,
        Err(_) => return err(StatusCode::BAD_REQUEST, "invalid json"),
    };
    if parsed.endpoint_id != auth.endpoint_id {
        return err(StatusCode::BAD_REQUEST, "endpoint_id mismatch");
    }

    let _ = sqlx::query(crate::server::control::device_expiry_sql::SLIDE_ON_REGISTER)
        .bind(&auth.endpoint_id)
        .execute(&state.pool)
        .await;

    let metadata = parsed.metadata.unwrap_or_else(|| {
        serde_json::json!({
            "hostname": parsed.hostname,
            "agentVersion": parsed.agent_version,
            "reportedAt": jiff::Timestamp::now().to_string(),
        })
    });
    let pool = state.pool.clone();
    let endpoint_id = auth.endpoint_id.clone();
    let hostname = parsed.hostname.clone();
    let agent_version = parsed.agent_version.clone();
    tokio::spawn(async move {
        if let Err(e) = crate::server::control::device_metadata::merge_device_metadata(
            &pool,
            &endpoint_id,
            &hostname,
            &agent_version,
            "",
            metadata,
        )
        .await
        {
            tracing::warn!(endpoint_id = %endpoint_id, error = %e, "metadata update failed");
        }
    });

    let snap = match crate::server::control::snapshot::build_endpoint_snapshot(
        &state.pool,
        &state.policy_key,
        &auth.endpoint_id,
    )
    .await
    {
        Ok(s) => s,
        Err(e) => return internal_err_resp("register_snapshot", e),
    };

    state.metrics.http_request("register", "200");
    (StatusCode::OK, Json(snap)).into_response()
}

async fn poll_handler(State(state): State<SharedState>, req: Request<Body>) -> Response {
    let path = req.uri().path().to_string();
    let method = req.method().as_str().to_string();
    let auth = match authenticate(&state, req, &method, &path).await {
        Ok(a) => a,
        Err(AuthError(c, m)) => return err(c, m),
    };
    let parsed: PollRequest = match serde_json::from_slice(&auth.body) {
        Ok(v) => v,
        Err(_) => return err(StatusCode::BAD_REQUEST, "invalid json"),
    };
    if parsed.endpoint_id != auth.endpoint_id {
        return err(StatusCode::BAD_REQUEST, "endpoint_id mismatch");
    }

    let _ = sqlx::query(crate::server::control::device_expiry_sql::SLIDE_ON_REGISTER)
        .bind(&auth.endpoint_id)
        .execute(&state.pool)
        .await;

    let snap: EndpointSnapshot = match crate::server::control::snapshot::build_endpoint_snapshot(
        &state.pool,
        &state.policy_key,
        &auth.endpoint_id,
    )
    .await
    {
        Ok(s) => s,
        Err(e) => return internal_err_resp("poll_snapshot", e),
    };

    state.metrics.http_request("poll", "200");
    (StatusCode::OK, Json(snap)).into_response()
}

async fn ws_handler(
    State(state): State<SharedState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    req: Request<Body>,
) -> Response {
    let path = "/v1/ws".to_string();
    let method = "GET".to_string();

    let headers = req.headers().clone();
    let endpoint_id = match headers
        .get(crate::server::common::HDR_ENDPOINT_ID)
        .and_then(|v| v.to_str().ok())
    {
        Some(v) => v.to_string(),
        None => return err(StatusCode::UNAUTHORIZED, "missing X-Endpoint-Id"),
    };
    let ts: i64 = match headers
        .get(crate::server::common::HDR_TIMESTAMP)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok())
    {
        Some(t) => t,
        None => return err(StatusCode::UNAUTHORIZED, "missing X-Timestamp"),
    };
    let sig = match headers
        .get(crate::server::common::HDR_SIGNATURE)
        .and_then(|v| v.to_str().ok())
    {
        Some(s) => s.to_string(),
        None => return err(StatusCode::UNAUTHORIZED, "missing X-Endpoint-Signature"),
    };

    if (jiff::Timestamp::now().as_second() - ts).abs() > crate::server::common::MAX_SKEW_SECS {
        return err(StatusCode::UNAUTHORIZED, "stale timestamp");
    }
    let vk = match crate::server::common::signing::verifying_key_from_hex(&endpoint_id) {
        Ok(v) => v,
        Err(_) => return err(StatusCode::BAD_REQUEST, "invalid pubkey"),
    };
    if crate::server::common::signing::verify(&vk, &method, &path, ts, &[], &sig).is_err() {
        return err(StatusCode::UNAUTHORIZED, "bad signature");
    }

    let device: Option<String> =
        match sqlx::query_scalar("SELECT organization_id FROM devices WHERE endpoint_id = $1")
            .bind(&endpoint_id)
            .fetch_optional(&state.pool)
            .await
        {
            Ok(r) => r,
            Err(e) => return internal_err_resp("ws_lookup_device", e),
        };
    let organization_id = match device {
        Some(d) => d,
        None => return err(StatusCode::UNAUTHORIZED, "unknown device"),
    };

    match crate::server::control::device_expiry::is_device_expired(&state.pool, &endpoint_id).await
    {
        Ok(true) => {
            return err(StatusCode::FORBIDDEN, "device expired; re-enroll required");
        }
        Ok(false) => {}
        Err(e) => return internal_err_resp("ws_device_expired", e),
    }

    let network_id_rows: Vec<String> = match sqlx::query_scalar(
        "SELECT network_id FROM network_memberships WHERE endpoint_id = $1 AND status = 'active'",
    )
    .bind(&endpoint_id)
    .fetch_all(&state.pool)
    .await
    {
        Ok(r) => r,
        Err(e) => return internal_err_resp("ws_lookup_networks", e),
    };
    let network_ids: Vec<uuid::Uuid> = network_id_rows
        .into_iter()
        .filter_map(|id| uuid::Uuid::parse_str(&id).ok())
        .collect();
    if network_ids.is_empty() {
        return err(StatusCode::UNAUTHORIZED, "unknown device");
    }

    // Perform the actual upgrade.
    let upgrade = match WebSocketUpgrade::from_request(req, &state).await {
        Ok(u) => u,
        Err(e) => return e.into_response(),
    };

    upgrade.on_upgrade(move |socket| async move {
        run_ws(
            state,
            socket,
            endpoint_id,
            organization_id,
            network_ids,
            Some(addr.ip()),
        )
        .await;
    })
}

async fn metrics_handler(State(state): State<SharedState>) -> impl IntoResponse {
    (
        StatusCode::OK,
        [("content-type", "text/plain; version=0.0.4")],
        state.metrics.render(),
    )
}

async fn healthz_handler() -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(json!({
            "status": "ok",
            "service": "warp",
            "version": env!("CARGO_PKG_VERSION"),
        })),
    )
}

async fn readyz_handler(State(state): State<SharedState>) -> impl IntoResponse {
    let ok = sqlx::query("SELECT 1").execute(&state.pool).await.is_ok();
    if ok {
        (
            StatusCode::OK,
            Json(json!({
                "status": "ready",
                "service": "warp",
                "version": env!("CARGO_PKG_VERSION"),
                "db": true,
            })),
        )
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "status": "degraded",
                "service": "warp",
                "version": env!("CARGO_PKG_VERSION"),
                "db": false,
            })),
        )
    }
}

async fn ready_handler(State(state): State<SharedState>) -> impl IntoResponse {
    // Cheap ping to DB.
    let ok = sqlx::query("SELECT 1").execute(&state.pool).await.is_ok();
    if ok {
        (StatusCode::OK, "ready")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "db down")
    }
}
