//! Agent-facing SSH session recording upload + list endpoints.

use std::net::SocketAddr;

use axum::Json;
use axum::body::Body;
use axum::extract::{ConnectInfo, Path, Query, Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::server::common::HDR_ENDPOINT_ID;
use crate::server::control::auth::{AuthError, authenticate, authenticate_with_limit};
use crate::server::control::state::SharedState;
use crate::server::control::user_auth::{authenticate_user, require_warp_access};

fn err(code: StatusCode, msg: &str) -> Response {
    crate::server::control::http::json_error(code, msg)
}

fn internal_err(ctx: &str, e: impl std::fmt::Display) -> Response {
    tracing::error!(error = %e, context = ctx, "internal error in ssh handler");
    err(StatusCode::INTERNAL_SERVER_ERROR, "internal server error")
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UploadSshRecordingBody {
    pub session_id: String,
    pub cast_text: String,
    pub content_sha256: String,
}

pub async fn upload_ssh_recording_handler(
    State(state): State<SharedState>,
    req: Request<Body>,
) -> Response {
    let path = req.uri().path().to_string();
    let method = req.method().as_str().to_string();
    let auth = match authenticate_with_limit(&state, req, &method, &path, 17 * 1024 * 1024).await {
        Ok(a) => a,
        Err(AuthError(c, m)) => return err(c, m),
    };
    let body: UploadSshRecordingBody = match serde_json::from_slice(&auth.body) {
        Ok(v) => v,
        Err(_) => return err(StatusCode::BAD_REQUEST, "invalid json"),
    };

    if body.cast_text.len() > 16 * 1024 * 1024 {
        return err(StatusCode::PAYLOAD_TOO_LARGE, "recording too large");
    }
    if body.content_sha256.len() != 64
        || !body.content_sha256.chars().all(|c| c.is_ascii_hexdigit())
    {
        return err(StatusCode::BAD_REQUEST, "invalid contentSha256");
    }
    let computed_sha256 = hex::encode(Sha256::digest(body.cast_text.as_bytes()));
    if !computed_sha256.eq_ignore_ascii_case(&body.content_sha256) {
        return err(StatusCode::BAD_REQUEST, "contentSha256 mismatch");
    }
    let session_id: Uuid = match body.session_id.parse() {
        Ok(id) => id,
        Err(_) => return err(StatusCode::BAD_REQUEST, "invalid sessionId"),
    };

    let session_id_str = session_id.to_string();
    let session: Option<(String, String, String)> = match sqlx::query_as(
        "SELECT organization_id, network_id, dst_endpoint_id FROM ssh_sessions WHERE id = $1",
    )
    .bind(&session_id_str)
    .fetch_optional(&state.pool)
    .await
    {
        Ok(r) => r,
        Err(e) => return internal_err("upload_ssh_recording_lookup_session", e),
    };
    let Some((org_id, network_id, dst_endpoint_id)) = session else {
        return err(StatusCode::NOT_FOUND, "session not found");
    };
    if !dst_endpoint_id.eq_ignore_ascii_case(&auth.endpoint_id) {
        return err(
            StatusCode::FORBIDDEN,
            "only session destination may upload recording",
        );
    }

    // Uploader must be a member of the session's network.
    let member: Option<(i32,)> = match sqlx::query_as(
        "SELECT 1 FROM network_memberships \
         WHERE endpoint_id = $1 AND network_id = $2 AND status = 'active'",
    )
    .bind(&auth.endpoint_id)
    .bind(&network_id)
    .fetch_optional(&state.pool)
    .await
    {
        Ok(r) => r,
        Err(e) => return internal_err("upload_ssh_recording_lookup_member", e),
    };
    if member.is_none() {
        return err(StatusCode::FORBIDDEN, "not a member of session network");
    }

    let byte_size = body.cast_text.len() as i32;
    let new_id = Uuid::new_v4().to_string();

    let (stored_cast_text, stored_s3_key): (&str, Option<String>) = if let Some(ref s3) = state.s3 {
        let rel = format!("ssh-recordings/{org_id}/{session_id_str}.cast");
        let key = s3.object_key(&rel);
        if let Err(e) = s3
            .put_object(&key, body.cast_text.as_bytes(), "application/x-asciicast")
            .await
        {
            return internal_err("upload_ssh_recording_s3_put", e);
        }
        ("", Some(key))
    } else {
        (body.cast_text.as_str(), None)
    };

    let inserted_id: Option<String> = match sqlx::query_scalar(
        "INSERT INTO ssh_recordings \
           (id, session_id, organization_id, network_id, recorder_endpoint_id, \
            cast_text, s3_key, content_sha256, byte_size) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
         ON CONFLICT (session_id) DO NOTHING \
         RETURNING id",
    )
    .bind(&new_id)
    .bind(&session_id_str)
    .bind(&org_id)
    .bind(&network_id)
    .bind(&auth.endpoint_id)
    .bind(stored_cast_text)
    .bind(stored_s3_key.as_deref())
    .bind(&computed_sha256)
    .bind(byte_size)
    .fetch_optional(&state.pool)
    .await
    {
        Ok(id) => id,
        Err(e) => return internal_err("upload_ssh_recording_insert", e),
    };
    let Some(id) = inserted_id else {
        return err(StatusCode::CONFLICT, "recording already exists for session");
    };

    let _ = sqlx::query("UPDATE ssh_sessions SET recorded = 1 WHERE id = $1")
        .bind(&session_id_str)
        .execute(&state.pool)
        .await;

    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "id": id,
            "sessionId": session_id_str,
            "s3Key": stored_s3_key,
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
pub struct ListSessionsQuery {
    #[serde(default = "default_limit")]
    pub limit: i64,
    #[serde(default)]
    pub status: Option<String>,
}

fn default_limit() -> i64 {
    50
}

#[derive(Debug, sqlx::FromRow)]
struct SessionDbRow {
    id: String,
    network_id: String,
    src_endpoint_id: String,
    dst_endpoint_id: String,
    src_hostname: Option<String>,
    dst_hostname: Option<String>,
    target_user: String,
    status: String,
    recorded: bool,
    started_at: String,
    ended_at: Option<String>,
    duration_ms: Option<i32>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SessionRow {
    id: Uuid,
    network_id: Uuid,
    src_endpoint_id: String,
    dst_endpoint_id: String,
    src_hostname: Option<String>,
    dst_hostname: Option<String>,
    target_user: String,
    status: String,
    recorded: bool,
    started_at: jiff::Timestamp,
    ended_at: Option<jiff::Timestamp>,
    duration_ms: Option<i32>,
}

#[derive(Debug, sqlx::FromRow)]
struct SessionScopedDbRow {
    id: String,
    organization_id: String,
    org_slug: Option<String>,
    network_id: String,
    network_name: Option<String>,
    src_endpoint_id: String,
    dst_endpoint_id: String,
    src_hostname: Option<String>,
    dst_hostname: Option<String>,
    target_user: String,
    status: String,
    recorded: bool,
    started_at: String,
    ended_at: Option<String>,
    duration_ms: Option<i32>,
}

pub async fn list_ssh_sessions_handler(
    State(state): State<SharedState>,
    Query(query): Query<ListSessionsQuery>,
    req: Request<Body>,
) -> Response {
    let limit = query.limit.clamp(1, 200);
    if !req.headers().contains_key(HDR_ENDPOINT_ID) {
        let peer_ip = req
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0.ip().to_canonical());
        let user = match authenticate_user(&state, req.headers(), peer_ip, false).await {
            Ok(Some(id)) => id,
            Ok(None) => return err(StatusCode::UNAUTHORIZED, "authentication required"),
            Err((c, m)) => return err(c, &m),
        };
        if !user.has_any_read_access() {
            return err(StatusCode::FORBIDDEN, "insufficient WarpAccess permissions");
        }
        let rows: Vec<SessionScopedDbRow> = match (query.status.as_deref(), user.admin) {
            (Some(status), true) => {
                match sqlx::query_as(
                    "SELECT s.id, s.organization_id, o.slug AS org_slug, s.network_id, \
                            n.name AS network_name, s.src_endpoint_id, s.dst_endpoint_id, \
                            s.src_hostname, s.dst_hostname, s.target_user, s.status, s.recorded, \
                            s.started_at, s.ended_at, s.duration_ms \
                     FROM ssh_sessions s \
                     LEFT JOIN organization o ON o.id = s.organization_id \
                     LEFT JOIN networks n ON n.id = s.network_id \
                     WHERE s.status = $1 \
                     ORDER BY s.started_at DESC LIMIT $2",
                )
                .bind(status)
                .bind(limit)
                .fetch_all(&state.pool)
                .await
                {
                    Ok(r) => r,
                    Err(e) => return internal_err("list_ssh_sessions_user_filtered", e),
                }
            }
            (Some(status), false) => {
                match sqlx::query_as(
                    "SELECT s.id, s.organization_id, o.slug AS org_slug, s.network_id, \
                            n.name AS network_name, s.src_endpoint_id, s.dst_endpoint_id, \
                            s.src_hostname, s.dst_hostname, s.target_user, s.status, s.recorded, \
                            s.started_at, s.ended_at, s.duration_ms \
                     FROM ssh_sessions s \
                     LEFT JOIN organization o ON o.id = s.organization_id \
                     LEFT JOIN networks n ON n.id = s.network_id \
                     WHERE s.status = $1 \
                     ORDER BY s.started_at DESC",
                )
                .bind(status)
                .fetch_all(&state.pool)
                .await
                {
                    Ok(r) => r,
                    Err(e) => return internal_err("list_ssh_sessions_user_filtered", e),
                }
            }
            (None, true) => {
                match sqlx::query_as(
                    "SELECT s.id, s.organization_id, o.slug AS org_slug, s.network_id, \
                            n.name AS network_name, s.src_endpoint_id, s.dst_endpoint_id, \
                            s.src_hostname, s.dst_hostname, s.target_user, s.status, s.recorded, \
                            s.started_at, s.ended_at, s.duration_ms \
                     FROM ssh_sessions s \
                     LEFT JOIN organization o ON o.id = s.organization_id \
                     LEFT JOIN networks n ON n.id = s.network_id \
                     ORDER BY s.started_at DESC LIMIT $1",
                )
                .bind(limit)
                .fetch_all(&state.pool)
                .await
                {
                    Ok(r) => r,
                    Err(e) => return internal_err("list_ssh_sessions_user", e),
                }
            }
            (None, false) => {
                match sqlx::query_as(
                    "SELECT s.id, s.organization_id, o.slug AS org_slug, s.network_id, \
                            n.name AS network_name, s.src_endpoint_id, s.dst_endpoint_id, \
                            s.src_hostname, s.dst_hostname, s.target_user, s.status, s.recorded, \
                            s.started_at, s.ended_at, s.duration_ms \
                     FROM ssh_sessions s \
                     LEFT JOIN organization o ON o.id = s.organization_id \
                     LEFT JOIN networks n ON n.id = s.network_id \
                     ORDER BY s.started_at DESC",
                )
                .fetch_all(&state.pool)
                .await
                {
                    Ok(r) => r,
                    Err(e) => return internal_err("list_ssh_sessions_user", e),
                }
            }
        };
        let filtered: Vec<SessionDbRow> = rows
            .into_iter()
            .filter(|r| {
                let mut orgs = vec![r.organization_id.as_str()];
                if let Some(ref s) = r.org_slug {
                    orgs.push(s.as_str());
                }
                let mut nets = vec![r.network_id.as_str()];
                if let Some(ref n) = r.network_name {
                    nets.push(n.as_str());
                }
                user.allows_warp_access(&orgs, &nets, false, false)
            })
            .take(limit as usize)
            .map(|r| SessionDbRow {
                id: r.id,
                network_id: r.network_id,
                src_endpoint_id: r.src_endpoint_id,
                dst_endpoint_id: r.dst_endpoint_id,
                src_hostname: r.src_hostname,
                dst_hostname: r.dst_hostname,
                target_user: r.target_user,
                status: r.status,
                recorded: r.recorded,
                started_at: r.started_at,
                ended_at: r.ended_at,
                duration_ms: r.duration_ms,
            })
            .collect();
        return format_sessions_response(filtered);
    }

    let path = req.uri().path().to_string();
    let method = req.method().as_str().to_string();
    let auth = match authenticate(&state, req, &method, &path).await {
        Ok(a) => a,
        Err(AuthError(c, m)) => return err(c, m),
    };

    let rows: Vec<SessionDbRow> = if let Some(status) = query.status.as_deref() {
        match sqlx::query_as(
            "SELECT s.id, s.network_id, s.src_endpoint_id, s.dst_endpoint_id, \
                    s.src_hostname, s.dst_hostname, s.target_user, s.status, s.recorded, \
                    s.started_at, s.ended_at, s.duration_ms \
             FROM ssh_sessions s \
             JOIN network_memberships nm ON nm.network_id = s.network_id \
               AND nm.endpoint_id = $1 AND nm.status = 'active' \
             WHERE s.status = $2 \
             ORDER BY s.started_at DESC LIMIT $3",
        )
        .bind(&auth.endpoint_id)
        .bind(status)
        .bind(limit)
        .fetch_all(&state.pool)
        .await
        {
            Ok(r) => r,
            Err(e) => return internal_err("list_ssh_sessions_filtered", e),
        }
    } else {
        match sqlx::query_as(
            "SELECT s.id, s.network_id, s.src_endpoint_id, s.dst_endpoint_id, \
                    s.src_hostname, s.dst_hostname, s.target_user, s.status, s.recorded, \
                    s.started_at, s.ended_at, s.duration_ms \
             FROM ssh_sessions s \
             JOIN network_memberships nm ON nm.network_id = s.network_id \
               AND nm.endpoint_id = $1 AND nm.status = 'active' \
             ORDER BY s.started_at DESC LIMIT $2",
        )
        .bind(&auth.endpoint_id)
        .bind(limit)
        .fetch_all(&state.pool)
        .await
        {
            Ok(r) => r,
            Err(e) => return internal_err("list_ssh_sessions", e),
        }
    };

    format_sessions_response(rows)
}

fn format_sessions_response(rows: Vec<SessionDbRow>) -> Response {
    let rows = rows
        .into_iter()
        .map(|row| -> anyhow::Result<SessionRow> {
            Ok(SessionRow {
                id: Uuid::parse_str(&row.id)?,
                network_id: Uuid::parse_str(&row.network_id)?,
                src_endpoint_id: row.src_endpoint_id,
                dst_endpoint_id: row.dst_endpoint_id,
                src_hostname: row.src_hostname,
                dst_hostname: row.dst_hostname,
                target_user: row.target_user,
                status: row.status,
                recorded: row.recorded,
                started_at: row.started_at.parse::<jiff::Timestamp>()?,
                ended_at: row
                    .ended_at
                    .as_deref()
                    .map(str::parse::<jiff::Timestamp>)
                    .transpose()?,
                duration_ms: row.duration_ms,
            })
        })
        .collect::<Result<Vec<_>, _>>();
    match rows {
        Ok(rows) => (StatusCode::OK, Json(json!({ "sessions": rows }))).into_response(),
        Err(e) => internal_err("list_ssh_sessions_parse", e),
    }
}

#[derive(Debug, sqlx::FromRow)]
struct RecordingDbRow {
    id: String,
    session_id: String,
    network_id: String,
    recorder_endpoint_id: String,
    content_sha256: String,
    byte_size: i32,
    duration_ms: Option<i32>,
    created_at: String,
    src_hostname: Option<String>,
    dst_hostname: Option<String>,
    target_user: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct RecordingRow {
    id: Uuid,
    session_id: Uuid,
    network_id: Uuid,
    recorder_endpoint_id: String,
    content_sha256: String,
    byte_size: i32,
    duration_ms: Option<i32>,
    created_at: jiff::Timestamp,
    src_hostname: Option<String>,
    dst_hostname: Option<String>,
    target_user: String,
}

#[derive(Debug, sqlx::FromRow)]
struct RecordingScopedDbRow {
    id: String,
    session_id: String,
    organization_id: String,
    org_slug: Option<String>,
    network_id: String,
    network_name: Option<String>,
    recorder_endpoint_id: String,
    content_sha256: String,
    byte_size: i32,
    duration_ms: Option<i32>,
    created_at: String,
    src_hostname: Option<String>,
    dst_hostname: Option<String>,
    target_user: String,
}

pub async fn list_ssh_recordings_handler(
    State(state): State<SharedState>,
    Query(query): Query<ListSessionsQuery>,
    req: Request<Body>,
) -> Response {
    let limit = query.limit.clamp(1, 200);
    if !req.headers().contains_key(HDR_ENDPOINT_ID) {
        let peer_ip = req
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0.ip().to_canonical());
        let user = match authenticate_user(&state, req.headers(), peer_ip, false).await {
            Ok(Some(id)) => id,
            Ok(None) => return err(StatusCode::UNAUTHORIZED, "authentication required"),
            Err((c, m)) => return err(c, &m),
        };
        if !user.has_any_read_access() {
            return err(StatusCode::FORBIDDEN, "insufficient WarpAccess permissions");
        }
        let rows: Vec<RecordingScopedDbRow> = if user.admin {
            match sqlx::query_as(
                "SELECT r.id, r.session_id, r.organization_id, o.slug AS org_slug, \
                        r.network_id, n.name AS network_name, r.recorder_endpoint_id, \
                        r.content_sha256, r.byte_size, r.duration_ms, r.created_at, \
                        s.src_hostname, s.dst_hostname, s.target_user \
                 FROM ssh_recordings r \
                 JOIN ssh_sessions s ON s.id = r.session_id \
                 LEFT JOIN organization o ON o.id = r.organization_id \
                 LEFT JOIN networks n ON n.id = r.network_id \
                 ORDER BY r.created_at DESC LIMIT $1",
            )
            .bind(limit)
            .fetch_all(&state.pool)
            .await
            {
                Ok(r) => r,
                Err(e) => return internal_err("list_ssh_recordings_user", e),
            }
        } else {
            match sqlx::query_as(
                "SELECT r.id, r.session_id, r.organization_id, o.slug AS org_slug, \
                        r.network_id, n.name AS network_name, r.recorder_endpoint_id, \
                        r.content_sha256, r.byte_size, r.duration_ms, r.created_at, \
                        s.src_hostname, s.dst_hostname, s.target_user \
                 FROM ssh_recordings r \
                 JOIN ssh_sessions s ON s.id = r.session_id \
                 LEFT JOIN organization o ON o.id = r.organization_id \
                 LEFT JOIN networks n ON n.id = r.network_id \
                 ORDER BY r.created_at DESC",
            )
            .fetch_all(&state.pool)
            .await
            {
                Ok(r) => r,
                Err(e) => return internal_err("list_ssh_recordings_user", e),
            }
        };
        let filtered: Vec<RecordingDbRow> = rows
            .into_iter()
            .filter(|r| {
                let mut orgs = vec![r.organization_id.as_str()];
                if let Some(ref s) = r.org_slug {
                    orgs.push(s.as_str());
                }
                let mut nets = vec![r.network_id.as_str()];
                if let Some(ref n) = r.network_name {
                    nets.push(n.as_str());
                }
                user.allows_warp_access(&orgs, &nets, false, false)
            })
            .take(limit as usize)
            .map(|r| RecordingDbRow {
                id: r.id,
                session_id: r.session_id,
                network_id: r.network_id,
                recorder_endpoint_id: r.recorder_endpoint_id,
                content_sha256: r.content_sha256,
                byte_size: r.byte_size,
                duration_ms: r.duration_ms,
                created_at: r.created_at,
                src_hostname: r.src_hostname,
                dst_hostname: r.dst_hostname,
                target_user: r.target_user,
            })
            .collect();
        return format_recordings_response(filtered);
    }

    let path = req.uri().path().to_string();
    let method = req.method().as_str().to_string();
    let auth = match authenticate(&state, req, &method, &path).await {
        Ok(a) => a,
        Err(AuthError(c, m)) => return err(c, m),
    };
    let rows: Vec<RecordingDbRow> = match sqlx::query_as(
        "SELECT r.id, r.session_id, r.network_id, r.recorder_endpoint_id, \
                r.content_sha256, r.byte_size, r.duration_ms, r.created_at, \
                s.src_hostname, s.dst_hostname, s.target_user \
         FROM ssh_recordings r \
         JOIN ssh_sessions s ON s.id = r.session_id \
         JOIN network_memberships nm ON nm.network_id = r.network_id \
           AND nm.endpoint_id = $1 AND nm.status = 'active' \
         ORDER BY r.created_at DESC LIMIT $2",
    )
    .bind(&auth.endpoint_id)
    .bind(limit)
    .fetch_all(&state.pool)
    .await
    {
        Ok(r) => r,
        Err(e) => return internal_err("list_ssh_recordings", e),
    };

    format_recordings_response(rows)
}

fn format_recordings_response(rows: Vec<RecordingDbRow>) -> Response {
    let rows = rows
        .into_iter()
        .map(|row| -> anyhow::Result<RecordingRow> {
            Ok(RecordingRow {
                id: Uuid::parse_str(&row.id)?,
                session_id: Uuid::parse_str(&row.session_id)?,
                network_id: Uuid::parse_str(&row.network_id)?,
                recorder_endpoint_id: row.recorder_endpoint_id,
                content_sha256: row.content_sha256,
                byte_size: row.byte_size,
                duration_ms: row.duration_ms,
                created_at: row.created_at.parse::<jiff::Timestamp>()?,
                src_hostname: row.src_hostname,
                dst_hostname: row.dst_hostname,
                target_user: row.target_user,
            })
        })
        .collect::<Result<Vec<_>, _>>();
    match rows {
        Ok(rows) => (StatusCode::OK, Json(json!({ "recordings": rows }))).into_response(),
        Err(e) => internal_err("list_ssh_recordings_parse", e),
    }
}

#[derive(Debug, sqlx::FromRow)]
struct CastRow {
    cast_text: String,
    s3_key: Option<String>,
    content_sha256: String,
    session_id: String,
    organization_id: String,
    org_slug: Option<String>,
    network_id: String,
    network_name: Option<String>,
}

pub async fn get_ssh_recording_cast_handler(
    State(state): State<SharedState>,
    Path(session_id): Path<String>,
    req: Request<Body>,
) -> Response {
    let sid: Uuid = match session_id.parse() {
        Ok(id) => id,
        Err(_) => return err(StatusCode::BAD_REQUEST, "invalid session id"),
    };

    let row: Option<CastRow> = if !req.headers().contains_key(HDR_ENDPOINT_ID) {
        let peer_ip = req
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0.ip().to_canonical());
        let user = match authenticate_user(&state, req.headers(), peer_ip, false).await {
            Ok(Some(id)) => id,
            Ok(None) => return err(StatusCode::UNAUTHORIZED, "authentication required"),
            Err((c, m)) => return err(c, &m),
        };
        let fetched: Option<CastRow> = match sqlx::query_as(
            "SELECT r.cast_text, r.s3_key, r.content_sha256, r.session_id, \
                    r.organization_id, o.slug AS org_slug, r.network_id, n.name AS network_name \
             FROM ssh_recordings r \
             LEFT JOIN organization o ON o.id = r.organization_id \
             LEFT JOIN networks n ON n.id = r.network_id \
             WHERE r.session_id = $1 \
             ORDER BY r.created_at DESC LIMIT 1",
        )
        .bind(sid.to_string())
        .fetch_optional(&state.pool)
        .await
        {
            Ok(r) => r,
            Err(e) => return internal_err("get_ssh_recording_cast_user", e),
        };
        let Some(r) = fetched else {
            return err(StatusCode::NOT_FOUND, "recording not found");
        };
        let mut orgs = vec![r.organization_id.as_str()];
        if let Some(ref s) = r.org_slug {
            orgs.push(s.as_str());
        }
        let mut nets = vec![r.network_id.as_str()];
        if let Some(ref n) = r.network_name {
            nets.push(n.as_str());
        }
        if let Err((c, m)) = require_warp_access(&user, &orgs, &nets, false, false) {
            return err(c, &m);
        }
        Some(r)
    } else {
        let path = req.uri().path().to_string();
        let method = req.method().as_str().to_string();
        let auth = match authenticate(&state, req, &method, &path).await {
            Ok(a) => a,
            Err(AuthError(c, m)) => return err(c, m),
        };
        match sqlx::query_as(
            "SELECT r.cast_text, r.s3_key, r.content_sha256, r.session_id, \
                    r.organization_id, o.slug AS org_slug, r.network_id, n.name AS network_name \
             FROM ssh_recordings r \
             LEFT JOIN organization o ON o.id = r.organization_id \
             LEFT JOIN networks n ON n.id = r.network_id \
             JOIN network_memberships nm ON nm.network_id = r.network_id \
               AND nm.endpoint_id = $1 AND nm.status = 'active' \
             WHERE r.session_id = $2 \
             ORDER BY r.created_at DESC LIMIT 1",
        )
        .bind(&auth.endpoint_id)
        .bind(sid.to_string())
        .fetch_optional(&state.pool)
        .await
        {
            Ok(r) => r,
            Err(e) => return internal_err("get_ssh_recording_cast", e),
        }
    };

    let Some(row) = row else {
        return err(StatusCode::NOT_FOUND, "recording not found");
    };

    let cast_text = if let Some(ref key) = row.s3_key
        && !key.is_empty()
    {
        let Some(ref s3) = state.s3 else {
            return err(
                StatusCode::SERVICE_UNAVAILABLE,
                "S3 storage backend not configured for offloaded recording",
            );
        };
        let bytes = match s3.get_object(key).await {
            Ok(b) => b,
            Err(e) => return internal_err("get_ssh_recording_s3_get", e),
        };
        let actual_sha256 = hex::encode(Sha256::digest(&bytes));
        if !actual_sha256.eq_ignore_ascii_case(&row.content_sha256) {
            return err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "offloaded recording integrity check failed",
            );
        }
        match String::from_utf8(bytes) {
            Ok(s) => s,
            Err(e) => return internal_err("get_ssh_recording_s3_utf8", e),
        }
    } else {
        row.cast_text
    };

    (
        StatusCode::OK,
        Json(json!({
            "sessionId": row.session_id,
            "contentSha256": row.content_sha256,
            "castText": cast_text,
        })),
    )
        .into_response()
}
