use std::collections::HashMap;
use std::net::SocketAddr;

use axum::Json;
use axum::body::{Body, to_bytes};
use axum::extract::{ConnectInfo, State};
use axum::http::{Request, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::Value;

use crate::server::common::HDR_ENDPOINT_ID;
use crate::server::control::auth::{AuthError, AuthedRequest, authenticate};
use crate::server::control::device_labels::{labels_to_json, merge_labels, normalize_labels};
use crate::server::control::pg_notify;
use crate::server::control::state::SharedState;
use crate::server::control::user_auth::{
    authenticate_user, require_warp_access, resolve_device_scope,
};

fn target_endpoint_id(req: &Request<Body>) -> Option<String> {
    if let Some(q) = req.uri().query() {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=')
                && k == "endpoint_id"
                && !v.trim().is_empty()
            {
                return Some(v.trim().to_string());
            }
        }
    }
    req.headers()
        .get("x-target-endpoint-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

pub(crate) async fn authenticate_device_or_user(
    state: &SharedState,
    req: Request<Body>,
    method: &str,
    path: &str,
    write: bool,
) -> Result<AuthedRequest, (StatusCode, String)> {
    if req.headers().contains_key(HDR_ENDPOINT_ID) {
        return authenticate(state, req, method, path)
            .await
            .map_err(|AuthError(c, m)| (c, m.to_string()));
    }
    let peer_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip().to_canonical());
    let Some(user) = authenticate_user(state, req.headers(), peer_ip, false).await? else {
        return Err((StatusCode::UNAUTHORIZED, "missing X-Endpoint-Id".into()));
    };
    let Some(endpoint_id) = target_endpoint_id(&req) else {
        return Err((
            StatusCode::BAD_REQUEST,
            "endpoint_id query param or X-Target-Endpoint-Id header required".into(),
        ));
    };
    let Some(scope) = resolve_device_scope(&state.pool, &endpoint_id).await? else {
        return Err((StatusCode::NOT_FOUND, "device not found".into()));
    };
    let orgs = scope.org_candidates();
    let nets = scope.network_candidates();
    require_warp_access(&user, &orgs, &nets, write, false)?;
    let body = to_bytes(req.into_body(), 64 * 1024)
        .await
        .map_err(|_| (StatusCode::PAYLOAD_TOO_LARGE, "body too large".into()))?;
    Ok(AuthedRequest {
        endpoint_id: scope.endpoint_id,
        body,
        organization_id: scope.organization_id,
    })
}

fn internal_err(ctx: &str, e: impl std::fmt::Display) -> (StatusCode, String) {
    tracing::error!(error = %e, context = ctx, "internal error in device handler");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal server error".into(),
    )
}

#[derive(Debug, Deserialize)]
pub struct PatchDeviceLabelsBody {
    #[serde(flatten)]
    pub labels: HashMap<String, Option<String>>,
}

#[derive(Debug, Deserialize)]
pub struct PatchDeviceExpiryBody {
    pub expires_in: Option<String>,
}

pub async fn get_device_labels_handler(
    State(state): State<SharedState>,
    req: Request<Body>,
) -> Response {
    let path = req.uri().path().to_string();
    let method = req.method().as_str().to_string();
    let auth = match authenticate_device_or_user(&state, req, &method, &path, false).await {
        Ok(a) => a,
        Err((c, m)) => return (c, m).into_response(),
    };

    let row: Option<(String,)> =
        sqlx::query_as("SELECT labels FROM devices WHERE endpoint_id = $1")
            .bind(&auth.endpoint_id)
            .fetch_optional(&state.pool)
            .await
            .unwrap_or(None);

    let Some((labels_str,)) = row else {
        return (StatusCode::NOT_FOUND, "device not found").into_response();
    };
    let labels: Value = serde_json::from_str(&labels_str).unwrap_or_default();

    (StatusCode::OK, Json(normalize_labels(&labels))).into_response()
}

pub async fn patch_device_labels_handler(
    State(state): State<SharedState>,
    req: Request<Body>,
) -> Response {
    let path = req.uri().path().to_string();
    let method = req.method().as_str().to_string();
    let auth = match authenticate_device_or_user(&state, req, &method, &path, true).await {
        Ok(a) => a,
        Err((c, m)) => return (c, m).into_response(),
    };

    let patch: PatchDeviceLabelsBody = match serde_json::from_slice(&auth.body) {
        Ok(v) => v,
        Err(_) => return (StatusCode::BAD_REQUEST, "invalid json").into_response(),
    };

    if patch.labels.is_empty() {
        return (StatusCode::BAD_REQUEST, "at least one label required").into_response();
    }

    match merge_device_labels(
        &state,
        &auth.endpoint_id,
        &auth.organization_id,
        &patch.labels,
    )
    .await
    {
        Ok(labels) => (StatusCode::OK, Json(labels)).into_response(),
        Err((code, msg)) => (code, msg).into_response(),
    }
}

pub async fn patch_device_expiry_handler(
    State(state): State<SharedState>,
    req: Request<Body>,
) -> Response {
    let path = req.uri().path().to_string();
    let method = req.method().as_str().to_string();
    let auth = match authenticate_device_or_user(&state, req, &method, &path, true).await {
        Ok(a) => a,
        Err((c, m)) => return (c, m).into_response(),
    };

    let patch: PatchDeviceExpiryBody = match serde_json::from_slice(&auth.body) {
        Ok(v) => v,
        Err(_) => return (StatusCode::BAD_REQUEST, "invalid json").into_response(),
    };

    let ttl_seconds = match resolve_expires_in_input(patch.expires_in.as_deref()) {
        Ok(v) => v,
        Err(msg) => return (StatusCode::BAD_REQUEST, msg).into_response(),
    };

    let result = sqlx::query(
        "UPDATE devices \
         SET inactivity_ttl = $1, \
             expired_at = NULL \
         WHERE endpoint_id = $2 AND organization_id = $3",
    )
    .bind(ttl_seconds)
    .bind(&auth.endpoint_id)
    .bind(&auth.organization_id)
    .execute(&state.pool)
    .await;

    match result {
        Ok(r) if r.rows_affected() == 0 => {
            (StatusCode::NOT_FOUND, "device not found").into_response()
        }
        Ok(_) => {
            let _ = sqlx::query(
                "UPDATE organization SET snapshot_version = snapshot_version + 1 WHERE id = $1",
            )
            .bind(&auth.organization_id)
            .execute(&state.pool)
            .await;
            let _ = pg_notify::emit_org_changed(&state.pool, &auth.organization_id).await;
            (StatusCode::OK, Json(serde_json::json!({ "ok": true }))).into_response()
        }
        Err(e) => {
            tracing::error!(?e, "patch_device_expiry db update failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

pub async fn merge_device_labels(
    state: &SharedState,
    endpoint_id: &str,
    organization_id: &str,
    patch: &HashMap<String, Option<String>>,
) -> Result<HashMap<String, String>, (StatusCode, String)> {
    let row: Option<(String,)> = sqlx::query_as(
        "SELECT labels FROM devices WHERE endpoint_id = $1 AND organization_id = $2",
    )
    .bind(endpoint_id)
    .bind(organization_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| internal_err("merge_device_labels_select", e))?;

    let Some((existing_str,)) = row else {
        return Err((StatusCode::NOT_FOUND, "device not found".into()));
    };
    let existing: Value = serde_json::from_str(&existing_str).unwrap_or_default();

    let merged = merge_labels(&normalize_labels(&existing), patch);
    let labels_json = labels_to_json(&merged).to_string();

    sqlx::query("UPDATE devices SET labels = $1 WHERE endpoint_id = $2")
        .bind(&labels_json)
        .bind(endpoint_id)
        .execute(&state.pool)
        .await
        .map_err(|e| internal_err("merge_device_labels_update", e))?;

    sqlx::query("UPDATE organization SET snapshot_version = snapshot_version + 1 WHERE id = $1")
        .bind(organization_id)
        .execute(&state.pool)
        .await
        .map_err(|e| internal_err("merge_device_labels_bump", e))?;

    pg_notify::emit_org_changed(&state.pool, organization_id)
        .await
        .map_err(|e| internal_err("merge_device_labels_notify", e))?;

    crate::server::control::audit::log(
        &state.audit,
        Some(organization_id),
        Some(endpoint_id),
        "device.labels_updated",
        Some(endpoint_id),
        serde_json::json!({ "labels": merged }),
        None,
    );

    Ok(merged)
}

#[derive(Debug, Deserialize)]
pub struct PatchDeviceTagsBody {
    #[serde(default)]
    pub add: Vec<String>,
    #[serde(default)]
    pub remove: Vec<String>,
}

pub async fn get_device_tags_handler(
    State(state): State<SharedState>,
    req: Request<Body>,
) -> Response {
    let path = req.uri().path().to_string();
    let method = req.method().as_str().to_string();
    let auth = match authenticate_device_or_user(&state, req, &method, &path, false).await {
        Ok(a) => a,
        Err((c, m)) => return (c, m).into_response(),
    };

    match list_device_tags(&state.pool, &auth.endpoint_id).await {
        Ok(tags) => (StatusCode::OK, Json(serde_json::json!({ "tags": tags }))).into_response(),
        Err((code, msg)) => (code, msg).into_response(),
    }
}

pub async fn patch_device_tags_handler(
    State(state): State<SharedState>,
    req: Request<Body>,
) -> Response {
    let path = req.uri().path().to_string();
    let method = req.method().as_str().to_string();
    let auth = match authenticate_device_or_user(&state, req, &method, &path, true).await {
        Ok(a) => a,
        Err((c, m)) => return (c, m).into_response(),
    };

    let patch: PatchDeviceTagsBody = match serde_json::from_slice(&auth.body) {
        Ok(v) => v,
        Err(_) => return (StatusCode::BAD_REQUEST, "invalid json").into_response(),
    };

    let add: Vec<String> = patch
        .add
        .iter()
        .map(|t| normalize_tag_name(t))
        .filter(|t| !t.is_empty())
        .collect();
    let remove: Vec<String> = patch
        .remove
        .iter()
        .map(|t| normalize_tag_name(t))
        .filter(|t| !t.is_empty())
        .collect();

    if add.is_empty() && remove.is_empty() {
        return (StatusCode::BAD_REQUEST, "add or remove at least one tag").into_response();
    }

    let touched: Vec<String> = add.iter().chain(remove.iter()).cloned().collect();
    match assert_device_can_assign_tags(
        &state.pool,
        &auth.organization_id,
        &auth.endpoint_id,
        &touched,
    )
    .await
    {
        Ok(()) => {}
        Err((code, msg)) => return (code, msg).into_response(),
    }

    match apply_device_tag_changes(
        &state.pool,
        &state.audit,
        &auth.endpoint_id,
        &auth.organization_id,
        &add,
        &remove,
    )
    .await
    {
        Ok(tags) => (StatusCode::OK, Json(serde_json::json!({ "tags": tags }))).into_response(),
        Err((code, msg)) => (code, msg).into_response(),
    }
}

fn normalize_tag_name(raw: &str) -> String {
    raw.trim().trim_start_matches("tag:").to_lowercase()
}

async fn list_device_tags(
    pool: &sqlx::SqlitePool,
    endpoint_id: &str,
) -> Result<Vec<String>, (StatusCode, String)> {
    let rows: Vec<(String,)> =
        sqlx::query_as("SELECT tag FROM device_tags WHERE endpoint_id = $1 ORDER BY tag")
            .bind(endpoint_id)
            .fetch_all(pool)
            .await
            .map_err(|e| internal_err("list_device_tags", e))?;
    Ok(rows.into_iter().map(|(t,)| t).collect())
}

async fn assert_device_can_assign_tags(
    pool: &sqlx::SqlitePool,
    organization_id: &str,
    endpoint_id: &str,
    tags: &[String],
) -> Result<(), (StatusCode, String)> {
    let held: Vec<(String,)> = sqlx::query_as("SELECT tag FROM device_tags WHERE endpoint_id = $1")
        .bind(endpoint_id)
        .fetch_all(pool)
        .await
        .map_err(|e| internal_err("assert_device_tags_held", e))?;
    let held: std::collections::HashSet<String> = held.into_iter().map(|(t,)| t).collect();

    for tag in tags {
        let owners: Option<(String,)> = sqlx::query_as(
            "SELECT owners FROM tag_definitions WHERE organization_id = $1 AND name = $2",
        )
        .bind(organization_id)
        .bind(tag)
        .fetch_optional(pool)
        .await
        .map_err(|e| internal_err("assert_device_tags_def", e))?;

        let Some((owners_str,)) = owners else {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("unknown tag definition: {tag}"),
            ));
        };
        let owners: Vec<String> = serde_json::from_str(&owners_str).unwrap_or_default();
        let allowed = owners.iter().any(|owner| {
            if let Some(parent) = owner.strip_prefix("tag:") {
                held.contains(&normalize_tag_name(parent))
            } else {
                false
            }
        });
        if !allowed {
            return Err((
                StatusCode::FORBIDDEN,
                format!("not authorized to assign tag: {tag}"),
            ));
        }
    }
    Ok(())
}

async fn apply_device_tag_changes(
    pool: &sqlx::SqlitePool,
    audit: &crate::server::audit::AuditEmitter,
    endpoint_id: &str,
    organization_id: &str,
    add: &[String],
    remove: &[String],
) -> Result<Vec<String>, (StatusCode, String)> {
    for tag in remove {
        sqlx::query("DELETE FROM device_tags WHERE endpoint_id = $1 AND tag = $2")
            .bind(endpoint_id)
            .bind(tag)
            .execute(pool)
            .await
            .map_err(|e| internal_err("apply_device_tags_delete", e))?;
    }
    for tag in add {
        sqlx::query(
            "INSERT INTO device_tags (endpoint_id, tag) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(endpoint_id)
        .bind(tag)
        .execute(pool)
        .await
        .map_err(|e| internal_err("apply_device_tags_insert", e))?;
    }

    sqlx::query("UPDATE organization SET snapshot_version = snapshot_version + 1 WHERE id = $1")
        .bind(organization_id)
        .execute(pool)
        .await
        .map_err(|e| internal_err("apply_device_tags_bump", e))?;

    pg_notify::emit_org_changed(pool, organization_id)
        .await
        .map_err(|e| internal_err("apply_device_tags_notify", e))?;

    crate::server::control::audit::log(
        audit,
        Some(organization_id),
        Some(endpoint_id),
        "device.tags_updated",
        Some(endpoint_id),
        serde_json::json!({ "add": add, "remove": remove }),
        None,
    );

    list_device_tags(pool, endpoint_id).await
}

pub fn resolve_expires_in_input(raw: Option<&str>) -> Result<Option<i64>, &'static str> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if raw.eq_ignore_ascii_case("never") {
        return Ok(None);
    }
    let span = jiff::fmt::friendly::SpanParser::new()
        .parse_span(raw)
        .map_err(|_| "invalid expires_in duration")?;
    if !span.is_positive() || span.get_years() != 0 || span.get_months() != 0 {
        return Err("expires_in must be a positive fixed duration without months or years");
    }
    let duration = span
        .to_duration(jiff::SpanRelativeTo::days_are_24_hours())
        .map_err(|_| "invalid expires_in duration")?;
    if duration.subsec_nanos() != 0 {
        return Err("expires_in must use whole seconds");
    }
    Ok(Some(duration.as_secs()))
}

pub async fn resolve_enroll_expires_in(
    pool: &sqlx::SqlitePool,
    organization_id: &str,
    requested: Option<&str>,
) -> Result<Option<i64>, (StatusCode, String)> {
    if let Some(raw) = requested {
        return resolve_expires_in_input(Some(raw))
            .map_err(|msg| (StatusCode::BAD_REQUEST, msg.into()));
    }

    let settings_row: Option<(String,)> =
        sqlx::query_as("SELECT settings FROM organization WHERE id = $1")
            .bind(organization_id)
            .fetch_optional(pool)
            .await
            .map_err(|e| internal_err("resolve_enroll_expires_in", e))?;

    let Some((settings_str,)) = settings_row else {
        return Ok(None);
    };
    let settings: Value = serde_json::from_str(&settings_str).unwrap_or_default();
    let ac = settings.pointer("/machines/autoCleanup");
    let enabled = ac
        .and_then(|v| v.get("enabled"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if !enabled {
        return Ok(None);
    }
    let Some(raw) = ac
        .and_then(|v| v.get("inactivityAfter"))
        .and_then(|v| v.as_str())
    else {
        return Ok(None);
    };
    resolve_expires_in_input(Some(raw)).map_err(|msg| (StatusCode::BAD_REQUEST, msg.into()))
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::resolve_expires_in_input;

    #[rstest]
    #[case::weeks_and_days("2 weeks 3 days", Some(1_468_800))]
    #[case::never("never", None)]
    fn device_ttl_accepts_valid_inputs(#[case] input: &str, #[case] expected: Option<i64>) {
        assert_eq!(resolve_expires_in_input(Some(input)), Ok(expected));
    }

    #[rstest]
    fn device_ttl_rejects_invalid_inputs(
        #[values(
            /// calendar unit
            "1 month",
            /// fractional value
            "1.5 seconds",
            /// zero duration
            "0 seconds",
            /// negative duration
            "-2 hours"
        )]
        input: &str,
    ) {
        assert!(resolve_expires_in_input(Some(input)).is_err(), "{input}");
    }
}
