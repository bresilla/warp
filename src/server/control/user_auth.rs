use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use anyhow::Result;
use axum::Json;
use axum::extract::{ConnectInfo, FromRequestParts, Path, Query, State};
use axum::http::header::{CACHE_CONTROL, HeaderValue, LOCATION, REFERRER_POLICY};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD as B64_STD, STANDARD_NO_PAD as B64_STD_NO_PAD};
use dashmap::DashMap;
use jiff::Timestamp;
use oath::config::LoadedProxyAuth;
use oath::flows::{
    AuthFlows, FLOW_TTL, MAX_SSH_KEY_RAW_LEN, MAX_SSH_SIG_RAW_LEN, parse_and_validate_ssh_pubkey,
    ssh_login_namespace, validate_login_state, validate_loopback_callback, verify_ssh_signature,
};
use oath::proxy::{ProxyAuthError, extract_proxy_identity, parse_bearer_header};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub use oath::token::{TokenExchangeResponse as MintedTokenResponse, WhoamiResponse};

use crate::server::control::config::{AuthFileConfig, validate_proxy_config};
use crate::server::control::jwt::{
    Claims, HS256_MIN_KEY_LEN, HS512_MIN_KEY_LEN, ReadWriteAdmin, ServworksClaims, TokenVerifier,
    WarpAccess, load_hmac_key_file, load_mldsa65_pubkey_file, load_mldsa65_secret_file, unix_now,
    verify_token,
};
use crate::server::control::state::{AppState, SharedState};

pub const SERVICE_NAME: &str = "warp";
pub const SSH_LOGIN_NAMESPACE: &str = "servworks-login:warp";
pub const DEFAULT_MINTED_TOKEN_TTL_SECS: u64 = 30 * 86_400;
const MAX_SSH_CHALLENGES_PER_IP: usize = 16;
const MAX_SSH_KEYS_PER_SUBJECT: i64 = 50;
const MAX_PERMISSION_ENTRIES: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthMethod {
    Jwt,
    Proxy,
}

#[derive(Debug, Clone)]
pub struct UserIdentity {
    pub sub: String,
    pub admin: bool,
    pub auth_method: AuthMethod,
    pub permissions: WarpAccess,
    pub token_exp: Option<u64>,
}

impl UserIdentity {
    pub fn org_perms(&self, org: &str) -> ReadWriteAdmin {
        self.permissions.org_perms(self.admin, org)
    }

    pub fn network_perms(&self, network: &str) -> ReadWriteAdmin {
        self.permissions.network_perms(self.admin, network)
    }
}

#[derive(Clone)]
struct CliWebScope {
    admin: bool,
    permissions: WarpAccess,
    max_exp: Option<u64>,
}

pub struct UserAuthState {
    pub verifier: TokenVerifier,
    pub require_registered_jti: bool,
    pub proxy: Option<LoadedProxyAuth>,
    flows: AuthFlows<CliWebScope>,
    ssh_challenge_ips: DashMap<String, (IpAddr, Instant)>,
}

impl Default for UserAuthState {
    fn default() -> Self {
        Self {
            verifier: TokenVerifier::from_materials(
                None,
                None,
                None,
                None,
                None,
                Some(SERVICE_NAME.to_string()),
            )
            .expect("empty token verifier"),
            require_registered_jti: false,
            proxy: None,
            flows: AuthFlows::new(),
            ssh_challenge_ips: DashMap::new(),
        }
    }
}

impl UserAuthState {
    pub fn from_config(cfg: &AuthFileConfig) -> Result<Self> {
        let mut hs512 = None;
        let mut mldsa65_sk = None;
        let mut mldsa65_pk = None;
        let mut hs256 = None;
        let mut issuer = None;
        let mut audience = Some(SERVICE_NAME.to_string());
        let mut require_registered_jti = false;

        if let Some(tok) = &cfg.token {
            tok.validate()?;
            if let Some(path) = &tok.hs512_secret_file {
                hs512 = Some(load_hmac_key_file(path, HS512_MIN_KEY_LEN)?);
            }
            if let Some(path) = &tok.mldsa65_secret_file {
                mldsa65_sk = Some(load_mldsa65_secret_file(path)?);
            }
            if let Some(path) = &tok.mldsa65_pubkey_file {
                mldsa65_pk = Some(load_mldsa65_pubkey_file(path)?);
            }
            if let Some(path) = &tok.hs256_secret_file {
                hs256 = Some(load_hmac_key_file(path, HS256_MIN_KEY_LEN)?);
            }
            issuer = tok.issuer.clone().filter(|s| !s.trim().is_empty());
            if let Some(aud) = &tok.audience {
                audience = Some(aud.trim().to_string());
            }
            require_registered_jti = tok.require_registered_jti;
        }

        let verifier =
            TokenVerifier::from_materials(hs512, mldsa65_sk, mldsa65_pk, hs256, issuer, audience)?;

        let proxy = match &cfg.proxy {
            Some(p) => {
                validate_proxy_config(p)?;
                Some(p.load()?)
            }
            None => None,
        };

        Ok(Self {
            verifier,
            require_registered_jti,
            proxy,
            flows: AuthFlows::new(),
            ssh_challenge_ips: DashMap::new(),
        })
    }

    fn prune_expired_ssh_ips(&self) {
        let now = Instant::now();
        self.ssh_challenge_ips
            .retain(|_, (_, created_at)| now.duration_since(*created_at) <= FLOW_TTL);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerTransport {
    Tcp,
    Unix,
}

impl<S: Send + Sync> FromRequestParts<S> for PeerTransport {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let transport = parts
            .extensions
            .get::<PeerTransport>()
            .copied()
            .unwrap_or(PeerTransport::Tcp);
        Ok(transport)
    }
}

pub struct PeerIp(pub Option<IpAddr>);

impl<S: Send + Sync> FromRequestParts<S> for PeerIp {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let ip = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0.ip().to_canonical());
        Ok(Self(ip))
    }
}

pub async fn authenticate_user(
    state: &AppState,
    headers: &HeaderMap,
    peer_ip: Option<IpAddr>,
    is_unix_socket: bool,
) -> Result<Option<UserIdentity>, (StatusCode, String)> {
    if let Some(bearer_res) = parse_bearer_header(headers) {
        let token = bearer_res.map_err(|_| {
            (
                StatusCode::UNAUTHORIZED,
                "invalid Authorization header".to_string(),
            )
        })?;
        let claims = verify_token(&state.user_auth.verifier, token)
            .map_err(|e| (StatusCode::UNAUTHORIZED, format!("invalid token: {e}")))?;

        check_jti_revocation(state, &claims).await?;

        return Ok(Some(UserIdentity {
            sub: claims.sub,
            admin: claims.servworks.admin,
            auth_method: AuthMethod::Jwt,
            permissions: claims.servworks.warp.unwrap_or_default(),
            token_exp: Some(claims.exp),
        }));
    }

    if let Some(proxy) = &state.user_auth.proxy {
        match extract_proxy_identity(proxy, headers, peer_ip, is_unix_socket) {
            Ok(Some(id)) => {
                return Ok(Some(UserIdentity {
                    sub: id.sub,
                    admin: id.admin,
                    auth_method: AuthMethod::Proxy,
                    permissions: WarpAccess::default(),
                    token_exp: None,
                }));
            }
            Ok(None) => {}
            Err(ProxyAuthError::DuplicateHeader) => {
                return Err((
                    StatusCode::UNAUTHORIZED,
                    "duplicate proxy auth header".to_string(),
                ));
            }
            Err(ProxyAuthError::MalformedHeader) => {
                return Err((
                    StatusCode::UNAUTHORIZED,
                    "invalid proxy auth header".to_string(),
                ));
            }
        }
    }

    Ok(None)
}

pub async fn require_user(
    state: &AppState,
    headers: &HeaderMap,
    peer_ip: Option<IpAddr>,
) -> Result<UserIdentity, (StatusCode, String)> {
    require_user_with_transport(state, headers, peer_ip, PeerTransport::Tcp).await
}

async fn require_user_with_transport(
    state: &AppState,
    headers: &HeaderMap,
    peer_ip: Option<IpAddr>,
    transport: PeerTransport,
) -> Result<UserIdentity, (StatusCode, String)> {
    match authenticate_user(state, headers, peer_ip, transport == PeerTransport::Unix).await? {
        Some(id) => Ok(id),
        None => Err((
            StatusCode::UNAUTHORIZED,
            "authentication required".to_string(),
        )),
    }
}

async fn check_jti_revocation(
    state: &AppState,
    claims: &Claims,
) -> Result<(), (StatusCode, String)> {
    if claims.jti.is_empty() {
        if state.user_auth.require_registered_jti {
            return Err((
                StatusCode::UNAUTHORIZED,
                "token missing required jti".to_string(),
            ));
        }
        return Ok(());
    }
    let row: Option<(i64,)> = sqlx::query_as("SELECT revoked FROM auth_tokens WHERE jti = $1")
        .bind(&claims.jti)
        .fetch_optional(&state.pool)
        .await
        .map_err(|e| {
            tracing::error!(?e, "token revocation lookup failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal server error".to_string(),
            )
        })?;
    match row {
        Some((revoked,)) if revoked != 0 => {
            Err((StatusCode::UNAUTHORIZED, "token revoked".to_string()))
        }
        None if state.user_auth.require_registered_jti => Err((
            StatusCode::UNAUTHORIZED,
            "token jti is not registered".to_string(),
        )),
        _ => Ok(()),
    }
}

async fn mint_user_token(
    state: &AppState,
    token_name: &str,
    sub: &str,
    admin: bool,
    permissions: WarpAccess,
    ttl_secs: u64,
) -> Result<MintedTokenResponse, (StatusCode, String)> {
    let alg = state
        .user_auth
        .verifier
        .default_signing_alg()
        .map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "server has no PQ token signing key configured".to_string(),
            )
        })?;
    let warp_opt = if permissions.orgs.is_empty() && permissions.networks.is_empty() {
        None
    } else {
        Some(permissions)
    };
    let servworks = ServworksClaims {
        admin,
        warp: warp_opt,
        ..Default::default()
    };
    let (token, claims, chosen_alg) = state
        .user_auth
        .verifier
        .issue(
            sub.to_string(),
            Duration::from_secs(ttl_secs),
            Vec::new(),
            servworks,
            Some(alg),
        )
        .map_err(|e| {
            tracing::error!(?e, "failed to sign minted user token");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal server error".to_string(),
            )
        })?;

    sqlx::query(
        "INSERT INTO auth_tokens (jti, name, subject, expires_at, revoked, created_at) \
         VALUES ($1, $2, $3, $4, 0, $5)",
    )
    .bind(&claims.jti)
    .bind(token_name)
    .bind(&claims.sub)
    .bind(claims.exp as i64)
    .bind(claims.iat as i64)
    .execute(&state.pool)
    .await
    .map_err(|e| {
        tracing::error!(?e, "failed to record minted user token");
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal server error".to_string(),
        )
    })?;

    Ok(MintedTokenResponse {
        token,
        jti: claims.jti,
        sub: claims.sub,
        alg: chosen_alg.as_str().to_string(),
        expires_at: claims.exp,
    })
}

fn json_err(code: StatusCode, msg: impl Into<String>) -> Response {
    (code, Json(json!({ "error": msg.into() }))).into_response()
}

pub async fn whoami_handler(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
) -> Response {
    let id = match require_user_with_transport(&state, &headers, peer_ip, transport).await {
        Ok(id) => id,
        Err((code, msg)) => return json_err(code, msg),
    };
    let method = match id.auth_method {
        AuthMethod::Jwt => "jwt",
        AuthMethod::Proxy => "proxy",
    };
    (
        StatusCode::OK,
        Json(WhoamiResponse {
            sub: id.sub,
            admin: id.admin,
            auth_method: method.to_string(),
            service: SERVICE_NAME.to_string(),
        }),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
pub struct CliLoginQuery {
    pub callback: String,
    pub state: String,
}

pub async fn cli_login_handler(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Query(query): Query<CliLoginQuery>,
) -> Response {
    let is_cross_site = headers.get_all("sec-fetch-site").iter().any(|v| {
        v.to_str()
            .is_ok_and(|s| s.trim().eq_ignore_ascii_case("cross-site"))
    });
    if is_cross_site {
        return json_err(
            StatusCode::FORBIDDEN,
            "cross-site cli-login requests are forbidden",
        );
    }

    let id = match require_user_with_transport(&state, &headers, peer_ip, transport).await {
        Ok(id) => id,
        Err((code, msg)) => return json_err(code, msg),
    };
    let mut callback_url = match validate_loopback_callback(&query.callback) {
        Ok(u) => u,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, e.to_string()),
    };
    if callback_url.port() == Some(0)
        || callback_url.query().is_some()
        || callback_url.fragment().is_some()
    {
        return json_err(
            StatusCode::BAD_REQUEST,
            "callback must specify a non-zero port without query or fragment",
        );
    }
    if let Err(e) = validate_login_state(&query.state) {
        return json_err(StatusCode::BAD_REQUEST, e.to_string());
    }

    let scope = CliWebScope {
        admin: id.admin,
        permissions: id.permissions,
        max_exp: id.token_exp,
    };
    let code = match state
        .user_auth
        .flows
        .mint_web_code(id.sub, query.state.clone(), scope)
    {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::TOO_MANY_REQUESTS, e.to_string()),
    };

    callback_url
        .query_pairs_mut()
        .append_pair("code", &code)
        .append_pair("state", &query.state);

    let Ok(loc) = HeaderValue::from_str(callback_url.as_str()) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "invalid redirect URL");
    };
    (
        StatusCode::FOUND,
        [
            (LOCATION, loc),
            (CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (REFERRER_POLICY, HeaderValue::from_static("no-referrer")),
        ],
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
pub struct CliExchangeRequest {
    pub code: String,
    pub state: String,
}

pub async fn cli_exchange_handler(
    State(state): State<SharedState>,
    Json(req): Json<CliExchangeRequest>,
) -> Response {
    let entry = match state
        .user_auth
        .flows
        .consume_web_code(&req.code, &req.state)
    {
        Ok(e) => e,
        Err(_) => {
            return json_err(StatusCode::UNAUTHORIZED, "invalid or expired exchange code");
        }
    };

    let now = unix_now();
    let ttl_secs = match entry.scope.max_exp {
        Some(caller_exp) => {
            let remaining = caller_exp.saturating_sub(now);
            if remaining == 0 {
                return json_err(StatusCode::UNAUTHORIZED, "caller token expired");
            }
            DEFAULT_MINTED_TOKEN_TTL_SECS.min(remaining)
        }
        None => DEFAULT_MINTED_TOKEN_TTL_SECS,
    };

    match mint_user_token(
        &state,
        "cli-web-login",
        &entry.sub,
        entry.scope.admin,
        entry.scope.permissions,
        ttl_secs,
    )
    .await
    {
        Ok(resp) => (
            StatusCode::OK,
            [(CACHE_CONTROL, HeaderValue::from_static("no-store"))],
            Json(resp),
        )
            .into_response(),
        Err((code, msg)) => json_err(code, msg),
    }
}

#[derive(Debug, Deserialize)]
pub struct AddSshKeyRequest {
    pub name: String,
    pub public_key: String,
    #[serde(default)]
    pub permissions: Option<WarpAccess>,
    #[serde(default)]
    pub admin: Option<bool>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SshKeyCreatedResponse {
    pub id: String,
    pub name: String,
    pub fingerprint: String,
    pub subject: String,
}

#[derive(Debug, Serialize, Deserialize, sqlx::FromRow)]
pub struct SshKeySummary {
    pub id: String,
    pub subject: String,
    pub name: String,
    pub fingerprint: String,
    pub admin: bool,
    pub created_at: i64,
}

#[derive(sqlx::FromRow)]
struct SshKeyRow {
    id: String,
    subject: String,
    name: String,
    fingerprint: String,
    admin: i64,
    created_at: i64,
}

impl From<SshKeyRow> for SshKeySummary {
    fn from(r: SshKeyRow) -> Self {
        Self {
            id: r.id,
            subject: r.subject,
            name: r.name,
            fingerprint: r.fingerprint,
            admin: r.admin != 0,
            created_at: r.created_at,
        }
    }
}

fn cap_resource_map(
    requested: &BTreeMap<String, ReadWriteAdmin>,
    caller_map: &BTreeMap<String, ReadWriteAdmin>,
    eval_caller: impl Fn(&str) -> ReadWriteAdmin,
) -> BTreeMap<String, ReadWriteAdmin> {
    let mut capped = BTreeMap::new();
    for (pat, req_p) in requested {
        let allowed = if pat.contains('*') || pat.contains('?') {
            let mut m = ReadWriteAdmin::default();
            if let Some(exact) = caller_map.get(pat) {
                m.merge_or(exact);
            }
            if let Some(star) = caller_map.get("*") {
                m.merge_or(star);
            }
            m
        } else {
            eval_caller(pat)
        };
        let eff = ReadWriteAdmin {
            read: req_p.read && allowed.read,
            write: req_p.write && allowed.write,
            admin: req_p.admin && allowed.admin,
        };
        if eff.read || eff.write || eff.admin {
            capped.insert(pat.clone(), eff);
        }
    }
    capped
}

fn cap_permissions_to_caller(requested: Option<WarpAccess>, caller: &UserIdentity) -> WarpAccess {
    let Some(req) = requested else {
        return caller.permissions.clone();
    };
    if caller.admin {
        return req;
    }
    let orgs = cap_resource_map(&req.orgs, &caller.permissions.orgs, |o| caller.org_perms(o));
    let networks = cap_resource_map(&req.networks, &caller.permissions.networks, |n| {
        caller.network_perms(n)
    });
    WarpAccess { orgs, networks }
}

fn strip_openssh_comment(openssh: &str) -> Option<String> {
    let mut parts = openssh.split_whitespace();
    let alg = parts.next()?;
    let blob = parts.next()?;
    Some(format!("{alg} {blob}"))
}

fn openssh_sha256_fingerprint(raw: &str) -> Option<String> {
    let mut parts = raw.split_whitespace();
    let alg = parts.next()?;
    let blob_b64 = parts.next()?;
    if alg.is_empty() || alg.bytes().any(|b| !b.is_ascii_graphic()) {
        return None;
    }
    let blob = B64_STD
        .decode(blob_b64)
        .or_else(|_| B64_STD_NO_PAD.decode(blob_b64))
        .ok()?;
    if blob.is_empty() {
        return None;
    }
    Some(format!(
        "SHA256:{}",
        B64_STD_NO_PAD.encode(Sha256::digest(&blob))
    ))
}

pub async fn add_ssh_key_handler(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Json(req): Json<AddSshKeyRequest>,
) -> Response {
    let caller = match require_user_with_transport(&state, &headers, peer_ip, transport).await {
        Ok(id) => id,
        Err((code, msg)) => return json_err(code, msg),
    };
    let name = req.name.trim();
    if name.is_empty() || name.len() > 128 || name.chars().any(char::is_control) {
        return json_err(StatusCode::BAD_REQUEST, "name must be 1..=128 characters");
    }
    if let Some(perms) = &req.permissions {
        let total = perms.orgs.len() + perms.networks.len();
        if total > MAX_PERMISSION_ENTRIES {
            return json_err(
                StatusCode::BAD_REQUEST,
                format!("permissions exceed maximum of {MAX_PERMISSION_ENTRIES} entries"),
            );
        }
    }
    let validated = match parse_and_validate_ssh_pubkey(&req.public_key) {
        Ok(k) => k,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let Some(canonical_pk) = strip_openssh_comment(&validated.public_key) else {
        return json_err(StatusCode::BAD_REQUEST, "invalid OpenSSH public key");
    };
    let fingerprint = validated.fingerprint;

    let existing_count: i64 =
        match sqlx::query_scalar("SELECT COUNT(*) FROM user_ssh_keys WHERE subject = $1")
            .bind(&caller.sub)
            .fetch_one(&state.pool)
            .await
        {
            Ok(c) => c,
            Err(e) => {
                tracing::error!(?e, "failed to count user SSH keys");
                return json_err(StatusCode::INTERNAL_SERVER_ERROR, "internal server error");
            }
        };
    if existing_count >= MAX_SSH_KEYS_PER_SUBJECT {
        return json_err(
            StatusCode::BAD_REQUEST,
            format!("maximum of {MAX_SSH_KEYS_PER_SUBJECT} SSH keys per user reached"),
        );
    }

    let effective_admin = caller.admin && req.admin.unwrap_or(false);
    let effective_perms = cap_permissions_to_caller(req.permissions, &caller);
    let perms_json = match serde_json::to_string(&effective_perms) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(?e, "failed to serialize SSH key permissions");
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, "internal server error");
        }
    };

    let id = Uuid::now_v7().to_string();
    let now = Timestamp::now().as_second();
    let res = sqlx::query(
        "INSERT INTO user_ssh_keys \
         (id, subject, name, public_key, fingerprint, permissions_json, admin, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(&id)
    .bind(&caller.sub)
    .bind(name)
    .bind(&canonical_pk)
    .bind(&fingerprint)
    .bind(&perms_json)
    .bind(i64::from(effective_admin))
    .bind(now)
    .execute(&state.pool)
    .await;

    if let Err(e) = res {
        let msg = e.to_string();
        if msg.contains("UNIQUE") {
            return json_err(StatusCode::CONFLICT, "SSH key already registered");
        }
        tracing::error!(?e, "failed to insert user SSH key");
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "internal server error");
    }

    (
        StatusCode::CREATED,
        Json(SshKeyCreatedResponse {
            id,
            name: name.to_string(),
            fingerprint,
            subject: caller.sub,
        }),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
pub struct ListSshKeysQuery {
    #[serde(default)]
    pub subject: Option<String>,
}

pub async fn list_ssh_keys_handler(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Query(query): Query<ListSshKeysQuery>,
) -> Response {
    let caller = match require_user_with_transport(&state, &headers, peer_ip, transport).await {
        Ok(id) => id,
        Err((code, msg)) => return json_err(code, msg),
    };
    let filter_sub = match query.subject {
        Some(sub) => {
            if !caller.admin && sub != caller.sub {
                return json_err(StatusCode::FORBIDDEN, "cannot list another user's SSH keys");
            }
            Some(sub)
        }
        None if caller.admin => None,
        None => Some(caller.sub.clone()),
    };

    let rows: Result<Vec<SshKeyRow>, _> = match filter_sub {
        Some(sub) => {
            sqlx::query_as(
                "SELECT id, subject, name, fingerprint, admin, created_at \
                 FROM user_ssh_keys WHERE subject = $1 ORDER BY created_at DESC",
            )
            .bind(sub)
            .fetch_all(&state.pool)
            .await
        }
        None => {
            sqlx::query_as(
                "SELECT id, subject, name, fingerprint, admin, created_at \
                 FROM user_ssh_keys ORDER BY created_at DESC",
            )
            .fetch_all(&state.pool)
            .await
        }
    };

    match rows {
        Ok(list) => {
            let summaries: Vec<SshKeySummary> = list.into_iter().map(Into::into).collect();
            (StatusCode::OK, Json(summaries)).into_response()
        }
        Err(e) => {
            tracing::error!(?e, "failed to list user SSH keys");
            json_err(StatusCode::INTERNAL_SERVER_ERROR, "internal server error")
        }
    }
}

pub async fn delete_ssh_key_handler(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    transport: PeerTransport,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let caller = match require_user_with_transport(&state, &headers, peer_ip, transport).await {
        Ok(id) => id,
        Err((code, msg)) => return json_err(code, msg),
    };
    let existing: Option<(String,)> =
        match sqlx::query_as("SELECT subject FROM user_ssh_keys WHERE id = $1")
            .bind(&id)
            .fetch_optional(&state.pool)
            .await
        {
            Ok(r) => r,
            Err(e) => {
                tracing::error!(?e, "failed to fetch user SSH key for delete");
                return json_err(StatusCode::INTERNAL_SERVER_ERROR, "internal server error");
            }
        };
    let Some((owner,)) = existing else {
        return json_err(StatusCode::NOT_FOUND, "SSH key not found");
    };
    if owner != caller.sub && !caller.admin {
        return json_err(
            StatusCode::FORBIDDEN,
            "cannot delete another user's SSH key",
        );
    }
    if let Err(e) = sqlx::query("DELETE FROM user_ssh_keys WHERE id = $1")
        .bind(&id)
        .execute(&state.pool)
        .await
    {
        tracing::error!(?e, "failed to delete user SSH key");
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "internal server error");
    }
    (StatusCode::OK, Json(json!({ "deleted": id }))).into_response()
}

#[derive(Debug, Default, Deserialize)]
pub struct SshChallengeRequest {
    #[serde(default)]
    pub username: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshChallengeResponse {
    pub challenge_id: String,
    pub challenge: String,
    pub namespace: String,
    pub expires_in: i64,
}

pub async fn ssh_challenge_handler(
    State(state): State<SharedState>,
    PeerIp(peer_ip): PeerIp,
    body: Option<Json<SshChallengeRequest>>,
) -> Response {
    let req = body.map(|Json(v)| v).unwrap_or_default();
    let username = match req.username {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else if trimmed.len() > 256 || trimmed.chars().any(char::is_control) {
                return json_err(StatusCode::BAD_REQUEST, "invalid username");
            } else {
                Some(trimmed.to_string())
            }
        }
        None => None,
    };

    state.user_auth.prune_expired_ssh_ips();
    if let Some(ip) = peer_ip {
        let count_for_ip = state
            .user_auth
            .ssh_challenge_ips
            .iter()
            .filter(|entry| entry.value().0 == ip)
            .count();
        if count_for_ip >= MAX_SSH_CHALLENGES_PER_IP {
            return json_err(
                StatusCode::TOO_MANY_REQUESTS,
                "too many pending SSH challenges for this IP",
            );
        }
    }

    let namespace = ssh_login_namespace(SERVICE_NAME).expect("valid static service name");
    let (challenge_id, challenge) = match state
        .user_auth
        .flows
        .mint_ssh_challenge(username, namespace.clone())
    {
        Ok(pair) => pair,
        Err(e) => return json_err(StatusCode::TOO_MANY_REQUESTS, e.to_string()),
    };

    if let Some(ip) = peer_ip {
        state
            .user_auth
            .ssh_challenge_ips
            .insert(challenge_id.clone(), (ip, Instant::now()));
    }

    (
        StatusCode::OK,
        Json(SshChallengeResponse {
            challenge_id,
            challenge,
            namespace,
            expires_in: FLOW_TTL.as_secs() as i64,
        }),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
pub struct SshVerifyRequest {
    pub challenge_id: String,
    pub public_key: String,
    pub signature: String,
}

pub async fn ssh_verify_handler(
    State(state): State<SharedState>,
    Json(req): Json<SshVerifyRequest>,
) -> Response {
    state.user_auth.ssh_challenge_ips.remove(&req.challenge_id);
    let entry = match state
        .user_auth
        .flows
        .consume_ssh_challenge(&req.challenge_id)
    {
        Ok(e) => e,
        Err(_) => return json_err(StatusCode::UNAUTHORIZED, "invalid or expired challenge"),
    };
    if req.public_key.len() > MAX_SSH_KEY_RAW_LEN || req.signature.len() > MAX_SSH_SIG_RAW_LEN {
        return json_err(StatusCode::UNAUTHORIZED, "invalid SSH credentials");
    }

    let Some(fingerprint) = openssh_sha256_fingerprint(&req.public_key) else {
        return json_err(StatusCode::UNAUTHORIZED, "invalid public key");
    };

    let row: Option<(String, String, String, i64)> = match sqlx::query_as(
        "SELECT subject, public_key, permissions_json, admin \
         FROM user_ssh_keys WHERE fingerprint = $1",
    )
    .bind(&fingerprint)
    .fetch_optional(&state.pool)
    .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(?e, "failed to look up user SSH key");
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, "internal server error");
        }
    };
    let Some((subject, stored_public_key, perms_json, admin_int)) = row else {
        return json_err(StatusCode::UNAUTHORIZED, "unregistered SSH key");
    };
    if let Some(expected_user) = entry.username.as_deref()
        && expected_user != subject
    {
        return json_err(StatusCode::UNAUTHORIZED, "SSH key does not match username");
    }

    if verify_ssh_signature(
        &stored_public_key,
        &entry.namespace,
        &entry.challenge,
        &req.signature,
    )
    .is_err()
    {
        return json_err(
            StatusCode::UNAUTHORIZED,
            "SSH signature verification failed",
        );
    }

    let permissions: WarpAccess = serde_json::from_str(&perms_json).unwrap_or_default();
    match mint_user_token(
        &state,
        "cli-ssh-login",
        &subject,
        admin_int != 0,
        permissions,
        DEFAULT_MINTED_TOKEN_TTL_SECS,
    )
    .await
    {
        Ok(resp) => (
            StatusCode::OK,
            [(CACHE_CONTROL, HeaderValue::from_static("no-store"))],
            Json(resp),
        )
            .into_response(),
        Err((code, msg)) => json_err(code, msg),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openssh_fingerprint_matches_oath_parser() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("id_ed25519");
        let status = std::process::Command::new("ssh-keygen")
            .args([
                "-t",
                "ed25519",
                "-N",
                "",
                "-C",
                "test@example",
                "-f",
                key_path.to_str().unwrap(),
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
        let pub_text = std::fs::read_to_string(dir.path().join("id_ed25519.pub")).unwrap();
        let validated = parse_and_validate_ssh_pubkey(&pub_text).unwrap();
        assert_eq!(
            openssh_sha256_fingerprint(&pub_text).as_deref(),
            Some(validated.fingerprint.as_str())
        );
        let stripped = strip_openssh_comment(&validated.public_key).unwrap();
        assert!(!stripped.contains("test@example"));
        assert_eq!(
            openssh_sha256_fingerprint(&stripped).as_deref(),
            Some(validated.fingerprint.as_str())
        );
    }
}
