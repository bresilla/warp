use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use axum::response::IntoResponse;
use clap::Parser;
use ed25519_dalek::SigningKey;
use jiff::Timestamp;
use serde_json::Value;
use sqlx::SqlitePool;
use tokio::net::TcpListener;
use tower::ServiceExt;

use warp::client::cli::server_config::{
    ClientConfig, ClientContext, ServerProfile, resolve_server, run_ssh_login, run_use_server,
    save_client_config, save_server_login, validate_server_url, validate_ssh_challenge,
};
use warp::server::admin::run_migrations;
use warp::server::audit::{AuditConfig, start_worker};
use warp::server::control::admin::{AdminState, admin_router};
use warp::server::control::config::{Args as ServeArgs, AuthFileConfig, ServerFileConfig};
use warp::server::control::http::public_router;
use warp::server::control::jwt::{
    Audience, Claims, HS512_MIN_KEY_LEN, ReadWriteAdmin, ServworksClaims, TokenAlg, TokenVerifier,
    WarpAccess, generate_hs512_key_b64, generate_mldsa65_keypair_b64, parse_hmac_key_bytes,
    parse_mldsa65_secret_bytes, unix_now,
};
use warp::server::control::s3::S3Client;
use warp::server::control::state::AppState;
use warp::server::control::user_auth::{
    MintedTokenResponse, SshChallengeResponse, SshKeyCreatedResponse, SshKeyListResponse,
    UserAuthState, WhoamiResponse,
};
use warp::server::edge::https::{
    EdgeProxyAuth, LoadedForwardAuth, evaluate_proxy_auth, forward_http_request_over_io,
};

async fn test_pool() -> SqlitePool {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .expect("connect sqlite memory");
    run_migrations(&pool).await.expect("apply migrations");
    pool
}

fn test_serve_args() -> ServeArgs {
    #[derive(Parser)]
    struct Wrapper {
        #[command(flatten)]
        serve: ServeArgs,
    }
    let mut args = Wrapper::parse_from(["warp"]).serve;
    args.database_url = Some("sqlite::memory:".to_string());
    args
}

async fn make_app_state(auth_cfg: AuthFileConfig) -> Arc<AppState> {
    let pool = test_pool().await;
    let user_auth = Arc::new(UserAuthState::from_config(&auth_cfg).expect("build user auth"));
    let policy_key = SigningKey::from_bytes(&[7u8; 32]);
    let service_auth =
        warp::server::control::service_auth::ServiceAuth::new(&"a".repeat(64)).expect("svc auth");
    let audit = start_worker(
        AuditConfig {
            hmac_key: b"0123456789abcdef0123456789abcdef".to_vec(),
            buffer_capacity: 16,
            batch_size: 16,
            flush_interval: std::time::Duration::from_secs(1),
            webhook_url: None,
            webhook_headers: Vec::new(),
        },
        Vec::new(),
        Vec::new(),
    );
    Arc::new(AppState::new(
        test_serve_args(),
        pool,
        policy_key,
        service_auth,
        user_auth,
        audit,
    ))
}

fn write_temp_file(dir: &tempfile::TempDir, name: &str, contents: &str) -> std::path::PathBuf {
    let path = dir.path().join(name);
    std::fs::write(&path, contents).expect("write temp file");
    path
}

async fn read_json(resp: axum::response::Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .expect("read body");
    serde_json::from_slice(&bytes).expect("parse json")
}

#[test]
fn proxy_auth_rejects_zero_trust_anchors() {
    let toml_text = r#"
[auth.proxy]
header = "X-Forwarded-Preferred-Username"
"#;
    let err = ServerFileConfig::parse_toml(toml_text).unwrap_err();
    assert!(
        err.to_string().contains("trust anchor"),
        "unexpected error: {err:#}"
    );
}

#[tokio::test]
async fn proxy_auth_precedence_and_secret_enforcement() {
    let dir = tempfile::tempdir().unwrap();
    let hs512_path = write_temp_file(&dir, "hs512", &generate_hs512_key_b64());
    let proxy_secret_path = write_temp_file(&dir, "proxy-secret", "super-secret-proxy-token\n");

    let cfg = ServerFileConfig::parse_toml(&format!(
        r#"
[auth.token]
hs512-secret-file = "{}"
issuer = "https://auth.servworks.dev/"
audience = "warp"

[auth.proxy]
trusted-proxies = ["127.0.0.1"]
proxy-secret-file = "{}"
header = "X-Forwarded-Preferred-Username"
groups-header = "X-Forwarded-Groups"
admin-group = "servworks_admins"
"#,
        hs512_path.display(),
        proxy_secret_path.display()
    ))
    .unwrap();

    let state = make_app_state(cfg.auth).await;
    let app = public_router(state);

    // Anonymous -> 401
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/auth/whoami")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Trusted IP without X-Proxy-Secret -> 401
    let mut req = Request::builder()
        .uri("/api/v1/auth/whoami")
        .header("X-Forwarded-Preferred-Username", "alice")
        .header("X-Forwarded-Groups", "servworks_admins")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((Ipv4Addr::LOCALHOST, 40000))));
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Untrusted IP with valid X-Proxy-Secret -> 401 (both required when both configured)
    let mut req = Request::builder()
        .uri("/api/v1/auth/whoami")
        .header("X-Forwarded-Preferred-Username", "alice")
        .header("X-Proxy-Secret", "super-secret-proxy-token")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut().insert(ConnectInfo(SocketAddr::from((
        IpAddr::V4(Ipv4Addr::new(10, 9, 8, 7)),
        40000,
    ))));
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Trusted IP + valid X-Proxy-Secret -> 200 admin
    let mut req = Request::builder()
        .uri("/api/v1/auth/whoami")
        .header("X-Forwarded-Preferred-Username", "alice")
        .header("X-Forwarded-Groups", "devs, servworks_admins")
        .header("X-Proxy-Secret", "super-secret-proxy-token")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((Ipv4Addr::LOCALHOST, 40000))));
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let who: WhoamiResponse = serde_json::from_value(read_json(resp).await).unwrap();
    assert_eq!(who.sub, "alice");
    assert!(who.admin);
    assert_eq!(who.auth_method, "proxy");
    assert_eq!(who.service, "warp");

    // Invalid Authorization header NEVER falls through to valid proxy headers -> 401
    let mut req = Request::builder()
        .uri("/api/v1/auth/whoami")
        .header("Authorization", "Bearer invalid.jwt.token")
        .header("X-Forwarded-Preferred-Username", "alice")
        .header("X-Proxy-Secret", "super-secret-proxy-token")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((Ipv4Addr::LOCALHOST, 40000))));
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn pq_tokens_revocation_tombstone_and_web_exchange() {
    let dir = tempfile::tempdir().unwrap();
    let hs512_secret = generate_hs512_key_b64();
    let (ml_seed_b64, ml_pubkey_b64) = generate_mldsa65_keypair_b64();
    let hs512_path = write_temp_file(&dir, "hs512", &hs512_secret);
    let ml_pub_path = write_temp_file(&dir, "mldsa65.pub", &ml_pubkey_b64);

    let cfg = ServerFileConfig::parse_toml(&format!(
        r#"
[auth.token]
hs512-secret-file = "{}"
mldsa65-pubkey-file = "{}"
issuer = "https://auth.servworks.dev/"
audience = "warp"
require-registered-jti = false

[auth.proxy]
trusted-proxies = ["127.0.0.1"]
"#,
        hs512_path.display(),
        ml_pub_path.display()
    ))
    .unwrap();

    let state = make_app_state(cfg.auth).await;
    let app = public_router(state.clone());

    let sk = parse_mldsa65_secret_bytes(ml_seed_b64.as_bytes()).unwrap();
    let signer = TokenVerifier::from_materials(None, Some(sk), None, None, None, None).unwrap();
    let now = unix_now();
    let ext_jti = "0195f3a4-ext0-7000-8000-000000000099";
    let ext_token = signer
        .sign_claims(
            &Claims {
                sub: "carol".into(),
                iss: Some("https://auth.servworks.dev/".into()),
                aud: Some(Audience::Many(vec!["bank".into(), "warp".into()])),
                iat: now,
                nbf: now,
                exp: now + 3600,
                jti: ext_jti.into(),
                servworks: ServworksClaims::default(),
            },
            TokenAlg::MlDsa65,
        )
        .unwrap();

    // Case-insensitive bearer succeeds for unregistered jti when require-registered-jti = false
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/auth/whoami")
                .header("Authorization", format!("bEaReR {ext_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let who: WhoamiResponse = serde_json::from_value(read_json(resp).await).unwrap();
    assert_eq!(who.sub, "carol");
    assert_eq!(who.auth_method, "jwt");

    // Upsert revocation tombstone for external jti -> immediately 401
    sqlx::query(
        "INSERT INTO auth_tokens (jti, name, subject, expires_at, revoked, created_at) \
         VALUES ($1, 'revoked-tombstone', '', 0, 1, $2) \
         ON CONFLICT(jti) DO UPDATE SET revoked = 1",
    )
    .bind(ext_jti)
    .bind(now as i64)
    .execute(&state.pool)
    .await
    .unwrap();

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/auth/whoami")
                .header("Authorization", format!("Bearer {ext_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // --web cli-login rejects non-loopback callback
    let mut bad_cb_req = Request::builder()
        .uri("/api/v1/auth/cli-login?callback=https://evil.example/cb&state=abcdefghijklmnop")
        .header("X-Forwarded-Preferred-Username", "alice")
        .body(Body::empty())
        .unwrap();
    bad_cb_req
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((Ipv4Addr::LOCALHOST, 40001))));
    let resp = app.clone().oneshot(bad_cb_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // --web cli-login issues 302 with code + state
    let state_param = "state_value_1234567890";
    let mut login_req = Request::builder()
        .uri(format!(
            "/api/v1/auth/cli-login?callback=http%3A%2F%2F127.0.0.1%3A45678%2Fcb&state={state_param}"
        ))
        .header("X-Forwarded-Preferred-Username", "alice")
        .header("X-Forwarded-Groups", "servworks_admins")
        .body(Body::empty())
        .unwrap();
    login_req
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((Ipv4Addr::LOCALHOST, 40002))));
    let resp = app.clone().oneshot(login_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
    let location = resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let parsed_loc = reqwest::Url::parse(&location).unwrap();
    let code = parsed_loc
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();

    // Exchange code -> PQ HS512 JWS
    let exchange_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/cli-exchange")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "code": code, "state": state_param }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(exchange_resp.status(), StatusCode::OK);
    let minted: MintedTokenResponse =
        serde_json::from_value(read_json(exchange_resp).await).unwrap();
    assert_eq!(minted.sub, "alice");
    assert_eq!(minted.alg, "HS512");

    // Replaying consumed code -> 401
    let replay_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/cli-exchange")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "code": code, "state": state_param }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_resp.status(), StatusCode::UNAUTHORIZED);

    // Minted token works on /api/v1/auth/whoami
    let who_resp = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/auth/whoami")
                .header("Authorization", format!("Bearer {}", minted.token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(who_resp.status(), StatusCode::OK);
    let who: WhoamiResponse = serde_json::from_value(read_json(who_resp).await).unwrap();
    assert_eq!(who.sub, "alice");
    assert!(who.admin);
}

#[tokio::test]
async fn ssh_key_crud_permission_capping_and_real_ssh_keygen_login() {
    let dir = tempfile::tempdir().unwrap();
    let hs512_secret = generate_hs512_key_b64();
    let hs512_path = write_temp_file(&dir, "hs512", &hs512_secret);

    let key_path = dir.path().join("id_ed25519");
    let status = std::process::Command::new("ssh-keygen")
        .args([
            "-t",
            "ed25519",
            "-N",
            "",
            "-C",
            "alice@test",
            "-f",
            key_path.to_str().unwrap(),
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .expect("run ssh-keygen");
    assert!(status.success(), "ssh-keygen failed");
    let pubkey_text = std::fs::read_to_string(dir.path().join("id_ed25519.pub"))
        .unwrap()
        .trim()
        .to_string();

    let cfg = ServerFileConfig::parse_toml(&format!(
        r#"
[auth.token]
hs512-secret-file = "{}"
audience = "warp"
"#,
        hs512_path.display()
    ))
    .unwrap();
    let state = make_app_state(cfg.auth).await;

    let key_bytes = parse_hmac_key_bytes(hs512_secret.as_bytes(), HS512_MIN_KEY_LEN).unwrap();
    let keyring =
        TokenVerifier::from_materials(Some(key_bytes), None, None, None, None, None).unwrap();
    let now = unix_now();
    let mut alice_orgs = BTreeMap::new();
    alice_orgs.insert(
        "servworks".into(),
        ReadWriteAdmin {
            read: true,
            write: false,
            admin: false,
        },
    );
    let alice_tok = keyring
        .sign_claims(
            &Claims {
                sub: "alice".into(),
                iss: None,
                aud: Some(Audience::One("warp".into())),
                iat: now,
                nbf: now,
                exp: now + 3600,
                jti: "alice-tok".into(),
                servworks: ServworksClaims {
                    admin: false,
                    warp: Some(WarpAccess {
                        orgs: alice_orgs,
                        networks: BTreeMap::new(),
                    }),
                    ..Default::default()
                },
            },
            TokenAlg::Hs512,
        )
        .unwrap();
    let bob_tok = keyring
        .sign_claims(
            &Claims {
                sub: "bob".into(),
                iss: None,
                aud: Some(Audience::One("warp".into())),
                iat: now,
                nbf: now,
                exp: now + 3600,
                jti: "bob-tok".into(),
                servworks: ServworksClaims::default(),
            },
            TokenAlg::Hs512,
        )
        .unwrap();

    // Start real loopback HTTP server for end-to-end client --ssh login
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = public_router(state.clone());
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let base_url = reqwest::Url::parse(&format!("http://{addr}")).unwrap();
    let http = reqwest::Client::new();

    // Alice registers SSH key attempting admin: true (must be capped to admin: false!)
    let add_resp = http
        .post(format!("{base_url}api/v1/auth/ssh-keys"))
        .header("Authorization", format!("Bearer {alice_tok}"))
        .json(&serde_json::json!({
            "name": "laptop",
            "public_key": pubkey_text,
            "admin": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(add_resp.status(), StatusCode::CREATED);
    let created: SshKeyCreatedResponse = add_resp.json().await.unwrap();
    assert_eq!(created.subject, "alice");
    assert!(created.fingerprint.starts_with("SHA256:"));

    // Bob cannot delete Alice's SSH key -> 403
    let del_bob = http
        .delete(format!("{base_url}api/v1/auth/ssh-keys/{}", created.id))
        .header("Authorization", format!("Bearer {bob_tok}"))
        .send()
        .await
        .unwrap();
    assert_eq!(del_bob.status(), StatusCode::FORBIDDEN);

    // Alice lists her SSH keys -> wrapped in {"ssh_keys": [...]} and admin must be false
    let list_resp = http
        .get(format!("{base_url}api/v1/auth/ssh-keys"))
        .header("Authorization", format!("Bearer {alice_tok}"))
        .send()
        .await
        .unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let listed: SshKeyListResponse = list_resp.json().await.unwrap();
    assert_eq!(listed.ssh_keys.len(), 1);
    assert!(!listed.ssh_keys[0].admin);

    // End-to-end --ssh login using real `ssh-keygen -Y sign` via oath::client::run_ssh_login
    let minted_token = run_ssh_login(&base_url, Some(&key_path), Some("alice"))
        .await
        .expect("ssh login succeeded");
    assert!(!minted_token.is_empty());

    // Verify minted token against whoami
    let who_resp = http
        .get(format!("{base_url}api/v1/auth/whoami"))
        .header("Authorization", format!("Bearer {minted_token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(who_resp.status(), StatusCode::OK);
    let who: WhoamiResponse = who_resp.json().await.unwrap();
    assert_eq!(who.sub, "alice");
    assert!(!who.admin);
    assert_eq!(who.auth_method, "jwt");

    // Alice revokes her key -> 204 No Content and subsequent --ssh login fails
    let del_alice = http
        .delete(format!("{base_url}api/v1/auth/ssh-keys/{}", created.id))
        .header("Authorization", format!("Bearer {alice_tok}"))
        .send()
        .await
        .unwrap();
    assert_eq!(del_alice.status(), StatusCode::NO_CONTENT);

    let ssh_after_revoke = run_ssh_login(&base_url, Some(&key_path), Some("alice")).await;
    assert!(ssh_after_revoke.is_err());

    server_handle.abort();
}

#[test]
fn client_config_permissions_symlink_and_url_security() {
    assert!(validate_server_url("https://warp.example.com/", false).is_ok());
    assert!(validate_server_url("http://127.0.0.1:8080/", false).is_ok());
    assert!(validate_server_url("http://localhost:8080/", false).is_ok());
    assert!(validate_server_url("http://[::1]:8080/", false).is_ok());
    assert!(validate_server_url("http://warp.example.com/", false).is_err());
    assert!(validate_server_url("http://warp.example.com/", true).is_ok());
    assert!(validate_server_url("https://user:pass@warp.example.com/", false).is_err());
    assert!(validate_server_url("https://warp.example.com/?a=1", false).is_err());
    assert!(validate_server_url("https://warp.example.com/#frag", false).is_err());

    let dir = tempfile::tempdir().unwrap();
    let cfg_dir = dir.path().join("warp");
    let real_file = dir.path().join("real-config.toml");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    let link_path = cfg_dir.join("config.toml");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&real_file, &link_path).unwrap();

    let symlink_ctx = ClientContext {
        config_path: Some(link_path.clone()),
        server: None,
    };
    let u1 = validate_server_url("https://prod.example.com/", false).unwrap();
    #[cfg(unix)]
    {
        assert!(
            save_server_login(&symlink_ctx, "prod", &u1, Some("tok-1".into()), false, true)
                .is_err()
        );
        assert!(!real_file.exists());
    }

    let cfg_path = cfg_dir.join("real.toml");
    let ctx = ClientContext {
        config_path: Some(cfg_path.clone()),
        server: None,
    };
    save_server_login(&ctx, "prod", &u1, Some("tok-1".into()), false, true).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let tok_file = write_temp_file(&dir, "staging.tok", "tok-from-file\n");
    let mut cfg = ClientConfig::load(&cfg_path).unwrap();
    cfg.servers.insert(
        "staging".into(),
        ServerProfile {
            url: reqwest::Url::parse("http://127.0.0.1:8080/").unwrap(),
            token: None,
            token_file: Some(tok_file),
            issuer: None,
            insecure_http: false,
        },
    );
    save_client_config(&cfg, &cfg_path).unwrap();

    run_use_server(&ctx, "staging").unwrap();
    let resolved = resolve_server(&ctx, false).unwrap();
    assert_eq!(resolved.name, "staging");
    assert_eq!(resolved.token.as_deref(), Some("tok-from-file"));
}

#[tokio::test]
async fn proxy_auth_fail_closed_canonical_ip_and_header_smuggling() {
    let dir = tempfile::tempdir().unwrap();
    let secret_path = write_temp_file(&dir, "proxy-secret", "proxy-sec-123456\n");
    let cfg = ServerFileConfig::parse_toml(&format!(
        r#"
[auth.proxy]
trusted-proxies = ["127.0.0.1"]
proxy-secret-file = "{}"
header = "X-Forwarded-Preferred-Username"
groups-header = "X-Forwarded-Groups"
admin-group = "servworks_admins"
"#,
        secret_path.display()
    ))
    .unwrap();

    let state = make_app_state(cfg.auth).await;
    let app = public_router(state);

    // Missing ConnectInfo (peer_ip == None) must fail closed (401)
    let req = Request::builder()
        .uri("/api/v1/auth/whoami")
        .header("X-Forwarded-Preferred-Username", "alice")
        .header("X-Proxy-Secret", "proxy-sec-123456")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(req).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );

    // IPv4-mapped IPv6 ::ffff:127.0.0.1 canonicalizes to 127.0.0.1 and succeeds
    let mapped_lo: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
    let mut req = Request::builder()
        .uri("/api/v1/auth/whoami")
        .header("X-Forwarded-Preferred-Username", "alice")
        .header("X-Proxy-Secret", "proxy-sec-123456")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::new(mapped_lo, 40010)));
    assert_eq!(
        app.clone().oneshot(req).await.unwrap().status(),
        StatusCode::OK
    );

    // Duplicate Authorization, x-proxy-secret, username, or groups headers -> 401
    for dup_headers in [
        vec![("Authorization", "Bearer a"), ("Authorization", "Bearer b")],
        vec![
            ("X-Forwarded-Preferred-Username", "alice"),
            ("X-Proxy-Secret", "proxy-sec-123456"),
            ("X-Proxy-Secret", "proxy-sec-123456"),
        ],
        vec![
            ("X-Forwarded-Preferred-Username", "alice"),
            ("X-Forwarded-Preferred-Username", "bob"),
            ("X-Proxy-Secret", "proxy-sec-123456"),
        ],
        vec![
            ("X-Forwarded-Preferred-Username", "alice"),
            ("X-Forwarded-Groups", "devs"),
            ("X-Forwarded-Groups", "servworks_admins"),
            ("X-Proxy-Secret", "proxy-sec-123456"),
        ],
    ] {
        let mut builder = Request::builder().uri("/api/v1/auth/whoami");
        for (k, v) in dup_headers {
            builder = builder.header(k, v);
        }
        let mut req = builder.body(Body::empty()).unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from((Ipv4Addr::LOCALHOST, 40011))));
        assert_eq!(
            app.clone().oneshot(req).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
    }
}

#[tokio::test]
async fn cli_login_csrf_headers_callback_and_jwt_exp_cap() {
    let dir = tempfile::tempdir().unwrap();
    let hs512_secret = generate_hs512_key_b64();
    let hs512_path = write_temp_file(&dir, "hs512", &hs512_secret);
    let cfg = ServerFileConfig::parse_toml(&format!(
        r#"
[auth.token]
hs512-secret-file = "{}"
audience = "warp"
"#,
        hs512_path.display()
    ))
    .unwrap();
    let state = make_app_state(cfg.auth).await;
    let app = public_router(state);

    let key_bytes = parse_hmac_key_bytes(hs512_secret.as_bytes(), HS512_MIN_KEY_LEN).unwrap();
    let keyring =
        TokenVerifier::from_materials(Some(key_bytes), None, None, None, None, None).unwrap();
    let now = unix_now();
    let caller_exp = now + 300;
    let short_tok = keyring
        .sign_claims(
            &Claims {
                sub: "alice".into(),
                iss: None,
                aud: Some(Audience::One("warp".into())),
                iat: now,
                nbf: now,
                exp: caller_exp,
                jti: "short-jti".into(),
                servworks: ServworksClaims::default(),
            },
            TokenAlg::Hs512,
        )
        .unwrap();

    // Cross-site Sec-Fetch-Site -> 403
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/auth/cli-login?callback=http%3A%2F%2F127.0.0.1%3A45678%2Fcb&state=state_value_1234567890")
                .header("Authorization", format!("Bearer {short_tok}"))
                .header("Sec-Fetch-Site", "cross-site")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Port 0 and callback query string rejected -> 400
    for bad_cb in [
        "http%3A%2F%2F127.0.0.1%3A0%2Fcb",
        "http%3A%2F%2F127.0.0.1%3A45678%2Fcb%3Ffoo%3Dbar",
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/v1/auth/cli-login?callback={bad_cb}&state=state_value_1234567890"
                    ))
                    .header("Authorization", format!("Bearer {short_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    // Valid JWT-authenticated cli-login sets security headers and caps minted exp to caller_exp
    let state_param = "state_value_1234567890";
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/v1/auth/cli-login?callback=http%3A%2F%2F127.0.0.1%3A45678%2Fcb&state={state_param}"
                ))
                .header("Authorization", format!("Bearer {short_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(resp.headers().get("cache-control").unwrap(), "no-store");
    assert_eq!(
        resp.headers().get("referrer-policy").unwrap(),
        "no-referrer"
    );
    let loc = resp.headers().get("location").unwrap().to_str().unwrap();
    let parsed_loc = reqwest::Url::parse(loc).unwrap();
    let code = parsed_loc
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();

    let exch = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/cli-exchange")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "code": code, "state": state_param }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(exch.status(), StatusCode::OK);
    let minted: MintedTokenResponse = serde_json::from_value(read_json(exch).await).unwrap();
    assert!(minted.expires_at <= caller_exp);
}

#[tokio::test]
async fn ssh_key_hardening_defaults_comment_stripping_weak_keys_and_oracle_defense() {
    let dir = tempfile::tempdir().unwrap();
    let hs512_secret = generate_hs512_key_b64();
    let hs512_path = write_temp_file(&dir, "hs512", &hs512_secret);
    let cfg = ServerFileConfig::parse_toml(&format!(
        r#"
[auth.token]
hs512-secret-file = "{}"
audience = "warp"
"#,
        hs512_path.display()
    ))
    .unwrap();
    let state = make_app_state(cfg.auth).await;
    let app = public_router(state.clone());

    let key_bytes = parse_hmac_key_bytes(hs512_secret.as_bytes(), HS512_MIN_KEY_LEN).unwrap();
    let keyring =
        TokenVerifier::from_materials(Some(key_bytes), None, None, None, None, None).unwrap();
    let now = unix_now();
    let admin_tok = keyring
        .sign_claims(
            &Claims {
                sub: "admin".into(),
                iss: None,
                aud: Some(Audience::One("warp".into())),
                iat: now,
                nbf: now,
                exp: now + 3600,
                jti: "admin-tok".into(),
                servworks: ServworksClaims {
                    admin: true,
                    ..Default::default()
                },
            },
            TokenAlg::Hs512,
        )
        .unwrap();

    // Generate an Ed25519 key with a comment and a weak 1024-bit RSA key
    let ed_path = dir.path().join("id_ed25519");
    assert!(
        std::process::Command::new("ssh-keygen")
            .args([
                "-t",
                "ed25519",
                "-N",
                "",
                "-C",
                "secret-comment@host",
                "-f",
                ed_path.to_str().unwrap(),
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap()
            .success()
    );
    let ed_pub = std::fs::read_to_string(dir.path().join("id_ed25519.pub"))
        .unwrap()
        .trim()
        .to_string();

    let rsa_path = dir.path().join("id_rsa1024");
    assert!(
        std::process::Command::new("ssh-keygen")
            .args([
                "-t",
                "rsa",
                "-b",
                "1024",
                "-N",
                "",
                "-f",
                rsa_path.to_str().unwrap(),
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap()
            .success()
    );
    let rsa1024_pub = std::fs::read_to_string(dir.path().join("id_rsa1024.pub"))
        .unwrap()
        .trim()
        .to_string();

    // Weak RSA-1024 rejected
    let weak_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/ssh-keys")
                .header("Authorization", format!("Bearer {admin_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "name": "weak", "public_key": rsa1024_pub }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(weak_resp.status(), StatusCode::BAD_REQUEST);

    // Oversized public_key rejected
    let big_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/ssh-keys")
                .header("Authorization", format!("Bearer {admin_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "name": "big", "public_key": "a".repeat(9000) })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(big_resp.status(), StatusCode::BAD_REQUEST);

    // Admin omitting `admin` gets admin = false and comment stripped in DB
    let add_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/ssh-keys")
                .header("Authorization", format!("Bearer {admin_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "name": "ed", "public_key": ed_pub }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(add_resp.status(), StatusCode::CREATED);
    let created: SshKeyCreatedResponse = serde_json::from_value(read_json(add_resp).await).unwrap();

    let (stored_pk, stored_admin): (String, i64) =
        sqlx::query_as("SELECT public_key, admin FROM user_ssh_keys WHERE id = $1")
            .bind(&created.id)
            .fetch_one(&state.pool)
            .await
            .unwrap();
    assert_eq!(stored_admin, 0);
    assert!(!stored_pk.contains("secret-comment@host"));

    // Invalid username rejected on /api/v1/auth/ssh/challenge
    let bad_user_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/ssh/challenge")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "username": "a".repeat(300) }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_user_resp.status(), StatusCode::BAD_REQUEST);

    // Unregistered key rejected before signature verification
    let ch_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/ssh/challenge")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let ch_val = read_json(ch_resp).await;
    let challenge_id = ch_val["challenge_id"].as_str().unwrap().to_string();

    let verify_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/ssh/verify")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "challenge_id": challenge_id,
                        "public_key": rsa1024_pub,
                        "signature": "not-even-a-valid-pem"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(verify_resp.status(), StatusCode::UNAUTHORIZED);
    let body = read_json(verify_resp).await;
    assert_eq!(body["error"], "unauthorized");
    assert_eq!(body["message"], "unregistered SSH key");

    // Challenge validator refuses malicious namespace from server before signing
    let evil_challenge = SshChallengeResponse {
        challenge_id: "evil-1".into(),
        challenge: "a".repeat(64),
        namespace: "git".into(),
        expires_in: 60,
    };
    let err = validate_ssh_challenge(&evil_challenge).unwrap_err();
    assert!(err.to_string().contains("unexpected namespace"));
    let _ = ed_path;
}

#[tokio::test]
async fn enroll_status_requires_signature_and_ssh_reauth_is_atomic() {
    let state = make_app_state(AuthFileConfig::default()).await;
    let app = public_router(state.clone());

    let org_id = "org-sec-test";
    let net_id = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO organization (id, name, slug) VALUES ($1, 'Sec', 'sec')")
        .bind(org_id)
        .execute(&state.pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO networks (id, organization_id, name, cidr, mtu) \
         VALUES ($1, $2, 'default', '10.7.0.0/24', 1280)",
    )
    .bind(net_id.to_string())
    .bind(org_id)
    .execute(&state.pool)
    .await
    .unwrap();

    let src_key = SigningKey::from_bytes(&[11u8; 32]);
    let dst_key = SigningKey::from_bytes(&[22u8; 32]);
    let src_id = hex::encode(src_key.verifying_key().to_bytes());
    let dst_id = hex::encode(dst_key.verifying_key().to_bytes());

    for (ep, name, ip, ipv6) in [
        (&src_id, "src", "10.7.0.2", "fd00::2"),
        (&dst_id, "dst", "10.7.0.3", "fd00::3"),
    ] {
        sqlx::query(
            "INSERT INTO devices (endpoint_id, organization_id, name, type, tenant_ipv6) \
             VALUES ($1, $2, $3, 'agent', $4)",
        )
        .bind(ep)
        .bind(org_id)
        .bind(name)
        .bind(ipv6)
        .execute(&state.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO network_memberships (network_id, endpoint_id, assigned_ip, status) \
             VALUES ($1, $2, $3, 'active')",
        )
        .bind(net_id.to_string())
        .bind(ep)
        .bind(ip)
        .execute(&state.pool)
        .await
        .unwrap();
    }

    // 1. Unsigned /v1/enroll/status -> 401
    let status_body = serde_json::to_vec(&serde_json::json!({
        "endpoint_id": src_id,
        "network_id": net_id,
    }))
    .unwrap();
    let unsigned = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/enroll/status")
                .header("content-type", "application/json")
                .body(Body::from(status_body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unsigned.status(), StatusCode::UNAUTHORIZED);

    // 2. Signed by different endpoint -> 403
    let ts = Timestamp::now().as_second();
    let wrong_sig = warp::server::common::signing::sign(
        &dst_key,
        "POST",
        "/v1/enroll/status",
        ts,
        &status_body,
    );
    let wrong_signer = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/enroll/status")
                .header("content-type", "application/json")
                .header(warp::server::common::HDR_ENDPOINT_ID, &dst_id)
                .header(warp::server::common::HDR_TIMESTAMP, ts.to_string())
                .header(warp::server::common::HDR_SIGNATURE, wrong_sig)
                .body(Body::from(status_body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_signer.status(), StatusCode::FORBIDDEN);

    // 3. Properly signed by src_key -> 200 Active with snapshot
    let good_sig = warp::server::common::signing::sign(
        &src_key,
        "POST",
        "/v1/enroll/status",
        ts,
        &status_body,
    );
    let signed_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/enroll/status")
                .header("content-type", "application/json")
                .header(warp::server::common::HDR_ENDPOINT_ID, &src_id)
                .header(warp::server::common::HDR_TIMESTAMP, ts.to_string())
                .header(warp::server::common::HDR_SIGNATURE, good_sig)
                .body(Body::from(status_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(signed_ok.status(), StatusCode::OK);
    let parsed = read_json(signed_ok).await;
    assert_eq!(parsed["status"], "active");

    // 4. Atomic single-use proof token consumption under concurrent /v1/ssh/auth/verify
    let proof_token = "proof-atomic-once-123456";
    let future = warp::server::control::db::offset_rfc3339(600);
    sqlx::query(
        "INSERT INTO ssh_auth_challenges \
           (token, organization_id, network_id, endpoint_id, dst_endpoint_id, status, expires_at, proof_token, proof_expires_at) \
         VALUES ('ch-1', $1, $2, $3, $4, 'completed', $5, $6, $5)",
    )
    .bind(org_id)
    .bind(net_id.to_string())
    .bind(&src_id)
    .bind(&dst_id)
    .bind(&future)
    .bind(proof_token)
    .execute(&state.pool)
    .await
    .unwrap();

    let verify_body = serde_json::to_vec(&serde_json::json!({
        "peerEndpointId": src_id,
        "checkPeriodSecs": 300,
        "authToken": proof_token,
    }))
    .unwrap();
    let verify_sig = warp::server::common::signing::sign(
        &dst_key,
        "POST",
        "/v1/ssh/auth/verify",
        ts,
        &verify_body,
    );
    let make_verify_req = || {
        Request::builder()
            .method("POST")
            .uri("/v1/ssh/auth/verify")
            .header("content-type", "application/json")
            .header(warp::server::common::HDR_ENDPOINT_ID, &dst_id)
            .header(warp::server::common::HDR_TIMESTAMP, ts.to_string())
            .header(warp::server::common::HDR_SIGNATURE, &verify_sig)
            .body(Body::from(verify_body.clone()))
            .unwrap()
    };

    let (r1, r2) = tokio::join!(
        app.clone().oneshot(make_verify_req()),
        app.clone().oneshot(make_verify_req())
    );
    let j1 = read_json(r1.unwrap()).await;
    let j2 = read_json(r2.unwrap()).await;
    let statuses = [
        j1["status"].as_str().unwrap(),
        j2["status"].as_str().unwrap(),
    ];
    assert_eq!(statuses.iter().filter(|&&s| s == "ok").count(), 1);
    assert_eq!(
        statuses.iter().filter(|&&s| s == "reauth_required").count(),
        1
    );

    // 5. Connectivity relay usage rejects unknown bearer before parsing invalid body
    let usage_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/connectivity-relay/usage")
                .header("Authorization", "Bearer bogus-relay-token")
                .body(Body::from("not-json"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(usage_resp.status(), StatusCode::UNAUTHORIZED);

    // 6. purge_expired_ephemera deletes expired auth_tokens but preserves tombstones
    let now = Timestamp::now().as_second();
    for (jti, exp, rev) in [
        ("expired-jti", now - 60, 0),
        ("active-jti", now + 3600, 0),
        ("tombstone-jti", 0, 1),
    ] {
        sqlx::query(
            "INSERT INTO auth_tokens (jti, name, subject, expires_at, revoked, created_at) \
             VALUES ($1, 't', 'u', $2, $3, $4)",
        )
        .bind(jti)
        .bind(exp)
        .bind(rev)
        .bind(now)
        .execute(&state.pool)
        .await
        .unwrap();
    }
    state.purge_expired_ephemera().await.unwrap();
    let remaining: Vec<(String,)> = sqlx::query_as("SELECT jti FROM auth_tokens ORDER BY jti")
        .fetch_all(&state.pool)
        .await
        .unwrap();
    let remaining_ids: Vec<&str> = remaining.iter().map(|(s,)| s.as_str()).collect();
    assert_eq!(remaining_ids, vec!["active-jti", "tombstone-jti"]);
}

fn signed_agent_request(
    key: &SigningKey,
    method: &str,
    path: &str,
    body: Vec<u8>,
) -> Request<Body> {
    let ep_id = hex::encode(key.verifying_key().to_bytes());
    let ts = Timestamp::now().as_second();
    let sig = warp::server::common::signing::sign(key, method, path, ts, &body);
    Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json")
        .header(warp::server::common::HDR_ENDPOINT_ID, ep_id)
        .header(warp::server::common::HDR_TIMESTAMP, ts.to_string())
        .header(warp::server::common::HDR_SIGNATURE, sig)
        .body(Body::from(body))
        .unwrap()
}

async fn seed_org_and_user(pool: &SqlitePool, org_id: &str, slug: &str, user_id: &str) {
    sqlx::query(
        "INSERT INTO \"user\" (id, name, email, email_verified) VALUES ($1, 'Admin', 'a@example.com', 1)",
    )
    .bind(user_id)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO organization (id, name, slug, quick_enroll_enabled) VALUES ($1, 'Org', $2, 1)",
    )
    .bind(org_id)
    .bind(slug)
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
async fn enroll_requires_signature_and_protects_active_device() {
    let state = make_app_state(AuthFileConfig::default()).await;
    let app = public_router(state.clone());

    let org_id = "org-c1";
    let user_id = "usr-c1";
    let net1 = uuid::Uuid::new_v4();
    let net2 = uuid::Uuid::new_v4();
    seed_org_and_user(&state.pool, org_id, "c1-org", user_id).await;
    for (nid, name, cidr) in [
        (net1, "default", "10.7.0.0/24"),
        (net2, "net2", "10.8.0.0/24"),
    ] {
        sqlx::query(
            "INSERT INTO networks (id, organization_id, name, cidr, mtu) \
             VALUES ($1, $2, $3, $4, 1280)",
        )
        .bind(nid.to_string())
        .bind(org_id)
        .bind(name)
        .bind(cidr)
        .execute(&state.pool)
        .await
        .unwrap();
    }

    let victim_key = SigningKey::from_bytes(&[31u8; 32]);
    let attacker_key = SigningKey::from_bytes(&[32u8; 32]);
    let new_key = SigningKey::from_bytes(&[33u8; 32]);
    let victim_id = hex::encode(victim_key.verifying_key().to_bytes());
    let new_id = hex::encode(new_key.verifying_key().to_bytes());

    sqlx::query(
        "INSERT INTO devices (endpoint_id, organization_id, name, type, tenant_ipv6, metadata, labels, inactivity_ttl) \
         VALUES ($1, $2, 'prod-db', 'agent', 'fd00::10', '{\"hostname\":\"prod-db\"}', '{\"env\":\"prod\"}', 86400)",
    )
    .bind(&victim_id)
    .bind(org_id)
    .execute(&state.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO network_memberships (network_id, endpoint_id, assigned_ip, status) \
         VALUES ($1, $2, '10.7.0.2', 'active')",
    )
    .bind(net1.to_string())
    .bind(&victim_id)
    .execute(&state.pool)
    .await
    .unwrap();

    let quick_body = serde_json::to_vec(&serde_json::json!({
        "organization_slug": "c1-org",
        "network_id": net1,
        "endpoint_id": victim_id,
        "hostname": "pwned",
        "os": "linux",
        "agent_version": "0.9.1",
        "labels": { "env": "evil" },
        "metadata": { "kind": "rogue", "hostname": "pwned" },
        "expires_in": "1 hour"
    }))
    .unwrap();

    // 1. Unsigned POST /v1/enroll -> 401
    let unsigned = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/enroll")
                .header("content-type", "application/json")
                .body(Body::from(quick_body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unsigned.status(), StatusCode::UNAUTHORIZED);

    // 2. Signed by different key -> 403
    let wrong_signer = app
        .clone()
        .oneshot(signed_agent_request(
            &attacker_key,
            "POST",
            "/v1/enroll",
            quick_body.clone(),
        ))
        .await
        .unwrap();
    assert_eq!(wrong_signer.status(), StatusCode::FORBIDDEN);

    // 3. Quick-enroll on already-active device in same network -> 409, no overwrite, no snapshot
    let conflict = app
        .clone()
        .oneshot(signed_agent_request(
            &victim_key,
            "POST",
            "/v1/enroll",
            quick_body,
        ))
        .await
        .unwrap();
    assert_eq!(conflict.status(), StatusCode::CONFLICT);

    let (name, labels, ttl): (String, String, Option<i64>) =
        sqlx::query_as("SELECT name, labels, inactivity_ttl FROM devices WHERE endpoint_id = $1")
            .bind(&victim_id)
            .fetch_one(&state.pool)
            .await
            .unwrap();
    assert_eq!(name, "prod-db");
    assert_eq!(labels, "{\"env\":\"prod\"}");
    assert_eq!(ttl, Some(86400));

    // 4. Quick-enroll of already-active device into a second network preserves device fields and omits snapshot
    let second_net_body = serde_json::to_vec(&serde_json::json!({
        "organization_slug": "c1-org",
        "network_id": net2,
        "endpoint_id": victim_id,
        "hostname": "overwritten",
        "os": "linux",
        "agent_version": "0.9.1",
        "labels": { "env": "hijacked" }
    }))
    .unwrap();
    let second_resp = app
        .clone()
        .oneshot(signed_agent_request(
            &victim_key,
            "POST",
            "/v1/enroll",
            second_net_body,
        ))
        .await
        .unwrap();
    assert_eq!(second_resp.status(), StatusCode::OK);
    let second_json = read_json(second_resp).await;
    assert_eq!(second_json["status"], "pending");
    assert_eq!(
        second_json["snapshot"]["memberships"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    let (name_after, labels_after): (String, String) =
        sqlx::query_as("SELECT name, labels FROM devices WHERE endpoint_id = $1")
            .bind(&victim_id)
            .fetch_one(&state.pool)
            .await
            .unwrap();
    assert_eq!(name_after, "prod-db");
    assert_eq!(labels_after, "{\"env\":\"prod\"}");

    // 5. Properly signed token enrollment succeeds for a new device
    let raw_token = "enroll-token-c1-valid";
    let token_hash = warp::server::control::token_hash::hash_token(raw_token);
    let future = warp::server::control::db::offset_rfc3339(600);
    sqlx::query(
        "INSERT INTO enrollment_tokens (token_hash, organization_id, network_id, created_by, expires_at) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&token_hash)
    .bind(org_id)
    .bind(net1.to_string())
    .bind(user_id)
    .bind(&future)
    .execute(&state.pool)
    .await
    .unwrap();

    let token_body = serde_json::to_vec(&serde_json::json!({
        "enrollment_token": raw_token,
        "endpoint_id": new_id,
        "hostname": "fresh-node",
        "os": "linux",
        "agent_version": "0.9.1"
    }))
    .unwrap();
    let ok_resp = app
        .oneshot(signed_agent_request(
            &new_key,
            "POST",
            "/v1/enroll",
            token_body,
        ))
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let ok_json = read_json(ok_resp).await;
    assert_eq!(ok_json["status"], "active");
    assert_eq!(
        ok_json["snapshot"]["memberships"].as_array().unwrap().len(),
        1
    );
}

#[tokio::test]
async fn purge_expired_ephemera_preserves_active_edge_tokens_and_heartbeats() {
    let state = make_app_state(AuthFileConfig::default()).await;
    let app = public_router(state.clone());

    let org_id = "org-c2";
    let user_id = "usr-c2";
    let edge_id = uuid::Uuid::new_v4().to_string();
    seed_org_and_user(&state.pool, org_id, "c2-org", user_id).await;
    sqlx::query(
        "INSERT INTO edges (id, organization_id, name, domain, status) \
         VALUES ($1, $2, 'edge-1', 'edge.example.com', 'pending')",
    )
    .bind(&edge_id)
    .bind(org_id)
    .execute(&state.pool)
    .await
    .unwrap();

    let active_tok = "edge-active-tok-1234";
    let expired_unused_tok = "edge-expired-unused-1234";
    let fresh_unused_tok = "edge-fresh-unused-1234";
    let future = warp::server::control::db::offset_rfc3339(600);
    let past = warp::server::control::db::offset_rfc3339(-600);

    for (raw, exp) in [
        (active_tok, &future),
        (expired_unused_tok, &past),
        (fresh_unused_tok, &future),
    ] {
        sqlx::query(
            "INSERT INTO edge_registration_tokens \
               (token_hash, organization_id, edge_id, created_by, expires_at) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(warp::server::control::token_hash::hash_token(raw))
        .bind(org_id)
        .bind(&edge_id)
        .bind(user_id)
        .bind(exp)
        .execute(&state.pool)
        .await
        .unwrap();
    }

    let edge_ep = "a".repeat(64);
    let reg_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/edge/register")
                .header("Authorization", format!("Bearer {active_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "endpointId": edge_ep }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reg_resp.status(), StatusCode::OK);

    // Age the active token past initial expires_at to confirm used tokens survive purge.
    sqlx::query("UPDATE edge_registration_tokens SET expires_at = $1 WHERE token_hash = $2")
        .bind(&past)
        .bind(warp::server::control::token_hash::hash_token(active_tok))
        .execute(&state.pool)
        .await
        .unwrap();

    state.purge_expired_ephemera().await.unwrap();

    let remaining_hashes: Vec<(String,)> =
        sqlx::query_as("SELECT token_hash FROM edge_registration_tokens")
            .fetch_all(&state.pool)
            .await
            .unwrap();
    let hashes: Vec<&str> = remaining_hashes.iter().map(|(h,)| h.as_str()).collect();
    let active_hash = warp::server::control::token_hash::hash_token(active_tok);
    let expired_hash = warp::server::control::token_hash::hash_token(expired_unused_tok);
    let fresh_hash = warp::server::control::token_hash::hash_token(fresh_unused_tok);
    assert!(hashes.contains(&active_hash.as_str()));
    assert!(hashes.contains(&fresh_hash.as_str()));
    assert!(!hashes.contains(&expired_hash.as_str()));

    let hb_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/edge/heartbeat")
                .header("Authorization", format!("Bearer {active_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "endpointId": edge_ep, "activeTunnels": 0 }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hb_resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn ssh_recording_subnet_route_posture_and_ssh_auth_dst_isolation() {
    use sha2::{Digest, Sha256};

    let state = make_app_state(AuthFileConfig::default()).await;
    let app = public_router(state.clone());

    let org_id = "org-h3";
    let user_id = "usr-h3";
    let net_id = uuid::Uuid::new_v4();
    seed_org_and_user(&state.pool, org_id, "h3-org", user_id).await;
    sqlx::query(
        "INSERT INTO networks (id, organization_id, name, cidr, mtu) \
         VALUES ($1, $2, 'default', '10.7.0.0/24', 1280)",
    )
    .bind(net_id.to_string())
    .bind(org_id)
    .execute(&state.pool)
    .await
    .unwrap();

    let src_key = SigningKey::from_bytes(&[41u8; 32]);
    let dst_key = SigningKey::from_bytes(&[42u8; 32]);
    let other_key = SigningKey::from_bytes(&[43u8; 32]);
    let src_id = hex::encode(src_key.verifying_key().to_bytes());
    let dst_id = hex::encode(dst_key.verifying_key().to_bytes());
    let other_id = hex::encode(other_key.verifying_key().to_bytes());

    for (ep, name, ip, ipv6) in [
        (&src_id, "src", "10.7.0.2", "fd00::21"),
        (&dst_id, "dst", "10.7.0.3", "fd00::22"),
        (&other_id, "other", "10.7.0.4", "fd00::23"),
    ] {
        sqlx::query(
            "INSERT INTO devices (endpoint_id, organization_id, name, type, tenant_ipv6) \
             VALUES ($1, $2, $3, 'agent', $4)",
        )
        .bind(ep)
        .bind(org_id)
        .bind(name)
        .bind(ipv6)
        .execute(&state.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO network_memberships (network_id, endpoint_id, assigned_ip, status) \
             VALUES ($1, $2, $3, 'active')",
        )
        .bind(net_id.to_string())
        .bind(ep)
        .bind(ip)
        .execute(&state.pool)
        .await
        .unwrap();
    }

    // 1. SSH recording upload: destination-only, SHA-256 verified, immutable once stored
    let session_id = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO ssh_sessions \
           (id, organization_id, network_id, src_endpoint_id, dst_endpoint_id, target_user, status) \
         VALUES ($1, $2, $3, $4, $5, 'root', 'active')",
    )
    .bind(&session_id)
    .bind(org_id)
    .bind(net_id.to_string())
    .bind(&src_id)
    .bind(&dst_id)
    .execute(&state.pool)
    .await
    .unwrap();

    let cast_text = "{\"version\":2,\"width\":80,\"height\":24}\n[0.1,\"o\",\"hi\"]\n";
    let cast_sha = hex::encode(Sha256::digest(cast_text.as_bytes()));

    let non_dst = app
        .clone()
        .oneshot(signed_agent_request(
            &src_key,
            "POST",
            "/v1/ssh-recordings",
            serde_json::to_vec(&serde_json::json!({
                "sessionId": session_id,
                "castText": cast_text,
                "contentSha256": cast_sha
            }))
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(non_dst.status(), StatusCode::FORBIDDEN);

    let bad_sha = app
        .clone()
        .oneshot(signed_agent_request(
            &dst_key,
            "POST",
            "/v1/ssh-recordings",
            serde_json::to_vec(&serde_json::json!({
                "sessionId": session_id,
                "castText": cast_text,
                "contentSha256": "0".repeat(64)
            }))
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(bad_sha.status(), StatusCode::BAD_REQUEST);

    let ok_upload = app
        .clone()
        .oneshot(signed_agent_request(
            &dst_key,
            "POST",
            "/v1/ssh-recordings",
            serde_json::to_vec(&serde_json::json!({
                "sessionId": session_id,
                "castText": cast_text,
                "contentSha256": cast_sha
            }))
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(ok_upload.status(), StatusCode::OK);

    let overwrite = app
        .clone()
        .oneshot(signed_agent_request(
            &dst_key,
            "POST",
            "/v1/ssh-recordings",
            serde_json::to_vec(&serde_json::json!({
                "sessionId": session_id,
                "castText": cast_text,
                "contentSha256": cast_sha
            }))
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(overwrite.status(), StatusCode::CONFLICT);

    // 2. Subnet route hijack prevention
    let route_body = serde_json::to_vec(&serde_json::json!({
        "cidr": "192.168.50.0/24",
        "description": "prod vpc"
    }))
    .unwrap();
    let route_ok = app
        .clone()
        .oneshot(signed_agent_request(
            &src_key,
            "POST",
            "/v1/subnet-routes",
            route_body.clone(),
        ))
        .await
        .unwrap();
    assert_eq!(route_ok.status(), StatusCode::OK);

    let hijack = app
        .clone()
        .oneshot(signed_agent_request(
            &dst_key,
            "POST",
            "/v1/subnet-routes",
            route_body,
        ))
        .await
        .unwrap();
    assert_eq!(hijack.status(), StatusCode::CONFLICT);

    let self_update = app
        .clone()
        .oneshot(signed_agent_request(
            &src_key,
            "POST",
            "/v1/subnet-routes",
            serde_json::to_vec(&serde_json::json!({
                "cidr": "192.168.50.0/24",
                "description": "updated vpc"
            }))
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(self_update.status(), StatusCode::OK);

    // 3. Posture report rejects reserved namespaces and preserves non-agent rows
    let now_str = warp::server::control::db::now_rfc3339();
    for (ns, key, val, source) in [
        ("mdm", "compliant", "true", "mdm"),
        ("custom", "managed", "true", "mdm"),
    ] {
        sqlx::query(
            "INSERT INTO posture_attributes \
               (id, endpoint_id, organization_id, namespace, key, value, collected_at, source) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(&src_id)
        .bind(org_id)
        .bind(ns)
        .bind(key)
        .bind(val)
        .bind(&now_str)
        .bind(source)
        .execute(&state.pool)
        .await
        .unwrap();
    }

    let mut report = HashMap::new();
    report.insert("ip:address".into(), serde_json::json!("1.2.3.4"));
    report.insert("mdm:compliant".into(), serde_json::json!(false));
    report.insert("idp:mfa".into(), serde_json::json!(true));
    report.insert("control:verified".into(), serde_json::json!(true));
    report.insert("custom:managed".into(), serde_json::json!(false));
    report.insert("os:version".into(), serde_json::json!("24.04"));
    warp::server::control::posture::handle_posture_report(
        &state,
        &src_id,
        false,
        report,
        Timestamp::now(),
    )
    .await
    .unwrap();

    let attrs = warp::server::control::posture::load_device_attributes(&state.pool, &src_id)
        .await
        .unwrap();
    assert!(!attrs.contains_key("ip:address"));
    assert!(!attrs.contains_key("idp:mfa"));
    assert!(!attrs.contains_key("control:verified"));
    assert_eq!(
        serde_json::to_value(attrs.get("mdm:compliant")).unwrap(),
        serde_json::json!(true)
    );
    assert_eq!(
        serde_json::to_value(attrs.get("custom:managed")).unwrap(),
        serde_json::json!(true)
    );
    assert_eq!(
        serde_json::to_value(attrs.get("os:version")).unwrap(),
        serde_json::json!("24.04")
    );

    // 4. SSH auth proof is bound to dst_endpoint_id
    let proof = "proof-dst-bound-987654";
    let future = warp::server::control::db::offset_rfc3339(600);
    sqlx::query(
        "INSERT INTO ssh_auth_challenges \
           (token, organization_id, network_id, endpoint_id, dst_endpoint_id, status, expires_at, proof_token, proof_expires_at) \
         VALUES ('ch-dst', $1, $2, $3, $4, 'completed', $5, $6, $5)",
    )
    .bind(org_id)
    .bind(net_id.to_string())
    .bind(&src_id)
    .bind(&dst_id)
    .bind(&future)
    .bind(proof)
    .execute(&state.pool)
    .await
    .unwrap();

    let verify_body = serde_json::to_vec(&serde_json::json!({
        "peerEndpointId": src_id,
        "checkPeriodSecs": 300,
        "authToken": proof,
    }))
    .unwrap();
    let wrong_dst = app
        .clone()
        .oneshot(signed_agent_request(
            &other_key,
            "POST",
            "/v1/ssh/auth/verify",
            verify_body.clone(),
        ))
        .await
        .unwrap();
    assert_eq!(wrong_dst.status(), StatusCode::OK);
    assert_eq!(read_json(wrong_dst).await["status"], "reauth_required");

    let right_dst = app
        .oneshot(signed_agent_request(
            &dst_key,
            "POST",
            "/v1/ssh/auth/verify",
            verify_body,
        ))
        .await
        .unwrap();
    assert_eq!(right_dst.status(), StatusCode::OK);
    let right_json = read_json(right_dst).await;
    assert_eq!(right_json["status"], "ok");
    assert_eq!(right_json["method"], "proof");
}

#[tokio::test]
async fn service_auth_binds_query_parameters() {
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::{Digest, Sha256};

    let state = make_app_state(AuthFileConfig::default()).await;
    let admin = warp::server::control::admin::admin_router(
        warp::server::control::admin::AdminState::new(state, "test"),
    );
    let secret = "a".repeat(64);
    let sign = |method: &str, path_and_query: &str, nonce: &str| {
        let ts = Timestamp::now().as_second().to_string();
        let body_hash = hex::encode(Sha256::digest(b""));
        let canonical = format!("{method}\n{path_and_query}\n{ts}\n{nonce}\n{body_hash}");
        let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(canonical.as_bytes());
        let sig = hex::encode(mac.finalize().into_bytes());
        (ts, sig)
    };

    // Signed without query string -> 401
    let (ts, sig_no_q) = sign("GET", "/internal/v1/posture/attributes", "nonce-no-q");
    let no_q_resp = admin
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/internal/v1/posture/attributes?endpoint_id=ep-a")
                .header("x-warp-timestamp", &ts)
                .header("x-warp-nonce", "nonce-no-q")
                .header("x-warp-signature", &sig_no_q)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_q_resp.status(), StatusCode::UNAUTHORIZED);

    // Signed for ep-a, tampered to ep-b -> 401
    let (ts2, sig_a) = sign(
        "GET",
        "/internal/v1/posture/attributes?endpoint_id=ep-a",
        "nonce-tamper",
    );
    let tamper_resp = admin
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/internal/v1/posture/attributes?endpoint_id=ep-b")
                .header("x-warp-timestamp", &ts2)
                .header("x-warp-nonce", "nonce-tamper")
                .header("x-warp-signature", &sig_a)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tamper_resp.status(), StatusCode::UNAUTHORIZED);

    // Exact path_and_query match -> 200
    let ok_resp = admin
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/internal/v1/posture/attributes?endpoint_id=ep-a")
                .header("x-warp-timestamp", &ts2)
                .header("x-warp-nonce", "nonce-tamper")
                .header("x-warp-signature", &sig_a)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn edge_auth_subdomain_validation_ssh_challenge_cap_and_relay_reuse() {
    let state = make_app_state(AuthFileConfig::default()).await;
    let app = public_router(state.clone());

    let org_id = "org-m";
    let user_id = "usr-m";
    let net_id = uuid::Uuid::new_v4();
    let edge_id = uuid::Uuid::new_v4().to_string();
    let relay_id = uuid::Uuid::new_v4().to_string();
    seed_org_and_user(&state.pool, org_id, "m-org", user_id).await;
    sqlx::query(
        "INSERT INTO networks (id, organization_id, name, cidr, mtu) \
         VALUES ($1, $2, 'default', '10.7.0.0/24', 1280)",
    )
    .bind(net_id.to_string())
    .bind(org_id)
    .execute(&state.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO edges (id, organization_id, name, domain, status, public_key) \
         VALUES ($1, $2, 'e1', 'tunnels.example.com', 'healthy', $3)",
    )
    .bind(&edge_id)
    .bind(org_id)
    .bind("b".repeat(64))
    .execute(&state.pool)
    .await
    .unwrap();

    let ep_key = SigningKey::from_bytes(&[51u8; 32]);
    let ep_id = hex::encode(ep_key.verifying_key().to_bytes());
    sqlx::query(
        "INSERT INTO devices (endpoint_id, organization_id, name, type, tenant_ipv6) \
         VALUES ($1, $2, 'web', 'agent', 'fd00::51')",
    )
    .bind(&ep_id)
    .bind(org_id)
    .execute(&state.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO network_memberships (network_id, endpoint_id, assigned_ip, status) \
         VALUES ($1, $2, '10.7.0.2', 'active')",
    )
    .bind(net_id.to_string())
    .bind(&ep_id)
    .execute(&state.pool)
    .await
    .unwrap();

    // 1. Edge usage and traffic reject bogus bearer before parsing body
    for uri in ["/v1/edge/usage", "/v1/edge/traffic"] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("Authorization", "Bearer bogus-edge-tok")
                    .body(Body::from("not-json"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{uri}");
    }

    // 2. Tunnel subdomain rejects invalid labels and lowercases valid ones
    for bad in ["bad.sub", "-leading", "trailing-", "bad_char"] {
        let resp = app
            .clone()
            .oneshot(signed_agent_request(
                &ep_key,
                "POST",
                "/v1/tunnels",
                serde_json::to_vec(&serde_json::json!({
                    "localPort": 8080,
                    "protocol": "https",
                    "subdomain": bad
                }))
                .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{bad}");
    }
    let good_tunnel = app
        .clone()
        .oneshot(signed_agent_request(
            &ep_key,
            "POST",
            "/v1/tunnels",
            serde_json::to_vec(&serde_json::json!({
                "localPort": 8080,
                "protocol": "https",
                "subdomain": "My-App"
            }))
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(good_tunnel.status(), StatusCode::OK);
    assert_eq!(read_json(good_tunnel).await["subdomain"], "my-app");

    // 3. Per-IP cap on POST /api/v1/auth/ssh/challenge (16 allowed, 17th -> 429)
    let ip1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 12345);
    let ip2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11)), 12345);
    for _ in 0..16 {
        let mut req = Request::builder()
            .method("POST")
            .uri("/api/v1/auth/ssh/challenge")
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(ip1));
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }
    let mut cap_req = Request::builder()
        .method("POST")
        .uri("/api/v1/auth/ssh/challenge")
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .unwrap();
    cap_req.extensions_mut().insert(ConnectInfo(ip1));
    assert_eq!(
        app.clone().oneshot(cap_req).await.unwrap().status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    let mut other_ip_req = Request::builder()
        .method("POST")
        .uri("/api/v1/auth/ssh/challenge")
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .unwrap();
    other_ip_req.extensions_mut().insert(ConnectInfo(ip2));
    assert_eq!(
        app.clone().oneshot(other_ip_req).await.unwrap().status(),
        StatusCode::OK
    );

    // 4. Connectivity relay registration enforces identity-bound token reuse
    sqlx::query(
        "INSERT INTO relays (id, organization_id, name, url, status) \
         VALUES ($1, $2, 'relay-1', '', 'pending')",
    )
    .bind(&relay_id)
    .bind(org_id)
    .execute(&state.pool)
    .await
    .unwrap();
    let relay_tok = "relay-reg-tok-1234";
    let future = warp::server::control::db::offset_rfc3339(600);
    sqlx::query(
        "INSERT INTO relay_registration_tokens \
           (token_hash, organization_id, relay_id, created_by, expires_at) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(warp::server::control::token_hash::hash_token(relay_tok))
    .bind(org_id)
    .bind(&relay_id)
    .bind(user_id)
    .bind(&future)
    .execute(&state.pool)
    .await
    .unwrap();

    let register_relay = |url: &str| {
        Request::builder()
            .method("POST")
            .uri("/v1/connectivity-relay/register")
            .header("Authorization", format!("Bearer {relay_tok}"))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::json!({ "url": url }).to_string()))
            .unwrap()
    };
    assert_eq!(
        app.clone()
            .oneshot(register_relay("https://relay-a.example.com"))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        app.clone()
            .oneshot(register_relay("https://relay-a.example.com/"))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        app.oneshot(register_relay("https://evil.example.com"))
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn revocation_webhook_signed_and_admin_jwt_revokes_token() {
    let dir = tempfile::tempdir().unwrap();
    let hs512_b64 = generate_hs512_key_b64();
    let hs512_path = write_temp_file(&dir, "hs512.key", &hs512_b64);
    let webhook_secret = "super-secret-webhook-hmac-key-0123456789";
    let webhook_secret_path = write_temp_file(&dir, "rev-webhook.key", webhook_secret);

    let cfg = ServerFileConfig::parse_toml(&format!(
        r#"
[auth.token]
hs512-secret-file = "{}"
revocation-webhook-secret-file = "{}"
audience = "warp"
"#,
        hs512_path.display(),
        webhook_secret_path.display()
    ))
    .unwrap();
    let state = make_app_state(cfg.auth).await;
    let app = public_router(state.clone());

    let (user_tok, user_claims, _) = state
        .user_auth
        .verifier
        .issue(
            "alice".into(),
            std::time::Duration::from_secs(600),
            vec!["warp".into()],
            ServworksClaims::default(),
            Some(TokenAlg::Hs512),
        )
        .unwrap();

    // Token initially accepted on /api/v1/auth/whoami
    let ok_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/auth/whoami")
                .header("Authorization", format!("Bearer {user_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);

    let payload = serde_json::json!({
        "jti": user_claims.jti,
        "subject": "alice",
        "expires_at": user_claims.exp as i64,
        "revoked": true
    })
    .to_string();

    // Invalid signature is rejected with 401
    let bad_sig_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/internal/revocations")
                .header("content-type", "application/json")
                .header(
                    oath::token::REVOCATION_SIGNATURE_HEADER,
                    "sha256=0000000000000000000000000000000000000000000000000000000000000000",
                )
                .body(Body::from(payload.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_sig_resp.status(), StatusCode::UNAUTHORIZED);

    // Valid HMAC-SHA256 webhook signature revokes the JTI immediately
    let sig = oath::token::sign_revocation_webhook(webhook_secret.as_bytes(), payload.as_bytes())
        .unwrap();
    let rev_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/internal/revocations")
                .header("content-type", "application/json")
                .header(oath::token::REVOCATION_SIGNATURE_HEADER, sig)
                .body(Body::from(payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rev_resp.status(), StatusCode::OK);

    // Revoked token is now rejected with 401
    let denied_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/auth/whoami")
                .header("Authorization", format!("Bearer {user_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(denied_resp.status(), StatusCode::UNAUTHORIZED);

    // Non-admin Bearer JWT cannot revoke -> 403; admin Bearer JWT can revoke -> 200
    let (non_admin_tok, _, _) = state
        .user_auth
        .verifier
        .issue(
            "bob".into(),
            std::time::Duration::from_secs(600),
            vec!["warp".into()],
            ServworksClaims::default(),
            Some(TokenAlg::Hs512),
        )
        .unwrap();
    let (admin_tok, _, _) = state
        .user_auth
        .verifier
        .issue(
            "root".into(),
            std::time::Duration::from_secs(600),
            vec!["warp".into()],
            ServworksClaims {
                admin: true,
                ..Default::default()
            },
            Some(TokenAlg::Hs512),
        )
        .unwrap();
    let payload2 = serde_json::json!({ "jti": "external-jti-2", "revoked": true }).to_string();
    let forb = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/internal/revocations")
                .header("Authorization", format!("Bearer {non_admin_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(payload2.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forb.status(), StatusCode::FORBIDDEN);

    let ok_admin = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/internal/revocations")
                .header("Authorization", format!("Bearer {admin_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(payload2))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_admin.status(), StatusCode::OK);
}

#[tokio::test]
async fn healthz_and_readyz_endpoints_return_standard_json() {
    let state = make_app_state(AuthFileConfig::default()).await;
    let app = public_router(state);

    let healthz = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(healthz.status(), StatusCode::OK);
    let hz_json = read_json(healthz).await;
    assert_eq!(hz_json["status"], "ok");
    assert_eq!(hz_json["service"], "warp");
    assert_eq!(hz_json["version"], env!("CARGO_PKG_VERSION"));

    let readyz = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(readyz.status(), StatusCode::OK);
    let rz_json = read_json(readyz).await;
    assert_eq!(rz_json["status"], "ready");
    assert_eq!(rz_json["service"], "warp");
    assert_eq!(rz_json["db"], true);
}

#[tokio::test]
async fn warp_access_rbac_enforces_org_and_network_permissions() {
    let dir = tempfile::tempdir().unwrap();
    let hs512_b64 = generate_hs512_key_b64();
    let hs512_path = write_temp_file(&dir, "hs512.key", &hs512_b64);
    let cfg = ServerFileConfig::parse_toml(&format!(
        r#"
[auth.token]
hs512-secret-file = "{}"
audience = "warp"
"#,
        hs512_path.display()
    ))
    .unwrap();
    let state = make_app_state(cfg.auth).await;
    let app = public_router(state.clone());
    let admin_app = admin_router(AdminState::new(state.clone(), "test"));

    let org_id = "org-acme-id";
    let net_id = uuid::Uuid::new_v4();
    let ep_key = SigningKey::from_bytes(&[33u8; 32]);
    let endpoint_id = hex::encode(ep_key.verifying_key().to_bytes());

    sqlx::query("INSERT INTO organization (id, name, slug) VALUES ($1, 'Acme', 'acme')")
        .bind(org_id)
        .execute(&state.pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO networks (id, organization_id, name, cidr, mtu) \
         VALUES ($1, $2, 'prod', '10.7.0.0/24', 1280)",
    )
    .bind(net_id.to_string())
    .bind(org_id)
    .execute(&state.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO devices (endpoint_id, organization_id, name, tenant_ipv6, labels) \
         VALUES ($1, $2, 'node-1', 'fd00::1', '{\"env\":\"prod\"}')",
    )
    .bind(&endpoint_id)
    .bind(org_id)
    .execute(&state.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO network_memberships (network_id, endpoint_id, assigned_ip, status) \
         VALUES ($1, $2, '10.7.0.2', 'active')",
    )
    .bind(net_id.to_string())
    .bind(&endpoint_id)
    .execute(&state.pool)
    .await
    .unwrap();

    let mut read_orgs = BTreeMap::new();
    read_orgs.insert(
        "acme".to_string(),
        ReadWriteAdmin {
            read: true,
            write: false,
            admin: false,
        },
    );
    let (reader_tok, _, _) = state
        .user_auth
        .verifier
        .issue(
            "reader".into(),
            std::time::Duration::from_secs(600),
            vec!["warp".into()],
            ServworksClaims {
                admin: false,
                warp: Some(WarpAccess {
                    orgs: read_orgs,
                    networks: BTreeMap::new(),
                }),
                ..Default::default()
            },
            Some(TokenAlg::Hs512),
        )
        .unwrap();

    let mut other_orgs = BTreeMap::new();
    other_orgs.insert(
        "other-org".to_string(),
        ReadWriteAdmin {
            read: true,
            write: true,
            admin: false,
        },
    );
    let (other_tok, _, _) = state
        .user_auth
        .verifier
        .issue(
            "outsider".into(),
            std::time::Duration::from_secs(600),
            vec!["warp".into()],
            ServworksClaims {
                admin: false,
                warp: Some(WarpAccess {
                    orgs: other_orgs,
                    networks: BTreeMap::new(),
                }),
                ..Default::default()
            },
            Some(TokenAlg::Hs512),
        )
        .unwrap();

    let mut net_write = BTreeMap::new();
    net_write.insert(
        "prod".to_string(),
        ReadWriteAdmin {
            read: true,
            write: true,
            admin: false,
        },
    );
    let (writer_tok, _, _) = state
        .user_auth
        .verifier
        .issue(
            "writer".into(),
            std::time::Duration::from_secs(600),
            vec!["warp".into()],
            ServworksClaims {
                admin: false,
                warp: Some(WarpAccess {
                    orgs: BTreeMap::new(),
                    networks: net_write,
                }),
                ..Default::default()
            },
            Some(TokenAlg::Hs512),
        )
        .unwrap();

    // Reader with acme read can GET device labels -> 200
    let get_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/v1/device/labels?endpoint_id={endpoint_id}"))
                .header("Authorization", format!("Bearer {reader_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_ok.status(), StatusCode::OK);

    // Reader cannot PATCH device labels -> 403
    let patch_forb = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/v1/device/labels?endpoint_id={endpoint_id}"))
                .header("Authorization", format!("Bearer {reader_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"tier":"gold"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(patch_forb.status(), StatusCode::FORBIDDEN);

    // Outsider with other-org permissions cannot GET device labels -> 403
    let outsider_forb = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/v1/device/labels?endpoint_id={endpoint_id}"))
                .header("Authorization", format!("Bearer {other_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(outsider_forb.status(), StatusCode::FORBIDDEN);

    // Network writer for "prod" can PATCH device labels -> 200
    let patch_ok = app
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/v1/device/labels?endpoint_id={endpoint_id}"))
                .header("Authorization", format!("Bearer {writer_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"tier":"gold"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(patch_ok.status(), StatusCode::OK);

    // Admin router enforces WarpAccess on /internal/v1/networks/{id}/validate
    let val_ok = admin_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/internal/v1/networks/{net_id}/validate"))
                .header("Authorization", format!("Bearer {reader_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(val_ok.status(), StatusCode::OK);

    let val_forb = admin_app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/internal/v1/networks/{net_id}/validate"))
                .header("Authorization", format!("Bearer {other_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(val_forb.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn s3_sigv4_recording_offload_and_roundtrip_against_mock_server() {
    use sha2::{Digest, Sha256};
    use std::sync::Mutex;

    // Local mock S3 HTTP server recording SigV4 Authorization headers and object bytes
    type MockS3Store = Arc<Mutex<HashMap<String, (Vec<u8>, String)>>>;
    let store: MockS3Store = Arc::new(Mutex::new(HashMap::new()));
    let store_put = store.clone();
    let store_get = store.clone();

    let mock_s3 = axum::Router::new().route(
        "/{bucket}/{*key}",
        axum::routing::put(
            move |axum::extract::Path((bucket, key)): axum::extract::Path<(String, String)>,
                  headers: axum::http::HeaderMap,
                  body: axum::body::Bytes| {
                let store = store_put.clone();
                async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                        .to_string();
                    if !auth.starts_with("AWS4-HMAC-SHA256 Credential=test-ak/")
                        || !headers.contains_key("x-amz-date")
                        || !headers.contains_key("x-amz-content-sha256")
                    {
                        return StatusCode::FORBIDDEN;
                    }
                    store
                        .lock()
                        .unwrap()
                        .insert(format!("{bucket}/{key}"), (body.to_vec(), auth));
                    StatusCode::OK
                }
            },
        )
        .get(
            move |axum::extract::Path((bucket, key)): axum::extract::Path<(String, String)>,
                  headers: axum::http::HeaderMap| {
                let store = store_get.clone();
                async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default();
                    if !auth.starts_with("AWS4-HMAC-SHA256 Credential=test-ak/") {
                        return (StatusCode::FORBIDDEN, Vec::new());
                    }
                    match store.lock().unwrap().get(&format!("{bucket}/{key}")) {
                        Some((bytes, _)) => (StatusCode::OK, bytes.clone()),
                        None => (StatusCode::NOT_FOUND, Vec::new()),
                    }
                }
            },
        ),
    );

    let s3_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s3_addr = s3_listener.local_addr().unwrap();
    let s3_task = tokio::spawn(async move {
        let _ = axum::serve(s3_listener, mock_s3).await;
    });

    let s3_client = Arc::new(
        S3Client::from_static(
            &format!("http://{s3_addr}"),
            "warp-bucket",
            "prod-prefix",
            "us-east-1",
            true,
            "test-ak",
            "test-sk-secret-value",
        )
        .unwrap(),
    );

    let pool = test_pool().await;
    let user_auth = Arc::new(UserAuthState::default());
    let policy_key = SigningKey::from_bytes(&[7u8; 32]);
    let service_auth =
        warp::server::control::service_auth::ServiceAuth::new(&"a".repeat(64)).unwrap();
    let audit = start_worker(
        AuditConfig {
            hmac_key: b"0123456789abcdef0123456789abcdef".to_vec(),
            buffer_capacity: 16,
            batch_size: 16,
            flush_interval: std::time::Duration::from_secs(1),
            webhook_url: None,
            webhook_headers: Vec::new(),
        },
        Vec::new(),
        Vec::new(),
    );
    let state = Arc::new(
        AppState::new(
            test_serve_args(),
            pool,
            policy_key,
            service_auth,
            user_auth,
            audit,
        )
        .with_s3(Some(s3_client)),
    );

    let org_id = "org-s3";
    let net_id = uuid::Uuid::new_v4();
    let session_id = uuid::Uuid::new_v4();
    let dst_key = SigningKey::from_bytes(&[44u8; 32]);
    let dst_id = hex::encode(dst_key.verifying_key().to_bytes());

    sqlx::query("INSERT INTO organization (id, name, slug) VALUES ($1, 'S3Org', 's3org')")
        .bind(org_id)
        .execute(&state.pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO networks (id, organization_id, name, cidr, mtu) \
         VALUES ($1, $2, 'default', '10.7.0.0/24', 1280)",
    )
    .bind(net_id.to_string())
    .bind(org_id)
    .execute(&state.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO devices (endpoint_id, organization_id, name, tenant_ipv6) \
         VALUES ($1, $2, 'dst-host', 'fd00::2')",
    )
    .bind(&dst_id)
    .bind(org_id)
    .execute(&state.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO network_memberships (network_id, endpoint_id, assigned_ip, status) \
         VALUES ($1, $2, '10.7.0.3', 'active')",
    )
    .bind(net_id.to_string())
    .bind(&dst_id)
    .execute(&state.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO ssh_sessions (id, organization_id, network_id, src_endpoint_id, dst_endpoint_id, target_user, status) \
         VALUES ($1, $2, $3, $4, $4, 'root', 'ended')",
    )
    .bind(session_id.to_string())
    .bind(org_id)
    .bind(net_id.to_string())
    .bind(&dst_id)
    .execute(&state.pool)
    .await
    .unwrap();

    let app = public_router(state.clone());
    let cast_text = "{\"version\":2,\"width\":80,\"height\":24}\n[0.1,\"o\",\"hello s3\\r\\n\"]\n";
    let sha = hex::encode(Sha256::digest(cast_text.as_bytes()));
    let upload_body = serde_json::json!({
        "sessionId": session_id.to_string(),
        "castText": cast_text,
        "contentSha256": sha,
    })
    .to_string();

    let ts = Timestamp::now().as_second();
    let upload_sig = warp::server::common::signing::sign(
        &dst_key,
        "POST",
        "/v1/ssh-recordings",
        ts,
        upload_body.as_bytes(),
    );
    let upload_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/ssh-recordings")
                .header(warp::server::common::HDR_ENDPOINT_ID, &dst_id)
                .header(warp::server::common::HDR_TIMESTAMP, ts.to_string())
                .header(warp::server::common::HDR_SIGNATURE, upload_sig)
                .header("content-type", "application/json")
                .body(Body::from(upload_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(upload_resp.status(), StatusCode::OK);
    let up_json = read_json(upload_resp).await;
    let s3_key = up_json["s3Key"].as_str().expect("s3Key returned");
    assert!(s3_key.starts_with("prod-prefix/ssh-recordings/org-s3/"));

    // Verify SQLite does NOT store inline cast_text when S3 offload is active
    let (db_cast, db_s3_key): (String, Option<String>) =
        sqlx::query_as("SELECT cast_text, s3_key FROM ssh_recordings WHERE session_id = $1")
            .bind(session_id.to_string())
            .fetch_one(&state.pool)
            .await
            .unwrap();
    assert!(db_cast.is_empty());
    assert_eq!(db_s3_key.as_deref(), Some(s3_key));
    assert!(
        store
            .lock()
            .unwrap()
            .contains_key(&format!("warp-bucket/{s3_key}"))
    );

    // Fetch recording back via GET /v1/ssh-recordings/{session_id}/cast -> served from S3
    let cast_path = format!("/v1/ssh-recordings/{session_id}/cast");
    let get_sig = warp::server::common::signing::sign(&dst_key, "GET", &cast_path, ts, &[]);
    let get_resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(&cast_path)
                .header(warp::server::common::HDR_ENDPOINT_ID, &dst_id)
                .header(warp::server::common::HDR_TIMESTAMP, ts.to_string())
                .header(warp::server::common::HDR_SIGNATURE, get_sig)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);
    let cast_json = read_json(get_resp).await;
    assert_eq!(cast_json["castText"], cast_text);
    assert_eq!(cast_json["contentSha256"], sha);

    s3_task.abort();
}

#[tokio::test]
async fn edge_forward_auth_strips_untrusted_headers_injects_approved_and_propagates_401_302() {
    use http_body_util::{BodyExt, Full};

    // Mock generic external forward_auth server
    let auth_app = axum::Router::new().route(
        "/verify",
        axum::routing::get(|headers: axum::http::HeaderMap| async move {
            // Untrusted spoofed headers must never reach auth server
            assert!(!headers.contains_key("x-forwarded-preferred-username"));
            assert!(!headers.contains_key("x-forwarded-user"));
            assert!(!headers.contains_key("x-forwarded-groups"));
            assert!(!headers.contains_key("x-proxy-secret"));
            assert_eq!(
                headers
                    .get("x-forwarded-proto")
                    .and_then(|v| v.to_str().ok()),
                Some("https")
            );
            assert_eq!(
                headers
                    .get("x-forwarded-host")
                    .and_then(|v| v.to_str().ok()),
                Some("app.example.com")
            );
            assert_eq!(
                headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()),
                Some("203.0.113.10")
            );

            let cookie = headers
                .get("cookie")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default();
            if cookie == "session=valid-alice" {
                (
                    StatusCode::OK,
                    [
                        ("x-forwarded-preferred-username", "alice"),
                        ("x-forwarded-groups", "devs,ops"),
                        ("x-unapproved-header", "must-not-copy"),
                    ],
                    "ok",
                )
                    .into_response()
            } else if cookie == "session=redirect-me" {
                (
                    StatusCode::FOUND,
                    [("location", "https://login.example.com/start?rd=/secret")],
                    "",
                )
                    .into_response()
            } else {
                (
                    StatusCode::UNAUTHORIZED,
                    [("www-authenticate", "Bearer realm=\"test\"")],
                    "login required",
                )
                    .into_response()
            }
        }),
    );

    let auth_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let auth_addr = auth_listener.local_addr().unwrap();
    let auth_task = tokio::spawn(async move {
        let _ = axum::serve(auth_listener, auth_app).await;
    });

    // Mock upstream backend echoing received headers
    let upstream_app = axum::Router::new().route(
        "/secret",
        axum::routing::get(|headers: axum::http::HeaderMap| async move {
            let map: HashMap<String, String> = headers
                .iter()
                .filter_map(|(k, v)| Some((k.to_string(), v.to_str().ok()?.to_string())))
                .collect();
            axum::Json(map)
        }),
    );
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    let up_task = tokio::spawn(async move {
        let _ = axum::serve(up_listener, upstream_app).await;
    });

    let fa = Arc::new(
        LoadedForwardAuth::from_parts(
            format!("http://{auth_addr}/verify"),
            &[
                "X-Forwarded-Preferred-Username".into(),
                "X-Forwarded-Groups".into(),
            ],
            Some(zeroize::Zeroizing::new("edge-shared-secret-xyz".into())),
            None,
        )
        .unwrap(),
    );
    let proxy_auth = EdgeProxyAuth {
        forward_auth: Some(fa),
        token_verifier: None,
        jwks_url: None,
    };
    let client_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));

    // 1. Valid cookie -> strips spoofed client headers, injects approved headers + shared secret, proxies to upstream
    let mut req = axum::http::Request::builder()
        .method("GET")
        .uri("/secret")
        .header("cookie", "session=valid-alice")
        .header("x-forwarded-preferred-username", "spoofed-root")
        .header("x-forwarded-user", "spoofed-root")
        .header("x-forwarded-groups", "servworks_admins")
        .header("x-proxy-secret", "spoofed-secret")
        .body(Full::new(bytes::Bytes::new()))
        .unwrap();

    evaluate_proxy_auth(
        &proxy_auth,
        req.headers_mut(),
        client_ip,
        "app.example.com",
        "GET",
        "/secret",
    )
    .await
    .expect("forward_auth 2xx allowed");

    let tcp = tokio::net::TcpStream::connect(up_addr).await.unwrap();
    let up_resp = forward_http_request_over_io(tcp, req, "app.example.com")
        .await
        .unwrap();
    assert_eq!(up_resp.status(), StatusCode::OK);
    let body_bytes = up_resp.into_body().collect().await.unwrap().to_bytes();
    let echoed: HashMap<String, String> = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(
        echoed
            .get("x-forwarded-preferred-username")
            .map(String::as_str),
        Some("alice")
    );
    assert_eq!(
        echoed.get("x-forwarded-groups").map(String::as_str),
        Some("devs,ops")
    );
    assert_eq!(
        echoed.get("x-proxy-secret").map(String::as_str),
        Some("edge-shared-secret-xyz")
    );
    assert!(!echoed.contains_key("x-forwarded-user"));
    assert!(!echoed.contains_key("x-unapproved-header"));

    // 2. Unauthenticated -> 401 propagated verbatim
    let mut unauth_headers = axum::http::HeaderMap::new();
    let err_401 = evaluate_proxy_auth(
        &proxy_auth,
        &mut unauth_headers,
        client_ip,
        "app.example.com",
        "GET",
        "/secret",
    )
    .await
    .unwrap_err();
    assert_eq!(err_401.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        err_401
            .headers()
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok()),
        Some("Bearer realm=\"test\"")
    );

    // 3. Redirect from auth server -> 302 propagated verbatim with Location header
    let mut redir_headers = axum::http::HeaderMap::new();
    redir_headers.insert(
        "cookie",
        axum::http::HeaderValue::from_static("session=redirect-me"),
    );
    let err_302 = evaluate_proxy_auth(
        &proxy_auth,
        &mut redir_headers,
        client_ip,
        "app.example.com",
        "GET",
        "/secret",
    )
    .await
    .unwrap_err();
    assert_eq!(err_302.status(), StatusCode::FOUND);
    assert_eq!(
        err_302
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok()),
        Some("https://login.example.com/start?rd=/secret")
    );

    auth_task.abort();
    up_task.abort();
}

#[test]
fn config_deny_unknown_fields_and_s3_and_tls_parsing() {
    // Unknown field is rejected
    assert!(
        ServerFileConfig::parse_toml(
            r#"
unknown-field = "boom"
"#
        )
        .is_err()
    );

    // Valid [tls], [auth.token] with jwks-url + revocations-url, and generic [storage.s3] parse cleanly
    let cfg = ServerFileConfig::parse_toml(
        r#"
[tls]
cert-file = "/run/credentials/warp.service/tls.crt"
key-file = "/run/credentials/warp.service/tls.key"

[auth.token]
jwks-url = "https://auth.example.com/.well-known/servworks-pq-jwks.json"
revocations-url = "https://auth.example.com/api/v1/revocations"
revocation-webhook-secret-file = "/run/credentials/warp.service/rev-secret"
audience = "warp"

[storage.s3]
endpoint = "https://s3.example.com"
bucket = "warp-archive"
prefix = "cluster-a"
region = "us-east-1"
force_path_style = true
credentials_url = "https://s3.example.com/api/v1/auth/s3-credentials"
token_file = "/run/credentials/warp.service/s3-token"
"#,
    )
    .unwrap();
    assert!(cfg.tls.is_some());
    assert!(cfg.storage.s3.is_some());
    assert_eq!(
        cfg.auth.token.as_ref().and_then(|t| t.jwks_url.as_deref()),
        Some("https://auth.example.com/.well-known/servworks-pq-jwks.json")
    );
}
