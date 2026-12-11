use std::io::{BufRead, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use rand::RngExt;
use reqwest::header::AUTHORIZATION;
use reqwest::{Client, Url};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

pub use oath::client::{ClientApp, ClientConfig, ServerProfile};

use crate::server::control::user_auth::{
    MintedTokenResponse, SshChallengeResponse, SshKeyCreatedResponse, SshKeySummary, WhoamiResponse,
};

pub const WARP_APP: ClientApp = ClientApp::new("warp", "WARP");

#[derive(Debug, Clone)]
pub struct ResolvedServer {
    pub name: String,
    pub url: Url,
    pub token: Option<String>,
    pub insecure_http: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ClientContext {
    pub config_path: Option<PathBuf>,
    pub server: Option<String>,
}

pub fn resolve_config_path(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(p) = explicit {
        return Ok(p.to_path_buf());
    }
    WARP_APP.default_config_path()
}

pub fn save_client_config(cfg: &ClientConfig, path: &Path) -> Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        bail!("refusing to follow symlink at {}", path.display());
    }
    cfg.save(path)
}

pub fn write_private_file_atomic(target: &Path, contents: &[u8]) -> Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(target)
        && meta.file_type().is_symlink()
    {
        bail!("refusing to follow symlink at {}", target.display());
    }
    crate::server::common::persistence::atomic_write_private(target, contents)
        .with_context(|| format!("write private file {}", target.display()))
}

pub fn validate_server_url(raw: &str, insecure_http: bool) -> Result<Url> {
    let url = Url::parse(raw).with_context(|| format!("invalid server URL: {raw:?}"))?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        bail!("server URL must not include credentials, query parameters, or fragments");
    }
    oath::client::validate_server_url(&url, insecure_http)?;
    Ok(url)
}

fn urls_same_origin(a: &Url, b: &Url) -> bool {
    let oa = a.origin();
    oa.is_tuple() && oa == b.origin()
}

pub fn build_http_client() -> Result<Client> {
    oath::client::build_http_client(Duration::from_secs(30))
}

pub fn resolve_server(ctx: &ClientContext, insecure_http_override: bool) -> Result<ResolvedServer> {
    let env_url = std::env::var(WARP_APP.env_url())
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let env_token = std::env::var(WARP_APP.env_token())
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    resolve_server_with_env(
        ctx,
        insecure_http_override,
        env_url.as_deref(),
        env_token.as_deref(),
    )
}

pub fn resolve_server_with_env(
    ctx: &ClientContext,
    insecure_http_override: bool,
    env_url: Option<&str>,
    env_token: Option<&str>,
) -> Result<ResolvedServer> {
    let env_url = env_url.map(str::trim).filter(|s| !s.is_empty());
    let env_token = env_token
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let cfg_path = resolve_config_path(ctx.config_path.as_deref())?;
    let cfg = ClientConfig::load(&cfg_path)?;

    if let Some(raw_url) = env_url {
        let url = validate_server_url(raw_url, insecure_http_override)?;
        let token = match env_token {
            Some(t) => Some(t),
            None => {
                let selected_entry = ctx
                    .server
                    .as_deref()
                    .or(cfg.default_server.as_deref())
                    .and_then(|name| cfg.servers.get(name));
                match selected_entry {
                    Some(entry) if urls_same_origin(&url, &entry.url) => entry.resolved_token()?,
                    _ => None,
                }
            }
        };
        return Ok(ResolvedServer {
            name: ctx.server.clone().unwrap_or_else(|| "env".to_string()),
            url,
            token,
            insecure_http: insecure_http_override,
        });
    }

    let name = ctx
        .server
        .clone()
        .or_else(|| cfg.default_server.clone())
        .context("no server configured; run `warp login <name> <url>` or set WARP_URL")?;
    let entry = cfg
        .servers
        .get(&name)
        .with_context(|| format!("server {name:?} not found in {}", cfg_path.display()))?;
    let insecure = insecure_http_override || entry.insecure_http;
    let url = validate_server_url(entry.url.as_str(), insecure)?;
    let token = match env_token {
        Some(t) => Some(t),
        None => entry.resolved_token()?,
    };
    Ok(ResolvedServer {
        name,
        url,
        token,
        insecure_http: insecure,
    })
}

fn endpoint_url(base: &Url, path: &str) -> Result<Url> {
    let base_str = base.as_str().trim_end_matches('/');
    Url::parse(&format!("{base_str}{path}")).context("construct endpoint URL")
}

pub fn resolve_direct_login_token(arg_token: Option<&str>) -> Result<Option<String>> {
    let resolved = oath::client::resolve_direct_token(WARP_APP, arg_token)?;
    Ok(resolved.filter(|t| !t.trim().is_empty()))
}

pub async fn run_web_login(base_url: &Url) -> Result<MintedTokenResponse> {
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .context("bind loopback callback listener")?;
    let port = listener.local_addr()?.port();

    let mut state_bytes = [0u8; 24];
    rand::rng().fill(&mut state_bytes);
    let expected_state = B64URL.encode(state_bytes);

    let callback = format!("http://127.0.0.1:{port}/callback");
    let mut login_url = endpoint_url(base_url, "/api/v1/auth/cli-login")?;
    login_url
        .query_pairs_mut()
        .append_pair("callback", &callback)
        .append_pair("state", &expected_state);

    eprintln!("Open this URL in your browser to authenticate:\n  {login_url}");
    let _ = std::process::Command::new("xdg-open")
        .arg(login_url.as_str())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();

    let (code, got_state) =
        tokio::time::timeout(Duration::from_secs(300), accept_loopback_callback(listener))
            .await
            .context("timed out waiting for browser callback")??;

    if expected_state
        .as_bytes()
        .ct_eq(got_state.as_bytes())
        .unwrap_u8()
        != 1
    {
        bail!("callback state mismatch");
    }

    let client = build_http_client()?;
    let exchange_url = endpoint_url(base_url, "/api/v1/auth/cli-exchange")?;
    let resp = client
        .post(exchange_url)
        .json(&serde_json::json!({ "code": code, "state": expected_state }))
        .send()
        .await
        .context("POST /api/v1/auth/cli-exchange")?;
    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        bail!("cli-exchange failed ({status}): {text}");
    }
    resp.json::<MintedTokenResponse>()
        .await
        .context("parse cli-exchange response")
}

pub async fn accept_loopback_callback(listener: TcpListener) -> Result<(String, String)> {
    const MAX_REQ_BYTES: usize = 8192;
    const CONN_READ_TIMEOUT: Duration = Duration::from_secs(5);

    loop {
        let (mut stream, _) = listener.accept().await.context("accept callback")?;
        let deadline = tokio::time::Instant::now() + CONN_READ_TIMEOUT;
        let mut buf = Vec::with_capacity(1024);
        let mut tmp = [0u8; 1024];
        let mut read_ok = true;

        while buf.len() < MAX_REQ_BYTES {
            let max_chunk = (MAX_REQ_BYTES - buf.len()).min(tmp.len());
            match tokio::time::timeout_at(deadline, stream.read(&mut tmp[..max_chunk])).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                Ok(Err(_)) | Err(_) => {
                    read_ok = false;
                    break;
                }
            }
        }

        if !read_ok || buf.is_empty() {
            let _ = stream.shutdown().await;
            continue;
        }

        let Ok(req_text) = std::str::from_utf8(&buf) else {
            let _ = stream
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            let _ = stream.shutdown().await;
            continue;
        };
        let first_line = req_text.lines().next().unwrap_or_default();
        let mut parts = first_line.split_whitespace();
        let method = parts.next().unwrap_or_default();
        let Some(target) = parts.next() else {
            let _ = stream
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            let _ = stream.shutdown().await;
            continue;
        };
        let Ok(parsed) = Url::parse(&format!("http://127.0.0.1{target}")) else {
            let _ = stream
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            let _ = stream.shutdown().await;
            continue;
        };

        if method != "GET" || parsed.path() != "/callback" {
            let _ = stream
                .write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            let _ = stream.shutdown().await;
            continue;
        }

        let mut code = None;
        let mut state = None;
        for (k, v) in parsed.query_pairs() {
            if k == "code" {
                code = Some(v.into_owned());
            } else if k == "state" {
                state = Some(v.into_owned());
            }
        }

        let (Some(code), Some(state)) = (code, state) else {
            let _ = stream
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            let _ = stream.shutdown().await;
            continue;
        };

        let body = "<html><body><h1>Warp login complete</h1><p>You may close this window.</p></body></html>";
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(reply.as_bytes()).await;
        let _ = stream.shutdown().await;
        return Ok((code, state));
    }
}

pub fn validate_ssh_challenge(ch: &SshChallengeResponse) -> Result<()> {
    if ch.namespace != crate::server::control::user_auth::SSH_LOGIN_NAMESPACE {
        bail!(
            "refusing to sign SSH challenge with unexpected namespace {:?}",
            ch.namespace
        );
    }
    if ch.challenge.len() != 64 || !ch.challenge.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("refusing to sign malformed SSH challenge payload");
    }
    Ok(())
}

pub async fn run_ssh_login(
    base_url: &Url,
    identity: Option<&Path>,
    username: Option<&str>,
) -> Result<MintedTokenResponse> {
    let key_path = resolve_ssh_identity(identity)?;
    let public_key = read_ssh_public_key(&key_path)?;

    let client = build_http_client()?;
    let challenge_url = endpoint_url(base_url, "/api/v1/auth/ssh/challenge")?;
    let body = serde_json::json!({ "username": username });
    let resp = client
        .post(challenge_url)
        .json(&body)
        .send()
        .await
        .context("POST /api/v1/auth/ssh/challenge")?;
    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        bail!("ssh challenge failed ({status}): {text}");
    }
    let ch: SshChallengeResponse = resp.json().await.context("parse ssh challenge")?;
    validate_ssh_challenge(&ch)?;

    let signature = sign_ssh_challenge(&key_path, &ch.namespace, &ch.challenge)?;

    let verify_url = endpoint_url(base_url, "/api/v1/auth/ssh/verify")?;
    let verify_resp = client
        .post(verify_url)
        .json(&serde_json::json!({
            "challenge_id": ch.challenge_id,
            "public_key": public_key,
            "signature": signature,
        }))
        .send()
        .await
        .context("POST /api/v1/auth/ssh/verify")?;
    if !verify_resp.status().is_success() {
        let status = verify_resp.status();
        let text = verify_resp.text().await.unwrap_or_default();
        bail!("ssh verify failed ({status}): {text}");
    }
    verify_resp
        .json::<MintedTokenResponse>()
        .await
        .context("parse ssh verify response")
}

fn resolve_ssh_identity(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(p) = explicit {
        if !p.exists() {
            bail!("SSH identity file not found: {}", p.display());
        }
        return Ok(p.to_path_buf());
    }
    oath::client::default_ssh_key_path()
}

fn read_ssh_public_key(private_key_path: &Path) -> Result<String> {
    let pub_path = PathBuf::from(format!("{}.pub", private_key_path.display()));
    if pub_path.is_file() {
        let text = std::fs::read_to_string(&pub_path)
            .with_context(|| format!("read {}", pub_path.display()))?;
        let trimmed = text.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }
    let out = std::process::Command::new("ssh-keygen")
        .arg("-y")
        .arg("-f")
        .arg(private_key_path)
        .output()
        .context("run ssh-keygen -y to derive public key")?;
    if !out.status.success() {
        bail!(
            "ssh-keygen -y failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let pubkey = String::from_utf8(out.stdout)
        .context("non-UTF8 ssh-keygen output")?
        .trim()
        .to_string();
    if pubkey.is_empty() {
        bail!("ssh-keygen -y produced empty public key");
    }
    Ok(pubkey)
}

pub fn sign_ssh_challenge(identity: &Path, namespace: &str, challenge: &str) -> Result<String> {
    let mut child = std::process::Command::new("ssh-keygen")
        .arg("-Y")
        .arg("sign")
        .arg("-f")
        .arg(identity)
        .arg("-n")
        .arg(namespace)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .context("spawn ssh-keygen -Y sign")?;
    {
        let stdin = child.stdin.as_mut().context("open ssh-keygen stdin")?;
        stdin.write_all(challenge.as_bytes())?;
    }
    let out = child.wait_with_output().context("wait for ssh-keygen")?;
    if !out.status.success() {
        bail!(
            "ssh-keygen -Y sign failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let sig = String::from_utf8(out.stdout).context("non-UTF8 ssh signature")?;
    if !sig.contains("BEGIN SSH SIGNATURE") {
        bail!("unexpected ssh-keygen -Y sign output");
    }
    Ok(sig)
}

pub fn save_server_login(
    ctx: &ClientContext,
    name: &str,
    url: &Url,
    token: Option<String>,
    insecure_http: bool,
    set_default: bool,
) -> Result<PathBuf> {
    let cfg_path = resolve_config_path(ctx.config_path.as_deref())?;
    let mut cfg = ClientConfig::load(&cfg_path)?;
    cfg.servers.insert(
        name.to_string(),
        ServerProfile {
            url: url.clone(),
            token,
            token_file: None,
            insecure_http,
        },
    );
    if set_default || cfg.default_server.is_none() {
        cfg.default_server = Some(name.to_string());
    }
    save_client_config(&cfg, &cfg_path)?;
    Ok(cfg_path)
}

pub fn run_use_server(ctx: &ClientContext, name: &str) -> Result<()> {
    let cfg_path = resolve_config_path(ctx.config_path.as_deref())?;
    let mut cfg = ClientConfig::load(&cfg_path)?;
    cfg.set_default(name).with_context(|| {
        format!(
            "server {name:?} is not configured in {}",
            cfg_path.display()
        )
    })?;
    save_client_config(&cfg, &cfg_path)?;
    println!("default server set to {name}");
    Ok(())
}

pub async fn run_whoami(ctx: &ClientContext, json: bool) -> Result<()> {
    let resolved = resolve_server(ctx, false)?;
    let client = build_http_client()?;
    let url = endpoint_url(&resolved.url, "/api/v1/auth/whoami")?;
    let mut req = client.get(url);
    if let Some(tok) = &resolved.token {
        req = req.header(AUTHORIZATION, format!("Bearer {tok}"));
    }
    let resp = req.send().await.context("GET /api/v1/auth/whoami")?;
    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        return Err(anyhow!("whoami failed ({status}): {text}"));
    }
    let who: WhoamiResponse = resp.json().await.context("parse whoami response")?;
    if json {
        println!("{}", serde_json::to_string_pretty(&who)?);
    } else {
        println!("subject: {}", who.sub);
        println!("admin:   {}", who.admin);
        println!("method:  {}", who.auth_method);
        println!("service: {}", who.service);
    }
    Ok(())
}

pub async fn run_ssh_key_add(
    ctx: &ClientContext,
    name: &str,
    pubkey_path: &str,
    json: bool,
) -> Result<()> {
    let resolved = resolve_server(ctx, false)?;
    let public_key = if pubkey_path == "-" {
        let mut buf = String::new();
        std::io::stdin()
            .lock()
            .read_line(&mut buf)
            .context("read public key from stdin")?;
        buf.trim().to_string()
    } else {
        std::fs::read_to_string(pubkey_path)
            .with_context(|| format!("read public key {pubkey_path}"))?
            .trim()
            .to_string()
    };
    if public_key.is_empty() {
        bail!("public key is empty");
    }

    let client = build_http_client()?;
    let url = endpoint_url(&resolved.url, "/api/v1/auth/ssh-keys")?;
    let mut req = client
        .post(url)
        .json(&serde_json::json!({ "name": name, "public_key": public_key }));
    if let Some(tok) = &resolved.token {
        req = req.header(AUTHORIZATION, format!("Bearer {tok}"));
    }
    let resp = req.send().await.context("POST /api/v1/auth/ssh-keys")?;
    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        bail!("ssh-key add failed ({status}): {text}");
    }
    let created: SshKeyCreatedResponse = resp.json().await.context("parse ssh-key response")?;
    if json {
        println!("{}", serde_json::to_string_pretty(&created)?);
    } else {
        println!(
            "added ssh key {} ({}) {} for {}",
            created.name, created.id, created.fingerprint, created.subject
        );
    }
    Ok(())
}

pub async fn run_ssh_key_list(
    ctx: &ClientContext,
    subject: Option<&str>,
    json: bool,
) -> Result<()> {
    let resolved = resolve_server(ctx, false)?;
    let client = build_http_client()?;
    let mut url = endpoint_url(&resolved.url, "/api/v1/auth/ssh-keys")?;
    if let Some(sub) = subject {
        url.query_pairs_mut().append_pair("subject", sub);
    }
    let mut req = client.get(url);
    if let Some(tok) = &resolved.token {
        req = req.header(AUTHORIZATION, format!("Bearer {tok}"));
    }
    let resp = req.send().await.context("GET /api/v1/auth/ssh-keys")?;
    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        bail!("ssh-key list failed ({status}): {text}");
    }
    let keys: Vec<SshKeySummary> = resp.json().await.context("parse ssh-key list")?;
    if json {
        println!("{}", serde_json::to_string_pretty(&keys)?);
    } else if keys.is_empty() {
        println!("no SSH keys registered");
    } else {
        for k in &keys {
            println!("{}\t{}\t{}\t{}", k.id, k.subject, k.name, k.fingerprint);
        }
    }
    Ok(())
}

pub async fn run_ssh_key_revoke(ctx: &ClientContext, id: &str, json: bool) -> Result<()> {
    let key_id = uuid::Uuid::parse_str(id).with_context(|| format!("invalid SSH key id {id:?}"))?;
    let resolved = resolve_server(ctx, false)?;
    let client = build_http_client()?;
    let url = endpoint_url(&resolved.url, &format!("/api/v1/auth/ssh-keys/{key_id}"))?;
    let mut req = client.delete(url);
    if let Some(tok) = &resolved.token {
        req = req.header(AUTHORIZATION, format!("Bearer {tok}"));
    }
    let resp = req.send().await.context("DELETE /api/v1/auth/ssh-keys")?;
    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        bail!("ssh-key revoke failed ({status}): {text}");
    }
    let body: serde_json::Value = resp
        .json()
        .await
        .unwrap_or_else(|_| serde_json::json!({ "deleted": id }));
    if json {
        println!("{}", serde_json::to_string_pretty(&body)?);
    } else {
        println!("revoked ssh key {id}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpStream;

    #[test]
    fn warp_url_override_never_leaks_token_cross_origin() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let ctx = ClientContext {
            config_path: Some(cfg_path),
            server: None,
        };
        let u = validate_server_url("https://prod.example.com/", false).unwrap();
        save_server_login(&ctx, "prod", &u, Some("prod-secret".into()), false, true).unwrap();

        let cross =
            resolve_server_with_env(&ctx, false, Some("https://evil.example.com/"), None).unwrap();
        assert!(cross.token.is_none());

        let diff_port =
            resolve_server_with_env(&ctx, false, Some("https://prod.example.com:8443/"), None)
                .unwrap();
        assert!(diff_port.token.is_none());

        let same = resolve_server_with_env(&ctx, false, Some("https://prod.example.com/api"), None)
            .unwrap();
        assert_eq!(same.token.as_deref(), Some("prod-secret"));

        let explicit = resolve_server_with_env(
            &ctx,
            false,
            Some("https://evil.example.com/"),
            Some("explicit-tok"),
        )
        .unwrap();
        assert_eq!(explicit.token.as_deref(), Some("explicit-tok"));
    }

    #[test]
    fn validate_ssh_challenge_rejects_oracle_inputs() {
        let valid = SshChallengeResponse {
            challenge_id: "id-1".into(),
            challenge: "a".repeat(64),
            namespace: crate::server::control::user_auth::SSH_LOGIN_NAMESPACE.into(),
            expires_in: 60,
        };
        assert!(validate_ssh_challenge(&valid).is_ok());

        let bad_ns = SshChallengeResponse {
            namespace: "git".into(),
            ..valid.clone()
        };
        assert!(validate_ssh_challenge(&bad_ns).is_err());

        let bad_len = SshChallengeResponse {
            challenge: "a".repeat(32),
            ..valid.clone()
        };
        assert!(validate_ssh_challenge(&bad_len).is_err());

        let bad_chars = SshChallengeResponse {
            challenge: format!("{}z", "a".repeat(63)),
            ..valid
        };
        assert!(validate_ssh_challenge(&bad_chars).is_err());
    }

    #[tokio::test]
    async fn loopback_callback_ignores_favicon_then_accepts_callback() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(accept_loopback_callback(listener));

        let mut s1 = TcpStream::connect(addr).await.unwrap();
        s1.write_all(b"GET /favicon.ico HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .unwrap();
        let mut r1 = String::new();
        s1.read_to_string(&mut r1).await.unwrap();
        assert!(r1.starts_with("HTTP/1.1 404"));

        let mut s2 = TcpStream::connect(addr).await.unwrap();
        s2.write_all(b"GET /callback?code=c123&state=s456 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .unwrap();
        let mut r2 = String::new();
        s2.read_to_string(&mut r2).await.unwrap();
        assert!(r2.starts_with("HTTP/1.1 200"));
        assert!(r2.contains("Cache-Control: no-store"));

        let (code, state) = task.await.unwrap().unwrap();
        assert_eq!(code, "c123");
        assert_eq!(state, "s456");
    }

    #[tokio::test]
    async fn ssh_key_revoke_rejects_non_uuid_id() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = ClientContext {
            config_path: Some(dir.path().join("config.toml")),
            server: None,
        };
        assert!(run_ssh_key_revoke(&ctx, "../whoami", false).await.is_err());
        assert!(run_ssh_key_revoke(&ctx, "not-a-uuid", false).await.is_err());
    }
}
