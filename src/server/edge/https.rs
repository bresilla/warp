//! Public HTTPS listener - TLS terminate by SNI, reverse-tunnel splice to agent.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use arc_swap::ArcSwap;
use argon2::{Argon2, PasswordHash, PasswordVerifier};
use axum::http::header::{
    ACCEPT, AUTHORIZATION, CONNECTION, COOKIE, HOST, HeaderName, HeaderValue, LOCATION,
    TRANSFER_ENCODING,
};
use axum::http::{
    HeaderMap, Request as HttpRequest, Response as HttpResponse, StatusCode, Version,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoHttpBuilder;
use oath::config::load_secret_file;
use oath::proxy::parse_bearer_header;
use oath::token::TokenVerifier;
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use zeroize::Zeroizing;

const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_PROXY_BODY_BYTES: usize = 64 * 1024 * 1024;
const HTTP_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONCURRENT_HTTPS: usize = 2048;

const UNTRUSTED_IDENTITY_HEADERS: &[&str] = &[
    "x-forwarded-preferred-username",
    "x-forwarded-user",
    "x-forwarded-groups",
    "x-proxy-secret",
];

use crate::server::edge::agent_accept::AuthStore;
use crate::server::edge::control::ControlClient;
use crate::server::edge::metrics::EdgeMetrics;
use crate::server::edge::registry::TunnelRegistry;
use crate::server::edge::transport::{AgentStream, AgentTransport};

#[derive(Clone)]
pub struct SharedTlsAcceptor {
    inner: Arc<ArcSwap<TlsAcceptor>>,
}

impl SharedTlsAcceptor {
    pub fn new(acceptor: TlsAcceptor) -> Self {
        Self {
            inner: Arc::new(ArcSwap::from_pointee(acceptor)),
        }
    }

    pub fn current(&self) -> Arc<TlsAcceptor> {
        self.inner.load_full()
    }

    pub fn swap(&self, acceptor: TlsAcceptor) {
        self.inner.store(Arc::new(acceptor));
    }
}

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ForwardAuthConfig {
    pub url: String,
    #[serde(default)]
    pub copy_headers: Vec<String>,
    #[serde(default)]
    pub shared_secret_file: Option<PathBuf>,
    #[serde(default)]
    pub login_redirect: Option<String>,
}

pub struct LoadedForwardAuth {
    pub url: String,
    pub copy_headers: Vec<HeaderName>,
    pub shared_secret: Option<Zeroizing<String>>,
    pub login_redirect: Option<String>,
    client: reqwest::Client,
}

impl std::fmt::Debug for LoadedForwardAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoadedForwardAuth")
            .field("url", &self.url)
            .field("copy_headers", &self.copy_headers)
            .field("shared_secret", &self.shared_secret.is_some())
            .field("login_redirect", &self.login_redirect)
            .finish()
    }
}

impl LoadedForwardAuth {
    pub fn from_config(cfg: &ForwardAuthConfig) -> anyhow::Result<Self> {
        let shared_secret = match cfg.shared_secret_file.as_deref() {
            Some(p) => Some(load_secret_file(p, "forward-auth shared-secret-file")?),
            None => None,
        };
        Self::from_parts(
            cfg.url.clone(),
            &cfg.copy_headers,
            shared_secret,
            cfg.login_redirect.clone(),
        )
    }

    pub fn from_parts(
        url: String,
        copy_headers: &[String],
        shared_secret: Option<Zeroizing<String>>,
        login_redirect: Option<String>,
    ) -> anyhow::Result<Self> {
        let trimmed = url.trim();
        if !trimmed.starts_with("http://") && !trimmed.starts_with("https://") {
            bail!("forward_auth.url must start with http:// or https://");
        }
        let mut parsed_headers = Vec::with_capacity(copy_headers.len());
        for raw in copy_headers {
            let name = raw.trim();
            if name.is_empty() {
                continue;
            }
            parsed_headers.push(
                HeaderName::from_bytes(name.as_bytes())
                    .with_context(|| format!("invalid forward_auth copy header {name:?}"))?,
            );
        }
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()
            .context("build forward_auth HTTP client")?;
        Ok(Self {
            url: trimmed.to_string(),
            copy_headers: parsed_headers,
            shared_secret,
            login_redirect: login_redirect
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            client,
        })
    }
}

#[derive(Clone, Default)]
pub struct EdgeProxyAuth {
    pub forward_auth: Option<Arc<LoadedForwardAuth>>,
    pub token_verifier: Option<Arc<TokenVerifier>>,
    pub jwks_url: Option<String>,
}

impl EdgeProxyAuth {
    pub fn is_http_proxy_enabled(&self) -> bool {
        self.forward_auth.is_some() || self.token_verifier.is_some()
    }
}

pub async fn serve_https(
    bind: SocketAddr,
    acceptor: SharedTlsAcceptor,
    registry: TunnelRegistry,
    auth: AuthStore,
    control: Option<ControlClient>,
    proxy_auth: EdgeProxyAuth,
    metrics: EdgeMetrics,
) -> anyhow::Result<()> {
    let listener = TcpListener::bind(bind)
        .await
        .with_context(|| format!("bind HTTPS {bind}"))?;
    tracing::info!(
        %bind,
        http_proxy = proxy_auth.is_http_proxy_enabled(),
        "HTTPS listener ready"
    );

    let sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_HTTPS));
    loop {
        let (tcp, peer) = listener.accept().await?;
        let Ok(permit) = sem.clone().try_acquire_owned() else {
            tracing::warn!(%peer, "HTTPS connection limit reached; dropping");
            metrics.forward_failure("max_connections");
            drop(tcp);
            continue;
        };
        let acceptor = acceptor.current();
        let registry = registry.clone();
        let auth = auth.clone();
        let control = control.clone();
        let proxy_auth = proxy_auth.clone();
        let metrics = metrics.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(e) = handle_https_client(
                tcp, peer, acceptor, registry, auth, control, proxy_auth, metrics,
            )
            .await
            {
                tracing::debug!(?e, %peer, "HTTPS session ended");
            }
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_https_client(
    tcp: TcpStream,
    peer: SocketAddr,
    acceptor: Arc<TlsAcceptor>,
    registry: TunnelRegistry,
    auth: AuthStore,
    control: Option<ControlClient>,
    proxy_auth: EdgeProxyAuth,
    metrics: EdgeMetrics,
) -> anyhow::Result<()> {
    metrics.http_request();
    metrics.active_connections_inc();
    let _guard = ConnectionGuard(metrics.clone());

    let started = Instant::now();
    let mut tls = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(tcp))
        .await
        .context("TLS handshake timeout")?
        .context("TLS handshake")?;
    let host = extract_server_name(&tls)
        .with_context(|| format!("client {peer} sent no SNI - cannot route tunnel"))?;

    let slot = match registry.get(&host) {
        Some(s) => s,
        None => {
            metrics.forward_failure("no_tunnel");
            bail!("no tunnel for host {host}");
        }
    };
    let transport = {
        let guard = slot.transport.lock();
        match guard.clone() {
            Some(t) => t,
            None => {
                metrics.forward_failure("not_connected");
                bail!("tunnel for {host} not connected");
            }
        }
    };

    let tunnel_auth = auth.get(&slot.subdomain);
    if control.is_some() && tunnel_auth.is_none() {
        metrics.forward_failure("no_auth_metadata");
        let body = "Not Found\n";
        let resp = format!(
            "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = tls.write_all(resp.as_bytes()).await;
        let _ = tls.shutdown().await;
        bail!("missing auth metadata for tunnel {}", slot.subdomain);
    }

    let tunnel_fa = tunnel_auth.as_ref().and_then(|t| t.forward_auth.clone());
    let tunnel_http_proxy = tunnel_auth.as_ref().is_some_and(|t| t.http_proxy);
    let effective_proxy_auth = EdgeProxyAuth {
        forward_auth: tunnel_fa.or_else(|| proxy_auth.forward_auth.clone()),
        token_verifier: proxy_auth.token_verifier.clone(),
        jwks_url: proxy_auth.jwks_url.clone(),
    };

    if effective_proxy_auth.is_http_proxy_enabled() || tunnel_http_proxy {
        return serve_http_reverse_proxy(
            tls,
            peer,
            host,
            slot.tunnel_id.clone(),
            transport,
            effective_proxy_auth,
            control,
            metrics,
        )
        .await;
    }

    let basic_user = tunnel_auth
        .as_ref()
        .and_then(|t| t.basic_auth_user.as_deref());
    let basic_hash = tunnel_auth
        .as_ref()
        .and_then(|t| t.basic_auth_password_hash.as_deref());

    let (mut tls_read, mut tls_write) = tokio::io::split(tls);
    let peek = read_http_head(
        &mut tls_read,
        MAX_HTTP_HEADER_BYTES,
        HTTP_HEADER_READ_TIMEOUT,
    )
    .await?;
    let request = if peek.is_empty() {
        None
    } else {
        parse_http_request_line(&peek)
    };

    let tunnel_id = slot.tunnel_id.clone();
    let source_ip = peer.ip().to_string();

    if let (Some(user), Some(hash)) = (basic_user, basic_hash)
        && (peek.is_empty() || !verify_basic_auth(&peek, user, hash).await)
    {
        let body = "Unauthorized\n";
        let resp = format!(
            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"Warp\"\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        tls_write.write_all(resp.as_bytes()).await?;
        tls_write.shutdown().await.ok();
        if let Some(ref client) = control
            && let Some((method, path)) = request
        {
            let latency_ms = started.elapsed().as_millis().min(i32::MAX as u128) as i32;
            client.spawn_traffic_log(
                tunnel_id,
                method,
                path,
                401,
                latency_ms,
                Some(source_ip),
                None,
            );
        }
        return Ok(());
    }

    let stream = match transport.open_raw().await {
        Ok(s) => s,
        Err(e) => {
            metrics.forward_failure("open_stream");
            return Err(e).context("open bi to agent");
        }
    };
    tracing::debug!(%host, %peer, "proxying to agent");

    let bytes = splice_tls_to_agent(tls_read, tls_write, peek, stream, &metrics).await?;

    if let Some(ref client) = control {
        client.record_bytes(&tunnel_id, bytes);
        if let Some((method, path)) = request {
            let latency_ms = started.elapsed().as_millis().min(i32::MAX as u128) as i32;
            client.spawn_traffic_log(
                tunnel_id,
                method,
                path,
                0,
                latency_ms,
                Some(source_ip),
                None,
            );
        }
    }
    Ok(())
}

struct AgentIo(AgentStream);

impl AsyncRead for AgentIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for AgentIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.0.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.0.send), cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.0.send), cx)
    }
}

pub fn sanitize_and_set_forwarding_headers(
    headers: &mut HeaderMap,
    peer_ip: IpAddr,
    host: &str,
    method: &str,
    uri: &str,
    extra_strip: &[HeaderName],
) {
    for name in UNTRUSTED_IDENTITY_HEADERS {
        headers.remove(*name);
    }
    for name in extra_strip {
        headers.remove(name);
    }
    if let Ok(v) = HeaderValue::from_str(&peer_ip.to_canonical().to_string()) {
        headers.insert(HeaderName::from_static("x-forwarded-for"), v);
    }
    headers.insert(
        HeaderName::from_static("x-forwarded-proto"),
        HeaderValue::from_static("https"),
    );
    if let Ok(v) = HeaderValue::from_str(host) {
        headers.insert(HeaderName::from_static("x-forwarded-host"), v);
    }
    if let Ok(v) = HeaderValue::from_str(method) {
        headers.insert(HeaderName::from_static("x-forwarded-method"), v);
    }
    if let Ok(v) = HeaderValue::from_str(uri) {
        headers.insert(HeaderName::from_static("x-forwarded-uri"), v);
    }
}

fn plain_response(status: StatusCode, body: &'static str) -> HttpResponse<Full<Bytes>> {
    HttpResponse::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .body(Full::new(Bytes::from_static(body.as_bytes())))
        .expect("static HTTP response")
}

pub async fn evaluate_proxy_auth(
    proxy_auth: &EdgeProxyAuth,
    req_headers: &mut HeaderMap,
    peer_ip: IpAddr,
    host: &str,
    method: &str,
    uri: &str,
) -> Result<(), Box<HttpResponse<Full<Bytes>>>> {
    let extra_strip: &[HeaderName] = proxy_auth
        .forward_auth
        .as_deref()
        .map(|fa| fa.copy_headers.as_slice())
        .unwrap_or(&[]);
    sanitize_and_set_forwarding_headers(req_headers, peer_ip, host, method, uri, extra_strip);

    if let Some(ref verifier) = proxy_auth.token_verifier
        && let Some(bearer_res) = parse_bearer_header(req_headers)
    {
        match bearer_res.ok().and_then(|tok| verifier.verify(tok).ok()) {
            Some(claims) => {
                if let Ok(v) = HeaderValue::from_str(&claims.sub) {
                    req_headers.insert(
                        HeaderName::from_static("x-forwarded-preferred-username"),
                        v.clone(),
                    );
                    req_headers.insert(HeaderName::from_static("x-forwarded-user"), v);
                }
                if claims.servworks.admin {
                    req_headers.insert(
                        HeaderName::from_static("x-forwarded-groups"),
                        HeaderValue::from_static("servworks_admins"),
                    );
                }
                if let Some(ref fa) = proxy_auth.forward_auth
                    && let Some(ref secret) = fa.shared_secret
                    && let Ok(v) = HeaderValue::from_str(secret.as_str())
                {
                    req_headers.insert(HeaderName::from_static("x-proxy-secret"), v);
                }
                return Ok(());
            }
            None if proxy_auth.forward_auth.is_none() => {
                return Err(Box::new(plain_response(
                    StatusCode::UNAUTHORIZED,
                    "Unauthorized\n",
                )));
            }
            None => {}
        }
    }

    let Some(ref fa) = proxy_auth.forward_auth else {
        if proxy_auth.token_verifier.is_some() {
            return Err(Box::new(plain_response(
                StatusCode::UNAUTHORIZED,
                "Unauthorized\n",
            )));
        }
        return Ok(());
    };

    let mut auth_req = fa.client.get(&fa.url);
    for hdr_name in [
        COOKIE,
        AUTHORIZATION,
        ACCEPT,
        HeaderName::from_static("x-forwarded-for"),
        HeaderName::from_static("x-forwarded-proto"),
        HeaderName::from_static("x-forwarded-host"),
        HeaderName::from_static("x-forwarded-method"),
        HeaderName::from_static("x-forwarded-uri"),
    ] {
        for val in req_headers.get_all(&hdr_name) {
            auth_req = auth_req.header(&hdr_name, val);
        }
    }

    let auth_resp = match auth_req.send().await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(?e, url = %fa.url, "forward_auth upstream request failed");
            return Err(Box::new(plain_response(
                StatusCode::BAD_GATEWAY,
                "Bad Gateway (auth service unreachable)\n",
            )));
        }
    };

    let status = auth_resp.status();
    if status.is_success() {
        for name in &fa.copy_headers {
            for val in auth_resp.headers().get_all(name) {
                req_headers.append(name.clone(), val.clone());
            }
        }
        if let Some(ref secret) = fa.shared_secret
            && !req_headers.contains_key("x-proxy-secret")
            && let Ok(v) = HeaderValue::from_str(secret.as_str())
        {
            req_headers.insert(HeaderName::from_static("x-proxy-secret"), v);
        }
        return Ok(());
    }

    if status == StatusCode::UNAUTHORIZED
        && let Some(ref login_redirect) = fa.login_redirect
        && req_headers
            .get(ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|a| a.contains("text/html"))
        && let Ok(loc) = HeaderValue::from_str(login_redirect)
    {
        return Err(Box::new(
            HttpResponse::builder()
                .status(StatusCode::FOUND)
                .header(LOCATION, loc)
                .body(Full::new(Bytes::new()))
                .expect("redirect response"),
        ));
    }

    if status.is_redirection()
        || status == StatusCode::UNAUTHORIZED
        || status == StatusCode::FORBIDDEN
    {
        let resp_headers = auth_resp.headers().clone();
        let body_bytes = auth_resp.bytes().await.unwrap_or_default();
        let mut builder = HttpResponse::builder().status(status);
        for (k, v) in &resp_headers {
            if k == TRANSFER_ENCODING || k == CONNECTION {
                continue;
            }
            builder = builder.header(k, v);
        }
        let resp = builder
            .body(Full::new(body_bytes))
            .unwrap_or_else(|_| plain_response(status, "Auth rejected\n"));
        return Err(Box::new(resp));
    }

    Err(Box::new(plain_response(
        StatusCode::BAD_GATEWAY,
        "Bad Gateway (unexpected auth status)\n",
    )))
}

pub async fn forward_http_request_over_io<IO>(
    upstream_io: IO,
    mut req: HttpRequest<Full<Bytes>>,
    host: &str,
) -> anyhow::Result<HttpResponse<Full<Bytes>>>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    *req.version_mut() = Version::HTTP_11;
    if !req.headers().contains_key(HOST)
        && let Ok(hv) = HeaderValue::from_str(host)
    {
        req.headers_mut().insert(HOST, hv);
    }
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(upstream_io))
        .await
        .context("upstream HTTP/1.1 handshake")?;
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            tracing::debug!(?e, "upstream HTTP connection ended");
        }
    });
    let resp = sender
        .send_request(req)
        .await
        .context("forward request to upstream")?;
    let (parts, body) = resp.into_parts();
    let bytes = body
        .collect()
        .await
        .context("read upstream response body")?
        .to_bytes();
    Ok(HttpResponse::from_parts(parts, Full::new(bytes)))
}

#[allow(clippy::too_many_arguments)]
async fn serve_http_reverse_proxy(
    tls: TlsStream<TcpStream>,
    peer: SocketAddr,
    host: String,
    tunnel_id: String,
    transport: Arc<dyn AgentTransport>,
    proxy_auth: EdgeProxyAuth,
    control: Option<ControlClient>,
    metrics: EdgeMetrics,
) -> anyhow::Result<()> {
    let io = TokioIo::new(tls);
    let svc = service_fn(move |req: HttpRequest<Incoming>| {
        let host = host.clone();
        let tunnel_id = tunnel_id.clone();
        let transport = transport.clone();
        let proxy_auth = proxy_auth.clone();
        let control = control.clone();
        let metrics = metrics.clone();
        async move {
            let started = Instant::now();
            let method = req.method().as_str().to_string();
            let uri = req.uri().to_string();
            let path = req.uri().path().to_string();

            let (mut parts, body) = req.into_parts();
            let req_bytes = match Limited::new(body, MAX_PROXY_BODY_BYTES).collect().await {
                Ok(c) => c.to_bytes(),
                Err(e) if e.downcast_ref::<LengthLimitError>().is_some() => {
                    return Ok::<_, hyper::Error>(plain_response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "Payload Too Large\n",
                    ));
                }
                Err(_) => {
                    return Ok::<_, hyper::Error>(plain_response(
                        StatusCode::BAD_REQUEST,
                        "Bad Request\n",
                    ));
                }
            };

            let effective_host = parts
                .headers
                .get(HOST)
                .and_then(|v| v.to_str().ok())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&host)
                .to_string();

            if let Err(auth_resp) = evaluate_proxy_auth(
                &proxy_auth,
                &mut parts.headers,
                peer.ip(),
                &effective_host,
                &method,
                &uri,
            )
            .await
            {
                let status = auth_resp.status().as_u16() as i32;
                if let Some(ref client) = control {
                    let latency_ms = started.elapsed().as_millis().min(i32::MAX as u128) as i32;
                    client.spawn_traffic_log(
                        tunnel_id,
                        method,
                        path,
                        status,
                        latency_ms,
                        Some(peer.ip().to_string()),
                        None,
                    );
                }
                return Ok(*auth_resp);
            }

            let upstream_stream = match transport.open_raw().await {
                Ok(s) => s,
                Err(e) => {
                    metrics.forward_failure("open_stream");
                    tracing::debug!(?e, "open upstream stream failed");
                    return Ok(plain_response(StatusCode::BAD_GATEWAY, "Bad Gateway\n"));
                }
            };

            let out_req = HttpRequest::from_parts(parts, Full::new(req_bytes));
            match forward_http_request_over_io(AgentIo(upstream_stream), out_req, &effective_host)
                .await
            {
                Ok(resp) => {
                    let status = resp.status().as_u16() as i32;
                    if let Some(ref client) = control {
                        let latency_ms = started.elapsed().as_millis().min(i32::MAX as u128) as i32;
                        client.spawn_traffic_log(
                            tunnel_id,
                            method,
                            path,
                            status,
                            latency_ms,
                            Some(peer.ip().to_string()),
                            None,
                        );
                    }
                    Ok(resp)
                }
                Err(e) => {
                    metrics.forward_failure("http_proxy");
                    tracing::debug!(?e, "upstream HTTP proxy failed");
                    Ok(plain_response(StatusCode::BAD_GATEWAY, "Bad Gateway\n"))
                }
            }
        }
    });

    AutoHttpBuilder::new(TokioExecutor::new())
        .serve_connection(io, svc)
        .await
        .map_err(|e| anyhow::anyhow!("edge HTTP reverse proxy error: {e}"))?;
    Ok(())
}

struct ConnectionGuard(EdgeMetrics);

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.0.active_connections_dec();
    }
}

fn extract_server_name(tls: &TlsStream<TcpStream>) -> Option<String> {
    let (_, conn) = tls.get_ref();
    conn.server_name().map(|s| s.to_string())
}

async fn read_http_head<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    timeout: Duration,
) -> anyhow::Result<Vec<u8>> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = Vec::with_capacity(max_bytes.min(4096));
    let mut chunk = [0u8; 4096];

    while buf.len() < max_bytes {
        let to_read = (max_bytes - buf.len()).min(chunk.len());
        let n = tokio::time::timeout_at(deadline, reader.read(&mut chunk[..to_read]))
            .await
            .context("timed out reading HTTP request headers")??;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    Ok(buf)
}

async fn splice_tls_to_agent(
    mut tls_read: tokio::io::ReadHalf<TlsStream<TcpStream>>,
    mut tls_write: tokio::io::WriteHalf<TlsStream<TcpStream>>,
    peek: Vec<u8>,
    stream: AgentStream,
    metrics: &EdgeMetrics,
) -> anyhow::Result<u64> {
    let AgentStream { mut send, mut recv } = stream;
    let n = peek.len();
    if n > 0 {
        send.write_all(&peek).await?;
        metrics.bytes_add("tx", n as u64);
    }

    let up = async {
        let mut buf = vec![0u8; 32 * 1024];
        let mut total = 0u64;
        loop {
            let n = tls_read.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            send.write_all(&buf[..n]).await?;
            total += n as u64;
        }
        send.finish().ok();
        Ok::<_, anyhow::Error>(total)
    };
    let down = async {
        let mut buf = vec![0u8; 32 * 1024];
        let mut total = 0u64;
        while let Some(n) = recv.read(&mut buf).await? {
            tls_write.write_all(&buf[..n]).await?;
            total += n as u64;
        }
        tls_write.shutdown().await.ok();
        Ok::<_, anyhow::Error>(total)
    };
    let (a, b) = tokio::join!(up, down);
    let tx = a?;
    let rx = b?;
    metrics.bytes_add("tx", tx);
    metrics.bytes_add("rx", rx);
    Ok(n as u64 + tx + rx)
}

async fn verify_basic_auth(buf: &[u8], expected_user: &str, password_hash: &str) -> bool {
    let header = extract_header(buf, "authorization");
    let Some(value) = header else {
        return false;
    };
    let Some(encoded) = value
        .strip_prefix("Basic ")
        .or_else(|| value.strip_prefix("basic "))
    else {
        return false;
    };
    let Ok(decoded) = B64.decode(encoded.trim()) else {
        return false;
    };
    let Ok(pair) = String::from_utf8(decoded) else {
        return false;
    };
    let Some((user, password)) = pair.split_once(':') else {
        return false;
    };
    let user_matches = Sha256::digest(user.as_bytes())
        .as_slice()
        .ct_eq(Sha256::digest(expected_user.as_bytes()).as_slice())
        .unwrap_u8()
        == 1;
    let password = password.to_string();
    let hash = password_hash.to_string();
    let password_matches = tokio::task::spawn_blocking(move || {
        let Ok(parsed) = PasswordHash::new(&hash) else {
            return false;
        };
        Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok()
    })
    .await
    .unwrap_or(false);
    user_matches && password_matches
}

fn http_head_slice(buf: &[u8]) -> &[u8] {
    match buf.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(idx) => &buf[..idx],
        None => buf,
    }
}

fn extract_header<'a>(buf: &'a [u8], name: &str) -> Option<&'a str> {
    let text = std::str::from_utf8(http_head_slice(buf)).ok()?;
    let name_lower = name.to_ascii_lowercase();
    let mut found: Option<&'a str> = None;
    for line in text.lines().skip(1) {
        if line.is_empty() || line == "\r" {
            break;
        }
        let line = line.trim_end_matches('\r');
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case(&name_lower) {
            if found.is_some() {
                return None;
            }
            found = Some(v.trim());
        }
    }
    found
}

fn parse_http_request_line(buf: &[u8]) -> Option<(String, String)> {
    let text = std::str::from_utf8(http_head_slice(buf)).ok()?;
    let line = text.lines().next()?.trim();
    if line.is_empty() {
        return None;
    }
    let mut parts = line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?;
    let path = target.split('?').next().unwrap_or(target).to_string();
    if method.is_empty() || path.is_empty() {
        return None;
    }
    Some((method, path))
}

pub fn build_tls_acceptor(
    cert_pem: &str,
    key_pem: &str,
    enable_h2: bool,
) -> anyhow::Result<TlsAcceptor> {
    let mut cert_reader = std::io::Cursor::new(cert_pem.as_bytes());
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .context("parse cert PEM")?;
    if certs.is_empty() {
        bail!("no certificates in PEM");
    }
    let mut key_reader = std::io::Cursor::new(key_pem.as_bytes());
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .context("parse key PEM")?
        .context("no private key in PEM")?;

    let mut cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("rustls ServerConfig")?;
    cfg.alpn_protocols = if enable_h2 {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

/// Parse `notAfter` from the first certificate in a PEM bundle as RFC3339.
pub fn cert_valid_until(cert_pem: &str) -> Option<String> {
    let mut reader = std::io::Cursor::new(cert_pem.as_bytes());
    let cert = rustls_pemfile::certs(&mut reader).next()?.ok()?;
    let (_, parsed) = x509_parser::parse_x509_certificate(cert.as_ref()).ok()?;
    let not_after = parsed.validity().not_after;
    // Convert ASN.1 time through its Unix timestamp when possible.
    let ts = not_after.timestamp();
    jiff::Timestamp::from_second(ts)
        .ok()
        .map(|timestamp| timestamp.to_string())
}

/// Ephemeral self-signed cert for local/dev when --cert/--key are omitted.
pub fn generate_dev_cert(common_name: &str) -> anyhow::Result<(String, String)> {
    let mut params = rcgen::CertificateParams::new(vec![
        common_name.to_string(),
        "localhost".into(),
        "*.localhost".into(),
    ])?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, common_name);
    let key = rcgen::KeyPair::generate()?;
    let cert = params.self_signed(&key)?;
    Ok((cert.pem(), key.serialize_pem()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use argon2::PasswordHasher;

    #[tokio::test]
    async fn read_http_head_handles_fragmented_input_and_bounds() {
        let (mut writer, mut reader) = tokio::io::duplex(64);
        let producer = tokio::spawn(async move {
            writer.write_all(b"GET /hello ").await.unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
            writer.write_all(b"HTTP/1.1\r\nHost: a\r\n").await.unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
            writer.write_all(b"\r\nbody").await.unwrap();
        });
        let head = read_http_head(&mut reader, MAX_HTTP_HEADER_BYTES, Duration::from_secs(2))
            .await
            .unwrap();
        producer.await.unwrap();
        assert!(head.starts_with(b"GET /hello HTTP/1.1\r\nHost: a\r\n\r\n"));

        let (_w2, mut r2) = tokio::io::duplex(64);
        let timed_out =
            read_http_head(&mut r2, MAX_HTTP_HEADER_BYTES, Duration::from_millis(25)).await;
        assert!(timed_out.is_err());
    }

    #[tokio::test]
    async fn verify_basic_auth_checks_argon2_and_rejects_duplicate_headers() {
        let hash = Argon2::default()
            .hash_password(b"s3cr3t!")
            .unwrap()
            .to_string();
        let cred = B64.encode("alice:s3cr3t!");

        let ok_req = format!("GET / HTTP/1.1\r\nAuthorization: Basic {cred}\r\n\r\n");
        assert!(verify_basic_auth(ok_req.as_bytes(), "alice", &hash).await);

        let bad_pw = B64.encode("alice:wrong");
        let bad_req = format!("GET / HTTP/1.1\r\nAuthorization: Basic {bad_pw}\r\n\r\n");
        assert!(!verify_basic_auth(bad_req.as_bytes(), "alice", &hash).await);

        let dup_req = format!(
            "GET / HTTP/1.1\r\nAuthorization: Basic {cred}\r\nAuthorization: Basic {cred}\r\n\r\n"
        );
        assert!(!verify_basic_auth(dup_req.as_bytes(), "alice", &hash).await);

        let wrong_user = B64.encode("bob:s3cr3t!");
        let wrong_user_req = format!("GET / HTTP/1.1\r\nAuthorization: Basic {wrong_user}\r\n\r\n");
        assert!(!verify_basic_auth(wrong_user_req.as_bytes(), "alice", &hash).await);
    }

    #[tokio::test]
    async fn binary_body_in_first_record_passes_basic_auth_and_request_line_parsing() {
        let hash = Argon2::default()
            .hash_password(b"s3cr3t!")
            .unwrap()
            .to_string();
        let cred = B64.encode("alice:s3cr3t!");

        let mut req = format!(
            "POST /upload?bin=1 HTTP/1.1\r\nHost: app.example.com\r\nAuthorization: Basic {cred}\r\nContent-Length: 6\r\n\r\n"
        )
        .into_bytes();
        req.extend_from_slice(&[0xff, 0xfe, 0x00, 0x80, 0xc3, 0x28]);

        assert!(std::str::from_utf8(&req).is_err());
        assert_eq!(
            parse_http_request_line(&req),
            Some(("POST".to_string(), "/upload".to_string()))
        );
        assert!(verify_basic_auth(&req, "alice", &hash).await);
    }
}
