//! Public HTTPS listener - TLS terminate by SNI, reverse-tunnel splice to agent.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use argon2::{Argon2, PasswordHash, PasswordVerifier};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const HTTP_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONCURRENT_HTTPS: usize = 2048;

use crate::server::edge::agent_accept::AuthStore;
use crate::server::edge::control::ControlClient;
use crate::server::edge::metrics::EdgeMetrics;
use crate::server::edge::registry::TunnelRegistry;
use crate::server::edge::transport::AgentStream;

pub async fn serve_https(
    bind: SocketAddr,
    acceptor: TlsAcceptor,
    registry: TunnelRegistry,
    auth: AuthStore,
    control: Option<ControlClient>,
    metrics: EdgeMetrics,
) -> anyhow::Result<()> {
    let listener = TcpListener::bind(bind)
        .await
        .with_context(|| format!("bind HTTPS {bind}"))?;
    tracing::info!(%bind, "HTTPS listener ready");

    let sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_HTTPS));
    loop {
        let (tcp, peer) = listener.accept().await?;
        let Ok(permit) = sem.clone().try_acquire_owned() else {
            tracing::warn!(%peer, "HTTPS connection limit reached; dropping");
            metrics.forward_failure("max_connections");
            drop(tcp);
            continue;
        };
        let acceptor = acceptor.clone();
        let registry = registry.clone();
        let auth = auth.clone();
        let control = control.clone();
        let metrics = metrics.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(e) =
                handle_https_client(tcp, peer, acceptor, registry, auth, control, metrics).await
            {
                tracing::debug!(?e, %peer, "HTTPS session ended");
            }
        });
    }
}

async fn handle_https_client(
    tcp: TcpStream,
    peer: SocketAddr,
    acceptor: TlsAcceptor,
    registry: TunnelRegistry,
    auth: AuthStore,
    control: Option<ControlClient>,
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

pub fn build_tls_acceptor(cert_pem: &str, key_pem: &str) -> anyhow::Result<TlsAcceptor> {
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
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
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
