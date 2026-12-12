//! Accept agent QUIC connections (EDGE_ALPN) and register reverse tunnels.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use crate::server::common::EDGE_ALPN;
use crate::server::common::edge::EdgeCtrl;
use crate::server::common::{PortMapping, RedirectRule};
use anyhow::{Context, bail};
use iroh::Endpoint;
use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};

const MAX_CTRL_LINE_BYTES: u64 = 16 * 1024;

use crate::server::edge::https::LoadedForwardAuth;
use crate::server::edge::metrics::EdgeMetrics;
use crate::server::edge::registry::{TunnelRegistry, TunnelSlot};
use crate::server::edge::transport::QuicAgentTransport;

/// Spawn the edge ALPN router. Keep the returned [`Router`] alive.
pub fn spawn_acceptor(
    endpoint: Endpoint,
    registry: TunnelRegistry,
    auth_tokens: AuthStore,
    metrics: EdgeMetrics,
) -> Router {
    let handler = EdgeHandler {
        registry,
        auth: auth_tokens,
        metrics,
    };
    tracing::info!("edge QUIC acceptor started");
    Router::builder(endpoint).accept(EDGE_ALPN, handler).spawn()
}

#[derive(Clone)]
struct EdgeHandler {
    registry: TunnelRegistry,
    auth: AuthStore,
    metrics: EdgeMetrics,
}

impl fmt::Debug for EdgeHandler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EdgeHandler").finish_non_exhaustive()
    }
}

impl ProtocolHandler for EdgeHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        if let Err(e) = handle_agent(
            conn,
            self.registry.clone(),
            self.auth.clone(),
            self.metrics.clone(),
        )
        .await
        {
            tracing::debug!(?e, "agent session ended");
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct TunnelAuth {
    pub tunnel_id: String,
    pub auth_token: String,
    pub local_port: u16,
    pub protocol: String,
    pub basic_auth_user: Option<String>,
    pub basic_auth_password_hash: Option<String>,
    pub http_proxy: bool,
    pub forward_auth: Option<Arc<LoadedForwardAuth>>,
    pub redirect_rules: Vec<RedirectRule>,
    pub port_mappings: Vec<PortMapping>,
}

/// Expected auth tokens + tunnel metadata keyed by subdomain (from CP heartbeat).
#[derive(Clone, Default)]
pub struct AuthStore {
    inner: Arc<dashmap::DashMap<String, TunnelAuth>>,
    open_auth: bool,
}

fn ct_sha256_eq(a: &[u8], b: &[u8]) -> bool {
    let ha = Sha256::digest(a);
    let hb = Sha256::digest(b);
    ha.as_slice().ct_eq(hb.as_slice()).unwrap_u8() == 1
}

impl AuthStore {
    pub fn new(open_auth: bool) -> Self {
        Self {
            inner: Arc::new(dashmap::DashMap::new()),
            open_auth,
        }
    }

    pub fn insert(&self, subdomain: &str, auth: TunnelAuth) {
        self.inner.insert(subdomain.to_ascii_lowercase(), auth);
    }

    pub fn get(&self, subdomain: &str) -> Option<TunnelAuth> {
        self.inner
            .get(&subdomain.to_ascii_lowercase())
            .map(|e| e.clone())
    }

    pub fn verify(&self, subdomain: &str, token: &str) -> bool {
        match self.inner.get(&subdomain.to_ascii_lowercase()) {
            Some(expected) => ct_sha256_eq(expected.auth_token.as_bytes(), token.as_bytes()),
            None => self.open_auth && self.inner.is_empty() && token.len() >= 16,
        }
    }

    pub fn retain_subdomains(&self, keep: &[String]) {
        let keep_lower: Vec<String> = keep.iter().map(|s| s.to_ascii_lowercase()).collect();
        self.inner.retain(|k, _| keep_lower.iter().any(|x| x == k));
    }
}

async fn handle_agent(
    conn: Connection,
    registry: TunnelRegistry,
    auth: AuthStore,
    metrics: EdgeMetrics,
) -> anyhow::Result<()> {
    let (mut send, recv) = tokio::time::timeout(Duration::from_secs(15), conn.accept_bi())
        .await
        .context("accept control bi timeout")?
        .context("accept control bi")?;
    let mut reader = BufReader::new(recv);
    let line = tokio::time::timeout(Duration::from_secs(15), read_bounded_line(&mut reader))
        .await
        .context("auth timeout")??
        .context("control stream closed before register")?;

    let ctrl = EdgeCtrl::from_line(&line)?;
    let EdgeCtrl::Register {
        tunnel_id,
        subdomain,
        auth_token,
        local_port,
        protocol,
    } = ctrl
    else {
        write_ctrl(
            &mut send,
            &EdgeCtrl::Error {
                message: "expected register".into(),
            },
        )
        .await?;
        bail!("expected register on control stream");
    };

    if !auth.verify(&subdomain, &auth_token) {
        write_ctrl(
            &mut send,
            &EdgeCtrl::Error {
                message: "invalid auth token".into(),
            },
        )
        .await?;
        bail!("auth failed for subdomain {subdomain}");
    }

    // Pre-seed / refresh token so reconnects work when CP pushed auth already.
    let meta = auth.get(&subdomain);
    auth.insert(
        &subdomain,
        TunnelAuth {
            tunnel_id: tunnel_id.clone(),
            auth_token: auth_token.clone(),
            local_port,
            protocol: protocol.clone(),
            basic_auth_user: meta.as_ref().and_then(|m| m.basic_auth_user.clone()),
            basic_auth_password_hash: meta
                .as_ref()
                .and_then(|m| m.basic_auth_password_hash.clone()),
            http_proxy: meta.as_ref().is_some_and(|m| m.http_proxy),
            forward_auth: meta.as_ref().and_then(|m| m.forward_auth.clone()),
            redirect_rules: meta
                .as_ref()
                .map(|m| m.redirect_rules.clone())
                .unwrap_or_default(),
            port_mappings: meta
                .as_ref()
                .map(|m| m.port_mappings.clone())
                .unwrap_or_default(),
        },
    );

    write_ctrl(&mut send, &EdgeCtrl::Ok).await?;

    let transport = QuicAgentTransport::new(conn);
    let slot = Arc::new(TunnelSlot {
        tunnel_id: tunnel_id.clone(),
        subdomain: subdomain.clone(),
        transport: parking_lot::Mutex::new(Some(transport)),
    });
    registry.insert(slot.clone());
    metrics.set_active_tunnels(registry.active_count());
    tracing::info!(%subdomain, %tunnel_id, local_port, "agent tunnel registered");

    let mut ping = tokio::time::interval(Duration::from_secs(25));
    loop {
        tokio::select! {
            _ = ping.tick() => {
                if write_ctrl(&mut send, &EdgeCtrl::Ping).await.is_err() {
                    break;
                }
            }
            result = read_ctrl(&mut reader) => {
                match result {
                    Ok(Some(EdgeCtrl::Ping)) => {
                        let _ = write_ctrl(&mut send, &EdgeCtrl::Pong).await;
                    }
                    Ok(Some(EdgeCtrl::Pong)) => {}
                    Ok(Some(_)) => {}
                    Ok(None) | Err(_) => break,
                }
            }
        }
    }

    registry.remove_tunnel(&tunnel_id);
    *slot.transport.lock() = None;
    metrics.set_active_tunnels(registry.active_count());
    tracing::info!(%subdomain, %tunnel_id, "agent tunnel disconnected");
    Ok(())
}

async fn write_ctrl(send: &mut SendStream, msg: &EdgeCtrl) -> anyhow::Result<()> {
    send.write_all(&msg.to_line()?).await?;
    Ok(())
}

async fn read_bounded_line(reader: &mut BufReader<RecvStream>) -> anyhow::Result<Option<String>> {
    let mut line = String::new();
    let n = (&mut *reader)
        .take(MAX_CTRL_LINE_BYTES + 1)
        .read_line(&mut line)
        .await?;
    if n == 0 {
        return Ok(None);
    }
    if n as u64 > MAX_CTRL_LINE_BYTES {
        bail!("control line exceeds {MAX_CTRL_LINE_BYTES} bytes");
    }
    Ok(Some(line))
}

async fn read_ctrl(reader: &mut BufReader<RecvStream>) -> anyhow::Result<Option<EdgeCtrl>> {
    let Some(line) = read_bounded_line(reader).await? else {
        return Ok(None);
    };
    Ok(Some(EdgeCtrl::from_line(&line)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_auth(token: &str) -> TunnelAuth {
        TunnelAuth {
            tunnel_id: "t-1".into(),
            auth_token: token.into(),
            local_port: 8080,
            protocol: "https".into(),
            basic_auth_user: None,
            basic_auth_password_hash: None,
            http_proxy: false,
            forward_auth: None,
            redirect_rules: Vec::new(),
            port_mappings: Vec::new(),
        }
    }

    #[test]
    fn auth_store_defaults_fail_closed() {
        let store = AuthStore::default();
        assert!(!store.verify("app", "0123456789abcdef0123456789abcdef"));

        store.insert("App", sample_auth("secret-token-value-1234"));
        assert!(store.verify("app", "secret-token-value-1234"));
        assert!(!store.verify("app", "secret-token-value-9999"));
        assert!(!store.verify("other", "secret-token-value-1234"));
    }

    #[test]
    fn auth_store_open_auth_only_when_enabled() {
        let store = AuthStore::new(true);
        assert!(!store.verify("app", "short"));
        assert!(store.verify("app", "0123456789abcdef"));

        store.insert("app", sample_auth("registered-token-1234"));
        assert!(!store.verify("other", "0123456789abcdef"));
        assert!(store.verify("app", "registered-token-1234"));
    }
}
