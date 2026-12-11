//! In-memory map of subdomain → live agent reverse-tunnel connection.

use std::sync::Arc;

use dashmap::DashMap;
use parking_lot::Mutex;

use crate::server::edge::transport::AgentTransport;

#[derive(Clone)]
pub struct TunnelRegistry {
    by_subdomain: Arc<DashMap<String, Arc<TunnelSlot>>>,
}

pub struct TunnelSlot {
    pub tunnel_id: String,
    pub subdomain: String,
    pub transport: Mutex<Option<Arc<dyn AgentTransport>>>,
}

impl TunnelRegistry {
    pub fn new() -> Self {
        Self {
            by_subdomain: Arc::new(DashMap::new()),
        }
    }

    pub fn active_count(&self) -> usize {
        self.by_subdomain
            .iter()
            .filter(|e| e.value().transport.lock().is_some())
            .count()
    }

    pub fn insert(&self, slot: Arc<TunnelSlot>) {
        self.by_subdomain
            .insert(slot.subdomain.to_ascii_lowercase(), slot);
    }

    pub fn get(&self, host: &str) -> Option<Arc<TunnelSlot>> {
        let key = normalize_host(host);
        // Exact subdomain match, or first label of FQDN.
        if let Some(slot) = self.by_subdomain.get(&key) {
            return Some(slot.clone());
        }
        let sub = key.split('.').next().unwrap_or(&key);
        self.by_subdomain.get(sub).map(|s| s.clone())
    }

    pub fn remove_tunnel(&self, tunnel_id: &str) {
        self.by_subdomain
            .retain(|_, slot| slot.tunnel_id != tunnel_id);
    }

    /// Evict subdomains not in `keep` and close their underlying transports.
    pub fn retain_subdomains(&self, keep: &[String]) -> usize {
        let keep_lower: std::collections::HashSet<String> =
            keep.iter().map(|s| s.to_ascii_lowercase()).collect();
        let mut evicted = Vec::new();
        self.by_subdomain.retain(|k, slot| {
            if keep_lower.contains(k) {
                true
            } else {
                evicted.push(slot.clone());
                false
            }
        });
        for slot in &evicted {
            if let Some(transport) = slot.transport.lock().take() {
                transport.close("tunnel revoked");
            }
        }
        evicted.len()
    }
}

impl Default for TunnelRegistry {
    fn default() -> Self {
        Self::new()
    }
}

fn normalize_host(host: &str) -> String {
    host.split(':')
        .next()
        .unwrap_or(host)
        .trim()
        .to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::edge::transport::AgentStream;
    use async_trait::async_trait;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct FakeTransport {
        closed: Arc<AtomicBool>,
    }

    #[async_trait]
    impl AgentTransport for FakeTransport {
        async fn open_raw(&self) -> anyhow::Result<AgentStream> {
            anyhow::bail!("unused")
        }

        async fn open_forward(
            &self,
            _target_port: u16,
            _target_ip: Option<String>,
        ) -> anyhow::Result<AgentStream> {
            anyhow::bail!("unused")
        }

        fn close(&self, _reason: &str) {
            self.closed.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    fn retain_subdomains_evicts_and_closes_revoked_tunnels() {
        let registry = TunnelRegistry::new();
        let keep_closed = Arc::new(AtomicBool::new(false));
        let revoked_closed = Arc::new(AtomicBool::new(false));

        registry.insert(Arc::new(TunnelSlot {
            tunnel_id: "t-keep".into(),
            subdomain: "keep-app".into(),
            transport: Mutex::new(Some(Arc::new(FakeTransport {
                closed: keep_closed.clone(),
            }))),
        }));
        registry.insert(Arc::new(TunnelSlot {
            tunnel_id: "t-revoked".into(),
            subdomain: "revoked-app".into(),
            transport: Mutex::new(Some(Arc::new(FakeTransport {
                closed: revoked_closed.clone(),
            }))),
        }));

        let evicted = registry.retain_subdomains(&["KEEP-APP".into()]);
        assert_eq!(evicted, 1);
        assert!(registry.get("keep-app.example.com").is_some());
        assert!(registry.get("revoked-app.example.com").is_none());
        assert!(!keep_closed.load(Ordering::SeqCst));
        assert!(revoked_closed.load(Ordering::SeqCst));
    }
}
