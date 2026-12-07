//! Shared offline fixtures for actor tests (no TUN, no network, no privileges).

use std::collections::HashMap;
use std::sync::Arc;

use crate::client::core::stream::TUNNEL_STREAM_ALPN;

use crate::client::agent::metrics::AgentMetrics;

/// Minimal offline `CoreNode` for actor lifecycle tests.
pub async fn test_node() -> (crate::client::core::CoreNode, tempfile::TempDir) {
    let identity = crate::client::core::AgentIdentity::generate();
    let endpoint = iroh::Endpoint::builder(iroh::endpoint::presets::N0)
        .bind()
        .await
        .expect("bind test endpoint");
    let routes = crate::client::core::RoutingTable::new();
    let revisions = Arc::new(crate::client::core::sync::ManagedRevisions::new(1, 1));
    let acl = crate::client::core::AclEngine::new(
        crate::client::core::SelfIdentity {
            endpoint_hex: identity.endpoint_id_hex(),
            ip: "10.9.0.1".parse().unwrap(),
            tags: vec![],
            network: "test".into(),
        },
        routes.clone(),
        crate::server::common::policy::PolicyBundle::default(),
    );
    let pool = crate::client::core::ConnPool::new(endpoint.clone(), TUNNEL_STREAM_ALPN);
    let tunnel_pool = crate::client::core::ConnPool::with_shared_policy(
        endpoint.clone(),
        crate::server::common::TUNNEL_ALPN,
        &pool,
    );
    let tmp = tempfile::tempdir().expect("tempdir");
    let paths = crate::client::core::StatePaths::resolve(Some(tmp.path().to_str().expect("utf8")));
    let _ = paths.ensure();
    let send = crate::client::core::SendManager::open(
        paths.blobs_dir(),
        pool.clone(),
        routes.clone(),
        acl.clone(),
        identity.endpoint_id_hex(),
    )
    .await
    .expect("open send manager");
    let node = crate::client::core::CoreNode {
        identity,
        persisted: crate::client::core::PersistedState::Direct { networks: vec![] },
        endpoint,
        pool: pool.clone(),
        tunnel_pool,
        effective_config: crate::client::core::EffectiveConfigStore::new(),
        routes: routes.clone(),
        acl,
        revisions,
        self_ipv4: "10.9.0.1".parse().unwrap(),
        paths,
        #[cfg(feature = "local-api")]
        serves: crate::client::core::ServeManager::new("10.9.0.1".parse().unwrap(), routes),
        #[cfg(feature = "local-api")]
        tunnels: crate::client::core::TunnelManager::new(pool),
        send,
        signed: None,
        control_link: None,
        direct_auth: None,
        direct: HashMap::new(),
        gossip: None,
        docs_engine: None,
        presence_tables: Arc::new(std::sync::Mutex::new(HashMap::new())),
    };
    (node, tmp)
}

/// Metrics handle that never touches the global recorder (parallel-safe).
pub fn test_metrics() -> AgentMetrics {
    AgentMetrics::for_tests()
}
