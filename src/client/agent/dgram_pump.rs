//! Dialer-side QUIC datagram pump for the mesh TUN path.

use std::collections::HashMap;
use std::sync::Arc;

use crate::client::core::ConnPool;
use crate::client::core::direct::{AuthCache, FirewallEngine, SpoofTracker};
use crate::client::core::{AclEngine, RoutingTable};
use uuid::Uuid;

use crate::client::agent::actors::dataplane::PublishedPlane;
use crate::client::agent::ingress::IngressRegistry;
use crate::client::agent::metrics::AgentMetrics;
use crate::client::agent::tun_io::{InboundDeps, serve_tunnel_connection};

/// When we dial a peer, also read datagrams on that connection.
///
/// The accept path only pumps accepted sockets. With keep-alive, reverse traffic
/// often arrives on the dialed connection - without this, ICMP/TCP replies never
/// reach the local TUN even though `warp ping` (streams) works.
#[allow(clippy::too_many_arguments)]
pub fn install_dialer_datagram_pump(
    pool: &ConnPool,
    tun_slot: PublishedPlane,
    routes: RoutingTable,
    acl: AclEngine,
    firewalls: HashMap<Uuid, FirewallEngine>,
    spoofs: HashMap<Uuid, SpoofTracker>,
    metrics: AgentMetrics,
    direct_auth: Option<AuthCache>,
    ingress: IngressRegistry,
    #[cfg(feature = "ssh")] ssh_intercept: crate::client::agent::ssh::SshIntercept,
) {
    let pool_for_hook = pool.clone();
    pool.set_tunnel_hook(Arc::new(move |peer, conn| {
        let tun_slot = tun_slot.clone();
        let routes = routes.clone();
        let acl = acl.clone();
        let firewalls = firewalls.clone();
        let spoofs = spoofs.clone();
        let metrics = metrics.clone();
        let direct_auth = direct_auth.clone();
        let pool = pool_for_hook.clone();
        let ingress = ingress.clone();
        #[cfg(feature = "ssh")]
        let ssh_intercept = ssh_intercept.clone();
        ingress.force_spawn(peer, async move {
            if tun_slot.load_full().is_none() {
                return;
            }
            serve_tunnel_connection(InboundDeps {
                conn,
                tun: tun_slot,
                routes,
                acl,
                firewalls,
                spoofs,
                pool: Some(pool),
                metrics,
                direct_auth,
                #[cfg(feature = "ssh")]
                ssh_intercept,
            })
            .await;
        });
    }));
}
