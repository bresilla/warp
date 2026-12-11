//! Warp agent runtime.
//!
//! This crate is both the `warpd` daemon binary and a library, because mobile
//! platforms cannot spawn a daemon process. Android runs the agent in-process
//! inside the app's `VpnService`, so the runtime has to be linkable (see
//! `warp-mobile`). The binary is a thin shim over [`run_cli`].

mod accept;
mod actors;
mod cmds_direct;
mod conflict;
mod dataplane;
mod dgram_pump;
mod forward;
mod host_constraints;
mod ingress;
mod metrics;
mod multicast_demand;
mod platform;
mod qos;
pub mod runtime;
mod system_firewall;
#[cfg(feature = "local-api")]
mod system_info;
mod system_routes;
mod tun_io;
mod underlay;
#[cfg(windows)]
mod wintun;

#[cfg(feature = "host-dns")]
mod system_dns;
#[cfg(not(feature = "host-dns"))]
#[path = "system_dns_disabled.rs"]
mod system_dns;

#[cfg(feature = "ssh")]
mod recorder;
#[cfg(feature = "ssh")]
mod ssh;

#[cfg(feature = "local-api")]
mod api_bootstrap;
#[cfg(feature = "local-api")]
mod cli;
#[cfg(feature = "local-api")]
mod cmds;
#[cfg(feature = "local-api")]
mod cmds_device;
#[cfg(feature = "local-api")]
mod cmds_login;
#[cfg(all(feature = "local-api", feature = "policy"))]
mod policy_api;

#[cfg(feature = "daemon")]
pub mod daemon;
#[cfg(all(feature = "daemon", unix, not(target_os = "android")))]
mod sd_notify;
#[cfg(feature = "daemon")]
mod service;
#[cfg(all(feature = "daemon", unix, not(target_os = "android")))]
mod upgrade;
#[cfg(all(feature = "daemon", windows))]
mod win_service;

pub use crate::client::core::{
    PlatformSealer, SealError, SealErrorKind, clear_platform_sealer, set_platform_sealer,
};
pub use host_constraints::{constrain_lan, lan_available, set_lan_available};
pub use multicast_demand::{
    MulticastHost, MulticastLease, clear_multicast_host, multicast_needed, set_multicast_host,
};
#[cfg(any(target_os = "android", all(test, unix)))]
pub use platform::tun as android_tun;
pub use runtime::{
    AgentConfig, AgentError, AgentErrorInfo, AgentErrorKind, AgentHandle, AgentLifecycle,
    AgentMode, AgentNetwork, AgentPeer, AgentRole, AgentRuntime, AgentSnapshot, CreateRequest,
    DataPlaneState, JoinOutcome, JoinRequest, LatestSlot, PeerConnKind, PeerPath,
    sanitize_hostname,
};

/// Install the process-wide rustls provider. Idempotent, and required before
/// any TLS work. Embedders must call this before starting the agent.
pub fn install_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

#[cfg(feature = "daemon")]
pub async fn run_daemon(cli: daemon::DaemonCli) -> anyhow::Result<()> {
    install_crypto_provider();

    #[cfg(feature = "ssh")]
    if crate::client::agent::ssh::maybe_run() {
        return Ok(());
    }

    let _guard = daemon::init_logging(&cli);
    daemon::run(cli.state_dir.as_deref(), cli.run).await
}
