//! Typed HTTP client for the Warp Local Management API.
//!
//! Connect to a running `warpd` over a machine-local Unix socket or Windows
//! named pipe and call [`WarpClient`] methods for each `/v1/...` endpoint.
//! Request and response types live in [`crate::server::common::local_api`].

mod client;
mod transport;

pub use client::WarpClient;
pub use transport::{default_api_path, endpoint_reachable};

pub use crate::server::common::local_api::{
    ApiError, ApiErrorCode, DirectFirewallResponse, DirectPendingResponse, LocalEvent,
    LocalUiPolicy, MetaInfo, NetworkSummary, NetworksResponse, NodeModeApi, NodeSummary,
    PeerSummary, PeersResponse, PingEvent, PingProbe, PingSummary, RoutesInfo, format_api_error,
};
