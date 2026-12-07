//! Resolve effective agent config from local TOML + remote org policy.

use std::sync::Arc;

use crate::server::common::{
    EffectiveAgentConfig, LocalDualOverrides, LocalOnlySettings, RemoteAgentPolicy,
    merge_agent_config,
};
use arc_swap::ArcSwap;

use crate::client::core::agent_config::WarpConfig;

/// Live effective config shared across the agent runtime.
#[derive(Clone, Default)]
pub struct EffectiveConfigStore {
    inner: Arc<ArcSwap<EffectiveAgentConfigState>>,
}

#[derive(Debug, Clone)]
pub struct EffectiveAgentConfigState {
    pub remote: RemoteAgentPolicy,
    pub effective: EffectiveAgentConfig,
}

impl Default for EffectiveAgentConfigState {
    fn default() -> Self {
        let remote = RemoteAgentPolicy::default();
        let effective = merge_agent_config(
            &remote,
            &LocalDualOverrides::default(),
            LocalOnlySettings::default(),
        );
        Self { remote, effective }
    }
}

impl EffectiveConfigStore {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(ArcSwap::from_pointee(EffectiveAgentConfigState::default())),
        }
    }

    pub fn load(&self) -> Arc<EffectiveAgentConfigState> {
        self.inner.load_full()
    }

    pub fn recompute(&self, local: &WarpConfig, remote: RemoteAgentPolicy) -> EffectiveAgentConfig {
        let effective = merge_agent_config(
            &remote,
            &local.local_dual_overrides(),
            local.local_only_settings(),
        );
        self.inner.store(Arc::new(EffectiveAgentConfigState {
            remote,
            effective: effective.clone(),
        }));
        effective
    }

    pub fn apply_remote(
        &self,
        local: &WarpConfig,
        remote: RemoteAgentPolicy,
    ) -> EffectiveAgentConfig {
        self.recompute(local, remote)
    }

    pub fn refresh_local(&self, local: &WarpConfig) -> EffectiveAgentConfig {
        let remote = self.inner.load().remote.clone();
        self.recompute(local, remote)
    }
}
