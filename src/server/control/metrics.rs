use std::sync::Mutex;
use std::time::Duration;

use metrics::{counter, describe_counter, describe_gauge, gauge};
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};

static GLOBAL_PROMETHEUS_HANDLE: Mutex<Option<PrometheusHandle>> = Mutex::new(None);

#[derive(Clone)]
pub struct Metrics {
    handle: PrometheusHandle,
}

impl Metrics {
    pub fn new() -> anyhow::Result<Self> {
        let mut guard = GLOBAL_PROMETHEUS_HANDLE
            .lock()
            .expect("prometheus handle lock");
        if let Some(existing) = guard.as_ref() {
            return Ok(Self {
                handle: existing.clone(),
            });
        }
        let handle = PrometheusBuilder::new()
            .with_recommended_naming(true)
            .install_recorder()?;

        describe_counter!("warp_http_requests_total", "HTTP requests processed");
        describe_counter!("warp_auth_failures_total", "Failed auth attempts");
        describe_gauge!("warp_devices_online", "Devices with live WS");
        describe_gauge!("warp_ws_connected", "Currently open WS sessions");

        *guard = Some(handle.clone());
        drop(guard);

        let upkeep = handle.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(5));
            loop {
                interval.tick().await;
                upkeep.run_upkeep();
            }
        });

        Ok(Self { handle })
    }

    pub fn http_request(&self, endpoint: &'static str, status: impl AsRef<str>) {
        counter!(
            "warp_http_requests_total",
            "endpoint" => endpoint,
            "status" => status.as_ref().to_string()
        )
        .increment(1);
    }

    pub fn auth_failure(&self, reason: &'static str) {
        counter!("warp_auth_failures_total", "reason" => reason).increment(1);
    }

    pub fn ws_connected_inc(&self) {
        gauge!("warp_ws_connected").increment(1.0);
    }

    pub fn ws_connected_dec(&self) {
        gauge!("warp_ws_connected").decrement(1.0);
    }

    pub fn devices_online_set(&self, n: i64) {
        gauge!("warp_devices_online").set(n as f64);
    }

    pub fn render(&self) -> String {
        self.handle.render()
    }
}
