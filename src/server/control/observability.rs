use crate::server::control::config::Args;
use opentelemetry::trace::TracerProvider as _;
use opentelemetry_otlp::WithExportConfig;
use opentelemetry_sdk::trace::SdkTracerProvider;
use tracing_subscriber::{EnvFilter, prelude::*};

pub fn init(args: &Args) -> anyhow::Result<()> {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("warp_control=info,tower_http=info,sqlx=warn"));
    let use_json = args.json_logs
        || oath::observability::resolve_log_format("WARP") == oath::observability::LogFormat::Json;
    let endpoint = args
        .otlp_endpoint
        .clone()
        .or_else(|| oath::observability::otlp_endpoint("WARP"));

    let Some(endpoint) = endpoint else {
        init_fmt_only(use_json, filter);
        return Ok(());
    };

    let exporter = opentelemetry_otlp::SpanExporter::builder()
        .with_tonic()
        .with_endpoint(endpoint.clone())
        .build()?;

    let provider = SdkTracerProvider::builder()
        .with_batch_exporter(exporter)
        .build();
    let tracer = provider.tracer("warp-control");
    opentelemetry::global::set_tracer_provider(provider);

    if use_json {
        tracing_subscriber::registry()
            .with(filter)
            .with(tracing_subscriber::fmt::layer().json().with_target(true))
            .with(tracing_opentelemetry::layer().with_tracer(tracer))
            .init();
    } else {
        tracing_subscriber::registry()
            .with(filter)
            .with(tracing_subscriber::fmt::layer().with_target(true))
            .with(tracing_opentelemetry::layer().with_tracer(tracer))
            .init();
    }

    tracing::info!(%endpoint, "OTLP tracing enabled");
    Ok(())
}

fn init_fmt_only(json_logs: bool, filter: EnvFilter) {
    if json_logs {
        tracing_subscriber::registry()
            .with(filter)
            .with(tracing_subscriber::fmt::layer().json().with_target(true))
            .init();
    } else {
        tracing_subscriber::registry()
            .with(filter)
            .with(tracing_subscriber::fmt::layer().with_target(true))
            .init();
    }
}
