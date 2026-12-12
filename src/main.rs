use std::env;
use std::path::PathBuf;

use anyhow::{Result, anyhow};
use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::Shell;

use warp::client::agent::daemon::DaemonCli;
use warp::client::cli::{self, args::Command as ClientCommand};
use warp::server::admin::{self, AdminArgs};
use warp::server::control::{self, ServeArgs};
use warp::server::edge::{self, EdgeArgs};
use warp::server::relay::{self, RelayArgs};

#[derive(Parser, Debug)]
#[command(
    name = "warp",
    about = "Warp mesh networking, public edges, relays, and control plane",
    version = env!("CARGO_PKG_VERSION"),
    propagate_version = true
)]
struct Cli {
    #[arg(long, env = "WARP_STATE_DIR")]
    state_dir: Option<String>,
    #[arg(long, env = "WARP_JSON_LOGS")]
    json_logs: bool,
    /// Client config file path (defaults to $XDG_CONFIG_HOME/warp/config.toml)
    #[arg(short = 'f', long = "config", env = "WARP_CONFIG")]
    config: Option<PathBuf>,
    /// Target server profile name from client config
    #[arg(long = "server", env = "WARP_SERVER", global = true)]
    server: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Run the Warp control plane server
    Serve(ServeArgs),
    /// Run or register a Warp public edge
    Edge(EdgeArgs),
    /// Run a Warp connectivity relay
    Relay(RelayArgs),
    /// Control-plane database and administrative utilities
    Admin(AdminArgs),
    /// Run the Warp local mesh agent daemon
    Agent(DaemonCli),
    /// Validate a Warp server TOML config file and exit
    CheckConfig {
        #[arg(long, env = "WARP_SERVER_CONFIG")]
        config: PathBuf,
    },
    #[command(flatten)]
    Client(ClientCommand),
}

fn main() {
    oath::tls::install_pq_crypto_provider();

    #[cfg(windows)]
    warp::client::service::setup_elevation_capture();

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("failed to create tokio runtime: {e}");
            std::process::exit(1);
        }
    };

    if let Err(e) = rt.block_on(async_main()) {
        eprintln!("{e:#}");
        std::process::exit(1);
    }
}

async fn async_main() -> Result<()> {
    if let Some("gen-completions") = env::args().nth(1).as_deref() {
        return gen_completions(env::args().nth(2));
    }

    #[cfg(windows)]
    let cli = Cli::parse_from(warp::client::service::args_for_clap());
    #[cfg(not(windows))]
    let cli = Cli::parse();

    match cli.command {
        Command::Serve(args) => control::run_serve(args).await,
        Command::Edge(args) => edge::run_cli(args).await,
        Command::Relay(args) => relay::run_cli(args).await,
        Command::Admin(args) => admin::run(args).await,
        Command::Agent(args) => warp::client::agent::run_daemon(args).await,
        Command::CheckConfig { config } => {
            let _ = warp::server::control::config::ServerFileConfig::load(&config)?;
            println!("config ok: {}", config.display());
            Ok(())
        }
        Command::Client(cmd) => {
            let client_ctx = cli::server_config::ClientContext {
                config_path: cli.config,
                server: cli.server,
            };
            cli::run_command(cmd, cli.state_dir.as_deref(), cli.json_logs, client_ctx).await
        }
    }
}

fn gen_completions(shell: Option<String>) -> Result<()> {
    let shell: Shell = shell
        .ok_or_else(|| anyhow!("must specify a shell (bash, zsh, fish)"))?
        .parse()
        .map_err(|e: String| anyhow!("{e}"))?;
    clap_complete::generate(shell, &mut Cli::command(), "warp", &mut std::io::stdout());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }
}
