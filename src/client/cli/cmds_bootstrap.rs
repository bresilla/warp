//! Bootstrap commands via the Local API (`warpd` must be running).

use std::collections::HashMap;
use std::path::PathBuf;

use crate::server::common::local_api::{
    AuthLoginRequest, DeviceExpiryRequest, DeviceLabelDeleteRequest, DeviceLabelRequest,
    DeviceTagAddRequest, DeviceTagRemoveRequest, LocalEnrollRequest,
};
use anyhow::{Context, bail};
use clap::{Args, Subcommand};

use crate::client::api::WarpClient;
use crate::client::cli::cmds::ipc_or_err;
use crate::client::cli::server_config::{
    ClientContext, resolve_direct_login_token, run_ssh_key_add, run_ssh_key_list,
    run_ssh_key_revoke, run_ssh_login, run_use_server, run_web_login, run_whoami,
    save_server_login, validate_server_url,
};

#[derive(Args, Debug)]
pub struct EnrollArgs {
    #[arg(
        long,
        env = "CONTROL_PLANE_URL",
        default_value = "http://127.0.0.1:8080"
    )]
    pub control_url: String,
    #[arg(long, env = "WARP_ENROLL_TOKEN", conflicts_with = "org")]
    pub token: Option<String>,
    #[arg(long, env = "WARP_ORG_SLUG", conflicts_with = "token")]
    pub org: Option<String>,
    #[arg(long, env = "WARP_NETWORK")]
    pub network: Option<String>,
    #[arg(long, env = "WARP_HOSTNAME")]
    pub hostname: Option<String>,
    #[arg(long, default_value_t = 600)]
    pub wait_secs: u64,
    #[arg(long, env = "WARP_LABELS", conflicts_with = "labels_json")]
    pub labels: Option<String>,
    #[arg(long, env = "WARP_LABELS_JSON", conflicts_with = "labels")]
    pub labels_json: Option<String>,
    #[arg(long, env = "WARP_EXPIRES_IN")]
    pub expires_in: Option<String>,
    #[arg(long, env = "WARP_NO_ENCRYPT_STATE")]
    pub no_encrypt_state: bool,
    #[arg(long, env = "WARP_MANAGEMENT_URL")]
    pub management_url: Option<String>,
    #[arg(long, env = "WARP_DASHBOARD_URL")]
    pub dashboard_url: Option<String>,
}

#[derive(Args, Debug)]
pub struct ResetArgs {
    #[arg(long)]
    pub yes: bool,
}

#[derive(Args, Debug)]
pub struct LoginArgs {
    /// Server profile name in client config
    pub name: Option<String>,
    /// Control plane base URL (https://... or loopback http://...)
    pub url: Option<String>,
    /// Direct token or '-' to read from stdin
    pub token: Option<String>,
    /// Authenticate via browser redirect exchange
    #[arg(long, conflicts_with = "ssh")]
    pub web: bool,
    /// Authenticate via registered OpenSSH key challenge
    #[arg(long, conflicts_with = "web")]
    pub ssh: bool,
    /// SSH private key path for --ssh login
    #[arg(long, requires = "ssh")]
    pub identity: Option<PathBuf>,
    /// Optional username hint for --ssh challenge
    #[arg(long, requires = "ssh")]
    pub username: Option<String>,
    /// Allow plain http:// for non-loopback servers
    #[arg(long)]
    pub insecure_http: bool,
    /// Set this server as default_server in config
    #[arg(long)]
    pub set_default: bool,
    /// Client config file override
    #[arg(short = 'f', long = "config")]
    pub config: Option<PathBuf>,
    /// Legacy external management-server device-code login via local daemon
    #[arg(long)]
    pub device_flow: bool,
    /// Legacy management URL (implies --device-flow when name/url omitted)
    #[arg(long, env = "MANAGEMENT_URL")]
    pub management_url: Option<String>,
    #[arg(long, env = "WARP_STATE_DIR")]
    pub state_dir: Option<String>,
}

#[derive(Args, Debug)]
pub struct UseArgs {
    /// Configured server name to set as default
    pub name: String,
    #[arg(short = 'f', long = "config")]
    pub config: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct WhoamiArgs {
    #[arg(long)]
    pub json: bool,
    #[arg(short = 'f', long = "config")]
    pub config: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct SshKeyArgs {
    #[arg(long, global = true)]
    pub json: bool,
    #[arg(short = 'f', long = "config", global = true)]
    pub config: Option<PathBuf>,
    #[command(subcommand)]
    pub command: SshKeyCommand,
}

#[derive(Subcommand, Debug)]
pub enum SshKeyCommand {
    /// Register an OpenSSH public key (path or '-' for stdin)
    Add { name: String, pubkey_path: String },
    /// List registered OpenSSH keys
    List {
        #[arg(long)]
        subject: Option<String>,
    },
    /// Revoke a registered OpenSSH key by ID
    Revoke { id: String },
}

#[derive(Args, Debug)]
pub struct LogoutArgs {
    #[arg(long, env = "WARP_STATE_DIR")]
    pub state_dir: Option<String>,
}

pub async fn run_enroll(args: EnrollArgs, state_dir: Option<&str>) -> anyhow::Result<()> {
    let client = crate::client::cli::cmds::ensure_daemon_running(state_dir, "enroll").await?;
    crate::client::service::ensure_admin()?;
    let labels = parse_labels(&args)?;
    let body = LocalEnrollRequest {
        control_url: args.control_url,
        token: args.token,
        org: args.org,
        network: args.network,
        hostname: args.hostname,
        wait_secs: args.wait_secs,
        labels,
        expires_in: args.expires_in,
        no_encrypt_state: args.no_encrypt_state,
        management_url: args.management_url,
        dashboard_url: args.dashboard_url,
    };
    let resp = client.enroll(&body).await?;
    println!("{}", resp.message);
    wait_for_managed_network_ready(90).await?;
    Ok(())
}

async fn wait_for_managed_network_ready(secs: u64) -> anyhow::Result<()> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(secs);
    let client = WarpClient::connect();
    let mut last_error = None;
    while tokio::time::Instant::now() < deadline {
        match client.node().await {
            Ok(node) if node.data_plane_up && !node.networks.is_empty() => return Ok(()),
            Ok(_) => {}
            Err(error) => last_error = Some(error),
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    Err(last_error
        .unwrap_or_else(|| anyhow::anyhow!("daemon did not make the enrolled network ready")))
    .context(format!(
        "enrolled state did not become network-ready within {secs}s"
    ))
}

pub async fn run_reset(args: ResetArgs, state_dir: Option<&str>) -> anyhow::Result<()> {
    crate::client::service::ensure_admin()?;

    let targets: Vec<std::path::PathBuf> = if let Some(dir) = state_dir {
        vec![std::path::PathBuf::from(dir)]
    } else if let Ok(env_dir) = std::env::var("WARP_STATE_DIR") {
        let env_dir = std::path::PathBuf::from(env_dir);
        let system = crate::client::cli::state::StatePaths::system_dir();
        if env_dir == system {
            vec![system]
        } else {
            vec![system, env_dir]
        }
    } else {
        vec![crate::client::cli::state::StatePaths::system_dir()]
    };

    if !args.yes {
        eprintln!("Re-run with --yes to wipe:");
        for dir in &targets {
            eprintln!("  {}", dir.display());
        }
        return Ok(());
    }

    // Daemon holds open files under the state dir; stop it before wiping.
    match crate::client::service::stop_for_reset() {
        Ok(()) => {
            if crate::client::service::probe().installed {
                println!("Stopped warp service.");
            }
        }
        Err(e) => {
            eprintln!("warning: could not stop service before reset: {e:#}");
        }
    }
    // Give the process a moment to release file handles.
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;

    let mut wiped_any = false;
    for dir in &targets {
        if !dir.exists() {
            continue;
        }
        // Preserve `bin/` (staged service binaries under %ProgramData%\warp\bin).
        crate::client::service::wipe_state_dir(dir)
            .with_context(|| format!("wipe {}", dir.display()))?;
        println!("Wiped {}", dir.display());
        wiped_any = true;
    }
    if !wiped_any {
        println!("Nothing to wipe.");
    }

    // Restart so Local API cold-boots into idle bootstrap (mode=idle / enroll).
    if crate::client::service::probe().installed {
        match crate::client::service::start(state_dir) {
            Ok(()) => println!("Started warp service."),
            Err(e) => eprintln!("warning: could not start service after reset: {e:#}"),
        }
    }
    Ok(())
}

pub async fn run_login(
    args: LoginArgs,
    state_dir: Option<&str>,
    mut ctx: ClientContext,
) -> anyhow::Result<()> {
    if args.config.is_some() {
        ctx.config_path = args.config.clone();
    }

    if args.device_flow
        || (args.name.is_none() && args.url.is_none() && args.management_url.is_some())
    {
        let client = ipc_or_err(state_dir.or(args.state_dir.as_deref())).await?;
        let body = AuthLoginRequest {
            management_url: args.management_url,
        };
        let resp = client.auth_login(&body).await?;
        println!("{}", resp.message);
        return Ok(());
    }

    let name = args
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .context("missing <name>: usage `warp login <name> <url> [token|-|--web|--ssh]`")?;
    let raw_url = args
        .url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .context("missing <url>: usage `warp login <name> <url> [token|-|--web|--ssh]`")?;
    let url = validate_server_url(raw_url, args.insecure_http)?;

    let token = if args.web {
        if args.token.is_some() {
            bail!("cannot combine positional token with --web");
        }
        let minted = run_web_login(&url).await?;
        eprintln!(
            "authenticated as {} via web exchange ({})",
            minted.sub, minted.alg
        );
        Some(minted.token)
    } else if args.ssh {
        if args.token.is_some() {
            bail!("cannot combine positional token with --ssh");
        }
        let minted =
            run_ssh_login(&url, args.identity.as_deref(), args.username.as_deref()).await?;
        eprintln!(
            "authenticated as {} via SSH signature ({})",
            minted.sub, minted.alg
        );
        Some(minted.token)
    } else {
        resolve_direct_login_token(args.token.as_deref())?
    };

    let saved = save_server_login(
        &ctx,
        name,
        &url,
        token,
        args.insecure_http,
        args.set_default,
    )?;
    println!("saved server {name} ({url}) to {}", saved.display());
    Ok(())
}

pub fn run_use(args: UseArgs, mut ctx: ClientContext) -> anyhow::Result<()> {
    if args.config.is_some() {
        ctx.config_path = args.config;
    }
    run_use_server(&ctx, &args.name)
}

pub async fn run_whoami_cmd(args: WhoamiArgs, mut ctx: ClientContext) -> anyhow::Result<()> {
    if args.config.is_some() {
        ctx.config_path = args.config;
    }
    run_whoami(&ctx, args.json).await
}

pub async fn run_ssh_key(args: SshKeyArgs, mut ctx: ClientContext) -> anyhow::Result<()> {
    if args.config.is_some() {
        ctx.config_path = args.config;
    }
    match args.command {
        SshKeyCommand::Add { name, pubkey_path } => {
            run_ssh_key_add(&ctx, &name, &pubkey_path, args.json).await
        }
        SshKeyCommand::List { subject } => {
            run_ssh_key_list(&ctx, subject.as_deref(), args.json).await
        }
        SshKeyCommand::Revoke { id } => run_ssh_key_revoke(&ctx, &id, args.json).await,
    }
}

pub async fn run_logout(args: LogoutArgs, state_dir: Option<&str>) -> anyhow::Result<()> {
    let client = ipc_or_err(state_dir.or(args.state_dir.as_deref())).await?;
    let resp = client.auth_logout().await?;
    println!("{}", resp.message);
    Ok(())
}

pub async fn device_labels_set(pairs: &[String], state_dir: Option<&str>) -> anyhow::Result<()> {
    let client = ipc_or_err(state_dir).await?;
    let labels = parse_label_pairs(pairs)?;
    let resp = client
        .device_labels_set(&DeviceLabelRequest { labels })
        .await?;
    println!("{}", resp.message);
    Ok(())
}

pub async fn device_labels_delete(key: &str, state_dir: Option<&str>) -> anyhow::Result<()> {
    let client = ipc_or_err(state_dir).await?;
    let resp = client
        .device_labels_delete(&DeviceLabelDeleteRequest {
            key: key.to_string(),
        })
        .await?;
    println!("{}", resp.message);
    Ok(())
}

pub async fn device_tags_add(tag: &str, state_dir: Option<&str>) -> anyhow::Result<()> {
    let client = ipc_or_err(state_dir).await?;
    let resp = client
        .device_tags_add(&DeviceTagAddRequest {
            tag: tag.to_string(),
        })
        .await?;
    println!("{}", resp.message);
    Ok(())
}

pub async fn device_tags_remove(tag: &str, state_dir: Option<&str>) -> anyhow::Result<()> {
    let client = ipc_or_err(state_dir).await?;
    let resp = client
        .device_tags_remove(&DeviceTagRemoveRequest {
            tag: tag.to_string(),
        })
        .await?;
    println!("{}", resp.message);
    Ok(())
}

pub async fn device_expiry(duration: &str, state_dir: Option<&str>) -> anyhow::Result<()> {
    let client = ipc_or_err(state_dir).await?;
    let resp = client
        .device_expiry(&DeviceExpiryRequest {
            duration: duration.to_string(),
        })
        .await?;
    println!("{}", resp.message);
    Ok(())
}

fn parse_labels(args: &EnrollArgs) -> anyhow::Result<Option<HashMap<String, String>>> {
    match (&args.labels, &args.labels_json) {
        (Some(csv), None) => Ok(Some(parse_label_csv(csv)?)),
        (None, Some(json)) => Ok(Some(parse_labels_json(json)?)),
        (None, None) => Ok(None),
        _ => unreachable!("clap conflicts_with"),
    }
}

fn parse_label_csv(csv: &str) -> anyhow::Result<HashMap<String, String>> {
    let mut out = HashMap::new();
    for part in csv.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (k, v) = part
            .split_once('=')
            .with_context(|| format!("invalid label pair {part:?} (expected key=value)"))?;
        out.insert(k.trim().to_string(), v.trim().to_string());
    }
    Ok(out)
}

fn parse_labels_json(json: &str) -> anyhow::Result<HashMap<String, String>> {
    serde_json::from_str(json).context("parse labels JSON")
}

fn parse_label_pairs(pairs: &[String]) -> anyhow::Result<HashMap<String, String>> {
    let mut out = HashMap::new();
    for p in pairs {
        let (k, v) = p
            .split_once('=')
            .with_context(|| format!("invalid label {p:?} (expected key=value)"))?;
        out.insert(k.to_string(), v.to_string());
    }
    Ok(out)
}
