use clap::Subcommand;

#[derive(Subcommand, Debug)]
pub enum Command {
    Enroll(crate::client::cli::cmds_bootstrap::EnrollArgs),
    Up,
    Down,
    #[command(subcommand)]
    Service(ServiceCommand),
    Reset(crate::client::cli::cmds_bootstrap::ResetArgs),
    Status(crate::client::cli::cmds::StatusArgs),
    Ping(crate::client::cli::cmds::PingArgs),
    #[command(subcommand)]
    Dns(DnsCommand),
    #[command(subcommand)]
    Route(RouteCommand),
    Diag(crate::client::cli::cmds::DiagArgs),
    Netcheck(crate::client::cli::cmds::NetcheckArgs),
    /// Share a local port over the private mesh
    Share(crate::client::cli::cmds::ServeArgs),
    /// Expose a local port publicly through a Warp edge
    Tunnel(crate::client::cli::cmds::TunnelArgs),
    Ssh(crate::client::cli::cmds_ssh::SshArgs),
    SshKeyscan(crate::client::cli::cmds_ssh::SshKeyscanArgs),
    SshProxy(crate::client::cli::cmds_ssh::SshProxyArgs),
    Send(crate::client::cli::cmds_send::SendArgs),
    Login(crate::client::cli::cmds_bootstrap::LoginArgs),
    Logout(crate::client::cli::cmds_bootstrap::LogoutArgs),
    /// Switch the default configured server profile
    Use(crate::client::cli::cmds_bootstrap::UseArgs),
    /// Show the currently authenticated identity on the active server
    Whoami(crate::client::cli::cmds_bootstrap::WhoamiArgs),
    /// Manage user OpenSSH keys for `warp login --ssh`
    #[command(name = "ssh-key")]
    SshKey(crate::client::cli::cmds_bootstrap::SshKeyArgs),
    Validate(crate::client::cli::cmds::ValidateArgs),
    Reload(crate::client::cli::cmds::ReloadArgs),
    #[command(subcommand)]
    Labels(crate::client::cli::cmds_device::LabelsCommand),
    #[command(subcommand)]
    Tag(crate::client::cli::cmds_device::TagCommand),
    #[command(subcommand)]
    Machine(crate::client::cli::cmds_device::MachineCommand),
    #[command(subcommand)]
    Posture(crate::client::cli::cmds_posture::PostureCommand),
    Create(crate::client::cli::cmds_direct::CreateArgs),
    Join(crate::client::cli::cmds_direct::JoinArgs),
    Invite(crate::client::cli::cmds_direct::InviteArgs),
    Requests(crate::client::cli::cmds_direct::RequestsArgs),
    Accept(crate::client::cli::cmds_direct::AcceptArgs),
    Deny(crate::client::cli::cmds_direct::DenyArgs),
    Kick(crate::client::cli::cmds_direct::KickArgs),
    Connect(crate::client::cli::cmds_direct::ConnectArgs),
    #[command(subcommand)]
    Firewall(crate::client::cli::cmds_direct::FirewallCommand),
    #[command(subcommand)]
    Policy(crate::client::cli::cmds_policy::PolicyCommand),
    #[command(subcommand, name = "coordinator-policy")]
    CoordinatorPolicy(crate::client::cli::cmds_direct::PolicyCommand),
    KeepAlive(crate::client::cli::cmds_direct::KeepAliveArgs),
    UpgradeToManaged(crate::client::cli::cmds_direct::UpgradeArgs),
    Leave(crate::client::cli::cmds_direct::LeaveArgs),
}

#[derive(Subcommand, Debug)]
pub enum DnsCommand {
    Status(crate::client::cli::cmds::DnsStatusArgs),
}

#[derive(Subcommand, Debug)]
pub enum RouteCommand {
    List(crate::client::cli::cmds::RouteListArgs),
    Add(crate::client::cli::cmds::RouteAddArgs),
}

#[derive(Subcommand, Debug)]
pub enum ServiceCommand {
    Install,
    Uninstall,
    Start,
    Stop,
    Restart,
    Status,
}

pub fn init_logging(json_logs: bool) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info,warp::client::cli=debug"));
    let sub = tracing_subscriber::fmt().with_env_filter(filter);
    if json_logs {
        let _ = sub.json().try_init();
    } else {
        let _ = sub.try_init();
    }
}
