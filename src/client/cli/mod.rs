pub mod args;
pub mod cmds;
pub mod cmds_bootstrap;
pub mod cmds_device;
pub mod cmds_direct;
pub mod cmds_policy;
pub mod cmds_posture;
pub mod cmds_send;
pub mod cmds_ssh;
mod known_hosts;
mod output;
pub mod server_config;
mod state;

pub async fn run_command(
    command: args::Command,
    state_dir: Option<&str>,
    json_logs: bool,
    client_ctx: server_config::ClientContext,
) -> anyhow::Result<()> {
    let quiet = matches!(
        command,
        args::Command::Status(_)
            | args::Command::Ping(_)
            | args::Command::Dns(_)
            | args::Command::Route(_)
            | args::Command::Diag(_)
            | args::Command::Netcheck(_)
            | args::Command::Share(_)
            | args::Command::Tunnel(_)
            | args::Command::Ssh(_)
            | args::Command::SshKeyscan(_)
            | args::Command::SshProxy(_)
            | args::Command::Send(_)
            | args::Command::Login(_)
            | args::Command::Logout(_)
            | args::Command::Use(_)
            | args::Command::Whoami(_)
            | args::Command::SshKey(_)
            | args::Command::Invite(_)
            | args::Command::Requests(_)
            | args::Command::Firewall(_)
            | args::Command::Up
            | args::Command::Down
            | args::Command::Service(_)
            | args::Command::Validate(_)
            | args::Command::Reload(_)
    );
    if !quiet || std::env::var_os("RUST_LOG").is_some() {
        args::init_logging(json_logs);
    }

    match command {
        args::Command::Enroll(a) => cmds_bootstrap::run_enroll(a, state_dir).await,
        args::Command::Up => cmds::run_up(state_dir).await,
        args::Command::Down => cmds::run_down(state_dir).await,
        args::Command::Service(a) => match a {
            args::ServiceCommand::Install => crate::client::service::install(state_dir),
            args::ServiceCommand::Uninstall => crate::client::service::uninstall(),
            args::ServiceCommand::Start => crate::client::service::start(state_dir),
            args::ServiceCommand::Stop => crate::client::service::stop(state_dir),
            args::ServiceCommand::Restart => crate::client::service::restart(state_dir),
            args::ServiceCommand::Status => crate::client::service::status(),
        },
        args::Command::Reset(a) => cmds_bootstrap::run_reset(a, state_dir).await,
        args::Command::Status(a) => cmds::run_status(a).await,
        args::Command::Ping(a) => cmds::run_ping(a).await,
        args::Command::Dns(args::DnsCommand::Status(a)) => cmds::run_dns_status(a).await,
        args::Command::Route(args::RouteCommand::List(a)) => cmds::run_route_list(a).await,
        args::Command::Route(args::RouteCommand::Add(a)) => cmds::run_route_add(a).await,
        args::Command::Diag(a) => cmds::run_diag(a).await,
        args::Command::Netcheck(a) => cmds::run_netcheck(a).await,
        args::Command::Share(a) => cmds::run_serve(a).await,
        args::Command::Tunnel(a) => cmds::run_tunnel(a).await,
        args::Command::Ssh(a) => cmds_ssh::run_ssh(a).await,
        args::Command::SshKeyscan(a) => cmds_ssh::run_ssh_keyscan(a).await,
        args::Command::SshProxy(a) => cmds_ssh::run_ssh_proxy(a).await,
        args::Command::Send(a) => cmds_send::run(a).await,
        args::Command::Login(a) => cmds_bootstrap::run_login(a, state_dir, client_ctx).await,
        args::Command::Logout(a) => cmds_bootstrap::run_logout(a, state_dir).await,
        args::Command::Use(a) => cmds_bootstrap::run_use(a, client_ctx),
        args::Command::Whoami(a) => cmds_bootstrap::run_whoami_cmd(a, client_ctx).await,
        args::Command::SshKey(a) => cmds_bootstrap::run_ssh_key(a, client_ctx).await,
        args::Command::Validate(a) => cmds::run_validate(a).await,
        args::Command::Reload(a) => cmds::run_reload(a).await,
        args::Command::Labels(a) => cmds_device::run_labels(a, state_dir).await,
        args::Command::Tag(a) => cmds_device::run_tags(a, state_dir).await,
        args::Command::Machine(a) => cmds_device::run_machine(a, state_dir).await,
        args::Command::Posture(a) => cmds_posture::run(a, state_dir).await,
        args::Command::Create(a) => cmds_direct::run_create(a, state_dir).await,
        args::Command::Join(a) => cmds_direct::run_join(a, state_dir).await,
        args::Command::Invite(a) => cmds_direct::run_invite(a, state_dir).await,
        args::Command::Requests(a) => cmds_direct::run_requests(a, state_dir).await,
        args::Command::Accept(a) => cmds_direct::run_accept(a, state_dir).await,
        args::Command::Deny(a) => cmds_direct::run_deny(a, state_dir).await,
        args::Command::Kick(a) => cmds_direct::run_kick(a, state_dir).await,
        args::Command::Connect(a) => cmds_direct::run_connect(a, state_dir).await,
        args::Command::Firewall(a) => cmds_direct::run_firewall(a, state_dir).await,
        args::Command::Policy(a) => cmds_policy::run(a, state_dir).await,
        args::Command::CoordinatorPolicy(a) => cmds_direct::run_policy(a, state_dir).await,
        args::Command::KeepAlive(a) => cmds_direct::run_keep_alive(a, state_dir).await,
        args::Command::UpgradeToManaged(a) => cmds_direct::run_upgrade(a, state_dir).await,
        args::Command::Leave(a) => cmds_direct::run_leave(a, state_dir).await,
    }
}
