use crate::server::common::{
    ActiveServe, DeviceProfile, DnsConfig, EndpointSnapshot, ExitNodeInfo, HostnameRoute,
    Ipv6PeerEntry, NetworkMembershipSnapshot, PeerEntry, RelayPolicy, SplitTunnelMode, SubnetRoute,
    TunnelConfig,
};
use sqlx::SqlitePool;
use uuid::Uuid;

use crate::server::control::pg_inet;
use crate::server::control::relay_map::{self, RelayRow};

type EndpointRow = (
    String,
    bool,
    i64,
    String,
    Option<String>,
    Option<String>,
    String,
    String,
);

/// url, region, identity_json, organization_id, status
type RelayDbRow = (String, String, String, Option<String>, String);

fn parse_ttl_secs(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(secs) = trimmed.parse::<i64>() {
        return (secs > 0).then_some(secs);
    }
    crate::server::control::device_handlers::resolve_expires_in_input(Some(trimmed))
        .ok()
        .flatten()
}

fn compute_expires_at(
    expired_at: Option<&str>,
    inactivity_ttl: Option<&str>,
    last_seen: &str,
    org_settings_raw: &str,
) -> Option<String> {
    if let Some(ts_str) = expired_at.map(str::trim).filter(|s| !s.is_empty()) {
        return ts_str
            .parse::<jiff::Timestamp>()
            .ok()
            .map(|ts| ts.to_string())
            .or_else(|| Some(ts_str.to_string()));
    }

    let device_ttl = inactivity_ttl.and_then(parse_ttl_secs);
    let org_ttl = if device_ttl.is_some() {
        None
    } else {
        serde_json::from_str::<serde_json::Value>(org_settings_raw)
            .ok()
            .and_then(|v| {
                let ac = v.get("machines")?.get("autoCleanup")?;
                if ac.get("enabled")?.as_bool() != Some(true) {
                    return None;
                }
                ac.get("inactivityAfter")?.as_str().and_then(parse_ttl_secs)
            })
    };

    let ttl_secs = device_ttl.or(org_ttl)?;
    let last_seen_ts = last_seen.trim().parse::<jiff::Timestamp>().ok()?;
    last_seen_ts
        .checked_add(jiff::SignedDuration::from_secs(ttl_secs))
        .ok()
        .map(|ts| ts.to_string())
}

fn extract_hostname(metadata_raw: &str, endpoint_id: &str) -> String {
    serde_json::from_str::<serde_json::Value>(metadata_raw)
        .ok()
        .and_then(|v| v.get("hostname")?.as_str().map(str::to_string))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| endpoint_id.chars().take(8).collect())
}

fn extract_ssh_host_key(metadata_raw: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(metadata_raw)
        .ok()
        .and_then(|v| v.get("sshHostKey")?.as_str().map(str::to_string))
        .filter(|s| !s.is_empty())
}

fn extract_relay_auth_token(identity_raw: &str) -> Option<String> {
    let val = serde_json::from_str::<serde_json::Value>(identity_raw).ok()?;
    val.get("authToken")
        .or_else(|| val.get("auth_token"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

pub async fn build_endpoint_snapshot(
    pool: &SqlitePool,
    policy_key: &ed25519_dalek::SigningKey,
    endpoint_id: &str,
) -> anyhow::Result<EndpointSnapshot> {
    let endpoint_row: Option<EndpointRow> = sqlx::query_as(
        "SELECT e.organization_id, e.ipv6_enabled, o.snapshot_version, e.labels, \
                e.expired_at, CAST(e.inactivity_ttl AS TEXT), e.last_seen, o.settings \
         FROM devices e \
         JOIN organization o ON o.id = e.organization_id \
         WHERE e.endpoint_id = $1",
    )
    .bind(endpoint_id)
    .fetch_optional(pool)
    .await?;

    let (
        organization_id,
        ipv6_enabled,
        org_version,
        labels_raw,
        expired_at_raw,
        inactivity_ttl_raw,
        last_seen_raw,
        org_settings_raw,
    ) = endpoint_row.ok_or_else(|| anyhow::anyhow!("endpoint not found"))?;
    let labels_value: serde_json::Value =
        serde_json::from_str(&labels_raw).unwrap_or_else(|_| serde_json::json!({}));
    let labels = crate::server::control::device_labels::normalize_labels(&labels_value);
    let expires_at = compute_expires_at(
        expired_at_raw.as_deref(),
        inactivity_ttl_raw.as_deref(),
        &last_seen_raw,
        &org_settings_raw,
    );
    let tenant_ipv6 = if ipv6_enabled {
        Some(crate::server::common::ipv6::derive_tenant_ipv6(
            endpoint_id,
        )?)
    } else {
        None
    };

    let membership_rows: Vec<(String, String, String, i32, i64, String)> = sqlx::query_as(
        "SELECT nm.network_id, n.name, nm.assigned_ip, n.mtu, n.version, e.metadata \
         FROM network_memberships nm \
         JOIN networks n ON n.id = nm.network_id \
         JOIN devices e ON e.endpoint_id = nm.endpoint_id \
         WHERE nm.endpoint_id = $1 AND nm.status = 'active'",
    )
    .bind(endpoint_id)
    .fetch_all(pool)
    .await?;

    let network_revision_rows: Vec<(String, i64)> = sqlx::query_as(
        "SELECT nm.network_id, n.version FROM network_memberships nm \
         JOIN networks n ON n.id = nm.network_id WHERE nm.endpoint_id = $1",
    )
    .bind(endpoint_id)
    .fetch_all(pool)
    .await?;
    let network_revisions = network_revision_rows
        .into_iter()
        .filter_map(|(network_id, version)| {
            Uuid::parse_str(&network_id)
                .ok()
                .map(|id| (id, version as u64))
        })
        .collect();
    let mut memberships = Vec::with_capacity(membership_rows.len());
    for (network_id_str, network_name, assigned_ip, mtu, network_version, metadata_raw) in
        membership_rows
    {
        let network_id = Uuid::parse_str(&network_id_str)?;
        let assigned_ipv4 = pg_inet::parse_ipv4_addr(&assigned_ip)?;
        let self_hostname = extract_hostname(&metadata_raw, endpoint_id);
        let prefix = network_prefix(pool, network_id).await?;
        let ipv4_peers = load_ipv4_peers(pool, network_id, endpoint_id, &network_name).await?;
        let subnet_routes = load_subnet_routes(pool, network_id).await?;
        let hostname_routes = load_hostname_routes(pool, network_id).await?;
        let exit_nodes = load_exit_nodes(pool, network_id).await?;
        let device_profile = load_device_profile(pool, endpoint_id, network_id).await?;
        let active_serves = load_active_serves(pool, network_id)
            .await
            .unwrap_or_default();
        let tunnel_config = load_tunnel_config(pool, endpoint_id, network_id)
            .await
            .unwrap_or_default();
        let self_tags = load_device_tags(pool, endpoint_id).await?;
        let policy = crate::server::control::policy_store::load_network_bundle(
            pool,
            policy_key,
            network_id,
            network_version as u64,
        )
        .await?;
        let bootstrap = ipv4_peers
            .iter()
            .take(5)
            .map(|p| p.endpoint_id.clone())
            .collect();
        let gossip_topic_hex = hex::encode(blake3::hash(network_id.as_bytes()).as_bytes());
        let agent_policy = load_merged_agent_policy(pool, &organization_id, network_id)
            .await
            .unwrap_or_default();
        memberships.push(NetworkMembershipSnapshot {
            network_id,
            network_name,
            assigned_ipv4,
            prefix,
            mtu: mtu as u16,
            ipv4_peers,
            subnet_routes,
            hostname_routes,
            dns: DnsConfig::default(),
            exit_nodes,
            device_profile,
            active_serves,
            tunnel_config,
            self_tags,
            self_hostname,
            policy,
            gossip_bootstrap: bootstrap,
            gossip_topic_hex,
            agent_policy,
            version: network_version as u64,
        });
    }

    let ipv6_peers = if ipv6_enabled {
        load_ipv6_peers(pool, &organization_id, endpoint_id).await?
    } else {
        vec![]
    };

    let org_policy = crate::server::control::policy_store::load_org_bundle(
        pool,
        policy_key,
        &organization_id,
        org_version as u64,
    )
    .await?;

    let org_ca_pem = load_org_ca_pem(pool, &organization_id).await.ok().flatten();
    let org_agent_policy = load_org_agent_policy(pool, &organization_id)
        .await
        .unwrap_or_default();

    let relay_policy = load_org_relay_policy(pool, &organization_id)
        .await
        .unwrap_or(RelayPolicy::Inherit);
    let deployment_relays = load_deployment_relays(pool).await.unwrap_or_default();
    let org_relays = load_org_relays(pool, &organization_id)
        .await
        .unwrap_or_default();
    let connectivity_relays =
        relay_map::build_effective_relays(relay_policy, &deployment_relays, &org_relays);
    let connectivity_relay_fallback = relay_map::connectivity_relay_fallback(&connectivity_relays);

    Ok(EndpointSnapshot {
        ipv6_enabled,
        tenant_ipv6,
        memberships,
        network_revisions,
        ipv6_peers,
        org_policy,
        policy_verifying_key: Some(hex::encode(policy_key.verifying_key().to_bytes())),
        agent_policy: org_agent_policy,
        connectivity_relays,
        connectivity_relay_fallback,
        org_ca_pem,
        labels,
        expires_at,
        version: org_version as u64,
    })
}

async fn load_org_relay_policy(
    pool: &SqlitePool,
    organization_id: &str,
) -> anyhow::Result<RelayPolicy> {
    let row: Option<(String,)> =
        sqlx::query_as("SELECT policy FROM organization_relay_settings WHERE organization_id = $1")
            .bind(organization_id)
            .fetch_optional(pool)
            .await?;
    Ok(match row.as_ref().map(|(p,)| p.as_str()) {
        Some("augment") => RelayPolicy::Augment,
        Some("exclusive") => RelayPolicy::Exclusive,
        _ => RelayPolicy::Inherit,
    })
}

async fn load_deployment_relays(pool: &SqlitePool) -> anyhow::Result<Vec<RelayRow>> {
    let rows: Vec<RelayDbRow> = sqlx::query_as(
        "SELECT url, region, identity, organization_id, status \
         FROM relays \
         WHERE organization_id IS NULL AND status = 'healthy'",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(url, region, identity, organization_id, status)| RelayRow {
                url,
                region: Some(region).filter(|r| !r.is_empty()),
                auth_token: extract_relay_auth_token(&identity),
                organization_id,
                status,
            },
        )
        .collect())
}

async fn load_org_relays(
    pool: &SqlitePool,
    organization_id: &str,
) -> anyhow::Result<Vec<RelayRow>> {
    let rows: Vec<RelayDbRow> = sqlx::query_as(
        "SELECT url, region, identity, organization_id, status \
         FROM relays \
         WHERE organization_id = $1 AND status = 'healthy'",
    )
    .bind(organization_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(url, region, identity, organization_id, status)| RelayRow {
                url,
                region: Some(region).filter(|r| !r.is_empty()),
                auth_token: extract_relay_auth_token(&identity),
                organization_id,
                status,
            },
        )
        .collect())
}

async fn load_org_agent_policy(
    pool: &SqlitePool,
    organization_id: &str,
) -> anyhow::Result<crate::server::common::RemoteAgentPolicy> {
    let row: Option<(String,)> = sqlx::query_as("SELECT settings FROM organization WHERE id = $1")
        .bind(organization_id)
        .fetch_optional(pool)
        .await?;
    let Some((raw,)) = row else {
        return Ok(crate::server::common::RemoteAgentPolicy::default());
    };
    let parsed = serde_json::from_str::<serde_json::Value>(&raw)
        .ok()
        .and_then(|v| v.get("agentPolicy").cloned())
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    Ok(parsed)
}

async fn load_network_agent_policy(
    pool: &SqlitePool,
    network_id: Uuid,
) -> anyhow::Result<crate::server::common::RemoteAgentPolicy> {
    let row: Option<(String,)> = sqlx::query_as("SELECT settings FROM networks WHERE id = $1")
        .bind(network_id.to_string())
        .fetch_optional(pool)
        .await?;
    let Some((raw,)) = row else {
        return Ok(crate::server::common::RemoteAgentPolicy::default());
    };
    let parsed = serde_json::from_str::<serde_json::Value>(&raw)
        .ok()
        .and_then(|v| v.get("agentPolicy").cloned())
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    Ok(parsed)
}

async fn load_merged_agent_policy(
    pool: &SqlitePool,
    organization_id: &str,
    network_id: Uuid,
) -> anyhow::Result<crate::server::common::RemoteAgentPolicy> {
    let org = load_org_agent_policy(pool, organization_id).await?;
    let network = load_network_agent_policy(pool, network_id).await?;
    Ok(crate::server::common::inherit_remote_policy(&org, &network))
}

async fn load_org_ca_pem(
    pool: &SqlitePool,
    organization_id: &str,
) -> anyhow::Result<Option<String>> {
    let row: Option<(String,)> = sqlx::query_as(
        "SELECT certificate_pem FROM organization_cas \
         WHERE organization_id = $1 AND status = 'active'",
    )
    .bind(organization_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|(pem,)| pem))
}

async fn load_active_serves(
    pool: &SqlitePool,
    network_id: Uuid,
) -> anyhow::Result<Vec<ActiveServe>> {
    let rows: Vec<(String, String, i32, String, String)> = sqlx::query_as(
        "SELECT id, endpoint_id, local_port, protocol, internal_hostname \
         FROM serves \
         WHERE network_id = $1 AND status = 'active'",
    )
    .bind(network_id.to_string())
    .fetch_all(pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(
            |(id, endpoint_id, port, protocol, internal_hostname)| ActiveServe {
                id,
                endpoint_id,
                hostname: internal_hostname
                    .split('.')
                    .next()
                    .unwrap_or("")
                    .to_string(),
                port: port as u16,
                protocol,
                internal_hostname,
            },
        )
        .collect())
}

#[allow(clippy::type_complexity)]
async fn load_tunnel_config(
    pool: &SqlitePool,
    endpoint_id: &str,
    network_id: Uuid,
) -> anyhow::Result<Vec<TunnelConfig>> {
    let rows: Vec<(
        String,
        i32,
        String,
        String,
        String,
        Option<String>,
        Option<String>,
        String,
    )> = sqlx::query_as(
        "SELECT t.id, t.local_port, t.protocol, t.subdomain, t.public_hostname, \
                e.public_key, e.domain, t.status \
         FROM tunnels t \
         LEFT JOIN edges e ON e.id = t.edge_id \
         WHERE t.endpoint_id = $1 AND t.network_id = $2 \
           AND t.status IN ('connecting', 'active')",
    )
    .bind(endpoint_id)
    .bind(network_id.to_string())
    .fetch_all(pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(
            |(
                id,
                local_port,
                protocol,
                subdomain,
                public_hostname,
                edge_endpoint,
                _edge_domain,
                status,
            )| TunnelConfig {
                id,
                local_port: local_port as u16,
                protocol,
                subdomain,
                public_hostname,
                // iroh endpoint id of the edge (dial target). Domain is in public_hostname.
                edge_addr: edge_endpoint.unwrap_or_default(),
                // Deliberately blank: TunnelManager starts only on OpenTunnel.
                // On agent WS reconnect, control plane re-pushes OpenTunnel with
                // Snapshot never carries secrets; reconnect loads from tunnel_secrets.
                edge_auth_token: String::new(),
                status,
            },
        )
        .collect())
}

async fn network_prefix(pool: &SqlitePool, network_id: Uuid) -> anyhow::Result<u8> {
    let (cidr,): (String,) = sqlx::query_as("SELECT cidr FROM networks WHERE id = $1")
        .bind(network_id.to_string())
        .fetch_one(pool)
        .await?;
    match pg_inet::parse_ipnet(&cidr)? {
        ipnet::IpNet::V4(n) => Ok(n.prefix_len()),
        _ => Ok(24),
    }
}

async fn load_exit_nodes(pool: &SqlitePool, network_id: Uuid) -> anyhow::Result<Vec<ExitNodeInfo>> {
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT e.endpoint_id, nm.assigned_ip, e.allowed_cidrs \
         FROM exit_node_config e \
         JOIN network_memberships nm \
           ON nm.endpoint_id = e.endpoint_id AND nm.network_id = e.network_id \
         WHERE e.network_id = $1 AND e.enabled = 1 AND nm.status = 'active'",
    )
    .bind(network_id.to_string())
    .fetch_all(pool)
    .await?;

    let mut nodes = Vec::with_capacity(rows.len());
    for (endpoint_id, assigned_ip, allowed_raw) in rows {
        let via_ip = match pg_inet::parse_ipv4_addr(&assigned_ip) {
            Ok(ip) => ip,
            Err(_) => continue,
        };
        let allowed: Vec<String> = serde_json::from_str(&allowed_raw).unwrap_or_default();
        let mut allowed_cidrs = Vec::new();
        for c in allowed {
            if let Ok(ipnet::IpNet::V4(n)) = pg_inet::parse_ipnet(&c) {
                allowed_cidrs.push(n);
            }
        }
        if allowed_cidrs.is_empty() {
            allowed_cidrs.push("0.0.0.0/0".parse()?);
        }
        nodes.push(ExitNodeInfo {
            endpoint_id,
            via_ip,
            allowed_cidrs,
        });
    }
    Ok(nodes)
}

async fn load_device_profile(
    pool: &SqlitePool,
    endpoint_id: &str,
    network_id: Uuid,
) -> anyhow::Result<DeviceProfile> {
    let row: Option<(Option<String>, String, String)> = sqlx::query_as(
        "SELECT exit_node_endpoint_id, split_tunnel_mode, split_tunnel_cidrs \
         FROM device_profiles \
         WHERE endpoint_id = $1 AND network_id = $2",
    )
    .bind(endpoint_id)
    .bind(network_id.to_string())
    .fetch_optional(pool)
    .await?;

    let Some((exit_node, mode, cidrs_raw)) = row else {
        return Ok(DeviceProfile::default());
    };

    let split_tunnel_mode = match mode.as_str() {
        "include" => SplitTunnelMode::Include,
        _ => SplitTunnelMode::Exclude,
    };
    let cidrs: Vec<String> = serde_json::from_str(&cidrs_raw).unwrap_or_default();
    let mut split_tunnel_cidrs = Vec::new();
    for c in cidrs {
        if let Ok(ipnet::IpNet::V4(n)) = pg_inet::parse_ipnet(&c) {
            split_tunnel_cidrs.push(n);
        }
    }

    Ok(DeviceProfile {
        exit_node_endpoint_id: exit_node,
        split_tunnel_mode,
        split_tunnel_cidrs,
        allow_local_lan: true,
    })
}

async fn load_hostname_routes(
    pool: &SqlitePool,
    network_id: Uuid,
) -> anyhow::Result<Vec<HostnameRoute>> {
    let rows: Vec<(String, String, bool, Option<String>, String)> = sqlx::query_as(
        "SELECT COALESCE(ng.active_endpoint_id, hr.endpoint_id) AS via_endpoint_id, \
                hr.hostname, hr.is_wildcard, hr.target_ip, nm.assigned_ip \
         FROM hostname_routes hr \
         LEFT JOIN node_group_members ngm ON ngm.endpoint_id = hr.endpoint_id \
         LEFT JOIN node_groups ng \
           ON ng.id = ngm.group_id AND ng.ha_enabled = 1 AND ng.network_id = hr.network_id \
         JOIN network_memberships nm \
           ON nm.endpoint_id = COALESCE(ng.active_endpoint_id, hr.endpoint_id) \
          AND nm.network_id = hr.network_id \
         WHERE hr.network_id = $1 AND hr.enabled = 1 AND nm.status = 'active'",
    )
    .bind(network_id.to_string())
    .fetch_all(pool)
    .await?;

    let mut routes = Vec::with_capacity(rows.len());
    for (via_endpoint_id, hostname, is_wildcard, target_ip, assigned_ip) in rows {
        let via_ip = match pg_inet::parse_ipv4_addr(&assigned_ip) {
            Ok(ip) => ip,
            Err(_) => continue,
        };
        let target_ip = match target_ip {
            Some(ip) => match pg_inet::parse_ipv4_addr(&ip) {
                Ok(v) => Some(v),
                Err(_) => continue,
            },
            None => None,
        };
        routes.push(HostnameRoute {
            hostname,
            via_endpoint_id,
            via_ip,
            is_wildcard,
            target_ip,
        });
    }
    Ok(routes)
}

async fn load_subnet_routes(
    pool: &SqlitePool,
    network_id: Uuid,
) -> anyhow::Result<Vec<SubnetRoute>> {
    // When the advertising machine is in an HA group, peers see the active member as via.
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT COALESCE(ng.active_endpoint_id, sr.endpoint_id) AS via_endpoint_id, \
                sr.cidr, nm.assigned_ip \
         FROM subnet_routes sr \
         LEFT JOIN node_group_members ngm ON ngm.endpoint_id = sr.endpoint_id \
         LEFT JOIN node_groups ng \
           ON ng.id = ngm.group_id AND ng.ha_enabled = 1 AND ng.network_id = sr.network_id \
         JOIN network_memberships nm \
           ON nm.endpoint_id = COALESCE(ng.active_endpoint_id, sr.endpoint_id) \
          AND nm.network_id = sr.network_id \
         WHERE sr.network_id = $1 AND sr.enabled = 1 AND nm.status = 'active'",
    )
    .bind(network_id.to_string())
    .fetch_all(pool)
    .await?;

    let mut routes = Vec::with_capacity(rows.len());
    for (via_endpoint_id, cidr, assigned_ip) in rows {
        let ipnet::IpNet::V4(cidr) = pg_inet::parse_ipnet(&cidr)? else {
            continue;
        };
        let via_ip = match pg_inet::parse_ipv4_addr(&assigned_ip) {
            Ok(ip) => ip,
            Err(_) => continue,
        };
        routes.push(SubnetRoute {
            cidr,
            via_endpoint_id,
            via_ip,
        });
    }
    Ok(routes)
}

async fn load_ipv4_peers(
    pool: &SqlitePool,
    network_id: Uuid,
    self_endpoint_id: &str,
    _network_name: &str,
) -> anyhow::Result<Vec<PeerEntry>> {
    // Mesh routing must include every active member. Dashboard presence
    // (`agent_connected`) is separate - gating peers on WS heartbeat made one
    // offline agent wipe the other side's routes (0 total peers).
    let peer_rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT e.endpoint_id, e.metadata, nm.assigned_ip \
         FROM network_memberships nm \
         JOIN devices e ON e.endpoint_id = nm.endpoint_id \
         WHERE nm.network_id = $1 AND nm.status = 'active' AND nm.endpoint_id <> $2 \
           AND e.expired_at IS NULL",
    )
    .bind(network_id.to_string())
    .bind(self_endpoint_id)
    .fetch_all(pool)
    .await?;

    let mut peers = Vec::with_capacity(peer_rows.len());
    for (eid, metadata_raw, assigned_ip) in peer_rows {
        let ip = match pg_inet::parse_ipv4_addr(&assigned_ip) {
            Ok(ip) => ip,
            Err(_) => continue,
        };
        let host = extract_hostname(&metadata_raw, &eid);
        let ssh_host_key = extract_ssh_host_key(&metadata_raw);
        let tag_rows: Vec<(String,)> =
            sqlx::query_as("SELECT tag FROM device_tags WHERE endpoint_id = $1")
                .bind(&eid)
                .fetch_all(pool)
                .await?;
        peers.push(PeerEntry {
            ip,
            endpoint_id: eid,
            hostname: host,
            tags: tag_rows.into_iter().map(|(t,)| t).collect(),
            ssh_host_key,
        });
    }
    Ok(peers)
}

async fn load_ipv6_peers(
    pool: &SqlitePool,
    organization_id: &str,
    self_endpoint_id: &str,
) -> anyhow::Result<Vec<Ipv6PeerEntry>> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT endpoint_id, metadata \
         FROM devices \
         WHERE organization_id = $1 AND ipv6_enabled = 1 AND endpoint_id <> $2",
    )
    .bind(organization_id)
    .bind(self_endpoint_id)
    .fetch_all(pool)
    .await?;

    let mut peers = Vec::with_capacity(rows.len());
    for (eid, metadata_raw) in rows {
        let ip = crate::server::common::ipv6::derive_tenant_ipv6(&eid)?;
        let host = extract_hostname(&metadata_raw, &eid);
        let tag_rows: Vec<(String,)> =
            sqlx::query_as("SELECT tag FROM device_tags WHERE endpoint_id = $1")
                .bind(&eid)
                .fetch_all(pool)
                .await?;
        peers.push(Ipv6PeerEntry {
            ip,
            endpoint_id: eid,
            hostname: host,
            tags: tag_rows.into_iter().map(|(t,)| t).collect(),
        });
    }
    Ok(peers)
}

async fn load_device_tags(pool: &SqlitePool, endpoint_id: &str) -> anyhow::Result<Vec<String>> {
    let tag_rows: Vec<(String,)> =
        sqlx::query_as("SELECT tag FROM device_tags WHERE endpoint_id = $1")
            .bind(endpoint_id)
            .fetch_all(pool)
            .await?;
    Ok(tag_rows.into_iter().map(|(t,)| t).collect())
}
