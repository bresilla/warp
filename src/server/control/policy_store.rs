use crate::server::common::policy::{
    Action, DefaultAction, IcmpPolicy, PolicyBundle, PolicyRule, Protocol, RuleScope, Selector,
    SshAction, SshPolicyRule,
};
use crate::server::common::posture::PostureEnforcementConfig;
use ed25519_dalek::{Signer, SigningKey};
use sqlx::SqlitePool;
use std::collections::HashMap;
use uuid::Uuid;

#[derive(sqlx::FromRow)]
struct Row {
    src_selector: String,
    dst_selector: String,
    action: String,
    ports: String,
    protocol: Option<String>,
    priority: i32,
    order_index: i32,
    enabled: bool,
    slug: Option<String>,
    src_posture: Option<String>,
}

#[derive(sqlx::FromRow)]
struct SshRow {
    src_selector: String,
    dst_selector: String,
    action: String,
    users: String,
    record: bool,
    recorder: Option<String>,
    enforce_recorder: bool,
    check_period_secs: Option<i64>,
    priority: i32,
}

#[derive(sqlx::FromRow)]
struct PostureDefinitionRow {
    name: String,
    assertions: String,
}

#[derive(sqlx::FromRow)]
struct NetworkAclMeta {
    default_action: String,
    icmp_policy: String,
}

pub async fn load_network_bundle(
    pool: &SqlitePool,
    signing_key: &SigningKey,
    network_id: Uuid,
    version: u64,
) -> anyhow::Result<PolicyBundle> {
    let network_id_str = network_id.to_string();
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT src_selector, dst_selector, action, ports, protocol, priority, \
                order_index, enabled, slug, src_posture \
         FROM policies \
         WHERE network_id = $1 AND enabled = 1 \
         ORDER BY order_index ASC, priority ASC",
    )
    .bind(&network_id_str)
    .fetch_all(pool)
    .await?;

    let ssh_rows: Vec<SshRow> = sqlx::query_as(
        "SELECT src_selector, dst_selector, action, users, record, recorder, \
                enforce_recorder, check_period_secs, priority \
         FROM ssh_policies WHERE network_id = $1 ORDER BY priority DESC",
    )
    .bind(&network_id_str)
    .fetch_all(pool)
    .await?;

    let meta: NetworkAclMeta =
        sqlx::query_as("SELECT default_action, icmp_policy FROM networks WHERE id = $1")
            .bind(&network_id_str)
            .fetch_one(pool)
            .await?;

    let org_id: String = sqlx::query_scalar("SELECT organization_id FROM networks WHERE id = $1")
        .bind(&network_id_str)
        .fetch_one(pool)
        .await?;

    let posture_meta = load_posture_metadata(pool, &org_id, Some(network_id)).await?;
    sign_bundle(
        signing_key,
        rows,
        ssh_rows,
        version,
        RuleScope::Network,
        parse_default_action(&meta.default_action),
        parse_icmp_policy(&meta.icmp_policy),
        posture_meta.postures,
        posture_meta.default_src_posture,
        posture_meta.posture_enforcement,
    )
}

pub async fn load_org_bundle(
    pool: &SqlitePool,
    signing_key: &SigningKey,
    organization_id: &str,
    version: u64,
) -> anyhow::Result<PolicyBundle> {
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT src_selector, dst_selector, action, ports, protocol, priority, \
                order_index, enabled, slug, src_posture \
         FROM policies \
         WHERE organization_id = $1 AND network_id IS NULL AND enabled = 1 \
         ORDER BY order_index ASC, priority ASC",
    )
    .bind(organization_id)
    .fetch_all(pool)
    .await?;

    // Org-level SSH rules are not modeled yet; network-scoped only.
    // Org bundles carry deny guardrails only; default/icmp come from the network on merge.
    let posture_meta = load_posture_metadata(pool, organization_id, None).await?;
    sign_bundle(
        signing_key,
        rows,
        Vec::new(),
        version,
        RuleScope::Organization,
        DefaultAction::Allow,
        IcmpPolicy::Allow,
        posture_meta.postures,
        posture_meta.default_src_posture,
        posture_meta.posture_enforcement,
    )
}

fn parse_default_action(raw: &str) -> DefaultAction {
    match raw {
        "deny" => DefaultAction::Deny,
        _ => DefaultAction::Allow,
    }
}

fn parse_icmp_policy(raw: &str) -> IcmpPolicy {
    match raw {
        "acl" => IcmpPolicy::Acl,
        "deny" => IcmpPolicy::Deny,
        _ => IcmpPolicy::Allow,
    }
}

struct PostureMetadata {
    postures: HashMap<String, Vec<String>>,
    default_src_posture: Vec<String>,
    posture_enforcement: Option<PostureEnforcementConfig>,
}

/// Load posture defs + settings with inheritance: network ← org ← empty/defaults.
async fn load_posture_metadata(
    pool: &SqlitePool,
    organization_id: &str,
    network_id: Option<Uuid>,
) -> anyhow::Result<PostureMetadata> {
    // Org-level definitions first.
    let org_defs: Vec<PostureDefinitionRow> = sqlx::query_as(
        "SELECT name, assertions FROM posture_definitions \
         WHERE organization_id = $1 AND network_id IS NULL",
    )
    .bind(organization_id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let mut postures: HashMap<String, Vec<String>> = org_defs
        .into_iter()
        .map(|d| {
            let assertions: Vec<String> = serde_json::from_str(&d.assertions).unwrap_or_default();
            (d.name, assertions)
        })
        .collect();

    if let Some(nid) = network_id {
        let net_defs: Vec<PostureDefinitionRow> = sqlx::query_as(
            "SELECT name, assertions FROM posture_definitions \
             WHERE organization_id = $1 AND network_id = $2",
        )
        .bind(organization_id)
        .bind(nid.to_string())
        .fetch_all(pool)
        .await
        .unwrap_or_default();
        for d in net_defs {
            let assertions: Vec<String> = serde_json::from_str(&d.assertions).unwrap_or_default();
            postures.insert(d.name, assertions);
        }
    }

    let org_settings =
        crate::server::control::posture::load_settings_row(pool, organization_id, None)
            .await
            .unwrap_or(None);

    let net_settings = if let Some(nid) = network_id {
        crate::server::control::posture::load_settings_row(pool, organization_id, Some(nid))
            .await
            .unwrap_or(None)
    } else {
        None
    };

    // Network row fully replaces org row when present (simple inheritance).
    let settings = net_settings.or(org_settings);

    let (default_src_posture, posture_enforcement) = match settings {
        Some(s) => {
            let default_src_posture = s.default_src_posture.clone();
            (
                default_src_posture,
                Some(crate::server::control::posture::to_enforcement(s)),
            )
        }
        None => (Vec::new(), None),
    };

    Ok(PostureMetadata {
        postures,
        default_src_posture,
        posture_enforcement,
    })
}

#[allow(clippy::too_many_arguments)]
fn sign_bundle(
    signing_key: &SigningKey,
    rows: Vec<Row>,
    ssh_rows: Vec<SshRow>,
    version: u64,
    scope: RuleScope,
    default_action: DefaultAction,
    icmp_policy: IcmpPolicy,
    postures: HashMap<String, Vec<String>>,
    default_src_posture: Vec<String>,
    posture_enforcement: Option<PostureEnforcementConfig>,
) -> anyhow::Result<PolicyBundle> {
    let mut rules = Vec::with_capacity(rows.len());
    for r in rows {
        let src: Selector = serde_json::from_str(&r.src_selector)?;
        let dst: Selector = serde_json::from_str(&r.dst_selector)?;
        let ports: Vec<crate::server::common::policy::PortRange> =
            serde_json::from_str(&r.ports).unwrap_or_default();
        let explicit_posture: Vec<String> = r
            .src_posture
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_default();
        rules.push(PolicyRule {
            src,
            dst,
            action: if r.action == "allow" {
                Action::Allow
            } else {
                Action::Deny
            },
            ports,
            protocol: r.protocol.and_then(|p| match p.as_str() {
                "tcp" => Some(Protocol::Tcp),
                "udp" => Some(Protocol::Udp),
                "icmp" => Some(Protocol::Icmp),
                "icmpv6" => Some(Protocol::Icmpv6),
                "any" => Some(Protocol::Any),
                _ => None,
            }),
            priority: r.priority,
            order_index: r.order_index,
            scope,
            enabled: r.enabled,
            slug: r.slug,
            src_posture: if explicit_posture.is_empty() {
                default_src_posture.clone()
            } else {
                explicit_posture
            },
        });
    }

    let ssh_rules = ssh_rows
        .into_iter()
        .filter_map(|r| {
            let action = match r.action.as_str() {
                "accept" => SshAction::Accept,
                "check" => SshAction::Check,
                "deny" => SshAction::Deny,
                _ => return None,
            };
            let src: Selector = serde_json::from_str(&r.src_selector).ok()?;
            let dst: Selector = serde_json::from_str(&r.dst_selector).ok()?;
            let users: Vec<String> = serde_json::from_str(&r.users).unwrap_or_default();
            let recorder: Option<Selector> = r
                .recorder
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok());
            Some(SshPolicyRule {
                src,
                dst,
                action,
                users,
                record: r.record,
                recorder,
                enforce_recorder: r.enforce_recorder,
                check_period_secs: r.check_period_secs.map(|s| s as u64),
                priority: r.priority,
            })
        })
        .collect::<Vec<_>>();

    let mut bundle = PolicyBundle {
        rules,
        ssh_rules,
        version,
        signature: String::new(),
        default_action,
        icmp_policy,
        postures,
        default_src_posture,
        posture_enforcement,
    };
    let sign_bytes = crate::server::common::policy::policy_bundle_sign_bytes(&bundle)?;
    let sig = signing_key.sign(&sign_bytes);
    bundle.signature =
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, sig.to_bytes());
    Ok(bundle)
}
