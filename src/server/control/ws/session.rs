//! Agent WebSocket session loop.

use std::time::{Duration, Instant};

use crate::server::common::ws::{ClientMsg, ServerMsg};
use axum::extract::ws::{Message, WebSocket};
use futures_util::{SinkExt, StreamExt};

use crate::server::control::db;
use crate::server::control::presence::HEARTBEAT_STALE_SECS;
use crate::server::control::state::SharedState;

pub async fn run_ws(
    state: SharedState,
    socket: WebSocket,
    endpoint_id: String,
    organization_id: String,
    network_ids: Vec<uuid::Uuid>,
    public_ip: Option<std::net::IpAddr>,
) {
    tracing::info!(%endpoint_id, %organization_id, ?public_ip, "ws connected");

    if let Err(e) =
        crate::server::control::presence::mark_agent_connected(&state.pool, &endpoint_id, public_ip)
            .await
    {
        tracing::warn!(?e, %endpoint_id, "failed to mark agent connected");
    }

    // Stamp this session so cleanup does not clear a newer reconnect.
    let session_connected_at_micros: Option<i64> = match sqlx::query_as::<_, (Option<String>,)>(
        "SELECT connected_at FROM devices WHERE endpoint_id = $1",
    )
    .bind(&endpoint_id)
    .fetch_optional(&state.pool)
    .await
    {
        Ok(Some((Some(at),))) => at
            .parse::<jiff::Timestamp>()
            .ok()
            .map(|ts| ts.as_microsecond()),
        Ok(_) => None,
        Err(e) => {
            tracing::warn!(?e, %endpoint_id, "failed to read session connected_at");
            None
        }
    };

    let (mut ws_tx, mut ws_rx) = socket.split();
    let mut rx = state.ws_hub.register(
        endpoint_id.clone(),
        organization_id.clone(),
        network_ids.clone(),
    );

    if let Ok(snap) = crate::server::control::snapshot::build_endpoint_snapshot(
        &state.pool,
        &state.policy_key,
        &endpoint_id,
    )
    .await
    {
        let msg = ServerMsg::Snapshot(Box::new(snap));
        if let Ok(txt) = serde_json::to_string(&msg) {
            let _ = ws_tx.send(Message::text(txt)).await;
        }
    }

    // Snapshot omits edge_auth_token; re-push OpenTunnel / StartServe so the
    // agent TunnelManager / ServeManager actually (re)start workloads.
    crate::server::control::reconnect::replay_endpoint_workloads(&state, &endpoint_id).await;

    let hub = state.ws_hub.clone();
    let ep_for_cleanup = endpoint_id.clone();

    let mut send_task = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            let Ok(txt) = serde_json::to_string(&msg) else {
                continue;
            };
            if ws_tx.send(Message::text(txt)).await.is_err() {
                break;
            }
        }
    });

    // Inbound reader with idle timeout (half-open TCP otherwise keeps presence "Online").
    let pool = state.pool.clone();
    let ep = endpoint_id.clone();
    let posture_state = state.clone();
    let mut recv_task = tokio::spawn(async move {
        let mut last_heartbeat = Instant::now();
        let mut idle_tick = tokio::time::interval(Duration::from_secs(15));
        idle_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let idle_limit = Duration::from_secs(HEARTBEAT_STALE_SECS as u64);

        loop {
            tokio::select! {
                msg = ws_rx.next() => {
                    let Some(Ok(msg)) = msg else {
                        break;
                    };
                    match msg {
                Message::Text(txt) => {
                    match serde_json::from_str::<ClientMsg>(txt.as_str()) {
                        Ok(cm) => {
                        match cm {
                            ClientMsg::Heartbeat { .. } => {
                                last_heartbeat = Instant::now();
                                if let Err(e) = crate::server::control::presence::record_heartbeat(&pool, &ep).await
                                {
                                    tracing::warn!(?e, %ep, "heartbeat update failed");
                                }
                            }
                            ClientMsg::CloudRelayUsage { bytes: _ } => {}
                            ClientMsg::ServeReady { serve_id } => {
                                let now = db::now_rfc3339();
                                if let Err(e) = sqlx::query(
                                    "UPDATE serves SET status = 'active', updated_at = $3 \
                                     WHERE id = $1 AND endpoint_id = $2",
                                )
                                .bind(&serve_id)
                                .bind(&ep)
                                .bind(&now)
                                .execute(&pool)
                                .await
                                {
                                    tracing::warn!(?e, %serve_id, "ServeReady update failed");
                                } else {
                                    // Bump so mesh DNS includes the new active serve hostname.
                                    if let Ok(Some(network_id_str)) = sqlx::query_scalar::<_, String>(
                                        "SELECT network_id FROM serves WHERE id = $1",
                                    )
                                    .bind(&serve_id)
                                    .fetch_optional(&pool)
                                    .await
                                    {
                                        let _ = sqlx::query(
                                            "UPDATE networks SET version = version + 1 WHERE id = $1",
                                        )
                                        .bind(&network_id_str)
                                        .execute(&pool)
                                        .await;
                                        if let Ok(network_id) = uuid::Uuid::parse_str(&network_id_str) {
                                            let _ = crate::server::control::pg_notify::emit_network_changed(
                                                &pool, network_id,
                                            )
                                            .await;
                                        }
                                    }
                                    if let Err(e) =
                                        crate::server::control::entity_notify::notify_serve_status(&pool, &serve_id)
                                            .await
                                    {
                                        tracing::warn!(?e, %serve_id, "serve entity notify failed");
                                    }
                                }
                            }
                            ClientMsg::ServeStopped { serve_id } => {
                                let meta: Option<(String, String)> = match sqlx::query_as(
                                    "SELECT d.organization_id, s.network_id \
                                     FROM serves s \
                                     JOIN devices d ON d.endpoint_id = s.endpoint_id \
                                     WHERE s.id = $1 AND s.endpoint_id = $2",
                                )
                                .bind(&serve_id)
                                .bind(&ep)
                                .fetch_optional(&pool)
                                .await
                                {
                                    Ok(row) => row,
                                    Err(e) => {
                                        tracing::warn!(?e, %serve_id, "ServeStopped lookup failed");
                                        None
                                    }
                                };

                                if let Some((org_id, network_id_str)) = meta {
                                    if let Err(e) = sqlx::query(
                                        "DELETE FROM serves \
                                         WHERE id = $1 AND endpoint_id = $2",
                                    )
                                    .bind(&serve_id)
                                    .bind(&ep)
                                    .execute(&pool)
                                    .await
                                    {
                                        tracing::warn!(?e, %serve_id, "ServeStopped delete failed");
                                    } else {
                                        let _ = sqlx::query(
                                            "UPDATE networks SET version = version + 1 WHERE id = $1",
                                        )
                                        .bind(&network_id_str)
                                        .execute(&pool)
                                        .await;
                                        if let Ok(network_id) = uuid::Uuid::parse_str(&network_id_str)
                                            && let Err(e) =
                                                crate::server::control::pg_notify::emit_network_changed(&pool, network_id)
                                                    .await
                                        {
                                            tracing::warn!(
                                                ?e,
                                                %network_id,
                                                "ServeStopped network notify failed"
                                            );
                                        }
                                        if let Err(e) = crate::server::control::entity_notify::emit_serve_changed(
                                            &pool,
                                            &org_id,
                                            &network_id_str,
                                            &serve_id,
                                        )
                                        .await
                                        {
                                            tracing::warn!(
                                                ?e,
                                                %serve_id,
                                                "serve entity notify failed"
                                            );
                                        }
                                    }
                                }
                            }
                            ClientMsg::ServeFailed { serve_id, error } => {
                                let now = db::now_rfc3339();
                                if let Err(e) = sqlx::query(
                                    "UPDATE serves SET status = 'error', error_message = $3, \
                                     updated_at = $4 \
                                     WHERE id = $1 AND endpoint_id = $2",
                                )
                                .bind(&serve_id)
                                .bind(&ep)
                                .bind(&error)
                                .bind(&now)
                                .execute(&pool)
                                .await
                                {
                                    tracing::warn!(?e, %serve_id, "ServeFailed update failed");
                                } else if let Err(e) =
                                    crate::server::control::entity_notify::notify_serve_status(&pool, &serve_id)
                                        .await
                                {
                                    tracing::warn!(?e, %serve_id, "serve entity notify failed");
                                }
                            }
                            ClientMsg::ServePeerJoined {
                                serve_id,
                                peer_endpoint_id,
                                peer_hostname,
                            } => {
                                let session_row_id = uuid::Uuid::new_v4().to_string();
                                let now = db::now_rfc3339();
                                if let Err(e) = sqlx::query(
                                    "INSERT INTO serve_sessions \
                                       (id, serve_id, peer_endpoint_id, peer_hostname, \
                                        connected_at, bytes_in, bytes_out, last_seen_at) \
                                     SELECT $5, s.id, $2, $3, $6, 0, 0, $6 \
                                     FROM serves s \
                                     WHERE s.id = $1 AND s.endpoint_id = $4 \
                                     ON CONFLICT (serve_id, peer_endpoint_id) DO UPDATE SET \
                                       peer_hostname = COALESCE(EXCLUDED.peer_hostname, serve_sessions.peer_hostname), \
                                       connected_at = EXCLUDED.connected_at, \
                                       bytes_in = 0, \
                                       bytes_out = 0, \
                                       last_seen_at = EXCLUDED.last_seen_at",
                                )
                                .bind(&serve_id)
                                .bind(&peer_endpoint_id)
                                .bind(&peer_hostname)
                                .bind(&ep)
                                .bind(&session_row_id)
                                .bind(&now)
                                .execute(&pool)
                                .await
                                {
                                    tracing::warn!(?e, %serve_id, "ServePeerJoined upsert failed");
                                } else if let Err(e) =
                                    crate::server::control::entity_notify::notify_serve_status(&pool, &serve_id)
                                        .await
                                {
                                    tracing::warn!(?e, %serve_id, "serve entity notify failed");
                                }
                            }
                            ClientMsg::ServePeerLeft {
                                serve_id,
                                peer_endpoint_id,
                                bytes_in,
                                bytes_out,
                            } => {
                                if let Err(e) = sqlx::query(
                                    "DELETE FROM serve_sessions \
                                     WHERE serve_id IN ( \
                                       SELECT id FROM serves WHERE id = $1 AND endpoint_id = $2 \
                                     ) \
                                     AND peer_endpoint_id = $3",
                                )
                                .bind(&serve_id)
                                .bind(&ep)
                                .bind(&peer_endpoint_id)
                                .execute(&pool)
                                .await
                                {
                                    tracing::warn!(
                                        ?e,
                                        %serve_id,
                                        bytes_in,
                                        bytes_out,
                                        "ServePeerLeft delete failed"
                                    );
                                } else if let Err(e) =
                                    crate::server::control::entity_notify::notify_serve_status(&pool, &serve_id)
                                        .await
                                {
                                    tracing::warn!(?e, %serve_id, "serve entity notify failed");
                                }
                            }
                            ClientMsg::TunnelReady { tunnel_id } => {
                                let now = db::now_rfc3339();
                                if let Err(e) = sqlx::query(
                                    "UPDATE tunnels SET status = 'active', updated_at = $3 \
                                     WHERE id = $1 AND endpoint_id = $2",
                                )
                                .bind(&tunnel_id)
                                .bind(&ep)
                                .bind(&now)
                                .execute(&pool)
                                .await
                                {
                                    tracing::warn!(?e, %tunnel_id, "TunnelReady update failed");
                                } else if let Err(e) =
                                    crate::server::control::entity_notify::notify_tunnel_status(&pool, &tunnel_id)
                                        .await
                                {
                                    tracing::warn!(?e, %tunnel_id, "tunnel entity notify failed");
                                }
                            }
                            ClientMsg::TunnelStopped { tunnel_id } => {
                                let now = db::now_rfc3339();
                                if let Err(e) = sqlx::query(
                                    "UPDATE tunnels SET status = 'stopped', updated_at = $3 \
                                     WHERE id = $1 AND endpoint_id = $2",
                                )
                                .bind(&tunnel_id)
                                .bind(&ep)
                                .bind(&now)
                                .execute(&pool)
                                .await
                                {
                                    tracing::warn!(?e, %tunnel_id, "TunnelStopped update failed");
                                } else if let Err(e) =
                                    crate::server::control::entity_notify::notify_tunnel_status(&pool, &tunnel_id)
                                        .await
                                {
                                    tracing::warn!(?e, %tunnel_id, "tunnel entity notify failed");
                                }
                            }
                            ClientMsg::TunnelFailed { tunnel_id, error } => {
                                let now = db::now_rfc3339();
                                if let Err(e) = sqlx::query(
                                    "UPDATE tunnels SET status = 'error', error_message = $3, \
                                     updated_at = $4 \
                                     WHERE id = $1 AND endpoint_id = $2",
                                )
                                .bind(&tunnel_id)
                                .bind(&ep)
                                .bind(&error)
                                .bind(&now)
                                .execute(&pool)
                                .await
                                {
                                    tracing::warn!(?e, %tunnel_id, "TunnelFailed update failed");
                                } else if let Err(e) =
                                    crate::server::control::entity_notify::notify_tunnel_status(&pool, &tunnel_id)
                                        .await
                                {
                                    tracing::warn!(?e, %tunnel_id, "tunnel entity notify failed");
                                }
                            }
                            ClientMsg::SshSessionStarted {
                                session_id,
                                src_endpoint_id,
                                target_user,
                                src_hostname,
                                recorded,
                            } => {
                                let lookup: Result<Option<(String, String, String, String)>, _> = sqlx::query_as(
                                    "SELECT d.organization_id, nm.network_id, d.metadata, d.endpoint_id \
                                     FROM devices d \
                                     JOIN network_memberships nm ON nm.endpoint_id = d.endpoint_id \
                                       AND nm.status = 'active' \
                                     WHERE lower(d.endpoint_id) = lower($1) \
                                     LIMIT 1",
                                )
                                .bind(&ep)
                                .fetch_optional(&pool)
                                .await;

                                match lookup {
                                    Ok(Some((org_id, network_id, metadata_raw, dst_eid))) => {
                                        let dst_hostname = serde_json::from_str::<serde_json::Value>(&metadata_raw)
                                            .ok()
                                            .and_then(|v| v.get("hostname")?.as_str().map(str::to_string))
                                            .filter(|s| !s.is_empty())
                                            .unwrap_or_else(|| dst_eid.chars().take(8).collect());
                                        let now = db::now_rfc3339();
                                        match sqlx::query(
                                            "INSERT INTO ssh_sessions \
                                               (id, organization_id, network_id, src_endpoint_id, dst_endpoint_id, \
                                                src_hostname, dst_hostname, target_user, status, recorded, started_at) \
                                             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'active', $9, $10) \
                                             ON CONFLICT (id) DO NOTHING",
                                        )
                                        .bind(&session_id)
                                        .bind(&org_id)
                                        .bind(&network_id)
                                        .bind(&src_endpoint_id)
                                        .bind(&ep)
                                        .bind(&src_hostname)
                                        .bind(&dst_hostname)
                                        .bind(&target_user)
                                        .bind(recorded)
                                        .bind(&now)
                                        .execute(&pool)
                                        .await
                                        {
                                            Ok(res) if res.rows_affected() == 0 => {
                                                tracing::warn!(
                                                    %session_id,
                                                    dst = %ep,
                                                    src = %src_endpoint_id,
                                                    "SshSessionStarted insert skipped (duplicate id)"
                                                );
                                            }
                                            Ok(_) => {
                                                tracing::info!(
                                                    %session_id,
                                                    dst = %ep,
                                                    src = %src_endpoint_id,
                                                    %target_user,
                                                    "ssh session recorded"
                                                );
                                            }
                                            Err(e) => {
                                                tracing::warn!(?e, %session_id, "SshSessionStarted insert failed");
                                            }
                                        }
                                    }
                                    Ok(None) => {
                                        tracing::warn!(
                                            %session_id,
                                            dst = %ep,
                                            src = %src_endpoint_id,
                                            "SshSessionStarted insert matched no device/membership row"
                                        );
                                    }
                                    Err(e) => {
                                        tracing::warn!(?e, %session_id, "SshSessionStarted lookup failed");
                                    }
                                }
                            }
                            ClientMsg::SshSessionEnded {
                                session_id,
                                status,
                                duration_ms,
                            } => {
                                let status = if status.is_empty() {
                                    "ended".to_string()
                                } else {
                                    status
                                };
                                let now = db::now_rfc3339();
                                if let Err(e) = sqlx::query(
                                    "UPDATE ssh_sessions \
                                     SET status = $2, ended_at = $5, duration_ms = $3 \
                                     WHERE id = $1 AND dst_endpoint_id = $4",
                                )
                                .bind(&session_id)
                                .bind(&status)
                                .bind(duration_ms.map(|v| v as i32))
                                .bind(&ep)
                                .bind(&now)
                                .execute(&pool)
                                .await
                                {
                                    tracing::warn!(?e, %session_id, "SshSessionEnded update failed");
                                }
                            }
                            ClientMsg::SshRecordingSaved {
                                session_id,
                                recorder_endpoint_id: _,
                                duration_ms,
                                byte_size: _,
                                content_sha256: _,
                            } => {
                                if let Err(e) = sqlx::query(
                                    "UPDATE ssh_sessions SET recorded = 1, \
                                     duration_ms = COALESCE($2, duration_ms) \
                                     WHERE id = $1 AND lower(dst_endpoint_id) = lower($3)",
                                )
                                .bind(&session_id)
                                .bind(duration_ms.map(|v| v as i32))
                                .bind(&ep)
                                .execute(&pool)
                                .await
                                {
                                    tracing::warn!(
                                        ?e,
                                        %session_id,
                                        "SshRecordingSaved update failed"
                                    );
                                }
                            }
                            ClientMsg::TransferOffer {
                                transfer_id,
                                sender_endpoint_id,
                                receiver_endpoint_id,
                                file_name,
                                size,
                                blake3_hash,
                                status,
                                message,
                            } => {
                                if !sender_endpoint_id.eq_ignore_ascii_case(&ep) {
                                    tracing::warn!(
                                        %transfer_id,
                                        %ep,
                                        claimed_sender = %sender_endpoint_id,
                                        "rejecting TransferOffer with mismatched sender_endpoint_id"
                                    );
                                    continue;
                                }
                                let status = if status.is_empty() {
                                    "offered".to_string()
                                } else {
                                    status
                                };
                                let lookup: Result<Option<(String, String)>, _> = sqlx::query_as(
                                    "SELECT d.organization_id, nm.network_id \
                                     FROM devices d \
                                     JOIN network_memberships nm ON nm.endpoint_id = d.endpoint_id \
                                       AND nm.status = 'active' \
                                     WHERE d.endpoint_id = $1 \
                                     LIMIT 1",
                                )
                                .bind(&ep)
                                .fetch_optional(&pool)
                                .await;

                                match lookup {
                                    Ok(Some((org_id, network_id))) => {
                                        let now = db::now_rfc3339();
                                        if let Err(e) = sqlx::query(
                                            "INSERT INTO file_transfers \
                                               (id, organization_id, network_id, sender_endpoint_id, \
                                                receiver_endpoint_id, file_name, size_bytes, blake3_hash, \
                                                status, progress_pct, bytes_transferred, message, created_at) \
                                             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 0, 0, $10, $11) \
                                             ON CONFLICT (id) DO UPDATE SET \
                                               status = EXCLUDED.status, \
                                               receiver_endpoint_id = COALESCE(EXCLUDED.receiver_endpoint_id, file_transfers.receiver_endpoint_id), \
                                               message = COALESCE(EXCLUDED.message, file_transfers.message) \
                                             WHERE lower(file_transfers.sender_endpoint_id) = lower(EXCLUDED.sender_endpoint_id)",
                                        )
                                        .bind(&transfer_id)
                                        .bind(&org_id)
                                        .bind(&network_id)
                                        .bind(&ep)
                                        .bind(&receiver_endpoint_id)
                                        .bind(&file_name)
                                        .bind(size as i64)
                                        .bind(&blake3_hash)
                                        .bind(&status)
                                        .bind(&message)
                                        .bind(&now)
                                        .execute(&pool)
                                        .await
                                        {
                                            tracing::warn!(?e, %transfer_id, "TransferOffer upsert failed");
                                        }
                                    }
                                    Ok(None) => {
                                        tracing::warn!(%transfer_id, %ep, "TransferOffer matched no active device/membership");
                                    }
                                    Err(e) => {
                                        tracing::warn!(?e, %transfer_id, "TransferOffer lookup failed");
                                    }
                                }
                            }
                            ClientMsg::TransferProgress {
                                transfer_id,
                                percent,
                                bytes_transferred,
                                bytes_total: _,
                            } => {
                                if let Err(e) = sqlx::query(
                                    "UPDATE file_transfers \
                                     SET status = 'transferring', \
                                         progress_pct = $2, \
                                         bytes_transferred = $3 \
                                     WHERE id = $1 \
                                       AND (lower(sender_endpoint_id) = lower($4) \
                                            OR lower(receiver_endpoint_id) = lower($4))",
                                )
                                .bind(&transfer_id)
                                .bind(percent.round() as i32)
                                .bind(bytes_transferred as i64)
                                .bind(&ep)
                                .execute(&pool)
                                .await
                                {
                                    tracing::warn!(?e, %transfer_id, "TransferProgress update failed");
                                }
                            }
                            ClientMsg::TransferComplete {
                                transfer_id,
                                inbox_path,
                                duration_ms: _,
                            } => {
                                let now = db::now_rfc3339();
                                if let Err(e) = sqlx::query(
                                    "UPDATE file_transfers \
                                     SET status = 'completed', progress_pct = 100, \
                                         inbox_path = $2, completed_at = $3 \
                                     WHERE id = $1 \
                                       AND (lower(sender_endpoint_id) = lower($4) \
                                            OR lower(receiver_endpoint_id) = lower($4))",
                                )
                                .bind(&transfer_id)
                                .bind(&inbox_path)
                                .bind(&now)
                                .bind(&ep)
                                .execute(&pool)
                                .await
                                {
                                    tracing::warn!(?e, %transfer_id, "TransferComplete update failed");
                                }
                            }
                            ClientMsg::TransferFailed {
                                transfer_id,
                                error,
                                rejected,
                            } => {
                                let status = if rejected { "rejected" } else { "failed" };
                                let now = db::now_rfc3339();
                                if let Err(e) = sqlx::query(
                                    "UPDATE file_transfers \
                                     SET status = $2, error = $3, completed_at = $4 \
                                     WHERE id = $1 \
                                       AND (lower(sender_endpoint_id) = lower($5) \
                                            OR lower(receiver_endpoint_id) = lower($5))",
                                )
                                .bind(&transfer_id)
                                .bind(status)
                                .bind(&error)
                                .bind(&now)
                                .bind(&ep)
                                .execute(&pool)
                                .await
                                {
                                    tracing::warn!(?e, %transfer_id, "TransferFailed update failed");
                                }
                            }
                            ClientMsg::PostureReport {
                                full,
                                attributes,
                                collected_at,
                            } => {
                                if let Err(e) = crate::server::control::posture::handle_posture_report(
                                    &posture_state,
                                    &ep,
                                    full,
                                    attributes,
                                    collected_at,
                                )
                                .await
                                {
                                    tracing::warn!(?e, %ep, "PostureReport failed");
                                }
                            }
                            ClientMsg::EffectiveConfigReport {
                                config,
                                reported_at,
                            } => {
                                if let Err(e) = crate::server::control::org_agent_policy::store_effective_config(
                                    &pool,
                                    &ep,
                                    &config,
                                    reported_at,
                                )
                                .await
                                {
                                    tracing::warn!(?e, %ep, "EffectiveConfigReport failed");
                                }
                            }
                            ClientMsg::Hello { .. } | ClientMsg::Pong { .. } => {}
                        }
                        }
                        Err(e) => {
                            tracing::warn!(
                                ?e,
                                %ep,
                                preview = %txt.chars().take(120).collect::<String>(),
                                "failed to parse client ws message"
                            );
                        }
                    }
                }
                Message::Close(_) => break,
                _ => {}
                    }
                }
                _ = idle_tick.tick() => {
                    if last_heartbeat.elapsed() > idle_limit {
                        tracing::warn!(%ep, "ws idle timeout (no heartbeat)");
                        break;
                    }
                }
            }
        }
    });

    tokio::select! {
        _ = &mut send_task => {
            recv_task.abort();
        }
        _ = &mut recv_task => {
            send_task.abort();
        }
    }

    hub.unregister(&ep_for_cleanup, &organization_id, &network_ids);
    if let Err(e) = crate::server::control::presence::mark_agent_disconnected(
        &state.pool,
        &ep_for_cleanup,
        session_connected_at_micros,
    )
    .await
    {
        tracing::warn!(?e, %ep_for_cleanup, "failed to mark agent disconnected");
    }
    tracing::info!(%ep_for_cleanup, "ws disconnected");
}
