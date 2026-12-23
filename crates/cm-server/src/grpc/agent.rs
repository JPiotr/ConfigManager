use crate::grpc::verify_agent_peer;
use crate::state::ControlPlaneState;
use crate::upgrade::{upgrade_agent_binary, upgrade_node_if_needed_with_actor};
use chrono::Utc;
use cm_proto::agent_message::Payload as AgentPayload;
use cm_proto::agent_service_server::AgentService;
use cm_proto::server_command::Payload as ServerPayload;
use cm_proto::{AgentMessage, RenewCertResponse, ServerCommand};
use serde_json::json;
use std::pin::Pin;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::{Stream, StreamExt};
use tonic::{Request, Response, Status, Streaming};
use tracing::{debug, info, warn};
use uuid::Uuid;

/// gRPC implementation of `AgentService` (served over strict mTLS 1.3).
#[derive(Clone)]
pub struct AgentServiceImpl {
    state: ControlPlaneState,
}

impl AgentServiceImpl {
    pub fn new(state: ControlPlaneState) -> Self {
        Self { state }
    }
}

#[tonic::async_trait]
impl AgentService for AgentServiceImpl {
    type ConnectStream =
        Pin<Box<dyn Stream<Item = Result<ServerCommand, Status>> + Send + 'static>>;

    async fn connect(
        &self,
        request: Request<Streaming<AgentMessage>>,
    ) -> Result<Response<Self::ConnectStream>, Status> {
        let peer = verify_agent_peer(&self.state, request.extensions()).await?;
        let node_id = peer.cn.clone();
        let peer_serial = peer.serial_hex.clone();
        let remote_addr = peer.remote_addr.clone();

        let (cmd_tx, mut cmd_rx) = mpsc::channel::<ServerCommand>(64);
        let (out_tx, out_rx) = mpsc::channel::<Result<ServerCommand, Status>>(64);

        // Forward ServerCommands from registry channel to Tonic response stream.
        tokio::spawn(async move {
            while let Some(cmd) = cmd_rx.recv().await {
                if out_tx.send(Ok(cmd)).await.is_err() {
                    break;
                }
            }
        });

        self.state
            .registry
            .register_agent(node_id.clone(), cmd_tx.clone());
        if let Some(addr) = remote_addr.as_deref() {
            self.state.registry.update_agent_address(&node_id, addr);
        }

        let now = Utc::now().timestamp();
        if let Err(e) = self
            .state
            .db
            .update_node_heartbeat(&node_id, "", now, remote_addr.as_deref())
            .await
        {
            warn!(%node_id, error = %e, "failed to mark node online in DB");
        }

        info!(%node_id, serial = %peer_serial, addr = ?remote_addr, "agent connected");

        let state = self.state.clone();
        let mut inbound = request.into_inner();
        let stream_tx = cmd_tx.clone();

        tokio::spawn(async move {
            while let Some(item) = inbound.next().await {
                let msg = match item {
                    Ok(m) => m,
                    Err(err) => {
                        debug!(%node_id, error = %err, "agent inbound stream closed with error");
                        break;
                    }
                };

                // Anti-spoofing: reject any message claiming a different node_id than the mTLS cert CN.
                if !msg.node_id.is_empty() && msg.node_id != node_id {
                    warn!(
                        cert_cn = %node_id,
                        claimed_node_id = %msg.node_id,
                        serial = %peer_serial,
                        "blocked agent identity spoofing attempt; terminating stream"
                    );
                    let _ = state
                        .db
                        .record_audit(
                            &node_id,
                            "spoofing_blocked",
                            &msg.node_id,
                            &json!({
                                "cert_cn": node_id,
                                "claimed_node_id": msg.node_id,
                                "serial": peer_serial,
                                "remote_addr": remote_addr
                            })
                            .to_string(),
                            false,
                        )
                        .await;
                    break;
                }

                // Re-check revocation on incoming activity.
                match state.db.is_revoked(&peer_serial).await {
                    Ok(true) => {
                        warn!(%node_id, serial = %peer_serial, "disconnecting agent with revoked certificate");
                        break;
                    }
                    Ok(false) => {}
                    Err(e) => {
                        warn!(%node_id, error = %e, "failed to verify revocation status");
                    }
                }

                let now = Utc::now().timestamp();
                match msg.payload {
                    Some(AgentPayload::Heartbeat(hb)) => {
                        debug!(
                            %node_id,
                            version = %hb.agent_version,
                            uptime = hb.uptime_secs,
                            load_1m = hb.load_avg_1m,
                            binary_sha256 = %hb.binary_sha256,
                            arch = %hb.arch,
                            "received agent heartbeat"
                        );
                        state.registry.update_agent_heartbeat(
                            &node_id,
                            &hb,
                            remote_addr.as_deref(),
                        );
                        if let Err(e) = state
                            .db
                            .update_node_heartbeat(
                                &node_id,
                                &hb.agent_version,
                                now,
                                remote_addr.as_deref(),
                            )
                            .await
                        {
                            warn!(%node_id, error = %e, "failed to persist heartbeat");
                        }

                        if state.auto_upgrade_agents && !hb.binary_sha256.is_empty() {
                            let effective_arch = if !hb.arch.is_empty() {
                                hb.arch.clone()
                            } else {
                                state
                                    .db
                                    .get_node(&node_id)
                                    .await
                                    .ok()
                                    .flatten()
                                    .map(|n| n.arch)
                                    .unwrap_or_default()
                            };

                            if !effective_arch.is_empty() {
                                match upgrade_agent_binary(&state, &effective_arch) {
                                    Ok(Some(target))
                                        if !hb
                                            .binary_sha256
                                            .eq_ignore_ascii_case(&target.sha256_hex)
                                            && !state
                                                .binary_cache
                                                .is_in_cooldown(&node_id, &target.sha256_hex) =>
                                    {
                                        let upgrade_state = state.clone();
                                        let upgrade_node_id = node_id.clone();
                                        let current_sha = hb.binary_sha256.clone();
                                        info!(
                                            node_id = %upgrade_node_id,
                                            arch = %effective_arch,
                                            current_sha256 = %current_sha,
                                            target_sha256 = %target.sha256_hex,
                                            "agent binary mismatch detected on heartbeat; scheduling OTA upgrade"
                                        );
                                        tokio::spawn(async move {
                                            if let Err(e) = upgrade_node_if_needed_with_actor(
                                                &upgrade_state,
                                                "auto-upgrade",
                                                &upgrade_node_id,
                                                &effective_arch,
                                                &current_sha,
                                                false,
                                            )
                                            .await
                                            {
                                                warn!(
                                                    node_id = %upgrade_node_id,
                                                    error = %e,
                                                    "background OTA agent upgrade failed"
                                                );
                                            }
                                        });
                                    }
                                    Ok(_) => {}
                                    Err(e) => {
                                        debug!(
                                            %node_id,
                                            arch = %effective_arch,
                                            error = %e,
                                            "skipping auto-upgrade check for unsupported/unreadable arch"
                                        );
                                    }
                                }
                            }
                        }
                    }
                    Some(AgentPayload::InventoryReport(report)) => {
                        let collected_at = if report.collected_at_unix > 0 {
                            report.collected_at_unix
                        } else {
                            now
                        };
                        if let Err(e) = state
                            .db
                            .save_inventory(&node_id, &report.snapshot_json, collected_at)
                            .await
                        {
                            warn!(%node_id, error = %e, "failed to persist inventory snapshot");
                        }
                        let _ = state.registry.complete_inventory(report);
                    }
                    Some(AgentPayload::CommandResult(res)) => {
                        debug!(
                            %node_id,
                            command_id = %res.command_id,
                            success = res.success,
                            status = %res.status,
                            "received command result from agent"
                        );
                        let _ = state.registry.complete_command(res);
                    }
                    Some(AgentPayload::RenewCertRequest(renew)) => {
                        match state
                            .ca
                            .sign_csr(&renew.csr_pem, &node_id, state.node_cert_ttl_days)
                        {
                            Ok((cert_pem, new_serial, expires_at_unix)) => {
                                if let Err(e) = state
                                    .db
                                    .update_node_cert(&node_id, &new_serial, expires_at_unix)
                                    .await
                                {
                                    warn!(%node_id, error = %e, "failed to update renewed cert serial in DB");
                                }

                                let _ = state
                                    .db
                                    .record_audit(
                                        &node_id,
                                        "renew_cert",
                                        &node_id,
                                        &json!({
                                            "old_serial": peer_serial,
                                            "new_serial": new_serial,
                                            "expires_at_unix": expires_at_unix
                                        })
                                        .to_string(),
                                        true,
                                    )
                                    .await;

                                let cmd = ServerCommand {
                                    command_id: Uuid::new_v4().to_string(),
                                    timestamp_unix: Utc::now().timestamp(),
                                    payload: Some(ServerPayload::RenewCertResponse(
                                        RenewCertResponse {
                                            cert_pem,
                                            ca_chain_pem: state.ca.ca_chain_pem(),
                                            expires_at_unix,
                                        },
                                    )),
                                };
                                if stream_tx.send(cmd).await.is_err() {
                                    break;
                                }
                                info!(%node_id, new_serial = %new_serial, "renewed agent certificate");
                            }
                            Err(e) => {
                                warn!(%node_id, error = %e, "failed to sign renewed CSR");
                                let _ = state
                                    .db
                                    .record_audit(
                                        &node_id,
                                        "renew_cert",
                                        &node_id,
                                        &json!({"error": e.to_string()}).to_string(),
                                        false,
                                    )
                                    .await;
                            }
                        }
                    }
                    None => {
                        debug!(%node_id, "received empty AgentMessage payload");
                    }
                }
            }

            state.registry.unregister_agent(&node_id, &stream_tx);
            if let Err(e) = state.db.mark_node_offline_if_not_revoked(&node_id).await {
                warn!(%node_id, error = %e, "failed to mark node offline");
            }
            info!(%node_id, "agent disconnected");
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(out_rx))))
    }
}
