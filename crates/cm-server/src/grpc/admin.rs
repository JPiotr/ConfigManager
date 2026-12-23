use crate::bootstrap::{bootstrap_via_ssh, BootstrapParams};
use crate::db::{ManagedManifestRow, NodeRecord};
use crate::drift::run_drift_check_once;
use crate::grpc::verify_admin_peer;
use crate::state::{redact_diff_report_json, ControlPlaneState};
use crate::upgrade::{resolve_node_arch_and_sha, upgrade_node_if_needed_with_actor};
use chrono::Utc;
use cm_core::{parse_manifest_yaml, redact_secrets, DriftPolicy};
use cm_proto::admin_service_server::AdminService;
use cm_proto::server_command::Payload as ServerPayload;
use cm_proto::{
    AdminApplyManifestRequest, AdminApplyManifestResponse, AdminDiffManifestRequest,
    AdminDiffManifestResponse, ApplyManifestCommand, AuditLogEntry, BootstrapNodeRequest,
    BootstrapNodeResponse, ContainerActionCommand, ContainerActionRequest, ContainerActionResponse,
    DeleteManagedManifestRequest, DeleteManagedManifestResponse, DeleteNodeVariableRequest,
    DeleteNodeVariableResponse, DeleteSecretRequest, DeleteSecretResponse, DiffManifestCommand,
    DriftEventEntry, FetchLogsCommand, FetchLogsRequest, FetchLogsResponse, FirewallCommand,
    FirewallOperationRequest, FirewallOperationResponse, FirewallRuleEntry, GetInventoryRequest,
    GetInventoryResponse, GetNodeRequest, GetNodeResponse, ListAuditLogsRequest,
    ListAuditLogsResponse, ListDriftEventsRequest, ListDriftEventsResponse,
    ListManagedManifestsRequest, ListManagedManifestsResponse, ListNodeVariablesRequest,
    ListNodeVariablesResponse, ListNodesRequest, ListNodesResponse, ListSecretsRequest,
    ListSecretsResponse, ManagedManifestSummary, NodeApplyResult, NodeDiffResult, NodeInfo,
    NodeVariableEntry, PackageOperationCommand, PackageOperationRequest, PackageOperationResponse,
    PackageSearchResult, PutManagedManifestRequest, PutManagedManifestResponse, RevokeNodeRequest,
    RevokeNodeResponse, SecretMetadata, ServerCommand, SetNodeVariableRequest,
    SetNodeVariableResponse, SetSecretRequest, SetSecretResponse, TeardownManagedManifestRequest,
    TeardownManagedManifestResponse, TriggerDriftCheckRequest, TriggerDriftCheckResponse,
    UpgradeNodeRequest, UpgradeNodeResponse,
};
use futures::future::join_all;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::str::FromStr;
use std::time::Duration;
use tonic::{Request, Response, Status};
use tracing::{info, warn};
use uuid::Uuid;

/// gRPC implementation of `AdminService` (served over strict mTLS 1.3).
#[derive(Clone)]
pub struct AdminServiceImpl {
    state: ControlPlaneState,
}

impl AdminServiceImpl {
    pub fn new(state: ControlPlaneState) -> Self {
        Self { state }
    }

    #[allow(clippy::result_large_err)]
    async fn resolve_target_nodes(
        &self,
        explicit_ids: &[String],
        manifest: &cm_core::Manifest,
    ) -> Result<Vec<String>, Status> {
        if !explicit_ids.is_empty() {
            return Ok(explicit_ids.to_vec());
        }

        let all_nodes = self
            .state
            .db
            .list_nodes(&[])
            .await
            .map_err(|e| Status::internal(format!("failed to list nodes: {e}")))?;

        let matched = all_nodes
            .into_iter()
            .filter(|n| n.status != "revoked")
            .filter(|n| manifest.targets.matches(&n.node_id, &n.tags))
            .map(|n| n.node_id)
            .collect();

        Ok(matched)
    }
}

#[tonic::async_trait]
impl AdminService for AdminServiceImpl {
    async fn list_nodes(
        &self,
        request: Request<ListNodesRequest>,
    ) -> Result<Response<ListNodesResponse>, Status> {
        let _peer = verify_admin_peer(&self.state, request.extensions()).await?;
        let req = request.into_inner();

        let records = self
            .state
            .db
            .list_nodes(&req.filter_tags)
            .await
            .map_err(|e| Status::internal(format!("failed to list nodes: {e}")))?;

        let nodes: Vec<NodeInfo> = records
            .into_iter()
            .map(|rec| merge_node_runtime(rec, &self.state))
            .collect();

        Ok(Response::new(ListNodesResponse { nodes }))
    }

    async fn get_node(
        &self,
        request: Request<GetNodeRequest>,
    ) -> Result<Response<GetNodeResponse>, Status> {
        let _peer = verify_admin_peer(&self.state, request.extensions()).await?;
        let req = request.into_inner();

        let rec = self
            .state
            .db
            .get_node(&req.node_id)
            .await
            .map_err(|e| Status::internal(format!("failed to query node: {e}")))?
            .ok_or_else(|| Status::not_found(format!("node '{}' not found", req.node_id)))?;

        Ok(Response::new(GetNodeResponse {
            node: Some(merge_node_runtime(rec, &self.state)),
        }))
    }

    async fn bootstrap_node(
        &self,
        request: Request<BootstrapNodeRequest>,
    ) -> Result<Response<BootstrapNodeResponse>, Status> {
        let peer = verify_admin_peer(&self.state, request.extensions()).await?;
        let req = request.into_inner();

        let node_id = if req.node_id.trim().is_empty() {
            format!("node-{}", &Uuid::new_v4().to_string()[..8])
        } else {
            req.node_id.trim().to_string()
        };

        // Generate 256-bit one-time bootstrap token.
        let raw_token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        let expires_at = Utc::now().timestamp() + self.state.bootstrap_token_ttl_secs;

        self.state
            .db
            .create_bootstrap_token(&raw_token, &node_id, &req.tags, expires_at)
            .await
            .map_err(|e| Status::internal(format!("failed to create bootstrap token: {e}")))?;

        let (enroll_addr, mtls_addr) = derive_server_addresses(
            &req.server_address,
            &self.state.default_enroll_addr,
            &self.state.default_mtls_addr,
        );

        let params = BootstrapParams {
            host: req.host.clone(),
            port: u16::try_from(req.port).unwrap_or(22),
            username: req.username.clone(),
            ssh_private_key_pem: req.ssh_private_key_pem,
            node_id: node_id.clone(),
            bootstrap_token: raw_token,
            ca_cert_pem: self.state.ca.root_cert_pem().to_string(),
            enroll_addr,
            mtls_addr,
            agent_bins_dir: self.state.agent_bins_dir.clone(),
        };

        match bootstrap_via_ssh(&params).await {
            Ok(outcome) => {
                let _ = self
                    .state
                    .db
                    .record_audit(
                        &peer.cn,
                        "bootstrap_node",
                        &outcome.node_id,
                        &json!({
                            "host": req.host,
                            "arch": outcome.detected_arch,
                            "tags": req.tags
                        })
                        .to_string(),
                        true,
                    )
                    .await;

                info!(actor = %peer.cn, node_id = %outcome.node_id, arch = %outcome.detected_arch, "node bootstrapped");

                Ok(Response::new(BootstrapNodeResponse {
                    node_id: outcome.node_id,
                    detected_arch: outcome.detected_arch,
                    success: true,
                    message: "node bootstrapped and cm-agent service started".to_string(),
                }))
            }
            Err(e) => {
                warn!(actor = %peer.cn, %node_id, host = %req.host, error = %e, "node bootstrap failed");
                let _ = self
                    .state
                    .db
                    .record_audit(
                        &peer.cn,
                        "bootstrap_node",
                        &node_id,
                        &json!({"host": req.host, "error": e.to_string()}).to_string(),
                        false,
                    )
                    .await;

                Ok(Response::new(BootstrapNodeResponse {
                    node_id,
                    detected_arch: String::new(),
                    success: false,
                    message: format!("bootstrap failed: {e:#}"),
                }))
            }
        }
    }

    async fn revoke_node(
        &self,
        request: Request<RevokeNodeRequest>,
    ) -> Result<Response<RevokeNodeResponse>, Status> {
        let peer = verify_admin_peer(&self.state, request.extensions()).await?;
        let req = request.into_inner();

        let node = self
            .state
            .db
            .get_node(&req.node_id)
            .await
            .map_err(|e| Status::internal(format!("failed to query node: {e}")))?
            .ok_or_else(|| Status::not_found(format!("node '{}' not found", req.node_id)))?;

        let now = Utc::now().timestamp();
        let reason = if req.reason.trim().is_empty() {
            "revoked by administrator".to_string()
        } else {
            req.reason.trim().to_string()
        };

        if !node.cert_serial.is_empty() {
            self.state
                .db
                .revoke_cert(&node.cert_serial, &node.node_id, &reason, now)
                .await
                .map_err(|e| Status::internal(format!("failed to record cert revocation: {e}")))?;
        }

        self.state
            .db
            .update_node_status(&node.node_id, "revoked")
            .await
            .map_err(|e| Status::internal(format!("failed to update node status: {e}")))?;

        let disconnected = self.state.registry.disconnect_agent(&node.node_id);

        let _ = self
            .state
            .db
            .record_audit(
                &peer.cn,
                "revoke_node",
                &node.node_id,
                &json!({
                    "revoked_serial": node.cert_serial,
                    "reason": reason,
                    "disconnected_active_stream": disconnected
                })
                .to_string(),
                true,
            )
            .await;

        info!(actor = %peer.cn, node_id = %node.node_id, serial = %node.cert_serial, "revoked node certificate");

        Ok(Response::new(RevokeNodeResponse {
            success: true,
            revoked_serial: node.cert_serial,
            message: format!("node '{}' certificate revoked", node.node_id),
        }))
    }

    async fn get_inventory(
        &self,
        request: Request<GetInventoryRequest>,
    ) -> Result<Response<GetInventoryResponse>, Status> {
        let _peer = verify_admin_peer(&self.state, request.extensions()).await?;
        let req = request.into_inner();

        if req.refresh {
            let report = self
                .state
                .registry
                .request_inventory_and_await(&req.node_id, true, true, self.state.command_timeout)
                .await
                .map_err(|e| Status::unavailable(e.to_string()))?;

            let collected_at = if report.collected_at_unix > 0 {
                report.collected_at_unix
            } else {
                Utc::now().timestamp()
            };

            let _ = self
                .state
                .db
                .save_inventory(&req.node_id, &report.snapshot_json, collected_at)
                .await;

            return Ok(Response::new(GetInventoryResponse {
                node_id: req.node_id,
                snapshot_json: report.snapshot_json,
                collected_at_unix: collected_at,
            }));
        }

        let (snapshot_json, collected_at_unix) = self
            .state
            .db
            .get_inventory(&req.node_id)
            .await
            .map_err(|e| Status::internal(format!("failed to read inventory: {e}")))?
            .ok_or_else(|| {
                Status::not_found(format!(
                    "no cached inventory snapshot for node '{}'",
                    req.node_id
                ))
            })?;

        Ok(Response::new(GetInventoryResponse {
            node_id: req.node_id,
            snapshot_json,
            collected_at_unix,
        }))
    }

    async fn diff_manifest(
        &self,
        request: Request<AdminDiffManifestRequest>,
    ) -> Result<Response<AdminDiffManifestResponse>, Status> {
        let peer = verify_admin_peer(&self.state, request.extensions()).await?;
        let req = request.into_inner();

        let manifest = parse_manifest_yaml(&req.manifest_yaml)
            .map_err(|e| Status::invalid_argument(format!("invalid manifest YAML: {e}")))?;

        let target_ids = self
            .resolve_target_nodes(&req.target_node_ids, &manifest)
            .await?;

        let futs = target_ids.iter().map(|node_id| {
            let state = self.state.clone();
            let manifest_yaml = req.manifest_yaml.clone();
            let template_files = req.template_files.clone();
            let req_vars = req.variables.clone();
            let node_id = node_id.clone();

            async move {
                let (merged_vars, secret_values) = match state
                    .resolve_node_vars_and_secrets(&node_id, &req_vars)
                    .await
                {
                    Ok(pair) => pair,
                    Err(e) => {
                        return NodeDiffResult {
                            node_id,
                            success: false,
                            diff_report_json: String::new(),
                            error_message: format!("failed to resolve variables/secrets: {e}"),
                        };
                    }
                };

                let cmd = ServerCommand {
                    command_id: Uuid::new_v4().to_string(),
                    timestamp_unix: Utc::now().timestamp(),
                    payload: Some(ServerPayload::DiffManifest(DiffManifestCommand {
                        manifest_yaml,
                        template_files,
                        variables: merged_vars,
                    })),
                };

                match state
                    .registry
                    .send_command_and_await(&node_id, cmd, state.command_timeout)
                    .await
                {
                    Ok(res) => NodeDiffResult {
                        node_id,
                        success: res.success,
                        diff_report_json: redact_diff_report_json(&res.report_json, &secret_values),
                        error_message: redact_secrets(&res.error_message, &secret_values),
                    },
                    Err(e) => NodeDiffResult {
                        node_id,
                        success: false,
                        diff_report_json: String::new(),
                        error_message: redact_secrets(&e.to_string(), &secret_values),
                    },
                }
            }
        });

        let results = join_all(futs).await;
        let all_ok = results.iter().all(|r| r.success);

        let _ = self
            .state
            .db
            .record_audit(
                &peer.cn,
                "diff_manifest",
                &target_ids.join(","),
                &json!({
                    "manifest": manifest.name,
                    "target_count": results.len()
                })
                .to_string(),
                all_ok,
            )
            .await;

        Ok(Response::new(AdminDiffManifestResponse { results }))
    }

    async fn apply_manifest(
        &self,
        request: Request<AdminApplyManifestRequest>,
    ) -> Result<Response<AdminApplyManifestResponse>, Status> {
        let peer = verify_admin_peer(&self.state, request.extensions()).await?;
        let req = request.into_inner();

        let manifest = parse_manifest_yaml(&req.manifest_yaml)
            .map_err(|e| Status::invalid_argument(format!("invalid manifest YAML: {e}")))?;

        let target_ids = self
            .resolve_target_nodes(&req.target_node_ids, &manifest)
            .await?;

        let futs = target_ids.iter().map(|node_id| {
            let state = self.state.clone();
            let manifest_yaml = req.manifest_yaml.clone();
            let template_files = req.template_files.clone();
            let req_vars = req.variables.clone();
            let dry_run = req.dry_run;
            let node_id = node_id.clone();

            async move {
                let (merged_vars, secret_values) = match state
                    .resolve_node_vars_and_secrets(&node_id, &req_vars)
                    .await
                {
                    Ok(pair) => pair,
                    Err(e) => {
                        return NodeApplyResult {
                            node_id,
                            success: false,
                            apply_report_json: String::new(),
                            error_message: format!("failed to resolve variables/secrets: {e}"),
                        };
                    }
                };

                let cmd = ServerCommand {
                    command_id: Uuid::new_v4().to_string(),
                    timestamp_unix: Utc::now().timestamp(),
                    payload: Some(ServerPayload::ApplyManifest(ApplyManifestCommand {
                        manifest_yaml,
                        template_files,
                        variables: merged_vars,
                        dry_run,
                    })),
                };

                match state
                    .registry
                    .send_command_and_await(&node_id, cmd, state.command_timeout)
                    .await
                {
                    Ok(res) => NodeApplyResult {
                        node_id,
                        success: res.success,
                        apply_report_json: redact_secrets(&res.report_json, &secret_values),
                        error_message: redact_secrets(&res.error_message, &secret_values),
                    },
                    Err(e) => NodeApplyResult {
                        node_id,
                        success: false,
                        apply_report_json: String::new(),
                        error_message: redact_secrets(&e.to_string(), &secret_values),
                    },
                }
            }
        });

        let results = join_all(futs).await;
        let all_ok = results.iter().all(|r| r.success);

        let _ = self
            .state
            .db
            .record_audit(
                &peer.cn,
                "apply_manifest",
                &target_ids.join(","),
                &json!({
                    "manifest": manifest.name,
                    "dry_run": req.dry_run,
                    "target_count": results.len()
                })
                .to_string(),
                all_ok,
            )
            .await;

        Ok(Response::new(AdminApplyManifestResponse { results }))
    }

    async fn list_audit_logs(
        &self,
        request: Request<ListAuditLogsRequest>,
    ) -> Result<Response<ListAuditLogsResponse>, Status> {
        let _peer = verify_admin_peer(&self.state, request.extensions()).await?;
        let req = request.into_inner();

        let filter = if req.node_id.trim().is_empty() {
            None
        } else {
            Some(req.node_id.trim())
        };

        let records = self
            .state
            .db
            .list_audit_logs(filter, req.limit)
            .await
            .map_err(|e| Status::internal(format!("failed to query audit logs: {e}")))?;

        let entries = records.into_iter().map(AuditLogEntry::from).collect();
        Ok(Response::new(ListAuditLogsResponse { entries }))
    }

    async fn set_secret(
        &self,
        request: Request<SetSecretRequest>,
    ) -> Result<Response<SetSecretResponse>, Status> {
        let peer = verify_admin_peer(&self.state, request.extensions()).await?;
        let req = request.into_inner();

        let name = req.name.trim();
        if name.is_empty() {
            return Err(Status::invalid_argument("secret 'name' must not be empty"));
        }
        let node_id = req.node_id.trim();

        let ciphertext = self
            .state
            .secret_box
            .encrypt(&req.value)
            .map_err(|e| Status::internal(format!("failed to encrypt secret: {e}")))?;

        let now = Utc::now().timestamp();
        self.state
            .db
            .set_secret(name, node_id, &ciphertext, now)
            .await
            .map_err(|e| Status::internal(format!("failed to store secret: {e}")))?;

        let scope = if node_id.is_empty() {
            "global"
        } else {
            node_id
        };
        let _ = self
            .state
            .db
            .record_audit(
                &peer.cn,
                "set_secret",
                node_id,
                &json!({ "name": name, "scope": scope }).to_string(),
                true,
            )
            .await;

        Ok(Response::new(SetSecretResponse {
            success: true,
            message: format!("secret '{name}' saved (scope: {scope})"),
        }))
    }

    async fn list_secrets(
        &self,
        request: Request<ListSecretsRequest>,
    ) -> Result<Response<ListSecretsResponse>, Status> {
        let _peer = verify_admin_peer(&self.state, request.extensions()).await?;
        let req = request.into_inner();

        let filter = if req.node_id.trim().is_empty() {
            None
        } else {
            Some(req.node_id.trim())
        };

        let rows = self
            .state
            .db
            .list_secret_metadata(filter)
            .await
            .map_err(|e| Status::internal(format!("failed to list secrets: {e}")))?;

        let secrets = rows.into_iter().map(SecretMetadata::from).collect();
        Ok(Response::new(ListSecretsResponse { secrets }))
    }

    async fn delete_secret(
        &self,
        request: Request<DeleteSecretRequest>,
    ) -> Result<Response<DeleteSecretResponse>, Status> {
        let peer = verify_admin_peer(&self.state, request.extensions()).await?;
        let req = request.into_inner();

        let name = req.name.trim();
        if name.is_empty() {
            return Err(Status::invalid_argument("secret 'name' must not be empty"));
        }
        let node_id = req.node_id.trim();

        let deleted = self
            .state
            .db
            .delete_secret(name, node_id)
            .await
            .map_err(|e| Status::internal(format!("failed to delete secret: {e}")))?;

        let scope = if node_id.is_empty() {
            "global"
        } else {
            node_id
        };
        let _ = self
            .state
            .db
            .record_audit(
                &peer.cn,
                "delete_secret",
                node_id,
                &json!({ "name": name, "scope": scope, "deleted": deleted }).to_string(),
                deleted,
            )
            .await;

        Ok(Response::new(DeleteSecretResponse {
            success: deleted,
            message: if deleted {
                format!("secret '{name}' deleted (scope: {scope})")
            } else {
                format!("secret '{name}' not found (scope: {scope})")
            },
        }))
    }

    async fn set_node_variable(
        &self,
        request: Request<SetNodeVariableRequest>,
    ) -> Result<Response<SetNodeVariableResponse>, Status> {
        let peer = verify_admin_peer(&self.state, request.extensions()).await?;
        let req = request.into_inner();

        let node_id = req.node_id.trim();
        let key = req.key.trim();
        if node_id.is_empty() || key.is_empty() {
            return Err(Status::invalid_argument(
                "'node_id' and 'key' must not be empty",
            ));
        }

        let now = Utc::now().timestamp();
        self.state
            .db
            .set_node_variable(node_id, key, &req.value, now)
            .await
            .map_err(|e| Status::internal(format!("failed to save node variable: {e}")))?;

        let _ = self
            .state
            .db
            .record_audit(
                &peer.cn,
                "set_node_variable",
                node_id,
                &json!({ "key": key }).to_string(),
                true,
            )
            .await;

        Ok(Response::new(SetNodeVariableResponse {
            success: true,
            message: format!("variable '{key}' saved for node '{node_id}'"),
        }))
    }

    async fn list_node_variables(
        &self,
        request: Request<ListNodeVariablesRequest>,
    ) -> Result<Response<ListNodeVariablesResponse>, Status> {
        let _peer = verify_admin_peer(&self.state, request.extensions()).await?;
        let req = request.into_inner();

        let filter = if req.node_id.trim().is_empty() {
            None
        } else {
            Some(req.node_id.trim())
        };

        let rows = self
            .state
            .db
            .list_node_variables(filter)
            .await
            .map_err(|e| Status::internal(format!("failed to list node variables: {e}")))?;

        let variables = rows.into_iter().map(NodeVariableEntry::from).collect();
        Ok(Response::new(ListNodeVariablesResponse { variables }))
    }

    async fn delete_node_variable(
        &self,
        request: Request<DeleteNodeVariableRequest>,
    ) -> Result<Response<DeleteNodeVariableResponse>, Status> {
        let peer = verify_admin_peer(&self.state, request.extensions()).await?;
        let req = request.into_inner();

        let node_id = req.node_id.trim();
        let key = req.key.trim();
        if node_id.is_empty() || key.is_empty() {
            return Err(Status::invalid_argument(
                "'node_id' and 'key' must not be empty",
            ));
        }

        let deleted = self
            .state
            .db
            .delete_node_variable(node_id, key)
            .await
            .map_err(|e| Status::internal(format!("failed to delete node variable: {e}")))?;

        let _ = self
            .state
            .db
            .record_audit(
                &peer.cn,
                "delete_node_variable",
                node_id,
                &json!({ "key": key, "deleted": deleted }).to_string(),
                deleted,
            )
            .await;

        Ok(Response::new(DeleteNodeVariableResponse {
            success: deleted,
            message: if deleted {
                format!("variable '{key}' deleted for node '{node_id}'")
            } else {
                format!("variable '{key}' not found for node '{node_id}'")
            },
        }))
    }

    async fn put_managed_manifest(
        &self,
        request: Request<PutManagedManifestRequest>,
    ) -> Result<Response<PutManagedManifestResponse>, Status> {
        let peer = verify_admin_peer(&self.state, request.extensions()).await?;
        let req = request.into_inner();

        let manifest = parse_manifest_yaml(&req.manifest_yaml)
            .map_err(|e| Status::invalid_argument(format!("invalid manifest YAML: {e}")))?;

        let policy = if req.drift_policy.trim().is_empty() {
            DriftPolicy::Alert
        } else {
            DriftPolicy::from_str(&req.drift_policy)
                .map_err(|e| Status::invalid_argument(format!("invalid drift_policy: {e}")))?
        };

        let check_interval_secs = if req.check_interval_secs == 0 {
            300
        } else {
            req.check_interval_secs
        };

        let row = ManagedManifestRow {
            name: manifest.name.clone(),
            manifest_yaml: req.manifest_yaml,
            template_files: req.template_files,
            drift_policy: policy.as_str().to_string(),
            check_interval_secs,
            enabled: req.enabled,
            updated_at_unix: Utc::now().timestamp(),
        };

        self.state
            .db
            .put_managed_manifest(&row)
            .await
            .map_err(|e| Status::internal(format!("failed to save managed manifest: {e}")))?;

        let _ = self
            .state
            .db
            .record_audit(
                &peer.cn,
                "put_managed_manifest",
                &row.name,
                &json!({
                    "drift_policy": row.drift_policy,
                    "check_interval_secs": row.check_interval_secs,
                    "enabled": row.enabled,
                })
                .to_string(),
                true,
            )
            .await;

        Ok(Response::new(PutManagedManifestResponse {
            name: row.name.clone(),
            success: true,
            message: format!("managed manifest '{}' saved", row.name),
        }))
    }

    async fn list_managed_manifests(
        &self,
        request: Request<ListManagedManifestsRequest>,
    ) -> Result<Response<ListManagedManifestsResponse>, Status> {
        let _peer = verify_admin_peer(&self.state, request.extensions()).await?;

        let rows = self
            .state
            .db
            .list_managed_manifests()
            .await
            .map_err(|e| Status::internal(format!("failed to list managed manifests: {e}")))?;

        let manifests = rows.into_iter().map(ManagedManifestSummary::from).collect();
        Ok(Response::new(ListManagedManifestsResponse { manifests }))
    }

    async fn delete_managed_manifest(
        &self,
        request: Request<DeleteManagedManifestRequest>,
    ) -> Result<Response<DeleteManagedManifestResponse>, Status> {
        let peer = verify_admin_peer(&self.state, request.extensions()).await?;
        let req = request.into_inner();

        let name = req.name.trim();
        if name.is_empty() {
            return Err(Status::invalid_argument(
                "manifest 'name' must not be empty",
            ));
        }

        let deleted = self
            .state
            .db
            .delete_managed_manifest(name)
            .await
            .map_err(|e| Status::internal(format!("failed to delete managed manifest: {e}")))?;

        let _ = self
            .state
            .db
            .record_audit(
                &peer.cn,
                "delete_managed_manifest",
                name,
                &json!({ "deleted": deleted }).to_string(),
                deleted,
            )
            .await;

        Ok(Response::new(DeleteManagedManifestResponse {
            success: deleted,
            message: if deleted {
                format!("managed manifest '{name}' deleted")
            } else {
                format!("managed manifest '{name}' not found")
            },
        }))
    }

    async fn teardown_managed_manifest(
        &self,
        request: Request<TeardownManagedManifestRequest>,
    ) -> Result<Response<TeardownManagedManifestResponse>, Status> {
        let peer = verify_admin_peer(&self.state, request.extensions()).await?;
        let req = request.into_inner();

        let resp = dispatch_teardown_manifest(
            &self.state,
            &peer.cn,
            &req.name,
            &req.target_node_ids,
            req.remove_packages,
            req.delete_after,
        )
        .await
        .map_err(Status::from)?;

        Ok(Response::new(resp))
    }

    async fn list_drift_events(
        &self,
        request: Request<ListDriftEventsRequest>,
    ) -> Result<Response<ListDriftEventsResponse>, Status> {
        let _peer = verify_admin_peer(&self.state, request.extensions()).await?;
        let req = request.into_inner();

        let filter = if req.node_id.trim().is_empty() {
            None
        } else {
            Some(req.node_id.trim())
        };

        let rows = self
            .state
            .db
            .list_drift_events(filter, req.limit)
            .await
            .map_err(|e| Status::internal(format!("failed to query drift events: {e}")))?;

        let events = rows.into_iter().map(DriftEventEntry::from).collect();
        Ok(Response::new(ListDriftEventsResponse { events }))
    }

    async fn trigger_drift_check(
        &self,
        request: Request<TriggerDriftCheckRequest>,
    ) -> Result<Response<TriggerDriftCheckResponse>, Status> {
        let peer = verify_admin_peer(&self.state, request.extensions()).await?;
        let req = request.into_inner();

        let filter = if req.node_id.trim().is_empty() {
            None
        } else {
            Some(req.node_id.trim())
        };

        let rows = run_drift_check_once(&self.state, filter)
            .await
            .map_err(|e| Status::internal(format!("drift check failed: {e}")))?;

        let _ = self
            .state
            .db
            .record_audit(
                &peer.cn,
                "trigger_drift_check",
                filter.unwrap_or("*"),
                &json!({ "events_recorded": rows.len() }).to_string(),
                true,
            )
            .await;

        let events = rows.into_iter().map(DriftEventEntry::from).collect();
        Ok(Response::new(TriggerDriftCheckResponse { events }))
    }

    async fn upgrade_node(
        &self,
        request: Request<UpgradeNodeRequest>,
    ) -> Result<Response<UpgradeNodeResponse>, Status> {
        let peer = verify_admin_peer(&self.state, request.extensions()).await?;
        let req = request.into_inner();

        let target_ids: Vec<String> = if !req.node_id.trim().is_empty() {
            vec![req.node_id.trim().to_string()]
        } else {
            let mut ids = self.state.registry.connected_node_ids();
            ids.sort();
            ids
        };

        let futs = target_ids.into_iter().map(|node_id| {
            let state = self.state.clone();
            let actor = peer.cn.clone();
            async move {
                let (arch, current_sha) = match resolve_node_arch_and_sha(&state, &node_id).await {
                    Ok(pair) => pair,
                    Err(e) => {
                        return cm_proto::NodeUpgradeResult {
                            node_id,
                            upgraded: false,
                            up_to_date: false,
                            target_sha256: String::new(),
                            message: format!("failed to query node metadata: {e}"),
                        };
                    }
                };

                match upgrade_node_if_needed_with_actor(
                    &state,
                    &actor,
                    &node_id,
                    &arch,
                    &current_sha,
                    false,
                )
                .await
                {
                    Ok(res) => res,
                    Err(e) => cm_proto::NodeUpgradeResult {
                        node_id,
                        upgraded: false,
                        up_to_date: false,
                        target_sha256: String::new(),
                        message: format!("upgrade failed: {e}"),
                    },
                }
            }
        });

        let results = join_all(futs).await;
        Ok(Response::new(UpgradeNodeResponse { results }))
    }

    async fn fetch_logs(
        &self,
        request: Request<FetchLogsRequest>,
    ) -> Result<Response<FetchLogsResponse>, Status> {
        let _peer = verify_admin_peer(&self.state, request.extensions()).await?;
        let req = request.into_inner();

        let resp = dispatch_fetch_logs(
            &self.state,
            &req.node_id,
            &req.source_type,
            &req.target,
            req.tail_lines,
            &req.working_dir,
        )
        .await
        .map_err(Status::from)?;

        Ok(Response::new(resp))
    }

    async fn container_action(
        &self,
        request: Request<ContainerActionRequest>,
    ) -> Result<Response<ContainerActionResponse>, Status> {
        let peer = verify_admin_peer(&self.state, request.extensions()).await?;
        let req = request.into_inner();

        let resp = dispatch_container_action(
            &self.state,
            &peer.cn,
            &req.node_id,
            &req.target_type,
            &req.target,
            &req.action,
            &req.working_dir,
        )
        .await
        .map_err(Status::from)?;

        Ok(Response::new(resp))
    }

    async fn package_operation(
        &self,
        request: Request<PackageOperationRequest>,
    ) -> Result<Response<PackageOperationResponse>, Status> {
        let peer = verify_admin_peer(&self.state, request.extensions()).await?;
        let req = request.into_inner();

        let resp = dispatch_package_operation(
            &self.state,
            &peer.cn,
            &req.node_id,
            &req.operation,
            &req.package_manager,
            &req.query,
        )
        .await
        .map_err(Status::from)?;

        Ok(Response::new(resp))
    }

    async fn firewall_operation(
        &self,
        request: Request<FirewallOperationRequest>,
    ) -> Result<Response<FirewallOperationResponse>, Status> {
        let peer = verify_admin_peer(&self.state, request.extensions()).await?;
        let req = request.into_inner();

        let resp = dispatch_firewall_operation(
            &self.state,
            &peer.cn,
            FirewallOpParams {
                node_id: req.node_id,
                operation: req.operation,
                backend: req.backend,
                port: req.port,
                protocol: req.protocol,
                action: req.action,
                from_ip: req.from_ip,
                comment: req.comment,
                rule_id: req.rule_id,
            },
        )
        .await
        .map_err(Status::from)?;

        Ok(Response::new(resp))
    }
}

/// Merges a persisted `NodeRecord` with live `AgentRuntimeInfo` telemetry from `AgentRegistry`.
pub(crate) fn merge_node_runtime(mut rec: NodeRecord, state: &ControlPlaneState) -> NodeInfo {
    if rec.status != "revoked" {
        if state.registry.is_connected(&rec.node_id) {
            rec.status = "online".to_string();
        } else if rec.status == "online" {
            rec.status = "offline".to_string();
        }
    }
    let mut info = NodeInfo::from(rec);
    if let Some(rt) = state.registry.get_agent_runtime(&info.node_id) {
        if !rt.address.is_empty() {
            info.address = rt.address;
        }
        if !rt.agent_version.is_empty() {
            info.agent_version = rt.agent_version;
        }
        if info.arch.is_empty() && !rt.arch.is_empty() {
            info.arch = rt.arch;
        }
        info.load_avg_1m = rt.load_avg_1m;
        info.cpu_usage_percent = rt.cpu_usage_percent;
        info.memory_used_bytes = rt.memory_used_bytes;
        info.memory_total_bytes = rt.memory_total_bytes;
        info.disk_used_bytes = rt.disk_used_bytes;
        info.disk_total_bytes = rt.disk_total_bytes;
        info.available_package_managers = rt.available_package_managers;
    }
    info
}

/// Shared error type for live command dispatch helpers used by both gRPC and HTTP handlers.
#[derive(Debug)]
pub(crate) enum DispatchError {
    InvalidArgument(String),
    NotFound(String),
    Unavailable(String),
    Internal(String),
}

impl From<DispatchError> for Status {
    fn from(err: DispatchError) -> Self {
        match err {
            DispatchError::InvalidArgument(msg) => Status::invalid_argument(msg),
            DispatchError::NotFound(msg) => Status::not_found(msg),
            DispatchError::Unavailable(msg) => Status::unavailable(msg),
            DispatchError::Internal(msg) => Status::internal(msg),
        }
    }
}

/// Shared managed manifest teardown dispatch logic used by both
/// `AdminService::teardown_managed_manifest` and `POST /api/manifests/:name/teardown`.
pub(crate) async fn dispatch_teardown_manifest(
    state: &ControlPlaneState,
    actor: &str,
    name: &str,
    target_node_ids: &[String],
    remove_packages: bool,
    delete_after: bool,
) -> Result<TeardownManagedManifestResponse, DispatchError> {
    let name = name.trim();
    if name.is_empty() {
        return Err(DispatchError::InvalidArgument(
            "manifest 'name' must not be empty".to_string(),
        ));
    }

    let row = state
        .db
        .get_managed_manifest(name)
        .await
        .map_err(|e| DispatchError::Internal(format!("failed to load managed manifest: {e}")))?
        .ok_or_else(|| DispatchError::NotFound(format!("managed manifest '{name}' not found")))?;

    let manifest = parse_manifest_yaml(&row.manifest_yaml)
        .map_err(|e| DispatchError::InvalidArgument(format!("invalid manifest YAML: {e}")))?;

    let teardown = manifest.to_teardown_manifest(remove_packages);
    let teardown_yaml = serde_yaml::to_string(&teardown).map_err(|e| {
        DispatchError::Internal(format!("failed to serialize teardown manifest: {e}"))
    })?;

    let explicit_ids: Vec<String> = target_node_ids
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let target_ids: Vec<String> = if !explicit_ids.is_empty() {
        explicit_ids
    } else {
        let all_nodes = state
            .db
            .list_nodes(&[])
            .await
            .map_err(|e| DispatchError::Internal(format!("failed to list nodes: {e}")))?;
        let db_map: HashMap<String, NodeRecord> = all_nodes
            .into_iter()
            .map(|n| (n.node_id.clone(), n))
            .collect();

        let mut connected = state.registry.connected_node_ids();
        connected.sort();

        connected
            .into_iter()
            .filter(|node_id| match db_map.get(node_id) {
                Some(rec) => {
                    rec.status != "revoked" && manifest.targets.matches(&rec.node_id, &rec.tags)
                }
                None => manifest.targets.matches(node_id, &[]),
            })
            .collect()
    };

    let empty_vars = HashMap::new();
    let futs = target_ids.iter().map(|node_id| {
        let state = state.clone();
        let teardown_yaml = teardown_yaml.clone();
        let empty_vars = empty_vars.clone();
        let node_id = node_id.clone();

        async move {
            let (merged_vars, secret_values) = match state
                .resolve_node_vars_and_secrets(&node_id, &empty_vars)
                .await
            {
                Ok(pair) => pair,
                Err(e) => {
                    return NodeApplyResult {
                        node_id,
                        success: false,
                        apply_report_json: String::new(),
                        error_message: format!("failed to resolve variables/secrets: {e}"),
                    };
                }
            };

            let cmd = ServerCommand {
                command_id: Uuid::new_v4().to_string(),
                timestamp_unix: Utc::now().timestamp(),
                payload: Some(ServerPayload::ApplyManifest(ApplyManifestCommand {
                    manifest_yaml: teardown_yaml,
                    template_files: HashMap::new(),
                    variables: merged_vars,
                    dry_run: false,
                })),
            };

            match state
                .registry
                .send_command_and_await(&node_id, cmd, Duration::from_secs(120))
                .await
            {
                Ok(res) => NodeApplyResult {
                    node_id,
                    success: res.success,
                    apply_report_json: redact_secrets(&res.report_json, &secret_values),
                    error_message: redact_secrets(&res.error_message, &secret_values),
                },
                Err(e) => NodeApplyResult {
                    node_id,
                    success: false,
                    apply_report_json: String::new(),
                    error_message: redact_secrets(&e.to_string(), &secret_values),
                },
            }
        }
    });

    let results = join_all(futs).await;
    let all_ok = results.iter().all(|r| r.success);

    let manifest_deleted = if delete_after && all_ok {
        state.db.delete_managed_manifest(name).await.map_err(|e| {
            DispatchError::Internal(format!("failed to delete managed manifest: {e}"))
        })?
    } else {
        false
    };

    let node_summaries: Vec<Value> = results
        .iter()
        .map(|r| {
            json!({
                "node_id": r.node_id,
                "success": r.success,
                "error_message": r.error_message,
            })
        })
        .collect();

    let _ = state
        .db
        .record_audit(
            actor,
            "teardown_manifest",
            name,
            &json!({
                "manifest": name,
                "remove_packages": remove_packages,
                "delete_after": delete_after,
                "manifest_deleted": manifest_deleted,
                "target_count": results.len(),
                "results": node_summaries,
            })
            .to_string(),
            all_ok,
        )
        .await;

    info!(
        actor = %actor,
        manifest = %name,
        remove_packages,
        delete_after,
        manifest_deleted,
        target_count = results.len(),
        all_ok,
        "teardown managed manifest completed"
    );

    Ok(TeardownManagedManifestResponse {
        name: name.to_string(),
        manifest_deleted,
        results,
    })
}

/// Extracts a string field from a JSON object payload if present.
fn extract_json_string_field(report_json: &str, field: &str) -> Option<String> {
    let val: Value = serde_json::from_str(report_json).ok()?;
    val.get(field)
        .and_then(|v| v.as_str())
        .map(ToString::to_string)
}

/// Shared live `FetchLogs` dispatch logic used by both `AdminService::fetch_logs` and
/// `GET /api/nodes/:id/logs`.
pub(crate) async fn dispatch_fetch_logs(
    state: &ControlPlaneState,
    node_id: &str,
    source_type: &str,
    target: &str,
    tail_lines: u32,
    working_dir: &str,
) -> Result<FetchLogsResponse, DispatchError> {
    let node_id = node_id.trim();
    if node_id.is_empty() {
        return Err(DispatchError::InvalidArgument(
            "'node_id' must not be empty".to_string(),
        ));
    }

    let source_type = source_type.trim().to_ascii_lowercase();
    if !matches!(source_type.as_str(), "systemd" | "docker" | "compose") {
        return Err(DispatchError::InvalidArgument(format!(
            "invalid source_type '{source_type}'; expected 'systemd', 'docker', or 'compose'"
        )));
    }

    let target = target.trim();
    if target.is_empty() {
        return Err(DispatchError::InvalidArgument(
            "'target' must not be empty".to_string(),
        ));
    }

    let tail_lines = if tail_lines == 0 { 200 } else { tail_lines };
    let working_dir = working_dir.trim().to_string();

    if !state.registry.is_connected(node_id) {
        return Err(DispatchError::Unavailable(format!(
            "agent '{node_id}' is not currently connected"
        )));
    }

    let cmd = ServerCommand {
        command_id: Uuid::new_v4().to_string(),
        timestamp_unix: Utc::now().timestamp(),
        payload: Some(ServerPayload::FetchLogs(FetchLogsCommand {
            source_type: source_type.clone(),
            target: target.to_string(),
            tail_lines,
            working_dir,
        })),
    };

    let res = state
        .registry
        .send_command_and_await(node_id, cmd, Duration::from_secs(30))
        .await
        .map_err(|e| DispatchError::Unavailable(e.to_string()))?;

    let logs = extract_json_string_field(&res.report_json, "logs")
        .unwrap_or_else(|| res.report_json.clone());

    Ok(FetchLogsResponse {
        node_id: node_id.to_string(),
        source_type,
        target: target.to_string(),
        logs,
        success: res.success,
        error_message: res.error_message,
    })
}

/// Shared live `ContainerAction` dispatch logic used by both `AdminService::container_action`
/// and `POST /api/nodes/:id/container-action`.
pub(crate) async fn dispatch_container_action(
    state: &ControlPlaneState,
    actor: &str,
    node_id: &str,
    target_type: &str,
    target: &str,
    action: &str,
    working_dir: &str,
) -> Result<ContainerActionResponse, DispatchError> {
    let node_id = node_id.trim();
    if node_id.is_empty() {
        return Err(DispatchError::InvalidArgument(
            "'node_id' must not be empty".to_string(),
        ));
    }

    let target_type = target_type.trim().to_ascii_lowercase();
    if !matches!(target_type.as_str(), "docker" | "compose") {
        return Err(DispatchError::InvalidArgument(format!(
            "invalid target_type '{target_type}'; expected 'docker' or 'compose'"
        )));
    }

    let target = target.trim();
    if target.is_empty() {
        return Err(DispatchError::InvalidArgument(
            "'target' must not be empty".to_string(),
        ));
    }

    let action = action.trim().to_ascii_lowercase();
    let valid_action = match target_type.as_str() {
        "docker" => matches!(action.as_str(), "start" | "stop" | "restart"),
        "compose" => matches!(
            action.as_str(),
            "up" | "down" | "restart" | "start" | "stop"
        ),
        _ => false,
    };
    if !valid_action {
        return Err(DispatchError::InvalidArgument(format!(
            "invalid action '{action}' for target_type '{target_type}'"
        )));
    }

    let working_dir = working_dir.trim().to_string();

    if !state.registry.is_connected(node_id) {
        return Err(DispatchError::Unavailable(format!(
            "agent '{node_id}' is not currently connected"
        )));
    }

    let cmd = ServerCommand {
        command_id: Uuid::new_v4().to_string(),
        timestamp_unix: Utc::now().timestamp(),
        payload: Some(ServerPayload::ContainerAction(ContainerActionCommand {
            target_type: target_type.clone(),
            target: target.to_string(),
            action: action.clone(),
            working_dir: working_dir.clone(),
        })),
    };

    let res = state
        .registry
        .send_command_and_await(node_id, cmd, Duration::from_secs(60))
        .await
        .map_err(|e| DispatchError::Unavailable(e.to_string()))?;

    let output = extract_json_string_field(&res.report_json, "output")
        .unwrap_or_else(|| res.report_json.clone());

    let _ = state
        .db
        .record_audit(
            actor,
            "container_action",
            node_id,
            &json!({
                "target_type": target_type,
                "target": target,
                "action": action,
                "working_dir": working_dir,
            })
            .to_string(),
            res.success,
        )
        .await;

    Ok(ContainerActionResponse {
        node_id: node_id.to_string(),
        success: res.success,
        output,
        error_message: res.error_message,
    })
}

#[derive(Debug, Default, serde::Deserialize)]
struct PackageOpReportJson {
    #[serde(default)]
    package_manager_used: String,
    #[serde(default)]
    output: String,
    #[serde(default)]
    results: Vec<PackageSearchResultJson>,
}

#[derive(Debug, Default, serde::Deserialize)]
struct PackageSearchResultJson {
    #[serde(default)]
    name: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    manager: String,
}

/// Shared live `PackageOperation` dispatch logic used by both `AdminService::package_operation`
/// and `POST /api/nodes/:id/packages/op`.
pub(crate) async fn dispatch_package_operation(
    state: &ControlPlaneState,
    actor: &str,
    node_id: &str,
    operation: &str,
    package_manager: &str,
    query: &str,
) -> Result<PackageOperationResponse, DispatchError> {
    let node_id = node_id.trim();
    if node_id.is_empty() {
        return Err(DispatchError::InvalidArgument(
            "'node_id' must not be empty".to_string(),
        ));
    }

    let operation = operation.trim().to_ascii_lowercase();
    if !matches!(
        operation.as_str(),
        "search" | "install" | "remove" | "upgrade_all" | "update_cache"
    ) {
        return Err(DispatchError::InvalidArgument(format!(
            "invalid operation '{operation}'; expected 'search', 'install', 'remove', 'upgrade_all', or 'update_cache'"
        )));
    }

    let raw_pm = package_manager.trim().to_ascii_lowercase();
    if !matches!(raw_pm.as_str(), "" | "auto" | "apt" | "dnf" | "pacman") {
        return Err(DispatchError::InvalidArgument(format!(
            "invalid package_manager '{raw_pm}'; expected '', 'auto', 'apt', 'dnf', or 'pacman'"
        )));
    }
    let normalized_pm = if raw_pm.is_empty() {
        "auto".to_string()
    } else {
        raw_pm
    };

    let query = query.trim().to_string();
    if matches!(operation.as_str(), "search" | "install" | "remove") && query.is_empty() {
        return Err(DispatchError::InvalidArgument(format!(
            "'query' must not be empty for operation '{operation}'"
        )));
    }

    if !state.registry.is_connected(node_id) {
        return Err(DispatchError::Unavailable(format!(
            "agent '{node_id}' is not currently connected"
        )));
    }

    let timeout = match operation.as_str() {
        "upgrade_all" => Duration::from_secs(300),
        "install" | "remove" | "update_cache" => Duration::from_secs(120),
        _ => Duration::from_secs(30),
    };

    let cmd = ServerCommand {
        command_id: Uuid::new_v4().to_string(),
        timestamp_unix: Utc::now().timestamp(),
        payload: Some(ServerPayload::PackageOp(PackageOperationCommand {
            operation: operation.clone(),
            package_manager: normalized_pm.clone(),
            query: query.clone(),
        })),
    };

    let res = state
        .registry
        .send_command_and_await(node_id, cmd, timeout)
        .await
        .map_err(|e| DispatchError::Unavailable(e.to_string()))?;

    let (package_manager_used, output, results) =
        match serde_json::from_str::<PackageOpReportJson>(&res.report_json) {
            Ok(parsed) => {
                let items = parsed
                    .results
                    .into_iter()
                    .map(|r| PackageSearchResult {
                        name: r.name,
                        version: r.version,
                        description: r.description,
                        manager: r.manager,
                    })
                    .collect();
                (parsed.package_manager_used, parsed.output, items)
            }
            Err(_) => (String::new(), res.report_json.clone(), Vec::new()),
        };

    if matches!(
        operation.as_str(),
        "install" | "remove" | "upgrade_all" | "update_cache"
    ) {
        let _ = state
            .db
            .record_audit(
                actor,
                "package_operation",
                node_id,
                &json!({
                    "operation": operation,
                    "package_manager": normalized_pm,
                    "package_manager_used": package_manager_used,
                    "query": query,
                })
                .to_string(),
                res.success,
            )
            .await;
    }

    Ok(PackageOperationResponse {
        node_id: node_id.to_string(),
        success: res.success,
        package_manager_used,
        output,
        results,
        error_message: res.error_message,
    })
}

/// Parameters for `dispatch_firewall_operation`.
#[derive(Debug, Default)]
pub(crate) struct FirewallOpParams {
    pub node_id: String,
    pub operation: String,
    pub backend: String,
    pub port: String,
    pub protocol: String,
    pub action: String,
    pub from_ip: String,
    pub comment: String,
    pub rule_id: String,
}

#[derive(Debug, Default, serde::Deserialize)]
struct FirewallOpReportJson {
    #[serde(default)]
    backend: String,
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    default_policy: String,
    #[serde(default)]
    rules: Vec<FirewallRuleEntryJson>,
    #[serde(default)]
    output: String,
}

#[derive(Debug, Default, serde::Deserialize)]
struct FirewallRuleEntryJson {
    #[serde(default)]
    id: String,
    #[serde(default)]
    action: String,
    #[serde(default)]
    direction: String,
    #[serde(default)]
    port: String,
    #[serde(default)]
    protocol: String,
    #[serde(default)]
    from_ip: String,
    #[serde(default)]
    raw: String,
    #[serde(default)]
    comment: String,
}

/// Shared live `FirewallOperation` dispatch logic used by both `AdminService::firewall_operation`
/// and `GET`/`POST /api/nodes/:id/firewall`.
pub(crate) async fn dispatch_firewall_operation(
    state: &ControlPlaneState,
    actor: &str,
    params: FirewallOpParams,
) -> Result<FirewallOperationResponse, DispatchError> {
    let node_id = params.node_id.trim();
    if node_id.is_empty() {
        return Err(DispatchError::InvalidArgument(
            "'node_id' must not be empty".to_string(),
        ));
    }

    let operation = params.operation.trim().to_ascii_lowercase();
    if !matches!(
        operation.as_str(),
        "status" | "enable" | "disable" | "add_rule" | "delete_rule" | "reload"
    ) {
        return Err(DispatchError::InvalidArgument(format!(
            "invalid operation '{operation}'; expected 'status', 'enable', 'disable', 'add_rule', 'delete_rule', or 'reload'"
        )));
    }

    let raw_backend = params.backend.trim().to_ascii_lowercase();
    if !matches!(
        raw_backend.as_str(),
        "" | "auto" | "ufw" | "firewalld" | "iptables"
    ) {
        return Err(DispatchError::InvalidArgument(format!(
            "invalid backend '{raw_backend}'; expected '', 'auto', 'ufw', 'firewalld', or 'iptables'"
        )));
    }
    let normalized_backend = if raw_backend.is_empty() {
        "auto".to_string()
    } else {
        raw_backend
    };

    let port = params.port.trim().to_string();
    let raw_protocol = params.protocol.trim().to_ascii_lowercase();
    let raw_action = params.action.trim().to_ascii_lowercase();
    let raw_from_ip = params.from_ip.trim().to_string();
    let comment = params.comment.trim().to_string();
    let rule_id = params.rule_id.trim().to_string();

    if operation == "add_rule" {
        if port.is_empty() {
            return Err(DispatchError::InvalidArgument(
                "'port' must not be empty for operation 'add_rule'".to_string(),
            ));
        }
        if !matches!(
            raw_action.as_str(),
            "" | "allow" | "deny" | "reject" | "limit"
        ) {
            return Err(DispatchError::InvalidArgument(format!(
                "invalid action '{raw_action}'; expected 'allow', 'deny', 'reject', or 'limit'"
            )));
        }
        if !matches!(raw_protocol.as_str(), "" | "tcp" | "udp" | "any") {
            return Err(DispatchError::InvalidArgument(format!(
                "invalid protocol '{raw_protocol}'; expected 'tcp', 'udp', or 'any'"
            )));
        }
    }

    if operation == "delete_rule" && rule_id.is_empty() {
        return Err(DispatchError::InvalidArgument(
            "'rule_id' must not be empty for operation 'delete_rule'".to_string(),
        ));
    }

    let action = if operation == "add_rule" && raw_action.is_empty() {
        "allow".to_string()
    } else {
        raw_action
    };
    let protocol = if operation == "add_rule" && raw_protocol.is_empty() {
        "tcp".to_string()
    } else {
        raw_protocol
    };
    let from_ip = if operation == "add_rule" && raw_from_ip.is_empty() {
        "any".to_string()
    } else {
        raw_from_ip
    };

    if !state.registry.is_connected(node_id) {
        return Err(DispatchError::Unavailable(format!(
            "agent '{node_id}' is not currently connected"
        )));
    }

    let cmd = ServerCommand {
        command_id: Uuid::new_v4().to_string(),
        timestamp_unix: Utc::now().timestamp(),
        payload: Some(ServerPayload::FirewallOp(FirewallCommand {
            operation: operation.clone(),
            backend: normalized_backend.clone(),
            port: port.clone(),
            protocol: protocol.clone(),
            action: action.clone(),
            from_ip: from_ip.clone(),
            comment: comment.clone(),
            rule_id: rule_id.clone(),
        })),
    };

    let res = state
        .registry
        .send_command_and_await(node_id, cmd, Duration::from_secs(30))
        .await
        .map_err(|e| DispatchError::Unavailable(e.to_string()))?;

    let (backend_used, enabled, default_policy, rules, output) =
        match serde_json::from_str::<FirewallOpReportJson>(&res.report_json) {
            Ok(parsed) => {
                let rules = parsed
                    .rules
                    .into_iter()
                    .map(|r| FirewallRuleEntry {
                        id: r.id,
                        action: r.action,
                        direction: r.direction,
                        port: r.port,
                        protocol: r.protocol,
                        from_ip: r.from_ip,
                        raw: r.raw,
                        comment: r.comment,
                    })
                    .collect();
                (
                    parsed.backend,
                    parsed.enabled,
                    parsed.default_policy,
                    rules,
                    parsed.output,
                )
            }
            Err(_) => (
                String::new(),
                false,
                String::new(),
                Vec::new(),
                res.report_json.clone(),
            ),
        };

    if matches!(
        operation.as_str(),
        "enable" | "disable" | "add_rule" | "delete_rule" | "reload"
    ) {
        let _ = state
            .db
            .record_audit(
                actor,
                "firewall_operation",
                node_id,
                &json!({
                    "operation": operation,
                    "backend": normalized_backend,
                    "backend_used": backend_used,
                    "port": port,
                    "protocol": protocol,
                    "action": action,
                    "from_ip": from_ip,
                    "comment": comment,
                    "rule_id": rule_id,
                })
                .to_string(),
                res.success,
            )
            .await;
    }

    Ok(FirewallOperationResponse {
        node_id: node_id.to_string(),
        success: res.success,
        backend: backend_used,
        enabled,
        default_policy,
        rules,
        output,
        error_message: res.error_message,
    })
}

fn derive_server_addresses(
    override_server: &str,
    default_enroll: &str,
    default_mtls: &str,
) -> (String, String) {
    let trimmed = override_server.trim();
    if trimmed.is_empty() {
        return (default_enroll.to_string(), default_mtls.to_string());
    }

    let enroll_port = extract_port(default_enroll).unwrap_or(8444);
    let mtls_port = extract_port(default_mtls).unwrap_or(8443);

    if let Some((host, _port)) = trimmed.rsplit_once(':') {
        let host = host.trim_matches(|c| c == '[' || c == ']');
        (format!("{host}:{enroll_port}"), trimmed.to_string())
    } else {
        (
            format!("{trimmed}:{enroll_port}"),
            format!("{trimmed}:{mtls_port}"),
        )
    }
}

fn extract_port(addr: &str) -> Option<u16> {
    addr.rsplit_once(':')?.1.parse::<u16>().ok()
}
