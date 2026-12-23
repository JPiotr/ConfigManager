use crate::actions;
use crate::config::AgentConfig;
use crate::firewall;
use crate::inventory;
use crate::reconcile;
use crate::upgrade;
use crate::AGENT_VERSION;
use anyhow::{Context, Result};
use chrono::Utc;
use cm_core::{parse_manifest_yaml, ApplyReport, ApplyStatus};
use cm_pki::{
    build_client_mtls_config, build_client_tls_config, ensure_crypto_provider, generate_node_csr,
};
use cm_proto::agent_message::Payload as AgentPayload;
use cm_proto::agent_service_client::AgentServiceClient;
use cm_proto::enrollment_service_client::EnrollmentServiceClient;
use cm_proto::server_command::Payload as ServerPayload;
use cm_proto::{
    AgentMessage, ApplyManifestCommand, CommandResult, ContainerActionCommand, DiffManifestCommand,
    EnrollRequest, FetchLogsCommand, FirewallCommand, Heartbeat, InventoryReport,
    PackageOperationCommand, RenewCertRequest, ServerCommand, UpgradeAgentCommand,
};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use std::fs;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::{Channel, Endpoint, Uri};
use tower::service_fn;
use uuid::Uuid;
use x509_parser::prelude::{FromDer, X509Certificate};

/// Renew the node certificate when fewer than 48 hours remain before expiration.
pub const CERT_RENEWAL_THRESHOLD_SECS: i64 = 48 * 3600;

/// Maximum gRPC message size (64 MiB) for receiving OTA agent binaries and large payloads.
pub const MAX_GRPC_MESSAGE_BYTES: usize = 64 * 1024 * 1024;

/// Normalizes an address like `127.0.0.1:8443` or `https://127.0.0.1:8443` into a valid `https://` URI.
pub fn normalize_endpoint_uri(addr: &str) -> String {
    let trimmed = addr.trim();
    if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    }
}

/// Builds a `tonic::transport::Channel` using a custom `rustls::ClientConfig` (TLS 1.3 only).
async fn connect_channel_with_tls(
    addr: &str,
    server_name: &str,
    tls_config: ClientConfig,
) -> Result<Channel> {
    let uri_str = normalize_endpoint_uri(addr);
    let sni = ServerName::try_from(server_name.to_string())
        .map_err(|_| anyhow::anyhow!("invalid TLS server_name '{server_name}'"))?;
    let connector = TlsConnector::from(Arc::new(tls_config));

    let endpoint = Endpoint::from_shared(uri_str.clone())
        .with_context(|| format!("invalid gRPC endpoint URI '{uri_str}'"))?;

    let channel = endpoint
        .connect_with_connector(service_fn(move |uri: Uri| {
            let connector = connector.clone();
            let sni = sni.clone();
            async move {
                let host = uri.host().ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, "URI missing host")
                })?;
                let port = uri.port_u16().unwrap_or(443);
                let tcp = TcpStream::connect((host, port)).await?;
                let _ = tcp.set_nodelay(true);
                let tls = connector.connect(sni, tcp).await?;
                Ok::<_, std::io::Error>(TokioIo::new(tls))
            }
        }))
        .await
        .with_context(|| format!("failed to establish TLS 1.3 gRPC channel to '{uri_str}'"))?;

    Ok(channel)
}

/// Connects a server-authenticated TLS 1.3 gRPC channel (used for `EnrollmentService`).
pub async fn connect_tls_channel(
    addr: &str,
    server_name: &str,
    ca_cert_pem: &str,
) -> Result<Channel> {
    ensure_crypto_provider();
    let tls_cfg =
        build_client_tls_config(ca_cert_pem).context("failed to build client TLS 1.3 config")?;
    connect_channel_with_tls(addr, server_name, tls_cfg).await
}

/// Connects a mutual-TLS 1.3 gRPC channel (used for `AgentService`).
pub async fn connect_mtls_channel(
    addr: &str,
    server_name: &str,
    ca_cert_pem: &str,
    client_cert_pem: &str,
    client_key_pem: &str,
) -> Result<Channel> {
    ensure_crypto_provider();
    let tls_cfg = build_client_mtls_config(ca_cert_pem, client_cert_pem, client_key_pem)
        .context("failed to build client mTLS 1.3 config")?;
    connect_channel_with_tls(addr, server_name, tls_cfg).await
}

/// Extracts the `not_after` Unix timestamp (seconds) from the leaf certificate in `cert_pem`.
pub fn cert_expires_at_unix(cert_pem: &str) -> Result<i64> {
    let mut reader = BufReader::new(cert_pem.as_bytes());
    let leaf_der = rustls_pemfile::certs(&mut reader)
        .next()
        .context("no PEM certificate found")?
        .context("failed to parse PEM certificate")?;
    let (_, cert) = X509Certificate::from_der(leaf_der.as_ref())
        .map_err(|e| anyhow::anyhow!("failed to parse X.509 DER: {e}"))?;
    Ok(cert.validity().not_after.timestamp())
}

/// Returns `true` if the leaf certificate in `cert_pem` expires within `threshold_secs` from now.
pub fn needs_renewal(cert_pem: &str, threshold_secs: i64) -> bool {
    match cert_expires_at_unix(cert_pem) {
        Ok(exp) => exp - Utc::now().timestamp() <= threshold_secs,
        Err(err) => {
            tracing::warn!(error = %err, "unable to parse leaf cert expiry; scheduling renewal");
            true
        }
    }
}

/// Persists a private key PEM with `0600` permissions on Unix.
pub fn write_private_key_file(path: &Path, pem: &str) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory {}", parent.display()))?;
    }
    fs::write(path, pem).with_context(|| format!("failed to write key to {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("failed to chmod 0600 {}", path.display()))?;
    }
    Ok(())
}

/// Persists a certificate PEM file, creating parent directories if needed.
pub fn write_cert_file(path: &Path, pem: &str) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory {}", parent.display()))?;
    }
    fs::write(path, pem).with_context(|| format!("failed to write cert to {}", path.display()))?;
    Ok(())
}

/// Ensures the node is enrolled with the control plane.
/// If `cert_path` and `key_path` already exist, enrollment is skipped and any lingering
/// `bootstrap_token` is wiped.
pub async fn ensure_enrolled(config: &mut AgentConfig, config_path: Option<&Path>) -> Result<()> {
    if config.is_enrolled() {
        config.wipe_bootstrap_token(config_path);
        tracing::info!(
            node_id = %config.node_id,
            cert = %config.cert_path.display(),
            "node certificate and key already present; skipping enrollment"
        );
        return Ok(());
    }

    let token = config
        .bootstrap_token
        .clone()
        .filter(|t| !t.trim().is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "node is not enrolled (missing {} or {}) and no 'bootstrap_token' was configured",
                config.cert_path.display(),
                config.key_path.display()
            )
        })?;

    let ca_cert_pem = fs::read_to_string(&config.ca_cert_path).with_context(|| {
        format!(
            "failed to read CA certificate at {}",
            config.ca_cert_path.display()
        )
    })?;

    let hostname = inventory::detect_hostname();
    let (key_pem, csr_pem) = generate_node_csr(&config.node_id, &hostname)
        .context("failed to generate local ECDSA keypair and CSR")?;

    tracing::info!(
        node_id = %config.node_id,
        enroll_addr = %config.enroll_addr,
        "enrolling node via TLS 1.3 EnrollmentService"
    );

    let channel =
        connect_tls_channel(&config.enroll_addr, &config.server_name, &ca_cert_pem).await?;
    let mut client = EnrollmentServiceClient::new(channel);

    let resp = client
        .enroll(EnrollRequest {
            node_id: config.node_id.clone(),
            bootstrap_token: token,
            csr_pem,
            hostname,
            arch: upgrade::normalized_arch().to_string(),
        })
        .await
        .context("EnrollmentService::Enroll RPC failed")?
        .into_inner();

    write_private_key_file(&config.key_path, &key_pem)?;
    write_cert_file(&config.cert_path, &resp.cert_pem)?;
    config.wipe_bootstrap_token(config_path);

    tracing::info!(
        node_id = %config.node_id,
        expires_at_unix = resp.expires_at_unix,
        "node enrollment succeeded; certificate and key persisted"
    );

    Ok(())
}

enum SessionOutcome {
    ReconnectWithBackoff,
    ReconnectImmediately,
    Shutdown,
}

/// Runs the main `cm-agent` lifecycle: enroll (if needed), then maintain a resilient
/// mTLS 1.3 bidirectional control stream with exponential backoff reconnect.
pub async fn run_agent(mut config: AgentConfig, config_path: Option<&Path>) -> Result<()> {
    ensure_enrolled(&mut config, config_path).await?;

    let mut backoff_secs = 1u64;
    const MAX_BACKOFF_SECS: u64 = 60;

    loop {
        match run_mtls_session(&config).await {
            Ok(SessionOutcome::Shutdown) => {
                tracing::info!("cm-agent shutting down cleanly");
                return Ok(());
            }
            Ok(SessionOutcome::ReconnectImmediately) => {
                tracing::info!("reconnecting mTLS 1.3 stream immediately with renewed certificate");
                backoff_secs = 1;
            }
            Ok(SessionOutcome::ReconnectWithBackoff) => {
                tracing::warn!(
                    backoff_secs,
                    "control stream ended; reconnecting after backoff"
                );
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
                    _ = tokio::signal::ctrl_c() => {
                        tracing::info!("received Ctrl-C during reconnect backoff; exiting");
                        return Ok(());
                    }
                }
                backoff_secs = (backoff_secs * 2).min(MAX_BACKOFF_SECS);
            }
            Err(err) => {
                tracing::error!(
                    error = %format!("{err:#}"),
                    backoff_secs,
                    "mTLS 1.3 session error; reconnecting after backoff"
                );
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
                    _ = tokio::signal::ctrl_c() => {
                        tracing::info!("received Ctrl-C during reconnect backoff; exiting");
                        return Ok(());
                    }
                }
                backoff_secs = (backoff_secs * 2).min(MAX_BACKOFF_SECS);
            }
        }
    }
}

async fn run_mtls_session(config: &AgentConfig) -> Result<SessionOutcome> {
    let ca_cert_pem = fs::read_to_string(&config.ca_cert_path).with_context(|| {
        format!(
            "failed to read CA cert at {}",
            config.ca_cert_path.display()
        )
    })?;
    let cert_pem = fs::read_to_string(&config.cert_path)
        .with_context(|| format!("failed to read node cert at {}", config.cert_path.display()))?;
    let key_pem = fs::read_to_string(&config.key_path)
        .with_context(|| format!("failed to read node key at {}", config.key_path.display()))?;

    let channel = connect_mtls_channel(
        &config.mtls_addr,
        &config.server_name,
        &ca_cert_pem,
        &cert_pem,
        &key_pem,
    )
    .await?;

    let (tx, rx) = mpsc::channel::<AgentMessage>(64);
    let outbound = ReceiverStream::new(rx);

    let mut client = AgentServiceClient::new(channel)
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
    let mut inbound = client
        .connect(outbound)
        .await
        .context("AgentService::Connect failed")?
        .into_inner();

    tracing::info!(
        node_id = %config.node_id,
        mtls_addr = %config.mtls_addr,
        "connected to control plane over mTLS 1.3"
    );

    // Send initial heartbeat immediately
    let _ = tx.send(build_heartbeat_msg(&config.node_id)).await;

    // Send initial inventory snapshot
    let initial_snap = inventory::collect_inventory(&config.node_id).await;
    if let Ok(json) = serde_json::to_string(&initial_snap) {
        let _ = tx
            .send(build_inventory_msg(&config.node_id, String::new(), json))
            .await;
    }

    let mut heartbeat_tick =
        tokio::time::interval(Duration::from_secs(config.heartbeat_interval_secs));
    heartbeat_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let mut inventory_tick =
        tokio::time::interval(Duration::from_secs(config.inventory_interval_secs));
    inventory_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Skip immediate first tick since we already sent initial heartbeat & inventory
    heartbeat_tick.tick().await;
    inventory_tick.tick().await;

    let mut pending_renewal_key: Option<String> = None;

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                return Ok(SessionOutcome::Shutdown);
            }
            _ = heartbeat_tick.tick() => {
                if tx.send(build_heartbeat_msg(&config.node_id)).await.is_err() {
                    return Ok(SessionOutcome::ReconnectWithBackoff);
                }

                // Check certificate expiry; request renewal if within 48 hours
                if pending_renewal_key.is_none() && needs_renewal(&cert_pem, CERT_RENEWAL_THRESHOLD_SECS) {
                    let hostname = inventory::detect_hostname();
                    match generate_node_csr(&config.node_id, &hostname) {
                        Ok((new_key_pem, csr_pem)) => {
                            tracing::info!(node_id = %config.node_id, "certificate expiring within 48h; sending RenewCertRequest");
                            pending_renewal_key = Some(new_key_pem);
                            let msg = AgentMessage {
                                node_id: config.node_id.clone(),
                                timestamp_unix: Utc::now().timestamp(),
                                payload: Some(AgentPayload::RenewCertRequest(RenewCertRequest {
                                    csr_pem,
                                })),
                            };
                            if tx.send(msg).await.is_err() {
                                return Ok(SessionOutcome::ReconnectWithBackoff);
                            }
                        }
                        Err(err) => {
                            tracing::error!(error = %err, "failed to generate CSR for certificate renewal");
                        }
                    }
                }
            }
            _ = inventory_tick.tick() => {
                let snap = inventory::collect_inventory(&config.node_id).await;
                if let Ok(json) = serde_json::to_string(&snap) {
                    if tx.send(build_inventory_msg(&config.node_id, String::new(), json)).await.is_err() {
                        return Ok(SessionOutcome::ReconnectWithBackoff);
                    }
                }
            }
            inbound_res = inbound.message() => {
                match inbound_res {
                    Ok(Some(cmd)) => {
                        if let Some(outcome) = handle_server_command(
                            config,
                            cmd,
                            &tx,
                            &mut pending_renewal_key,
                        ).await {
                            return Ok(outcome);
                        }
                    }
                    Ok(None) => {
                        tracing::info!("server closed bidirectional stream");
                        return Ok(SessionOutcome::ReconnectWithBackoff);
                    }
                    Err(status) => {
                        tracing::warn!(code = ?status.code(), message = %status.message(), "inbound stream error");
                        return Ok(SessionOutcome::ReconnectWithBackoff);
                    }
                }
            }
        }
    }
}

async fn handle_server_command(
    config: &AgentConfig,
    cmd: ServerCommand,
    tx: &mpsc::Sender<AgentMessage>,
    pending_renewal_key: &mut Option<String>,
) -> Option<SessionOutcome> {
    let command_id = cmd.command_id;
    let payload = cmd.payload?;

    match payload {
        ServerPayload::RequestInventory(req) => {
            let snap = inventory::collect_inventory_with_options(
                &config.node_id,
                req.include_packages,
                req.include_ports,
            )
            .await;
            match serde_json::to_string(&snap) {
                Ok(json) => {
                    let _ = tx
                        .send(build_inventory_msg(&config.node_id, command_id, json))
                        .await;
                }
                Err(err) => {
                    let _ = tx
                        .send(build_command_result(
                            &config.node_id,
                            command_id,
                            false,
                            "failed",
                            String::new(),
                            format!("failed to serialize inventory snapshot: {err}"),
                        ))
                        .await;
                }
            }
            None
        }
        ServerPayload::DiffManifest(diff_cmd) => {
            let msg = execute_diff_command(&config.node_id, command_id, diff_cmd).await;
            let _ = tx.send(msg).await;
            None
        }
        ServerPayload::ApplyManifest(apply_cmd) => {
            let msg =
                execute_apply_command(&config.node_id, command_id, apply_cmd, &config.backup_dir)
                    .await;
            let _ = tx.send(msg).await;
            None
        }
        ServerPayload::RenewCertResponse(resp) => {
            if let Some(new_key_pem) = pending_renewal_key.take() {
                if let Err(err) = write_private_key_file(&config.key_path, &new_key_pem)
                    .and_then(|()| write_cert_file(&config.cert_path, &resp.cert_pem))
                {
                    tracing::error!(error = %format!("{err:#}"), "failed to persist renewed cert/key");
                    return None;
                }
                tracing::info!(
                    node_id = %config.node_id,
                    expires_at_unix = resp.expires_at_unix,
                    "persisted renewed certificate and key"
                );
                return Some(SessionOutcome::ReconnectImmediately);
            } else {
                tracing::warn!("received RenewCertResponse without a pending renewal key");
            }
            None
        }
        ServerPayload::Ping(ping) => {
            let report_json = serde_json::json!({ "nonce": ping.nonce }).to_string();
            let _ = tx
                .send(build_command_result(
                    &config.node_id,
                    command_id,
                    true,
                    "pong",
                    report_json,
                    String::new(),
                ))
                .await;
            None
        }
        ServerPayload::UpgradeAgent(upgrade_cmd) => {
            let (msg, succeeded) =
                execute_upgrade_command(&config.node_id, command_id, upgrade_cmd).await;
            let _ = tx.send(msg).await;
            if succeeded {
                tracing::info!(
                    node_id = %config.node_id,
                    "OTA agent upgrade applied; flushing result and exiting cleanly for restart"
                );
                tokio::time::sleep(Duration::from_millis(250)).await;
                return Some(SessionOutcome::Shutdown);
            }
            None
        }
        ServerPayload::FetchLogs(fetch_cmd) => {
            let msg = execute_fetch_logs_command(&config.node_id, command_id, fetch_cmd).await;
            let _ = tx.send(msg).await;
            None
        }
        ServerPayload::ContainerAction(action_cmd) => {
            let msg =
                execute_container_action_command(&config.node_id, command_id, action_cmd).await;
            let _ = tx.send(msg).await;
            None
        }
        ServerPayload::PackageOp(pkg_cmd) => {
            let msg = execute_package_op_command(&config.node_id, command_id, pkg_cmd).await;
            let _ = tx.send(msg).await;
            None
        }
        ServerPayload::FirewallOp(fw_cmd) => {
            let msg = execute_firewall_op_command(&config.node_id, command_id, fw_cmd).await;
            let _ = tx.send(msg).await;
            None
        }
    }
}

async fn execute_diff_command(
    node_id: &str,
    command_id: String,
    diff_cmd: DiffManifestCommand,
) -> AgentMessage {
    let node_id_owned = node_id.to_string();
    let res = tokio::task::spawn_blocking(move || {
        let manifest = parse_manifest_yaml(&diff_cmd.manifest_yaml)
            .context("failed to parse manifest YAML")?;
        let report = reconcile::diff_manifest_with_context(
            &node_id_owned,
            &manifest,
            &diff_cmd.template_files,
            &diff_cmd.variables,
        )?;
        let json = serde_json::to_string(&report)?;
        Ok::<String, anyhow::Error>(json)
    })
    .await;

    match res {
        Ok(Ok(report_json)) => build_command_result(
            node_id,
            command_id,
            true,
            "diff_ready",
            report_json,
            String::new(),
        ),
        Ok(Err(err)) => build_command_result(
            node_id,
            command_id,
            false,
            "failed",
            String::new(),
            format!("{err:#}"),
        ),
        Err(join_err) => build_command_result(
            node_id,
            command_id,
            false,
            "failed",
            String::new(),
            format!("diff worker panicked: {join_err}"),
        ),
    }
}

async fn execute_apply_command(
    node_id: &str,
    command_id: String,
    apply_cmd: ApplyManifestCommand,
    backup_dir: &Path,
) -> AgentMessage {
    let node_id_owned = node_id.to_string();
    let backup_dir_owned = backup_dir.to_path_buf();

    let res = tokio::task::spawn_blocking(move || {
        let manifest = parse_manifest_yaml(&apply_cmd.manifest_yaml)
            .context("failed to parse manifest YAML")?;

        let report = if apply_cmd.dry_run {
            let started_at = Utc::now();
            let diff = reconcile::diff_manifest_with_context(
                &node_id_owned,
                &manifest,
                &apply_cmd.template_files,
                &apply_cmd.variables,
            )?;
            ApplyReport {
                transaction_id: Uuid::new_v4().to_string(),
                manifest_name: manifest.name,
                node_id: node_id_owned,
                status: ApplyStatus::DryRun,
                changes: diff.changes,
                error: None,
                rollback_performed: false,
                rollback_error: None,
                started_at,
                finished_at: Utc::now(),
            }
        } else {
            reconcile::apply_manifest_with_context(
                &node_id_owned,
                &manifest,
                &apply_cmd.template_files,
                &apply_cmd.variables,
                &backup_dir_owned,
            )
        };

        let success = matches!(
            report.status,
            ApplyStatus::Applied | ApplyStatus::NoChanges | ApplyStatus::DryRun
        );
        let status_str = report.status.to_string();
        let error_msg = report.error.clone().unwrap_or_default();
        let report_json = serde_json::to_string(&report)?;
        Ok::<(bool, String, String, String), anyhow::Error>((
            success,
            status_str,
            report_json,
            error_msg,
        ))
    })
    .await;

    match res {
        Ok(Ok((success, status, report_json, error_msg))) => build_command_result(
            node_id,
            command_id,
            success,
            &status,
            report_json,
            error_msg,
        ),
        Ok(Err(err)) => build_command_result(
            node_id,
            command_id,
            false,
            "failed",
            String::new(),
            format!("{err:#}"),
        ),
        Err(join_err) => build_command_result(
            node_id,
            command_id,
            false,
            "failed",
            String::new(),
            format!("apply worker panicked: {join_err}"),
        ),
    }
}

async fn execute_upgrade_command(
    node_id: &str,
    command_id: String,
    upgrade_cmd: UpgradeAgentCommand,
) -> (AgentMessage, bool) {
    let target_version = upgrade_cmd.target_version.clone();
    tracing::info!(
        node_id = %node_id,
        command_id = %command_id,
        target_version = %target_version,
        expected_sha256 = %upgrade_cmd.expected_sha256,
        binary_bytes = upgrade_cmd.binary_data.len(),
        "executing OTA agent self-update"
    );

    let res = tokio::task::spawn_blocking(move || {
        let current_exe = std::env::current_exe()
            .context("failed to determine current executable path for self-update")?;
        upgrade::apply_agent_upgrade(
            &current_exe,
            &upgrade_cmd.expected_sha256,
            &upgrade_cmd.binary_data,
            true,
        )
    })
    .await;

    match res {
        Ok(Ok(summary)) => {
            let report_json = serde_json::json!({
                "target_version": target_version,
                "old_sha256": summary.old_sha256,
                "new_sha256": summary.new_sha256,
                "target_path": summary.target_path,
            })
            .to_string();
            (
                build_command_result(
                    node_id,
                    command_id,
                    true,
                    "upgraded",
                    report_json,
                    String::new(),
                ),
                true,
            )
        }
        Ok(Err(err)) => {
            tracing::error!(
                node_id = %node_id,
                error = %format!("{err:#}"),
                "OTA agent self-update failed"
            );
            (
                build_command_result(
                    node_id,
                    command_id,
                    false,
                    "failed",
                    String::new(),
                    format!("{err:#}"),
                ),
                false,
            )
        }
        Err(join_err) => {
            tracing::error!(
                node_id = %node_id,
                error = %join_err,
                "OTA agent self-update worker panicked"
            );
            (
                build_command_result(
                    node_id,
                    command_id,
                    false,
                    "failed",
                    String::new(),
                    format!("upgrade worker panicked: {join_err}"),
                ),
                false,
            )
        }
    }
}

async fn execute_fetch_logs_command(
    node_id: &str,
    command_id: String,
    cmd: FetchLogsCommand,
) -> AgentMessage {
    let res = tokio::task::spawn_blocking(move || {
        actions::fetch_logs(
            &cmd.source_type,
            &cmd.target,
            cmd.tail_lines,
            &cmd.working_dir,
        )
    })
    .await;

    match res {
        Ok(Ok(logs)) => build_command_result(
            node_id,
            command_id,
            true,
            "ok",
            serde_json::json!({ "logs": logs }).to_string(),
            String::new(),
        ),
        Ok(Err(err)) => build_command_result(
            node_id,
            command_id,
            false,
            "failed",
            String::new(),
            format!("{err:#}"),
        ),
        Err(join_err) => build_command_result(
            node_id,
            command_id,
            false,
            "failed",
            String::new(),
            format!("fetch_logs worker panicked: {join_err}"),
        ),
    }
}

async fn execute_container_action_command(
    node_id: &str,
    command_id: String,
    cmd: ContainerActionCommand,
) -> AgentMessage {
    let res = tokio::task::spawn_blocking(move || {
        actions::run_container_action(&cmd.target_type, &cmd.target, &cmd.action, &cmd.working_dir)
    })
    .await;

    match res {
        Ok(Ok(out)) => build_command_result(
            node_id,
            command_id,
            true,
            "ok",
            serde_json::json!({ "output": out }).to_string(),
            String::new(),
        ),
        Ok(Err(err)) => build_command_result(
            node_id,
            command_id,
            false,
            "failed",
            String::new(),
            format!("{err:#}"),
        ),
        Err(join_err) => build_command_result(
            node_id,
            command_id,
            false,
            "failed",
            String::new(),
            format!("container_action worker panicked: {join_err}"),
        ),
    }
}

async fn execute_package_op_command(
    node_id: &str,
    command_id: String,
    cmd: PackageOperationCommand,
) -> AgentMessage {
    let res = tokio::task::spawn_blocking(move || {
        actions::run_package_operation(&cmd.operation, &cmd.package_manager, &cmd.query)
    })
    .await;

    match res {
        Ok(Ok(op_output)) => match serde_json::to_string(&op_output) {
            Ok(report_json) => {
                build_command_result(node_id, command_id, true, "ok", report_json, String::new())
            }
            Err(err) => build_command_result(
                node_id,
                command_id,
                false,
                "failed",
                String::new(),
                format!("failed to serialize package operation output: {err}"),
            ),
        },
        Ok(Err(err)) => build_command_result(
            node_id,
            command_id,
            false,
            "failed",
            String::new(),
            format!("{err:#}"),
        ),
        Err(join_err) => build_command_result(
            node_id,
            command_id,
            false,
            "failed",
            String::new(),
            format!("package_op worker panicked: {join_err}"),
        ),
    }
}

async fn execute_firewall_op_command(
    node_id: &str,
    command_id: String,
    cmd: FirewallCommand,
) -> AgentMessage {
    let res = tokio::task::spawn_blocking(move || firewall::run_firewall_command(&cmd)).await;

    match res {
        Ok(Ok(fw_result)) => match serde_json::to_string(&fw_result) {
            Ok(report_json) => {
                build_command_result(node_id, command_id, true, "ok", report_json, String::new())
            }
            Err(err) => build_command_result(
                node_id,
                command_id,
                false,
                "failed",
                String::new(),
                format!("failed to serialize firewall result: {err}"),
            ),
        },
        Ok(Err(err)) => build_command_result(
            node_id,
            command_id,
            false,
            "failed",
            String::new(),
            format!("{err:#}"),
        ),
        Err(join_err) => build_command_result(
            node_id,
            command_id,
            false,
            "failed",
            String::new(),
            format!("firewall_op worker panicked: {join_err}"),
        ),
    }
}

fn build_heartbeat_msg(node_id: &str) -> AgentMessage {
    let metrics = inventory::collect_live_metrics();
    AgentMessage {
        node_id: node_id.to_string(),
        timestamp_unix: Utc::now().timestamp(),
        payload: Some(AgentPayload::Heartbeat(Heartbeat {
            agent_version: AGENT_VERSION.to_string(),
            uptime_secs: metrics.uptime_secs,
            load_avg_1m: metrics.load_avg_1m,
            binary_sha256: upgrade::current_binary_sha256(),
            arch: upgrade::normalized_arch().to_string(),
            cpu_usage_percent: metrics.cpu_usage_percent,
            memory_used_bytes: metrics.memory_used_bytes,
            memory_total_bytes: metrics.memory_total_bytes,
            disk_used_bytes: metrics.disk_used_bytes,
            disk_total_bytes: metrics.disk_total_bytes,
            available_package_managers: inventory::detect_available_package_managers(),
        })),
    }
}

fn build_inventory_msg(node_id: &str, request_id: String, snapshot_json: String) -> AgentMessage {
    let now = Utc::now().timestamp();
    AgentMessage {
        node_id: node_id.to_string(),
        timestamp_unix: now,
        payload: Some(AgentPayload::InventoryReport(InventoryReport {
            request_id,
            snapshot_json,
            collected_at_unix: now,
        })),
    }
}

fn build_command_result(
    node_id: &str,
    command_id: String,
    success: bool,
    status: &str,
    report_json: String,
    error_message: String,
) -> AgentMessage {
    AgentMessage {
        node_id: node_id.to_string(),
        timestamp_unix: Utc::now().timestamp(),
        payload: Some(AgentPayload::CommandResult(CommandResult {
            command_id,
            success,
            status: status.to_string(),
            report_json,
            error_message,
        })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cm_pki::CertificateAuthority;

    #[test]
    fn normalize_endpoint_uri_handles_bare_and_schemed_addresses() {
        assert_eq!(
            normalize_endpoint_uri("127.0.0.1:8443"),
            "https://127.0.0.1:8443"
        );
        assert_eq!(
            normalize_endpoint_uri("https://cp.internal:8444"),
            "https://cp.internal:8444"
        );
    }

    #[test]
    fn cert_expiry_and_renewal_threshold_detection() {
        let ca = CertificateAuthority::generate("AgentTest").expect("generate CA");
        let (_key, csr) = generate_node_csr("node-renew-1", "node-renew-1.local").expect("csr");

        // 14-day cert should NOT need renewal at 48h threshold
        let (cert_14d, _, exp_14d) = ca.sign_csr(&csr, "node-renew-1", 14).expect("sign 14d");
        let parsed_exp = cert_expires_at_unix(&cert_14d).expect("parse exp");
        assert!((parsed_exp - exp_14d).abs() <= 5);
        assert!(!needs_renewal(&cert_14d, CERT_RENEWAL_THRESHOLD_SECS));

        // 1-day cert SHOULD trigger renewal at 48h threshold
        let (cert_1d, _, _) = ca.sign_csr(&csr, "node-renew-1", 1).expect("sign 1d");
        assert!(needs_renewal(&cert_1d, CERT_RENEWAL_THRESHOLD_SECS));
    }

    #[test]
    fn heartbeat_includes_binary_sha256_and_arch() {
        let msg = build_heartbeat_msg("node-hb-1");
        assert_eq!(msg.node_id, "node-hb-1");
        match msg.payload {
            Some(AgentPayload::Heartbeat(hb)) => {
                assert_eq!(hb.agent_version, AGENT_VERSION);
                assert_eq!(hb.binary_sha256.len(), 64);
                assert!(hb.binary_sha256.chars().all(|c| c.is_ascii_hexdigit()));
                assert_eq!(hb.arch, upgrade::normalized_arch());
                assert!((0.0..=100.0).contains(&hb.cpu_usage_percent));
                assert!(hb.memory_used_bytes <= hb.memory_total_bytes);
                assert!(hb.disk_used_bytes <= hb.disk_total_bytes);
            }
            other => panic!("expected Heartbeat payload, got {other:?}"),
        }
    }
}
