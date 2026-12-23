use axum::body::Body;
use axum::http::{Request as HttpRequest, StatusCode};
use chrono::Utc;
use cm_agent::client::{connect_mtls_channel, ensure_enrolled, run_agent};
use cm_agent::config::AgentConfig;
use cm_agent::{inventory, reconcile, AGENT_VERSION};
use cm_core::{
    parse_manifest_yaml, ApplyReport, ApplyStatus, ChangeAction, DiffReport, InventorySnapshot,
    REDACTED_PLACEHOLDER,
};
use cm_pki::{
    build_client_mtls_config, build_client_tls_config, build_server_mtls_config,
    build_server_tls_config, extract_client_identity_with_role, generate_node_csr,
    CertificateAuthority,
};
use cm_proto::admin_service_client::AdminServiceClient;
use cm_proto::admin_service_server::AdminServiceServer;
use cm_proto::agent_message::Payload as AgentPayload;
use cm_proto::agent_service_client::AgentServiceClient;
use cm_proto::agent_service_server::AgentServiceServer;
use cm_proto::enrollment_service_client::EnrollmentServiceClient;
use cm_proto::enrollment_service_server::EnrollmentServiceServer;
use cm_proto::server_command::Payload as ServerPayload;
use cm_proto::{
    AdminApplyManifestRequest, AdminDiffManifestRequest, AgentMessage, CommandResult,
    EnrollRequest, GetInventoryRequest, Heartbeat, InventoryReport, ListAuditLogsRequest,
    ListNodesRequest, ListSecretsRequest, PutManagedManifestRequest, RevokeNodeRequest,
    SetNodeVariableRequest, SetSecretRequest, TriggerDriftCheckRequest,
};
use cm_server::grpc::admin::AdminServiceImpl;
use cm_server::grpc::agent::AgentServiceImpl;
use cm_server::grpc::enrollment::EnrollmentServiceImpl;
use cm_server::{
    http_router, start_server, AgentRegistry, ControlPlaneState, Database, ServerOptions,
    TlsConnectInfo,
};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use std::collections::HashMap;
use std::fs;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tempfile::tempdir;
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio::sync::{mpsc, watch};
use tokio_rustls::server::TlsStream as ServerTlsStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::server::Connected;
use tonic::transport::{Channel, Endpoint, Server, Uri};
use tonic::Code;
use tower::{service_fn, ServiceExt};

/// Wrapper around an in-memory `tokio-rustls` TLS 1.3 stream implementing Tonic's `Connected`
/// trait with `TlsConnectInfo` (peer CN + hex serial extracted from the mTLS client cert).
struct DuplexTlsStream {
    inner: ServerTlsStream<DuplexStream>,
    connect_info: TlsConnectInfo,
}

impl Connected for DuplexTlsStream {
    type ConnectInfo = TlsConnectInfo;

    fn connect_info(&self) -> Self::ConnectInfo {
        self.connect_info.clone()
    }
}

impl AsyncRead for DuplexTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for DuplexTlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Spawns a Tonic-compatible TLS 1.3 / mTLS 1.3 accept loop over in-memory `DuplexStream`s.
fn spawn_duplex_tls_incoming(
    acceptor: TlsAcceptor,
    require_client_cert: bool,
) -> (
    mpsc::Sender<DuplexStream>,
    ReceiverStream<io::Result<DuplexTlsStream>>,
) {
    let (raw_tx, mut raw_rx) = mpsc::channel::<DuplexStream>(32);
    let (out_tx, out_rx) = mpsc::channel::<io::Result<DuplexTlsStream>>(32);

    tokio::spawn(async move {
        while let Some(stream) = raw_rx.recv().await {
            let acceptor = acceptor.clone();
            let out_tx = out_tx.clone();
            tokio::spawn(async move {
                let tls_stream = match acceptor.accept(stream).await {
                    Ok(s) => s,
                    Err(_) => return,
                };
                let (peer_cn, peer_serial, peer_role) =
                    match tls_stream.get_ref().1.peer_certificates() {
                        Some(certs) if !certs.is_empty() => {
                            match extract_client_identity_with_role(certs[0].as_ref()) {
                                Ok((cn, serial, role)) => (Some(cn), Some(serial), role),
                                Err(_) if require_client_cert => return,
                                Err(_) => (None, None, None),
                            }
                        }
                        _ if require_client_cert => return,
                        _ => (None, None, None),
                    };
                let _ = out_tx
                    .send(Ok(DuplexTlsStream {
                        inner: tls_stream,
                        connect_info: TlsConnectInfo {
                            remote_addr: Some("127.0.0.1:44300".parse().unwrap()),
                            peer_cn,
                            peer_serial,
                            peer_role,
                        },
                    }))
                    .await;
            });
        }
    });

    (raw_tx, ReceiverStream::new(out_rx))
}

async fn connect_duplex_tls_channel(
    server_tx: mpsc::Sender<DuplexStream>,
    tls_config: rustls::ClientConfig,
    server_name: &str,
) -> Channel {
    let connector = TlsConnector::from(Arc::new(tls_config));
    let sni = ServerName::try_from(server_name.to_string()).expect("valid SNI");

    Endpoint::from_static("https://localhost:8443")
        .connect_with_connector(service_fn(move |_: Uri| {
            let server_tx = server_tx.clone();
            let connector = connector.clone();
            let sni = sni.clone();
            async move {
                let (client_io, server_io) = tokio::io::duplex(64 * 1024);
                server_tx
                    .send(server_io)
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "server closed"))?;
                let tls = connector.connect(sni, client_io).await?;
                Ok::<_, io::Error>(TokioIo::new(tls))
            }
        }))
        .await
        .expect("establish duplex TLS 1.3 gRPC channel")
}

/// Full end-to-end integration test exercising the real `cm-server` gRPC services,
/// real `cm-pki` Root + Intermediate CA and strict TLS 1.3 / mTLS 1.3 handshakes,
/// real SQLite persistence, and real `cm-agent` inventory + transactional reconciliation
/// + automatic rollback + certificate revocation over in-memory `DuplexStream`s
/// (immune to host-level localhost TCP TLS-intercepting antivirus/proxies).
#[tokio::test]
async fn end_to_end_mtls13_enrollment_inventory_reconcile_rollback_and_revocation() {
    let workspace_dir = tempdir().expect("create temp workspace dir");
    let target_dir = workspace_dir.path().join("managed-files");
    let backup_dir = workspace_dir.path().join("agent-backups");
    fs::create_dir_all(&target_dir).expect("create target dir");
    fs::create_dir_all(&backup_dir).expect("create backup dir");

    // 1. Initialize CA, server cert, admin cert, SQLite DB, and shared ControlPlaneState.
    let ca = Arc::new(
        CertificateAuthority::load_or_generate(
            &workspace_dir.path().join("ca"),
            "ConfigManager E2E",
        )
        .expect("init CA"),
    );
    let server_cert = ca
        .issue_server_cert(&["localhost".to_string(), "127.0.0.1".to_string()])
        .expect("issue server cert");
    let admin_cert = ca.issue_admin_cert("admin").expect("issue admin cert");
    let db = Database::connect(&workspace_dir.path().join("cm.db"))
        .await
        .expect("open SQLite DB");
    let registry = Arc::new(AgentRegistry::new());
    let state = ControlPlaneState::new(
        db.clone(),
        ca.clone(),
        registry.clone(),
        workspace_dir.path().join("agent-bins"),
        "127.0.0.1:8444".to_string(),
        "127.0.0.1:8443".to_string(),
    );

    // 2. Start Enrollment (TLS 1.3) and Agent+Admin (mTLS 1.3) Tonic servers over duplex streams.
    let enroll_tls = build_server_tls_config(&server_cert.cert_pem, &server_cert.key_pem)
        .expect("enroll TLS 1.3 server config");
    let mtls_tls = build_server_mtls_config(
        &server_cert.cert_pem,
        &server_cert.key_pem,
        ca.root_cert_pem(),
    )
    .expect("mTLS 1.3 server config");

    let (enroll_tx, enroll_incoming) =
        spawn_duplex_tls_incoming(TlsAcceptor::from(Arc::new(enroll_tls)), false);
    let (mtls_tx, mtls_incoming) =
        spawn_duplex_tls_incoming(TlsAcceptor::from(Arc::new(mtls_tls)), true);

    let (shutdown_tx, mut enroll_sd) = watch::channel(false);
    let mut mtls_sd = shutdown_tx.subscribe();

    let enroll_srv_handle = tokio::spawn({
        let state = state.clone();
        async move {
            Server::builder()
                .add_service(EnrollmentServiceServer::new(EnrollmentServiceImpl::new(
                    state,
                )))
                .serve_with_incoming_shutdown(enroll_incoming, async move {
                    let _ = enroll_sd.wait_for(|v| *v).await;
                })
                .await
        }
    });

    let mtls_srv_handle = tokio::spawn({
        let state = state.clone();
        async move {
            Server::builder()
                .add_service(AgentServiceServer::new(AgentServiceImpl::new(
                    state.clone(),
                )))
                .add_service(AdminServiceServer::new(AdminServiceImpl::new(state)))
                .serve_with_incoming_shutdown(mtls_incoming, async move {
                    let _ = mtls_sd.wait_for(|v| *v).await;
                })
                .await
        }
    });

    // 3. Create one-time bootstrap token and enroll a node via TLS 1.3 CSR enrollment.
    let node_id = "e2e-node-01";
    let bootstrap_token = "e2e-one-time-bootstrap-secret";
    db.create_bootstrap_token(
        bootstrap_token,
        node_id,
        &["role:web".to_string(), "env:e2e".to_string()],
        Utc::now().timestamp() + 600,
    )
    .await
    .expect("create bootstrap token");

    let (node_key_pem, csr_pem) =
        generate_node_csr(node_id, "e2e-node-01.local").expect("generate node CSR");

    let enroll_cli_tls =
        build_client_tls_config(ca.root_cert_pem()).expect("enroll client TLS 1.3 config");
    let enroll_channel =
        connect_duplex_tls_channel(enroll_tx.clone(), enroll_cli_tls, "localhost").await;
    let mut enroll_client = EnrollmentServiceClient::new(enroll_channel);

    let enroll_resp = enroll_client
        .enroll(EnrollRequest {
            node_id: node_id.to_string(),
            bootstrap_token: bootstrap_token.to_string(),
            csr_pem,
            hostname: "e2e-node-01.local".to_string(),
            arch: std::env::consts::ARCH.to_string(),
        })
        .await
        .expect("TLS 1.3 Enroll RPC succeeds")
        .into_inner();
    assert!(enroll_resp.cert_pem.contains("BEGIN CERTIFICATE"));
    assert!(enroll_resp.expires_at_unix > Utc::now().timestamp());
    let node_cert_pem = enroll_resp.cert_pem;

    // 4. Connect live agent bidirectional stream over mTLS 1.3 using the enrolled node cert.
    let agent_mtls_cfg =
        build_client_mtls_config(ca.root_cert_pem(), &node_cert_pem, &node_key_pem)
            .expect("agent mTLS 1.3 config");
    let agent_channel =
        connect_duplex_tls_channel(mtls_tx.clone(), agent_mtls_cfg, "localhost").await;
    let mut agent_client = AgentServiceClient::new(agent_channel);

    let (agent_out_tx, agent_out_rx) = mpsc::channel::<AgentMessage>(32);
    let mut agent_inbound = agent_client
        .connect(ReceiverStream::new(agent_out_rx))
        .await
        .expect("AgentService::Connect over mTLS 1.3")
        .into_inner();

    // Send initial heartbeat
    agent_out_tx
        .send(AgentMessage {
            node_id: node_id.to_string(),
            timestamp_unix: Utc::now().timestamp(),
            payload: Some(AgentPayload::Heartbeat(Heartbeat {
                agent_version: AGENT_VERSION.to_string(),
                uptime_secs: 42,
                load_avg_1m: 0.1,
                binary_sha256: String::new(),
                arch: std::env::consts::ARCH.to_string(),
                cpu_usage_percent: 12.5,
                memory_used_bytes: 512 * 1024 * 1024,
                memory_total_bytes: 2048 * 1024 * 1024,
                disk_used_bytes: 10 * 1024 * 1024 * 1024,
                disk_total_bytes: 50 * 1024 * 1024 * 1024,
                available_package_managers: vec!["apt".to_string()],
            })),
        })
        .await
        .expect("send heartbeat");

    // Spawn live agent command handler using real cm-agent inventory & reconcile engines.
    let agent_task = tokio::spawn({
        let node_id = node_id.to_string();
        let backup_dir = backup_dir.clone();
        let tx = agent_out_tx.clone();
        async move {
            while let Ok(Some(cmd)) = agent_inbound.message().await {
                let command_id = cmd.command_id;
                match cmd.payload {
                    Some(ServerPayload::RequestInventory(req)) => {
                        let snap = inventory::collect_inventory_with_options(
                            &node_id,
                            req.include_packages,
                            req.include_ports,
                        )
                        .await;
                        let json = serde_json::to_string(&snap).expect("serialize inventory");
                        let _ = tx
                            .send(AgentMessage {
                                node_id: node_id.clone(),
                                timestamp_unix: Utc::now().timestamp(),
                                payload: Some(AgentPayload::InventoryReport(InventoryReport {
                                    request_id: command_id,
                                    snapshot_json: json,
                                    collected_at_unix: Utc::now().timestamp(),
                                })),
                            })
                            .await;
                    }
                    Some(ServerPayload::DiffManifest(diff_cmd)) => {
                        let manifest =
                            parse_manifest_yaml(&diff_cmd.manifest_yaml).expect("parse manifest");
                        let report = reconcile::diff_manifest_with_context(
                            &node_id,
                            &manifest,
                            &diff_cmd.template_files,
                            &diff_cmd.variables,
                        )
                        .expect("diff manifest");
                        let _ = tx
                            .send(AgentMessage {
                                node_id: node_id.clone(),
                                timestamp_unix: Utc::now().timestamp(),
                                payload: Some(AgentPayload::CommandResult(CommandResult {
                                    command_id,
                                    success: true,
                                    status: "diff_ready".to_string(),
                                    report_json: serde_json::to_string(&report).unwrap(),
                                    error_message: String::new(),
                                })),
                            })
                            .await;
                    }
                    Some(ServerPayload::ApplyManifest(apply_cmd)) => {
                        let manifest =
                            parse_manifest_yaml(&apply_cmd.manifest_yaml).expect("parse manifest");
                        let report = reconcile::apply_manifest_with_context(
                            &node_id,
                            &manifest,
                            &apply_cmd.template_files,
                            &apply_cmd.variables,
                            &backup_dir,
                        );
                        let success = matches!(
                            report.status,
                            ApplyStatus::Applied | ApplyStatus::NoChanges | ApplyStatus::DryRun
                        );
                        let _ = tx
                            .send(AgentMessage {
                                node_id: node_id.clone(),
                                timestamp_unix: Utc::now().timestamp(),
                                payload: Some(AgentPayload::CommandResult(CommandResult {
                                    command_id,
                                    success,
                                    status: report.status.to_string(),
                                    report_json: serde_json::to_string(&report).unwrap(),
                                    error_message: report.error.unwrap_or_default(),
                                })),
                            })
                            .await;
                    }
                    _ => {}
                }
            }
        }
    });

    // 5. Connect AdminServiceClient over mTLS 1.3 using the issued admin cert.
    let admin_mtls_cfg = build_client_mtls_config(
        ca.root_cert_pem(),
        &admin_cert.cert_pem,
        &admin_cert.key_pem,
    )
    .expect("admin mTLS 1.3 config");
    let admin_channel =
        connect_duplex_tls_channel(mtls_tx.clone(), admin_mtls_cfg, "localhost").await;
    let mut admin = AdminServiceClient::new(admin_channel);

    // 5a. list_nodes shows the enrolled node as online.
    let list_resp = admin
        .list_nodes(ListNodesRequest {
            filter_tags: vec!["role:web".to_string()],
        })
        .await
        .expect("list_nodes RPC")
        .into_inner();
    assert_eq!(list_resp.nodes.len(), 1);
    assert_eq!(list_resp.nodes[0].node_id, node_id);
    assert_eq!(list_resp.nodes[0].status, "online");

    // 5b. get_inventory(refresh: true) returns a real InventorySnapshot from the live agent.
    let inv_resp = admin
        .get_inventory(GetInventoryRequest {
            node_id: node_id.to_string(),
            refresh: true,
        })
        .await
        .expect("get_inventory(refresh=true) RPC")
        .into_inner();
    assert_eq!(inv_resp.node_id, node_id);
    let snapshot: InventorySnapshot =
        serde_json::from_str(&inv_resp.snapshot_json).expect("parse InventorySnapshot");
    assert_eq!(snapshot.node_id, node_id);
    assert!(!snapshot.os.hostname.is_empty());

    // 5c. diff_manifest + apply_manifest create a real templated file on disk.
    let managed_file_path = target_dir.join("service.conf");
    let managed_file_yaml_path = managed_file_path.to_string_lossy().replace('\\', "/");

    let manifest_v1 = format!(
        r#"
name: e2e-app-config
targets:
  tags:
    - role:web
variables:
  app_port: 8080
files:
  - path: "{managed_file_yaml_path}"
    template: "service.conf.j2"
    mode: "0644"
"#
    );
    let mut templates = HashMap::new();
    templates.insert(
        "service.conf.j2".to_string(),
        "server_name={{ app_name }}\nlisten={{ app_port }}\n".to_string(),
    );
    let mut variables = HashMap::new();
    variables.insert("app_name".to_string(), "configmanager-e2e".to_string());

    let diff_resp = admin
        .diff_manifest(AdminDiffManifestRequest {
            manifest_yaml: manifest_v1.clone(),
            template_files: templates.clone(),
            variables: variables.clone(),
            target_node_ids: vec![node_id.to_string()],
        })
        .await
        .expect("diff_manifest RPC")
        .into_inner();
    assert_eq!(diff_resp.results.len(), 1);
    assert!(diff_resp.results[0].success);
    let diff_report: DiffReport =
        serde_json::from_str(&diff_resp.results[0].diff_report_json).expect("parse DiffReport");
    assert!(diff_report.has_changes);
    assert_eq!(diff_report.changes[0].action, ChangeAction::Create);

    let apply_resp = admin
        .apply_manifest(AdminApplyManifestRequest {
            manifest_yaml: manifest_v1.clone(),
            template_files: templates.clone(),
            variables: variables.clone(),
            target_node_ids: vec![node_id.to_string()],
            dry_run: false,
        })
        .await
        .expect("apply_manifest RPC")
        .into_inner();
    assert_eq!(apply_resp.results.len(), 1);
    assert!(apply_resp.results[0].success);
    let apply_report: ApplyReport =
        serde_json::from_str(&apply_resp.results[0].apply_report_json).expect("parse ApplyReport");
    assert_eq!(apply_report.status, ApplyStatus::Applied);
    assert!(!apply_report.rollback_performed);

    let expected_v1 = "server_name=configmanager-e2e\nlisten=8080\n";
    assert_eq!(
        fs::read_to_string(&managed_file_path).expect("read applied file"),
        expected_v1
    );

    // Re-running diff_manifest reports no changes.
    let noop_resp = admin
        .diff_manifest(AdminDiffManifestRequest {
            manifest_yaml: manifest_v1,
            template_files: templates,
            variables,
            target_node_ids: vec![node_id.to_string()],
        })
        .await
        .expect("noop diff_manifest RPC")
        .into_inner();
    let noop_diff: DiffReport =
        serde_json::from_str(&noop_resp.results[0].diff_report_json).expect("parse noop diff");
    assert!(!noop_diff.has_changes);

    // 5d. apply_manifest with failing validate_cmd triggers automatic rollback and preserves v1.
    let manifest_bad_v2 = format!(
        r#"
name: e2e-app-config-bad-update
targets:
  nodes:
    - {node_id}
files:
  - path: "{managed_file_yaml_path}"
    content: "server_name=broken\nlisten=invalid\n"
    mode: "0644"
    validate_cmd: "exit 1"
"#
    );

    let bad_apply_resp = admin
        .apply_manifest(AdminApplyManifestRequest {
            manifest_yaml: manifest_bad_v2,
            template_files: HashMap::new(),
            variables: HashMap::new(),
            target_node_ids: vec![node_id.to_string()],
            dry_run: false,
        })
        .await
        .expect("apply_manifest (failing validate_cmd) RPC")
        .into_inner();
    assert_eq!(bad_apply_resp.results.len(), 1);
    assert!(!bad_apply_resp.results[0].success);
    let rollback_report: ApplyReport =
        serde_json::from_str(&bad_apply_resp.results[0].apply_report_json)
            .expect("parse rollback ApplyReport");
    assert_eq!(rollback_report.status, ApplyStatus::RolledBack);
    assert!(rollback_report.rollback_performed);
    assert!(rollback_report.rollback_error.is_none());
    assert_eq!(
        fs::read_to_string(&managed_file_path).expect("read file after rollback"),
        expected_v1,
        "automatic rollback must restore original file content"
    );

    // 5e. revoke_node revokes the node certificate and rejects subsequent mTLS connections.
    let revoke_resp = admin
        .revoke_node(RevokeNodeRequest {
            node_id: node_id.to_string(),
            reason: "e2e security test revocation".to_string(),
        })
        .await
        .expect("revoke_node RPC")
        .into_inner();
    assert!(revoke_resp.success);
    assert!(!revoke_resp.revoked_serial.is_empty());

    // Subsequent mTLS 1.3 connection using the revoked node cert is rejected with PermissionDenied.
    let revoked_mtls_cfg =
        build_client_mtls_config(ca.root_cert_pem(), &node_cert_pem, &node_key_pem)
            .expect("revoked agent mTLS 1.3 config");
    let revoked_channel =
        connect_duplex_tls_channel(mtls_tx.clone(), revoked_mtls_cfg, "localhost").await;
    let mut revoked_client = AgentServiceClient::new(revoked_channel);
    let (_tx, rx) = mpsc::channel::<AgentMessage>(1);
    let err = revoked_client
        .connect(ReceiverStream::new(rx))
        .await
        .expect_err("revoked cert must be rejected");
    assert_eq!(err.code(), Code::PermissionDenied);

    // Audit logs recorded enroll, diff, apply, rollback, and revoke.
    let audit_resp = admin
        .list_audit_logs(ListAuditLogsRequest {
            node_id: node_id.to_string(),
            limit: 20,
        })
        .await
        .expect("list_audit_logs RPC")
        .into_inner();
    assert!(audit_resp.entries.len() >= 4);

    // 6. Clean shutdown.
    drop(agent_out_tx);
    agent_task.abort();
    let _ = agent_task.await;
    let _ = shutdown_tx.send(true);
    drop(enroll_tx);
    drop(mtls_tx);
    let _ = tokio::join!(enroll_srv_handle, mtls_srv_handle);
}

/// End-to-end integration test covering encrypted secrets (global + node-scoped override),
/// per-node variables, secret redaction in diffs, real file writes with decrypted secrets,
/// managed manifest drift detection + automatic reconciliation after manual file modification,
/// and the embedded HTTP Web UI + JSON REST API (`/`, `/api/nodes`, `/api/drift`,
/// `/api/secrets`, `/api/audit`).
#[tokio::test]
async fn end_to_end_secrets_redaction_drift_auto_reconcile_and_http_api() {
    let workspace_dir = tempdir().expect("create temp workspace dir");
    let target_dir = workspace_dir.path().join("managed-files");
    let backup_dir = workspace_dir.path().join("agent-backups");
    fs::create_dir_all(&target_dir).expect("create target dir");
    fs::create_dir_all(&backup_dir).expect("create backup dir");

    // 1. Initialize CA, server cert, admin cert, SQLite DB, and shared ControlPlaneState.
    let ca = Arc::new(
        CertificateAuthority::load_or_generate(
            &workspace_dir.path().join("ca"),
            "ConfigManager E2E Phase5",
        )
        .expect("init CA"),
    );
    let server_cert = ca
        .issue_server_cert(&["localhost".to_string(), "127.0.0.1".to_string()])
        .expect("issue server cert");
    let admin_cert = ca.issue_admin_cert("admin").expect("issue admin cert");
    let db = Database::connect(&workspace_dir.path().join("cm.db"))
        .await
        .expect("open SQLite DB");
    let registry = Arc::new(AgentRegistry::new());
    let state = ControlPlaneState::new(
        db.clone(),
        ca.clone(),
        registry.clone(),
        workspace_dir.path().join("agent-bins"),
        "127.0.0.1:8444".to_string(),
        "127.0.0.1:8443".to_string(),
    );

    // 2. Start Enrollment (TLS 1.3) and Agent+Admin (mTLS 1.3) Tonic servers over duplex streams.
    let enroll_tls = build_server_tls_config(&server_cert.cert_pem, &server_cert.key_pem)
        .expect("enroll TLS 1.3 server config");
    let mtls_tls = build_server_mtls_config(
        &server_cert.cert_pem,
        &server_cert.key_pem,
        ca.root_cert_pem(),
    )
    .expect("mTLS 1.3 server config");

    let (enroll_tx, enroll_incoming) =
        spawn_duplex_tls_incoming(TlsAcceptor::from(Arc::new(enroll_tls)), false);
    let (mtls_tx, mtls_incoming) =
        spawn_duplex_tls_incoming(TlsAcceptor::from(Arc::new(mtls_tls)), true);

    let (shutdown_tx, mut enroll_sd) = watch::channel(false);
    let mut mtls_sd = shutdown_tx.subscribe();

    let enroll_srv_handle = tokio::spawn({
        let state = state.clone();
        async move {
            Server::builder()
                .add_service(EnrollmentServiceServer::new(EnrollmentServiceImpl::new(
                    state,
                )))
                .serve_with_incoming_shutdown(enroll_incoming, async move {
                    let _ = enroll_sd.wait_for(|v| *v).await;
                })
                .await
        }
    });

    let mtls_srv_handle = tokio::spawn({
        let state = state.clone();
        async move {
            Server::builder()
                .add_service(AgentServiceServer::new(AgentServiceImpl::new(
                    state.clone(),
                )))
                .add_service(AdminServiceServer::new(AdminServiceImpl::new(state)))
                .serve_with_incoming_shutdown(mtls_incoming, async move {
                    let _ = mtls_sd.wait_for(|v| *v).await;
                })
                .await
        }
    });

    // 3. Enroll a node via TLS 1.3 CSR enrollment.
    let node_id = "e2e-drift-node-01";
    let bootstrap_token = "e2e-drift-bootstrap-secret";
    db.create_bootstrap_token(
        bootstrap_token,
        node_id,
        &["role:app".to_string(), "env:e2e".to_string()],
        Utc::now().timestamp() + 600,
    )
    .await
    .expect("create bootstrap token");

    let (node_key_pem, csr_pem) =
        generate_node_csr(node_id, "e2e-drift-node-01.local").expect("generate node CSR");

    let enroll_cli_tls =
        build_client_tls_config(ca.root_cert_pem()).expect("enroll client TLS 1.3 config");
    let enroll_channel =
        connect_duplex_tls_channel(enroll_tx.clone(), enroll_cli_tls, "localhost").await;
    let mut enroll_client = EnrollmentServiceClient::new(enroll_channel);

    let enroll_resp = enroll_client
        .enroll(EnrollRequest {
            node_id: node_id.to_string(),
            bootstrap_token: bootstrap_token.to_string(),
            csr_pem,
            hostname: "e2e-drift-node-01.local".to_string(),
            arch: std::env::consts::ARCH.to_string(),
        })
        .await
        .expect("TLS 1.3 Enroll RPC succeeds")
        .into_inner();
    let node_cert_pem = enroll_resp.cert_pem;

    // 4. Connect live agent bidirectional stream over mTLS 1.3 using the enrolled node cert.
    let agent_mtls_cfg =
        build_client_mtls_config(ca.root_cert_pem(), &node_cert_pem, &node_key_pem)
            .expect("agent mTLS 1.3 config");
    let agent_channel =
        connect_duplex_tls_channel(mtls_tx.clone(), agent_mtls_cfg, "localhost").await;
    let mut agent_client = AgentServiceClient::new(agent_channel);

    let (agent_out_tx, agent_out_rx) = mpsc::channel::<AgentMessage>(32);
    let mut agent_inbound = agent_client
        .connect(ReceiverStream::new(agent_out_rx))
        .await
        .expect("AgentService::Connect over mTLS 1.3")
        .into_inner();

    agent_out_tx
        .send(AgentMessage {
            node_id: node_id.to_string(),
            timestamp_unix: Utc::now().timestamp(),
            payload: Some(AgentPayload::Heartbeat(Heartbeat {
                agent_version: AGENT_VERSION.to_string(),
                uptime_secs: 100,
                load_avg_1m: 0.05,
                binary_sha256: String::new(),
                arch: std::env::consts::ARCH.to_string(),
                cpu_usage_percent: 5.0,
                memory_used_bytes: 256 * 1024 * 1024,
                memory_total_bytes: 1024 * 1024 * 1024,
                disk_used_bytes: 8 * 1024 * 1024 * 1024,
                disk_total_bytes: 40 * 1024 * 1024 * 1024,
                available_package_managers: vec!["apt".to_string()],
            })),
        })
        .await
        .expect("send heartbeat");

    // Spawn live agent reconcile handler using real cm-agent reconcile engine.
    let agent_task = tokio::spawn({
        let node_id = node_id.to_string();
        let backup_dir = backup_dir.clone();
        let tx = agent_out_tx.clone();
        async move {
            while let Ok(Some(cmd)) = agent_inbound.message().await {
                let command_id = cmd.command_id;
                match cmd.payload {
                    Some(ServerPayload::DiffManifest(diff_cmd)) => {
                        let manifest =
                            parse_manifest_yaml(&diff_cmd.manifest_yaml).expect("parse manifest");
                        let report = reconcile::diff_manifest_with_context(
                            &node_id,
                            &manifest,
                            &diff_cmd.template_files,
                            &diff_cmd.variables,
                        )
                        .expect("diff manifest");
                        let _ = tx
                            .send(AgentMessage {
                                node_id: node_id.clone(),
                                timestamp_unix: Utc::now().timestamp(),
                                payload: Some(AgentPayload::CommandResult(CommandResult {
                                    command_id,
                                    success: true,
                                    status: "diff_ready".to_string(),
                                    report_json: serde_json::to_string(&report).unwrap(),
                                    error_message: String::new(),
                                })),
                            })
                            .await;
                    }
                    Some(ServerPayload::ApplyManifest(apply_cmd)) => {
                        let manifest =
                            parse_manifest_yaml(&apply_cmd.manifest_yaml).expect("parse manifest");
                        let report = reconcile::apply_manifest_with_context(
                            &node_id,
                            &manifest,
                            &apply_cmd.template_files,
                            &apply_cmd.variables,
                            &backup_dir,
                        );
                        let success = matches!(
                            report.status,
                            ApplyStatus::Applied | ApplyStatus::NoChanges | ApplyStatus::DryRun
                        );
                        let _ = tx
                            .send(AgentMessage {
                                node_id: node_id.clone(),
                                timestamp_unix: Utc::now().timestamp(),
                                payload: Some(AgentPayload::CommandResult(CommandResult {
                                    command_id,
                                    success,
                                    status: report.status.to_string(),
                                    report_json: serde_json::to_string(&report).unwrap(),
                                    error_message: report.error.unwrap_or_default(),
                                })),
                            })
                            .await;
                    }
                    _ => {}
                }
            }
        }
    });

    // 5. Connect AdminServiceClient over mTLS 1.3.
    let admin_mtls_cfg = build_client_mtls_config(
        ca.root_cert_pem(),
        &admin_cert.cert_pem,
        &admin_cert.key_pem,
    )
    .expect("admin mTLS 1.3 config");
    let admin_channel =
        connect_duplex_tls_channel(mtls_tx.clone(), admin_mtls_cfg, "localhost").await;
    let mut admin = AdminServiceClient::new(admin_channel);

    // Wait briefly to ensure agent stream registration is visible.
    let mut online = false;
    for _ in 0..20 {
        let resp = admin
            .list_nodes(ListNodesRequest {
                filter_tags: vec!["role:app".to_string()],
            })
            .await
            .expect("list_nodes")
            .into_inner();
        if resp
            .nodes
            .iter()
            .any(|n| n.node_id == node_id && n.status == "online")
        {
            online = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(online, "enrolled agent should be online");

    // 5a. Set global secret, node-scoped override secret, and per-node variable.
    let global_secret_val = "global-api-token-fallback-000";
    let node_secret_val = "node01-super-secret-api-token-98765";
    let app_env_val = "production-e2e";

    let set_global = admin
        .set_secret(SetSecretRequest {
            name: "api_token".to_string(),
            value: global_secret_val.to_string(),
            node_id: String::new(),
        })
        .await
        .expect("set global secret")
        .into_inner();
    assert!(set_global.success);

    let set_node_override = admin
        .set_secret(SetSecretRequest {
            name: "api_token".to_string(),
            value: node_secret_val.to_string(),
            node_id: node_id.to_string(),
        })
        .await
        .expect("set node-scoped secret")
        .into_inner();
    assert!(set_node_override.success);

    let set_var = admin
        .set_node_variable(SetNodeVariableRequest {
            node_id: node_id.to_string(),
            key: "app_env".to_string(),
            value: app_env_val.to_string(),
        })
        .await
        .expect("set_node_variable")
        .into_inner();
    assert!(set_var.success);

    // 5b. list_secrets returns metadata only (no plaintext).
    let list_secrets_resp = admin
        .list_secrets(ListSecretsRequest {
            node_id: String::new(),
        })
        .await
        .expect("list_secrets")
        .into_inner();
    assert_eq!(list_secrets_resp.secrets.len(), 2);
    assert!(list_secrets_resp
        .secrets
        .iter()
        .any(|s| s.name == "api_token" && s.node_id.is_empty()));
    assert!(list_secrets_resp
        .secrets
        .iter()
        .any(|s| s.name == "api_token" && s.node_id == node_id));
    let list_secrets_debug = format!("{:?}", list_secrets_resp.secrets);
    assert!(!list_secrets_debug.contains(global_secret_val));
    assert!(!list_secrets_debug.contains(node_secret_val));

    // 5c. diff_manifest on a manifest using {{ app_env }} and {{ secrets.api_token }}
    //     redacts plaintext secrets in diff_report_json.
    let managed_file_path = target_dir.join("app.env");
    let managed_file_yaml_path = managed_file_path.to_string_lossy().replace('\\', "/");

    let manifest_yaml = format!(
        r#"
name: e2e-secrets-and-drift
targets:
  tags:
    - role:app
files:
  - path: "{managed_file_yaml_path}"
    template: "app.env.j2"
    mode: "0600"
"#
    );
    let mut templates = HashMap::new();
    templates.insert(
        "app.env.j2".to_string(),
        "APP_ENV={{ app_env }}\nAPI_TOKEN={{ secrets.api_token }}\n".to_string(),
    );

    let diff_resp = admin
        .diff_manifest(AdminDiffManifestRequest {
            manifest_yaml: manifest_yaml.clone(),
            template_files: templates.clone(),
            variables: HashMap::new(),
            target_node_ids: vec![node_id.to_string()],
        })
        .await
        .expect("diff_manifest RPC")
        .into_inner();
    assert_eq!(diff_resp.results.len(), 1);
    assert!(diff_resp.results[0].success);
    let diff_json = &diff_resp.results[0].diff_report_json;
    assert!(
        !diff_json.contains(node_secret_val),
        "node-scoped plaintext secret must not appear in diff_json"
    );
    assert!(
        !diff_json.contains(global_secret_val),
        "global plaintext secret must not appear in diff_json"
    );
    assert!(
        diff_json.contains(REDACTED_PLACEHOLDER),
        "diff_json must contain REDACTED placeholder"
    );
    assert!(
        diff_json.contains(app_env_val),
        "non-secret node variable should appear in diff_json"
    );
    let parsed_diff: DiffReport = serde_json::from_str(diff_json).expect("parse DiffReport");
    assert!(parsed_diff.has_changes);
    assert_eq!(parsed_diff.changes[0].action, ChangeAction::Create);

    // 5d. apply_manifest writes the real file to disk with node var + decrypted node-scoped secret.
    let apply_resp = admin
        .apply_manifest(AdminApplyManifestRequest {
            manifest_yaml: manifest_yaml.clone(),
            template_files: templates.clone(),
            variables: HashMap::new(),
            target_node_ids: vec![node_id.to_string()],
            dry_run: false,
        })
        .await
        .expect("apply_manifest RPC")
        .into_inner();
    assert_eq!(apply_resp.results.len(), 1);
    assert!(apply_resp.results[0].success);
    let apply_report: ApplyReport =
        serde_json::from_str(&apply_resp.results[0].apply_report_json).expect("parse ApplyReport");
    assert_eq!(apply_report.status, ApplyStatus::Applied);

    let expected_content = format!("APP_ENV={app_env_val}\nAPI_TOKEN={node_secret_val}\n");
    assert_eq!(
        fs::read_to_string(&managed_file_path).expect("read applied file"),
        expected_content
    );

    // 5e. Register managed manifest with drift_policy = "auto_reconcile", manually modify
    //     the file on disk to simulate unauthorized drift, trigger drift check, and verify
    //     status == "reconciled", auto_reconciled == true, and file restored on disk!
    let put_resp = admin
        .put_managed_manifest(PutManagedManifestRequest {
            manifest_yaml: manifest_yaml.clone(),
            template_files: templates.clone(),
            drift_policy: "auto_reconcile".to_string(),
            check_interval_secs: 60,
            enabled: true,
        })
        .await
        .expect("put_managed_manifest RPC")
        .into_inner();
    assert!(put_resp.success);
    assert_eq!(put_resp.name, "e2e-secrets-and-drift");

    // Simulate unauthorized manual drift on disk.
    fs::write(
        &managed_file_path,
        "APP_ENV=tampered-manually\nAPI_TOKEN=compromised\n",
    )
    .expect("tamper managed file on disk");

    let drift_resp = admin
        .trigger_drift_check(TriggerDriftCheckRequest {
            node_id: node_id.to_string(),
        })
        .await
        .expect("trigger_drift_check RPC")
        .into_inner();
    assert_eq!(drift_resp.events.len(), 1);
    let ev = &drift_resp.events[0];
    assert_eq!(ev.node_id, node_id);
    assert_eq!(ev.manifest_name, "e2e-secrets-and-drift");
    assert_eq!(ev.status, "reconciled");
    assert!(ev.auto_reconciled);
    assert_eq!(ev.changes_count, 1);
    assert!(
        !ev.details_json.contains(node_secret_val),
        "drift event details must redact secret"
    );
    assert!(ev.details_json.contains(REDACTED_PLACEHOLDER));

    // Verify file on disk was automatically restored to exact desired content (including decrypted secret).
    assert_eq!(
        fs::read_to_string(&managed_file_path).expect("read restored file"),
        expected_content,
        "auto_reconcile must restore managed file with decrypted secret"
    );

    // 5f. Verify HTTP Web UI + JSON REST API via cm_server::http_router(state).
    let app = http_router(state.clone());
    let auth_header = format!("Bearer {}", state.http_auth_token);

    // GET / -> 200 HTML Web UI
    let resp = app
        .clone()
        .oneshot(HttpRequest::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .expect("GET /");
    assert_eq!(resp.status(), StatusCode::OK);
    let html_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let html = String::from_utf8(html_bytes.to_vec()).unwrap();
    assert!(html.contains("ConfigManager Control Plane"));

    // Unauthenticated GET /api/nodes -> 401 Unauthorized
    let resp = app
        .clone()
        .oneshot(
            HttpRequest::builder()
                .uri("/api/nodes")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("unauthenticated GET /api/nodes");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // GET /api/nodes -> contains enrolled node
    let resp = app
        .clone()
        .oneshot(
            HttpRequest::builder()
                .uri("/api/nodes")
                .header("authorization", &auth_header)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("GET /api/nodes");
    assert_eq!(resp.status(), StatusCode::OK);
    let nodes_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let nodes_json: serde_json::Value = serde_json::from_slice(&nodes_bytes).unwrap();
    let nodes_arr = nodes_json["nodes"].as_array().expect("nodes array");
    assert!(nodes_arr
        .iter()
        .any(|n| n["node_id"] == node_id && n["status"] == "online"));

    // GET /api/drift -> contains the reconciled drift event and no plaintext secret
    let resp = app
        .clone()
        .oneshot(
            HttpRequest::builder()
                .uri("/api/drift")
                .header("authorization", &auth_header)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("GET /api/drift");
    assert_eq!(resp.status(), StatusCode::OK);
    let drift_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let drift_body_str = String::from_utf8(drift_bytes.to_vec()).unwrap();
    assert!(!drift_body_str.contains(node_secret_val));
    assert!(!drift_body_str.contains(global_secret_val));
    let drift_json: serde_json::Value = serde_json::from_str(&drift_body_str).unwrap();
    let events_arr = drift_json["events"].as_array().expect("events array");
    assert!(events_arr.iter().any(|e| {
        e["node_id"] == node_id
            && e["manifest_name"] == "e2e-secrets-and-drift"
            && e["status"] == "reconciled"
            && e["auto_reconciled"] == true
    }));

    // GET /api/secrets -> contains metadata, does NOT contain plaintext secret
    let resp = app
        .clone()
        .oneshot(
            HttpRequest::builder()
                .uri("/api/secrets")
                .header("authorization", &auth_header)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("GET /api/secrets");
    assert_eq!(resp.status(), StatusCode::OK);
    let secrets_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let secrets_body_str = String::from_utf8(secrets_bytes.to_vec()).unwrap();
    assert!(secrets_body_str.contains("api_token"));
    assert!(!secrets_body_str.contains(node_secret_val));
    assert!(!secrets_body_str.contains(global_secret_val));

    // GET /api/audit -> returns audit entries, does NOT contain plaintext secret
    let resp = app
        .clone()
        .oneshot(
            HttpRequest::builder()
                .uri("/api/audit")
                .header("authorization", &auth_header)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("GET /api/audit");
    assert_eq!(resp.status(), StatusCode::OK);
    let audit_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let audit_body_str = String::from_utf8(audit_bytes.to_vec()).unwrap();
    assert!(!audit_body_str.contains(node_secret_val));
    assert!(!audit_body_str.contains(global_secret_val));
    let audit_json: serde_json::Value = serde_json::from_str(&audit_body_str).unwrap();
    let entries_arr = audit_json["entries"].as_array().expect("entries array");
    assert!(
        entries_arr.len() >= 5,
        "audit log should record enroll, set_secret, set_node_variable, diff, apply, put_managed_manifest, trigger_drift_check"
    );

    // 6. Clean shutdown.
    drop(agent_out_tx);
    agent_task.abort();
    let _ = agent_task.await;
    let _ = shutdown_tx.send(true);
    drop(enroll_tx);
    drop(mtls_tx);
    let _ = tokio::join!(enroll_srv_handle, mtls_srv_handle);
}

/// Live localhost TCP (`127.0.0.1:0`) end-to-end test using `cm_server::start_server`,
/// `cm_agent::client::ensure_enrolled`, and `cm_agent::client::run_agent`.
///
/// Ignored by default because Windows hosts with local TLS-intercepting antivirus/proxies
/// substitute their own CA on loopback TCP TLS handshakes (causing `UnknownIssuer` against
/// the pinned ephemeral Root CA). Run explicitly on Linux or clean hosts with:
/// `cargo test -p cm-server --test e2e -- --ignored`
#[tokio::test]
#[ignore = "requires loopback TCP without host TLS-intercepting antivirus/proxy"]
async fn end_to_end_live_localhost_tcp_mtls() {
    let workspace_dir = tempdir().expect("create temp workspace dir");
    let server_data_dir = workspace_dir.path().join("server-data");
    let agent_dir = workspace_dir.path().join("agent-data");
    let target_dir = workspace_dir.path().join("managed-files");
    fs::create_dir_all(&agent_dir).expect("create agent dir");
    fs::create_dir_all(&target_dir).expect("create target dir");

    let running = start_server(ServerOptions {
        data_dir: server_data_dir.clone(),
        agent_bins_dir: workspace_dir.path().join("agent-bins"),
        mtls_addr: "127.0.0.1:0".parse().expect("valid mtls bind addr"),
        enroll_addr: "127.0.0.1:0".parse().expect("valid enroll bind addr"),
        http_addr: Some("127.0.0.1:0".parse().expect("valid http bind addr")),
        advertise_host: None,
        server_sans: vec!["localhost".to_string(), "127.0.0.1".to_string()],
        org_name: "ConfigManager E2E TCP".to_string(),
        in_memory_db: false,
        auto_upgrade_agents: true,
        http_auth_token: None,
    })
    .await
    .expect("start cm-server");

    let enroll_addr = running.enroll_addr.to_string();
    let mtls_addr = running.mtls_addr.to_string();

    let node_id = "e2e-tcp-node-01";
    let bootstrap_token = "e2e-tcp-one-time-bootstrap-secret";
    running
        .state
        .db
        .create_bootstrap_token(
            bootstrap_token,
            node_id,
            &["role:web".to_string()],
            Utc::now().timestamp() + 600,
        )
        .await
        .expect("create bootstrap token");

    let agent_ca_path = server_data_dir.join("admin/ca.pem");
    let agent_cert_path = agent_dir.join("node.crt");
    let agent_key_path = agent_dir.join("node.key");
    let agent_config_path = agent_dir.join("config.yaml");

    let mut agent_cfg = AgentConfig {
        node_id: node_id.to_string(),
        enroll_addr,
        mtls_addr: mtls_addr.clone(),
        server_name: "localhost".to_string(),
        ca_cert_path: agent_ca_path,
        cert_path: agent_cert_path.clone(),
        key_path: agent_key_path.clone(),
        bootstrap_token: Some(bootstrap_token.to_string()),
        backup_dir: agent_dir.join("backups"),
        heartbeat_interval_secs: 60,
        inventory_interval_secs: 300,
    };
    fs::write(
        &agent_config_path,
        serde_yaml::to_string(&agent_cfg).expect("serialize agent config"),
    )
    .expect("write agent config");

    ensure_enrolled(&mut agent_cfg, Some(&agent_config_path))
        .await
        .expect("agent TLS 1.3 enrollment succeeds");

    let agent_handle = tokio::spawn({
        let cfg = agent_cfg.clone();
        async move {
            let _ = run_agent(cfg, None).await;
        }
    });

    let ca_pem = fs::read_to_string(server_data_dir.join("admin/ca.pem")).expect("read ca.pem");
    let admin_cert_pem =
        fs::read_to_string(server_data_dir.join("admin/admin.crt")).expect("read admin.crt");
    let admin_key_pem =
        fs::read_to_string(server_data_dir.join("admin/admin.key")).expect("read admin.key");

    let admin_channel = connect_mtls_channel(
        &mtls_addr,
        "localhost",
        &ca_pem,
        &admin_cert_pem,
        &admin_key_pem,
    )
    .await
    .expect("connect AdminServiceClient over mTLS 1.3");
    let mut admin = AdminServiceClient::new(admin_channel);

    let mut is_online = false;
    for _ in 0..40 {
        let resp = admin
            .list_nodes(ListNodesRequest {
                filter_tags: vec!["role:web".to_string()],
            })
            .await
            .expect("list_nodes")
            .into_inner();
        if resp
            .nodes
            .iter()
            .any(|n| n.node_id == node_id && n.status == "online")
        {
            is_online = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(is_online, "agent should appear online");

    let inv_resp = admin
        .get_inventory(GetInventoryRequest {
            node_id: node_id.to_string(),
            refresh: true,
        })
        .await
        .expect("get_inventory")
        .into_inner();
    let snap: InventorySnapshot =
        serde_json::from_str(&inv_resp.snapshot_json).expect("parse InventorySnapshot");
    assert_eq!(snap.node_id, node_id);

    let managed_file_path = target_dir.join("service.conf");
    let managed_file_yaml_path = managed_file_path.to_string_lossy().replace('\\', "/");
    let manifest_v1 = format!(
        r#"
name: e2e-tcp-config
targets:
  nodes:
    - {node_id}
files:
  - path: "{managed_file_yaml_path}"
    template: "service.conf.j2"
"#
    );
    let mut templates = HashMap::new();
    templates.insert("service.conf.j2".to_string(), "env={{ env }}\n".to_string());
    let mut vars = HashMap::new();
    vars.insert("env".to_string(), "tcp-e2e".to_string());

    let diff_resp = admin
        .diff_manifest(AdminDiffManifestRequest {
            manifest_yaml: manifest_v1.clone(),
            template_files: templates.clone(),
            variables: vars.clone(),
            target_node_ids: vec![node_id.to_string()],
        })
        .await
        .expect("diff_manifest")
        .into_inner();
    assert!(diff_resp.results[0].success);

    let apply_resp = admin
        .apply_manifest(AdminApplyManifestRequest {
            manifest_yaml: manifest_v1,
            template_files: templates,
            variables: vars,
            target_node_ids: vec![node_id.to_string()],
            dry_run: false,
        })
        .await
        .expect("apply_manifest")
        .into_inner();
    assert!(apply_resp.results[0].success);
    assert_eq!(
        fs::read_to_string(&managed_file_path).expect("read managed file"),
        "env=tcp-e2e\n"
    );

    let manifest_bad = format!(
        r#"
name: e2e-tcp-rollback
targets:
  nodes:
    - {node_id}
files:
  - path: "{managed_file_yaml_path}"
    content: "broken"
    validate_cmd: "exit 1"
"#
    );
    let bad_resp = admin
        .apply_manifest(AdminApplyManifestRequest {
            manifest_yaml: manifest_bad,
            template_files: HashMap::new(),
            variables: HashMap::new(),
            target_node_ids: vec![node_id.to_string()],
            dry_run: false,
        })
        .await
        .expect("bad apply_manifest")
        .into_inner();
    assert!(!bad_resp.results[0].success);
    let rollback: ApplyReport =
        serde_json::from_str(&bad_resp.results[0].apply_report_json).expect("parse rollback");
    assert_eq!(rollback.status, ApplyStatus::RolledBack);
    assert!(rollback.rollback_performed);
    assert_eq!(
        fs::read_to_string(&managed_file_path).expect("read after rollback"),
        "env=tcp-e2e\n"
    );

    let revoke_resp = admin
        .revoke_node(RevokeNodeRequest {
            node_id: node_id.to_string(),
            reason: "tcp e2e revocation".to_string(),
        })
        .await
        .expect("revoke_node")
        .into_inner();
    assert!(revoke_resp.success);

    agent_handle.abort();
    let _ = agent_handle.await;

    let revoked_cert = fs::read_to_string(&agent_cert_path).expect("read revoked cert");
    let revoked_key = fs::read_to_string(&agent_key_path).expect("read revoked key");
    let revoked_ch = connect_mtls_channel(
        &mtls_addr,
        "localhost",
        &ca_pem,
        &revoked_cert,
        &revoked_key,
    )
    .await
    .expect("revoked mTLS channel");
    let mut revoked_cli = AgentServiceClient::new(revoked_ch);
    let (_tx, rx) = mpsc::channel::<AgentMessage>(1);
    let err = revoked_cli
        .connect(ReceiverStream::new(rx))
        .await
        .expect_err("revoked cert rejected");
    assert_eq!(err.code(), Code::PermissionDenied);

    running.shutdown();
    running.wait().await.expect("shutdown server");
}
