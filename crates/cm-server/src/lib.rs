//! ConfigManager Control Plane (`cm-server`) library.
//!
//! Exposes SQLite persistence, active agent stream registry, strict TLS 1.3 / mTLS 1.3
//! gRPC services, and SSH/SFTP node bootstrapping.

pub mod bootstrap;
pub mod db;
pub mod drift;
pub mod grpc;
pub mod http;
pub mod registry;
pub mod server;
pub mod state;
pub mod tls_listener;
pub mod upgrade;

pub use db::{
    AuditLogRecord, Database, DriftEventRow, ManagedManifestRow, NodeRecord, NodeVariableRow,
    SecretMetadataRow,
};
pub use http::http_router;
pub use registry::{AgentRegistry, AgentRuntimeInfo, RegistryError};
pub use server::{start_server, RunningServer, ServerOptions};
pub use state::ControlPlaneState;
pub use tls_listener::TlsConnectInfo;
pub use upgrade::{
    upgrade_agent_binary, upgrade_node_if_needed, AgentBinaryCache, ResolvedAgentBinary,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bootstrap::{
        agent_binary_filename, normalize_arch, render_agent_config_yaml, render_systemd_unit,
        AgentConfigFile,
    };
    use crate::grpc::admin::AdminServiceImpl;
    use crate::grpc::enrollment::EnrollmentServiceImpl;
    use chrono::Utc;
    use cm_pki::{generate_node_csr, CertificateAuthority};
    use cm_proto::admin_service_server::AdminService;
    use cm_proto::enrollment_service_server::EnrollmentService;
    use cm_proto::server_command::Payload as ServerPayload;
    use cm_proto::{
        CommandResult, EnrollRequest, GetNodeRequest, InventoryReport, ListAuditLogsRequest,
        ListNodesRequest, Ping, RevokeNodeRequest, ServerCommand,
    };
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;
    use tempfile::tempdir;
    use tokio::sync::mpsc;
    use tonic::{Code, Request};

    fn make_mtls_request_with_role<T>(
        payload: T,
        cn: &str,
        serial: &str,
        role: Option<&str>,
    ) -> Request<T> {
        let mut req = Request::new(payload);
        req.extensions_mut().insert(TlsConnectInfo {
            remote_addr: Some("127.0.0.1:50000".parse().unwrap()),
            peer_cn: Some(cn.to_string()),
            peer_serial: Some(serial.to_string()),
            peer_role: role.map(ToString::to_string),
        });
        req
    }

    fn make_mtls_request<T>(payload: T, cn: &str, serial: &str) -> Request<T> {
        make_mtls_request_with_role(payload, cn, serial, Some(cm_pki::ROLE_ADMIN))
    }

    #[tokio::test]
    async fn sqlite_crud_tokens_revocation_inventory_and_audit() {
        let db = Database::connect_in_memory().await.expect("in-memory db");
        let now = Utc::now().timestamp();

        // 1. Bootstrap tokens: valid consume, replay rejected, wrong node rejected, expired rejected
        db.create_bootstrap_token(
            "secret-token-1",
            "node-01",
            &["role:web".into(), "env:prod".into()],
            now + 600,
        )
        .await
        .expect("create token");

        // Wrong node_id cannot consume
        let wrong = db
            .consume_bootstrap_token("secret-token-1", "node-99", now)
            .await
            .expect("consume wrong");
        assert!(wrong.is_none());

        // Correct node_id consumes once
        let tags = db
            .consume_bootstrap_token("secret-token-1", "node-01", now)
            .await
            .expect("consume valid")
            .expect("token should be valid");
        assert_eq!(tags, vec!["role:web".to_string(), "env:prod".to_string()]);

        // Replay must fail
        let replay = db
            .consume_bootstrap_token("secret-token-1", "node-01", now)
            .await
            .expect("consume replay");
        assert!(replay.is_none());

        // Expired token must fail
        db.create_bootstrap_token("expired-token", "node-02", &[], now - 10)
            .await
            .expect("create expired token");
        let exp = db
            .consume_bootstrap_token("expired-token", "node-02", now)
            .await
            .expect("consume expired");
        assert!(exp.is_none());

        // 2. Nodes CRUD & tag filtering
        let node1 = NodeRecord {
            node_id: "node-01".into(),
            hostname: "web-01.internal".into(),
            arch: "x86_64".into(),
            tags: vec!["role:web".into(), "env:prod".into()],
            status: "enrolled".into(),
            last_seen_unix: now,
            cert_serial: "aabbcc01".into(),
            cert_expires_unix: now + 86400,
            enrolled_at_unix: now,
            agent_version: "0.1.0".into(),
            address: "10.0.0.10:44444".into(),
        };
        let node2 = NodeRecord {
            node_id: "node-02".into(),
            hostname: "db-01.internal".into(),
            arch: "aarch64".into(),
            tags: vec!["role:db".into(), "env:prod".into()],
            status: "online".into(),
            last_seen_unix: now,
            cert_serial: "aabbcc02".into(),
            cert_expires_unix: now + 86400,
            enrolled_at_unix: now,
            agent_version: "0.1.0".into(),
            address: "10.0.0.11:44444".into(),
        };

        db.upsert_node(&node1).await.expect("upsert node1");
        db.upsert_node(&node2).await.expect("upsert node2");

        let fetched = db
            .get_node("node-01")
            .await
            .expect("get node1")
            .expect("exists");
        assert_eq!(fetched, node1);

        let all = db.list_nodes(&[]).await.expect("list all");
        assert_eq!(all.len(), 2);

        let web_only = db.list_nodes(&["role:web".into()]).await.expect("list web");
        assert_eq!(web_only.len(), 1);
        assert_eq!(web_only[0].node_id, "node-01");

        // 3. Certificate revocation
        assert!(!db.is_revoked("aabbcc01").await.expect("not revoked"));
        db.revoke_cert("aabbcc01", "node-01", "compromised", now)
            .await
            .expect("revoke");
        assert!(db.is_revoked("aabbcc01").await.expect("is revoked"));

        // 4. Inventory
        assert!(db
            .get_inventory("node-01")
            .await
            .expect("get inv")
            .is_none());
        db.save_inventory("node-01", r#"{"os":{"hostname":"web-01"}}"#, now)
            .await
            .expect("save inv");
        let (snap, ts) = db
            .get_inventory("node-01")
            .await
            .expect("get inv2")
            .expect("present");
        assert!(snap.contains("web-01"));
        assert_eq!(ts, now);

        // 5. Audit logs
        db.record_audit("admin", "bootstrap_node", "node-01", r#"{"ok":true}"#, true)
            .await
            .expect("audit 1");
        db.record_audit(
            "admin",
            "revoke_node",
            "node-02",
            r#"{"reason":"test"}"#,
            true,
        )
        .await
        .expect("audit 2");

        let logs_all = db.list_audit_logs(None, 10).await.expect("logs all");
        assert_eq!(logs_all.len(), 2);
        let logs_n1 = db
            .list_audit_logs(Some("node-01"), 10)
            .await
            .expect("logs n1");
        assert_eq!(logs_n1.len(), 1);
        assert_eq!(logs_n1[0].action, "bootstrap_node");
    }

    #[test]
    fn bootstrap_config_and_systemd_generation() {
        assert_eq!(normalize_arch("x86_64\n").unwrap(), "x86_64");
        assert_eq!(normalize_arch("amd64").unwrap(), "x86_64");
        assert_eq!(normalize_arch("aarch64").unwrap(), "aarch64");
        assert_eq!(normalize_arch("arm64").unwrap(), "aarch64");
        assert!(normalize_arch("riscv64").is_err());

        assert_eq!(agent_binary_filename("x86_64"), "cm-agent-linux-x86_64");
        assert_eq!(agent_binary_filename("aarch64"), "cm-agent-linux-aarch64");

        let yaml = render_agent_config_yaml(
            "node-web-01",
            "10.0.0.1:8444",
            "10.0.0.1:8443",
            "one-time-secret",
        )
        .expect("render yaml");
        let parsed: AgentConfigFile = serde_yaml::from_str(&yaml).expect("valid yaml");
        assert_eq!(parsed.node_id, "node-web-01");
        assert_eq!(parsed.enroll_addr, "10.0.0.1:8444");
        assert_eq!(parsed.mtls_addr, "10.0.0.1:8443");
        assert_eq!(parsed.bootstrap_token, "one-time-secret");
        assert_eq!(parsed.ca_cert_path, "/etc/cm-agent/ca.pem");

        let unit = render_systemd_unit();
        assert!(unit.contains("[Unit]"));
        assert!(unit.contains("[Service]"));
        assert!(
            unit.contains("ExecStart=/usr/local/bin/cm-agent --config /etc/cm-agent/config.yaml")
        );
        assert!(unit.contains("Restart=always"));
        assert!(unit.contains("RestartSec=3"));
        assert!(unit.contains("WantedBy=multi-user.target"));
    }

    #[tokio::test]
    async fn registry_command_and_inventory_roundtrip() {
        let registry = Arc::new(AgentRegistry::new());
        let (tx, mut rx) = mpsc::channel(8);
        registry.register_agent("node-01".into(), tx.clone());
        assert!(registry.is_connected("node-01"));

        // Spawn simulated agent responder
        let reg_clone = registry.clone();
        let responder = tokio::spawn(async move {
            while let Some(cmd) = rx.recv().await {
                match cmd.payload {
                    Some(ServerPayload::Ping(_)) => {
                        reg_clone.complete_command(CommandResult {
                            command_id: cmd.command_id,
                            success: true,
                            status: "pong".into(),
                            report_json: r#"{"ok":true}"#.into(),
                            error_message: String::new(),
                        });
                    }
                    Some(ServerPayload::RequestInventory(_)) => {
                        reg_clone.complete_inventory(InventoryReport {
                            request_id: cmd.command_id,
                            snapshot_json: r#"{"node_id":"node-01"}"#.into(),
                            collected_at_unix: 123456,
                        });
                    }
                    _ => {}
                }
            }
        });

        let res = registry
            .send_command_and_await(
                "node-01",
                ServerCommand {
                    command_id: String::new(),
                    timestamp_unix: 0,
                    payload: Some(ServerPayload::Ping(Ping {
                        nonce: "abc".into(),
                    })),
                },
                Duration::from_secs(2),
            )
            .await
            .expect("command result");
        assert!(res.success);
        assert_eq!(res.status, "pong");

        let inv = registry
            .request_inventory_and_await("node-01", true, true, Duration::from_secs(2))
            .await
            .expect("inventory report");
        assert_eq!(inv.collected_at_unix, 123456);
        assert!(inv.snapshot_json.contains("node-01"));

        registry.unregister_agent("node-01", &tx);
        drop(tx);
        assert!(!registry.is_connected("node-01"));
        responder.await.expect("responder done");
    }

    #[tokio::test]
    async fn enrollment_and_admin_revocation_flow() {
        let db = Database::connect_in_memory().await.expect("db");
        let ca = Arc::new(CertificateAuthority::generate("TestOrg").expect("ca"));
        let registry = Arc::new(AgentRegistry::new());
        let state = ControlPlaneState::new(
            db.clone(),
            ca.clone(),
            registry.clone(),
            PathBuf::from("./agent-bins"),
            "127.0.0.1:8444".into(),
            "127.0.0.1:8443".into(),
        );

        let now = Utc::now().timestamp();
        db.create_bootstrap_token(
            "tok-enroll-1",
            "node-app-1",
            &["role:app".into()],
            now + 600,
        )
        .await
        .expect("token");

        let (_node_key, csr_pem) =
            generate_node_csr("node-app-1", "app-1.local").expect("node csr");

        let enroll_svc = EnrollmentServiceImpl::new(state.clone());
        let resp = enroll_svc
            .enroll(Request::new(EnrollRequest {
                node_id: "node-app-1".into(),
                bootstrap_token: "tok-enroll-1".into(),
                csr_pem: csr_pem.clone(),
                hostname: "app-1.local".into(),
                arch: "x86_64".into(),
            }))
            .await
            .expect("enroll succeeds")
            .into_inner();

        assert!(resp.cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(resp.ca_chain_pem.contains("BEGIN CERTIFICATE"));
        assert!(resp.expires_at_unix > now);

        // Reusing the same one-time token must fail with Unauthenticated
        let replay_err = enroll_svc
            .enroll(Request::new(EnrollRequest {
                node_id: "node-app-1".into(),
                bootstrap_token: "tok-enroll-1".into(),
                csr_pem,
                hostname: "app-1.local".into(),
                arch: "x86_64".into(),
            }))
            .await
            .expect_err("replay must fail");
        assert_eq!(replay_err.code(), Code::Unauthenticated);

        // Admin can list & inspect the enrolled node
        let admin_svc = AdminServiceImpl::new(state.clone());
        let list_resp = admin_svc
            .list_nodes(make_mtls_request(
                ListNodesRequest {
                    filter_tags: vec!["role:app".into()],
                },
                "admin",
                "admin-serial-01",
            ))
            .await
            .expect("list_nodes")
            .into_inner();
        assert_eq!(list_resp.nodes.len(), 1);
        let enrolled_serial = list_resp.nodes[0].cert_serial.clone();
        assert!(!enrolled_serial.is_empty());

        // Simulate connected agent stream, then revoke node
        let (tx, _rx) = mpsc::channel(4);
        registry.register_agent("node-app-1".into(), tx);
        assert!(registry.is_connected("node-app-1"));

        let revoke_resp = admin_svc
            .revoke_node(make_mtls_request(
                RevokeNodeRequest {
                    node_id: "node-app-1".into(),
                    reason: "decommissioned".into(),
                },
                "admin",
                "admin-serial-01",
            ))
            .await
            .expect("revoke_node")
            .into_inner();
        assert!(revoke_resp.success);
        assert_eq!(revoke_resp.revoked_serial, enrolled_serial);
        assert!(!registry.is_connected("node-app-1"));

        // Any subsequent mTLS call presenting the revoked serial is rejected with PermissionDenied
        let revoked_err = admin_svc
            .get_node(make_mtls_request(
                GetNodeRequest {
                    node_id: "node-app-1".into(),
                },
                "node-app-1",
                &enrolled_serial,
            ))
            .await
            .expect_err("revoked cert must be rejected");
        assert_eq!(revoked_err.code(), Code::PermissionDenied);

        // Audit logs captured enroll, failed replay, and revoke
        let audit_resp = admin_svc
            .list_audit_logs(make_mtls_request(
                ListAuditLogsRequest {
                    node_id: "node-app-1".into(),
                    limit: 20,
                },
                "admin",
                "admin-serial-01",
            ))
            .await
            .expect("list_audit_logs")
            .into_inner();
        assert!(audit_resp.entries.len() >= 3);
    }

    #[tokio::test]
    async fn start_server_ephemeral_ports_and_auto_init() {
        let dir = tempdir().expect("tempdir");
        let opts = ServerOptions {
            data_dir: dir.path().to_path_buf(),
            agent_bins_dir: dir.path().join("agent-bins"),
            mtls_addr: "127.0.0.1:0".parse().unwrap(),
            enroll_addr: "127.0.0.1:0".parse().unwrap(),
            http_addr: Some("127.0.0.1:0".parse().unwrap()),
            advertise_host: None,
            server_sans: vec!["localhost".into(), "127.0.0.1".into()],
            org_name: "ConfigManager Test".into(),
            in_memory_db: false,
            auto_upgrade_agents: true,
            http_auth_token: None,
        };

        let running = start_server(opts).await.expect("start_server");
        assert_ne!(running.enroll_addr.port(), 0);
        assert_ne!(running.mtls_addr.port(), 0);
        assert_ne!(running.http_addr.expect("http_addr bound").port(), 0);

        // Verify CA, server cert, admin cert, secrets master key, webui token, and SQLite DB were auto-initialized
        assert!(dir.path().join("ca/root-ca.crt").exists());
        assert!(dir.path().join("ca/intermediate-ca.crt").exists());
        assert!(dir.path().join("server/server.crt").exists());
        assert!(dir.path().join("admin/admin.crt").exists());
        assert!(dir.path().join("admin/admin.key").exists());
        assert!(dir.path().join("admin/ca.pem").exists());
        assert!(dir.path().join("secrets.key").exists());
        assert!(dir.path().join("webui.token").exists());
        assert!(dir.path().join("cm.db").exists());

        running.shutdown();
        running.wait().await.expect("graceful shutdown");
    }

    async fn make_test_state() -> ControlPlaneState {
        let db = Database::connect_in_memory().await.expect("db");
        let ca = Arc::new(CertificateAuthority::generate("TestOrg").expect("ca"));
        let registry = Arc::new(AgentRegistry::new());
        ControlPlaneState::new(
            db,
            ca,
            registry,
            PathBuf::from("./agent-bins"),
            "127.0.0.1:8444".into(),
            "127.0.0.1:8443".into(),
        )
    }

    #[tokio::test]
    async fn secrets_variables_resolution_and_diff_redaction() {
        use cm_core::{ChangeAction, DiffReport, ResourceChange};
        use cm_proto::{
            AdminDiffManifestRequest, DeleteNodeVariableRequest, DeleteSecretRequest,
            ListNodeVariablesRequest, ListSecretsRequest, SetNodeVariableRequest, SetSecretRequest,
        };
        use std::collections::HashMap;

        let state = make_test_state().await;
        let admin = AdminServiceImpl::new(state.clone());

        // Store a global secret and a node-specific override secret
        admin
            .set_secret(make_mtls_request(
                SetSecretRequest {
                    name: "db_pass".into(),
                    value: "global-super-secret-123".into(),
                    node_id: String::new(),
                },
                "admin",
                "admin-serial-01",
            ))
            .await
            .expect("set global secret");

        admin
            .set_secret(make_mtls_request(
                SetSecretRequest {
                    name: "db_pass".into(),
                    value: "node01-ultra-secret-999".into(),
                    node_id: "node-01".into(),
                },
                "admin",
                "admin-serial-01",
            ))
            .await
            .expect("set node secret");

        admin
            .set_secret(make_mtls_request(
                SetSecretRequest {
                    name: "api_key".into(),
                    value: "global-api-key-777".into(),
                    node_id: String::new(),
                },
                "admin",
                "admin-serial-01",
            ))
            .await
            .expect("set api_key");

        // list_secrets must return metadata only (no plaintext anywhere)
        let listed = admin
            .list_secrets(make_mtls_request(
                ListSecretsRequest {
                    node_id: String::new(),
                },
                "admin",
                "admin-serial-01",
            ))
            .await
            .expect("list_secrets")
            .into_inner();
        assert_eq!(listed.secrets.len(), 3);

        // Verify stored ciphertext in SQLite is encrypted (not plaintext)
        let raw_rows = state.db.get_secrets_for_node("node-01").await.expect("raw");
        for r in &raw_rows {
            assert!(r.ciphertext.starts_with("v1:"));
            assert!(!r.ciphertext.contains("super-secret"));
            assert!(!r.ciphertext.contains("ultra-secret"));
        }

        // Per-node variables CRUD
        admin
            .set_node_variable(make_mtls_request(
                SetNodeVariableRequest {
                    node_id: "node-01".into(),
                    key: "listen_port".into(),
                    value: "8080".into(),
                },
                "admin",
                "admin-serial-01",
            ))
            .await
            .expect("set var");

        let vars_listed = admin
            .list_node_variables(make_mtls_request(
                ListNodeVariablesRequest {
                    node_id: "node-01".into(),
                },
                "admin",
                "admin-serial-01",
            ))
            .await
            .expect("list vars")
            .into_inner();
        assert_eq!(vars_listed.variables.len(), 1);
        assert_eq!(vars_listed.variables[0].value, "8080");

        // Resolve vars + secrets: node-specific secret overrides global, request overrides win
        let mut overrides = HashMap::new();
        overrides.insert("env".into(), "staging".into());
        let (merged, secret_vals) = state
            .resolve_node_vars_and_secrets("node-01", &overrides)
            .await
            .expect("resolve");
        assert_eq!(merged.get("listen_port").map(String::as_str), Some("8080"));
        assert_eq!(merged.get("env").map(String::as_str), Some("staging"));
        assert_eq!(
            merged.get("secrets.db_pass").map(String::as_str),
            Some("node01-ultra-secret-999")
        );
        assert_eq!(
            merged.get("secrets.api_key").map(String::as_str),
            Some("global-api-key-777")
        );
        assert!(secret_vals.contains(&"node01-ultra-secret-999".to_string()));
        assert!(secret_vals.contains(&"global-api-key-777".to_string()));

        // Wire up a simulated agent that echoes secret in DiffReport; verify AdminService::diff_manifest redacts it!
        let (tx, mut rx) = mpsc::channel(8);
        state.registry.register_agent("node-01".into(), tx);
        let reg_clone = state.registry.clone();
        let responder = tokio::spawn(async move {
            if let Some(cmd) = rx.recv().await {
                if let Some(ServerPayload::DiffManifest(dm)) = cmd.payload {
                    // Agent receives decrypted secret & per-node var
                    assert_eq!(
                        dm.variables.get("secrets.db_pass").map(String::as_str),
                        Some("node01-ultra-secret-999")
                    );
                    assert_eq!(
                        dm.variables.get("listen_port").map(String::as_str),
                        Some("8080")
                    );
                    let report = DiffReport {
                        manifest_name: "app".into(),
                        node_id: "node-01".into(),
                        has_changes: true,
                        changes: vec![ResourceChange {
                            resource_type: "file".into(),
                            resource_id: "/etc/app.env".into(),
                            action: ChangeAction::Update,
                            before: Some("DB_PASS=old".into()),
                            after: Some("DB_PASS=node01-ultra-secret-999".into()),
                            diff: Some("-DB_PASS=old\n+DB_PASS=node01-ultra-secret-999".into()),
                        }],
                        generated_at: Utc::now(),
                    };
                    reg_clone.complete_command(CommandResult {
                        command_id: cmd.command_id,
                        success: true,
                        status: "ok".into(),
                        report_json: serde_json::to_string(&report).unwrap(),
                        error_message: String::new(),
                    });
                }
            }
        });

        let diff_resp = admin
            .diff_manifest(make_mtls_request(
                AdminDiffManifestRequest {
                    manifest_yaml: "name: app\nfiles: []\n".into(),
                    template_files: HashMap::new(),
                    variables: HashMap::new(),
                    target_node_ids: vec!["node-01".into()],
                },
                "admin",
                "admin-serial-01",
            ))
            .await
            .expect("diff_manifest")
            .into_inner();
        responder.await.unwrap();

        assert_eq!(diff_resp.results.len(), 1);
        assert!(diff_resp.results[0].success);
        assert!(
            !diff_resp.results[0]
                .diff_report_json
                .contains("node01-ultra-secret-999"),
            "secret must be redacted from diff_report_json"
        );
        assert!(diff_resp.results[0]
            .diff_report_json
            .contains("***REDACTED***"));

        // Audit logs must never contain plaintext secret values
        let audits = state.db.list_audit_logs(None, 50).await.expect("audits");
        for a in &audits {
            assert!(!a.details.contains("node01-ultra-secret-999"));
            assert!(!a.details.contains("global-super-secret-123"));
        }

        // Delete secret & variable
        let del_sec = admin
            .delete_secret(make_mtls_request(
                DeleteSecretRequest {
                    name: "db_pass".into(),
                    node_id: "node-01".into(),
                },
                "admin",
                "admin-serial-01",
            ))
            .await
            .expect("delete_secret")
            .into_inner();
        assert!(del_sec.success);

        let del_var = admin
            .delete_node_variable(make_mtls_request(
                DeleteNodeVariableRequest {
                    node_id: "node-01".into(),
                    key: "listen_port".into(),
                },
                "admin",
                "admin-serial-01",
            ))
            .await
            .expect("delete_var")
            .into_inner();
        assert!(del_var.success);
    }

    #[tokio::test]
    async fn managed_manifests_and_drift_detection_alert_and_auto_reconcile() {
        use cm_core::{ApplyReport, ApplyStatus, ChangeAction, DiffReport, ResourceChange};
        use cm_proto::{
            DeleteManagedManifestRequest, ListDriftEventsRequest, ListManagedManifestsRequest,
            PutManagedManifestRequest, TriggerDriftCheckRequest,
        };
        use std::collections::HashMap;

        let state = make_test_state().await;
        let admin = AdminServiceImpl::new(state.clone());
        let now = Utc::now().timestamp();

        // Enroll and connect node-drift-01 with tag role:web
        state
            .db
            .upsert_node(&NodeRecord {
                node_id: "node-drift-01".into(),
                hostname: "web-drift".into(),
                arch: "x86_64".into(),
                tags: vec!["role:web".into()],
                status: "online".into(),
                last_seen_unix: now,
                cert_serial: "deadbeef".into(),
                cert_expires_unix: now + 86400,
                enrolled_at_unix: now,
                agent_version: "0.1.0".into(),
                address: "127.0.0.1:12345".into(),
            })
            .await
            .expect("upsert node");

        // Store a secret to verify drift event redaction too
        let ct = state.secret_box.encrypt("drift-secret-xyz").unwrap();
        state
            .db
            .set_secret("app_token", "", &ct, now)
            .await
            .unwrap();

        // Register a managed manifest with auto_reconcile policy
        let manifest_yaml = "name: web-drift-policy\ntargets:\n  tags: [\"role:web\"]\nfiles: []\n";
        let put_resp = admin
            .put_managed_manifest(make_mtls_request(
                PutManagedManifestRequest {
                    manifest_yaml: manifest_yaml.into(),
                    template_files: HashMap::new(),
                    drift_policy: "auto_reconcile".into(),
                    check_interval_secs: 60,
                    enabled: true,
                },
                "admin",
                "admin-serial-01",
            ))
            .await
            .expect("put_managed_manifest")
            .into_inner();
        assert!(put_resp.success);
        assert_eq!(put_resp.name, "web-drift-policy");

        // Invalid policy must be rejected
        let bad_policy = admin
            .put_managed_manifest(make_mtls_request(
                PutManagedManifestRequest {
                    manifest_yaml: manifest_yaml.into(),
                    template_files: HashMap::new(),
                    drift_policy: "bogus_policy".into(),
                    check_interval_secs: 60,
                    enabled: true,
                },
                "admin",
                "admin-serial-01",
            ))
            .await
            .expect_err("invalid policy must fail");
        assert_eq!(bad_policy.code(), Code::InvalidArgument);

        let listed = admin
            .list_managed_manifests(make_mtls_request(
                ListManagedManifestsRequest {},
                "admin",
                "admin-serial-01",
            ))
            .await
            .expect("list_managed_manifests")
            .into_inner();
        assert_eq!(listed.manifests.len(), 1);

        // Simulated agent responds to DiffManifest (1 change containing secret) then ApplyManifest (Applied)
        let (tx, mut rx) = mpsc::channel(8);
        state.registry.register_agent("node-drift-01".into(), tx);
        let reg_clone = state.registry.clone();
        let responder = tokio::spawn(async move {
            while let Some(cmd) = rx.recv().await {
                match cmd.payload {
                    Some(ServerPayload::DiffManifest(_)) => {
                        let report = DiffReport {
                            manifest_name: "web-drift-policy".into(),
                            node_id: "node-drift-01".into(),
                            has_changes: true,
                            changes: vec![ResourceChange {
                                resource_type: "file".into(),
                                resource_id: "/etc/web.conf".into(),
                                action: ChangeAction::Update,
                                before: Some("TOKEN=old".into()),
                                after: Some("TOKEN=drift-secret-xyz".into()),
                                diff: Some("-TOKEN=old\n+TOKEN=drift-secret-xyz".into()),
                            }],
                            generated_at: Utc::now(),
                        };
                        reg_clone.complete_command(CommandResult {
                            command_id: cmd.command_id,
                            success: true,
                            status: "ok".into(),
                            report_json: serde_json::to_string(&report).unwrap(),
                            error_message: String::new(),
                        });
                    }
                    Some(ServerPayload::ApplyManifest(_)) => {
                        let apply = ApplyReport {
                            transaction_id: "tx-1".into(),
                            manifest_name: "web-drift-policy".into(),
                            node_id: "node-drift-01".into(),
                            status: ApplyStatus::Applied,
                            changes: vec![],
                            error: None,
                            rollback_performed: false,
                            rollback_error: None,
                            started_at: Utc::now(),
                            finished_at: Utc::now(),
                        };
                        reg_clone.complete_command(CommandResult {
                            command_id: cmd.command_id,
                            success: true,
                            status: "applied".into(),
                            report_json: serde_json::to_string(&apply).unwrap(),
                            error_message: String::new(),
                        });
                        break;
                    }
                    _ => {}
                }
            }
        });

        let trig = admin
            .trigger_drift_check(make_mtls_request(
                TriggerDriftCheckRequest {
                    node_id: String::new(),
                },
                "admin",
                "admin-serial-01",
            ))
            .await
            .expect("trigger_drift_check")
            .into_inner();
        responder.await.unwrap();

        assert_eq!(trig.events.len(), 1);
        assert_eq!(trig.events[0].status, "reconciled");
        assert!(trig.events[0].auto_reconciled);
        assert_eq!(trig.events[0].changes_count, 1);
        assert!(!trig.events[0].details_json.contains("drift-secret-xyz"));
        assert!(trig.events[0].details_json.contains("***REDACTED***"));

        // list_drift_events returns the recorded event
        let evs = admin
            .list_drift_events(make_mtls_request(
                ListDriftEventsRequest {
                    node_id: "node-drift-01".into(),
                    limit: 10,
                },
                "admin",
                "admin-serial-01",
            ))
            .await
            .expect("list_drift_events")
            .into_inner();
        assert_eq!(evs.events.len(), 1);

        // Delete managed manifest
        let del = admin
            .delete_managed_manifest(make_mtls_request(
                DeleteManagedManifestRequest {
                    name: "web-drift-policy".into(),
                },
                "admin",
                "admin-serial-01",
            ))
            .await
            .expect("delete_managed_manifest")
            .into_inner();
        assert!(del.success);
    }

    #[tokio::test]
    async fn http_api_health_nodes_webui_and_crud_routes() {
        use axum::body::Body;
        use axum::http::{Request as HttpRequest, StatusCode};
        use tower::ServiceExt;

        let state = make_test_state().await;
        let now = Utc::now().timestamp();
        state
            .db
            .upsert_node(&NodeRecord {
                node_id: "http-node-01".into(),
                hostname: "http-web-01".into(),
                arch: "x86_64".into(),
                tags: vec!["role:web".into()],
                status: "enrolled".into(),
                last_seen_unix: now,
                cert_serial: "112233".into(),
                cert_expires_unix: now + 86400,
                enrolled_at_unix: now,
                agent_version: "0.1.0".into(),
                address: "10.0.0.5:8443".into(),
            })
            .await
            .expect("upsert node");

        let app = http_router(state.clone());

        // 1. GET / returns embedded Web UI HTML
        let resp = app
            .clone()
            .oneshot(HttpRequest::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .expect("GET /");
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(html.contains("ConfigManager Control Plane"));
        assert!(html.contains("Configs &amp; Policies"));
        assert!(html.contains("Firewall"));

        // 2. GET /api/health
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/api/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("GET /api/health");
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["status"], "ok");

        let auth_header = format!("Bearer {}", state.http_auth_token);

        // 3. GET /api/nodes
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
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["nodes"].as_array().unwrap().len(), 1);
        assert_eq!(json["nodes"][0]["node_id"], "http-node-01");

        // 4. POST /api/secrets & GET /api/secrets (never returns value)
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/secrets")
                    .header("authorization", &auth_header)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"name":"jwt_key","value":"never-expose-me","node_id":""}"#,
                    ))
                    .unwrap(),
            )
            .await
            .expect("POST /api/secrets");
        assert_eq!(resp.status(), StatusCode::OK);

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
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let body_str = String::from_utf8(body.to_vec()).unwrap();
        assert!(body_str.contains("jwt_key"));
        assert!(!body_str.contains("never-expose-me"));
    }

    #[test]
    fn ota_binary_hash_caching_and_invalidation() {
        let dir = tempdir().expect("tempdir");
        let bin_path = dir.path().join("cm-agent-linux-x86_64");
        std::fs::write(&bin_path, b"fake-agent-binary-v1").expect("write v1");

        let cache = AgentBinaryCache::new(Duration::from_secs(120));

        // Missing arch returns Ok(None)
        let missing = cache
            .resolve_and_hash(dir.path(), "aarch64")
            .expect("missing arch ok");
        assert!(missing.is_none());
        assert_eq!(cache.hash_computations(), 0);

        // First lookup computes hash
        let first = cache
            .resolve_and_hash(dir.path(), "amd64")
            .expect("resolve v1")
            .expect("binary present");
        assert_eq!(first.normalized_arch, "x86_64");
        assert_eq!(first.size_bytes, b"fake-agent-binary-v1".len() as u64);
        assert_eq!(cache.hash_computations(), 1);

        // Second lookup with unchanged file uses cached hash (no re-hash)
        let second = cache
            .resolve_and_hash(dir.path(), "x86_64")
            .expect("resolve cached")
            .expect("binary present");
        assert_eq!(second.sha256_hex, first.sha256_hex);
        assert_eq!(cache.hash_computations(), 1);

        // Updating the file (different length) invalidates cache and recomputes hash
        std::fs::write(&bin_path, b"fake-agent-binary-v2-longer").expect("write v2");
        let third = cache
            .resolve_and_hash(dir.path(), "x86_64")
            .expect("resolve v2")
            .expect("binary present");
        assert_ne!(third.sha256_hex, first.sha256_hex);
        assert_eq!(cache.hash_computations(), 2);
    }

    #[tokio::test]
    async fn ota_upgrade_skip_up_to_date_push_cooldown_and_audit() {
        let dir = tempdir().expect("tempdir");
        let bin_bytes = b"static-cm-agent-elf-bytes-v2".to_vec();
        let bin_path = dir.path().join("cm-agent-linux-x86_64");
        std::fs::write(&bin_path, &bin_bytes).expect("write binary");

        let db = Database::connect_in_memory().await.expect("db");
        let ca = Arc::new(CertificateAuthority::generate("TestOrg").expect("ca"));
        let registry = Arc::new(AgentRegistry::new());
        let state = ControlPlaneState::new(
            db,
            ca,
            registry.clone(),
            dir.path().to_path_buf(),
            "127.0.0.1:8444".into(),
            "127.0.0.1:8443".into(),
        )
        .with_binary_cache(Arc::new(AgentBinaryCache::new(Duration::from_secs(120))));

        let resolved = upgrade_agent_binary(&state, "x86_64")
            .expect("hash")
            .expect("present");
        let target_sha = resolved.sha256_hex.clone();

        // 1. Missing binary for aarch64 returns graceful non-upgraded result
        let missing_res = upgrade_node_if_needed(&state, "node-arm", "aarch64", "", false)
            .await
            .expect("missing arch result");
        assert!(!missing_res.upgraded);
        assert!(!missing_res.up_to_date);
        assert!(missing_res
            .message
            .contains("no agent binary found for arch"));

        // 2. Up-to-date node is skipped without sending any command
        let up_to_date_res =
            upgrade_node_if_needed(&state, "node-01", "x86_64", &target_sha, false)
                .await
                .expect("up to date");
        assert!(!up_to_date_res.upgraded);
        assert!(up_to_date_res.up_to_date);
        assert_eq!(up_to_date_res.target_sha256, target_sha);

        // 3. Outdated node receives UpgradeAgentCommand and succeeds
        let (tx, mut rx) = mpsc::channel(8);
        registry.register_agent("node-01".into(), tx);
        let reg_clone = registry.clone();
        let expected_sha_clone = target_sha.clone();
        let expected_bytes_clone = bin_bytes.clone();
        let responder = tokio::spawn(async move {
            while let Some(cmd) = rx.recv().await {
                if let Some(ServerPayload::UpgradeAgent(u)) = cmd.payload {
                    assert_eq!(u.expected_sha256, expected_sha_clone);
                    assert_eq!(u.binary_data, expected_bytes_clone);
                    reg_clone.complete_command(CommandResult {
                        command_id: cmd.command_id,
                        success: true,
                        status: "upgraded_restarting".into(),
                        report_json: String::new(),
                        error_message: String::new(),
                    });
                }
            }
        });

        let upgraded_res =
            upgrade_node_if_needed(&state, "node-01", "x86_64", "old-sha256-hash", false)
                .await
                .expect("upgrade push");
        assert!(upgraded_res.upgraded);
        assert!(!upgraded_res.up_to_date);
        assert_eq!(upgraded_res.target_sha256, target_sha);
        assert_eq!(upgraded_res.message, "upgraded_restarting");

        // 4. Immediate repeat non-forced attempt is blocked by cooldown guard
        let cooldown_res =
            upgrade_node_if_needed(&state, "node-01", "x86_64", "old-sha256-hash", false)
                .await
                .expect("cooldown");
        assert!(!cooldown_res.upgraded);
        assert!(!cooldown_res.up_to_date);
        assert!(cooldown_res.message.contains("cooldown"));

        // 5. Forced attempt bypasses cooldown
        let forced_res = upgrade_node_if_needed(&state, "node-01", "x86_64", &target_sha, true)
            .await
            .expect("forced upgrade");
        assert!(forced_res.upgraded);

        // Audit log recorded upgrade_agent
        let logs = state
            .db
            .list_audit_logs(Some("node-01"), 10)
            .await
            .expect("audit logs");
        assert!(logs
            .iter()
            .any(|l| l.action == "upgrade_agent" && l.success));

        registry.disconnect_agent("node-01");
        let _ = responder.await;
    }

    #[tokio::test]
    async fn rbac_rejects_agent_cert_on_admin_service_and_allows_admin_cert() {
        let state = make_test_state().await;
        let admin_svc = AdminServiceImpl::new(state.clone());

        // 1. Agent cert (OU=cm-agent) calling AdminService::list_nodes must be rejected with PermissionDenied
        let agent_err = admin_svc
            .list_nodes(make_mtls_request_with_role(
                ListNodesRequest {
                    filter_tags: vec![],
                },
                "node-01",
                "agent-serial-01",
                Some(cm_pki::ROLE_AGENT),
            ))
            .await
            .expect_err("agent cert must be rejected on AdminService");
        assert_eq!(agent_err.code(), Code::PermissionDenied);

        // 2. Missing role (OU=None) calling AdminService::list_nodes must also be rejected
        let no_role_err = admin_svc
            .list_nodes(make_mtls_request_with_role(
                ListNodesRequest {
                    filter_tags: vec![],
                },
                "node-legacy",
                "legacy-serial-01",
                None,
            ))
            .await
            .expect_err("cert without OU=cm-admin must be rejected on AdminService");
        assert_eq!(no_role_err.code(), Code::PermissionDenied);

        // 3. Admin cert (OU=cm-admin) succeeds
        let ok_resp = admin_svc
            .list_nodes(make_mtls_request_with_role(
                ListNodesRequest {
                    filter_tags: vec![],
                },
                "admin",
                "admin-serial-01",
                Some(cm_pki::ROLE_ADMIN),
            ))
            .await
            .expect("admin cert must succeed on AdminService");
        assert!(ok_resp.into_inner().nodes.is_empty());

        // 4. verify_agent_peer rejects OU=cm-admin and allows OU=cm-agent
        let admin_req =
            make_mtls_request_with_role((), "admin", "admin-serial-01", Some(cm_pki::ROLE_ADMIN));
        let err = crate::grpc::verify_agent_peer(&state, admin_req.extensions())
            .await
            .expect_err("admin cert must be rejected on AgentService");
        assert_eq!(err.code(), Code::PermissionDenied);

        let agent_req =
            make_mtls_request_with_role((), "node-01", "agent-serial-01", Some(cm_pki::ROLE_AGENT));
        let peer = crate::grpc::verify_agent_peer(&state, agent_req.extensions())
            .await
            .expect("agent cert must be allowed on AgentService");
        assert_eq!(peer.cn, "node-01");
    }

    #[tokio::test]
    async fn enrollment_rate_limiter_allows_10_and_rejects_11th() {
        let state = make_test_state().await;
        let enroll_svc = EnrollmentServiceImpl::new(state.clone());

        let make_enroll_req = |ip: &str| {
            let mut req = Request::new(EnrollRequest {
                node_id: "node-rl-1".into(),
                bootstrap_token: "invalid-token".into(),
                csr_pem:
                    "-----BEGIN CERTIFICATE REQUEST-----\nfake\n-----END CERTIFICATE REQUEST-----"
                        .into(),
                hostname: "rl.local".into(),
                arch: "x86_64".into(),
            });
            req.extensions_mut().insert(TlsConnectInfo {
                remote_addr: Some(ip.parse().unwrap()),
                peer_cn: None,
                peer_serial: None,
                peer_role: None,
            });
            req
        };

        // First 10 attempts from 10.1.2.3 are processed (rejected as Unauthenticated for bad token, not rate-limited)
        for i in 1..=10 {
            let err = enroll_svc
                .enroll(make_enroll_req("10.1.2.3:50000"))
                .await
                .expect_err("invalid token should fail");
            assert_eq!(
                err.code(),
                Code::Unauthenticated,
                "attempt {i} should not be rate-limited yet"
            );
        }

        // 11th attempt from the same IP is rejected with ResourceExhausted
        let err_11 = enroll_svc
            .enroll(make_enroll_req("10.1.2.3:50001"))
            .await
            .expect_err("11th attempt must be rate-limited");
        assert_eq!(err_11.code(), Code::ResourceExhausted);

        let audits = state.db.list_audit_logs(None, 20).await.unwrap();
        assert!(audits.iter().any(|a| a.action == "enroll_rate_limited"));

        // A different IP is still allowed
        let err_other_ip = enroll_svc
            .enroll(make_enroll_req("10.1.2.4:50000"))
            .await
            .expect_err("other IP should fail on bad token, not rate limit");
        assert_eq!(err_other_ip.code(), Code::Unauthenticated);
    }
}
