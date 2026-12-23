//! Shared domain models, manifest parser, hashing, and templating helpers for ConfigManager.

pub mod drift;
pub mod error;
pub mod helpers;
pub mod inventory;
pub mod manifest;
pub mod report;

pub use drift::{
    DriftEvent, DriftPolicy, DriftStatus, ManagedManifest, NodeVariable, SecretMetadata,
};
pub use error::CoreError;
pub use helpers::{
    parse_manifest_yaml, redact_diff_report, redact_secrets, render_template, sha256_hex,
    REDACTED_PLACEHOLDER,
};
pub use inventory::{
    DockerComposeProjectInfo, DockerContainerInfo, InventorySnapshot, ListeningPortInfo, OsInfo,
    PackageInfo, SystemdUnitInfo, TimeSyncInfo,
};
pub use manifest::{
    DockerComposeSpec, DockerComposeState, FileSpec, FileState, Manifest, PackageSpec,
    PackageState, ServiceSpec, ServiceState, TargetSelector,
};
pub use report::{
    ApplyReport, ApplyStatus, AuditEntry, ChangeAction, DiffReport, NodeStatus, ResourceChange,
};

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use std::collections::BTreeMap;

    const SAMPLE_MANIFEST_YAML: &str = r#"
name: nginx-frontend
targets:
  tags: ["role:web"]

variables:
  listen_port: 8080
  server_name: example.internal

packages:
  - name: nginx
    state: present

files:
  - path: /etc/nginx/sites-available/app.conf
    template: templates/nginx-app.conf.j2
    owner: root:root
    mode: "0644"
    validate_cmd: "nginx -t"
    notify_service: nginx

services:
  - name: nginx
    enabled: true
    state: running

docker_compose:
  - project: monitoring
    path: /opt/stacks/monitoring/docker-compose.yml
    content_template: templates/monitoring-compose.yml.j2
    state: up
"#;

    #[test]
    fn parse_valid_manifest_yaml() {
        let manifest = parse_manifest_yaml(SAMPLE_MANIFEST_YAML).expect("valid manifest");
        assert_eq!(manifest.name, "nginx-frontend");
        assert_eq!(manifest.targets.tags, vec!["role:web"]);
        assert_eq!(manifest.packages.len(), 1);
        assert_eq!(manifest.packages[0].name, "nginx");
        assert_eq!(manifest.packages[0].state, PackageState::Present);

        assert_eq!(manifest.files.len(), 1);
        assert_eq!(
            manifest.files[0].path,
            "/etc/nginx/sites-available/app.conf"
        );
        assert_eq!(manifest.files[0].validate_cmd.as_deref(), Some("nginx -t"));

        assert_eq!(manifest.services.len(), 1);
        assert_eq!(manifest.services[0].enabled, Some(true));
        assert_eq!(manifest.services[0].state, ServiceState::Running);

        assert_eq!(manifest.docker_compose.len(), 1);
        assert_eq!(manifest.docker_compose[0].project, "monitoring");
        assert_eq!(manifest.docker_compose[0].state, DockerComposeState::Up);
    }

    #[test]
    fn reject_manifest_with_empty_name_or_conflicting_file_sources() {
        let empty_name = "name: \"   \"\n";
        assert!(matches!(
            parse_manifest_yaml(empty_name),
            Err(CoreError::ManifestValidation(_))
        ));

        let conflicting = r#"
name: bad-file
files:
  - path: /etc/test.conf
    content: "hello"
    template: "test.j2"
"#;
        assert!(matches!(
            parse_manifest_yaml(conflicting),
            Err(CoreError::ManifestValidation(_))
        ));
    }

    #[test]
    fn target_selector_matching() {
        let sel = TargetSelector {
            nodes: vec!["node-1".into()],
            tags: vec!["role:web".into(), "env:prod".into()],
        };
        assert!(sel.matches("node-1", &[]));
        assert!(sel.matches(
            "node-2",
            &["role:web".into(), "env:prod".into(), "dc:eu".into()]
        ));
        assert!(!sel.matches("node-2", &["role:web".into()]));

        let empty = TargetSelector::default();
        assert!(empty.matches("any-node", &[]));
    }

    #[test]
    fn sha256_hex_known_vector() {
        assert_eq!(
            sha256_hex(b"hello world"),
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
        );
    }

    #[test]
    fn render_template_with_variables_and_strict_undefined() {
        let mut ctx = BTreeMap::new();
        ctx.insert("server_name", "app.local");
        ctx.insert("port", "8443");

        let rendered = render_template(
            "server {\n    listen {{ port }};\n    server_name {{ server_name }};\n}",
            &ctx,
        )
        .expect("template renders");
        assert!(rendered.contains("listen 8443;"));
        assert!(rendered.contains("server_name app.local;"));

        let err = render_template("hello {{ missing_var }}", &ctx);
        assert!(matches!(err, Err(CoreError::Template(_))));
    }

    #[test]
    fn inventory_and_report_json_roundtrip() {
        let snap = InventorySnapshot {
            node_id: "node-01".into(),
            collected_at: Utc::now(),
            os: OsInfo {
                hostname: "web-01".into(),
                distro: "Ubuntu".into(),
                distro_version: "24.04".into(),
                kernel_version: "6.8.0".into(),
                arch: "x86_64".into(),
                uptime_secs: 3600,
                cpu_count: 4,
                memory_total_bytes: 8_000_000_000,
                memory_available_bytes: 4_000_000_000,
                disk_total_bytes: 100_000_000_000,
                disk_available_bytes: 60_000_000_000,
            },
            systemd_units: vec![SystemdUnitInfo {
                name: "nginx.service".into(),
                load_state: "loaded".into(),
                active_state: "active".into(),
                sub_state: "running".into(),
                enabled: true,
                main_pid: Some(1234),
                memory_bytes: Some(16_777_216),
                description: Some("A high performance web server".into()),
            }],
            docker_containers: vec![],
            docker_compose_projects: vec![],
            packages: vec![PackageInfo {
                name: "nginx".into(),
                version: "1.24.0".into(),
                arch: Some("amd64".into()),
                manager: "apt".into(),
            }],
            listening_ports: vec![ListeningPortInfo {
                protocol: "tcp".into(),
                local_addr: "0.0.0.0".into(),
                local_port: 80,
                pid: Some(1234),
                process_name: Some("nginx".into()),
            }],
            hosts_content: Some("127.0.0.1 localhost\n".into()),
            time_sync: Some(TimeSyncInfo {
                timezone: "Europe/Warsaw".into(),
                ntp_enabled: true,
                ntp_synchronized: true,
                ntp_service: "systemd-timesyncd".into(),
                ntp_servers: vec!["0.pool.ntp.org".into(), "1.pool.ntp.org".into()],
                local_time: "2026-12-22 22:00:00 CET".into(),
            }),
        };

        let json = serde_json::to_string(&snap).expect("serialize snapshot");
        let parsed: InventorySnapshot = serde_json::from_str(&json).expect("deserialize snapshot");
        assert_eq!(parsed, snap);

        let report = ApplyReport {
            transaction_id: "tx-123".into(),
            manifest_name: "nginx-frontend".into(),
            node_id: "node-01".into(),
            status: ApplyStatus::Applied,
            changes: vec![ResourceChange {
                resource_type: "file".into(),
                resource_id: "/etc/nginx/sites-available/app.conf".into(),
                action: ChangeAction::Update,
                before: Some("old".into()),
                after: Some("new".into()),
                diff: Some("-old\n+new".into()),
            }],
            error: None,
            rollback_performed: false,
            rollback_error: None,
            started_at: Utc::now(),
            finished_at: Utc::now(),
        };
        let rjson = serde_json::to_string(&report).expect("serialize report");
        let rparsed: ApplyReport = serde_json::from_str(&rjson).expect("deserialize report");
        assert_eq!(rparsed, report);
    }

    #[test]
    fn drift_policy_and_status_parsing() {
        use std::str::FromStr;

        assert_eq!(DriftPolicy::from_str("alert").unwrap(), DriftPolicy::Alert);
        assert_eq!(DriftPolicy::from_str("ALERT").unwrap(), DriftPolicy::Alert);
        assert_eq!(
            DriftPolicy::from_str("auto_reconcile").unwrap(),
            DriftPolicy::AutoReconcile
        );
        assert_eq!(
            DriftPolicy::from_str("auto-reconcile").unwrap(),
            DriftPolicy::AutoReconcile
        );
        assert_eq!(DriftPolicy::Alert.as_str(), "alert");
        assert_eq!(DriftPolicy::AutoReconcile.as_str(), "auto_reconcile");
        assert!(matches!(
            DriftPolicy::from_str("invalid"),
            Err(CoreError::InvalidDriftPolicy(_))
        ));

        assert_eq!(
            DriftStatus::from_str("in_sync").unwrap(),
            DriftStatus::InSync
        );
        assert_eq!(
            DriftStatus::from_str("drifted").unwrap(),
            DriftStatus::Drifted
        );
        assert_eq!(
            DriftStatus::from_str("reconciled").unwrap(),
            DriftStatus::Reconciled
        );
        assert_eq!(DriftStatus::from_str("error").unwrap(), DriftStatus::Error);
        assert!(matches!(
            DriftStatus::from_str("unknown"),
            Err(CoreError::InvalidDriftStatus(_))
        ));
    }

    #[test]
    fn redact_secrets_and_diff_report() {
        let secrets = vec![
            "".to_string(),
            "ab".to_string(), // length < 3 must be ignored
            "super_secret".to_string(),
            "super_secret_token_999".to_string(),
        ];

        let input = "db_pass=super_secret_token_999; fallback=super_secret; short=ab";
        let redacted = redact_secrets(input, &secrets);
        assert_eq!(
            redacted,
            "db_pass=***REDACTED***; fallback=***REDACTED***; short=ab"
        );
        assert!(!redacted.contains("super_secret"));

        let mut report = DiffReport {
            manifest_name: "app".into(),
            node_id: "node-01".into(),
            has_changes: true,
            changes: vec![ResourceChange {
                resource_type: "file".into(),
                resource_id: "/etc/app/config.env".into(),
                action: ChangeAction::Update,
                before: Some("SECRET=super_secret".into()),
                after: Some("SECRET=super_secret_token_999".into()),
                diff: Some("-SECRET=super_secret\n+SECRET=super_secret_token_999".into()),
            }],
            generated_at: Utc::now(),
        };

        redact_diff_report(&mut report, &secrets);
        let ch = &report.changes[0];
        assert_eq!(ch.before.as_deref(), Some("SECRET=***REDACTED***"));
        assert_eq!(ch.after.as_deref(), Some("SECRET=***REDACTED***"));
        assert_eq!(
            ch.diff.as_deref(),
            Some("-SECRET=***REDACTED***\n+SECRET=***REDACTED***")
        );
    }

    #[test]
    fn to_teardown_manifest_reverses_resources_safely() {
        let manifest = parse_manifest_yaml(SAMPLE_MANIFEST_YAML).expect("valid manifest");

        let safe = manifest.to_teardown_manifest(false);
        assert_eq!(safe.name, "nginx-frontend-teardown");
        assert!(
            safe.packages.is_empty(),
            "packages should be skipped by default"
        );
        assert_eq!(safe.files.len(), 1);
        assert_eq!(safe.files[0].state, FileState::Absent);
        assert!(safe.files[0].content.is_none());
        assert!(safe.files[0].template.is_none());
        assert!(safe.files[0].validate_cmd.is_none());
        assert_eq!(safe.services[0].state, ServiceState::Stopped);
        assert_eq!(safe.services[0].enabled, Some(false));
        assert_eq!(safe.docker_compose[0].state, DockerComposeState::Down);

        let with_pkgs = manifest.to_teardown_manifest(true);
        assert_eq!(with_pkgs.packages.len(), 1);
        assert_eq!(with_pkgs.packages[0].name, "nginx");
        assert_eq!(with_pkgs.packages[0].state, PackageState::Absent);
    }
}
