mod cli;
mod client;
mod editor;
mod format;
mod manifest_loader;
mod tui;

use anyhow::{bail, Context, Result};
use clap::Parser;
use cli::{
    Cli, Commands, DriftCommands, FwCommands, ManifestCommands, NodeCommands, PkgCommands,
    SecretCommands, VarCommands,
};
use client::{connect_admin, ClientConnectionConfig};
use cm_proto::{
    AdminApplyManifestRequest, AdminDiffManifestRequest, BootstrapNodeRequest,
    DeleteManagedManifestRequest, DeleteNodeVariableRequest, DeleteSecretRequest, FetchLogsRequest,
    FirewallOperationRequest, GetInventoryRequest, GetNodeRequest, ListAuditLogsRequest,
    ListDriftEventsRequest, ListManagedManifestsRequest, ListNodeVariablesRequest,
    ListNodesRequest, ListSecretsRequest, PackageOperationRequest, PutManagedManifestRequest,
    RevokeNodeRequest, SetNodeVariableRequest, SetSecretRequest, TeardownManagedManifestRequest,
    TriggerDriftCheckRequest, UpgradeNodeRequest,
};
use manifest_loader::load_manifest_bundle;
use std::path::Path;

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    run(cli).await
}

struct ConnArgs {
    server: String,
    ca: Option<std::path::PathBuf>,
    cert: Option<std::path::PathBuf>,
    key: Option<std::path::PathBuf>,
    server_name: String,
}

async fn run(cli: Cli) -> Result<()> {
    let conn = ConnArgs {
        server: cli.server,
        ca: cli.ca,
        cert: cli.cert,
        key: cli.key,
        server_name: cli.server_name,
    };
    let json = cli.json;

    match cli.command {
        Commands::Node { action } => match action {
            NodeCommands::List { tags } => {
                let mut client = build_client(&conn).await?;
                let resp = client
                    .list_nodes(ListNodesRequest { filter_tags: tags })
                    .await
                    .context("ListNodes RPC failed")?
                    .into_inner();
                format::print_nodes_list(&resp.nodes, json);
            }
            NodeCommands::Status { node_id } => {
                let mut client = build_client(&conn).await?;
                let resp = client
                    .get_node(GetNodeRequest { node_id })
                    .await
                    .context("GetNode RPC failed")?
                    .into_inner();
                let node = resp
                    .node
                    .ok_or_else(|| anyhow::anyhow!("server returned empty node response"))?;
                format::print_node_status(&node, json);
            }
            NodeCommands::Bootstrap {
                host,
                user,
                ssh_key,
                port,
                tags,
                node_id,
                server_address,
            } => {
                let ssh_private_key_pem = std::fs::read_to_string(&ssh_key).with_context(|| {
                    format!("failed to read SSH private key: {}", ssh_key.display())
                })?;
                let mut client = build_client(&conn).await?;
                let resp = client
                    .bootstrap_node(BootstrapNodeRequest {
                        host,
                        port: u32::from(port),
                        username: user,
                        ssh_private_key_pem,
                        tags,
                        node_id: node_id.unwrap_or_default(),
                        server_address: server_address.unwrap_or_default(),
                    })
                    .await
                    .context("BootstrapNode RPC failed")?
                    .into_inner();
                format::print_bootstrap_result(&resp, json);
                if !resp.success {
                    bail!("node bootstrap failed: {}", resp.message);
                }
            }
            NodeCommands::Revoke { node_id, reason } => {
                let mut client = build_client(&conn).await?;
                let resp = client
                    .revoke_node(RevokeNodeRequest {
                        node_id: node_id.clone(),
                        reason,
                    })
                    .await
                    .context("RevokeNode RPC failed")?
                    .into_inner();
                format::print_revoke_result(&node_id, &resp, json);
                if !resp.success {
                    bail!("node revocation failed: {}", resp.message);
                }
            }
            NodeCommands::Upgrade { node_id } => {
                let mut client = build_client(&conn).await?;
                let resp = client
                    .upgrade_node(UpgradeNodeRequest {
                        node_id: node_id.unwrap_or_default(),
                    })
                    .await
                    .context("UpgradeNode RPC failed")?
                    .into_inner();
                format::print_upgrade_results(&resp, json);
                if resp.results.iter().any(|r| !r.upgraded && !r.up_to_date) {
                    bail!("agent upgrade failed on one or more nodes");
                }
            }
        },

        Commands::Inventory {
            node_id,
            refresh,
            packages,
        } => {
            let mut client = build_client(&conn).await?;
            let resp = client
                .get_inventory(GetInventoryRequest { node_id, refresh })
                .await
                .context("GetInventory RPC failed")?
                .into_inner();
            format::print_inventory(&resp, packages, json);
        }

        Commands::Diff {
            manifest,
            nodes,
            vars,
        } => {
            let bundle = load_manifest_bundle(&manifest, &vars)?;
            let mut client = build_client(&conn).await?;
            let resp = client
                .diff_manifest(AdminDiffManifestRequest {
                    manifest_yaml: bundle.manifest_yaml,
                    template_files: bundle.template_files,
                    variables: bundle.variables,
                    target_node_ids: nodes,
                })
                .await
                .context("DiffManifest RPC failed")?
                .into_inner();
            format::print_diff_results(&resp.results, json);
            if resp.results.iter().any(|r| !r.success) {
                bail!("diff failed on one or more nodes");
            }
        }

        Commands::Apply {
            manifest,
            nodes,
            dry_run,
            vars,
        } => {
            let bundle = load_manifest_bundle(&manifest, &vars)?;
            let mut client = build_client(&conn).await?;
            let resp = client
                .apply_manifest(AdminApplyManifestRequest {
                    manifest_yaml: bundle.manifest_yaml,
                    template_files: bundle.template_files,
                    variables: bundle.variables,
                    target_node_ids: nodes,
                    dry_run,
                })
                .await
                .context("ApplyManifest RPC failed")?
                .into_inner();
            format::print_apply_results(&resp.results, json);
            if resp.results.iter().any(|r| !r.success) {
                bail!("apply failed on one or more nodes");
            }
        }

        Commands::Audit { node, limit } => {
            let mut client = build_client(&conn).await?;
            let resp = client
                .list_audit_logs(ListAuditLogsRequest {
                    node_id: node.unwrap_or_default(),
                    limit,
                })
                .await
                .context("ListAuditLogs RPC failed")?
                .into_inner();
            format::print_audit_logs(&resp.entries, json);
        }

        Commands::Secret { action } => match action {
            SecretCommands::Set { name, value, node } => {
                let node_id = node.unwrap_or_default();
                let mut client = build_client(&conn).await?;
                let resp = client
                    .set_secret(SetSecretRequest {
                        name: name.clone(),
                        value,
                        node_id: node_id.clone(),
                    })
                    .await
                    .context("SetSecret RPC failed")?
                    .into_inner();
                format::print_secret_mutation(
                    "set",
                    &name,
                    &node_id,
                    resp.success,
                    &resp.message,
                    json,
                );
                if !resp.success {
                    bail!("secret set failed: {}", resp.message);
                }
            }
            SecretCommands::List { node } => {
                let mut client = build_client(&conn).await?;
                let resp = client
                    .list_secrets(ListSecretsRequest {
                        node_id: node.unwrap_or_default(),
                    })
                    .await
                    .context("ListSecrets RPC failed")?
                    .into_inner();
                format::print_secrets_list(&resp.secrets, json);
            }
            SecretCommands::Delete { name, node } => {
                let node_id = node.unwrap_or_default();
                let mut client = build_client(&conn).await?;
                let resp = client
                    .delete_secret(DeleteSecretRequest {
                        name: name.clone(),
                        node_id: node_id.clone(),
                    })
                    .await
                    .context("DeleteSecret RPC failed")?
                    .into_inner();
                format::print_secret_mutation(
                    "delete",
                    &name,
                    &node_id,
                    resp.success,
                    &resp.message,
                    json,
                );
                if !resp.success {
                    bail!("secret delete failed: {}", resp.message);
                }
            }
        },

        Commands::Var { action } => match action {
            VarCommands::Set {
                node_id,
                key,
                value,
            } => {
                let mut client = build_client(&conn).await?;
                let resp = client
                    .set_node_variable(SetNodeVariableRequest {
                        node_id: node_id.clone(),
                        key: key.clone(),
                        value,
                    })
                    .await
                    .context("SetNodeVariable RPC failed")?
                    .into_inner();
                format::print_var_mutation(
                    "set",
                    &node_id,
                    &key,
                    resp.success,
                    &resp.message,
                    json,
                );
                if !resp.success {
                    bail!("variable set failed: {}", resp.message);
                }
            }
            VarCommands::List { node_id } => {
                let mut client = build_client(&conn).await?;
                let resp = client
                    .list_node_variables(ListNodeVariablesRequest { node_id })
                    .await
                    .context("ListNodeVariables RPC failed")?
                    .into_inner();
                format::print_node_vars_list(&resp.variables, json);
            }
            VarCommands::Delete { node_id, key } => {
                let mut client = build_client(&conn).await?;
                let resp = client
                    .delete_node_variable(DeleteNodeVariableRequest {
                        node_id: node_id.clone(),
                        key: key.clone(),
                    })
                    .await
                    .context("DeleteNodeVariable RPC failed")?
                    .into_inner();
                format::print_var_mutation(
                    "delete",
                    &node_id,
                    &key,
                    resp.success,
                    &resp.message,
                    json,
                );
                if !resp.success {
                    bail!("variable delete failed: {}", resp.message);
                }
            }
        },

        Commands::Manifest { action } => match action {
            ManifestCommands::Register {
                manifest,
                policy,
                interval,
                disabled,
            } => {
                let bundle = load_manifest_bundle(&manifest, &[])?;
                let mut client = build_client(&conn).await?;
                let resp = client
                    .put_managed_manifest(PutManagedManifestRequest {
                        manifest_yaml: bundle.manifest_yaml,
                        template_files: bundle.template_files,
                        drift_policy: policy,
                        check_interval_secs: interval,
                        enabled: !disabled,
                    })
                    .await
                    .context("PutManagedManifest RPC failed")?
                    .into_inner();
                format::print_manifest_register_result(&resp, json);
                if !resp.success {
                    bail!("manifest register failed: {}", resp.message);
                }
            }
            ManifestCommands::List => {
                let mut client = build_client(&conn).await?;
                let resp = client
                    .list_managed_manifests(ListManagedManifestsRequest {})
                    .await
                    .context("ListManagedManifests RPC failed")?
                    .into_inner();
                format::print_managed_manifests_list(&resp.manifests, json);
            }
            ManifestCommands::Delete { name } => {
                let mut client = build_client(&conn).await?;
                let resp = client
                    .delete_managed_manifest(DeleteManagedManifestRequest { name: name.clone() })
                    .await
                    .context("DeleteManagedManifest RPC failed")?
                    .into_inner();
                format::print_manifest_delete_result(&name, &resp, json);
                if !resp.success {
                    bail!("manifest delete failed: {}", resp.message);
                }
            }
            ManifestCommands::Teardown {
                name,
                nodes,
                remove_packages,
                keep_manifest,
            } => {
                let mut client = build_client(&conn).await?;
                let resp = client
                    .teardown_managed_manifest(TeardownManagedManifestRequest {
                        name,
                        target_node_ids: nodes,
                        remove_packages,
                        delete_after: !keep_manifest,
                    })
                    .await
                    .context("TeardownManagedManifest RPC failed")?
                    .into_inner();
                format::print_manifest_teardown_result(&resp, json);
                if resp.results.iter().any(|r| !r.success) {
                    bail!("manifest teardown failed on one or more nodes");
                }
            }
        },

        Commands::Drift { action } => match action {
            DriftCommands::List { node, limit } => {
                let mut client = build_client(&conn).await?;
                let resp = client
                    .list_drift_events(ListDriftEventsRequest {
                        node_id: node.unwrap_or_default(),
                        limit,
                    })
                    .await
                    .context("ListDriftEvents RPC failed")?
                    .into_inner();
                format::print_drift_events(&resp.events, json);
            }
            DriftCommands::Check { node } => {
                let mut client = build_client(&conn).await?;
                let resp = client
                    .trigger_drift_check(TriggerDriftCheckRequest {
                        node_id: node.unwrap_or_default(),
                    })
                    .await
                    .context("TriggerDriftCheck RPC failed")?
                    .into_inner();
                format::print_drift_events(&resp.events, json);
            }
        },

        Commands::Tui { refresh_secs } => {
            let client = build_client(&conn).await?;
            tui::run_tui(client, conn.server, refresh_secs).await?;
        }

        Commands::Logs {
            node_id,
            service,
            container,
            compose,
            tail,
            working_dir,
        } => {
            let (source_type, target) = if let Some(svc) = service {
                ("systemd".to_string(), svc)
            } else if let Some(ctr) = container {
                ("docker".to_string(), ctr)
            } else if let Some(cmp) = compose {
                ("compose".to_string(), cmp)
            } else {
                bail!("one of --service, --container, or --compose must be specified");
            };

            let mut client = build_client(&conn).await?;
            let resp = client
                .fetch_logs(FetchLogsRequest {
                    node_id,
                    source_type,
                    target,
                    tail_lines: tail,
                    working_dir: working_dir.unwrap_or_default(),
                })
                .await
                .context("FetchLogs RPC failed")?
                .into_inner();
            format::print_logs(&resp, json);
            if !resp.success {
                bail!("fetch logs failed: {}", resp.error_message);
            }
        }

        Commands::Pkg { action } => {
            let (node_id, operation, package_manager, query) = match action {
                PkgCommands::Search {
                    node_id,
                    query,
                    manager,
                } => (node_id, "search", manager, query),
                PkgCommands::Install {
                    node_id,
                    package,
                    manager,
                } => (node_id, "install", manager, package),
                PkgCommands::Remove {
                    node_id,
                    package,
                    manager,
                } => (node_id, "remove", manager, package),
                PkgCommands::Update { node_id, manager } => {
                    (node_id, "update_cache", manager, String::new())
                }
                PkgCommands::Upgrade { node_id, manager } => {
                    (node_id, "upgrade_all", manager, String::new())
                }
            };

            let mut client = build_client(&conn).await?;
            let resp = client
                .package_operation(PackageOperationRequest {
                    node_id,
                    operation: operation.to_string(),
                    package_manager,
                    query,
                })
                .await
                .context("PackageOperation RPC failed")?
                .into_inner();
            format::print_package_operation_result(operation, &resp, json);
            if !resp.success {
                bail!(
                    "package operation '{}' failed: {}",
                    operation,
                    resp.error_message
                );
            }
        }

        Commands::Fw { action } => {
            let (operation, req) = match action {
                FwCommands::Status { node_id, backend } => (
                    "status",
                    FirewallOperationRequest {
                        node_id,
                        operation: "status".to_string(),
                        backend,
                        port: String::new(),
                        protocol: String::new(),
                        action: String::new(),
                        from_ip: String::new(),
                        comment: String::new(),
                        rule_id: String::new(),
                    },
                ),
                FwCommands::Enable { node_id, backend } => (
                    "enable",
                    FirewallOperationRequest {
                        node_id,
                        operation: "enable".to_string(),
                        backend,
                        port: String::new(),
                        protocol: String::new(),
                        action: String::new(),
                        from_ip: String::new(),
                        comment: String::new(),
                        rule_id: String::new(),
                    },
                ),
                FwCommands::Disable { node_id, backend } => (
                    "disable",
                    FirewallOperationRequest {
                        node_id,
                        operation: "disable".to_string(),
                        backend,
                        port: String::new(),
                        protocol: String::new(),
                        action: String::new(),
                        from_ip: String::new(),
                        comment: String::new(),
                        rule_id: String::new(),
                    },
                ),
                FwCommands::Allow {
                    node_id,
                    port,
                    proto,
                    from,
                    comment,
                    backend,
                } => (
                    "add_rule",
                    FirewallOperationRequest {
                        node_id,
                        operation: "add_rule".to_string(),
                        backend,
                        port,
                        protocol: proto,
                        action: "allow".to_string(),
                        from_ip: from.unwrap_or_default(),
                        comment: comment.unwrap_or_default(),
                        rule_id: String::new(),
                    },
                ),
                FwCommands::Deny {
                    node_id,
                    port,
                    proto,
                    from,
                    comment,
                    backend,
                } => (
                    "add_rule",
                    FirewallOperationRequest {
                        node_id,
                        operation: "add_rule".to_string(),
                        backend,
                        port,
                        protocol: proto,
                        action: "deny".to_string(),
                        from_ip: from.unwrap_or_default(),
                        comment: comment.unwrap_or_default(),
                        rule_id: String::new(),
                    },
                ),
                FwCommands::Delete {
                    node_id,
                    rule_id,
                    backend,
                } => (
                    "delete_rule",
                    FirewallOperationRequest {
                        node_id,
                        operation: "delete_rule".to_string(),
                        backend,
                        port: String::new(),
                        protocol: String::new(),
                        action: String::new(),
                        from_ip: String::new(),
                        comment: String::new(),
                        rule_id,
                    },
                ),
                FwCommands::Reload { node_id, backend } => (
                    "reload",
                    FirewallOperationRequest {
                        node_id,
                        operation: "reload".to_string(),
                        backend,
                        port: String::new(),
                        protocol: String::new(),
                        action: String::new(),
                        from_ip: String::new(),
                        comment: String::new(),
                        rule_id: String::new(),
                    },
                ),
            };

            let mut client = build_client(&conn).await?;
            let resp = client
                .firewall_operation(req)
                .await
                .context("FirewallOperation RPC failed")?
                .into_inner();
            format::print_firewall_operation_result(operation, &resp, json);
            if !resp.success {
                bail!(
                    "firewall operation '{}' failed: {}",
                    operation,
                    resp.error_message
                );
            }
        }

        Commands::Guide => {
            print!("{}", GUIDE_TEXT);
        }
    }

    Ok(())
}

const GUIDE_TEXT: &str = r#"================================================================================
ConfigManager (`cmctl`) — YAML Configuration & Operations Guide
================================================================================

1. YAML MANIFEST STRUCTURE
--------------------------
Every manifest declares the desired state for matching Linux nodes:

  name: stack-nginx
  targets:
    tags:
      - role:web            # Match nodes having ALL listed tags (empty = all)
    node_ids: []            # Optional explicit node IDs

  variables:                # Default template variables (overridden by node vars & --var)
    listen_port: 80
    server_name: "_"

  packages:
    - name: nginx
      state: present        # present | absent
      manager: auto         # auto | apt | dnf | pacman (optional)

  files:
    - path: /etc/nginx/conf.d/app.conf
      state: present        # present (default) | absent (deletes file)
      content: |            # Inline content (or use `template: relative/path.j2`)
        server {
            listen {{ listen_port }};
            server_name {{ server_name }};
            add_header X-Api-Key "{{ secrets.api_token }}";
        }
      owner: root:root
      mode: "0644"
      validate_cmd: "nginx -t"   # Runs before committing; triggers rollback on failure
      notify_service: nginx      # Reloads/restarts systemd unit when file changes

  services:
    - name: nginx
      enabled: true         # Enable/disable unit on boot
      state: running        # running | stopped | restarted | reloaded

  docker_compose:
    - project: app-stack
      path: /opt/stacks/app/docker-compose.yml
      state: up             # up | down
      content: |
        services:
          web:
            image: nginx:alpine
            restart: unless-stopped

2. ENCRYPTED SECRETS & PER-NODE VARIABLES
-----------------------------------------
- Secrets are encrypted at rest (AES-256-GCM) on the Control Plane and never
  returned in plaintext via list RPCs. Reference them in files/templates as:
      {{ secrets.<name> }}
  Node-scoped secrets override global secrets of the same name.
- Per-node variables customize shared manifests per host:
      {{ <key> }}
  Precedence (lowest -> highest): manifest `variables:` -> node vars -> `--var`.

3. DRIFT DETECTION, ROLLBACK & TEARDOWN
---------------------------------------
- Continuous Drift: Register manifests with `--policy alert` or
  `--policy auto_reconcile` and `--interval <secs>`.
- Transactional Rollback: Before mutating files, the agent snapshots originals.
  If `validate_cmd`, service restart, or Compose deployment fails, the agent
  automatically restores previous file contents and reloads notified services.
- Teardown / Destroy: Reverses a managed manifest on target nodes — stops &
  disables services, brings down Docker Compose stacks, removes managed files,
  optionally uninstalls packages (`--remove-packages`), and deletes the saved
  manifest from the Control Plane (unless `--keep-manifest` is passed).

4. CLI COMMAND CHEATSHEET
-------------------------
  # Nodes & OTA Upgrades
  cmctl node list [--tag role:web]
  cmctl node status <node-id>
  cmctl node bootstrap <host> --user root --ssh-key ~/.ssh/id_ed25519 --tag role:web
  cmctl node upgrade [node-id]
  cmctl node revoke <node-id> --reason "decommissioned"

  # Inventory & Live Logs
  cmctl inventory <node-id> [--refresh] [--packages]
  cmctl logs <node-id> --service nginx --tail 200
  cmctl logs <node-id> --container <name> | --compose <project>

  # Packages & Firewall
  cmctl pkg search <node-id> nginx [--manager apt|dnf|pacman|auto]
  cmctl pkg install|remove <node-id> <pkg>
  cmctl pkg update|upgrade <node-id>
  cmctl fw status|enable|disable|reload <node-id> [--backend ufw|firewalld|iptables]
  cmctl fw allow|deny <node-id> 443 --proto tcp --from 10.0.0.0/8 --comment "HTTPS"
  cmctl fw delete <node-id> <rule-id>

  # Secrets & Node Variables
  cmctl secret set <name> <value> [--node <node-id>]
  cmctl secret list|delete ...
  cmctl var set <node-id> <key> <value>
  cmctl var list|delete <node-id> [key]

  # Manifests, Drift, Diff, Apply & Teardown
  cmctl diff <manifest.yaml> [--node <id>] [--var k=v]
  cmctl apply <manifest.yaml> [--node <id>] [--dry-run] [--var k=v]
  cmctl manifest register <manifest.yaml> --policy auto_reconcile --interval 60
  cmctl manifest list
  cmctl manifest teardown <name> [--node <id>] [--remove-packages] [--keep-manifest]
  cmctl manifest delete <name>
  cmctl drift list|check [--node <id>]
  cmctl audit [--node <id>] [--limit 50]

  # Interactive Terminal UI
  cmctl tui [--refresh-secs 5]        (Press '?' or F1 inside TUI for Help)
"#;

async fn build_client(
    conn: &ConnArgs,
) -> Result<cm_proto::admin_service_client::AdminServiceClient<tonic::transport::Channel>> {
    let ca_path = require_path(conn.ca.as_deref(), "--ca", "CM_CA")?;
    let cert_path = require_path(conn.cert.as_deref(), "--cert", "CM_CERT")?;
    let key_path = require_path(conn.key.as_deref(), "--key", "CM_KEY")?;

    connect_admin(ClientConnectionConfig {
        server_url: &conn.server,
        ca_path,
        cert_path,
        key_path,
        server_name: &conn.server_name,
    })
    .await
}

fn require_path<'a>(path: Option<&'a Path>, flag: &str, env_var: &str) -> Result<&'a Path> {
    path.ok_or_else(|| {
        anyhow::anyhow!(
            "missing required mTLS credential: pass {} <PATH> or set environment variable {}",
            flag,
            env_var
        )
    })
}
