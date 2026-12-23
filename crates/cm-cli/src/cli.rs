use clap::{ArgGroup, Parser, Subcommand};
use std::path::PathBuf;

/// ConfigManager administrative CLI (`cmctl`) — manages Linux nodes over strict mTLS 1.3.
#[derive(Debug, Parser)]
#[command(
    name = "cmctl",
    version,
    about,
    propagate_version = true,
    after_help = "Run 'cmctl guide' for a full YAML configuration and usage cheatsheet."
)]
pub struct Cli {
    /// Control plane AdminService gRPC endpoint URL
    #[arg(
        long,
        global = true,
        env = "CM_SERVER",
        default_value = "https://127.0.0.1:8443"
    )]
    pub server: String,

    /// Path to CA certificate chain PEM file
    #[arg(long, global = true, env = "CM_CA")]
    pub ca: Option<PathBuf>,

    /// Path to admin client certificate PEM file
    #[arg(long, global = true, env = "CM_CERT")]
    pub cert: Option<PathBuf>,

    /// Path to admin client private key PEM file
    #[arg(long, global = true, env = "CM_KEY")]
    pub key: Option<PathBuf>,

    /// TLS SNI / server DNS name to verify against the server certificate
    #[arg(
        long,
        global = true,
        env = "CM_SERVER_NAME",
        default_value = "localhost"
    )]
    pub server_name: String,

    /// Output raw JSON instead of human-readable tables
    #[arg(long, global = true, default_value_t = false)]
    pub json: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Manage enrolled and pending Linux nodes
    Node {
        #[command(subcommand)]
        action: NodeCommands,
    },

    /// Inspect live or cached system inventory of a managed node
    Inventory {
        /// Target node ID
        node_id: String,

        /// Request a fresh inventory snapshot from the agent instead of cached state
        #[arg(long, default_value_t = false)]
        refresh: bool,

        /// Print full package list instead of a summary
        #[arg(long, default_value_t = false)]
        packages: bool,
    },

    /// Validate a manifest locally and compute a dry-run diff on target node(s)
    Diff {
        /// Path to YAML manifest file
        manifest: PathBuf,

        /// Optional target node ID(s) (repeatable; overrides manifest target selector)
        #[arg(long = "node")]
        nodes: Vec<String>,

        /// Extra template variable overrides in key=value format
        #[arg(long = "var")]
        vars: Vec<String>,
    },

    /// Validate a manifest locally and apply it transactionally to target node(s)
    Apply {
        /// Path to YAML manifest file
        manifest: PathBuf,

        /// Optional target node ID(s) (repeatable; overrides manifest target selector)
        #[arg(long = "node")]
        nodes: Vec<String>,

        /// Perform a server/agent dry-run without mutating system state
        #[arg(long, default_value_t = false)]
        dry_run: bool,

        /// Extra template variable overrides in key=value format
        #[arg(long = "var")]
        vars: Vec<String>,
    },

    /// Display control plane audit log entries
    Audit {
        /// Optional node ID filter
        #[arg(long)]
        node: Option<String>,

        /// Maximum number of audit entries to return
        #[arg(long, default_value_t = 50)]
        limit: u32,
    },

    /// Manage encrypted secrets (global or node-scoped)
    Secret {
        #[command(subcommand)]
        action: SecretCommands,
    },

    /// Manage per-node template variables
    Var {
        #[command(subcommand)]
        action: VarCommands,
    },

    /// Manage registered manifests for continuous drift detection & reconciliation
    Manifest {
        #[command(subcommand)]
        action: ManifestCommands,
    },

    /// Inspect drift events and trigger live drift checks
    Drift {
        #[command(subcommand)]
        action: DriftCommands,
    },

    /// Launch interactive terminal UI dashboard
    Tui {
        /// Auto-refresh interval in seconds
        #[arg(long, default_value_t = 5)]
        refresh_secs: u64,
    },

    /// Fetch live logs from a systemd service, Docker container, or Docker Compose project
    #[command(group(
        ArgGroup::new("log_source")
            .required(true)
            .args(["service", "container", "compose"])
    ))]
    Logs {
        /// Target node ID
        node_id: String,

        /// Systemd unit name (e.g. nginx or nginx.service)
        #[arg(long)]
        service: Option<String>,

        /// Docker container name or ID
        #[arg(long)]
        container: Option<String>,

        /// Docker Compose project name
        #[arg(long)]
        compose: Option<String>,

        /// Number of trailing log lines to fetch
        #[arg(long, default_value_t = 200)]
        tail: u32,

        /// Optional working directory for Docker Compose projects
        #[arg(long)]
        working_dir: Option<String>,
    },

    /// Search, install, remove, and update packages on managed nodes
    Pkg {
        #[command(subcommand)]
        action: PkgCommands,
    },

    /// Manage host firewalls (ufw / firewalld / iptables) on managed nodes
    Fw {
        #[command(subcommand)]
        action: FwCommands,
    },

    /// Print an offline YAML manifest configuration guide and CLI cheatsheet
    Guide,
}

#[derive(Debug, Subcommand)]
pub enum NodeCommands {
    /// List all registered nodes
    List {
        /// Filter by tag(s) (repeatable)
        #[arg(long = "tag")]
        tags: Vec<String>,
    },

    /// Show detailed status of a single node
    Status {
        /// Node ID
        node_id: String,
    },

    /// Bootstrap a remote Linux host over SSH (uploads static agent, enrolls mTLS cert)
    Bootstrap {
        /// Remote SSH host or IP address
        host: String,

        /// SSH username (typically root or sudo-capable user)
        #[arg(long)]
        user: String,

        /// Path to SSH private key PEM/OpenSSH file
        #[arg(long)]
        ssh_key: PathBuf,

        /// SSH port
        #[arg(long, default_value_t = 22)]
        port: u16,

        /// Node tags in key=val or role:web format (repeatable)
        #[arg(long = "tag")]
        tags: Vec<String>,

        /// Optional explicit node ID (auto-generated by server if omitted)
        #[arg(long)]
        node_id: Option<String>,

        /// Control plane address reachable by the remote agent (defaults to server setting)
        #[arg(long)]
        server_address: Option<String>,
    },

    /// Revoke a node's mTLS certificate and disconnect it
    Revoke {
        /// Node ID to revoke
        node_id: String,

        /// Human-readable revocation reason recorded in audit logs
        #[arg(long, default_value = "revoked by administrator")]
        reason: String,
    },

    /// Push an OTA agent binary upgrade to one node or all outdated online nodes
    Upgrade {
        #[arg(help = "Target node ID (omit to upgrade all outdated online nodes)")]
        node_id: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum SecretCommands {
    /// Store or update an encrypted secret (global if --node is omitted)
    Set {
        /// Secret name (referenced in templates as {{ secrets.<name> }})
        name: String,

        /// Secret value (encrypted at rest by the control plane)
        value: String,

        /// Optional node ID to scope this secret to a specific node
        #[arg(long)]
        node: Option<String>,
    },

    /// List secret metadata (never prints secret values)
    List {
        /// Optional node ID filter
        #[arg(long)]
        node: Option<String>,
    },

    /// Delete an encrypted secret
    Delete {
        /// Secret name
        name: String,

        /// Optional node ID if deleting a node-scoped secret
        #[arg(long)]
        node: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum VarCommands {
    /// Set a per-node template variable
    Set {
        /// Target node ID
        node_id: String,

        /// Variable key
        #[arg(id = "var_key", value_name = "KEY")]
        key: String,

        /// Variable value
        value: String,
    },

    /// List template variables for a node
    List {
        /// Target node ID
        node_id: String,
    },

    /// Delete a per-node template variable
    Delete {
        /// Target node ID
        node_id: String,

        /// Variable key
        #[arg(id = "var_key", value_name = "KEY")]
        key: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum ManifestCommands {
    /// Register or update a managed manifest for continuous drift monitoring
    Register {
        /// Path to YAML manifest file
        manifest: PathBuf,

        /// Drift policy: "alert" or "auto_reconcile"
        #[arg(long, default_value = "alert", value_parser = ["alert", "auto_reconcile"])]
        policy: String,

        /// Drift check interval in seconds
        #[arg(long, default_value_t = 60)]
        interval: u64,

        /// Register the manifest in disabled state
        #[arg(long, default_value_t = false)]
        disabled: bool,
    },

    /// List all registered managed manifests
    List,

    /// Delete a registered managed manifest by name
    Delete {
        /// Manifest name
        name: String,
    },

    /// Tear down (destroy) resources declared by a managed manifest on target nodes
    Teardown {
        /// Managed manifest name
        name: String,

        /// Optional target node ID(s) (repeatable; all matching online nodes if omitted)
        #[arg(long = "node")]
        nodes: Vec<String>,

        /// Also uninstall packages declared in the manifest (disabled by default for safety)
        #[arg(long, default_value_t = false)]
        remove_packages: bool,

        /// Keep the managed manifest registered in the Control Plane after teardown
        #[arg(long, default_value_t = false)]
        keep_manifest: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum DriftCommands {
    /// List recent drift detection events
    List {
        /// Optional node ID filter
        #[arg(long)]
        node: Option<String>,

        /// Maximum number of drift events to return
        #[arg(long, default_value_t = 50)]
        limit: u32,
    },

    /// Trigger an immediate drift check across all nodes or a specific node
    Check {
        /// Optional node ID to check (all eligible nodes if omitted)
        #[arg(long)]
        node: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum PkgCommands {
    /// Search remote package repositories on a node
    Search {
        /// Target node ID
        node_id: String,

        /// Package search query
        query: String,

        /// Package manager to use: auto, apt, dnf, or pacman
        #[arg(long, default_value = "auto", value_parser = ["auto", "apt", "dnf", "pacman"])]
        manager: String,
    },

    /// Install a package on a node
    Install {
        /// Target node ID
        node_id: String,

        /// Package name to install
        package: String,

        /// Package manager to use: auto, apt, dnf, or pacman
        #[arg(long, default_value = "auto", value_parser = ["auto", "apt", "dnf", "pacman"])]
        manager: String,
    },

    /// Remove a package from a node
    Remove {
        /// Target node ID
        node_id: String,

        /// Package name to remove
        package: String,

        /// Package manager to use: auto, apt, dnf, or pacman
        #[arg(long, default_value = "auto", value_parser = ["auto", "apt", "dnf", "pacman"])]
        manager: String,
    },

    /// Update the package repository metadata cache on a node
    Update {
        /// Target node ID
        node_id: String,

        /// Package manager to use: auto, apt, dnf, or pacman
        #[arg(long, default_value = "auto", value_parser = ["auto", "apt", "dnf", "pacman"])]
        manager: String,
    },

    /// Upgrade all installed packages on a node
    Upgrade {
        /// Target node ID
        node_id: String,

        /// Package manager to use: auto, apt, dnf, or pacman
        #[arg(long, default_value = "auto", value_parser = ["auto", "apt", "dnf", "pacman"])]
        manager: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum FwCommands {
    /// Show firewall status and active rules on a node
    Status {
        /// Target node ID
        node_id: String,

        /// Firewall backend to use: auto, ufw, firewalld, or iptables
        #[arg(long, default_value = "auto", value_parser = ["auto", "ufw", "firewalld", "iptables"])]
        backend: String,
    },

    /// Enable the firewall on a node
    Enable {
        /// Target node ID
        node_id: String,

        /// Firewall backend to use: auto, ufw, firewalld, or iptables
        #[arg(long, default_value = "auto", value_parser = ["auto", "ufw", "firewalld", "iptables"])]
        backend: String,
    },

    /// Disable the firewall on a node
    Disable {
        /// Target node ID
        node_id: String,

        /// Firewall backend to use: auto, ufw, firewalld, or iptables
        #[arg(long, default_value = "auto", value_parser = ["auto", "ufw", "firewalld", "iptables"])]
        backend: String,
    },

    /// Allow incoming traffic on a port or port range
    Allow {
        /// Target node ID
        node_id: String,

        /// Port number or range (e.g. 80, 443, 8000:8100)
        port: String,

        /// Protocol: tcp, udp, or any
        #[arg(long, default_value = "tcp", value_parser = ["tcp", "udp", "any"])]
        proto: String,

        /// Optional source IP or CIDR restriction (e.g. 10.0.0.0/8)
        #[arg(long)]
        from: Option<String>,

        /// Optional rule comment
        #[arg(long)]
        comment: Option<String>,

        /// Firewall backend to use: auto, ufw, firewalld, or iptables
        #[arg(long, default_value = "auto", value_parser = ["auto", "ufw", "firewalld", "iptables"])]
        backend: String,
    },

    /// Deny incoming traffic on a port or port range
    Deny {
        /// Target node ID
        node_id: String,

        /// Port number or range (e.g. 23, 3306)
        port: String,

        /// Protocol: tcp, udp, or any
        #[arg(long, default_value = "tcp", value_parser = ["tcp", "udp", "any"])]
        proto: String,

        /// Optional source IP or CIDR restriction (e.g. 192.168.1.50)
        #[arg(long)]
        from: Option<String>,

        /// Optional rule comment
        #[arg(long)]
        comment: Option<String>,

        /// Firewall backend to use: auto, ufw, firewalld, or iptables
        #[arg(long, default_value = "auto", value_parser = ["auto", "ufw", "firewalld", "iptables"])]
        backend: String,
    },

    /// Delete a firewall rule by ID
    Delete {
        /// Target node ID
        node_id: String,

        /// Rule ID (as shown by `cmctl fw status`)
        rule_id: String,

        /// Firewall backend to use: auto, ufw, firewalld, or iptables
        #[arg(long, default_value = "auto", value_parser = ["auto", "ufw", "firewalld", "iptables"])]
        backend: String,
    },

    /// Reload firewall rules on a node
    Reload {
        /// Target node ID
        node_id: String,

        /// Firewall backend to use: auto, ufw, firewalld, or iptables
        #[arg(long, default_value = "auto", value_parser = ["auto", "ufw", "firewalld", "iptables"])]
        backend: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn parse_node_list_and_global_flags() {
        let cli = Cli::try_parse_from([
            "cmctl",
            "--server",
            "https://cm.example.com:8443",
            "--ca",
            "/etc/cm/ca.pem",
            "--cert",
            "/etc/cm/admin.pem",
            "--key",
            "/etc/cm/admin-key.pem",
            "--server-name",
            "cm.example.com",
            "--json",
            "node",
            "list",
            "--tag",
            "role:web",
            "--tag",
            "env:prod",
        ])
        .expect("parse node list");

        assert_eq!(cli.server, "https://cm.example.com:8443");
        assert_eq!(cli.ca, Some(PathBuf::from("/etc/cm/ca.pem")));
        assert_eq!(cli.cert, Some(PathBuf::from("/etc/cm/admin.pem")));
        assert_eq!(cli.key, Some(PathBuf::from("/etc/cm/admin-key.pem")));
        assert_eq!(cli.server_name, "cm.example.com");
        assert!(cli.json);

        match cli.command {
            Commands::Node {
                action: NodeCommands::List { tags },
            } => {
                assert_eq!(tags, vec!["role:web", "env:prod"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn parse_node_status() {
        let cli =
            Cli::try_parse_from(["cmctl", "node", "status", "node-web-01"]).expect("node status");
        match cli.command {
            Commands::Node {
                action: NodeCommands::Status { node_id },
            } => assert_eq!(node_id, "node-web-01"),
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn parse_node_bootstrap() {
        let cli = Cli::try_parse_from([
            "cmctl",
            "node",
            "bootstrap",
            "10.0.1.25",
            "--user",
            "root",
            "--ssh-key",
            "/home/ops/.ssh/id_ed25519",
            "--port",
            "2222",
            "--tag",
            "role=web",
            "--tag",
            "env=staging",
            "--node-id",
            "web-staging-01",
            "--server-address",
            "https://10.0.0.1:8443",
        ])
        .expect("node bootstrap");

        match cli.command {
            Commands::Node {
                action:
                    NodeCommands::Bootstrap {
                        host,
                        user,
                        ssh_key,
                        port,
                        tags,
                        node_id,
                        server_address,
                    },
            } => {
                assert_eq!(host, "10.0.1.25");
                assert_eq!(user, "root");
                assert_eq!(ssh_key, PathBuf::from("/home/ops/.ssh/id_ed25519"));
                assert_eq!(port, 2222);
                assert_eq!(tags, vec!["role=web", "env=staging"]);
                assert_eq!(node_id.as_deref(), Some("web-staging-01"));
                assert_eq!(server_address.as_deref(), Some("https://10.0.0.1:8443"));
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn parse_node_revoke() {
        let cli = Cli::try_parse_from([
            "cmctl",
            "node",
            "revoke",
            "node-old-01",
            "--reason",
            "decommissioned",
        ])
        .expect("node revoke");

        match cli.command {
            Commands::Node {
                action: NodeCommands::Revoke { node_id, reason },
            } => {
                assert_eq!(node_id, "node-old-01");
                assert_eq!(reason, "decommissioned");
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn parse_node_upgrade() {
        let all_cli = Cli::try_parse_from(["cmctl", "node", "upgrade"]).expect("node upgrade all");
        match all_cli.command {
            Commands::Node {
                action: NodeCommands::Upgrade { node_id },
            } => assert_eq!(node_id, None),
            other => panic!("unexpected command: {other:?}"),
        }

        let single_cli = Cli::try_parse_from(["cmctl", "node", "upgrade", "node-01"])
            .expect("node upgrade single");
        match single_cli.command {
            Commands::Node {
                action: NodeCommands::Upgrade { node_id },
            } => assert_eq!(node_id.as_deref(), Some("node-01")),
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn parse_inventory() {
        let cli = Cli::try_parse_from([
            "cmctl",
            "inventory",
            "node-web-01",
            "--refresh",
            "--packages",
        ])
        .expect("inventory");

        match cli.command {
            Commands::Inventory {
                node_id,
                refresh,
                packages,
            } => {
                assert_eq!(node_id, "node-web-01");
                assert!(refresh);
                assert!(packages);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn parse_diff_and_apply() {
        let diff_cli = Cli::try_parse_from([
            "cmctl",
            "diff",
            "examples/stack-nginx.yaml",
            "--node",
            "node-1",
            "--var",
            "listen_port=8080",
        ])
        .expect("diff");
        match diff_cli.command {
            Commands::Diff {
                manifest,
                nodes,
                vars,
            } => {
                assert_eq!(manifest, PathBuf::from("examples/stack-nginx.yaml"));
                assert_eq!(nodes, vec!["node-1"]);
                assert_eq!(vars, vec!["listen_port=8080"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let apply_cli = Cli::try_parse_from([
            "cmctl",
            "apply",
            "examples/stack-nginx.yaml",
            "--node",
            "node-1",
            "--node",
            "node-2",
            "--dry-run",
        ])
        .expect("apply");
        match apply_cli.command {
            Commands::Apply {
                manifest,
                nodes,
                dry_run,
                vars,
            } => {
                assert_eq!(manifest, PathBuf::from("examples/stack-nginx.yaml"));
                assert_eq!(nodes, vec!["node-1", "node-2"]);
                assert!(dry_run);
                assert!(vars.is_empty());
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn parse_audit() {
        let cli = Cli::try_parse_from(["cmctl", "audit", "--limit", "25", "--node", "node-1"])
            .expect("audit");
        match cli.command {
            Commands::Audit { node, limit } => {
                assert_eq!(node.as_deref(), Some("node-1"));
                assert_eq!(limit, 25);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn parse_secret_commands() {
        let set_global =
            Cli::try_parse_from(["cmctl", "secret", "set", "db_pass", "s3cr3t"]).expect("set");
        match set_global.command {
            Commands::Secret {
                action: SecretCommands::Set { name, value, node },
            } => {
                assert_eq!(name, "db_pass");
                assert_eq!(value, "s3cr3t");
                assert_eq!(node, None);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let set_node = Cli::try_parse_from([
            "cmctl", "secret", "set", "api_key", "xyz", "--node", "node-1",
        ])
        .expect("set node");
        match set_node.command {
            Commands::Secret {
                action: SecretCommands::Set { name, value, node },
            } => {
                assert_eq!(name, "api_key");
                assert_eq!(value, "xyz");
                assert_eq!(node.as_deref(), Some("node-1"));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let list =
            Cli::try_parse_from(["cmctl", "secret", "list", "--node", "node-1"]).expect("list");
        match list.command {
            Commands::Secret {
                action: SecretCommands::List { node },
            } => assert_eq!(node.as_deref(), Some("node-1")),
            other => panic!("unexpected command: {other:?}"),
        }

        let del = Cli::try_parse_from(["cmctl", "secret", "delete", "db_pass"]).expect("delete");
        match del.command {
            Commands::Secret {
                action: SecretCommands::Delete { name, node },
            } => {
                assert_eq!(name, "db_pass");
                assert_eq!(node, None);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn parse_var_commands() {
        let set = Cli::try_parse_from(["cmctl", "var", "set", "node-1", "http_port", "8080"])
            .expect("var set");
        match set.command {
            Commands::Var {
                action:
                    VarCommands::Set {
                        node_id,
                        key,
                        value,
                    },
            } => {
                assert_eq!(node_id, "node-1");
                assert_eq!(key, "http_port");
                assert_eq!(value, "8080");
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let list = Cli::try_parse_from(["cmctl", "var", "list", "node-1"]).expect("var list");
        match list.command {
            Commands::Var {
                action: VarCommands::List { node_id },
            } => assert_eq!(node_id, "node-1"),
            other => panic!("unexpected command: {other:?}"),
        }

        let del = Cli::try_parse_from(["cmctl", "var", "delete", "node-1", "http_port"])
            .expect("var delete");
        match del.command {
            Commands::Var {
                action: VarCommands::Delete { node_id, key },
            } => {
                assert_eq!(node_id, "node-1");
                assert_eq!(key, "http_port");
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn parse_manifest_commands() {
        let reg_default =
            Cli::try_parse_from(["cmctl", "manifest", "register", "examples/stack-nginx.yaml"])
                .expect("manifest register default");
        match reg_default.command {
            Commands::Manifest {
                action:
                    ManifestCommands::Register {
                        manifest,
                        policy,
                        interval,
                        disabled,
                    },
            } => {
                assert_eq!(manifest, PathBuf::from("examples/stack-nginx.yaml"));
                assert_eq!(policy, "alert");
                assert_eq!(interval, 60);
                assert!(!disabled);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let reg_custom = Cli::try_parse_from([
            "cmctl",
            "manifest",
            "register",
            "examples/stack-nginx.yaml",
            "--policy",
            "auto_reconcile",
            "--interval",
            "120",
            "--disabled",
        ])
        .expect("manifest register custom");
        match reg_custom.command {
            Commands::Manifest {
                action:
                    ManifestCommands::Register {
                        manifest,
                        policy,
                        interval,
                        disabled,
                    },
            } => {
                assert_eq!(manifest, PathBuf::from("examples/stack-nginx.yaml"));
                assert_eq!(policy, "auto_reconcile");
                assert_eq!(interval, 120);
                assert!(disabled);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        assert!(Cli::try_parse_from([
            "cmctl",
            "manifest",
            "register",
            "examples/stack-nginx.yaml",
            "--policy",
            "invalid_policy",
        ])
        .is_err());

        let list = Cli::try_parse_from(["cmctl", "manifest", "list"]).expect("manifest list");
        assert!(matches!(
            list.command,
            Commands::Manifest {
                action: ManifestCommands::List
            }
        ));

        let del = Cli::try_parse_from(["cmctl", "manifest", "delete", "stack-nginx"])
            .expect("manifest delete");
        match del.command {
            Commands::Manifest {
                action: ManifestCommands::Delete { name },
            } => assert_eq!(name, "stack-nginx"),
            other => panic!("unexpected command: {other:?}"),
        }

        let td_default = Cli::try_parse_from(["cmctl", "manifest", "teardown", "stack-nginx"])
            .expect("manifest teardown default");
        match td_default.command {
            Commands::Manifest {
                action:
                    ManifestCommands::Teardown {
                        name,
                        nodes,
                        remove_packages,
                        keep_manifest,
                    },
            } => {
                assert_eq!(name, "stack-nginx");
                assert!(nodes.is_empty());
                assert!(!remove_packages);
                assert!(!keep_manifest);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let td_custom = Cli::try_parse_from([
            "cmctl",
            "manifest",
            "teardown",
            "stack-nginx",
            "--node",
            "node-01",
            "--remove-packages",
            "--keep-manifest",
        ])
        .expect("manifest teardown custom");
        match td_custom.command {
            Commands::Manifest {
                action:
                    ManifestCommands::Teardown {
                        name,
                        nodes,
                        remove_packages,
                        keep_manifest,
                    },
            } => {
                assert_eq!(name, "stack-nginx");
                assert_eq!(nodes, vec!["node-01"]);
                assert!(remove_packages);
                assert!(keep_manifest);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn parse_drift_and_tui_commands() {
        let drift_list = Cli::try_parse_from([
            "cmctl", "drift", "list", "--node", "node-1", "--limit", "20",
        ])
        .expect("drift list");
        match drift_list.command {
            Commands::Drift {
                action: DriftCommands::List { node, limit },
            } => {
                assert_eq!(node.as_deref(), Some("node-1"));
                assert_eq!(limit, 20);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let drift_check = Cli::try_parse_from(["cmctl", "drift", "check", "--node", "node-2"])
            .expect("drift check");
        match drift_check.command {
            Commands::Drift {
                action: DriftCommands::Check { node },
            } => assert_eq!(node.as_deref(), Some("node-2")),
            other => panic!("unexpected command: {other:?}"),
        }

        let tui_default = Cli::try_parse_from(["cmctl", "tui"]).expect("tui default");
        match tui_default.command {
            Commands::Tui { refresh_secs } => assert_eq!(refresh_secs, 5),
            other => panic!("unexpected command: {other:?}"),
        }

        let tui_custom =
            Cli::try_parse_from(["cmctl", "tui", "--refresh-secs", "10"]).expect("tui custom");
        match tui_custom.command {
            Commands::Tui { refresh_secs } => assert_eq!(refresh_secs, 10),
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn parse_logs_commands() {
        let svc_cli = Cli::try_parse_from([
            "cmctl",
            "logs",
            "node-01",
            "--service",
            "nginx",
            "--tail",
            "100",
        ])
        .expect("logs service");
        match svc_cli.command {
            Commands::Logs {
                node_id,
                service,
                container,
                compose,
                tail,
                working_dir,
            } => {
                assert_eq!(node_id, "node-01");
                assert_eq!(service.as_deref(), Some("nginx"));
                assert_eq!(container, None);
                assert_eq!(compose, None);
                assert_eq!(tail, 100);
                assert_eq!(working_dir, None);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let ctr_cli = Cli::try_parse_from(["cmctl", "logs", "node-01", "--container", "web"])
            .expect("logs container");
        match ctr_cli.command {
            Commands::Logs {
                node_id,
                service,
                container,
                compose,
                tail,
                working_dir,
            } => {
                assert_eq!(node_id, "node-01");
                assert_eq!(service, None);
                assert_eq!(container.as_deref(), Some("web"));
                assert_eq!(compose, None);
                assert_eq!(tail, 200);
                assert_eq!(working_dir, None);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let cmp_cli = Cli::try_parse_from([
            "cmctl",
            "logs",
            "node-01",
            "--compose",
            "monitoring",
            "--working-dir",
            "/opt/monitoring",
        ])
        .expect("logs compose");
        match cmp_cli.command {
            Commands::Logs {
                node_id,
                service,
                container,
                compose,
                tail,
                working_dir,
            } => {
                assert_eq!(node_id, "node-01");
                assert_eq!(service, None);
                assert_eq!(container, None);
                assert_eq!(compose.as_deref(), Some("monitoring"));
                assert_eq!(tail, 200);
                assert_eq!(working_dir.as_deref(), Some("/opt/monitoring"));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        // Missing source must fail
        assert!(Cli::try_parse_from(["cmctl", "logs", "node-01"]).is_err());

        // Multiple sources must fail
        assert!(Cli::try_parse_from([
            "cmctl",
            "logs",
            "node-01",
            "--service",
            "nginx",
            "--container",
            "web",
        ])
        .is_err());
    }

    #[test]
    fn parse_pkg_commands() {
        let search = Cli::try_parse_from(["cmctl", "pkg", "search", "node-01", "nginx"])
            .expect("pkg search default");
        match search.command {
            Commands::Pkg {
                action:
                    PkgCommands::Search {
                        node_id,
                        query,
                        manager,
                    },
            } => {
                assert_eq!(node_id, "node-01");
                assert_eq!(query, "nginx");
                assert_eq!(manager, "auto");
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let install = Cli::try_parse_from([
            "cmctl",
            "pkg",
            "install",
            "node-01",
            "htop",
            "--manager",
            "apt",
        ])
        .expect("pkg install");
        match install.command {
            Commands::Pkg {
                action:
                    PkgCommands::Install {
                        node_id,
                        package,
                        manager,
                    },
            } => {
                assert_eq!(node_id, "node-01");
                assert_eq!(package, "htop");
                assert_eq!(manager, "apt");
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let remove = Cli::try_parse_from([
            "cmctl",
            "pkg",
            "remove",
            "node-02",
            "curl",
            "--manager",
            "dnf",
        ])
        .expect("pkg remove");
        match remove.command {
            Commands::Pkg {
                action:
                    PkgCommands::Remove {
                        node_id,
                        package,
                        manager,
                    },
            } => {
                assert_eq!(node_id, "node-02");
                assert_eq!(package, "curl");
                assert_eq!(manager, "dnf");
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let update =
            Cli::try_parse_from(["cmctl", "pkg", "update", "node-03", "--manager", "pacman"])
                .expect("pkg update");
        match update.command {
            Commands::Pkg {
                action: PkgCommands::Update { node_id, manager },
            } => {
                assert_eq!(node_id, "node-03");
                assert_eq!(manager, "pacman");
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let upgrade = Cli::try_parse_from(["cmctl", "pkg", "upgrade", "node-01"])
            .expect("pkg upgrade default");
        match upgrade.command {
            Commands::Pkg {
                action: PkgCommands::Upgrade { node_id, manager },
            } => {
                assert_eq!(node_id, "node-01");
                assert_eq!(manager, "auto");
            }
            other => panic!("unexpected command: {other:?}"),
        }

        // Invalid package manager must fail
        assert!(Cli::try_parse_from([
            "cmctl",
            "pkg",
            "search",
            "node-01",
            "nginx",
            "--manager",
            "brew",
        ])
        .is_err());
    }

    #[test]
    fn parse_fw_commands() {
        let status =
            Cli::try_parse_from(["cmctl", "fw", "status", "node-01"]).expect("fw status default");
        match status.command {
            Commands::Fw {
                action: FwCommands::Status { node_id, backend },
            } => {
                assert_eq!(node_id, "node-01");
                assert_eq!(backend, "auto");
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let enable = Cli::try_parse_from(["cmctl", "fw", "enable", "node-01", "--backend", "ufw"])
            .expect("fw enable");
        match enable.command {
            Commands::Fw {
                action: FwCommands::Enable { node_id, backend },
            } => {
                assert_eq!(node_id, "node-01");
                assert_eq!(backend, "ufw");
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let disable = Cli::try_parse_from([
            "cmctl",
            "fw",
            "disable",
            "node-02",
            "--backend",
            "firewalld",
        ])
        .expect("fw disable");
        match disable.command {
            Commands::Fw {
                action: FwCommands::Disable { node_id, backend },
            } => {
                assert_eq!(node_id, "node-02");
                assert_eq!(backend, "firewalld");
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let allow = Cli::try_parse_from([
            "cmctl",
            "fw",
            "allow",
            "node-01",
            "443",
            "--proto",
            "tcp",
            "--from",
            "10.0.0.0/8",
            "--comment",
            "HTTPS internal",
            "--backend",
            "ufw",
        ])
        .expect("fw allow");
        match allow.command {
            Commands::Fw {
                action:
                    FwCommands::Allow {
                        node_id,
                        port,
                        proto,
                        from,
                        comment,
                        backend,
                    },
            } => {
                assert_eq!(node_id, "node-01");
                assert_eq!(port, "443");
                assert_eq!(proto, "tcp");
                assert_eq!(from.as_deref(), Some("10.0.0.0/8"));
                assert_eq!(comment.as_deref(), Some("HTTPS internal"));
                assert_eq!(backend, "ufw");
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let deny = Cli::try_parse_from([
            "cmctl",
            "fw",
            "deny",
            "node-03",
            "3306",
            "--proto",
            "any",
            "--from",
            "192.168.1.99",
            "--comment",
            "Block rogue client",
            "--backend",
            "iptables",
        ])
        .expect("fw deny");
        match deny.command {
            Commands::Fw {
                action:
                    FwCommands::Deny {
                        node_id,
                        port,
                        proto,
                        from,
                        comment,
                        backend,
                    },
            } => {
                assert_eq!(node_id, "node-03");
                assert_eq!(port, "3306");
                assert_eq!(proto, "any");
                assert_eq!(from.as_deref(), Some("192.168.1.99"));
                assert_eq!(comment.as_deref(), Some("Block rogue client"));
                assert_eq!(backend, "iptables");
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let delete =
            Cli::try_parse_from(["cmctl", "fw", "delete", "node-01", "2", "--backend", "ufw"])
                .expect("fw delete");
        match delete.command {
            Commands::Fw {
                action:
                    FwCommands::Delete {
                        node_id,
                        rule_id,
                        backend,
                    },
            } => {
                assert_eq!(node_id, "node-01");
                assert_eq!(rule_id, "2");
                assert_eq!(backend, "ufw");
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let reload =
            Cli::try_parse_from(["cmctl", "fw", "reload", "node-01"]).expect("fw reload default");
        match reload.command {
            Commands::Fw {
                action: FwCommands::Reload { node_id, backend },
            } => {
                assert_eq!(node_id, "node-01");
                assert_eq!(backend, "auto");
            }
            other => panic!("unexpected command: {other:?}"),
        }

        // Invalid backend must fail
        assert!(
            Cli::try_parse_from(["cmctl", "fw", "status", "node-01", "--backend", "pf",]).is_err()
        );

        // Invalid protocol must fail
        assert!(
            Cli::try_parse_from(["cmctl", "fw", "allow", "node-01", "80", "--proto", "icmp",])
                .is_err()
        );
    }

    #[test]
    fn parse_guide_command() {
        let cli = Cli::try_parse_from(["cmctl", "guide"]).expect("guide");
        assert!(matches!(cli.command, Commands::Guide));
    }
}
