use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// Runtime configuration for `cm-agent`, typically loaded from `/etc/cm-agent/config.yaml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    /// Unique identifier for this managed node.
    pub node_id: String,
    /// Control-plane enrollment endpoint (`https://host:port` or `host:port`).
    pub enroll_addr: String,
    /// Control-plane mTLS 1.3 agent service endpoint (`https://host:port` or `host:port`).
    pub mtls_addr: String,
    /// TLS SNI server name used when verifying the control-plane certificate.
    #[serde(default = "default_server_name")]
    pub server_name: String,
    /// Path to the trusted Root CA certificate PEM.
    pub ca_cert_path: PathBuf,
    /// Path where this node's signed certificate (chain) PEM is stored.
    pub cert_path: PathBuf,
    /// Path where this node's ECDSA private key PEM is stored (mode `0600` on Unix).
    pub key_path: PathBuf,
    /// Optional one-time bootstrap token used during initial enrollment; wiped/ignored once enrolled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap_token: Option<String>,
    /// Directory where transactional file backups are stored before reconciliation.
    #[serde(default = "default_backup_dir")]
    pub backup_dir: PathBuf,
    /// Interval in seconds between heartbeats sent to the control plane.
    #[serde(default = "default_heartbeat_interval_secs")]
    pub heartbeat_interval_secs: u64,
    /// Interval in seconds between periodic inventory snapshots.
    #[serde(default = "default_inventory_interval_secs")]
    pub inventory_interval_secs: u64,
}

fn default_server_name() -> String {
    "localhost".to_string()
}

fn default_backup_dir() -> PathBuf {
    PathBuf::from("/var/lib/cm-agent/backups")
}

fn default_heartbeat_interval_secs() -> u64 {
    15
}

fn default_inventory_interval_secs() -> u64 {
    300
}

impl AgentConfig {
    /// Loads and validates an `AgentConfig` from a YAML file on disk.
    pub fn load_from_file(path: &Path) -> Result<Self> {
        let content = fs::read_to_string(path)
            .with_context(|| format!("failed to read agent config at {}", path.display()))?;
        Self::from_yaml_str(&content)
    }

    /// Parses and validates an `AgentConfig` from a YAML string.
    pub fn from_yaml_str(yaml: &str) -> Result<Self> {
        let cfg: Self = serde_yaml::from_str(yaml).context("failed to parse agent config YAML")?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates required fields and sensible bounds.
    pub fn validate(&self) -> Result<()> {
        if self.node_id.trim().is_empty() {
            anyhow::bail!("agent config 'node_id' must not be empty");
        }
        if self.enroll_addr.trim().is_empty() {
            anyhow::bail!("agent config 'enroll_addr' must not be empty");
        }
        if self.mtls_addr.trim().is_empty() {
            anyhow::bail!("agent config 'mtls_addr' must not be empty");
        }
        if self.server_name.trim().is_empty() {
            anyhow::bail!("agent config 'server_name' must not be empty");
        }
        if self.heartbeat_interval_secs == 0 {
            anyhow::bail!("agent config 'heartbeat_interval_secs' must be > 0");
        }
        if self.inventory_interval_secs == 0 {
            anyhow::bail!("agent config 'inventory_interval_secs' must be > 0");
        }
        Ok(())
    }

    /// Returns `true` if both `cert_path` and `key_path` exist on disk.
    pub fn is_enrolled(&self) -> bool {
        self.cert_path.is_file() && self.key_path.is_file()
    }

    /// Clears `bootstrap_token` in memory and, if `config_path` is provided, rewrites the YAML
    /// file without the bootstrap token so the secret does not linger on disk.
    pub fn wipe_bootstrap_token(&mut self, config_path: Option<&Path>) {
        if self.bootstrap_token.take().is_some() {
            if let Some(path) = config_path {
                if let Ok(serialized) = serde_yaml::to_string(self) {
                    if let Err(err) = fs::write(path, serialized) {
                        tracing::warn!(
                            path = %path.display(),
                            error = %err,
                            "failed to persist config after wiping bootstrap_token"
                        );
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn parse_config_with_defaults_and_wipe_token() {
        let yaml = r#"
node_id: web-01
enroll_addr: https://127.0.0.1:8443
mtls_addr: https://127.0.0.1:8444
ca_cert_path: /etc/cm-agent/ca.crt
cert_path: /etc/cm-agent/node.crt
key_path: /etc/cm-agent/node.key
bootstrap_token: secret-one-time-token
"#;
        let mut cfg = AgentConfig::from_yaml_str(yaml).expect("parse config");
        assert_eq!(cfg.node_id, "web-01");
        assert_eq!(cfg.server_name, "localhost");
        assert_eq!(cfg.heartbeat_interval_secs, 15);
        assert_eq!(cfg.inventory_interval_secs, 300);
        assert_eq!(cfg.backup_dir, PathBuf::from("/var/lib/cm-agent/backups"));
        assert_eq!(
            cfg.bootstrap_token.as_deref(),
            Some("secret-one-time-token")
        );

        let dir = tempdir().expect("tempdir");
        let cfg_file = dir.path().join("config.yaml");
        fs::write(&cfg_file, yaml).expect("write config");
        cfg.wipe_bootstrap_token(Some(&cfg_file));
        assert!(cfg.bootstrap_token.is_none());

        let reloaded = AgentConfig::load_from_file(&cfg_file).expect("reload config");
        assert!(reloaded.bootstrap_token.is_none());
    }
}
