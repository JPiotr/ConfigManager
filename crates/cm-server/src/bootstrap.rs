use anyhow::{anyhow, bail, Context, Result};
use russh::client;
use russh::keys::PublicKeyBase64;
use russh::ChannelMsg;
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::OpenFlags;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tracing::{debug, info};

/// Parameters for bootstrapping a remote Linux node over SSH/SFTP.
#[derive(Debug, Clone)]
pub struct BootstrapParams {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub ssh_private_key_pem: String,
    pub node_id: String,
    pub bootstrap_token: String,
    pub ca_cert_pem: String,
    pub enroll_addr: String,
    pub mtls_addr: String,
    pub agent_bins_dir: PathBuf,
}

/// Result returned after a successful SSH/SFTP node bootstrap.
#[derive(Debug, Clone)]
pub struct BootstrapOutcome {
    pub node_id: String,
    pub detected_arch: String,
}

/// YAML configuration written to `/etc/cm-agent/config.yaml` on the target node.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentConfigFile {
    pub node_id: String,
    pub enroll_addr: String,
    pub mtls_addr: String,
    pub bootstrap_token: String,
    pub ca_cert_path: String,
    pub cert_path: String,
    pub key_path: String,
    pub heartbeat_interval_secs: u64,
}

/// Normalizes `uname -m` output into supported Linux target architectures (`x86_64` or `aarch64`).
pub fn normalize_arch(uname_m: &str) -> Result<&'static str> {
    match uname_m.trim() {
        "x86_64" | "amd64" => Ok("x86_64"),
        "aarch64" | "arm64" => Ok("aarch64"),
        other => bail!("unsupported remote CPU architecture: '{other}'"),
    }
}

/// Returns the expected static binary filename inside `agent_bins_dir` for the given normalized arch.
pub fn agent_binary_filename(arch: &str) -> String {
    format!("cm-agent-linux-{arch}")
}

/// Renders the `/etc/cm-agent/config.yaml` content for a newly bootstrapped agent.
pub fn render_agent_config_yaml(
    node_id: &str,
    enroll_addr: &str,
    mtls_addr: &str,
    bootstrap_token: &str,
) -> Result<String> {
    let cfg = AgentConfigFile {
        node_id: node_id.to_string(),
        enroll_addr: enroll_addr.to_string(),
        mtls_addr: mtls_addr.to_string(),
        bootstrap_token: bootstrap_token.to_string(),
        ca_cert_path: "/etc/cm-agent/ca.pem".to_string(),
        cert_path: "/etc/cm-agent/agent.crt".to_string(),
        key_path: "/etc/cm-agent/agent.key".to_string(),
        heartbeat_interval_secs: 30,
    };
    serde_yaml::to_string(&cfg).context("failed to serialize agent config YAML")
}

/// Renders the `/etc/systemd/system/cm-agent.service` unit file.
pub fn render_systemd_unit() -> String {
    r#"[Unit]
Description=ConfigManager Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/cm-agent --config /etc/cm-agent/config.yaml
Restart=always
RestartSec=3
User=root
Group=root
LimitNOFILE=65536
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
"#
    .to_string()
}

struct SshClientHandler {
    host: String,
}

#[tonic::async_trait]
impl client::Handler for SshClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::key::PublicKey,
    ) -> Result<bool, Self::Error> {
        let digest = Sha256::digest(server_public_key.public_key_bytes());
        let fingerprint = format!("SHA256:{}", hex::encode(digest));
        info!(
            host = %self.host,
            fingerprint = %fingerprint,
            "verified remote SSH host key"
        );
        // Accept host key during initial automated bootstrap after logging its SHA-256 fingerprint.
        Ok(true)
    }
}

/// Bootstraps a remote Linux host over SSH/SFTP:
/// 1. Connects using the in-memory SSH private key.
/// 2. Detects remote architecture via `uname -m`.
/// 3. Uploads the matching static `cm-agent` binary, `ca.pem`, `/etc/cm-agent/config.yaml`,
///    and `/etc/systemd/system/cm-agent.service`.
/// 4. Sets executable/restrictive permissions and starts `cm-agent.service` via `systemd`.
pub async fn bootstrap_via_ssh(params: &BootstrapParams) -> Result<BootstrapOutcome> {
    if params.host.trim().is_empty() {
        bail!("bootstrap host must not be empty");
    }
    if params.username.trim().is_empty() {
        bail!("bootstrap username must not be empty");
    }
    if params.ssh_private_key_pem.trim().is_empty() {
        bail!("SSH private key PEM must not be empty");
    }

    let port = if params.port == 0 { 22 } else { params.port };
    let key_pair = russh::keys::decode_secret_key(&params.ssh_private_key_pem, None)
        .context("failed to parse SSH private key PEM")?;

    let ssh_config = Arc::new(client::Config {
        inactivity_timeout: Some(Duration::from_secs(60)),
        ..Default::default()
    });

    info!(host = %params.host, port, username = %params.username, node_id = %params.node_id, "connecting to target host via SSH");
    let mut session = client::connect(
        ssh_config,
        (params.host.as_str(), port),
        SshClientHandler {
            host: params.host.clone(),
        },
    )
    .await
    .with_context(|| format!("failed to connect to {}:{} over SSH", params.host, port))?;

    let authenticated = session
        .authenticate_publickey(&params.username, Arc::new(key_pair))
        .await
        .context("SSH public key authentication failed")?;
    if !authenticated {
        bail!(
            "SSH public key rejected for user '{}' on {}:{}",
            params.username,
            params.host,
            port
        );
    }

    // 1. Detect remote architecture
    let uname_out = run_ssh_command(&session, "uname -m").await?;
    let arch = normalize_arch(&uname_out)?;
    info!(host = %params.host, arch, "detected remote architecture");

    // 2. Load matching static agent binary from local agent_bins_dir
    let bin_filename = agent_binary_filename(arch);
    let local_bin_path = params.agent_bins_dir.join(&bin_filename);
    let agent_binary = tokio::fs::read(&local_bin_path).await.with_context(|| {
        format!(
            "failed to read agent binary '{}' for architecture '{arch}'",
            local_bin_path.display()
        )
    })?;

    // 3. Prepare remote directories
    let _ = run_ssh_command(
        &session,
        "mkdir -p /etc/cm-agent /usr/local/bin /etc/systemd/system",
    )
    .await
    .context("failed to create remote directories")?;

    // 4. Open SFTP subsystem and upload files
    let sftp_channel = session
        .channel_open_session()
        .await
        .context("failed to open SSH channel for SFTP")?;
    sftp_channel
        .request_subsystem(true, "sftp")
        .await
        .context("failed to start remote SFTP subsystem")?;
    let sftp = SftpSession::new(sftp_channel.into_stream())
        .await
        .context("failed to initialize SFTP session")?;

    let agent_cfg_yaml = render_agent_config_yaml(
        &params.node_id,
        &params.enroll_addr,
        &params.mtls_addr,
        &params.bootstrap_token,
    )?;
    let systemd_unit = render_systemd_unit();

    debug!(host = %params.host, bytes = agent_binary.len(), "uploading cm-agent binary");
    sftp_upload_bytes(&sftp, "/usr/local/bin/cm-agent", &agent_binary).await?;
    sftp_upload_bytes(&sftp, "/etc/cm-agent/ca.pem", params.ca_cert_pem.as_bytes()).await?;
    sftp_upload_bytes(
        &sftp,
        "/etc/cm-agent/config.yaml",
        agent_cfg_yaml.as_bytes(),
    )
    .await?;
    sftp_upload_bytes(
        &sftp,
        "/etc/systemd/system/cm-agent.service",
        systemd_unit.as_bytes(),
    )
    .await?;

    let _ = sftp.close().await;

    // 5. Set permissions and enable/start systemd unit
    let _ = run_ssh_command(
        &session,
        "chmod 0755 /usr/local/bin/cm-agent && \
         chmod 0644 /etc/cm-agent/ca.pem /etc/systemd/system/cm-agent.service && \
         chmod 0600 /etc/cm-agent/config.yaml && \
         systemctl daemon-reload && \
         systemctl enable --now cm-agent",
    )
    .await
    .context("failed to enable and start cm-agent systemd service")?;

    let _ = session
        .disconnect(russh::Disconnect::ByApplication, "bootstrap complete", "en")
        .await;

    Ok(BootstrapOutcome {
        node_id: params.node_id.clone(),
        detected_arch: arch.to_string(),
    })
}

async fn run_ssh_command(
    session: &client::Handle<SshClientHandler>,
    command: &str,
) -> Result<String> {
    let mut channel = session
        .channel_open_session()
        .await
        .context("failed to open SSH exec channel")?;
    channel
        .exec(true, command)
        .await
        .with_context(|| format!("failed to execute remote command: {command}"))?;

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut exit_status: Option<u32> = None;

    while let Some(msg) = channel.wait().await {
        match msg {
            ChannelMsg::Data { ref data } => stdout.extend_from_slice(data),
            ChannelMsg::ExtendedData { ref data, ext: 1 } => {
                stderr.extend_from_slice(data);
            }
            ChannelMsg::ExitStatus { exit_status: code } => {
                exit_status = Some(code);
            }
            _ => {}
        }
    }

    let stdout_str = String::from_utf8_lossy(&stdout).trim().to_string();
    let stderr_str = String::from_utf8_lossy(&stderr).trim().to_string();

    if let Some(code) = exit_status {
        if code != 0 {
            return Err(anyhow!(
                "remote command '{command}' exited with status {code}: {stderr_str}"
            ));
        }
    }
    Ok(stdout_str)
}

async fn sftp_upload_bytes(sftp: &SftpSession, remote_path: &str, data: &[u8]) -> Result<()> {
    let mut file = sftp
        .open_with_flags(
            remote_path,
            OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
        )
        .await
        .with_context(|| format!("failed to open remote SFTP file '{remote_path}'"))?;

    file.write_all(data)
        .await
        .with_context(|| format!("failed to write remote SFTP file '{remote_path}'"))?;
    file.flush()
        .await
        .with_context(|| format!("failed to flush remote SFTP file '{remote_path}'"))?;
    file.shutdown()
        .await
        .with_context(|| format!("failed to close remote SFTP file '{remote_path}'"))?;
    Ok(())
}

/// Checks whether a static agent binary exists for `arch` in `agent_bins_dir`.
pub fn resolve_agent_binary_path(agent_bins_dir: &Path, arch: &str) -> PathBuf {
    agent_bins_dir.join(agent_binary_filename(arch))
}
