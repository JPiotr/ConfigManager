use anyhow::Result;
use clap::Parser;
use cm_server::{start_server, ServerOptions};
use std::net::SocketAddr;
use std::path::PathBuf;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(name = "cm-server", version, about = "ConfigManager Control Plane")]
struct Cli {
    /// Directory storing CA keys, server/admin certs, and SQLite database.
    #[arg(long, env = "CM_DATA_DIR", default_value = "./data")]
    data_dir: PathBuf,

    /// Directory containing static Linux cm-agent binaries for SSH bootstrapping.
    #[arg(long, env = "CM_AGENT_BINS_DIR", default_value = "./agent-bins")]
    agent_bins_dir: PathBuf,

    /// Listen address for mTLS 1.3 AgentService & AdminService.
    #[arg(long, env = "CM_MTLS_ADDR", default_value = "0.0.0.0:8443")]
    mtls_addr: SocketAddr,

    /// Listen address for TLS 1.3 EnrollmentService.
    #[arg(long, env = "CM_ENROLL_ADDR", default_value = "0.0.0.0:8444")]
    enroll_addr: SocketAddr,

    /// Listen address for the HTTP REST API & embedded Web UI dashboard.
    #[arg(long, env = "CM_HTTP_ADDR", default_value = "127.0.0.1:8080")]
    http_addr: SocketAddr,

    /// Static authentication token for the HTTP REST API & Web UI (defaults to auto-generated `<data_dir>/webui.token`).
    #[arg(long, env = "CM_HTTP_TOKEN")]
    http_token: Option<String>,

    /// Public hostname or IP advertised to bootstrapped agents (e.g. `host.docker.internal` or LAN IP).
    #[arg(long, env = "CM_ADVERTISE_HOST")]
    advertise_host: Option<String>,

    /// Comma-separated DNS names and/or IP addresses included in the server TLS certificate SANs.
    #[arg(
        long,
        env = "CM_SERVER_SANS",
        value_delimiter = ',',
        default_value = "localhost,127.0.0.1"
    )]
    server_sans: Vec<String>,

    /// Automatically push updated static cm-agent binaries over mTLS when an agent's heartbeat
    /// reports an outdated binary SHA-256.
    #[arg(
        long,
        env = "CM_AUTO_UPGRADE_AGENTS",
        default_value_t = true,
        action = clap::ArgAction::Set
    )]
    auto_upgrade_agents: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let opts = ServerOptions {
        data_dir: cli.data_dir,
        agent_bins_dir: cli.agent_bins_dir,
        mtls_addr: cli.mtls_addr,
        enroll_addr: cli.enroll_addr,
        http_addr: Some(cli.http_addr),
        advertise_host: cli.advertise_host,
        server_sans: cli.server_sans,
        org_name: "ConfigManager".to_string(),
        in_memory_db: false,
        auto_upgrade_agents: cli.auto_upgrade_agents,
        http_auth_token: cli.http_token,
    };

    let running = start_server(opts).await?;

    tokio::signal::ctrl_c().await?;
    info!("received shutdown signal, stopping cm-server...");
    running.shutdown();
    running.wait().await?;
    info!("cm-server stopped cleanly");
    Ok(())
}
