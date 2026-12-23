use anyhow::Result;
use clap::Parser;
use cm_agent::client::run_agent;
use cm_agent::config::AgentConfig;
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "cm-agent",
    version,
    about = "ConfigManager Linux Node Agent (mTLS 1.3)"
)]
struct Cli {
    /// Path to the agent YAML configuration file.
    #[arg(
        short,
        long,
        default_value = "/etc/cm-agent/config.yaml",
        env = "CM_AGENT_CONFIG"
    )]
    config: PathBuf,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let config = AgentConfig::load_from_file(&cli.config)?;

    tracing::info!(
        node_id = %config.node_id,
        version = cm_agent::AGENT_VERSION,
        config = %cli.config.display(),
        "starting cm-agent"
    );

    run_agent(config, Some(&cli.config)).await
}
