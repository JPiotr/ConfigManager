use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Complete point-in-time inventory collected by `cm-agent`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InventorySnapshot {
    pub node_id: String,
    pub collected_at: DateTime<Utc>,
    pub os: OsInfo,
    #[serde(default)]
    pub systemd_units: Vec<SystemdUnitInfo>,
    #[serde(default)]
    pub docker_containers: Vec<DockerContainerInfo>,
    #[serde(default)]
    pub docker_compose_projects: Vec<DockerComposeProjectInfo>,
    #[serde(default)]
    pub packages: Vec<PackageInfo>,
    #[serde(default)]
    pub listening_ports: Vec<ListeningPortInfo>,
    #[serde(default)]
    pub hosts_content: Option<String>,
    #[serde(default)]
    pub time_sync: Option<TimeSyncInfo>,
}

/// Timezone and NTP synchronization state collected from the host.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeSyncInfo {
    pub timezone: String,
    pub ntp_enabled: bool,
    pub ntp_synchronized: bool,
    pub ntp_service: String,
    #[serde(default)]
    pub ntp_servers: Vec<String>,
    pub local_time: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsInfo {
    pub hostname: String,
    pub distro: String,
    pub distro_version: String,
    pub kernel_version: String,
    pub arch: String,
    pub uptime_secs: u64,
    pub cpu_count: u32,
    pub memory_total_bytes: u64,
    pub memory_available_bytes: u64,
    pub disk_total_bytes: u64,
    pub disk_available_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemdUnitInfo {
    pub name: String,
    pub load_state: String,
    pub active_state: String,
    pub sub_state: String,
    pub enabled: bool,
    #[serde(default)]
    pub main_pid: Option<u32>,
    #[serde(default)]
    pub memory_bytes: Option<u64>,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerContainerInfo {
    pub id: String,
    pub name: String,
    pub image: String,
    pub state: String,
    pub status: String,
    #[serde(default)]
    pub compose_project: Option<String>,
    #[serde(default)]
    pub ports: Vec<String>,
    #[serde(default)]
    pub networks: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerComposeProjectInfo {
    pub name: String,
    #[serde(default)]
    pub working_dir: Option<String>,
    #[serde(default)]
    pub config_files: Vec<String>,
    #[serde(default)]
    pub services: Vec<String>,
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageInfo {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub arch: Option<String>,
    pub manager: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListeningPortInfo {
    pub protocol: String,
    pub local_addr: String,
    pub local_port: u16,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub process_name: Option<String>,
}
