use chrono::Utc;
use cm_proto::server_command::Payload as ServerPayload;
use cm_proto::{CommandResult, Heartbeat, InventoryReport, RequestInventory, ServerCommand};
use std::collections::HashMap;
use std::sync::RwLock;
use std::time::Duration;
use thiserror::Error;
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum RegistryError {
    #[error("agent '{0}' is not currently connected")]
    AgentOffline(String),
    #[error("failed to send command to agent '{0}': channel closed")]
    SendFailed(String),
    #[error("timed out waiting for response from agent '{0}'")]
    Timeout(String),
    #[error("agent '{0}' disconnected before completing command")]
    ResponseChannelClosed(String),
}

/// Last-reported runtime metadata & live resource telemetry for a connected `cm-agent`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AgentRuntimeInfo {
    pub address: String,
    pub agent_version: String,
    pub binary_sha256: String,
    pub arch: String,
    pub uptime_secs: u64,
    pub load_avg_1m: f64,
    pub cpu_usage_percent: f64,
    pub memory_used_bytes: u64,
    pub memory_total_bytes: u64,
    pub disk_used_bytes: u64,
    pub disk_total_bytes: u64,
    pub available_package_managers: Vec<String>,
}

/// Tracks active `cm-agent` bidirectional streams and pending request/response channels.
#[derive(Debug, Default)]
pub struct AgentRegistry {
    agents: RwLock<HashMap<String, mpsc::Sender<ServerCommand>>>,
    agent_runtime: RwLock<HashMap<String, AgentRuntimeInfo>>,
    pending_commands: RwLock<HashMap<String, oneshot::Sender<CommandResult>>>,
    pending_inventories: RwLock<HashMap<String, oneshot::Sender<InventoryReport>>>,
}

impl AgentRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a live agent stream sender. Replaces any previous sender for the same `node_id`.
    pub fn register_agent(&self, node_id: String, tx: mpsc::Sender<ServerCommand>) {
        let mut guard = self.agents.write().expect("agents lock poisoned");
        guard.insert(node_id, tx);
    }

    /// Unregisters an agent only if the stored sender matches `tx` (prevents a stale stream
    /// teardown from evicting a newly reconnected stream).
    pub fn unregister_agent(&self, node_id: &str, tx: &mpsc::Sender<ServerCommand>) {
        let mut removed = false;
        {
            let mut guard = self.agents.write().expect("agents lock poisoned");
            if let Some(existing) = guard.get(node_id) {
                if existing.same_channel(tx) {
                    guard.remove(node_id);
                    removed = true;
                }
            }
        }
        if removed {
            let mut rt = self
                .agent_runtime
                .write()
                .expect("agent_runtime lock poisoned");
            rt.remove(node_id);
        }
    }

    /// Forcefully removes and drops an agent's command channel (e.g., on certificate revocation).
    pub fn disconnect_agent(&self, node_id: &str) -> bool {
        let removed = {
            let mut guard = self.agents.write().expect("agents lock poisoned");
            guard.remove(node_id).is_some()
        };
        if removed {
            let mut rt = self
                .agent_runtime
                .write()
                .expect("agent_runtime lock poisoned");
            rt.remove(node_id);
        }
        removed
    }

    /// Forcefully disconnects all active agent streams (dropping their `mpsc::Sender<ServerCommand>`
    /// handles so open `AgentService::Connect` streams close cleanly during server shutdown).
    pub fn disconnect_all(&self) {
        {
            let mut guard = self.agents.write().expect("agents lock poisoned");
            guard.clear();
        }
        {
            let mut rt = self
                .agent_runtime
                .write()
                .expect("agent_runtime lock poisoned");
            rt.clear();
        }
    }

    /// Records the live peer IP address for a connected agent.
    pub fn update_agent_address(&self, node_id: &str, address: &str) {
        let trimmed = address.trim();
        if trimmed.is_empty() {
            return;
        }
        let mut rt = self
            .agent_runtime
            .write()
            .expect("agent_runtime lock poisoned");
        let entry = rt.entry(node_id.to_string()).or_default();
        entry.address = trimmed.to_string();
    }

    /// Updates the last-reported runtime info & live resource telemetry from a `Heartbeat`.
    pub fn update_agent_heartbeat(&self, node_id: &str, hb: &Heartbeat, address: Option<&str>) {
        let mut rt = self
            .agent_runtime
            .write()
            .expect("agent_runtime lock poisoned");
        let entry = rt.entry(node_id.to_string()).or_default();
        if let Some(addr) = address.map(str::trim).filter(|s| !s.is_empty()) {
            entry.address = addr.to_string();
        }
        if !hb.binary_sha256.is_empty() {
            entry.binary_sha256 = hb.binary_sha256.clone();
        }
        if !hb.arch.is_empty() {
            entry.arch = hb.arch.clone();
        }
        if !hb.agent_version.is_empty() {
            entry.agent_version = hb.agent_version.clone();
        }
        entry.uptime_secs = hb.uptime_secs;
        entry.load_avg_1m = hb.load_avg_1m;
        entry.cpu_usage_percent = hb.cpu_usage_percent;
        entry.memory_used_bytes = hb.memory_used_bytes;
        entry.memory_total_bytes = hb.memory_total_bytes;
        entry.disk_used_bytes = hb.disk_used_bytes;
        entry.disk_total_bytes = hb.disk_total_bytes;
        if !hb.available_package_managers.is_empty() {
            entry.available_package_managers = hb.available_package_managers.clone();
        }
    }

    /// Updates the last-reported runtime info (binary SHA-256, arch, version) for `node_id`.
    pub fn update_agent_runtime(
        &self,
        node_id: &str,
        binary_sha256: &str,
        arch: &str,
        agent_version: &str,
    ) {
        let mut rt = self
            .agent_runtime
            .write()
            .expect("agent_runtime lock poisoned");
        let entry = rt.entry(node_id.to_string()).or_default();
        if !binary_sha256.is_empty() {
            entry.binary_sha256 = binary_sha256.to_string();
        }
        if !arch.is_empty() {
            entry.arch = arch.to_string();
        }
        if !agent_version.is_empty() {
            entry.agent_version = agent_version.to_string();
        }
    }

    /// Returns the last-reported runtime info for `node_id`, if any.
    pub fn get_agent_runtime(&self, node_id: &str) -> Option<AgentRuntimeInfo> {
        let rt = self
            .agent_runtime
            .read()
            .expect("agent_runtime lock poisoned");
        rt.get(node_id).cloned()
    }

    pub fn is_connected(&self, node_id: &str) -> bool {
        let guard = self.agents.read().expect("agents lock poisoned");
        guard
            .get(node_id)
            .map(|tx| !tx.is_closed())
            .unwrap_or(false)
    }

    pub fn connected_node_ids(&self) -> Vec<String> {
        let guard = self.agents.read().expect("agents lock poisoned");
        guard
            .iter()
            .filter(|(_, tx)| !tx.is_closed())
            .map(|(k, _)| k.clone())
            .collect()
    }

    /// Sends a command to an active agent and awaits its `CommandResult` up to `timeout`.
    pub async fn send_command_and_await(
        &self,
        node_id: &str,
        mut cmd: ServerCommand,
        timeout: Duration,
    ) -> Result<CommandResult, RegistryError> {
        let tx = {
            let guard = self.agents.read().expect("agents lock poisoned");
            guard
                .get(node_id)
                .cloned()
                .ok_or_else(|| RegistryError::AgentOffline(node_id.to_string()))?
        };

        if cmd.command_id.is_empty() {
            cmd.command_id = Uuid::new_v4().to_string();
        }
        if cmd.timestamp_unix == 0 {
            cmd.timestamp_unix = Utc::now().timestamp();
        }
        let command_id = cmd.command_id.clone();

        let (resp_tx, resp_rx) = oneshot::channel();
        {
            let mut pending = self
                .pending_commands
                .write()
                .expect("pending_commands lock poisoned");
            pending.insert(command_id.clone(), resp_tx);
        }

        if tx.send(cmd).await.is_err() {
            let mut pending = self
                .pending_commands
                .write()
                .expect("pending_commands lock poisoned");
            pending.remove(&command_id);
            return Err(RegistryError::SendFailed(node_id.to_string()));
        }

        match tokio::time::timeout(timeout, resp_rx).await {
            Ok(Ok(result)) => Ok(result),
            Ok(Err(_)) => Err(RegistryError::ResponseChannelClosed(node_id.to_string())),
            Err(_) => {
                let mut pending = self
                    .pending_commands
                    .write()
                    .expect("pending_commands lock poisoned");
                pending.remove(&command_id);
                Err(RegistryError::Timeout(node_id.to_string()))
            }
        }
    }

    /// Sends a `RequestInventory` command to an active agent and awaits its `InventoryReport`.
    pub async fn request_inventory_and_await(
        &self,
        node_id: &str,
        include_packages: bool,
        include_ports: bool,
        timeout: Duration,
    ) -> Result<InventoryReport, RegistryError> {
        let tx = {
            let guard = self.agents.read().expect("agents lock poisoned");
            guard
                .get(node_id)
                .cloned()
                .ok_or_else(|| RegistryError::AgentOffline(node_id.to_string()))?
        };

        let request_id = Uuid::new_v4().to_string();
        let cmd = ServerCommand {
            command_id: request_id.clone(),
            timestamp_unix: Utc::now().timestamp(),
            payload: Some(ServerPayload::RequestInventory(RequestInventory {
                include_packages,
                include_ports,
            })),
        };

        let (resp_tx, resp_rx) = oneshot::channel();
        {
            let mut pending = self
                .pending_inventories
                .write()
                .expect("pending_inventories lock poisoned");
            pending.insert(request_id.clone(), resp_tx);
        }

        if tx.send(cmd).await.is_err() {
            let mut pending = self
                .pending_inventories
                .write()
                .expect("pending_inventories lock poisoned");
            pending.remove(&request_id);
            return Err(RegistryError::SendFailed(node_id.to_string()));
        }

        match tokio::time::timeout(timeout, resp_rx).await {
            Ok(Ok(report)) => Ok(report),
            Ok(Err(_)) => Err(RegistryError::ResponseChannelClosed(node_id.to_string())),
            Err(_) => {
                let mut pending = self
                    .pending_inventories
                    .write()
                    .expect("pending_inventories lock poisoned");
                pending.remove(&request_id);
                Err(RegistryError::Timeout(node_id.to_string()))
            }
        }
    }

    /// Delivers a `CommandResult` from an agent stream to the waiting caller, if any.
    pub fn complete_command(&self, result: CommandResult) -> bool {
        let tx = {
            let mut pending = self
                .pending_commands
                .write()
                .expect("pending_commands lock poisoned");
            pending.remove(&result.command_id)
        };
        if let Some(tx) = tx {
            tx.send(result).is_ok()
        } else {
            false
        }
    }

    /// Delivers an `InventoryReport` from an agent stream to the waiting caller, if any.
    pub fn complete_inventory(&self, report: InventoryReport) -> bool {
        if report.request_id.is_empty() {
            return false;
        }
        let tx = {
            let mut pending = self
                .pending_inventories
                .write()
                .expect("pending_inventories lock poisoned");
            pending.remove(&report.request_id)
        };
        if let Some(tx) = tx {
            tx.send(report).is_ok()
        } else {
            false
        }
    }
}
