use anyhow::{Context, Result};
use chrono::Utc;
use cm_core::{ApplyReport, DiffReport, InventorySnapshot};
use cm_proto::{
    admin_service_client::AdminServiceClient, AdminApplyManifestRequest, AdminDiffManifestRequest,
    AuditLogEntry, BootstrapNodeRequest, ContainerActionRequest, DeleteManagedManifestRequest,
    DeleteNodeVariableRequest, DeleteSecretRequest, DriftEventEntry, FetchLogsRequest,
    FirewallOperationRequest, FirewallOperationResponse, GetInventoryRequest, ListAuditLogsRequest,
    ListDriftEventsRequest, ListManagedManifestsRequest, ListNodeVariablesRequest,
    ListNodesRequest, ListSecretsRequest, ManagedManifestSummary, NodeInfo, NodeVariableEntry,
    PackageOperationRequest, PackageSearchResult, PutManagedManifestRequest, SecretMetadata,
    SetNodeVariableRequest, SetSecretRequest, TeardownManagedManifestRequest,
    TriggerDriftCheckRequest,
};
use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Cell, Clear, Gauge, Paragraph, Row, Table, TableState, Tabs, Wrap},
    Frame, Terminal,
};
use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tonic::transport::Channel;

use crate::editor;
use crate::format::{
    format_bytes, format_firewall_port_proto, format_unix_ts, format_uptime, node_cpu_percent,
    percent_of,
};
use crate::manifest_loader::load_manifest_bundle;

const SPINNER_FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Nodes,
    Inventory,
    Drift,
    SecretsVars,
    Audit,
    Firewall,
}

impl Tab {
    pub const ALL: [Tab; 6] = [
        Tab::Nodes,
        Tab::Inventory,
        Tab::Drift,
        Tab::SecretsVars,
        Tab::Audit,
        Tab::Firewall,
    ];

    pub fn index(self) -> usize {
        match self {
            Tab::Nodes => 0,
            Tab::Inventory => 1,
            Tab::Drift => 2,
            Tab::SecretsVars => 3,
            Tab::Audit => 4,
            Tab::Firewall => 5,
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Tab::Nodes => "1:Nodes",
            Tab::Inventory => "2:Inventory",
            Tab::Drift => "3:Configs & Drift",
            Tab::SecretsVars => "4:Secrets & Vars",
            Tab::Audit => "5:Audit Log",
            Tab::Firewall => "6:Firewall",
        }
    }

    pub fn compact_title(self) -> &'static str {
        match self {
            Tab::Nodes => "1:Nodes",
            Tab::Inventory => "2:Inv",
            Tab::Drift => "3:Cfg",
            Tab::SecretsVars => "4:Sec",
            Tab::Audit => "5:Audit",
            Tab::Firewall => "6:FW",
        }
    }

    pub fn next(self) -> Self {
        Self::ALL[(self.index() + 1) % Self::ALL.len()]
    }

    pub fn prev(self) -> Self {
        Self::ALL[(self.index() + Self::ALL.len() - 1) % Self::ALL.len()]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirewallBackendChoice {
    Auto,
    Ufw,
    Firewalld,
    Iptables,
}

impl FirewallBackendChoice {
    pub fn as_str(self) -> &'static str {
        match self {
            FirewallBackendChoice::Auto => "auto",
            FirewallBackendChoice::Ufw => "ufw",
            FirewallBackendChoice::Firewalld => "firewalld",
            FirewallBackendChoice::Iptables => "iptables",
        }
    }

    pub fn next(self) -> Self {
        match self {
            FirewallBackendChoice::Auto => FirewallBackendChoice::Ufw,
            FirewallBackendChoice::Ufw => FirewallBackendChoice::Firewalld,
            FirewallBackendChoice::Firewalld => FirewallBackendChoice::Iptables,
            FirewallBackendChoice::Iptables => FirewallBackendChoice::Auto,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ConfigPreset {
    pub name: &'static str,
    pub description: &'static str,
    pub drift_policy: &'static str,
    pub yaml: &'static str,
}

pub const NEW_CONFIG_TEMPLATE: &str = r#"name: custom-config
targets:
  tags: []

variables:
  env: prod

packages:
  - name: curl
    state: present

files: []

services: []

docker_compose: []
"#;

pub const BUILTIN_PRESETS: &[ConfigPreset] = &[
    ConfigPreset {
        name: "nginx-web",
        description: "Nginx web server with validated site config and running service",
        drift_policy: "auto_reconcile",
        yaml: r#"name: nginx-web
targets:
  tags:
    - role:web
variables:
  listen_port: 80
packages:
  - name: nginx
    state: present
  - name: curl
    state: present
files:
  - path: /etc/nginx/conf.d/default.conf
    content: |
      server {
          listen 80;
          server_name _;
          location / {
              return 200 "ConfigManager nginx-web ready\n";
          }
      }
    owner: root:root
    mode: "0644"
    validate_cmd: "nginx -t"
    notify_service: nginx
services:
  - name: nginx
    enabled: true
    state: running
"#,
    },
    ConfigPreset {
        name: "ssh-hardening",
        description: "Hardened OpenSSH drop-in config (key-only auth, no root password login)",
        drift_policy: "alert",
        yaml: r#"name: ssh-hardening
targets:
  tags: []
packages:
  - name: openssh-server
    state: present
files:
  - path: /etc/ssh/sshd_config.d/99-cm-hardening.conf
    content: |
      PermitRootLogin prohibit-password
      PasswordAuthentication no
      PubkeyAuthentication yes
      X11Forwarding no
      MaxAuthTries 3
    owner: root:root
    mode: "0600"
    validate_cmd: "sshd -t"
    notify_service: ssh
services:
  - name: ssh
    enabled: true
    state: running
"#,
    },
    ConfigPreset {
        name: "docker-monitoring",
        description: "Prometheus + Node Exporter monitoring stack via Docker Compose",
        drift_policy: "auto_reconcile",
        yaml: r#"name: docker-monitoring
targets:
  tags:
    - role:monitoring
docker_compose:
  - project: cm-monitoring
    path: /opt/stacks/cm-monitoring/docker-compose.yml
    state: up
    content: |
      services:
        node-exporter:
          image: prom/node-exporter:v1.8.2
          restart: unless-stopped
          network_mode: host
        prometheus:
          image: prom/prometheus:v2.54.1
          restart: unless-stopped
          ports:
            - "127.0.0.1:9090:9090"
"#,
    },
    ConfigPreset {
        name: "redis-cache",
        description: "Redis in-memory cache bound to localhost with systemd service",
        drift_policy: "auto_reconcile",
        yaml: r#"name: redis-cache
targets:
  tags:
    - role:cache
packages:
  - name: redis-server
    state: present
files:
  - path: /etc/redis/redis-cm.conf
    content: |
      bind 127.0.0.1 ::1
      port 6379
      protected-mode yes
      maxmemory 256mb
      maxmemory-policy allkeys-lru
    owner: root:root
    mode: "0640"
    notify_service: redis-server
services:
  - name: redis-server
    enabled: true
    state: running
"#,
    },
    ConfigPreset {
        name: "base-tools",
        description: "Essential Linux admin utilities (curl, htop, jq, git, vim)",
        drift_policy: "alert",
        yaml: r#"name: base-tools
targets:
  tags: []
packages:
  - name: curl
    state: present
  - name: htop
    state: present
  - name: jq
    state: present
  - name: git
    state: present
  - name: vim
    state: present
"#,
    },
];

pub fn filtered_builtin_presets(filter: &str) -> Vec<&'static ConfigPreset> {
    let q = filter.trim().to_ascii_lowercase();
    if q.is_empty() {
        return BUILTIN_PRESETS.iter().collect();
    }
    BUILTIN_PRESETS
        .iter()
        .filter(|p| {
            p.name.to_ascii_lowercase().contains(&q)
                || p.description.to_ascii_lowercase().contains(&q)
                || p.drift_policy.to_ascii_lowercase().contains(&q)
                || p.yaml.to_ascii_lowercase().contains(&q)
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InventorySection {
    Services,
    Containers,
    Compose,
    Packages,
}

impl InventorySection {
    pub const ALL: [InventorySection; 4] = [
        InventorySection::Services,
        InventorySection::Containers,
        InventorySection::Compose,
        InventorySection::Packages,
    ];

    pub fn index(self) -> usize {
        match self {
            InventorySection::Services => 0,
            InventorySection::Containers => 1,
            InventorySection::Compose => 2,
            InventorySection::Packages => 3,
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            InventorySection::Services => "Services",
            InventorySection::Containers => "Containers",
            InventorySection::Compose => "Compose",
            InventorySection::Packages => "Packages",
        }
    }

    pub fn next(self) -> Self {
        Self::ALL[(self.index() + 1) % Self::ALL.len()]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageManagerChoice {
    Auto,
    Apt,
    Dnf,
    Pacman,
}

impl PackageManagerChoice {
    pub fn as_str(self) -> &'static str {
        match self {
            PackageManagerChoice::Auto => "auto",
            PackageManagerChoice::Apt => "apt",
            PackageManagerChoice::Dnf => "dnf",
            PackageManagerChoice::Pacman => "pacman",
        }
    }

    pub fn next(self) -> Self {
        match self {
            PackageManagerChoice::Auto => PackageManagerChoice::Apt,
            PackageManagerChoice::Apt => PackageManagerChoice::Dnf,
            PackageManagerChoice::Dnf => PackageManagerChoice::Pacman,
            PackageManagerChoice::Pacman => PackageManagerChoice::Auto,
        }
    }
}

#[derive(Debug, Clone)]
pub struct LogsPopup {
    pub node_id: String,
    pub source_type: String,
    pub target: String,
    pub working_dir: String,
    pub lines: Vec<String>,
    pub scroll: usize,
}

impl LogsPopup {
    pub fn scroll_up(&mut self, amount: usize) {
        self.scroll = self.scroll.saturating_sub(amount);
    }

    pub fn scroll_down(&mut self, amount: usize) {
        let max_scroll = self.lines.len().saturating_sub(1);
        self.scroll = (self.scroll + amount).min(max_scroll);
    }

    pub fn is_refreshable_log(&self) -> bool {
        matches!(self.source_type.as_str(), "systemd" | "docker" | "compose")
    }
}

#[derive(Debug, Clone)]
pub struct PackageInstallModal {
    pub node_id: String,
    pub input: String,
}

#[derive(Debug, Clone)]
pub struct PackageSearchModal {
    pub node_id: String,
    pub package_manager: String,
    pub query: String,
    pub results: Vec<PackageSearchResult>,
    pub selected_idx: usize,
    pub focus_results: bool,
    pub searched: bool,
    pub searching: bool,
    pub status: Option<String>,
}

impl PackageSearchModal {
    pub fn new(node_id: String, package_manager: String) -> Self {
        Self {
            node_id,
            package_manager,
            query: String::new(),
            results: Vec::new(),
            selected_idx: 0,
            focus_results: false,
            searched: false,
            searching: false,
            status: None,
        }
    }

    pub fn select_next(&mut self) {
        if !self.results.is_empty() {
            self.focus_results = true;
            self.selected_idx = (self.selected_idx + 1) % self.results.len();
        }
    }

    pub fn select_prev(&mut self) {
        if !self.results.is_empty() {
            self.focus_results = true;
            self.selected_idx = (self.selected_idx + self.results.len() - 1) % self.results.len();
        }
    }

    pub fn selected_result(&self) -> Option<&PackageSearchResult> {
        self.results.get(self.selected_idx)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretsVarsFocus {
    Secrets,
    Vars,
}

#[derive(Debug, Clone)]
pub struct AddPolicyModal {
    pub manifest_path: String,
    pub auto_reconcile: bool,
    pub interval_secs: String,
    pub active_field: usize,
}

impl AddPolicyModal {
    pub fn new() -> Self {
        Self {
            manifest_path: String::new(),
            auto_reconcile: false,
            interval_secs: "60".to_string(),
            active_field: 0,
        }
    }

    pub fn policy_str(&self) -> &'static str {
        if self.auto_reconcile {
            "auto_reconcile"
        } else {
            "alert"
        }
    }
}

#[derive(Debug, Clone)]
pub struct AddSecretModal {
    pub name: String,
    pub value: String,
    pub scoped_node_id: Option<String>,
    pub scope_to_node: bool,
    pub active_field: usize,
}

impl AddSecretModal {
    pub fn new(scoped_node_id: Option<String>) -> Self {
        Self {
            name: String::new(),
            value: String::new(),
            scoped_node_id,
            scope_to_node: false,
            active_field: 0,
        }
    }

    pub fn scope_label(&self) -> String {
        if self.scope_to_node {
            self.scoped_node_id
                .clone()
                .unwrap_or_else(|| "global".to_string())
        } else {
            "global".to_string()
        }
    }
}

#[derive(Debug, Clone)]
pub struct AddVarModal {
    pub node_id: String,
    pub key: String,
    pub value: String,
    pub active_field: usize,
}

impl AddVarModal {
    pub fn new(node_id: String) -> Self {
        Self {
            node_id,
            key: String::new(),
            value: String::new(),
            active_field: 0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PresetPickerModal {
    pub filter: String,
    pub filter_editing: bool,
    pub selected_idx: usize,
}

impl PresetPickerModal {
    pub fn new(initial_filter: String) -> Self {
        Self {
            filter: initial_filter,
            filter_editing: false,
            selected_idx: 0,
        }
    }

    pub fn matching_presets(&self) -> Vec<&'static ConfigPreset> {
        filtered_builtin_presets(&self.filter)
    }

    pub fn selected_preset(&self) -> Option<&'static ConfigPreset> {
        let list = self.matching_presets();
        list.get(self.selected_idx).copied()
    }

    pub fn clamp(&mut self) {
        let len = self.matching_presets().len();
        if len == 0 {
            self.selected_idx = 0;
        } else if self.selected_idx >= len {
            self.selected_idx = len - 1;
        }
    }

    pub fn select_next(&mut self) {
        let len = self.matching_presets().len();
        if len > 0 {
            self.selected_idx = (self.selected_idx + 1) % len;
        }
    }

    pub fn select_prev(&mut self) {
        let len = self.matching_presets().len();
        if len > 0 {
            self.selected_idx = (self.selected_idx + len - 1) % len;
        }
    }
}

#[derive(Debug, Clone)]
pub struct AddFirewallRuleModal {
    pub node_id: String,
    pub backend: String,
    pub action_allow: bool,
    pub port: String,
    pub protocol_idx: usize,
    pub from_ip: String,
    pub comment: String,
    pub active_field: usize,
}

impl AddFirewallRuleModal {
    const PROTOCOLS: [&'static str; 3] = ["tcp", "udp", "any"];

    pub fn new(node_id: String, backend: String) -> Self {
        Self {
            node_id,
            backend,
            action_allow: true,
            port: String::new(),
            protocol_idx: 0,
            from_ip: "any".to_string(),
            comment: String::new(),
            active_field: 1, // focus Port immediately since Action defaults to allow
        }
    }

    pub fn action_str(&self) -> &'static str {
        if self.action_allow {
            "allow"
        } else {
            "deny"
        }
    }

    pub fn protocol_str(&self) -> &'static str {
        Self::PROTOCOLS[self.protocol_idx % Self::PROTOCOLS.len()]
    }

    pub fn cycle_protocol(&mut self, forward: bool) {
        if forward {
            self.protocol_idx = (self.protocol_idx + 1) % Self::PROTOCOLS.len();
        } else {
            self.protocol_idx =
                (self.protocol_idx + Self::PROTOCOLS.len() - 1) % Self::PROTOCOLS.len();
        }
    }
}

#[derive(Debug, Clone)]
pub struct TeardownModal {
    pub manifest_name: String,
    pub selected_node_id: Option<String>,
    pub target_selected_node: bool,
    pub remove_packages: bool,
    pub delete_after: bool,
}

impl TeardownModal {
    pub fn new(manifest_name: String, selected_node_id: Option<String>) -> Self {
        let has_node = selected_node_id.is_some();
        Self {
            manifest_name,
            selected_node_id,
            target_selected_node: has_node,
            remove_packages: false,
            delete_after: true,
        }
    }

    pub fn toggle_target_scope(&mut self) {
        if self.selected_node_id.is_some() {
            self.target_selected_node = !self.target_selected_node;
        } else {
            self.target_selected_node = false;
        }
    }

    pub fn target_scope_label(&self) -> String {
        if self.target_selected_node {
            if let Some(id) = &self.selected_node_id {
                return format!("Selected Node ({id})");
            }
        }
        "All Matching Online Nodes".to_string()
    }

    pub fn target_node_ids(&self) -> Vec<String> {
        if self.target_selected_node {
            if let Some(id) = &self.selected_node_id {
                return vec![id.clone()];
            }
        }
        Vec::new()
    }
}

#[derive(Debug, Clone)]
pub struct NtpConfigModal {
    pub node_id: String,
    pub ntp_servers: String,
    pub timezone: String,
    pub ntp_enabled: bool,
    pub active_field: usize,
}

impl NtpConfigModal {
    pub fn from_inventory(node_id: String, time_sync: Option<&cm_core::TimeSyncInfo>) -> Self {
        let servers = time_sync
            .map(|t| t.ntp_servers.join(" "))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "0.pool.ntp.org 1.pool.ntp.org".to_string());
        let timezone = time_sync
            .map(|t| t.timezone.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "UTC".to_string());
        let ntp_enabled = time_sync.map(|t| t.ntp_enabled).unwrap_or(true);
        Self {
            node_id,
            ntp_servers: servers,
            timezone,
            ntp_enabled,
            active_field: 0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct BootstrapNodeModal {
    pub host: String,
    pub port: String,
    pub username: String,
    pub ssh_key_path: String,
    pub tags: String,
    pub node_id: String,
    pub server_address: String,
    pub active_field: usize,
}

impl BootstrapNodeModal {
    pub fn new() -> Self {
        Self {
            host: String::new(),
            port: "22".to_string(),
            username: "root".to_string(),
            ssh_key_path: "~/.ssh/id_ed25519".to_string(),
            tags: String::new(),
            node_id: String::new(),
            server_address: String::new(),
            active_field: 0,
        }
    }

    pub fn active_value_mut(&mut self) -> &mut String {
        match self.active_field {
            0 => &mut self.host,
            1 => &mut self.port,
            2 => &mut self.username,
            3 => &mut self.ssh_key_path,
            4 => &mut self.tags,
            5 => &mut self.node_id,
            _ => &mut self.server_address,
        }
    }
}

/// Expand a leading `~`, `~/`, or `~\` using `HOME` (Unix) or `USERPROFILE` (Windows).
pub fn expand_tilde_path(raw: &str) -> PathBuf {
    let home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
        .map(PathBuf::from);
    expand_tilde_path_with_home(raw, home.as_deref())
}

fn expand_tilde_path_with_home(raw: &str, home: Option<&Path>) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed == "~" {
        if let Some(h) = home {
            return h.to_path_buf();
        }
    } else if let Some(rest) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix("~\\"))
    {
        if let Some(h) = home {
            return h.join(rest);
        }
    }
    PathBuf::from(trimmed)
}

pub fn validate_bootstrap_modal(
    modal: &BootstrapNodeModal,
) -> std::result::Result<BootstrapNodeRequest, String> {
    let host = modal.host.trim();
    if host.is_empty() {
        return Err("SSH Host / IP is required.".to_string());
    }
    let port: u32 = modal
        .port
        .trim()
        .parse()
        .map_err(|_| "SSH Port must be a number between 1 and 65535.".to_string())?;
    if !(1..=65535).contains(&port) {
        return Err("SSH Port must be between 1 and 65535.".to_string());
    }
    let username = modal.username.trim();
    if username.is_empty() {
        return Err("SSH Username is required.".to_string());
    }
    let key_path_raw = modal.ssh_key_path.trim();
    if key_path_raw.is_empty() {
        return Err("SSH Private Key Path is required.".to_string());
    }
    let expanded_key_path = expand_tilde_path(key_path_raw);
    let ssh_private_key_pem = std::fs::read_to_string(&expanded_key_path).map_err(|e| {
        format!(
            "Failed to read SSH private key '{}': {e}",
            expanded_key_path.display()
        )
    })?;
    if ssh_private_key_pem.trim().is_empty() {
        return Err(format!(
            "SSH private key file '{}' is empty.",
            expanded_key_path.display()
        ));
    }
    let tags: Vec<String> = modal
        .tags
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();

    Ok(BootstrapNodeRequest {
        host: host.to_string(),
        port,
        username: username.to_string(),
        ssh_private_key_pem,
        tags,
        node_id: modal.node_id.trim().to_string(),
        server_address: modal.server_address.trim().to_string(),
    })
}

#[derive(Debug, Clone)]
pub struct HelpPopup {
    pub scroll: usize,
    pub lines: Vec<String>,
}

impl HelpPopup {
    pub fn new() -> Self {
        Self {
            scroll: 0,
            lines: build_help_lines(),
        }
    }

    pub fn scroll_up(&mut self, amount: usize) {
        self.scroll = self.scroll.saturating_sub(amount);
    }

    pub fn scroll_down(&mut self, amount: usize) {
        let max_scroll = self.lines.len().saturating_sub(1);
        self.scroll = (self.scroll + amount).min(max_scroll);
    }
}

fn build_help_lines() -> Vec<String> {
    const HELP_GUIDE: &str = r#"=== GLOBAL NAVIGATION ===
  1-6 / Tab / Shift+Tab  Switch tabs
  ↑/↓ or j/k             Move selection / scroll
  r                      Refresh current view from Control Plane
  ? or F1                Toggle this Help & Configuration Guide
  q / Esc / Ctrl+C       Quit TUI (or close active popup/modal)

=== TAB 1: NODES ===
  b                      Bootstrap Node via SSH
  Enter                  Open Inventory for selected node
  i                      Trigger live inventory refresh on selected node
  c                      Trigger immediate fleet drift check
  r                      Refresh nodes, manifests, drift & audit

=== TAB 2: INVENTORY ===
  v                      Cycle section (Services / Containers / Compose / Packages)
  m                      Cycle package manager (auto / apt / dnf / pacman)
  /                      Search remote package repositories
  u / U                  Update package cache / Upgrade all packages
  s / x / e              Start-Stop / Restart / Enable-Disable service or container
  p / d                  Install package / Remove selected package
  h / n                  Edit /etc/hosts in $EDITOR / Configure Time & NTP
  l                      Open live scrollable logs for selected service/container/stack

=== TAB 3: CONFIGS & DRIFT ===
  /                      Filter saved configs & built-in presets
  e / n                  Edit selected config / Create new config in $EDITOR
  p                      Browse & import Built-in Config Presets
  D / A                  Run Dry-Run Diff / Apply selected config to selected node
  X                      Teardown / Destroy selected config (stops services,
                         brings down Compose stacks, removes managed files)
  a / d                  Register policy from file / Delete saved config record
  c                      Trigger drift check
  w                      Toggle focus between Saved Configs & Drift Events

=== TAB 4: SECRETS & VARS ===
  s                      Add encrypted secret (global or node-scoped)
  v                      Add per-node template variable
  d                      Delete selected secret or variable
  w                      Switch focus between Secrets and Node Variables

=== TAB 5: AUDIT LOG ===
  Enter                  View full audit entry details (pretty-printed JSON)
  /                      Filter audit entries by actor, action, node, or details
  Esc / Ctrl+U           Clear active filter
  ↑/↓                    Scroll audit entries

=== TAB 6: FIREWALL ===
  r                      Refresh firewall status & rules
  b                      Cycle backend (auto / ufw / firewalld / iptables)
  t                      Enable / Disable host firewall
  a / d                  Add allow-deny rule / Delete selected rule

=== YAML MANIFEST & TEMPLATE REFERENCE ===
  name: stack-nginx
  targets:
    tags: ["role:web"]            # Empty = all online nodes
  variables:
    listen_port: 80               # Overridden by per-node vars & --var
  packages:
    - name: nginx
      state: present              # present | absent
  files:
    - path: /etc/nginx/conf.d/app.conf
      state: present              # present | absent (removes file)
      content: |
        # Use {{ <var> }} and {{ secrets.<name> }}
        listen {{ listen_port }};
      owner: root:root
      mode: "0644"
      validate_cmd: "nginx -t"    # Auto-rollback if validation fails
      notify_service: nginx
  services:
    - name: nginx
      enabled: true
      state: running              # running | stopped | restarted | reloaded
  docker_compose:
    - project: app-stack
      path: /opt/stacks/app/docker-compose.yml
      state: up                   # up | down

=== ROLLBACK & TEARDOWN NOTES ===
  • Transactional Rollback: Agents snapshot files before applying. Any failed
    validate_cmd, service restart, or Compose failure restores previous files.
  • Teardown (X / cmctl manifest teardown): Reverses declared resources on
    nodes. Package removal is opt-in (off by default) for safety.
  • Run `cmctl guide` in your terminal for the full offline CLI cheatsheet."#;
    HELP_GUIDE.lines().map(str::to_string).collect()
}

#[derive(Debug, Clone)]
pub struct InFlightTask {
    pub id: u64,
    pub label: String,
    pub started_at: Instant,
}

enum AsyncEvent {
    InventoryLoaded {
        task_id: u64,
        node_id: String,
        collected_at: i64,
        snapshot: std::result::Result<Box<InventorySnapshot>, String>,
        live: bool,
    },
    DriftCheckDone {
        task_id: u64,
        result: std::result::Result<(Vec<DriftEventEntry>, usize), String>,
    },
    LogsLoaded {
        task_id: u64,
        node_id: String,
        source_type: String,
        target: String,
        working_dir: String,
        result: std::result::Result<Vec<String>, String>,
    },
    ActionCompleted {
        task_id: u64,
        node_id: String,
        refresh_inventory: bool,
        output_popup: Option<LogsPopup>,
        outcome: std::result::Result<String, String>,
    },
    PackageSearchDone {
        task_id: u64,
        node_id: String,
        query: String,
        result: std::result::Result<(String, Vec<PackageSearchResult>), String>,
    },
    CrudCompleted {
        task_id: u64,
        outcome: std::result::Result<String, String>,
        manifests: Option<Vec<ManagedManifestSummary>>,
        secrets: Option<Vec<SecretMetadata>>,
        vars: Option<Vec<NodeVariableEntry>>,
    },
    FirewallUpdated {
        task_id: u64,
        node_id: String,
        response: std::result::Result<FirewallOperationResponse, String>,
        status_note: Option<String>,
    },
    TeardownCompleted {
        task_id: u64,
        outcome: std::result::Result<String, String>,
        output_popup: Option<LogsPopup>,
        manifests: Option<Vec<ManagedManifestSummary>>,
        audit_logs: Option<Vec<AuditLogEntry>>,
    },
    NodeBootstrapped {
        task_id: u64,
        outcome: std::result::Result<String, String>,
        nodes: Option<Vec<NodeInfo>>,
    },
}

/// Complete view model rendered by the TUI.
#[derive(Debug, Clone)]
pub struct TuiData {
    pub server_url: String,
    pub active_tab: Tab,
    pub nodes: Vec<NodeInfo>,
    pub selected_node_idx: usize,
    pub inventory: Option<InventorySnapshot>,
    pub inventory_node_id: Option<String>,
    pub inventory_collected_at: Option<i64>,
    pub inventory_section: InventorySection,
    pub selected_inventory_idx: usize,
    pub selected_package_manager: PackageManagerChoice,
    pub logs_popup: Option<LogsPopup>,
    pub package_modal: Option<PackageInstallModal>,
    pub package_search_modal: Option<PackageSearchModal>,
    pub add_policy_modal: Option<AddPolicyModal>,
    pub add_secret_modal: Option<AddSecretModal>,
    pub add_var_modal: Option<AddVarModal>,
    pub preset_picker_modal: Option<PresetPickerModal>,
    pub add_fw_rule_modal: Option<AddFirewallRuleModal>,
    pub teardown_modal: Option<TeardownModal>,
    pub ntp_modal: Option<NtpConfigModal>,
    pub bootstrap_modal: Option<BootstrapNodeModal>,
    pub help_popup: Option<HelpPopup>,
    pub manifests: Vec<ManagedManifestSummary>,
    pub selected_manifest_idx: usize,
    pub config_filter: String,
    pub config_filter_editing: bool,
    pub drift_focus_manifests: bool,
    pub drift_events: Vec<DriftEventEntry>,
    pub selected_drift_idx: usize,
    pub secrets: Vec<SecretMetadata>,
    pub selected_secret_idx: usize,
    pub node_vars: Vec<NodeVariableEntry>,
    pub selected_var_idx: usize,
    pub secrets_vars_focus: SecretsVarsFocus,
    pub audit_logs: Vec<AuditLogEntry>,
    pub selected_audit_idx: usize,
    pub audit_filter: String,
    pub audit_filter_editing: bool,
    pub firewall_node_id: Option<String>,
    pub firewall_backend: FirewallBackendChoice,
    pub firewall_status: Option<FirewallOperationResponse>,
    pub selected_fw_rule_idx: usize,
    pub in_flight: Option<InFlightTask>,
    pub spinner_tick: usize,
    pub next_task_id: u64,
    pub status_message: Option<String>,
    pub error_message: Option<String>,
    pub last_refresh_unix: Option<i64>,
}

impl TuiData {
    pub fn new(server_url: String) -> Self {
        Self {
            server_url,
            active_tab: Tab::Nodes,
            nodes: Vec::new(),
            selected_node_idx: 0,
            inventory: None,
            inventory_node_id: None,
            inventory_collected_at: None,
            inventory_section: InventorySection::Services,
            selected_inventory_idx: 0,
            selected_package_manager: PackageManagerChoice::Auto,
            logs_popup: None,
            package_modal: None,
            package_search_modal: None,
            add_policy_modal: None,
            add_secret_modal: None,
            add_var_modal: None,
            preset_picker_modal: None,
            add_fw_rule_modal: None,
            teardown_modal: None,
            ntp_modal: None,
            bootstrap_modal: None,
            help_popup: None,
            manifests: Vec::new(),
            selected_manifest_idx: 0,
            config_filter: String::new(),
            config_filter_editing: false,
            drift_focus_manifests: true,
            drift_events: Vec::new(),
            selected_drift_idx: 0,
            secrets: Vec::new(),
            selected_secret_idx: 0,
            node_vars: Vec::new(),
            selected_var_idx: 0,
            secrets_vars_focus: SecretsVarsFocus::Secrets,
            audit_logs: Vec::new(),
            selected_audit_idx: 0,
            audit_filter: String::new(),
            audit_filter_editing: false,
            firewall_node_id: None,
            firewall_backend: FirewallBackendChoice::Auto,
            firewall_status: None,
            selected_fw_rule_idx: 0,
            in_flight: None,
            spinner_tick: 0,
            next_task_id: 1,
            status_message: Some("Connecting to control plane...".to_string()),
            error_message: None,
            last_refresh_unix: None,
        }
    }

    pub fn start_task(&mut self, label: String) -> u64 {
        let id = self.next_task_id;
        self.next_task_id = self.next_task_id.wrapping_add(1).max(1);
        self.in_flight = Some(InFlightTask {
            id,
            label: label.clone(),
            started_at: Instant::now(),
        });
        self.status_message = Some(label);
        self.error_message = None;
        id
    }

    pub fn finish_task(&mut self, task_id: u64) {
        if let Some(current) = &self.in_flight {
            if current.id == task_id {
                self.in_flight = None;
            }
        }
    }

    pub fn current_inventory_section_len(&self) -> usize {
        let Some(snap) = &self.inventory else {
            return 0;
        };
        match self.inventory_section {
            InventorySection::Services => snap.systemd_units.len(),
            InventorySection::Containers => snap.docker_containers.len(),
            InventorySection::Compose => snap.docker_compose_projects.len(),
            InventorySection::Packages => snap.packages.len(),
        }
    }

    pub fn cycle_inventory_section(&mut self) {
        self.inventory_section = self.inventory_section.next();
        self.selected_inventory_idx = 0;
        self.clamp_selections();
    }

    pub fn cycle_package_manager(&mut self) {
        self.selected_package_manager = self.selected_package_manager.next();
    }

    pub fn cycle_firewall_backend(&mut self) {
        self.firewall_backend = self.firewall_backend.next();
    }

    pub fn filtered_manifests(&self) -> Vec<&ManagedManifestSummary> {
        let q = self.config_filter.trim().to_ascii_lowercase();
        if q.is_empty() {
            return self.manifests.iter().collect();
        }
        self.manifests
            .iter()
            .filter(|m| {
                m.name.to_ascii_lowercase().contains(&q)
                    || m.drift_policy.to_ascii_lowercase().contains(&q)
                    || m.manifest_yaml.to_ascii_lowercase().contains(&q)
            })
            .collect()
    }

    pub fn selected_filtered_manifest(&self) -> Option<&ManagedManifestSummary> {
        let list = self.filtered_manifests();
        list.get(self.selected_manifest_idx).copied()
    }

    pub fn selected_node(&self) -> Option<&NodeInfo> {
        self.nodes.get(self.selected_node_idx)
    }

    pub fn selected_node_id(&self) -> Option<&str> {
        self.selected_node().map(|n| n.node_id.as_str())
    }

    pub fn online_node_count(&self) -> usize {
        self.nodes
            .iter()
            .filter(|n| n.status.eq_ignore_ascii_case("online"))
            .count()
    }

    pub fn filtered_audit_logs(&self) -> Vec<&AuditLogEntry> {
        let q = self.audit_filter.trim().to_ascii_lowercase();
        if q.is_empty() {
            return self.audit_logs.iter().collect();
        }
        self.audit_logs
            .iter()
            .filter(|e| {
                e.actor.to_ascii_lowercase().contains(&q)
                    || e.action.to_ascii_lowercase().contains(&q)
                    || e.target_node_id.to_ascii_lowercase().contains(&q)
                    || e.status.to_ascii_lowercase().contains(&q)
                    || e.details_json.to_ascii_lowercase().contains(&q)
            })
            .collect()
    }

    pub fn clamp_selections(&mut self) {
        if self.nodes.is_empty() {
            self.selected_node_idx = 0;
        } else if self.selected_node_idx >= self.nodes.len() {
            self.selected_node_idx = self.nodes.len() - 1;
        }

        let manifest_len = self.filtered_manifests().len();
        if manifest_len == 0 {
            self.selected_manifest_idx = 0;
        } else if self.selected_manifest_idx >= manifest_len {
            self.selected_manifest_idx = manifest_len - 1;
        }

        if self.drift_events.is_empty() {
            self.selected_drift_idx = 0;
        } else if self.selected_drift_idx >= self.drift_events.len() {
            self.selected_drift_idx = self.drift_events.len() - 1;
        }

        if self.secrets.is_empty() {
            self.selected_secret_idx = 0;
        } else if self.selected_secret_idx >= self.secrets.len() {
            self.selected_secret_idx = self.secrets.len() - 1;
        }

        if self.node_vars.is_empty() {
            self.selected_var_idx = 0;
        } else if self.selected_var_idx >= self.node_vars.len() {
            self.selected_var_idx = self.node_vars.len() - 1;
        }

        let inv_len = self.current_inventory_section_len();
        if inv_len == 0 {
            self.selected_inventory_idx = 0;
        } else if self.selected_inventory_idx >= inv_len {
            self.selected_inventory_idx = inv_len - 1;
        }

        let audit_len = self.filtered_audit_logs().len();
        if audit_len == 0 {
            self.selected_audit_idx = 0;
        } else if self.selected_audit_idx >= audit_len {
            self.selected_audit_idx = audit_len - 1;
        }

        let fw_len = self
            .firewall_status
            .as_ref()
            .map(|fw| fw.rules.len())
            .unwrap_or(0);
        if fw_len == 0 {
            self.selected_fw_rule_idx = 0;
        } else if self.selected_fw_rule_idx >= fw_len {
            self.selected_fw_rule_idx = fw_len - 1;
        }
    }

    pub fn select_next(&mut self) {
        match self.active_tab {
            Tab::Nodes => {
                if !self.nodes.is_empty() {
                    self.selected_node_idx = (self.selected_node_idx + 1) % self.nodes.len();
                }
            }
            Tab::Inventory => {
                let len = self.current_inventory_section_len();
                if len > 0 {
                    self.selected_inventory_idx = (self.selected_inventory_idx + 1) % len;
                }
            }
            Tab::Drift => {
                if self.drift_focus_manifests {
                    let len = self.filtered_manifests().len();
                    if len > 0 {
                        self.selected_manifest_idx = (self.selected_manifest_idx + 1) % len;
                    }
                } else if !self.drift_events.is_empty() {
                    self.selected_drift_idx =
                        (self.selected_drift_idx + 1) % self.drift_events.len();
                }
            }
            Tab::Audit => {
                let len = self.filtered_audit_logs().len();
                if len > 0 {
                    self.selected_audit_idx = (self.selected_audit_idx + 1) % len;
                }
            }
            Tab::SecretsVars => match self.secrets_vars_focus {
                SecretsVarsFocus::Secrets => {
                    if !self.secrets.is_empty() {
                        self.selected_secret_idx =
                            (self.selected_secret_idx + 1) % self.secrets.len();
                    }
                }
                SecretsVarsFocus::Vars => {
                    if !self.node_vars.is_empty() {
                        self.selected_var_idx = (self.selected_var_idx + 1) % self.node_vars.len();
                    }
                }
            },
            Tab::Firewall => {
                let len = self
                    .firewall_status
                    .as_ref()
                    .map(|fw| fw.rules.len())
                    .unwrap_or(0);
                if len > 0 {
                    self.selected_fw_rule_idx = (self.selected_fw_rule_idx + 1) % len;
                }
            }
        }
    }

    pub fn select_prev(&mut self) {
        match self.active_tab {
            Tab::Nodes => {
                if !self.nodes.is_empty() {
                    self.selected_node_idx =
                        (self.selected_node_idx + self.nodes.len() - 1) % self.nodes.len();
                }
            }
            Tab::Inventory => {
                let len = self.current_inventory_section_len();
                if len > 0 {
                    self.selected_inventory_idx = (self.selected_inventory_idx + len - 1) % len;
                }
            }
            Tab::Drift => {
                if self.drift_focus_manifests {
                    let len = self.filtered_manifests().len();
                    if len > 0 {
                        self.selected_manifest_idx = (self.selected_manifest_idx + len - 1) % len;
                    }
                } else if !self.drift_events.is_empty() {
                    self.selected_drift_idx = (self.selected_drift_idx + self.drift_events.len()
                        - 1)
                        % self.drift_events.len();
                }
            }
            Tab::Audit => {
                let len = self.filtered_audit_logs().len();
                if len > 0 {
                    self.selected_audit_idx = (self.selected_audit_idx + len - 1) % len;
                }
            }
            Tab::SecretsVars => match self.secrets_vars_focus {
                SecretsVarsFocus::Secrets => {
                    if !self.secrets.is_empty() {
                        self.selected_secret_idx = (self.selected_secret_idx + self.secrets.len()
                            - 1)
                            % self.secrets.len();
                    }
                }
                SecretsVarsFocus::Vars => {
                    if !self.node_vars.is_empty() {
                        self.selected_var_idx = (self.selected_var_idx + self.node_vars.len() - 1)
                            % self.node_vars.len();
                    }
                }
            },
            Tab::Firewall => {
                let len = self
                    .firewall_status
                    .as_ref()
                    .map(|fw| fw.rules.len())
                    .unwrap_or(0);
                if len > 0 {
                    self.selected_fw_rule_idx = (self.selected_fw_rule_idx + len - 1) % len;
                }
            }
        }
    }
}

struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> Result<Self> {
        enable_raw_mode().context("failed to enable terminal raw mode")?;
        execute!(io::stdout(), EnterAlternateScreen).context("failed to enter alternate screen")?;
        Ok(Self)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

fn install_panic_hook() {
    let original_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic_info| {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
        original_hook(panic_info);
    }));
}

/// Launches the interactive ConfigManager terminal dashboard.
pub async fn run_tui(
    mut client: AdminServiceClient<Channel>,
    server_url: String,
    refresh_secs: u64,
) -> Result<()> {
    install_panic_hook();
    let _guard = TerminalGuard::enter()?;

    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend).context("failed to create ratatui terminal")?;
    terminal.clear()?;

    let mut data = TuiData::new(server_url);
    let refresh_interval = Duration::from_secs(refresh_secs.max(1));
    let (tx, mut rx) = mpsc::unbounded_channel::<AsyncEvent>();

    // Initial render + data load
    terminal.draw(|f| draw_ui(f, &data))?;
    refresh_all(&mut client, &mut data).await;
    let mut last_tick = Instant::now();

    loop {
        // Drain completed background async events without blocking the UI
        while let Ok(ev) = rx.try_recv() {
            apply_async_event(&mut data, ev, &client, &tx);
        }

        if data.in_flight.is_some() {
            data.spinner_tick = data.spinner_tick.wrapping_add(1);
        }

        terminal.draw(|f| draw_ui(f, &data))?;

        let poll_cap = if data.in_flight.is_some() {
            Duration::from_millis(100)
        } else {
            Duration::from_millis(200)
        };
        let timeout = refresh_interval
            .checked_sub(last_tick.elapsed())
            .unwrap_or(Duration::from_millis(50))
            .min(poll_cap);

        if event::poll(timeout).context("terminal event poll failed")? {
            if let Event::Key(key) = event::read().context("terminal event read failed")? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }
                if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
                    break;
                }

                // 0a. Help popup & modals capture all keys when open
                if data.help_popup.is_some() {
                    match key.code {
                        KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q') | KeyCode::F(1) => {
                            data.help_popup = None;
                        }
                        KeyCode::Up | KeyCode::Char('k') => {
                            if let Some(p) = &mut data.help_popup {
                                p.scroll_up(1);
                            }
                        }
                        KeyCode::Down | KeyCode::Char('j') => {
                            if let Some(p) = &mut data.help_popup {
                                p.scroll_down(1);
                            }
                        }
                        KeyCode::PageUp => {
                            if let Some(p) = &mut data.help_popup {
                                p.scroll_up(10);
                            }
                        }
                        KeyCode::PageDown => {
                            if let Some(p) = &mut data.help_popup {
                                p.scroll_down(10);
                            }
                        }
                        KeyCode::Home => {
                            if let Some(p) = &mut data.help_popup {
                                p.scroll = 0;
                            }
                        }
                        KeyCode::End => {
                            if let Some(p) = &mut data.help_popup {
                                p.scroll = p.lines.len().saturating_sub(1);
                            }
                        }
                        _ => {}
                    }
                    continue;
                }

                // 0a-td. Teardown / Destroy Confirmation modal captures all keys when open
                if data.teardown_modal.is_some() {
                    match key.code {
                        KeyCode::Esc => {
                            data.teardown_modal = None;
                            data.status_message = Some("Teardown cancelled.".to_string());
                        }
                        KeyCode::Char('t') | KeyCode::Char('T') | KeyCode::Char(' ') => {
                            if let Some(m) = &mut data.teardown_modal {
                                m.toggle_target_scope();
                            }
                        }
                        KeyCode::Char('p') | KeyCode::Char('P') => {
                            if let Some(m) = &mut data.teardown_modal {
                                m.remove_packages = !m.remove_packages;
                            }
                        }
                        KeyCode::Char('k') | KeyCode::Char('K') => {
                            if let Some(m) = &mut data.teardown_modal {
                                m.delete_after = !m.delete_after;
                            }
                        }
                        KeyCode::Enter => {
                            if let Some(m) = data.teardown_modal.take() {
                                spawn_teardown_managed_manifest(&client, &tx, &mut data, m);
                                last_tick = Instant::now();
                            }
                        }
                        _ => {}
                    }
                    continue;
                }

                if data.add_policy_modal.is_some() {
                    match key.code {
                        KeyCode::Esc => {
                            data.add_policy_modal = None;
                            data.status_message = Some("Add policy cancelled.".to_string());
                        }
                        KeyCode::Tab | KeyCode::Down => {
                            if let Some(m) = &mut data.add_policy_modal {
                                m.active_field = (m.active_field + 1) % 3;
                            }
                        }
                        KeyCode::BackTab | KeyCode::Up => {
                            if let Some(m) = &mut data.add_policy_modal {
                                m.active_field = (m.active_field + 2) % 3;
                            }
                        }
                        KeyCode::Left | KeyCode::Right | KeyCode::Char(' ')
                            if data
                                .add_policy_modal
                                .as_ref()
                                .is_some_and(|m| m.active_field == 1) =>
                        {
                            if let Some(m) = &mut data.add_policy_modal {
                                m.auto_reconcile = !m.auto_reconcile;
                            }
                        }
                        KeyCode::Backspace => {
                            if let Some(m) = &mut data.add_policy_modal {
                                match m.active_field {
                                    0 => {
                                        m.manifest_path.pop();
                                    }
                                    2 => {
                                        m.interval_secs.pop();
                                    }
                                    _ => {}
                                }
                            }
                        }
                        KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                            if let Some(m) = &mut data.add_policy_modal {
                                match m.active_field {
                                    0 => m.manifest_path.clear(),
                                    2 => m.interval_secs.clear(),
                                    _ => {}
                                }
                            }
                        }
                        KeyCode::Enter => {
                            if let Some(m) = data.add_policy_modal.take() {
                                let path_str = m.manifest_path.trim().to_string();
                                let interval: u64 = if m.interval_secs.trim().is_empty() {
                                    60
                                } else {
                                    match m.interval_secs.trim().parse::<u64>() {
                                        Ok(v) if v > 0 => v,
                                        _ => {
                                            data.error_message = Some(
                                                "Interval must be a positive integer (seconds)."
                                                    .to_string(),
                                            );
                                            data.add_policy_modal = Some(m);
                                            continue;
                                        }
                                    }
                                };
                                if path_str.is_empty() {
                                    data.error_message =
                                        Some("Manifest YAML path cannot be empty.".to_string());
                                    data.add_policy_modal = Some(m);
                                } else {
                                    spawn_put_managed_manifest(
                                        &client,
                                        &tx,
                                        &mut data,
                                        path_str,
                                        m.policy_str().to_string(),
                                        interval,
                                    );
                                }
                            }
                        }
                        KeyCode::Char(ch)
                            if !key.modifiers.contains(KeyModifiers::CONTROL)
                                && !key.modifiers.contains(KeyModifiers::ALT) =>
                        {
                            if let Some(m) = &mut data.add_policy_modal {
                                match m.active_field {
                                    0 => m.manifest_path.push(ch),
                                    2 if ch.is_ascii_digit() => m.interval_secs.push(ch),
                                    _ => {}
                                }
                            }
                        }
                        _ => {}
                    }
                    continue;
                }

                // 0b. Add Encrypted Secret modal captures all keys when open
                if data.add_secret_modal.is_some() {
                    match key.code {
                        KeyCode::Esc => {
                            data.add_secret_modal = None;
                            data.status_message = Some("Add secret cancelled.".to_string());
                        }
                        KeyCode::Tab | KeyCode::Down => {
                            if let Some(m) = &mut data.add_secret_modal {
                                m.active_field = (m.active_field + 1) % 3;
                            }
                        }
                        KeyCode::BackTab | KeyCode::Up => {
                            if let Some(m) = &mut data.add_secret_modal {
                                m.active_field = (m.active_field + 2) % 3;
                            }
                        }
                        KeyCode::Left | KeyCode::Right | KeyCode::Char(' ')
                            if data
                                .add_secret_modal
                                .as_ref()
                                .is_some_and(|m| m.active_field == 2) =>
                        {
                            if let Some(m) = &mut data.add_secret_modal {
                                if m.scoped_node_id.is_some() {
                                    m.scope_to_node = !m.scope_to_node;
                                }
                            }
                        }
                        KeyCode::Backspace => {
                            if let Some(m) = &mut data.add_secret_modal {
                                match m.active_field {
                                    0 => {
                                        m.name.pop();
                                    }
                                    1 => {
                                        m.value.pop();
                                    }
                                    _ => {}
                                }
                            }
                        }
                        KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                            if let Some(m) = &mut data.add_secret_modal {
                                match m.active_field {
                                    0 => m.name.clear(),
                                    1 => m.value.clear(),
                                    _ => {}
                                }
                            }
                        }
                        KeyCode::Enter => {
                            if let Some(m) = data.add_secret_modal.take() {
                                let name = m.name.trim().to_string();
                                if name.is_empty() || m.value.is_empty() {
                                    data.error_message =
                                        Some("Secret name and value cannot be empty.".to_string());
                                    data.add_secret_modal = Some(m);
                                } else {
                                    let node_id = if m.scope_to_node {
                                        m.scoped_node_id.unwrap_or_default()
                                    } else {
                                        String::new()
                                    };
                                    spawn_set_secret(
                                        &client, &tx, &mut data, name, m.value, node_id,
                                    );
                                }
                            }
                        }
                        KeyCode::Char(ch)
                            if !key.modifiers.contains(KeyModifiers::CONTROL)
                                && !key.modifiers.contains(KeyModifiers::ALT) =>
                        {
                            if let Some(m) = &mut data.add_secret_modal {
                                match m.active_field {
                                    0 => m.name.push(ch),
                                    1 => m.value.push(ch),
                                    _ => {}
                                }
                            }
                        }
                        _ => {}
                    }
                    continue;
                }

                // 0c. Add Node Variable modal captures all keys when open
                if data.add_var_modal.is_some() {
                    match key.code {
                        KeyCode::Esc => {
                            data.add_var_modal = None;
                            data.status_message = Some("Add variable cancelled.".to_string());
                        }
                        KeyCode::Tab | KeyCode::Down | KeyCode::BackTab | KeyCode::Up => {
                            if let Some(m) = &mut data.add_var_modal {
                                m.active_field = (m.active_field + 1) % 2;
                            }
                        }
                        KeyCode::Backspace => {
                            if let Some(m) = &mut data.add_var_modal {
                                match m.active_field {
                                    0 => {
                                        m.key.pop();
                                    }
                                    1 => {
                                        m.value.pop();
                                    }
                                    _ => {}
                                }
                            }
                        }
                        KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                            if let Some(m) = &mut data.add_var_modal {
                                match m.active_field {
                                    0 => m.key.clear(),
                                    1 => m.value.clear(),
                                    _ => {}
                                }
                            }
                        }
                        KeyCode::Enter => {
                            if let Some(m) = data.add_var_modal.take() {
                                let var_key = m.key.trim().to_string();
                                if var_key.is_empty() {
                                    data.error_message =
                                        Some("Variable key cannot be empty.".to_string());
                                    data.add_var_modal = Some(m);
                                } else {
                                    spawn_set_node_var(
                                        &client, &tx, &mut data, m.node_id, var_key, m.value,
                                    );
                                }
                            }
                        }
                        KeyCode::Char(ch)
                            if !key.modifiers.contains(KeyModifiers::CONTROL)
                                && !key.modifiers.contains(KeyModifiers::ALT) =>
                        {
                            if let Some(m) = &mut data.add_var_modal {
                                match m.active_field {
                                    0 => m.key.push(ch),
                                    1 => m.value.push(ch),
                                    _ => {}
                                }
                            }
                        }
                        _ => {}
                    }
                    continue;
                }

                // 0d. Add Firewall Rule modal captures all keys when open
                if data.add_fw_rule_modal.is_some() {
                    match key.code {
                        KeyCode::Esc => {
                            data.add_fw_rule_modal = None;
                            data.status_message = Some("Add firewall rule cancelled.".to_string());
                        }
                        KeyCode::Tab | KeyCode::Down => {
                            if let Some(m) = &mut data.add_fw_rule_modal {
                                m.active_field = (m.active_field + 1) % 5;
                            }
                        }
                        KeyCode::BackTab | KeyCode::Up => {
                            if let Some(m) = &mut data.add_fw_rule_modal {
                                m.active_field = (m.active_field + 4) % 5;
                            }
                        }
                        KeyCode::Left | KeyCode::Right | KeyCode::Char(' ')
                            if data
                                .add_fw_rule_modal
                                .as_ref()
                                .is_some_and(|m| m.active_field == 0 || m.active_field == 2) =>
                        {
                            if let Some(m) = &mut data.add_fw_rule_modal {
                                if m.active_field == 0 {
                                    m.action_allow = !m.action_allow;
                                } else if m.active_field == 2 {
                                    let forward = key.code != KeyCode::Left;
                                    m.cycle_protocol(forward);
                                }
                            }
                        }
                        KeyCode::Backspace => {
                            if let Some(m) = &mut data.add_fw_rule_modal {
                                match m.active_field {
                                    1 => {
                                        m.port.pop();
                                    }
                                    3 => {
                                        m.from_ip.pop();
                                    }
                                    4 => {
                                        m.comment.pop();
                                    }
                                    _ => {}
                                }
                            }
                        }
                        KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                            if let Some(m) = &mut data.add_fw_rule_modal {
                                match m.active_field {
                                    1 => m.port.clear(),
                                    3 => m.from_ip.clear(),
                                    4 => m.comment.clear(),
                                    _ => {}
                                }
                            }
                        }
                        KeyCode::Enter => {
                            if let Some(m) = data.add_fw_rule_modal.take() {
                                let port = m.port.trim().to_string();
                                if port.is_empty() {
                                    data.error_message = Some(
                                        "Port cannot be empty (e.g. 80, 443, 8000:8100)."
                                            .to_string(),
                                    );
                                    data.add_fw_rule_modal = Some(m);
                                } else {
                                    let from_ip = {
                                        let trimmed = m.from_ip.trim();
                                        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("any")
                                        {
                                            String::new()
                                        } else {
                                            trimmed.to_string()
                                        }
                                    };
                                    let protocol = m.protocol_str().to_string();
                                    let action = m.action_str().to_string();
                                    let comment = m.comment.trim().to_string();
                                    spawn_firewall_op(
                                        &client,
                                        &tx,
                                        &mut data,
                                        FirewallOperationRequest {
                                            node_id: m.node_id,
                                            operation: "add_rule".to_string(),
                                            backend: m.backend,
                                            port,
                                            protocol,
                                            action,
                                            from_ip,
                                            comment,
                                            rule_id: String::new(),
                                        },
                                    );
                                    last_tick = Instant::now();
                                }
                            }
                        }
                        KeyCode::Char(ch)
                            if !key.modifiers.contains(KeyModifiers::CONTROL)
                                && !key.modifiers.contains(KeyModifiers::ALT) =>
                        {
                            if let Some(m) = &mut data.add_fw_rule_modal {
                                match m.active_field {
                                    1 => m.port.push(ch),
                                    3 => m.from_ip.push(ch),
                                    4 => m.comment.push(ch),
                                    _ => {}
                                }
                            }
                        }
                        _ => {}
                    }
                    continue;
                }

                // 0e. Config Preset Picker modal captures all keys when open
                if data.preset_picker_modal.is_some() {
                    let editing_filter = data
                        .preset_picker_modal
                        .as_ref()
                        .is_some_and(|m| m.filter_editing);
                    if editing_filter {
                        match key.code {
                            KeyCode::Esc => {
                                if let Some(m) = &mut data.preset_picker_modal {
                                    m.filter.clear();
                                    m.filter_editing = false;
                                    m.clamp();
                                }
                            }
                            KeyCode::Enter => {
                                if let Some(m) = &mut data.preset_picker_modal {
                                    m.filter_editing = false;
                                }
                            }
                            KeyCode::Backspace => {
                                if let Some(m) = &mut data.preset_picker_modal {
                                    m.filter.pop();
                                    m.clamp();
                                }
                            }
                            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                                if let Some(m) = &mut data.preset_picker_modal {
                                    m.filter.clear();
                                    m.clamp();
                                }
                            }
                            KeyCode::Down => {
                                if let Some(m) = &mut data.preset_picker_modal {
                                    m.select_next();
                                }
                            }
                            KeyCode::Up => {
                                if let Some(m) = &mut data.preset_picker_modal {
                                    m.select_prev();
                                }
                            }
                            KeyCode::Char(ch)
                                if !key.modifiers.contains(KeyModifiers::CONTROL)
                                    && !key.modifiers.contains(KeyModifiers::ALT) =>
                            {
                                if let Some(m) = &mut data.preset_picker_modal {
                                    m.filter.push(ch);
                                    m.clamp();
                                }
                            }
                            _ => {}
                        }
                    } else {
                        match key.code {
                            KeyCode::Esc | KeyCode::Char('q') => {
                                data.preset_picker_modal = None;
                                data.status_message = Some("Preset picker closed.".to_string());
                            }
                            KeyCode::Char('/') => {
                                if let Some(m) = &mut data.preset_picker_modal {
                                    m.filter_editing = true;
                                }
                            }
                            KeyCode::Down | KeyCode::Char('j') => {
                                if let Some(m) = &mut data.preset_picker_modal {
                                    m.select_next();
                                }
                            }
                            KeyCode::Up | KeyCode::Char('k') => {
                                if let Some(m) = &mut data.preset_picker_modal {
                                    m.select_prev();
                                }
                            }
                            KeyCode::Char('s') => {
                                if let Some(preset) = data
                                    .preset_picker_modal
                                    .as_ref()
                                    .and_then(PresetPickerModal::selected_preset)
                                {
                                    data.preset_picker_modal = None;
                                    spawn_put_managed_manifest_yaml(
                                        &client,
                                        &tx,
                                        &mut data,
                                        preset.yaml.to_string(),
                                        preset.drift_policy.to_string(),
                                        60,
                                        true,
                                    );
                                }
                            }
                            KeyCode::Enter => {
                                if let Some(preset) = data
                                    .preset_picker_modal
                                    .as_ref()
                                    .and_then(PresetPickerModal::selected_preset)
                                {
                                    data.preset_picker_modal = None;
                                    match editor::edit_yaml_in_external_editor(
                                        &mut terminal,
                                        preset.yaml,
                                        preset.name,
                                    ) {
                                        Ok(edited_opt) => {
                                            let yaml_to_save = edited_opt
                                                .unwrap_or_else(|| preset.yaml.to_string());
                                            match cm_core::parse_manifest_yaml(&yaml_to_save) {
                                                Ok(_) => {
                                                    spawn_put_managed_manifest_yaml(
                                                        &client,
                                                        &tx,
                                                        &mut data,
                                                        yaml_to_save,
                                                        preset.drift_policy.to_string(),
                                                        60,
                                                        true,
                                                    );
                                                }
                                                Err(e) => {
                                                    data.error_message = Some(format!(
                                                        "YAML validation failed (preset not saved): {e}"
                                                    ));
                                                }
                                            }
                                        }
                                        Err(e) => {
                                            data.error_message =
                                                Some(format!("External editor error: {e}"));
                                        }
                                    }
                                    last_tick = Instant::now();
                                }
                            }
                            _ => {}
                        }
                    }
                    continue;
                }

                // 1. Repo Package Search popup captures all keys when open
                if data.package_search_modal.is_some() {
                    match key.code {
                        KeyCode::Esc => {
                            data.package_search_modal = None;
                            data.status_message = Some("Package search closed.".to_string());
                        }
                        KeyCode::Down => {
                            if let Some(modal) = &mut data.package_search_modal {
                                modal.select_next();
                            }
                        }
                        KeyCode::Up => {
                            if let Some(modal) = &mut data.package_search_modal {
                                modal.select_prev();
                            }
                        }
                        KeyCode::Tab => {
                            if let Some(modal) = &mut data.package_search_modal {
                                if !modal.results.is_empty() {
                                    modal.focus_results = !modal.focus_results;
                                }
                            }
                        }
                        KeyCode::Enter => {
                            let action = data.package_search_modal.as_ref().map(|m| {
                                if m.focus_results {
                                    if let Some(sel) = m.selected_result() {
                                        return (
                                            true,
                                            m.node_id.clone(),
                                            m.package_manager.clone(),
                                            sel.name.clone(),
                                        );
                                    }
                                }
                                (
                                    false,
                                    m.node_id.clone(),
                                    m.package_manager.clone(),
                                    m.query.trim().to_string(),
                                )
                            });
                            if let Some((is_install, node_id, manager, query_or_pkg)) = action {
                                if is_install {
                                    data.package_search_modal = None;
                                    spawn_package_op(
                                        &client,
                                        &tx,
                                        &mut data,
                                        node_id,
                                        "install",
                                        manager,
                                        query_or_pkg,
                                    );
                                } else if query_or_pkg.is_empty() {
                                    if let Some(modal) = &mut data.package_search_modal {
                                        modal.status =
                                            Some("Enter a search query first.".to_string());
                                    }
                                } else {
                                    if let Some(modal) = &mut data.package_search_modal {
                                        modal.searching = true;
                                        modal.status =
                                            Some(format!("Searching '{query_or_pkg}'..."));
                                    }
                                    spawn_package_search(
                                        &client,
                                        &tx,
                                        &mut data,
                                        node_id,
                                        manager,
                                        query_or_pkg,
                                    );
                                }
                            }
                        }
                        KeyCode::Backspace => {
                            if let Some(modal) = &mut data.package_search_modal {
                                modal.query.pop();
                                modal.focus_results = false;
                            }
                        }
                        KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                            if let Some(modal) = &mut data.package_search_modal {
                                modal.query.clear();
                                modal.focus_results = false;
                            }
                        }
                        KeyCode::Char(ch)
                            if !key.modifiers.contains(KeyModifiers::CONTROL)
                                && !key.modifiers.contains(KeyModifiers::ALT) =>
                        {
                            if let Some(modal) = &mut data.package_search_modal {
                                modal.query.push(ch);
                                modal.focus_results = false;
                            }
                        }
                        _ => {}
                    }
                    continue;
                }

                // 1f. NTP / Time Sync Configuration modal
                if data.ntp_modal.is_some() {
                    match key.code {
                        KeyCode::Esc => {
                            data.ntp_modal = None;
                            data.status_message = Some("NTP configuration cancelled.".to_string());
                        }
                        KeyCode::Tab | KeyCode::Down => {
                            if let Some(modal) = &mut data.ntp_modal {
                                modal.active_field = (modal.active_field + 1) % 3;
                            }
                        }
                        KeyCode::BackTab | KeyCode::Up => {
                            if let Some(modal) = &mut data.ntp_modal {
                                modal.active_field = (modal.active_field + 2) % 3;
                            }
                        }
                        KeyCode::Char(' ')
                            if data
                                .ntp_modal
                                .as_ref()
                                .map(|m| m.active_field == 2)
                                .unwrap_or(false) =>
                        {
                            if let Some(modal) = &mut data.ntp_modal {
                                modal.ntp_enabled = !modal.ntp_enabled;
                            }
                        }
                        KeyCode::Left | KeyCode::Right
                            if data
                                .ntp_modal
                                .as_ref()
                                .map(|m| m.active_field == 2)
                                .unwrap_or(false) =>
                        {
                            if let Some(modal) = &mut data.ntp_modal {
                                modal.ntp_enabled = !modal.ntp_enabled;
                            }
                        }
                        KeyCode::Enter => {
                            if let Some(modal) = data.ntp_modal.clone() {
                                match build_ntp_manifest_yaml(&modal) {
                                    Ok(yaml) => {
                                        let node_id = modal.node_id.clone();
                                        let tz = modal.timezone.trim().to_string();
                                        data.ntp_modal = None;
                                        data.error_message = None;
                                        spawn_inline_manifest_apply_task(
                                            &client,
                                            &tx,
                                            &mut data,
                                            node_id.clone(),
                                            format!("Applying Time/NTP config on {node_id}..."),
                                            format!(
                                                "Applied Time/NTP config (TZ: {tz}, NTP: {}) on {node_id}",
                                                if modal.ntp_enabled { "enabled" } else { "disabled" }
                                            ),
                                            yaml,
                                        );
                                        last_tick = Instant::now();
                                    }
                                    Err(err) => {
                                        data.error_message = Some(err);
                                    }
                                }
                            }
                        }
                        KeyCode::Backspace => {
                            if let Some(modal) = &mut data.ntp_modal {
                                match modal.active_field {
                                    0 => {
                                        modal.ntp_servers.pop();
                                    }
                                    1 => {
                                        modal.timezone.pop();
                                    }
                                    _ => {}
                                }
                            }
                        }
                        KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                            if let Some(modal) = &mut data.ntp_modal {
                                match modal.active_field {
                                    0 => modal.ntp_servers.clear(),
                                    1 => modal.timezone.clear(),
                                    _ => {}
                                }
                            }
                        }
                        KeyCode::Char(ch)
                            if !key.modifiers.contains(KeyModifiers::CONTROL)
                                && !key.modifiers.contains(KeyModifiers::ALT) =>
                        {
                            if let Some(modal) = &mut data.ntp_modal {
                                match modal.active_field {
                                    0 => modal.ntp_servers.push(ch),
                                    1 => modal.timezone.push(ch),
                                    _ => {}
                                }
                            }
                        }
                        _ => {}
                    }
                    continue;
                }

                // 1g. Bootstrap / Add Node via SSH modal
                if data.bootstrap_modal.is_some() {
                    match key.code {
                        KeyCode::Esc => {
                            data.bootstrap_modal = None;
                            data.status_message = Some("Node bootstrap cancelled.".to_string());
                        }
                        KeyCode::Tab | KeyCode::Down => {
                            if let Some(modal) = &mut data.bootstrap_modal {
                                modal.active_field = (modal.active_field + 1) % 7;
                            }
                        }
                        KeyCode::BackTab | KeyCode::Up => {
                            if let Some(modal) = &mut data.bootstrap_modal {
                                modal.active_field = (modal.active_field + 6) % 7;
                            }
                        }
                        KeyCode::Enter => {
                            if let Some(modal) = data.bootstrap_modal.clone() {
                                match validate_bootstrap_modal(&modal) {
                                    Ok(req) => {
                                        data.bootstrap_modal = None;
                                        data.error_message = None;
                                        spawn_bootstrap_node_task(&client, &tx, &mut data, req);
                                        last_tick = Instant::now();
                                    }
                                    Err(err) => {
                                        data.error_message = Some(err);
                                    }
                                }
                            }
                        }
                        KeyCode::Backspace => {
                            if let Some(modal) = &mut data.bootstrap_modal {
                                modal.active_value_mut().pop();
                            }
                        }
                        KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                            if let Some(modal) = &mut data.bootstrap_modal {
                                modal.active_value_mut().clear();
                            }
                        }
                        KeyCode::Char(ch)
                            if !key.modifiers.contains(KeyModifiers::CONTROL)
                                && !key.modifiers.contains(KeyModifiers::ALT) =>
                        {
                            if let Some(modal) = &mut data.bootstrap_modal {
                                modal.active_value_mut().push(ch);
                            }
                        }
                        _ => {}
                    }
                    continue;
                }

                // 2. Package Install input popup captures all keys when open
                if data.package_modal.is_some() {
                    match key.code {
                        KeyCode::Esc => {
                            data.package_modal = None;
                            data.status_message = Some("Package install cancelled.".to_string());
                        }
                        KeyCode::Enter => {
                            if let Some(modal) = data.package_modal.take() {
                                let pkg = modal.input.trim().to_string();
                                if pkg.is_empty() {
                                    data.status_message =
                                        Some("Package name cannot be empty.".to_string());
                                } else {
                                    let mgr = data.selected_package_manager.as_str().to_string();
                                    spawn_package_op(
                                        &client,
                                        &tx,
                                        &mut data,
                                        modal.node_id,
                                        "install",
                                        mgr,
                                        pkg,
                                    );
                                    last_tick = Instant::now();
                                }
                            }
                        }
                        KeyCode::Backspace => {
                            if let Some(modal) = &mut data.package_modal {
                                modal.input.pop();
                            }
                        }
                        KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                            if let Some(modal) = &mut data.package_modal {
                                modal.input.clear();
                            }
                        }
                        KeyCode::Char(ch)
                            if !key.modifiers.contains(KeyModifiers::CONTROL)
                                && !key.modifiers.contains(KeyModifiers::ALT) =>
                        {
                            if let Some(modal) = &mut data.package_modal {
                                modal.input.push(ch);
                            }
                        }
                        _ => {}
                    }
                    continue;
                }

                // 3. Logs / Command Output popup captures navigation/refresh/close keys when open
                if data.logs_popup.is_some() {
                    match key.code {
                        KeyCode::Esc | KeyCode::Char('l') | KeyCode::Char('q') => {
                            data.logs_popup = None;
                        }
                        KeyCode::Up | KeyCode::Char('k') => {
                            if let Some(popup) = &mut data.logs_popup {
                                popup.scroll_up(1);
                            }
                        }
                        KeyCode::Down | KeyCode::Char('j') => {
                            if let Some(popup) = &mut data.logs_popup {
                                popup.scroll_down(1);
                            }
                        }
                        KeyCode::PageUp => {
                            if let Some(popup) = &mut data.logs_popup {
                                popup.scroll_up(15);
                            }
                        }
                        KeyCode::PageDown => {
                            if let Some(popup) = &mut data.logs_popup {
                                popup.scroll_down(15);
                            }
                        }
                        KeyCode::Char('r') => {
                            if let Some(existing) = data.logs_popup.clone() {
                                if existing.is_refreshable_log() {
                                    spawn_fetch_logs(
                                        &client,
                                        &tx,
                                        &mut data,
                                        existing.node_id,
                                        existing.source_type,
                                        existing.target,
                                        existing.working_dir,
                                    );
                                }
                            }
                        }
                        _ => {}
                    }
                    continue;
                }

                // 4a. Configs & Drift live search filter input mode
                if data.active_tab == Tab::Drift && data.config_filter_editing {
                    match key.code {
                        KeyCode::Esc => {
                            data.config_filter.clear();
                            data.config_filter_editing = false;
                            data.clamp_selections();
                        }
                        KeyCode::Enter => {
                            data.config_filter_editing = false;
                        }
                        KeyCode::Backspace => {
                            data.config_filter.pop();
                            data.selected_manifest_idx = 0;
                            data.clamp_selections();
                        }
                        KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                            data.config_filter.clear();
                            data.selected_manifest_idx = 0;
                            data.clamp_selections();
                        }
                        KeyCode::Up => data.select_prev(),
                        KeyCode::Down => data.select_next(),
                        KeyCode::Char(ch)
                            if !key.modifiers.contains(KeyModifiers::CONTROL)
                                && !key.modifiers.contains(KeyModifiers::ALT) =>
                        {
                            data.config_filter.push(ch);
                            data.selected_manifest_idx = 0;
                            data.clamp_selections();
                        }
                        _ => {}
                    }
                    continue;
                }

                // 4b. Audit Log live filter input mode
                if data.active_tab == Tab::Audit && data.audit_filter_editing {
                    match key.code {
                        KeyCode::Esc => {
                            data.audit_filter.clear();
                            data.audit_filter_editing = false;
                            data.clamp_selections();
                        }
                        KeyCode::Enter => {
                            data.audit_filter_editing = false;
                        }
                        KeyCode::Backspace => {
                            data.audit_filter.pop();
                            data.selected_audit_idx = 0;
                            data.clamp_selections();
                        }
                        KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                            data.audit_filter.clear();
                            data.selected_audit_idx = 0;
                            data.clamp_selections();
                        }
                        KeyCode::Up => data.select_prev(),
                        KeyCode::Down => data.select_next(),
                        KeyCode::Char(ch)
                            if !key.modifiers.contains(KeyModifiers::CONTROL)
                                && !key.modifiers.contains(KeyModifiers::ALT) =>
                        {
                            data.audit_filter.push(ch);
                            data.selected_audit_idx = 0;
                            data.clamp_selections();
                        }
                        _ => {}
                    }
                    continue;
                }

                match key.code {
                    KeyCode::Esc
                        if data.active_tab == Tab::Drift && !data.config_filter.is_empty() =>
                    {
                        data.config_filter.clear();
                        data.clamp_selections();
                        data.status_message = Some("Config search filter cleared.".to_string());
                    }
                    KeyCode::Char('u')
                        if data.active_tab == Tab::Drift
                            && key.modifiers.contains(KeyModifiers::CONTROL) =>
                    {
                        data.config_filter.clear();
                        data.clamp_selections();
                        data.status_message = Some("Config search filter cleared.".to_string());
                    }
                    KeyCode::Char('/') if data.active_tab == Tab::Drift => {
                        data.config_filter_editing = true;
                        data.drift_focus_manifests = true;
                        data.status_message = Some(
                            "Filtering configs & presets (Enter to confirm, Esc/Ctrl+U to clear)..."
                                .to_string(),
                        );
                    }
                    KeyCode::Esc
                        if data.active_tab == Tab::Audit && !data.audit_filter.is_empty() =>
                    {
                        data.audit_filter.clear();
                        data.clamp_selections();
                        data.status_message = Some("Audit filter cleared.".to_string());
                    }
                    KeyCode::Char('u')
                        if data.active_tab == Tab::Audit
                            && key.modifiers.contains(KeyModifiers::CONTROL) =>
                    {
                        data.audit_filter.clear();
                        data.clamp_selections();
                        data.status_message = Some("Audit filter cleared.".to_string());
                    }
                    KeyCode::Char('/') if data.active_tab == Tab::Audit => {
                        data.audit_filter_editing = true;
                        data.status_message = Some(
                            "Filtering audit log (Enter to confirm, Esc/Ctrl+U to clear)..."
                                .to_string(),
                        );
                    }
                    KeyCode::Char('?') | KeyCode::F(1) => {
                        data.help_popup = Some(HelpPopup::new());
                    }
                    KeyCode::Char('q') | KeyCode::Esc => break,
                    KeyCode::Char('1') => data.active_tab = Tab::Nodes,
                    KeyCode::Char('2') => {
                        data.active_tab = Tab::Inventory;
                        refresh_selected_inventory(&mut client, &mut data, false).await;
                    }
                    KeyCode::Char('3') => data.active_tab = Tab::Drift,
                    KeyCode::Char('4') => {
                        data.active_tab = Tab::SecretsVars;
                        refresh_selected_vars(&mut client, &mut data).await;
                    }
                    KeyCode::Char('5') => data.active_tab = Tab::Audit,
                    KeyCode::Char('6') => {
                        data.active_tab = Tab::Firewall;
                        maybe_spawn_firewall_status(&client, &tx, &mut data, true);
                    }
                    KeyCode::Tab | KeyCode::Right => {
                        data.active_tab = data.active_tab.next();
                        on_tab_entered(&mut client, &tx, &mut data).await;
                    }
                    KeyCode::BackTab | KeyCode::Left => {
                        data.active_tab = data.active_tab.prev();
                        on_tab_entered(&mut client, &tx, &mut data).await;
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        let prev_node = data.selected_node_id().map(str::to_string);
                        data.select_next();
                        if data.active_tab == Tab::Nodes
                            && data.selected_node_id() != prev_node.as_deref()
                        {
                            data.selected_inventory_idx = 0;
                            refresh_selected_vars(&mut client, &mut data).await;
                        }
                    }
                    KeyCode::Up | KeyCode::Char('k') => {
                        let prev_node = data.selected_node_id().map(str::to_string);
                        data.select_prev();
                        if data.active_tab == Tab::Nodes
                            && data.selected_node_id() != prev_node.as_deref()
                        {
                            data.selected_inventory_idx = 0;
                            refresh_selected_vars(&mut client, &mut data).await;
                        }
                    }
                    KeyCode::Enter => {
                        if data.active_tab == Tab::Nodes && data.selected_node().is_some() {
                            data.active_tab = Tab::Inventory;
                            data.selected_inventory_idx = 0;
                            refresh_selected_inventory(&mut client, &mut data, false).await;
                        } else if data.active_tab == Tab::Audit {
                            let filtered = data.filtered_audit_logs();
                            if let Some(entry) =
                                filtered.get(data.selected_audit_idx).copied().cloned()
                            {
                                data.logs_popup = Some(format_audit_detail_popup(&entry));
                            } else {
                                data.status_message = Some("No audit entry selected.".to_string());
                            }
                        }
                    }
                    KeyCode::Char('b') if data.active_tab == Tab::Nodes => {
                        data.bootstrap_modal = Some(BootstrapNodeModal::new());
                        data.error_message = None;
                    }
                    KeyCode::Char('v') if data.active_tab == Tab::Inventory => {
                        data.cycle_inventory_section();
                        data.status_message = Some(format!(
                            "Inventory section: {}",
                            data.inventory_section.title()
                        ));
                    }
                    KeyCode::Char('m') if data.active_tab == Tab::Inventory => {
                        data.cycle_package_manager();
                        data.status_message = Some(format!(
                            "Selected package manager: {}",
                            data.selected_package_manager.as_str()
                        ));
                    }
                    KeyCode::Char('u') if data.active_tab == Tab::Inventory => {
                        if let Some(node_id) = data.selected_node_id().map(str::to_string) {
                            let mgr = data.selected_package_manager.as_str().to_string();
                            spawn_package_op(
                                &client,
                                &tx,
                                &mut data,
                                node_id,
                                "update_cache",
                                mgr,
                                String::new(),
                            );
                            last_tick = Instant::now();
                        } else {
                            data.error_message = Some("No node selected.".to_string());
                        }
                    }
                    KeyCode::Char('U') if data.active_tab == Tab::Inventory => {
                        if let Some(node_id) = data.selected_node_id().map(str::to_string) {
                            let mgr = data.selected_package_manager.as_str().to_string();
                            spawn_package_op(
                                &client,
                                &tx,
                                &mut data,
                                node_id,
                                "upgrade_all",
                                mgr,
                                String::new(),
                            );
                            last_tick = Instant::now();
                        } else {
                            data.error_message = Some("No node selected.".to_string());
                        }
                    }
                    KeyCode::Char('/') | KeyCode::Char('f')
                        if data.active_tab == Tab::Inventory =>
                    {
                        if let Some(node_id) = data.selected_node_id().map(str::to_string) {
                            let mgr = data.selected_package_manager.as_str().to_string();
                            data.package_search_modal = Some(PackageSearchModal::new(node_id, mgr));
                            data.error_message = None;
                        } else {
                            data.error_message = Some("No node selected.".to_string());
                        }
                    }
                    KeyCode::Char('s') if data.active_tab == Tab::Inventory => {
                        spawn_inventory_start_stop(&client, &tx, &mut data);
                        last_tick = Instant::now();
                    }
                    KeyCode::Char('x') if data.active_tab == Tab::Inventory => {
                        spawn_inventory_restart(&client, &tx, &mut data);
                        last_tick = Instant::now();
                    }
                    KeyCode::Char('e') if data.active_tab == Tab::Inventory => {
                        spawn_inventory_toggle_enable(&client, &tx, &mut data);
                        last_tick = Instant::now();
                    }
                    KeyCode::Char('d') if data.active_tab == Tab::Inventory => {
                        spawn_inventory_remove_package(&client, &tx, &mut data);
                        last_tick = Instant::now();
                    }
                    KeyCode::Char('p') if data.active_tab == Tab::Inventory => {
                        if let Some(node_id) = data.selected_node_id().map(str::to_string) {
                            data.package_modal = Some(PackageInstallModal {
                                node_id,
                                input: String::new(),
                            });
                            data.error_message = None;
                        } else {
                            data.error_message = Some("No node selected.".to_string());
                        }
                    }
                    KeyCode::Char('l') if data.active_tab == Tab::Inventory => {
                        spawn_open_logs_for_selected_inventory(&client, &tx, &mut data);
                    }
                    KeyCode::Char('h') if data.active_tab == Tab::Inventory => {
                        if let Some(node_id) = data.selected_node_id().map(str::to_string) {
                            let initial_hosts = data
                                .inventory
                                .as_ref()
                                .and_then(|i| i.hosts_content.clone())
                                .filter(|s| !s.is_empty())
                                .unwrap_or_else(|| "127.0.0.1 localhost\n".to_string());
                            match editor::edit_yaml_in_external_editor(
                                &mut terminal,
                                &initial_hosts,
                                &format!("hosts-{node_id}"),
                            ) {
                                Ok(Some(new_content)) => {
                                    match build_hosts_manifest_yaml(new_content) {
                                        Ok(yaml) => {
                                            spawn_inline_manifest_apply_task(
                                                &client,
                                                &tx,
                                                &mut data,
                                                node_id.clone(),
                                                format!("Applying /etc/hosts on {node_id}..."),
                                                format!("Updated /etc/hosts on {node_id}"),
                                                yaml,
                                            );
                                            last_tick = Instant::now();
                                        }
                                        Err(err) => {
                                            data.error_message = Some(format!(
                                                "Failed to build /etc/hosts manifest: {err}"
                                            ));
                                        }
                                    }
                                }
                                Ok(None) => {
                                    data.status_message = Some("/etc/hosts unchanged.".to_string());
                                }
                                Err(err) => {
                                    data.error_message =
                                        Some(format!("External editor error: {err}"));
                                }
                            }
                        } else {
                            data.error_message = Some("No node selected.".to_string());
                        }
                    }
                    KeyCode::Char('n') if data.active_tab == Tab::Inventory => {
                        if let Some(node_id) = data.selected_node_id().map(str::to_string) {
                            let ts = data.inventory.as_ref().and_then(|i| i.time_sync.as_ref());
                            data.ntp_modal = Some(NtpConfigModal::from_inventory(node_id, ts));
                            data.error_message = None;
                        } else {
                            data.error_message = Some("No node selected.".to_string());
                        }
                    }
                    // Tab 3 (Configs & Drift) CRUD, external editor, presets, diff/apply & pane switching
                    KeyCode::Char('w') if data.active_tab == Tab::Drift => {
                        data.drift_focus_manifests = !data.drift_focus_manifests;
                        data.status_message = Some(format!(
                            "Focused: {}",
                            if data.drift_focus_manifests {
                                "Saved Configurations"
                            } else {
                                "Recent Drift Events"
                            }
                        ));
                    }
                    KeyCode::Char('a') if data.active_tab == Tab::Drift => {
                        data.add_policy_modal = Some(AddPolicyModal::new());
                        data.error_message = None;
                    }
                    KeyCode::Char('p') if data.active_tab == Tab::Drift => {
                        data.preset_picker_modal =
                            Some(PresetPickerModal::new(data.config_filter.clone()));
                        data.error_message = None;
                    }
                    KeyCode::Char('e') if data.active_tab == Tab::Drift => {
                        if let Some(m) = data.selected_filtered_manifest().cloned() {
                            let initial_yaml = if m.manifest_yaml.trim().is_empty() {
                                format!("name: {}\npackages: []\nfiles: []\nservices: []\n", m.name)
                            } else {
                                m.manifest_yaml.clone()
                            };
                            match editor::edit_yaml_in_external_editor(
                                &mut terminal,
                                &initial_yaml,
                                &m.name,
                            ) {
                                Ok(Some(edited_yaml)) => {
                                    match cm_core::parse_manifest_yaml(&edited_yaml) {
                                        Ok(_) => {
                                            spawn_put_managed_manifest_yaml(
                                                &client,
                                                &tx,
                                                &mut data,
                                                edited_yaml,
                                                m.drift_policy.clone(),
                                                m.check_interval_secs.max(10),
                                                m.enabled,
                                            );
                                        }
                                        Err(e) => {
                                            data.error_message = Some(format!(
                                                "YAML syntax error (old config preserved): {e}"
                                            ));
                                        }
                                    }
                                }
                                Ok(None) => {
                                    data.status_message =
                                        Some(format!("No changes made to '{}'.", m.name));
                                }
                                Err(e) => {
                                    data.error_message =
                                        Some(format!("External editor error: {e}"));
                                }
                            }
                            last_tick = Instant::now();
                        } else {
                            data.error_message =
                                Some("No saved configuration selected to edit.".to_string());
                        }
                    }
                    KeyCode::Char('n') if data.active_tab == Tab::Drift => {
                        match editor::edit_yaml_in_external_editor(
                            &mut terminal,
                            NEW_CONFIG_TEMPLATE,
                            "new-config",
                        ) {
                            Ok(Some(edited_yaml)) => {
                                match cm_core::parse_manifest_yaml(&edited_yaml) {
                                    Ok(_) => {
                                        spawn_put_managed_manifest_yaml(
                                            &client,
                                            &tx,
                                            &mut data,
                                            edited_yaml,
                                            "alert".to_string(),
                                            60,
                                            true,
                                        );
                                    }
                                    Err(e) => {
                                        data.error_message = Some(format!(
                                            "YAML syntax error (new config not saved): {e}"
                                        ));
                                    }
                                }
                            }
                            Ok(None) => {
                                data.status_message =
                                    Some("New configuration cancelled (unchanged).".to_string());
                            }
                            Err(e) => {
                                data.error_message = Some(format!("External editor error: {e}"));
                            }
                        }
                        last_tick = Instant::now();
                    }
                    KeyCode::Char('D') if data.active_tab == Tab::Drift => {
                        let Some(node_id) = data.selected_node_id().map(str::to_string) else {
                            data.error_message = Some(
                                "Select a node in the Nodes tab first to run Diff.".to_string(),
                            );
                            continue;
                        };
                        let Some(m) = data.selected_filtered_manifest().cloned() else {
                            data.error_message =
                                Some("No saved configuration selected to diff.".to_string());
                            continue;
                        };
                        spawn_manifest_diff_or_apply(&client, &tx, &mut data, node_id, m, false);
                        last_tick = Instant::now();
                    }
                    KeyCode::Char('A') if data.active_tab == Tab::Drift => {
                        let Some(node_id) = data.selected_node_id().map(str::to_string) else {
                            data.error_message =
                                Some("Select a node in the Nodes tab first to Apply.".to_string());
                            continue;
                        };
                        let Some(m) = data.selected_filtered_manifest().cloned() else {
                            data.error_message =
                                Some("No saved configuration selected to apply.".to_string());
                            continue;
                        };
                        spawn_manifest_diff_or_apply(&client, &tx, &mut data, node_id, m, true);
                        last_tick = Instant::now();
                    }
                    KeyCode::Char('d') if data.active_tab == Tab::Drift => {
                        if let Some(m) = data.selected_filtered_manifest().cloned() {
                            spawn_delete_managed_manifest(&client, &tx, &mut data, m.name);
                        } else {
                            data.error_message =
                                Some("No managed manifest selected to delete.".to_string());
                        }
                    }
                    KeyCode::Char('X') if data.active_tab == Tab::Drift => {
                        if let Some(m) = data.selected_filtered_manifest().cloned() {
                            let selected_node = data.selected_node_id().map(str::to_string);
                            data.teardown_modal = Some(TeardownModal::new(m.name, selected_node));
                            data.error_message = None;
                        } else {
                            data.error_message =
                                Some("No saved configuration selected to tear down.".to_string());
                        }
                    }
                    // Tab 6 (Firewall) interactive management
                    KeyCode::Char('r') if data.active_tab == Tab::Firewall => {
                        maybe_spawn_firewall_status(&client, &tx, &mut data, true);
                        last_tick = Instant::now();
                    }
                    KeyCode::Char('b') if data.active_tab == Tab::Firewall => {
                        data.cycle_firewall_backend();
                        data.status_message = Some(format!(
                            "Firewall backend: {}",
                            data.firewall_backend.as_str()
                        ));
                        maybe_spawn_firewall_status(&client, &tx, &mut data, true);
                        last_tick = Instant::now();
                    }
                    KeyCode::Char('t') if data.active_tab == Tab::Firewall => {
                        let Some(node_id) = data.selected_node_id().map(str::to_string) else {
                            data.error_message = Some("No node selected.".to_string());
                            continue;
                        };
                        let currently_enabled =
                            data.firewall_status.as_ref().is_some_and(|fw| fw.enabled);
                        let operation = if currently_enabled {
                            "disable"
                        } else {
                            "enable"
                        };
                        let backend = data.firewall_backend.as_str().to_string();
                        spawn_firewall_op(
                            &client,
                            &tx,
                            &mut data,
                            FirewallOperationRequest {
                                node_id,
                                operation: operation.to_string(),
                                backend,
                                port: String::new(),
                                protocol: String::new(),
                                action: String::new(),
                                from_ip: String::new(),
                                comment: String::new(),
                                rule_id: String::new(),
                            },
                        );
                        last_tick = Instant::now();
                    }
                    KeyCode::Char('a') if data.active_tab == Tab::Firewall => {
                        if let Some(node_id) = data.selected_node_id().map(str::to_string) {
                            data.add_fw_rule_modal = Some(AddFirewallRuleModal::new(
                                node_id,
                                data.firewall_backend.as_str().to_string(),
                            ));
                            data.error_message = None;
                        } else {
                            data.error_message = Some("No node selected.".to_string());
                        }
                    }
                    KeyCode::Char('d') if data.active_tab == Tab::Firewall => {
                        let Some(node_id) = data.selected_node_id().map(str::to_string) else {
                            data.error_message = Some("No node selected.".to_string());
                            continue;
                        };
                        let Some(rule) = data
                            .firewall_status
                            .as_ref()
                            .and_then(|fw| fw.rules.get(data.selected_fw_rule_idx))
                            .cloned()
                        else {
                            data.error_message =
                                Some("No firewall rule selected to delete.".to_string());
                            continue;
                        };
                        let backend = data.firewall_backend.as_str().to_string();
                        spawn_firewall_op(
                            &client,
                            &tx,
                            &mut data,
                            FirewallOperationRequest {
                                node_id,
                                operation: "delete_rule".to_string(),
                                backend,
                                port: String::new(),
                                protocol: String::new(),
                                action: String::new(),
                                from_ip: String::new(),
                                comment: String::new(),
                                rule_id: rule.id,
                            },
                        );
                        last_tick = Instant::now();
                    }
                    // Tab 4 (Secrets & Vars) CRUD & pane switching
                    KeyCode::Char('w') if data.active_tab == Tab::SecretsVars => {
                        data.secrets_vars_focus = match data.secrets_vars_focus {
                            SecretsVarsFocus::Secrets => SecretsVarsFocus::Vars,
                            SecretsVarsFocus::Vars => SecretsVarsFocus::Secrets,
                        };
                        data.status_message = Some(format!(
                            "Focused: {}",
                            match data.secrets_vars_focus {
                                SecretsVarsFocus::Secrets => "Encrypted Secrets",
                                SecretsVarsFocus::Vars => "Per-Node Variables",
                            }
                        ));
                    }
                    KeyCode::Char('s') if data.active_tab == Tab::SecretsVars => {
                        let node_id = data.selected_node_id().map(str::to_string);
                        data.add_secret_modal = Some(AddSecretModal::new(node_id));
                        data.error_message = None;
                    }
                    KeyCode::Char('v') if data.active_tab == Tab::SecretsVars => {
                        if let Some(node_id) = data.selected_node_id().map(str::to_string) {
                            data.add_var_modal = Some(AddVarModal::new(node_id));
                            data.error_message = None;
                        } else {
                            data.error_message = Some(
                                "Select a node in the Nodes tab first to add a variable."
                                    .to_string(),
                            );
                        }
                    }
                    KeyCode::Char('d') if data.active_tab == Tab::SecretsVars => {
                        match data.secrets_vars_focus {
                            SecretsVarsFocus::Secrets => {
                                if let Some(sec) =
                                    data.secrets.get(data.selected_secret_idx).cloned()
                                {
                                    spawn_delete_secret(
                                        &client,
                                        &tx,
                                        &mut data,
                                        sec.name,
                                        sec.node_id,
                                    );
                                } else {
                                    data.error_message =
                                        Some("No secret selected to delete.".to_string());
                                }
                            }
                            SecretsVarsFocus::Vars => {
                                if let Some(var) =
                                    data.node_vars.get(data.selected_var_idx).cloned()
                                {
                                    spawn_delete_node_var(
                                        &client,
                                        &tx,
                                        &mut data,
                                        var.node_id,
                                        var.key,
                                    );
                                } else {
                                    data.error_message =
                                        Some("No variable selected to delete.".to_string());
                                }
                            }
                        }
                    }
                    KeyCode::Char('r') => {
                        data.status_message = Some("Refreshing...".to_string());
                        terminal.draw(|f| draw_ui(f, &data))?;
                        refresh_all(&mut client, &mut data).await;
                        last_tick = Instant::now();
                    }
                    KeyCode::Char('i') => {
                        if let Some(node_id) = data.selected_node_id().map(str::to_string) {
                            spawn_live_inventory(&client, &tx, &mut data, node_id);
                        } else {
                            data.error_message = Some("No node selected.".to_string());
                        }
                    }
                    KeyCode::Char('c') => {
                        spawn_drift_check(&client, &tx, &mut data);
                        last_tick = Instant::now();
                    }
                    _ => {}
                }
            }
        }

        if last_tick.elapsed() >= refresh_interval {
            refresh_all(&mut client, &mut data).await;
            last_tick = Instant::now();
        }
    }

    terminal.show_cursor()?;
    Ok(())
}

fn apply_async_event(
    data: &mut TuiData,
    event: AsyncEvent,
    client: &AdminServiceClient<Channel>,
    tx: &mpsc::UnboundedSender<AsyncEvent>,
) {
    match event {
        AsyncEvent::InventoryLoaded {
            task_id,
            node_id,
            collected_at,
            snapshot,
            live,
        } => {
            data.finish_task(task_id);
            match snapshot {
                Ok(snap) => {
                    data.inventory_node_id = Some(node_id.clone());
                    data.inventory_collected_at = Some(collected_at);
                    data.inventory = Some(*snap);
                    data.clamp_selections();
                    data.error_message = None;
                    data.status_message = Some(format!(
                        "Loaded {} inventory for {node_id}",
                        if live { "live" } else { "cached" }
                    ));
                }
                Err(err) => {
                    data.error_message = Some(err);
                }
            }
        }
        AsyncEvent::DriftCheckDone { task_id, result } => {
            data.finish_task(task_id);
            match result {
                Ok((events, count)) => {
                    data.drift_events = events;
                    data.clamp_selections();
                    data.error_message = None;
                    data.status_message = Some(format!(
                        "Drift check complete ({count} event{})",
                        if count == 1 { "" } else { "s" }
                    ));
                }
                Err(err) => {
                    data.error_message = Some(err);
                }
            }
        }
        AsyncEvent::LogsLoaded {
            task_id,
            node_id,
            source_type,
            target,
            working_dir,
            result,
        } => {
            data.finish_task(task_id);
            match result {
                Ok(lines) => {
                    let count = lines.len();
                    data.logs_popup = Some(LogsPopup {
                        node_id: node_id.clone(),
                        source_type: source_type.clone(),
                        target: target.clone(),
                        working_dir,
                        lines,
                        scroll: 0,
                    });
                    data.error_message = None;
                    data.status_message = Some(format!(
                        "Loaded {count} log lines for {source_type}/{target} on {node_id}"
                    ));
                }
                Err(err) => {
                    data.error_message = Some(err);
                }
            }
        }
        AsyncEvent::ActionCompleted {
            task_id,
            node_id,
            refresh_inventory,
            output_popup,
            outcome,
        } => {
            data.finish_task(task_id);
            if let Some(popup) = output_popup {
                data.logs_popup = Some(popup);
            }
            match outcome {
                Ok(msg) => {
                    data.error_message = None;
                    data.status_message = Some(msg);
                    if refresh_inventory {
                        spawn_live_inventory(client, tx, data, node_id);
                    }
                }
                Err(err) => {
                    data.error_message = Some(err);
                }
            }
        }
        AsyncEvent::PackageSearchDone {
            task_id,
            node_id,
            query,
            result,
        } => {
            data.finish_task(task_id);
            match result {
                Ok((mgr, results)) => {
                    let count = results.len();
                    if let Some(modal) = &mut data.package_search_modal {
                        modal.searching = false;
                        modal.searched = true;
                        modal.selected_idx = 0;
                        modal.focus_results = !results.is_empty();
                        modal.results = results;
                        modal.status = Some(format!(
                            "Found {count} package{} via {mgr} for '{query}'",
                            if count == 1 { "" } else { "s" }
                        ));
                    }
                    data.error_message = None;
                    data.status_message = Some(format!(
                        "Package search on {node_id} ({mgr}): {count} result{}",
                        if count == 1 { "" } else { "s" }
                    ));
                }
                Err(err) => {
                    if let Some(modal) = &mut data.package_search_modal {
                        modal.searching = false;
                        modal.searched = true;
                        modal.status = Some(format!("Search failed: {err}"));
                    }
                    data.error_message = Some(err);
                }
            }
        }
        AsyncEvent::CrudCompleted {
            task_id,
            outcome,
            manifests,
            secrets,
            vars,
        } => {
            data.finish_task(task_id);
            if let Some(list) = manifests {
                data.manifests = list;
            }
            if let Some(list) = secrets {
                data.secrets = list;
            }
            if let Some(list) = vars {
                data.node_vars = list;
            }
            data.clamp_selections();
            match outcome {
                Ok(msg) => {
                    data.error_message = None;
                    data.status_message = Some(msg);
                }
                Err(err) => {
                    data.error_message = Some(err);
                }
            }
        }
        AsyncEvent::FirewallUpdated {
            task_id,
            node_id,
            response,
            status_note,
        } => {
            data.finish_task(task_id);
            match response {
                Ok(fw) => {
                    data.firewall_node_id = Some(node_id.clone());
                    let state_str = if fw.enabled { "ACTIVE" } else { "INACTIVE" };
                    let backend_str = if fw.backend.is_empty() {
                        data.firewall_backend.as_str().to_string()
                    } else {
                        fw.backend.clone()
                    };
                    let rules_count = fw.rules.len();
                    data.firewall_status = Some(fw);
                    data.clamp_selections();
                    data.error_message = None;
                    data.status_message = Some(status_note.unwrap_or_else(|| {
                        format!(
                            "Firewall on {node_id} ({backend_str}): {state_str}, {rules_count} rule{}",
                            if rules_count == 1 { "" } else { "s" }
                        )
                    }));
                }
                Err(err) => {
                    data.error_message = Some(err);
                }
            }
        }
        AsyncEvent::TeardownCompleted {
            task_id,
            outcome,
            output_popup,
            manifests,
            audit_logs,
        } => {
            data.finish_task(task_id);
            if let Some(list) = manifests {
                data.manifests = list;
            }
            if let Some(logs) = audit_logs {
                data.audit_logs = logs;
            }
            data.clamp_selections();
            if let Some(popup) = output_popup {
                data.logs_popup = Some(popup);
            }
            match outcome {
                Ok(msg) => {
                    data.error_message = None;
                    data.status_message = Some(msg);
                }
                Err(err) => {
                    data.error_message = Some(err);
                }
            }
        }
        AsyncEvent::NodeBootstrapped {
            task_id,
            outcome,
            nodes,
        } => {
            data.finish_task(task_id);
            if let Some(list) = nodes {
                data.nodes = list;
                data.clamp_selections();
            }
            match outcome {
                Ok(msg) => {
                    data.error_message = None;
                    data.status_message = Some(msg);
                }
                Err(err) => {
                    data.error_message = Some(err);
                }
            }
        }
    }
}

async fn on_tab_entered(
    client: &mut AdminServiceClient<Channel>,
    tx: &mpsc::UnboundedSender<AsyncEvent>,
    data: &mut TuiData,
) {
    match data.active_tab {
        Tab::Inventory => refresh_selected_inventory(client, data, false).await,
        Tab::SecretsVars => refresh_selected_vars(client, data).await,
        Tab::Firewall => maybe_spawn_firewall_status(client, tx, data, true),
        _ => {}
    }
}

async fn refresh_all(client: &mut AdminServiceClient<Channel>, data: &mut TuiData) {
    let mut errors = Vec::new();

    match client
        .list_nodes(ListNodesRequest {
            filter_tags: Vec::new(),
        })
        .await
    {
        Ok(resp) => data.nodes = resp.into_inner().nodes,
        Err(e) => errors.push(format!("nodes: {}", e.message())),
    }
    data.clamp_selections();

    match client
        .list_managed_manifests(ListManagedManifestsRequest {})
        .await
    {
        Ok(resp) => data.manifests = resp.into_inner().manifests,
        Err(e) => errors.push(format!("manifests: {}", e.message())),
    }

    match client
        .list_drift_events(ListDriftEventsRequest {
            node_id: String::new(),
            limit: 50,
        })
        .await
    {
        Ok(resp) => data.drift_events = resp.into_inner().events,
        Err(e) => errors.push(format!("drift: {}", e.message())),
    }

    match client
        .list_secrets(ListSecretsRequest {
            node_id: String::new(),
        })
        .await
    {
        Ok(resp) => data.secrets = resp.into_inner().secrets,
        Err(e) => errors.push(format!("secrets: {}", e.message())),
    }

    match client
        .list_audit_logs(ListAuditLogsRequest {
            node_id: String::new(),
            limit: 100,
        })
        .await
    {
        Ok(resp) => data.audit_logs = resp.into_inner().entries,
        Err(e) => errors.push(format!("audit: {}", e.message())),
    }

    refresh_selected_vars(client, data).await;

    if data.active_tab == Tab::Inventory {
        refresh_selected_inventory(client, data, false).await;
    }

    if data.active_tab == Tab::Firewall {
        if let Some(node_id) = data.selected_node_id().map(str::to_string) {
            let backend = data.firewall_backend.as_str().to_string();
            if let Ok(resp) = client
                .firewall_operation(FirewallOperationRequest {
                    node_id: node_id.clone(),
                    operation: "status".to_string(),
                    backend,
                    port: String::new(),
                    protocol: String::new(),
                    action: String::new(),
                    from_ip: String::new(),
                    comment: String::new(),
                    rule_id: String::new(),
                })
                .await
            {
                let inner = resp.into_inner();
                if inner.success {
                    data.firewall_node_id = Some(node_id);
                    data.firewall_status = Some(inner);
                }
            }
        }
    }

    data.clamp_selections();
    data.last_refresh_unix = Some(Utc::now().timestamp());

    if errors.is_empty() {
        data.error_message = None;
        if data.in_flight.is_none() {
            data.status_message = Some(format!(
                "Synced at {}",
                format_unix_ts(data.last_refresh_unix.unwrap_or_default())
            ));
        }
    } else {
        data.error_message = Some(format!("RPC errors: {}", errors.join(" | ")));
    }
}

async fn refresh_selected_vars(client: &mut AdminServiceClient<Channel>, data: &mut TuiData) {
    let node_id = data.selected_node_id().unwrap_or("").to_string();
    match client
        .list_node_variables(ListNodeVariablesRequest { node_id })
        .await
    {
        Ok(resp) => data.node_vars = resp.into_inner().variables,
        Err(e) => {
            data.error_message = Some(format!("ListNodeVariables failed: {}", e.message()));
        }
    }
}

async fn refresh_selected_inventory(
    client: &mut AdminServiceClient<Channel>,
    data: &mut TuiData,
    live_refresh: bool,
) {
    let Some(node_id) = data.selected_node_id().map(str::to_string) else {
        data.inventory = None;
        data.inventory_node_id = None;
        data.inventory_collected_at = None;
        return;
    };

    if !live_refresh && data.inventory_node_id.as_deref() == Some(node_id.as_str()) {
        return;
    }

    match client
        .get_inventory(GetInventoryRequest {
            node_id: node_id.clone(),
            refresh: live_refresh,
        })
        .await
    {
        Ok(resp) => {
            let inner = resp.into_inner();
            data.inventory_node_id = Some(inner.node_id.clone());
            data.inventory_collected_at = Some(inner.collected_at_unix);
            match serde_json::from_str::<InventorySnapshot>(&inner.snapshot_json) {
                Ok(snap) => {
                    data.inventory = Some(snap);
                    data.error_message = None;
                    if data.in_flight.is_none() {
                        data.status_message = Some(format!(
                            "Loaded {} inventory for {}",
                            if live_refresh { "live" } else { "cached" },
                            node_id
                        ));
                    }
                }
                Err(e) => {
                    data.inventory = None;
                    data.error_message = Some(format!("Failed to parse inventory JSON: {e}"));
                }
            }
        }
        Err(e) => {
            data.error_message = Some(format!("GetInventory({node_id}) failed: {}", e.message()));
        }
    }
}

fn spawn_live_inventory(
    client: &AdminServiceClient<Channel>,
    tx: &mpsc::UnboundedSender<AsyncEvent>,
    data: &mut TuiData,
    node_id: String,
) {
    let task_id = data.start_task(format!("Refreshing live inventory on {node_id}..."));
    let mut client = client.clone();
    let tx = tx.clone();
    tokio::spawn(async move {
        let ev = match client
            .get_inventory(GetInventoryRequest {
                node_id: node_id.clone(),
                refresh: true,
            })
            .await
        {
            Ok(resp) => {
                let inner = resp.into_inner();
                let parsed = serde_json::from_str::<InventorySnapshot>(&inner.snapshot_json)
                    .map(Box::new)
                    .map_err(|e| format!("Failed to parse inventory JSON: {e}"));
                AsyncEvent::InventoryLoaded {
                    task_id,
                    node_id: inner.node_id,
                    collected_at: inner.collected_at_unix,
                    snapshot: parsed,
                    live: true,
                }
            }
            Err(e) => AsyncEvent::InventoryLoaded {
                task_id,
                node_id: node_id.clone(),
                collected_at: 0,
                snapshot: Err(format!("GetInventory({node_id}) failed: {}", e.message())),
                live: true,
            },
        };
        let _ = tx.send(ev);
    });
}

fn spawn_drift_check(
    client: &AdminServiceClient<Channel>,
    tx: &mpsc::UnboundedSender<AsyncEvent>,
    data: &mut TuiData,
) {
    let target = if data.active_tab == Tab::Nodes || data.active_tab == Tab::Inventory {
        data.selected_node_id().unwrap_or("").to_string()
    } else {
        String::new()
    };
    let label = if target.is_empty() {
        "Running live drift check across fleet...".to_string()
    } else {
        format!("Running live drift check on {target}...")
    };
    let task_id = data.start_task(label);
    let mut client = client.clone();
    let tx = tx.clone();
    tokio::spawn(async move {
        let result = match client
            .trigger_drift_check(TriggerDriftCheckRequest { node_id: target })
            .await
        {
            Ok(resp) => {
                let events = resp.into_inner().events;
                let count = events.len();
                let all_events = if !events.is_empty() {
                    if let Ok(list_resp) = client
                        .list_drift_events(ListDriftEventsRequest {
                            node_id: String::new(),
                            limit: 50,
                        })
                        .await
                    {
                        list_resp.into_inner().events
                    } else {
                        events
                    }
                } else {
                    match client
                        .list_drift_events(ListDriftEventsRequest {
                            node_id: String::new(),
                            limit: 50,
                        })
                        .await
                    {
                        Ok(list_resp) => list_resp.into_inner().events,
                        Err(_) => Vec::new(),
                    }
                };
                Ok((all_events, count))
            }
            Err(e) => Err(format!("TriggerDriftCheck failed: {}", e.message())),
        };
        let _ = tx.send(AsyncEvent::DriftCheckDone { task_id, result });
    });
}

fn build_service_manifest_yaml(service_name: &str, state: &str, enabled: Option<bool>) -> String {
    let quoted_name =
        serde_json::to_string(service_name).unwrap_or_else(|_| format!("\"{service_name}\""));
    let mut yaml =
        format!("name: tui-quick-action\nservices:\n  - name: {quoted_name}\n    state: {state}\n");
    if let Some(en) = enabled {
        yaml.push_str(&format!("    enabled: {en}\n"));
    }
    yaml
}

#[allow(dead_code)]
fn build_package_manifest_yaml(package_name: &str, state: &str) -> String {
    let quoted_name =
        serde_json::to_string(package_name).unwrap_or_else(|_| format!("\"{package_name}\""));
    format!("name: tui-quick-action\npackages:\n  - name: {quoted_name}\n    state: {state}\n")
}

async fn apply_inline_manifest(
    client: &mut AdminServiceClient<Channel>,
    node_id: &str,
    manifest_yaml: String,
) -> std::result::Result<(), String> {
    let resp = client
        .apply_manifest(AdminApplyManifestRequest {
            manifest_yaml,
            template_files: HashMap::new(),
            variables: HashMap::new(),
            target_node_ids: vec![node_id.to_string()],
            dry_run: false,
        })
        .await
        .map_err(|e| format!("ApplyManifest RPC failed: {}", e.message()))?
        .into_inner();

    if let Some(result) = resp.results.first() {
        if result.success {
            Ok(())
        } else {
            Err(if result.error_message.is_empty() {
                "apply failed on node".to_string()
            } else {
                result.error_message.clone()
            })
        }
    } else {
        Err("no result returned from server".to_string())
    }
}

pub fn format_audit_detail_popup(entry: &AuditLogEntry) -> LogsPopup {
    let pretty_details = if entry.details_json.trim().is_empty() {
        "(none)".to_string()
    } else {
        match serde_json::from_str::<serde_json::Value>(&entry.details_json) {
            Ok(val) => {
                serde_json::to_string_pretty(&val).unwrap_or_else(|_| entry.details_json.clone())
            }
            Err(_) => entry.details_json.clone(),
        }
    };

    let mut lines = vec![
        format!("ID:          {}", entry.id),
        format!("Timestamp:   {}", format_unix_ts(entry.timestamp_unix)),
        format!("Actor:       {}", dash_if_empty(&entry.actor)),
        format!("Action:      {}", entry.action),
        format!("Target Node: {}", dash_if_empty(&entry.target_node_id)),
        format!("Status:      {}", entry.status),
        String::new(),
        "--- Details ---".to_string(),
    ];
    lines.extend(pretty_details.lines().map(str::to_string));

    LogsPopup {
        node_id: if entry.target_node_id.is_empty() {
            "global".to_string()
        } else {
            entry.target_node_id.clone()
        },
        source_type: "audit".to_string(),
        target: format!("Audit #{} — {} ({})", entry.id, entry.action, entry.status),
        working_dir: String::new(),
        lines,
        scroll: 0,
    }
}

pub fn build_hosts_manifest_yaml(new_content: String) -> Result<String> {
    let manifest = cm_core::Manifest {
        name: "tui-update-hosts".to_string(),
        targets: cm_core::TargetSelector::default(),
        variables: std::collections::BTreeMap::new(),
        packages: Vec::new(),
        files: vec![cm_core::FileSpec {
            path: "/etc/hosts".to_string(),
            state: cm_core::FileState::Present,
            content: Some(new_content),
            template: None,
            owner: Some("root:root".to_string()),
            mode: Some("0644".to_string()),
            validate_cmd: None,
            notify_service: None,
        }],
        services: Vec::new(),
        docker_compose: Vec::new(),
    };
    serde_json::to_string_pretty(&manifest).context("failed to serialize /etc/hosts manifest")
}

pub fn build_ntp_manifest_yaml(modal: &NtpConfigModal) -> std::result::Result<String, String> {
    let tz = modal.timezone.trim();
    if tz.is_empty() {
        return Err("Timezone cannot be empty (e.g. UTC or Europe/Warsaw).".to_string());
    }
    if !tz
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '+'))
    {
        return Err(
            "Timezone contains invalid characters (allowed: letters, digits, '/', '_', '-', '+')."
                .to_string(),
        );
    }

    let servers: Vec<&str> = modal.ntp_servers.split_whitespace().collect();
    if modal.ntp_enabled && servers.is_empty() {
        return Err("Provide at least one NTP server when NTP is enabled.".to_string());
    }
    for srv in &servers {
        if !srv
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
        {
            return Err(format!("Invalid NTP server hostname/IP: '{srv}'"));
        }
    }

    let ntp_line = if servers.is_empty() {
        "#NTP=".to_string()
    } else {
        format!("NTP={}", servers.join(" "))
    };
    let timesyncd_conf = format!("# Managed by ConfigManager\n[Time]\n{ntp_line}\n");
    let ntp_bool = if modal.ntp_enabled { "true" } else { "false" };
    let validate_cmd = format!("timedatectl set-timezone '{tz}' && timedatectl set-ntp {ntp_bool}");

    let manifest = cm_core::Manifest {
        name: "tui-ntp-config".to_string(),
        targets: cm_core::TargetSelector::default(),
        variables: std::collections::BTreeMap::new(),
        packages: Vec::new(),
        files: vec![cm_core::FileSpec {
            path: "/etc/systemd/timesyncd.conf".to_string(),
            state: cm_core::FileState::Present,
            content: Some(timesyncd_conf),
            template: None,
            owner: Some("root:root".to_string()),
            mode: Some("0644".to_string()),
            validate_cmd: Some(validate_cmd),
            notify_service: if modal.ntp_enabled {
                Some("systemd-timesyncd".to_string())
            } else {
                None
            },
        }],
        services: vec![cm_core::ServiceSpec {
            name: "systemd-timesyncd".to_string(),
            enabled: Some(modal.ntp_enabled),
            state: if modal.ntp_enabled {
                cm_core::ServiceState::Running
            } else {
                cm_core::ServiceState::Stopped
            },
        }],
        docker_compose: Vec::new(),
    };

    serde_json::to_string_pretty(&manifest)
        .map_err(|e| format!("Failed to serialize NTP manifest: {e}"))
}

fn spawn_bootstrap_node_task(
    client: &AdminServiceClient<Channel>,
    tx: &mpsc::UnboundedSender<AsyncEvent>,
    data: &mut TuiData,
    req: BootstrapNodeRequest,
) {
    let label = format!(
        "Bootstrapping {}:{} as {}...",
        req.host, req.port, req.username
    );
    let task_id = data.start_task(label);
    let mut client = client.clone();
    let tx = tx.clone();

    tokio::spawn(async move {
        let mut nodes = None;
        let outcome = match client.bootstrap_node(req).await {
            Ok(resp) => {
                let inner = resp.into_inner();
                if inner.success {
                    nodes = client
                        .list_nodes(ListNodesRequest {
                            filter_tags: Vec::new(),
                        })
                        .await
                        .ok()
                        .map(|r| r.into_inner().nodes);
                    let arch = if inner.detected_arch.trim().is_empty() {
                        "unknown"
                    } else {
                        inner.detected_arch.trim()
                    };
                    Ok(format!("Bootstrapped {} ({arch})", inner.node_id))
                } else {
                    Err(format!("Bootstrap failed: {}", inner.message))
                }
            }
            Err(e) => Err(format!("BootstrapNode RPC failed: {e}")),
        };
        let _ = tx.send(AsyncEvent::NodeBootstrapped {
            task_id,
            outcome,
            nodes,
        });
    });
}

fn spawn_inline_manifest_apply_task(
    client: &AdminServiceClient<Channel>,
    tx: &mpsc::UnboundedSender<AsyncEvent>,
    data: &mut TuiData,
    node_id: String,
    label: String,
    success_msg: String,
    manifest_yaml: String,
) {
    let task_id = data.start_task(label);
    let mut client = client.clone();
    let tx = tx.clone();

    tokio::spawn(async move {
        let outcome = apply_inline_manifest(&mut client, &node_id, manifest_yaml)
            .await
            .map(|()| success_msg);
        let _ = tx.send(AsyncEvent::ActionCompleted {
            task_id,
            node_id,
            refresh_inventory: outcome.is_ok(),
            output_popup: None,
            outcome,
        });
    });
}

fn format_time_sync_summary(ts: &cm_core::TimeSyncInfo) -> String {
    let tz = if ts.timezone.trim().is_empty() {
        "-"
    } else {
        ts.timezone.trim()
    };
    let ntp_state = if !ts.ntp_enabled {
        "disabled"
    } else if ts.ntp_synchronized {
        "synced"
    } else {
        "unsynced"
    };
    let servers = if ts.ntp_servers.is_empty() {
        String::new()
    } else {
        format!(" ({})", ts.ntp_servers.join(", "))
    };
    format!("TZ: {tz} | NTP: {ntp_state}{servers}")
}

async fn execute_container_action(
    client: &mut AdminServiceClient<Channel>,
    node_id: &str,
    target_type: &str,
    target: &str,
    action: &str,
    working_dir: &str,
) -> std::result::Result<(), String> {
    let resp = client
        .container_action(ContainerActionRequest {
            node_id: node_id.to_string(),
            target_type: target_type.to_string(),
            target: target.to_string(),
            action: action.to_string(),
            working_dir: working_dir.to_string(),
        })
        .await
        .map_err(|e| format!("ContainerAction RPC failed: {}", e.message()))?
        .into_inner();

    if resp.success {
        Ok(())
    } else {
        Err(if resp.error_message.is_empty() {
            "container action failed".to_string()
        } else {
            resp.error_message
        })
    }
}

fn spawn_inventory_start_stop(
    client: &AdminServiceClient<Channel>,
    tx: &mpsc::UnboundedSender<AsyncEvent>,
    data: &mut TuiData,
) {
    let Some(node_id) = data.selected_node_id().map(str::to_string) else {
        data.error_message = Some("No node selected.".to_string());
        return;
    };
    let Some(snap) = &data.inventory else {
        data.error_message = Some("No inventory loaded.".to_string());
        return;
    };

    match data.inventory_section {
        InventorySection::Services => {
            let Some(unit) = snap.systemd_units.get(data.selected_inventory_idx) else {
                data.error_message = Some("No service selected.".to_string());
                return;
            };
            let target_state = if unit.active_state == "active" {
                "stopped"
            } else {
                "running"
            };
            let name = unit.name.clone();
            let yaml = build_service_manifest_yaml(&name, target_state, None);
            let task_id = data.start_task(format!(
                "Setting service '{name}' -> {target_state} on {node_id}..."
            ));
            let mut client = client.clone();
            let tx = tx.clone();
            tokio::spawn(async move {
                let outcome = apply_inline_manifest(&mut client, &node_id, yaml)
                    .await
                    .map(|()| format!("Service '{name}' -> {target_state} on {node_id}"));
                let _ = tx.send(AsyncEvent::ActionCompleted {
                    task_id,
                    node_id,
                    refresh_inventory: true,
                    output_popup: None,
                    outcome,
                });
            });
        }
        InventorySection::Containers => {
            let Some(ctr) = snap.docker_containers.get(data.selected_inventory_idx) else {
                data.error_message = Some("No container selected.".to_string());
                return;
            };
            let action = if ctr.state.eq_ignore_ascii_case("running") {
                "stop"
            } else {
                "start"
            };
            let name = ctr.name.clone();
            let task_id = data.start_task(format!(
                "Running docker {action} on '{name}' ({node_id})..."
            ));
            let mut client = client.clone();
            let tx = tx.clone();
            tokio::spawn(async move {
                let outcome =
                    execute_container_action(&mut client, &node_id, "docker", &name, action, "")
                        .await
                        .map(|()| format!("Container '{name}' {action} succeeded on {node_id}"));
                let _ = tx.send(AsyncEvent::ActionCompleted {
                    task_id,
                    node_id,
                    refresh_inventory: true,
                    output_popup: None,
                    outcome,
                });
            });
        }
        InventorySection::Compose => {
            let Some(proj) = snap
                .docker_compose_projects
                .get(data.selected_inventory_idx)
            else {
                data.error_message = Some("No compose project selected.".to_string());
                return;
            };
            let action = if proj.status.to_ascii_lowercase().contains("running") {
                "down"
            } else {
                "up"
            };
            let name = proj.name.clone();
            let working_dir = proj.working_dir.clone().unwrap_or_default();
            let task_id = data.start_task(format!(
                "Running compose {action} on '{name}' ({node_id})..."
            ));
            let mut client = client.clone();
            let tx = tx.clone();
            tokio::spawn(async move {
                let outcome = execute_container_action(
                    &mut client,
                    &node_id,
                    "compose",
                    &name,
                    action,
                    &working_dir,
                )
                .await
                .map(|()| format!("Compose '{name}' {action} succeeded on {node_id}"));
                let _ = tx.send(AsyncEvent::ActionCompleted {
                    task_id,
                    node_id,
                    refresh_inventory: true,
                    output_popup: None,
                    outcome,
                });
            });
        }
        InventorySection::Packages => {
            data.status_message = Some(
                "Packages: press [/] search, [p] install, [d] remove, [u] update, [U] upgrade."
                    .to_string(),
            );
        }
    }
}

fn spawn_inventory_restart(
    client: &AdminServiceClient<Channel>,
    tx: &mpsc::UnboundedSender<AsyncEvent>,
    data: &mut TuiData,
) {
    let Some(node_id) = data.selected_node_id().map(str::to_string) else {
        data.error_message = Some("No node selected.".to_string());
        return;
    };
    let Some(snap) = &data.inventory else {
        data.error_message = Some("No inventory loaded.".to_string());
        return;
    };

    match data.inventory_section {
        InventorySection::Services => {
            let Some(unit) = snap.systemd_units.get(data.selected_inventory_idx) else {
                data.error_message = Some("No service selected.".to_string());
                return;
            };
            let name = unit.name.clone();
            let yaml = build_service_manifest_yaml(&name, "restarted", None);
            let task_id = data.start_task(format!("Restarting service '{name}' on {node_id}..."));
            let mut client = client.clone();
            let tx = tx.clone();
            tokio::spawn(async move {
                let outcome = apply_inline_manifest(&mut client, &node_id, yaml)
                    .await
                    .map(|()| format!("Service '{name}' restarted on {node_id}"));
                let _ = tx.send(AsyncEvent::ActionCompleted {
                    task_id,
                    node_id,
                    refresh_inventory: true,
                    output_popup: None,
                    outcome,
                });
            });
        }
        InventorySection::Containers => {
            let Some(ctr) = snap.docker_containers.get(data.selected_inventory_idx) else {
                data.error_message = Some("No container selected.".to_string());
                return;
            };
            let name = ctr.name.clone();
            let task_id = data.start_task(format!("Restarting container '{name}' on {node_id}..."));
            let mut client = client.clone();
            let tx = tx.clone();
            tokio::spawn(async move {
                let outcome =
                    execute_container_action(&mut client, &node_id, "docker", &name, "restart", "")
                        .await
                        .map(|()| format!("Container '{name}' restarted on {node_id}"));
                let _ = tx.send(AsyncEvent::ActionCompleted {
                    task_id,
                    node_id,
                    refresh_inventory: true,
                    output_popup: None,
                    outcome,
                });
            });
        }
        InventorySection::Compose => {
            let Some(proj) = snap
                .docker_compose_projects
                .get(data.selected_inventory_idx)
            else {
                data.error_message = Some("No compose project selected.".to_string());
                return;
            };
            let name = proj.name.clone();
            let working_dir = proj.working_dir.clone().unwrap_or_default();
            let task_id = data.start_task(format!("Restarting compose '{name}' on {node_id}..."));
            let mut client = client.clone();
            let tx = tx.clone();
            tokio::spawn(async move {
                let outcome = execute_container_action(
                    &mut client,
                    &node_id,
                    "compose",
                    &name,
                    "restart",
                    &working_dir,
                )
                .await
                .map(|()| format!("Compose '{name}' restarted on {node_id}"));
                let _ = tx.send(AsyncEvent::ActionCompleted {
                    task_id,
                    node_id,
                    refresh_inventory: true,
                    output_popup: None,
                    outcome,
                });
            });
        }
        InventorySection::Packages => {
            data.status_message = Some("Restart is not applicable to packages.".to_string());
        }
    }
}

fn spawn_inventory_toggle_enable(
    client: &AdminServiceClient<Channel>,
    tx: &mpsc::UnboundedSender<AsyncEvent>,
    data: &mut TuiData,
) {
    if data.inventory_section != InventorySection::Services {
        data.status_message =
            Some("Enable/disable is only available in the Services section.".to_string());
        return;
    }
    let Some(node_id) = data.selected_node_id().map(str::to_string) else {
        data.error_message = Some("No node selected.".to_string());
        return;
    };
    let Some(snap) = &data.inventory else {
        data.error_message = Some("No inventory loaded.".to_string());
        return;
    };
    let Some(unit) = snap.systemd_units.get(data.selected_inventory_idx) else {
        data.error_message = Some("No service selected.".to_string());
        return;
    };

    let name = unit.name.clone();
    let new_enabled = !unit.enabled;
    let current_state = if unit.active_state == "active" {
        "running"
    } else {
        "stopped"
    };
    let yaml = build_service_manifest_yaml(&name, current_state, Some(new_enabled));
    let verb = if new_enabled { "Enabling" } else { "Disabling" };
    let task_id = data.start_task(format!("{verb} service '{name}' on {node_id}..."));
    let mut client = client.clone();
    let tx = tx.clone();
    tokio::spawn(async move {
        let outcome = apply_inline_manifest(&mut client, &node_id, yaml)
            .await
            .map(|()| {
                format!(
                    "Service '{name}' {} on {node_id}",
                    if new_enabled { "enabled" } else { "disabled" }
                )
            });
        let _ = tx.send(AsyncEvent::ActionCompleted {
            task_id,
            node_id,
            refresh_inventory: true,
            output_popup: None,
            outcome,
        });
    });
}

fn spawn_inventory_remove_package(
    client: &AdminServiceClient<Channel>,
    tx: &mpsc::UnboundedSender<AsyncEvent>,
    data: &mut TuiData,
) {
    if data.inventory_section != InventorySection::Packages {
        data.status_message =
            Some("Package removal [d] is only available in the Packages section.".to_string());
        return;
    }
    let Some(node_id) = data.selected_node_id().map(str::to_string) else {
        data.error_message = Some("No node selected.".to_string());
        return;
    };
    let Some(snap) = &data.inventory else {
        data.error_message = Some("No inventory loaded.".to_string());
        return;
    };
    let Some(pkg) = snap.packages.get(data.selected_inventory_idx) else {
        data.error_message = Some("No package selected.".to_string());
        return;
    };

    let name = pkg.name.clone();
    let mgr = data.selected_package_manager.as_str().to_string();
    spawn_package_op(client, tx, data, node_id, "remove", mgr, name);
}

fn spawn_package_op(
    client: &AdminServiceClient<Channel>,
    tx: &mpsc::UnboundedSender<AsyncEvent>,
    data: &mut TuiData,
    node_id: String,
    operation: &'static str,
    package_manager: String,
    query: String,
) {
    let label = match operation {
        "install" => format!("Installing '{query}' on {node_id} ({package_manager})..."),
        "remove" => format!("Removing '{query}' on {node_id} ({package_manager})..."),
        "update_cache" => format!("Updating package cache on {node_id} ({package_manager})..."),
        "upgrade_all" => format!("Upgrading all packages on {node_id} ({package_manager})..."),
        _ => format!("Running package {operation} on {node_id} ({package_manager})..."),
    };
    let show_popup = matches!(operation, "update_cache" | "upgrade_all");
    let refresh_inv = matches!(operation, "install" | "remove" | "upgrade_all");
    let task_id = data.start_task(label);
    let mut client = client.clone();
    let tx = tx.clone();

    tokio::spawn(async move {
        let resp = client
            .package_operation(PackageOperationRequest {
                node_id: node_id.clone(),
                operation: operation.to_string(),
                package_manager: package_manager.clone(),
                query: query.clone(),
            })
            .await;

        match resp {
            Ok(r) => {
                let inner = r.into_inner();
                let mgr_used = if inner.package_manager_used.is_empty() {
                    package_manager.clone()
                } else {
                    inner.package_manager_used.clone()
                };
                let popup = if show_popup || !inner.output.trim().is_empty() {
                    let mut lines: Vec<String> = if inner.output.trim().is_empty() {
                        if inner.error_message.is_empty() {
                            vec!["(command completed with no output)".to_string()]
                        } else {
                            vec![inner.error_message.clone()]
                        }
                    } else {
                        inner.output.lines().map(str::to_string).collect()
                    };
                    if !inner.success && !inner.error_message.is_empty() {
                        lines.push(format!("ERROR: {}", inner.error_message));
                    }
                    Some(LogsPopup {
                        node_id: node_id.clone(),
                        source_type: format!("pkg/{mgr_used}"),
                        target: if query.is_empty() {
                            operation.to_string()
                        } else {
                            format!("{operation} {query}")
                        },
                        working_dir: String::new(),
                        lines,
                        scroll: 0,
                    })
                } else {
                    None
                };

                let outcome = if inner.success {
                    Ok(match operation {
                        "install" => format!("Installed '{query}' on {node_id} ({mgr_used})"),
                        "remove" => format!("Removed '{query}' on {node_id} ({mgr_used})"),
                        "update_cache" => {
                            format!("Updated package cache on {node_id} ({mgr_used})")
                        }
                        "upgrade_all" => format!("Upgraded packages on {node_id} ({mgr_used})"),
                        _ => format!("Package {operation} succeeded on {node_id} ({mgr_used})"),
                    })
                } else {
                    Err(format!(
                        "Package {operation} failed on {node_id}: {}",
                        if inner.error_message.is_empty() {
                            "unknown error"
                        } else {
                            &inner.error_message
                        }
                    ))
                };

                let _ = tx.send(AsyncEvent::ActionCompleted {
                    task_id,
                    node_id,
                    refresh_inventory: refresh_inv && inner.success,
                    output_popup: if show_popup || !inner.success {
                        popup
                    } else {
                        None
                    },
                    outcome,
                });
            }
            Err(e) => {
                let _ = tx.send(AsyncEvent::ActionCompleted {
                    task_id,
                    node_id,
                    refresh_inventory: false,
                    output_popup: None,
                    outcome: Err(format!("PackageOperation RPC failed: {}", e.message())),
                });
            }
        }
    });
}

fn spawn_package_search(
    client: &AdminServiceClient<Channel>,
    tx: &mpsc::UnboundedSender<AsyncEvent>,
    data: &mut TuiData,
    node_id: String,
    package_manager: String,
    query: String,
) {
    let task_id = data.start_task(format!(
        "Searching packages '{query}' on {node_id} ({package_manager})..."
    ));
    let mut client = client.clone();
    let tx = tx.clone();

    tokio::spawn(async move {
        let result = match client
            .package_operation(PackageOperationRequest {
                node_id: node_id.clone(),
                operation: "search".to_string(),
                package_manager: package_manager.clone(),
                query: query.clone(),
            })
            .await
        {
            Ok(resp) => {
                let inner = resp.into_inner();
                if inner.success {
                    let mgr = if inner.package_manager_used.is_empty() {
                        package_manager
                    } else {
                        inner.package_manager_used
                    };
                    Ok((mgr, inner.results))
                } else {
                    Err(if inner.error_message.is_empty() {
                        "package search failed".to_string()
                    } else {
                        inner.error_message
                    })
                }
            }
            Err(e) => Err(format!(
                "PackageOperation(search) RPC failed: {}",
                e.message()
            )),
        };

        let _ = tx.send(AsyncEvent::PackageSearchDone {
            task_id,
            node_id,
            query,
            result,
        });
    });
}

fn spawn_open_logs_for_selected_inventory(
    client: &AdminServiceClient<Channel>,
    tx: &mpsc::UnboundedSender<AsyncEvent>,
    data: &mut TuiData,
) {
    let Some(node_id) = data.selected_node_id().map(str::to_string) else {
        data.error_message = Some("No node selected.".to_string());
        return;
    };
    let Some(snap) = &data.inventory else {
        data.error_message = Some("No inventory loaded.".to_string());
        return;
    };

    let (source_type, target, working_dir) = match data.inventory_section {
        InventorySection::Services => {
            let Some(unit) = snap.systemd_units.get(data.selected_inventory_idx) else {
                data.error_message = Some("No service selected.".to_string());
                return;
            };
            ("systemd".to_string(), unit.name.clone(), String::new())
        }
        InventorySection::Containers => {
            let Some(ctr) = snap.docker_containers.get(data.selected_inventory_idx) else {
                data.error_message = Some("No container selected.".to_string());
                return;
            };
            ("docker".to_string(), ctr.name.clone(), String::new())
        }
        InventorySection::Compose => {
            let Some(proj) = snap
                .docker_compose_projects
                .get(data.selected_inventory_idx)
            else {
                data.error_message = Some("No compose project selected.".to_string());
                return;
            };
            (
                "compose".to_string(),
                proj.name.clone(),
                proj.working_dir.clone().unwrap_or_default(),
            )
        }
        InventorySection::Packages => {
            data.status_message =
                Some("Logs are available for Services, Containers, and Compose.".to_string());
            return;
        }
    };

    spawn_fetch_logs(client, tx, data, node_id, source_type, target, working_dir);
}

fn spawn_fetch_logs(
    client: &AdminServiceClient<Channel>,
    tx: &mpsc::UnboundedSender<AsyncEvent>,
    data: &mut TuiData,
    node_id: String,
    source_type: String,
    target: String,
    working_dir: String,
) {
    let task_id = data.start_task(format!(
        "Fetching logs for {source_type}/{target} on {node_id}..."
    ));
    let mut client = client.clone();
    let tx = tx.clone();

    tokio::spawn(async move {
        let result = match client
            .fetch_logs(FetchLogsRequest {
                node_id: node_id.clone(),
                source_type: source_type.clone(),
                target: target.clone(),
                tail_lines: 200,
                working_dir: working_dir.clone(),
            })
            .await
        {
            Ok(resp) => {
                let inner = resp.into_inner();
                if !inner.success {
                    Err(format!(
                        "FetchLogs({source_type}/{target}) failed: {}",
                        inner.error_message
                    ))
                } else if inner.logs.is_empty() {
                    Ok(vec!["(no log output)".to_string()])
                } else {
                    Ok(inner.logs.lines().map(str::to_string).collect())
                }
            }
            Err(e) => Err(format!("FetchLogs RPC failed: {}", e.message())),
        };

        let _ = tx.send(AsyncEvent::LogsLoaded {
            task_id,
            node_id,
            source_type,
            target,
            working_dir,
            result,
        });
    });
}

fn spawn_put_managed_manifest(
    client: &AdminServiceClient<Channel>,
    tx: &mpsc::UnboundedSender<AsyncEvent>,
    data: &mut TuiData,
    manifest_path: String,
    drift_policy: String,
    check_interval_secs: u64,
) {
    let task_id = data.start_task(format!(
        "Registering policy '{manifest_path}' ({drift_policy}, {check_interval_secs}s)..."
    ));
    let mut client = client.clone();
    let tx = tx.clone();
    tokio::spawn(async move {
        let bundle = match load_manifest_bundle(Path::new(&manifest_path), &[]) {
            Ok(b) => b,
            Err(e) => {
                let _ = tx.send(AsyncEvent::CrudCompleted {
                    task_id,
                    outcome: Err(format!("Failed to load manifest '{manifest_path}': {e}")),
                    manifests: None,
                    secrets: None,
                    vars: None,
                });
                return;
            }
        };

        let outcome = match client
            .put_managed_manifest(PutManagedManifestRequest {
                manifest_yaml: bundle.manifest_yaml,
                template_files: bundle.template_files,
                drift_policy,
                check_interval_secs,
                enabled: true,
            })
            .await
        {
            Ok(resp) => {
                let inner = resp.into_inner();
                if inner.success {
                    Ok(format!("Policy '{}' registered.", inner.name))
                } else {
                    Err(format!("Register policy failed: {}", inner.message))
                }
            }
            Err(e) => Err(format!("PutManagedManifest RPC failed: {}", e.message())),
        };

        let manifests = if outcome.is_ok() {
            client
                .list_managed_manifests(ListManagedManifestsRequest {})
                .await
                .ok()
                .map(|r| r.into_inner().manifests)
        } else {
            None
        };

        let _ = tx.send(AsyncEvent::CrudCompleted {
            task_id,
            outcome,
            manifests,
            secrets: None,
            vars: None,
        });
    });
}

fn spawn_put_managed_manifest_yaml(
    client: &AdminServiceClient<Channel>,
    tx: &mpsc::UnboundedSender<AsyncEvent>,
    data: &mut TuiData,
    manifest_yaml: String,
    drift_policy: String,
    check_interval_secs: u64,
    enabled: bool,
) {
    let parsed_name = cm_core::parse_manifest_yaml(&manifest_yaml)
        .map(|m| m.name)
        .unwrap_or_else(|_| "manifest".to_string());
    let task_id = data.start_task(format!(
        "Saving configuration '{parsed_name}' ({drift_policy})..."
    ));
    let mut client = client.clone();
    let tx = tx.clone();
    tokio::spawn(async move {
        let outcome = match client
            .put_managed_manifest(PutManagedManifestRequest {
                manifest_yaml,
                template_files: HashMap::new(),
                drift_policy,
                check_interval_secs,
                enabled,
            })
            .await
        {
            Ok(resp) => {
                let inner = resp.into_inner();
                if inner.success {
                    Ok(format!("Configuration '{}' saved.", inner.name))
                } else {
                    Err(format!("Save configuration failed: {}", inner.message))
                }
            }
            Err(e) => Err(format!("PutManagedManifest RPC failed: {}", e.message())),
        };

        let manifests = if outcome.is_ok() {
            client
                .list_managed_manifests(ListManagedManifestsRequest {})
                .await
                .ok()
                .map(|r| r.into_inner().manifests)
        } else {
            None
        };

        let _ = tx.send(AsyncEvent::CrudCompleted {
            task_id,
            outcome,
            manifests,
            secrets: None,
            vars: None,
        });
    });
}

fn spawn_manifest_diff_or_apply(
    client: &AdminServiceClient<Channel>,
    tx: &mpsc::UnboundedSender<AsyncEvent>,
    data: &mut TuiData,
    node_id: String,
    manifest: ManagedManifestSummary,
    is_apply: bool,
) {
    let verb = if is_apply { "Applying" } else { "Diffing" };
    let op_name = if is_apply { "apply" } else { "diff" };
    let task_id = data.start_task(format!("{verb} config '{}' on {node_id}...", manifest.name));
    let mut client = client.clone();
    let tx = tx.clone();

    tokio::spawn(async move {
        let (lines, outcome) = if is_apply {
            match client
                .apply_manifest(AdminApplyManifestRequest {
                    manifest_yaml: manifest.manifest_yaml.clone(),
                    template_files: HashMap::new(),
                    variables: HashMap::new(),
                    target_node_ids: vec![node_id.clone()],
                    dry_run: false,
                })
                .await
            {
                Ok(resp) => {
                    let results = resp.into_inner().results;
                    if let Some(r) = results.first() {
                        let mut out_lines = vec![
                            format!("=== Apply '{}' on {} ===", manifest.name, r.node_id),
                            format!("Result: {}", if r.success { "SUCCESS" } else { "FAILED" }),
                        ];
                        if let Ok(report) =
                            serde_json::from_str::<ApplyReport>(&r.apply_report_json)
                        {
                            out_lines.push(format!(
                                "Transaction: {} | Status: {}",
                                report.transaction_id, report.status
                            ));
                            if report.changes.is_empty() {
                                out_lines.push("No changes were required.".to_string());
                            } else {
                                out_lines.push(String::new());
                                for c in &report.changes {
                                    out_lines.push(format!(
                                        "  [{:?}] {}: {}",
                                        c.action, c.resource_type, c.resource_id
                                    ));
                                }
                            }
                            if let Some(err) = &report.error {
                                out_lines.push(format!("Error: {err}"));
                            }
                            if report.rollback_performed {
                                out_lines.push("Rollback: PERFORMED".to_string());
                            }
                        } else if !r.apply_report_json.is_empty() {
                            out_lines.extend(r.apply_report_json.lines().map(str::to_string));
                        }
                        if !r.error_message.is_empty() {
                            out_lines.push(format!("Error: {}", r.error_message));
                        }
                        let outcome = if r.success {
                            Ok(format!("Applied '{}' on {node_id}", manifest.name))
                        } else {
                            Err(format!(
                                "Apply '{}' failed on {node_id}: {}",
                                manifest.name, r.error_message
                            ))
                        };
                        (Some(out_lines), outcome)
                    } else {
                        (
                            None,
                            Err(format!(
                                "Apply '{}' returned no results for {node_id}",
                                manifest.name
                            )),
                        )
                    }
                }
                Err(e) => (
                    None,
                    Err(format!("ApplyManifest RPC failed: {}", e.message())),
                ),
            }
        } else {
            match client
                .diff_manifest(AdminDiffManifestRequest {
                    manifest_yaml: manifest.manifest_yaml.clone(),
                    template_files: HashMap::new(),
                    variables: HashMap::new(),
                    target_node_ids: vec![node_id.clone()],
                })
                .await
            {
                Ok(resp) => {
                    let results = resp.into_inner().results;
                    if let Some(r) = results.first() {
                        let mut out_lines = vec![
                            format!("=== Diff '{}' on {} ===", manifest.name, r.node_id),
                            format!("Result: {}", if r.success { "OK" } else { "ERROR" }),
                        ];
                        if let Ok(report) = serde_json::from_str::<DiffReport>(&r.diff_report_json)
                        {
                            out_lines.push(format!(
                                "Has Changes: {} ({} change{})",
                                if report.has_changes { "yes" } else { "no" },
                                report.changes.len(),
                                if report.changes.len() == 1 { "" } else { "s" }
                            ));
                            if report.changes.is_empty() {
                                out_lines.push("Node is already in sync.".to_string());
                            } else {
                                out_lines.push(String::new());
                                for c in &report.changes {
                                    let summary = match (&c.before, &c.after) {
                                        (Some(b), Some(a)) => format!("{b} -> {a}"),
                                        (None, Some(a)) => format!("-> {a}"),
                                        (Some(b), None) => format!("{b} -> (removed)"),
                                        (None, None) => "-".to_string(),
                                    };
                                    out_lines.push(format!(
                                        "  [{:?}] {} {}: {summary}",
                                        c.action, c.resource_type, c.resource_id
                                    ));
                                    if let Some(diff_text) = &c.diff {
                                        for line in diff_text.lines() {
                                            out_lines.push(format!("    {line}"));
                                        }
                                    }
                                }
                            }
                        } else if !r.diff_report_json.is_empty() {
                            out_lines.extend(r.diff_report_json.lines().map(str::to_string));
                        }
                        if !r.error_message.is_empty() {
                            out_lines.push(format!("Error: {}", r.error_message));
                        }
                        let outcome = if r.success {
                            Ok(format!("Diff '{}' completed on {node_id}", manifest.name))
                        } else {
                            Err(format!(
                                "Diff '{}' failed on {node_id}: {}",
                                manifest.name, r.error_message
                            ))
                        };
                        (Some(out_lines), outcome)
                    } else {
                        (
                            None,
                            Err(format!(
                                "Diff '{}' returned no results for {node_id}",
                                manifest.name
                            )),
                        )
                    }
                }
                Err(e) => (
                    None,
                    Err(format!("DiffManifest RPC failed: {}", e.message())),
                ),
            }
        };

        let popup = lines.map(|l| LogsPopup {
            node_id: node_id.clone(),
            source_type: format!("config/{op_name}"),
            target: manifest.name.clone(),
            working_dir: String::new(),
            lines: l,
            scroll: 0,
        });

        let _ = tx.send(AsyncEvent::ActionCompleted {
            task_id,
            node_id,
            refresh_inventory: is_apply && outcome.is_ok(),
            output_popup: popup,
            outcome,
        });
    });
}

fn maybe_spawn_firewall_status(
    client: &AdminServiceClient<Channel>,
    tx: &mpsc::UnboundedSender<AsyncEvent>,
    data: &mut TuiData,
    force: bool,
) {
    let Some(node_id) = data.selected_node_id().map(str::to_string) else {
        data.firewall_status = None;
        data.firewall_node_id = None;
        if force {
            data.error_message = Some("No node selected.".to_string());
        }
        return;
    };
    if !force && data.firewall_node_id.as_deref() == Some(node_id.as_str()) {
        return;
    }
    spawn_firewall_op(
        client,
        tx,
        data,
        FirewallOperationRequest {
            node_id,
            operation: "status".to_string(),
            backend: data.firewall_backend.as_str().to_string(),
            port: String::new(),
            protocol: String::new(),
            action: String::new(),
            from_ip: String::new(),
            comment: String::new(),
            rule_id: String::new(),
        },
    );
}

fn spawn_firewall_op(
    client: &AdminServiceClient<Channel>,
    tx: &mpsc::UnboundedSender<AsyncEvent>,
    data: &mut TuiData,
    req: FirewallOperationRequest,
) {
    let node_id = req.node_id.clone();
    let op = req.operation.clone();
    let backend = req.backend.clone();
    let label = match op.as_str() {
        "status" => format!("Loading firewall status on {node_id} ({backend})..."),
        "enable" => format!("Enabling firewall on {node_id} ({backend})..."),
        "disable" => format!("Disabling firewall on {node_id} ({backend})..."),
        "add_rule" => format!(
            "Adding firewall rule ({} {}/{}) on {node_id}...",
            req.action, req.port, req.protocol
        ),
        "delete_rule" => format!("Deleting firewall rule #{} on {node_id}...", req.rule_id),
        "reload" => format!("Reloading firewall on {node_id} ({backend})..."),
        _ => format!("Running firewall {op} on {node_id}..."),
    };
    let task_id = data.start_task(label);
    let mut client = client.clone();
    let tx = tx.clone();

    tokio::spawn(async move {
        let primary = client.firewall_operation(req).await;
        match primary {
            Ok(resp) => {
                let inner = resp.into_inner();
                if !inner.success {
                    let err = if inner.error_message.is_empty() {
                        format!("Firewall {op} failed on {node_id}")
                    } else {
                        format!("Firewall {op} failed on {node_id}: {}", inner.error_message)
                    };
                    let _ = tx.send(AsyncEvent::FirewallUpdated {
                        task_id,
                        node_id,
                        response: Err(err),
                        status_note: None,
                    });
                    return;
                }

                // For mutating operations, refresh status if rules weren't returned
                let mut final_resp = inner;
                let note = if op != "status" {
                    let refreshed = client
                        .firewall_operation(FirewallOperationRequest {
                            node_id: node_id.clone(),
                            operation: "status".to_string(),
                            backend: if final_resp.backend.is_empty() {
                                backend.clone()
                            } else {
                                final_resp.backend.clone()
                            },
                            port: String::new(),
                            protocol: String::new(),
                            action: String::new(),
                            from_ip: String::new(),
                            comment: String::new(),
                            rule_id: String::new(),
                        })
                        .await;
                    if let Ok(r) = refreshed {
                        let r_inner = r.into_inner();
                        if r_inner.success {
                            final_resp = r_inner;
                        }
                    }
                    Some(format!("Firewall {op} succeeded on {node_id}."))
                } else {
                    None
                };

                let _ = tx.send(AsyncEvent::FirewallUpdated {
                    task_id,
                    node_id,
                    response: Ok(final_resp),
                    status_note: note,
                });
            }
            Err(e) => {
                let _ = tx.send(AsyncEvent::FirewallUpdated {
                    task_id,
                    node_id,
                    response: Err(format!("FirewallOperation RPC failed: {}", e.message())),
                    status_note: None,
                });
            }
        }
    });
}

fn spawn_delete_managed_manifest(
    client: &AdminServiceClient<Channel>,
    tx: &mpsc::UnboundedSender<AsyncEvent>,
    data: &mut TuiData,
    name: String,
) {
    let task_id = data.start_task(format!("Deleting policy '{name}'..."));
    let mut client = client.clone();
    let tx = tx.clone();
    tokio::spawn(async move {
        let outcome = match client
            .delete_managed_manifest(DeleteManagedManifestRequest { name: name.clone() })
            .await
        {
            Ok(resp) => {
                let inner = resp.into_inner();
                if inner.success {
                    Ok(format!("Policy '{name}' deleted."))
                } else {
                    Err(format!("Delete policy failed: {}", inner.message))
                }
            }
            Err(e) => Err(format!("DeleteManagedManifest RPC failed: {}", e.message())),
        };

        let manifests = if outcome.is_ok() {
            client
                .list_managed_manifests(ListManagedManifestsRequest {})
                .await
                .ok()
                .map(|r| r.into_inner().manifests)
        } else {
            None
        };

        let _ = tx.send(AsyncEvent::CrudCompleted {
            task_id,
            outcome,
            manifests,
            secrets: None,
            vars: None,
        });
    });
}

fn spawn_teardown_managed_manifest(
    client: &AdminServiceClient<Channel>,
    tx: &mpsc::UnboundedSender<AsyncEvent>,
    data: &mut TuiData,
    modal: TeardownModal,
) {
    let scope_label = modal.target_scope_label();
    let target_node_ids = modal.target_node_ids();
    let manifest_name = modal.manifest_name.clone();
    let remove_packages = modal.remove_packages;
    let delete_after = modal.delete_after;

    let task_id = data.start_task(format!(
        "Tearing down '{}' ({scope_label})...",
        manifest_name
    ));
    let mut client = client.clone();
    let tx = tx.clone();

    tokio::spawn(async move {
        let (output_popup, outcome) = match client
            .teardown_managed_manifest(TeardownManagedManifestRequest {
                name: manifest_name.clone(),
                target_node_ids,
                remove_packages,
                delete_after,
            })
            .await
        {
            Ok(resp) => {
                let inner = resp.into_inner();
                let mut lines = vec![
                    format!("=== Teardown '{}' ===", inner.name),
                    format!("Target Scope: {scope_label}"),
                    format!(
                        "Options: uninstall_packages={} | delete_config_after={}",
                        if remove_packages { "yes" } else { "no" },
                        if delete_after { "yes" } else { "no" }
                    ),
                    format!(
                        "Manifest Deleted from Control Plane: {}",
                        if inner.manifest_deleted { "yes" } else { "no" }
                    ),
                    String::new(),
                ];

                let mut succeeded = 0usize;
                let mut failed = 0usize;
                if inner.results.is_empty() {
                    lines.push("No target nodes matched.".to_string());
                } else {
                    for r in &inner.results {
                        if r.success {
                            succeeded += 1;
                        } else {
                            failed += 1;
                        }
                        lines.push(format!(
                            "--- Node: {} [{}] ---",
                            r.node_id,
                            if r.success { "SUCCESS" } else { "FAILED" }
                        ));
                        if let Ok(report) =
                            serde_json::from_str::<ApplyReport>(&r.apply_report_json)
                        {
                            lines.push(format!(
                                "Transaction: {} | Status: {}",
                                report.transaction_id, report.status
                            ));
                            if report.changes.is_empty() {
                                lines.push("  No resources needed teardown.".to_string());
                            } else {
                                for c in &report.changes {
                                    lines.push(format!(
                                        "  [{:?}] {}: {}",
                                        c.action, c.resource_type, c.resource_id
                                    ));
                                }
                            }
                            if let Some(err) = &report.error {
                                lines.push(format!("  Error: {err}"));
                            }
                            if report.rollback_performed {
                                lines.push("  Rollback: PERFORMED".to_string());
                            }
                        } else if !r.apply_report_json.is_empty() {
                            lines.extend(r.apply_report_json.lines().map(str::to_string));
                        }
                        if !r.error_message.is_empty() {
                            lines.push(format!("  Error: {}", r.error_message));
                        }
                        lines.push(String::new());
                    }
                }

                let popup = LogsPopup {
                    node_id: scope_label.clone(),
                    source_type: "teardown".to_string(),
                    target: manifest_name.clone(),
                    working_dir: String::new(),
                    lines,
                    scroll: 0,
                };

                let deleted_note = if inner.manifest_deleted {
                    " (config deleted)"
                } else {
                    ""
                };
                let outcome = if failed == 0 {
                    Ok(format!(
                        "Teardown '{}' completed on {} node{}{deleted_note}.",
                        manifest_name,
                        succeeded,
                        if succeeded == 1 { "" } else { "s" }
                    ))
                } else {
                    Err(format!(
                        "Teardown '{}': {succeeded} succeeded, {failed} failed{deleted_note}.",
                        manifest_name
                    ))
                };
                (Some(popup), outcome)
            }
            Err(e) => (
                None,
                Err(format!(
                    "TeardownManagedManifest RPC failed: {}",
                    e.message()
                )),
            ),
        };

        let manifests = client
            .list_managed_manifests(ListManagedManifestsRequest {})
            .await
            .ok()
            .map(|r| r.into_inner().manifests);
        let audit_logs = client
            .list_audit_logs(ListAuditLogsRequest {
                node_id: String::new(),
                limit: 100,
            })
            .await
            .ok()
            .map(|r| r.into_inner().entries);

        let _ = tx.send(AsyncEvent::TeardownCompleted {
            task_id,
            outcome,
            output_popup,
            manifests,
            audit_logs,
        });
    });
}

fn spawn_set_secret(
    client: &AdminServiceClient<Channel>,
    tx: &mpsc::UnboundedSender<AsyncEvent>,
    data: &mut TuiData,
    name: String,
    value: String,
    node_id: String,
) {
    let scope = if node_id.is_empty() {
        "global".to_string()
    } else {
        node_id.clone()
    };
    let task_id = data.start_task(format!("Saving encrypted secret '{name}' ({scope})..."));
    let mut client = client.clone();
    let tx = tx.clone();
    tokio::spawn(async move {
        let outcome = match client
            .set_secret(SetSecretRequest {
                name: name.clone(),
                value,
                node_id,
            })
            .await
        {
            Ok(resp) => {
                let inner = resp.into_inner();
                if inner.success {
                    Ok(format!("Secret '{name}' ({scope}) saved."))
                } else {
                    Err(format!("SetSecret failed: {}", inner.message))
                }
            }
            Err(e) => Err(format!("SetSecret RPC failed: {}", e.message())),
        };

        let secrets = if outcome.is_ok() {
            client
                .list_secrets(ListSecretsRequest {
                    node_id: String::new(),
                })
                .await
                .ok()
                .map(|r| r.into_inner().secrets)
        } else {
            None
        };

        let _ = tx.send(AsyncEvent::CrudCompleted {
            task_id,
            outcome,
            manifests: None,
            secrets,
            vars: None,
        });
    });
}

fn spawn_delete_secret(
    client: &AdminServiceClient<Channel>,
    tx: &mpsc::UnboundedSender<AsyncEvent>,
    data: &mut TuiData,
    name: String,
    node_id: String,
) {
    let scope = if node_id.is_empty() {
        "global".to_string()
    } else {
        node_id.clone()
    };
    let task_id = data.start_task(format!("Deleting secret '{name}' ({scope})..."));
    let mut client = client.clone();
    let tx = tx.clone();
    tokio::spawn(async move {
        let outcome = match client
            .delete_secret(DeleteSecretRequest {
                name: name.clone(),
                node_id,
            })
            .await
        {
            Ok(resp) => {
                let inner = resp.into_inner();
                if inner.success {
                    Ok(format!("Secret '{name}' ({scope}) deleted."))
                } else {
                    Err(format!("DeleteSecret failed: {}", inner.message))
                }
            }
            Err(e) => Err(format!("DeleteSecret RPC failed: {}", e.message())),
        };

        let secrets = if outcome.is_ok() {
            client
                .list_secrets(ListSecretsRequest {
                    node_id: String::new(),
                })
                .await
                .ok()
                .map(|r| r.into_inner().secrets)
        } else {
            None
        };

        let _ = tx.send(AsyncEvent::CrudCompleted {
            task_id,
            outcome,
            manifests: None,
            secrets,
            vars: None,
        });
    });
}

fn spawn_set_node_var(
    client: &AdminServiceClient<Channel>,
    tx: &mpsc::UnboundedSender<AsyncEvent>,
    data: &mut TuiData,
    node_id: String,
    key: String,
    value: String,
) {
    let task_id = data.start_task(format!("Saving variable '{key}' on {node_id}..."));
    let mut client = client.clone();
    let tx = tx.clone();
    tokio::spawn(async move {
        let outcome = match client
            .set_node_variable(SetNodeVariableRequest {
                node_id: node_id.clone(),
                key: key.clone(),
                value,
            })
            .await
        {
            Ok(resp) => {
                let inner = resp.into_inner();
                if inner.success {
                    Ok(format!("Variable '{key}' saved on {node_id}."))
                } else {
                    Err(format!("SetNodeVariable failed: {}", inner.message))
                }
            }
            Err(e) => Err(format!("SetNodeVariable RPC failed: {}", e.message())),
        };

        let vars = if outcome.is_ok() {
            client
                .list_node_variables(ListNodeVariablesRequest { node_id })
                .await
                .ok()
                .map(|r| r.into_inner().variables)
        } else {
            None
        };

        let _ = tx.send(AsyncEvent::CrudCompleted {
            task_id,
            outcome,
            manifests: None,
            secrets: None,
            vars,
        });
    });
}

fn spawn_delete_node_var(
    client: &AdminServiceClient<Channel>,
    tx: &mpsc::UnboundedSender<AsyncEvent>,
    data: &mut TuiData,
    node_id: String,
    key: String,
) {
    let task_id = data.start_task(format!("Deleting variable '{key}' on {node_id}..."));
    let mut client = client.clone();
    let tx = tx.clone();
    tokio::spawn(async move {
        let outcome = match client
            .delete_node_variable(DeleteNodeVariableRequest {
                node_id: node_id.clone(),
                key: key.clone(),
            })
            .await
        {
            Ok(resp) => {
                let inner = resp.into_inner();
                if inner.success {
                    Ok(format!("Variable '{key}' deleted from {node_id}."))
                } else {
                    Err(format!("DeleteNodeVariable failed: {}", inner.message))
                }
            }
            Err(e) => Err(format!("DeleteNodeVariable RPC failed: {}", e.message())),
        };

        let vars = if outcome.is_ok() {
            client
                .list_node_variables(ListNodeVariablesRequest { node_id })
                .await
                .ok()
                .map(|r| r.into_inner().variables)
        } else {
            None
        };

        let _ = tx.send(AsyncEvent::CrudCompleted {
            task_id,
            outcome,
            manifests: None,
            secrets: None,
            vars,
        });
    });
}

fn usage_color(pct: f64) -> Color {
    if pct >= 85.0 {
        Color::Red
    } else if pct >= 65.0 {
        Color::Yellow
    } else {
        Color::Green
    }
}

/// Renders the full TUI frame from `TuiData`. Pure & testable with `TestBackend`.
pub fn draw_ui(frame: &mut Frame, data: &TuiData) {
    let area = frame.area();
    let compact_height = area.height < 22;

    if let Some(task) = &data.in_flight {
        let progress_height = if compact_height { 1 } else { 3 };
        let footer_height = if compact_height { 3 } else { 4 };
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Min(6),
                Constraint::Length(progress_height),
                Constraint::Length(footer_height),
            ])
            .split(area);

        render_header(frame, chunks[0], data);
        render_active_tab(frame, chunks[1], data);
        render_progress_bar(frame, chunks[2], task, data.spinner_tick, compact_height);
        render_footer(frame, chunks[3], data);
    } else {
        let footer_height = if compact_height { 3 } else { 4 };
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Min(8),
                Constraint::Length(footer_height),
            ])
            .split(area);

        render_header(frame, chunks[0], data);
        render_active_tab(frame, chunks[1], data);
        render_footer(frame, chunks[2], data);
    }

    if let Some(popup) = &data.logs_popup {
        render_logs_popup(frame, popup);
    }
    if let Some(modal) = &data.package_modal {
        render_package_modal(frame, modal, data.selected_package_manager);
    }
    if let Some(modal) = &data.package_search_modal {
        render_package_search_modal(frame, modal);
    }
    if let Some(modal) = &data.add_policy_modal {
        render_add_policy_modal(frame, modal);
    }
    if let Some(modal) = &data.add_secret_modal {
        render_add_secret_modal(frame, modal);
    }
    if let Some(modal) = &data.add_var_modal {
        render_add_var_modal(frame, modal);
    }
    if let Some(modal) = &data.preset_picker_modal {
        render_preset_picker_modal(frame, modal);
    }
    if let Some(modal) = &data.add_fw_rule_modal {
        render_add_fw_rule_modal(frame, modal);
    }
    if let Some(modal) = &data.teardown_modal {
        render_teardown_modal(frame, modal);
    }
    if let Some(modal) = &data.ntp_modal {
        render_ntp_config_modal(frame, modal);
    }
    if let Some(modal) = &data.bootstrap_modal {
        render_bootstrap_node_modal(frame, modal);
    }
    if let Some(popup) = &data.help_popup {
        render_help_popup(frame, popup);
    }
}

fn render_active_tab(frame: &mut Frame, area: Rect, data: &TuiData) {
    match data.active_tab {
        Tab::Nodes => render_nodes_tab(frame, area, data),
        Tab::Inventory => render_inventory_tab(frame, area, data),
        Tab::Drift => render_drift_tab(frame, area, data),
        Tab::SecretsVars => render_secrets_vars_tab(frame, area, data),
        Tab::Audit => render_audit_tab(frame, area, data),
        Tab::Firewall => render_firewall_tab(frame, area, data),
    }
}

fn render_progress_bar(
    frame: &mut Frame,
    area: Rect,
    task: &InFlightTask,
    spinner_tick: usize,
    compact: bool,
) {
    let elapsed = task.started_at.elapsed().as_secs_f64();
    let spinner = SPINNER_FRAMES[spinner_tick % SPINNER_FRAMES.len()];
    // Smooth oscillating indeterminate progress between 15% and 95%
    let phase = (elapsed * 0.45) % 2.0;
    let triangle = if phase <= 1.0 { phase } else { 2.0 - phase };
    let ratio = (0.15 + triangle * 0.80).clamp(0.0, 1.0);
    let label = format!("{spinner} {} {elapsed:.1}s", task.label);

    let mut gauge = Gauge::default()
        .gauge_style(
            Style::default()
                .fg(Color::Cyan)
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        )
        .ratio(ratio)
        .label(Span::styled(
            label,
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ));

    if !compact {
        gauge = gauge.block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan))
                .title(" Task In Progress (UI remains interactive) "),
        );
    }

    frame.render_widget(gauge, area);
}

fn render_header(frame: &mut Frame, area: Rect, data: &TuiData) {
    let online = data.online_node_count();
    let total = data.nodes.len();
    let narrow = area.width < 95;

    let title = if narrow {
        format!(" ConfigManager TUI | {online}/{total} online ")
    } else {
        format!(
            " ConfigManager TUI | {} | Nodes: {}/{} online ",
            data.server_url, online, total
        )
    };

    let titles: Vec<Line> = Tab::ALL
        .iter()
        .map(|t| {
            Line::from(Span::raw(if narrow {
                t.compact_title()
            } else {
                t.title()
            }))
        })
        .collect();

    let tabs = Tabs::new(titles)
        .block(
            Block::default().borders(Borders::ALL).title(Span::styled(
                title,
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            )),
        )
        .select(data.active_tab.index())
        .style(Style::default().fg(Color::Gray))
        .highlight_style(
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        );

    frame.render_widget(tabs, area);
}

fn key_hint(key: &'static str, label: &'static str) -> [Span<'static>; 2] {
    [
        Span::styled(
            key,
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(label),
    ]
}

fn render_footer(frame: &mut Frame, area: Rect, data: &TuiData) {
    let narrow = area.width < 115;
    let very_narrow = area.width < 92;
    let status_span = if let Some(err) = &data.error_message {
        Span::styled(
            format!(" ERROR: {err} "),
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        )
    } else if let Some(msg) = &data.status_message {
        Span::styled(format!(" {msg} "), Style::default().fg(Color::Green))
    } else {
        Span::styled(" Ready ", Style::default().fg(Color::DarkGray))
    };

    let keys = if data.help_popup.is_some() {
        let mut spans = Vec::new();
        spans.extend(key_hint("[↑/↓/PgUp/PgDn]", " Scroll | "));
        spans.extend(key_hint("[Esc/?/q]", " Close Help"));
        Line::from(spans)
    } else if data.teardown_modal.is_some() {
        let mut spans = Vec::new();
        spans.extend(key_hint("[t/Space]", " Scope | "));
        spans.extend(key_hint("[p]", " Packages | "));
        spans.extend(key_hint("[k]", " Delete Config | "));
        spans.extend(key_hint("[Enter]", " Confirm Teardown | "));
        spans.extend(key_hint("[Esc]", " Cancel"));
        Line::from(spans)
    } else if data.bootstrap_modal.is_some() {
        let mut spans = Vec::new();
        spans.extend(key_hint("[Tab/↑/↓]", " Field | "));
        spans.extend(key_hint("[Enter]", " Bootstrap | "));
        spans.extend(key_hint("[Ctrl+U]", " Clear | "));
        spans.extend(key_hint("[Esc]", " Cancel"));
        Line::from(spans)
    } else if data.add_policy_modal.is_some()
        || data.add_secret_modal.is_some()
        || data.add_var_modal.is_some()
        || data.add_fw_rule_modal.is_some()
        || data.ntp_modal.is_some()
    {
        let mut spans = Vec::new();
        spans.extend(key_hint("[Tab/↑/↓]", " Field | "));
        spans.extend(key_hint("[Space/←/→]", " Toggle | "));
        spans.extend(key_hint("[Enter]", " Save | "));
        spans.extend(key_hint("[Ctrl+U]", " Clear | "));
        spans.extend(key_hint("[Esc]", " Cancel"));
        Line::from(spans)
    } else if data.preset_picker_modal.is_some() {
        let mut spans = Vec::new();
        spans.extend(key_hint("[/]", " Filter | "));
        spans.extend(key_hint("[↑/↓]", " Select | "));
        spans.extend(key_hint("[Enter]", " Edit in Editor | "));
        spans.extend(key_hint("[s]", " Save Direct | "));
        spans.extend(key_hint("[Esc]", " Close"));
        Line::from(spans)
    } else if data.package_search_modal.is_some() {
        let mut spans = Vec::new();
        spans.extend(key_hint("[Type]", " Query | "));
        spans.extend(key_hint("[Enter]", " Search/Install | "));
        spans.extend(key_hint("[↑/↓]", " Select | "));
        spans.extend(key_hint("[Esc]", " Close"));
        Line::from(spans)
    } else if data.package_modal.is_some() {
        let mut spans = Vec::new();
        spans.extend(key_hint("[Type]", " Package | "));
        spans.extend(key_hint("[Enter]", " Install | "));
        spans.extend(key_hint("[Ctrl+U]", " Clear | "));
        spans.extend(key_hint("[Esc]", " Cancel"));
        Line::from(spans)
    } else if data.logs_popup.is_some() {
        let mut spans = Vec::new();
        spans.extend(key_hint("[↑/↓/PgUp/PgDn]", " Scroll | "));
        spans.extend(key_hint("[r]", " Refresh | "));
        spans.extend(key_hint("[Esc/l/q]", " Close"));
        Line::from(spans)
    } else if data.active_tab == Tab::Drift && data.config_filter_editing {
        let mut spans = Vec::new();
        spans.extend(key_hint("[Type]", " Search Configs & Presets | "));
        spans.extend(key_hint("[Enter]", " Apply | "));
        spans.extend(key_hint("[Ctrl+U/Esc]", " Clear"));
        Line::from(spans)
    } else if data.active_tab == Tab::Drift {
        let mut spans = Vec::new();
        if very_narrow {
            spans.extend(key_hint("[/]", " Find "));
            spans.extend(key_hint("[e/n]", " Edit "));
            spans.extend(key_hint("[p]", " Preset "));
            spans.extend(key_hint("[D/A]", " Diff/App "));
            spans.extend(key_hint("[X]", " Tear "));
            spans.extend(key_hint("[?]", " Help "));
            spans.extend(key_hint("[q]", " Quit"));
        } else if narrow {
            spans.extend(key_hint("[/]", " Search | "));
            spans.extend(key_hint("[e/n]", " Edit/New | "));
            spans.extend(key_hint("[p]", " Presets | "));
            spans.extend(key_hint("[D/A]", " Diff/Apply | "));
            spans.extend(key_hint("[X]", " Teardown | "));
            spans.extend(key_hint("[?]", " Help | "));
            spans.extend(key_hint("[q]", " Quit"));
        } else {
            spans.extend(key_hint("[/]", " Search | "));
            spans.extend(key_hint("[e]", " Edit | "));
            spans.extend(key_hint("[n]", " New | "));
            spans.extend(key_hint("[p]", " Presets | "));
            spans.extend(key_hint("[D/A]", " Diff/Apply | "));
            spans.extend(key_hint("[X]", " Teardown | "));
            spans.extend(key_hint("[a/d]", " Add/Del | "));
            spans.extend(key_hint("[w]", " Pane | "));
            spans.extend(key_hint("[?]", " Help | "));
            spans.extend(key_hint("[q]", " Quit"));
        }
        Line::from(spans)
    } else if data.active_tab == Tab::Firewall {
        let mut spans = Vec::new();
        if very_narrow {
            spans.extend(key_hint("[r]", " Ref "));
            spans.extend(key_hint("[b]", " Bkd "));
            spans.extend(key_hint("[t]", " On/Off "));
            spans.extend(key_hint("[a]", " Add "));
            spans.extend(key_hint("[d]", " Del "));
            spans.extend(key_hint("[?]", " Help "));
            spans.extend(key_hint("[q]", " Quit"));
        } else {
            spans.extend(key_hint("[r]", " Refresh | "));
            spans.extend(key_hint("[b]", " Backend | "));
            spans.extend(key_hint("[t]", " Enable/Disable | "));
            spans.extend(key_hint("[a]", " Add Rule | "));
            spans.extend(key_hint("[d]", " Del Rule | "));
            spans.extend(key_hint("[↑/↓]", " Select | "));
            spans.extend(key_hint("[?]", " Help | "));
            spans.extend(key_hint("[q]", " Quit"));
        }
        Line::from(spans)
    } else if data.active_tab == Tab::SecretsVars {
        let mut spans = Vec::new();
        spans.extend(key_hint("[s]", " Add Secret | "));
        spans.extend(key_hint("[v]", " Add Var | "));
        spans.extend(key_hint("[d]", " Delete | "));
        spans.extend(key_hint("[w]", " Pane | "));
        if !very_narrow {
            spans.extend(key_hint("[↑/↓]", " Select | "));
            spans.extend(key_hint("[r]", " Refresh | "));
        }
        spans.extend(key_hint("[?]", " Help | "));
        spans.extend(key_hint("[q]", " Quit"));
        Line::from(spans)
    } else if data.active_tab == Tab::Audit && data.audit_filter_editing {
        let mut spans = Vec::new();
        spans.extend(key_hint("[Type]", " Filter Audit | "));
        spans.extend(key_hint("[Enter]", " Apply | "));
        spans.extend(key_hint("[Ctrl+U/Esc]", " Clear"));
        Line::from(spans)
    } else if data.active_tab == Tab::Audit {
        let mut spans = Vec::new();
        spans.extend(key_hint("[Enter]", " Details | "));
        spans.extend(key_hint("[/]", " Filter | "));
        spans.extend(key_hint("[↑/↓]", " Scroll | "));
        spans.extend(key_hint("[Esc/Ctrl+U]", " Clear | "));
        spans.extend(key_hint("[r]", " Refresh | "));
        spans.extend(key_hint("[?]", " Help | "));
        spans.extend(key_hint("[q]", " Quit"));
        Line::from(spans)
    } else if data.active_tab == Tab::Inventory {
        let mut spans = Vec::new();
        if very_narrow {
            spans.extend(key_hint("[v]", " Sec "));
            spans.extend(key_hint("[m]", " Mgr "));
            spans.extend(key_hint("[/]", " Find "));
            spans.extend(key_hint("[s/x/e]", " Svc "));
            spans.extend(key_hint("[p/d]", " Pkg "));
            spans.extend(key_hint("[h/n]", " Hosts/NTP "));
            spans.extend(key_hint("[l]", " Log "));
            spans.extend(key_hint("[?]", " Help "));
            spans.extend(key_hint("[q]", " Quit"));
        } else if narrow {
            spans.extend(key_hint("[v]", " Sec | "));
            spans.extend(key_hint("[m]", " Mgr | "));
            spans.extend(key_hint("[/]", " Search | "));
            spans.extend(key_hint("[u/U]", " Upd | "));
            spans.extend(key_hint("[s/x/e]", " Svc | "));
            spans.extend(key_hint("[p/d]", " Pkg | "));
            spans.extend(key_hint("[h]", " /etc/hosts | "));
            spans.extend(key_hint("[n]", " NTP | "));
            spans.extend(key_hint("[l]", " Logs | "));
            spans.extend(key_hint("[?]", " Help | "));
            spans.extend(key_hint("[q]", " Quit"));
        } else {
            spans.extend(key_hint("[v]", " Section | "));
            spans.extend(key_hint("[m]", " Mgr | "));
            spans.extend(key_hint("[/]", " Search | "));
            spans.extend(key_hint("[u/U]", " Upd/Upg | "));
            spans.extend(key_hint("[s/x/e]", " Svc | "));
            spans.extend(key_hint("[p/d]", " Inst/Rem | "));
            spans.extend(key_hint("[h]", " /etc/hosts | "));
            spans.extend(key_hint("[n]", " NTP | "));
            spans.extend(key_hint("[l]", " Logs | "));
            spans.extend(key_hint("[?]", " Help | "));
            spans.extend(key_hint("[q]", " Quit"));
        }
        Line::from(spans)
    } else {
        let mut spans = Vec::new();
        spans.extend(key_hint("[b]", " Bootstrap Node | "));
        spans.extend(key_hint("[Enter]", " Inv | "));
        spans.extend(key_hint("[r]", " Refresh | "));
        if !very_narrow {
            spans.extend(key_hint("[i]", " Live Inv | "));
            spans.extend(key_hint("[c]", " Drift Check | "));
            spans.extend(key_hint("[1-6/Tab]", " Tabs | "));
        }
        spans.extend(key_hint("[?]", " Help | "));
        spans.extend(key_hint("[q]", " Quit"));
        Line::from(spans)
    };

    let status_line = Line::from(vec![
        Span::styled("Status:", Style::default().fg(Color::Cyan)),
        status_span,
    ]);

    let footer =
        Paragraph::new(vec![keys, status_line]).block(Block::default().borders(Borders::ALL));
    frame.render_widget(footer, area);
}

fn metric_cell(pct: Option<f64>, decimals: usize) -> Cell<'static> {
    match pct {
        Some(v) => {
            let text = if decimals == 1 {
                format!("{v:.1}%")
            } else {
                format!("{v:.0}%")
            };
            Cell::from(Span::styled(text, Style::default().fg(usage_color(v))))
        }
        None => Cell::from(Span::styled("-", Style::default().fg(Color::DarkGray))),
    }
}

fn render_nodes_tab(frame: &mut Frame, area: Rect, data: &TuiData) {
    let width = area.width;
    let wide = width >= 110;
    let medium = (90..110).contains(&width);

    let header_style = Style::default()
        .fg(Color::Cyan)
        .add_modifier(Modifier::BOLD);

    let (header, widths): (Row, Vec<Constraint>) = if wide {
        (
            Row::new([
                "NODE ID", "HOSTNAME", "IP", "AGENT", "STATUS", "CPU", "RAM", "DISK", "ARCH",
                "TAGS",
            ])
            .style(header_style)
            .bottom_margin(1),
            vec![
                Constraint::Percentage(15),
                Constraint::Percentage(13),
                Constraint::Percentage(12),
                Constraint::Percentage(8),
                Constraint::Percentage(8),
                Constraint::Percentage(7),
                Constraint::Percentage(7),
                Constraint::Percentage(7),
                Constraint::Percentage(8),
                Constraint::Percentage(15),
            ],
        )
    } else if medium {
        (
            Row::new([
                "NODE ID", "HOSTNAME", "IP", "AGENT", "STATUS", "CPU", "RAM", "DISK",
            ])
            .style(header_style)
            .bottom_margin(1),
            vec![
                Constraint::Percentage(18),
                Constraint::Percentage(16),
                Constraint::Percentage(15),
                Constraint::Percentage(9),
                Constraint::Percentage(10),
                Constraint::Percentage(10),
                Constraint::Percentage(11),
                Constraint::Percentage(11),
            ],
        )
    } else {
        // Narrow terminal (< 90 cols): keep NODE ID, IP, AGENT, STATUS, CPU, RAM, DISK crystal clear
        (
            Row::new(["NODE ID", "IP", "AGENT", "STATUS", "CPU", "RAM", "DISK"])
                .style(header_style)
                .bottom_margin(1),
            vec![
                Constraint::Percentage(20),
                Constraint::Percentage(18),
                Constraint::Percentage(10),
                Constraint::Percentage(12),
                Constraint::Percentage(13),
                Constraint::Percentage(13),
                Constraint::Percentage(14),
            ],
        )
    };

    let rows: Vec<Row> = data
        .nodes
        .iter()
        .map(|n| {
            let status_style = if n.status.eq_ignore_ascii_case("online") {
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD)
            } else if n.status.eq_ignore_ascii_case("offline")
                || n.status.eq_ignore_ascii_case("revoked")
            {
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::Yellow)
            };

            let cpu = metric_cell(node_cpu_percent(n), 1);
            let ram = metric_cell(percent_of(n.memory_used_bytes, n.memory_total_bytes), 0);
            let disk = metric_cell(percent_of(n.disk_used_bytes, n.disk_total_bytes), 0);

            if wide {
                let tags = if n.tags.is_empty() {
                    "-".to_string()
                } else {
                    n.tags.join(",")
                };
                Row::new(vec![
                    Cell::from(n.node_id.clone()),
                    Cell::from(dash_if_empty(&n.hostname)),
                    Cell::from(dash_if_empty(&n.address)),
                    Cell::from(dash_if_empty(&n.agent_version)),
                    Cell::from(Span::styled(n.status.clone(), status_style)),
                    cpu,
                    ram,
                    disk,
                    Cell::from(dash_if_empty(&n.arch)),
                    Cell::from(tags),
                ])
            } else if medium {
                Row::new(vec![
                    Cell::from(n.node_id.clone()),
                    Cell::from(dash_if_empty(&n.hostname)),
                    Cell::from(dash_if_empty(&n.address)),
                    Cell::from(dash_if_empty(&n.agent_version)),
                    Cell::from(Span::styled(n.status.clone(), status_style)),
                    cpu,
                    ram,
                    disk,
                ])
            } else {
                Row::new(vec![
                    Cell::from(n.node_id.clone()),
                    Cell::from(dash_if_empty(&n.address)),
                    Cell::from(dash_if_empty(&n.agent_version)),
                    Cell::from(Span::styled(n.status.clone(), status_style)),
                    cpu,
                    ram,
                    disk,
                ])
            }
        })
        .collect();

    let table = Table::new(rows, widths)
        .header(header)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Enrolled Nodes (Press Enter to inspect Inventory) "),
        )
        .row_highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▶ ");

    let mut state = TableState::default();
    if !data.nodes.is_empty() {
        state.select(Some(data.selected_node_idx));
    }

    frame.render_stateful_widget(table, area, &mut state);
}

fn render_resource_gauges(
    frame: &mut Frame,
    area: Rect,
    node: Option<&NodeInfo>,
    snap: &InventorySnapshot,
) {
    let narrow = area.width < 95;
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Ratio(1, 3),
            Constraint::Ratio(1, 3),
            Constraint::Ratio(1, 3),
        ])
        .split(area);

    // CPU %
    let cpu_pct = node.and_then(node_cpu_percent).unwrap_or(0.0);
    let load_1m = node.map(|n| n.load_avg_1m).unwrap_or(0.0);
    let cpu_label = if narrow {
        format!("{cpu_pct:.1}%")
    } else if load_1m > 0.0 {
        format!("{cpu_pct:.1}% (load {load_1m:.2})")
    } else {
        format!("{cpu_pct:.1}% ({} cores)", snap.os.cpu_count)
    };
    let cpu_gauge = Gauge::default()
        .block(Block::default().borders(Borders::ALL).title(" CPU "))
        .gauge_style(Style::default().fg(usage_color(cpu_pct)))
        .ratio((cpu_pct / 100.0).clamp(0.0, 1.0))
        .label(cpu_label);
    frame.render_widget(cpu_gauge, cols[0]);

    // RAM %
    let (mem_used, mem_total) = if snap.os.memory_total_bytes > 0 {
        (
            snap.os
                .memory_total_bytes
                .saturating_sub(snap.os.memory_available_bytes),
            snap.os.memory_total_bytes,
        )
    } else if let Some(n) = node {
        (n.memory_used_bytes, n.memory_total_bytes)
    } else {
        (0, 0)
    };
    let ram_pct = percent_of(mem_used, mem_total).unwrap_or(0.0);
    let ram_label = if narrow || mem_total == 0 {
        format!("{ram_pct:.0}%")
    } else {
        format!(
            "{ram_pct:.0}% ({}/{})",
            format_bytes(mem_used),
            format_bytes(mem_total)
        )
    };
    let ram_gauge = Gauge::default()
        .block(Block::default().borders(Borders::ALL).title(" RAM "))
        .gauge_style(Style::default().fg(usage_color(ram_pct)))
        .ratio((ram_pct / 100.0).clamp(0.0, 1.0))
        .label(ram_label);
    frame.render_widget(ram_gauge, cols[1]);

    // Disk %
    let (disk_used, disk_total) = if snap.os.disk_total_bytes > 0 {
        (
            snap.os
                .disk_total_bytes
                .saturating_sub(snap.os.disk_available_bytes),
            snap.os.disk_total_bytes,
        )
    } else if let Some(n) = node {
        (n.disk_used_bytes, n.disk_total_bytes)
    } else {
        (0, 0)
    };
    let disk_pct = percent_of(disk_used, disk_total).unwrap_or(0.0);
    let disk_label = if narrow || disk_total == 0 {
        format!("{disk_pct:.0}%")
    } else {
        format!(
            "{disk_pct:.0}% ({}/{})",
            format_bytes(disk_used),
            format_bytes(disk_total)
        )
    };
    let disk_gauge = Gauge::default()
        .block(Block::default().borders(Borders::ALL).title(" Disk (/) "))
        .gauge_style(Style::default().fg(usage_color(disk_pct)))
        .ratio((disk_pct / 100.0).clamp(0.0, 1.0))
        .label(disk_label);
    frame.render_widget(disk_gauge, cols[2]);
}

fn render_inventory_tab(frame: &mut Frame, area: Rect, data: &TuiData) {
    let selected_node = data.selected_node();
    let selected_label = data
        .selected_node_id()
        .map(|id| format!(" Inventory: {id} "))
        .unwrap_or_else(|| " Inventory (No Node Selected) ".to_string());

    let Some(snap) = &data.inventory else {
        let msg = Paragraph::new(
            "No inventory loaded for the selected node.\n\nSelect a node in the Nodes tab and press [Enter], or press [i] to request a live inventory snapshot.",
        )
        .block(Block::default().borders(Borders::ALL).title(selected_label))
        .wrap(Wrap { trim: true });
        frame.render_widget(msg, area);
        return;
    };

    let narrow = area.width < 95;
    let compact_height = area.height < 22;
    let summary_height = if compact_height {
        3
    } else if snap.time_sync.is_some() {
        5
    } else {
        4
    };

    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(summary_height),
            Constraint::Length(3), // 3 side-by-side CPU/RAM/Disk Gauges
            Constraint::Length(3), // Section selector tabs
            Constraint::Min(6),    // Section table
        ])
        .split(area);

    // Top OS & Hardware summary + IP, Agent Ver, Package Manager
    let os = &snap.os;
    let ip_str = selected_node
        .map(|n| dash_if_empty(&n.address))
        .unwrap_or_else(|| "-".to_string());
    let agent_ver = selected_node
        .map(|n| dash_if_empty(&n.agent_version))
        .unwrap_or_else(|| "-".to_string());
    let avail_mgrs = selected_node
        .filter(|n| !n.available_package_managers.is_empty())
        .map(|n| format!(" [{}]", n.available_package_managers.join(",")))
        .unwrap_or_default();
    let collected = data
        .inventory_collected_at
        .map(format_unix_ts)
        .unwrap_or_else(|| snap.collected_at.format("%Y-%m-%d %H:%M:%SZ").to_string());

    let mut summary_lines = vec![Line::from(vec![
        Span::styled("Host: ", Style::default().fg(Color::Cyan)),
        Span::raw(&os.hostname),
        Span::raw("  "),
        Span::styled("IP: ", Style::default().fg(Color::Cyan)),
        Span::raw(ip_str),
        Span::raw("  "),
        Span::styled("Agent: ", Style::default().fg(Color::Cyan)),
        Span::raw(agent_ver),
        Span::raw("  "),
        Span::styled("Pkg Mgr [m]: ", Style::default().fg(Color::Yellow)),
        Span::styled(
            format!("{}{avail_mgrs}", data.selected_package_manager.as_str()),
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        ),
    ])];

    if !compact_height {
        summary_lines.push(Line::from(vec![
            Span::styled("Distro: ", Style::default().fg(Color::Cyan)),
            Span::raw(format!("{} {}", os.distro, os.distro_version)),
            Span::raw("  "),
            Span::styled("Kernel: ", Style::default().fg(Color::Cyan)),
            Span::raw(format!("{} ({})", os.kernel_version, os.arch)),
            Span::raw("  "),
            Span::styled("Uptime: ", Style::default().fg(Color::Cyan)),
            Span::raw(format_uptime(os.uptime_secs)),
            Span::raw("  "),
            Span::styled("Ports: ", Style::default().fg(Color::Cyan)),
            Span::raw(snap.listening_ports.len().to_string()),
            Span::raw("  "),
            Span::styled("Collected: ", Style::default().fg(Color::Cyan)),
            Span::raw(collected),
        ]));
        if let Some(ts) = &snap.time_sync {
            let ntp_color = if !ts.ntp_enabled {
                Color::DarkGray
            } else if ts.ntp_synchronized {
                Color::Green
            } else {
                Color::Yellow
            };
            let mut time_spans = vec![
                Span::styled("Time/NTP [n]: ", Style::default().fg(Color::Yellow)),
                Span::styled(format_time_sync_summary(ts), Style::default().fg(ntp_color)),
            ];
            if !ts.local_time.trim().is_empty() && !narrow {
                time_spans.push(Span::raw("  "));
                time_spans.push(Span::styled("Local: ", Style::default().fg(Color::Cyan)));
                time_spans.push(Span::raw(ts.local_time.clone()));
            }
            summary_lines.push(Line::from(time_spans));
        }
    }

    let summary = Paragraph::new(summary_lines)
        .block(Block::default().borders(Borders::ALL).title(format!(
            "{selected_label}— OS & Hardware ([i] live refresh) "
        )))
        .wrap(Wrap { trim: true });
    frame.render_widget(summary, vertical[0]);

    // Live Resource Usage Gauges (CPU, RAM, Disk)
    render_resource_gauges(frame, vertical[1], selected_node, snap);

    // Sub-section selector header (cycled with [v]) + Pkg Mgr indicator
    let section_titles: Vec<Line> = vec![
        Line::from(format!("Services ({})", snap.systemd_units.len())),
        Line::from(format!("Containers ({})", snap.docker_containers.len())),
        Line::from(format!("Compose ({})", snap.docker_compose_projects.len())),
        Line::from(format!("Packages ({})", snap.packages.len())),
    ];
    let section_tabs = Tabs::new(section_titles)
        .block(Block::default().borders(Borders::ALL).title(format!(
            " Section [v] | Pkg Mgr [m]: {} | [u] Update Cache | [U] Upgrade All ",
            data.selected_package_manager.as_str()
        )))
        .select(data.inventory_section.index())
        .style(Style::default().fg(Color::Gray))
        .highlight_style(
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        );
    frame.render_widget(section_tabs, vertical[2]);

    // Active section scrollable table
    let mut state = TableState::default();
    let item_count = data.current_inventory_section_len();
    if item_count > 0 {
        state.select(Some(data.selected_inventory_idx.min(item_count - 1)));
    }

    let highlight_style = Style::default()
        .bg(Color::DarkGray)
        .add_modifier(Modifier::BOLD);

    match data.inventory_section {
        InventorySection::Services => {
            let rows: Vec<Row> = snap
                .systemd_units
                .iter()
                .map(|u| {
                    let active_style = if u.active_state == "active" {
                        Style::default().fg(Color::Green)
                    } else {
                        Style::default().fg(Color::Red)
                    };
                    let enabled_style = if u.enabled {
                        Style::default().fg(Color::Green)
                    } else {
                        Style::default().fg(Color::DarkGray)
                    };
                    if narrow {
                        Row::new(vec![
                            Cell::from(u.name.clone()),
                            Cell::from(Span::styled(u.active_state.clone(), active_style)),
                            Cell::from(Span::styled(
                                if u.enabled { "yes" } else { "no" },
                                enabled_style,
                            )),
                            Cell::from(
                                u.main_pid
                                    .map(|p| p.to_string())
                                    .unwrap_or_else(|| "-".into()),
                            ),
                        ])
                    } else {
                        Row::new(vec![
                            Cell::from(u.name.clone()),
                            Cell::from(Span::styled(u.active_state.clone(), active_style)),
                            Cell::from(u.sub_state.clone()),
                            Cell::from(Span::styled(
                                if u.enabled { "yes" } else { "no" },
                                enabled_style,
                            )),
                            Cell::from(
                                u.main_pid
                                    .map(|p| p.to_string())
                                    .unwrap_or_else(|| "-".into()),
                            ),
                            Cell::from(u.description.clone().unwrap_or_else(|| "-".into())),
                        ])
                    }
                })
                .collect();
            let (hdr, cols) = if narrow {
                (
                    Row::new(["UNIT", "ACTIVE", "ENABLED", "PID"]),
                    vec![
                        Constraint::Percentage(46),
                        Constraint::Percentage(20),
                        Constraint::Percentage(17),
                        Constraint::Percentage(17),
                    ],
                )
            } else {
                (
                    Row::new(["UNIT", "ACTIVE", "SUB", "ENABLED", "PID", "DESCRIPTION"]),
                    vec![
                        Constraint::Percentage(26),
                        Constraint::Percentage(11),
                        Constraint::Percentage(11),
                        Constraint::Percentage(9),
                        Constraint::Percentage(9),
                        Constraint::Percentage(34),
                    ],
                )
            };
            let table = Table::new(rows, cols)
                .header(
                    hdr.style(
                        Style::default()
                            .fg(Color::Cyan)
                            .add_modifier(Modifier::BOLD),
                    ),
                )
                .block(Block::default().borders(Borders::ALL).title(format!(
                    " Systemd Services ({}) — [s] Start/Stop | [x] Restart | [e] Enable | [l] Logs ",
                    snap.systemd_units.len()
                )))
                .row_highlight_style(highlight_style)
                .highlight_symbol("▶ ");
            frame.render_stateful_widget(table, vertical[3], &mut state);
        }
        InventorySection::Containers => {
            let rows: Vec<Row> = snap
                .docker_containers
                .iter()
                .map(|c| {
                    let state_style = if c.state.eq_ignore_ascii_case("running") {
                        Style::default().fg(Color::Green)
                    } else {
                        Style::default().fg(Color::Yellow)
                    };
                    let ports = if c.ports.is_empty() {
                        "-".to_string()
                    } else {
                        c.ports.join(", ")
                    };
                    if narrow {
                        Row::new(vec![
                            Cell::from(c.name.clone()),
                            Cell::from(c.image.clone()),
                            Cell::from(Span::styled(c.state.clone(), state_style)),
                            Cell::from(c.status.clone()),
                        ])
                    } else {
                        Row::new(vec![
                            Cell::from(c.name.clone()),
                            Cell::from(c.image.clone()),
                            Cell::from(Span::styled(c.state.clone(), state_style)),
                            Cell::from(c.status.clone()),
                            Cell::from(c.compose_project.clone().unwrap_or_else(|| "-".into())),
                            Cell::from(ports),
                        ])
                    }
                })
                .collect();
            let (hdr, cols) = if narrow {
                (
                    Row::new(["NAME", "IMAGE", "STATE", "STATUS"]),
                    vec![
                        Constraint::Percentage(26),
                        Constraint::Percentage(32),
                        Constraint::Percentage(16),
                        Constraint::Percentage(26),
                    ],
                )
            } else {
                (
                    Row::new(["NAME", "IMAGE", "STATE", "STATUS", "PROJECT", "PORTS"]),
                    vec![
                        Constraint::Percentage(20),
                        Constraint::Percentage(24),
                        Constraint::Percentage(11),
                        Constraint::Percentage(17),
                        Constraint::Percentage(13),
                        Constraint::Percentage(15),
                    ],
                )
            };
            let table = Table::new(rows, cols)
                .header(
                    hdr.style(
                        Style::default()
                            .fg(Color::Cyan)
                            .add_modifier(Modifier::BOLD),
                    ),
                )
                .block(Block::default().borders(Borders::ALL).title(format!(
                    " Docker Containers ({}) — [s] Start/Stop | [x] Restart | [l] Logs ",
                    snap.docker_containers.len()
                )))
                .row_highlight_style(highlight_style)
                .highlight_symbol("▶ ");
            frame.render_stateful_widget(table, vertical[3], &mut state);
        }
        InventorySection::Compose => {
            let rows: Vec<Row> = snap
                .docker_compose_projects
                .iter()
                .map(|p| {
                    let status_style = if p.status.to_ascii_lowercase().contains("running") {
                        Style::default().fg(Color::Green)
                    } else {
                        Style::default().fg(Color::Yellow)
                    };
                    let services = if p.services.is_empty() {
                        "-".to_string()
                    } else {
                        p.services.join(", ")
                    };
                    if narrow {
                        Row::new(vec![
                            Cell::from(p.name.clone()),
                            Cell::from(Span::styled(p.status.clone(), status_style)),
                            Cell::from(services),
                        ])
                    } else {
                        Row::new(vec![
                            Cell::from(p.name.clone()),
                            Cell::from(Span::styled(p.status.clone(), status_style)),
                            Cell::from(services),
                            Cell::from(p.working_dir.clone().unwrap_or_else(|| "-".into())),
                        ])
                    }
                })
                .collect();
            let (hdr, cols) = if narrow {
                (
                    Row::new(["PROJECT", "STATUS", "SERVICES"]),
                    vec![
                        Constraint::Percentage(32),
                        Constraint::Percentage(24),
                        Constraint::Percentage(44),
                    ],
                )
            } else {
                (
                    Row::new(["PROJECT", "STATUS", "SERVICES", "WORKING DIR"]),
                    vec![
                        Constraint::Percentage(22),
                        Constraint::Percentage(18),
                        Constraint::Percentage(28),
                        Constraint::Percentage(32),
                    ],
                )
            };
            let table = Table::new(rows, cols)
                .header(
                    hdr.style(
                        Style::default()
                            .fg(Color::Cyan)
                            .add_modifier(Modifier::BOLD),
                    ),
                )
                .block(Block::default().borders(Borders::ALL).title(format!(
                    " Docker Compose Projects ({}) — [s] Up/Down | [x] Restart | [l] Logs ",
                    snap.docker_compose_projects.len()
                )))
                .row_highlight_style(highlight_style)
                .highlight_symbol("▶ ");
            frame.render_stateful_widget(table, vertical[3], &mut state);
        }
        InventorySection::Packages => {
            let rows: Vec<Row> = snap
                .packages
                .iter()
                .map(|pkg| {
                    Row::new(vec![
                        Cell::from(pkg.name.clone()),
                        Cell::from(pkg.version.clone()),
                        Cell::from(pkg.arch.clone().unwrap_or_else(|| "-".into())),
                        Cell::from(pkg.manager.clone()),
                    ])
                })
                .collect();
            let table = Table::new(
                rows,
                [
                    Constraint::Percentage(38),
                    Constraint::Percentage(30),
                    Constraint::Percentage(16),
                    Constraint::Percentage(16),
                ],
            )
            .header(
                Row::new(["PACKAGE", "VERSION", "ARCH", "MANAGER"]).style(
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                ),
            )
            .block(Block::default().borders(Borders::ALL).title(format!(
                " Installed Packages ({}) — [/] Repo Search | [p] Install | [d] Remove | [u/U] Update/Upgrade ",
                snap.packages.len()
            )))
            .row_highlight_style(highlight_style)
            .highlight_symbol("▶ ");
            frame.render_stateful_widget(table, vertical[3], &mut state);
        }
    }
}

fn centered_rect(percent_x: u16, percent_y: u16, area: Rect) -> Rect {
    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(area);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(popup_layout[1])[1]
}

fn centered_fixed_height_rect(percent_x: u16, height: u16, area: Rect) -> Rect {
    let actual_height = height.min(area.height);
    let top_pad = area.height.saturating_sub(actual_height) / 2;
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(top_pad),
            Constraint::Length(actual_height),
            Constraint::Min(0),
        ])
        .split(area);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vertical[1])[1]
}

fn render_logs_popup(frame: &mut Frame, popup: &LogsPopup) {
    let px = if frame.area().width < 100 { 94 } else { 86 };
    let py = if frame.area().height < 24 { 88 } else { 80 };
    let area = centered_rect(px, py, frame.area());
    frame.render_widget(Clear, area);

    let total = popup.lines.len();
    let start = popup.scroll.min(total.saturating_sub(1));
    let visible_lines: Vec<Line> = popup
        .lines
        .iter()
        .skip(start)
        .map(|l| Line::from(l.as_str()))
        .collect();

    let title = if popup.source_type == "audit" {
        format!(
            " {} (line {}/{}) — [↑/↓/PgUp/PgDn] Scroll | [Esc/q] Close ",
            popup.target,
            if total == 0 { 0 } else { start + 1 },
            total
        )
    } else {
        format!(
            " Live Logs: {}/{} on {} (line {}/{}) — [↑/↓/PgUp/PgDn] Scroll | [Esc/l/q] Close ",
            popup.source_type,
            popup.target,
            popup.node_id,
            if total == 0 { 0 } else { start + 1 },
            total
        )
    };

    let paragraph = Paragraph::new(visible_lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan))
                .title(Span::styled(
                    title,
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                )),
        )
        .wrap(Wrap { trim: false });

    frame.render_widget(paragraph, area);
}

fn render_package_modal(frame: &mut Frame, modal: &PackageInstallModal, mgr: PackageManagerChoice) {
    let px = if frame.area().width < 100 { 84 } else { 54 };
    let area = centered_fixed_height_rect(px, 7, frame.area());
    frame.render_widget(Clear, area);

    let content = vec![
        Line::from(Span::styled(
            format!(
                "Enter package name to install on {} (manager: {}):",
                modal.node_id,
                mgr.as_str()
            ),
            Style::default().fg(Color::Gray),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                "> ",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("{}_", modal.input),
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "[Enter] Install   [Ctrl+U] Clear   [Esc] Cancel",
            Style::default().fg(Color::Yellow),
        )),
    ];

    let widget = Paragraph::new(content).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Cyan))
            .title(Span::styled(
                " Install Package ",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            )),
    );

    frame.render_widget(widget, area);
}

fn render_package_search_modal(frame: &mut Frame, modal: &PackageSearchModal) {
    let px = if frame.area().width < 100 { 94 } else { 82 };
    let py = if frame.area().height < 24 { 88 } else { 78 };
    let area = centered_rect(px, py, frame.area());
    frame.render_widget(Clear, area);

    let outer = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan))
        .title(Span::styled(
            format!(
                " Repo Package Search on {} (manager: {}) ",
                modal.node_id, modal.package_manager
            ),
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ));
    let inner = outer.inner(area);
    frame.render_widget(outer, area);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(4),
            Constraint::Length(2),
        ])
        .split(inner);

    let input_border = if !modal.focus_results {
        Style::default().fg(Color::Yellow)
    } else {
        Style::default().fg(Color::DarkGray)
    };
    let cursor = if !modal.focus_results { "_" } else { "" };
    let search_input = Paragraph::new(Line::from(vec![
        Span::styled(
            "Query > ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("{}{cursor}", modal.query),
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ),
    ]))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(input_border)
            .title(" Search Query (Press Enter to search) "),
    );
    frame.render_widget(search_input, chunks[0]);

    if modal.results.is_empty() {
        let placeholder = if modal.searching {
            "Searching remote repositories..."
        } else if modal.searched {
            modal
                .status
                .as_deref()
                .unwrap_or("No matching packages found.")
        } else {
            "Type a package name (e.g. nginx, htop, redis) and press [Enter] to search."
        };
        let empty = Paragraph::new(placeholder)
            .block(Block::default().borders(Borders::ALL).title(" Results "))
            .wrap(Wrap { trim: true });
        frame.render_widget(empty, chunks[1]);
    } else {
        let rows: Vec<Row> = modal
            .results
            .iter()
            .map(|r| {
                Row::new(vec![
                    Cell::from(r.name.clone()),
                    Cell::from(dash_if_empty(&r.version)),
                    Cell::from(dash_if_empty(&r.manager)),
                    Cell::from(dash_if_empty(&r.description)),
                ])
            })
            .collect();

        let results_border = if modal.focus_results {
            Style::default().fg(Color::Green)
        } else {
            Style::default().fg(Color::DarkGray)
        };
        let results_table = Table::new(
            rows,
            [
                Constraint::Percentage(26),
                Constraint::Percentage(20),
                Constraint::Percentage(12),
                Constraint::Percentage(42),
            ],
        )
        .header(
            Row::new(["PACKAGE", "VERSION", "MANAGER", "DESCRIPTION"]).style(
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
        )
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(results_border)
                .title(format!(
                    " Search Results ({}) — [↑/↓] Select | [Enter] Install Selected ",
                    modal.results.len()
                )),
        )
        .row_highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▶ ");

        let mut state = TableState::default();
        state.select(Some(modal.selected_idx.min(modal.results.len() - 1)));
        frame.render_stateful_widget(results_table, chunks[1], &mut state);
    }

    let status_text = modal.status.as_deref().unwrap_or("");
    let hint_lines = vec![
        Line::from(Span::styled(
            "[Type] Query  [Enter] Search / Install Selected  [↑/↓] Navigate  [Ctrl+U] Clear  [Esc] Close",
            Style::default().fg(Color::Yellow),
        )),
        Line::from(Span::styled(status_text, Style::default().fg(Color::Green))),
    ];
    frame.render_widget(Paragraph::new(hint_lines), chunks[2]);
}

fn render_drift_tab(frame: &mut Frame, area: Rect, data: &TuiData) {
    let filtered = data.filtered_manifests();
    let total = data.manifests.len();
    let shown = filtered.len();
    let matching_presets = filtered_builtin_presets(&data.config_filter);
    let narrow = area.width < 95;

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Percentage(45),
            Constraint::Min(5),
        ])
        .split(area);

    // Search/filter bar for Saved Configurations & Built-in Presets
    let filter_border = if data.config_filter_editing {
        Style::default().fg(Color::Yellow)
    } else if !data.config_filter.is_empty() {
        Style::default().fg(Color::Cyan)
    } else {
        Style::default().fg(Color::DarkGray)
    };
    let cursor = if data.config_filter_editing { "_" } else { "" };
    let filter_text = if data.config_filter.is_empty() && !data.config_filter_editing {
        Span::styled(
            "(press / to search configs & presets by name, policy, or YAML)",
            Style::default().fg(Color::DarkGray),
        )
    } else {
        Span::styled(
            format!("{}{cursor}", data.config_filter),
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        )
    };

    let preset_summary = if narrow {
        format!(" {shown}/{total} cfg | {} presets", matching_presets.len())
    } else {
        format!(
            " showing {shown}/{total} configs | {} built-in presets match ([p] browse)",
            matching_presets.len()
        )
    };
    let filter_bar = Paragraph::new(Line::from(vec![
        Span::styled(
            "Search: ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        filter_text,
        Span::raw("  "),
        Span::styled(preset_summary, Style::default().fg(Color::Yellow)),
    ]))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(filter_border)
            .title(" Config Catalog Filter ([/] Search | [p] Presets | [e] Edit | [n] New | [Esc] Clear) "),
    );
    frame.render_widget(filter_bar, chunks[0]);

    // Middle pane: Saved Configurations (Managed Manifests)
    let manifest_rows: Vec<Row> = filtered
        .iter()
        .map(|m| {
            let policy_style = if m.drift_policy == "auto_reconcile" {
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::Yellow)
            };
            let enabled_style = if m.enabled {
                Style::default().fg(Color::Green)
            } else {
                Style::default().fg(Color::DarkGray)
            };
            if narrow {
                Row::new(vec![
                    Cell::from(m.name.clone()),
                    Cell::from(Span::styled(m.drift_policy.clone(), policy_style)),
                    Cell::from(Span::styled(
                        if m.enabled { "on" } else { "off" },
                        enabled_style,
                    )),
                ])
            } else {
                Row::new(vec![
                    Cell::from(m.name.clone()),
                    Cell::from(Span::styled(m.drift_policy.clone(), policy_style)),
                    Cell::from(format!("{}s", m.check_interval_secs)),
                    Cell::from(Span::styled(
                        if m.enabled { "enabled" } else { "disabled" },
                        enabled_style,
                    )),
                    Cell::from(format_unix_ts(m.updated_at_unix)),
                ])
            }
        })
        .collect();

    let manifests_border = if data.drift_focus_manifests {
        Style::default().fg(Color::Cyan)
    } else {
        Style::default().fg(Color::DarkGray)
    };
    let (m_hdr, m_cols) = if narrow {
        (
            Row::new(["CONFIG", "POLICY", "STATE"]),
            vec![
                Constraint::Percentage(48),
                Constraint::Percentage(34),
                Constraint::Percentage(18),
            ],
        )
    } else {
        (
            Row::new([
                "CONFIG / MANIFEST",
                "POLICY",
                "INTERVAL",
                "STATE",
                "UPDATED",
            ]),
            vec![
                Constraint::Percentage(28),
                Constraint::Percentage(20),
                Constraint::Percentage(14),
                Constraint::Percentage(14),
                Constraint::Percentage(24),
            ],
        )
    };
    let target_hint = data
        .selected_node_id()
        .map(|id| format!("node:{id}"))
        .unwrap_or_else(|| "no node".to_string());
    let manifests_table = Table::new(manifest_rows, m_cols)
        .header(
            m_hdr.style(
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
        )
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(manifests_border)
                .title(format!(
                    " Saved Configurations ({shown}/{total}) — [e] Edit | [n] New | [p] Presets | [D] Diff / [A] Apply ({target_hint}) "
                )),
        )
        .row_highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▶ ");

    let mut manifest_state = TableState::default();
    if shown > 0 {
        manifest_state.select(Some(data.selected_manifest_idx.min(shown - 1)));
    }
    frame.render_stateful_widget(manifests_table, chunks[1], &mut manifest_state);

    // Bottom pane: Recent Drift Events
    let drift_rows: Vec<Row> = data
        .drift_events
        .iter()
        .map(|e| {
            let status_style = drift_status_style(&e.status);
            if narrow {
                Row::new(vec![
                    Cell::from(dash_if_empty(&e.node_id)),
                    Cell::from(dash_if_empty(&e.manifest_name)),
                    Cell::from(Span::styled(e.status.clone(), status_style)),
                    Cell::from(e.changes_count.to_string()),
                ])
            } else {
                Row::new(vec![
                    Cell::from(format_unix_ts(e.timestamp_unix)),
                    Cell::from(dash_if_empty(&e.node_id)),
                    Cell::from(dash_if_empty(&e.manifest_name)),
                    Cell::from(Span::styled(e.status.clone(), status_style)),
                    Cell::from(e.changes_count.to_string()),
                    Cell::from(if e.auto_reconciled { "yes" } else { "no" }),
                ])
            }
        })
        .collect();

    let drift_border = if !data.drift_focus_manifests {
        Style::default().fg(Color::Cyan)
    } else {
        Style::default().fg(Color::DarkGray)
    };
    let (d_hdr, d_cols) = if narrow {
        (
            Row::new(["NODE", "MANIFEST", "STATUS", "CHG"]),
            vec![
                Constraint::Percentage(28),
                Constraint::Percentage(34),
                Constraint::Percentage(24),
                Constraint::Percentage(14),
            ],
        )
    } else {
        (
            Row::new([
                "TIMESTAMP",
                "NODE",
                "MANIFEST",
                "STATUS",
                "CHANGES",
                "AUTO-RECONCILED",
            ]),
            vec![
                Constraint::Percentage(22),
                Constraint::Percentage(18),
                Constraint::Percentage(22),
                Constraint::Percentage(14),
                Constraint::Percentage(10),
                Constraint::Percentage(14),
            ],
        )
    };
    let drift_table = Table::new(drift_rows, d_cols)
        .header(
            d_hdr.style(
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
        )
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(drift_border)
                .title(format!(
                    " Recent Drift Events ({}) — [c] Drift Check | [w] Switch Pane ",
                    data.drift_events.len()
                )),
        )
        .row_highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▶ ");

    let mut drift_state = TableState::default();
    if !data.drift_events.is_empty() {
        drift_state.select(Some(
            data.selected_drift_idx.min(data.drift_events.len() - 1),
        ));
    }
    frame.render_stateful_widget(drift_table, chunks[2], &mut drift_state);
}

fn render_firewall_tab(frame: &mut Frame, area: Rect, data: &TuiData) {
    let narrow = area.width < 95;
    let selected_label = data
        .selected_node_id()
        .map(|id| format!(" Firewall: {id} "))
        .unwrap_or_else(|| " Firewall (No Node Selected) ".to_string());

    let Some(node_id) = data.selected_node_id() else {
        let msg = Paragraph::new(
            "No node selected.\n\nSelect a node in the Nodes tab first, then open Tab 6 (Firewall) to inspect and manage host firewall rules.",
        )
        .block(Block::default().borders(Borders::ALL).title(selected_label))
        .wrap(Wrap { trim: true });
        frame.render_widget(msg, area);
        return;
    };

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(4), Constraint::Min(6)])
        .split(area);

    let (status_span, detected_backend, default_policy, rules) =
        if let Some(fw) = &data.firewall_status {
            let st = if fw.enabled {
                Span::styled(
                    "ACTIVE",
                    Style::default()
                        .fg(Color::Green)
                        .add_modifier(Modifier::BOLD),
                )
            } else {
                Span::styled(
                    "INACTIVE",
                    Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                )
            };
            (
                st,
                dash_if_empty(&fw.backend),
                dash_if_empty(&fw.default_policy),
                fw.rules.as_slice(),
            )
        } else {
            (
                Span::styled("NOT LOADED", Style::default().fg(Color::DarkGray)),
                "-".to_string(),
                "-".to_string(),
                &[][..],
            )
        };

    let summary_lines = vec![
        Line::from(vec![
            Span::styled("Node: ", Style::default().fg(Color::Cyan)),
            Span::raw(node_id),
            Span::raw("   "),
            Span::styled("Status: ", Style::default().fg(Color::Cyan)),
            status_span,
            Span::raw("   "),
            Span::styled("Backend: ", Style::default().fg(Color::Cyan)),
            Span::styled(
                detected_backend,
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("   "),
            Span::styled("Mode [b]: ", Style::default().fg(Color::Yellow)),
            Span::styled(
                data.firewall_backend.as_str(),
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("Default Policy: ", Style::default().fg(Color::Cyan)),
            Span::raw(default_policy),
            Span::raw("   "),
            Span::styled("Rules: ", Style::default().fg(Color::Cyan)),
            Span::raw(rules.len().to_string()),
        ]),
    ];

    let summary = Paragraph::new(summary_lines)
        .block(Block::default().borders(Borders::ALL).title(format!(
            "{selected_label}— [r] Refresh | [b] Backend | [t] Enable/Disable "
        )))
        .wrap(Wrap { trim: true });
    frame.render_widget(summary, chunks[0]);

    let rows: Vec<Row> = rules
        .iter()
        .map(|r| {
            let action_upper = r.action.to_ascii_uppercase();
            let action_style = if action_upper.contains("ALLOW") || action_upper.contains("ACCEPT")
            {
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD)
            } else if action_upper.contains("DENY")
                || action_upper.contains("DROP")
                || action_upper.contains("REJECT")
            {
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::Yellow)
            };
            let port_proto = format_firewall_port_proto(&r.port, &r.protocol);
            if narrow {
                Row::new(vec![
                    Cell::from(dash_if_empty(&r.id)),
                    Cell::from(Span::styled(dash_if_empty(&r.action), action_style)),
                    Cell::from(port_proto),
                    Cell::from(dash_if_empty(&r.from_ip)),
                    Cell::from(dash_if_empty(&r.comment)),
                ])
            } else {
                Row::new(vec![
                    Cell::from(dash_if_empty(&r.id)),
                    Cell::from(Span::styled(dash_if_empty(&r.action), action_style)),
                    Cell::from(port_proto),
                    Cell::from(dash_if_empty(&r.from_ip)),
                    Cell::from(dash_if_empty(&r.comment)),
                    Cell::from(dash_if_empty(&r.raw)),
                ])
            }
        })
        .collect();

    let (hdr, cols) = if narrow {
        (
            Row::new(["ID", "ACTION", "PORT/PROTO", "FROM", "COMMENT"]),
            vec![
                Constraint::Percentage(10),
                Constraint::Percentage(16),
                Constraint::Percentage(22),
                Constraint::Percentage(24),
                Constraint::Percentage(28),
            ],
        )
    } else {
        (
            Row::new(["ID", "ACTION", "PORT/PROTO", "FROM", "COMMENT", "RAW"]),
            vec![
                Constraint::Percentage(7),
                Constraint::Percentage(11),
                Constraint::Percentage(15),
                Constraint::Percentage(17),
                Constraint::Percentage(18),
                Constraint::Percentage(32),
            ],
        )
    };

    let table = Table::new(rows, cols)
        .header(
            hdr.style(
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
        )
        .block(Block::default().borders(Borders::ALL).title(format!(
            " Firewall Rules ({}) — [a] Add Rule | [d] Delete Rule | [r] Refresh ",
            rules.len()
        )))
        .row_highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▶ ");

    let mut state = TableState::default();
    if !rules.is_empty() {
        state.select(Some(data.selected_fw_rule_idx.min(rules.len() - 1)));
    }
    frame.render_stateful_widget(table, chunks[1], &mut state);
}

fn render_preset_picker_modal(frame: &mut Frame, modal: &PresetPickerModal) {
    let px = if frame.area().width < 100 { 94 } else { 84 };
    let py = if frame.area().height < 24 { 90 } else { 80 };
    let area = centered_rect(px, py, frame.area());
    frame.render_widget(Clear, area);

    let outer = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan))
        .title(Span::styled(
            " Built-in Config Presets — [Enter] Open in Editor | [s] Save Direct | [/] Filter ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ));
    let inner = outer.inner(area);
    frame.render_widget(outer, area);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Percentage(45),
            Constraint::Min(4),
            Constraint::Length(1),
        ])
        .split(inner);

    let filter_border = if modal.filter_editing {
        Style::default().fg(Color::Yellow)
    } else {
        Style::default().fg(Color::DarkGray)
    };
    let cursor = if modal.filter_editing { "_" } else { "" };
    let filter_widget = Paragraph::new(Line::from(vec![
        Span::styled(
            "Filter > ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            if modal.filter.is_empty() && !modal.filter_editing {
                "(press / to filter presets)".to_string()
            } else {
                format!("{}{cursor}", modal.filter)
            },
            if modal.filter.is_empty() && !modal.filter_editing {
                Style::default().fg(Color::DarkGray)
            } else {
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD)
            },
        ),
    ]))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(filter_border)
            .title(" Filter Presets "),
    );
    frame.render_widget(filter_widget, chunks[0]);

    let matching = modal.matching_presets();
    let rows: Vec<Row> = matching
        .iter()
        .map(|p| {
            Row::new(vec![
                Cell::from(p.name),
                Cell::from(p.drift_policy),
                Cell::from(p.description),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Percentage(24),
            Constraint::Percentage(18),
            Constraint::Percentage(58),
        ],
    )
    .header(
        Row::new(["PRESET", "POLICY", "DESCRIPTION"]).style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(Block::default().borders(Borders::ALL).title(format!(
        " Starter Presets ({}/{}) ",
        matching.len(),
        BUILTIN_PRESETS.len()
    )))
    .row_highlight_style(
        Style::default()
            .bg(Color::DarkGray)
            .add_modifier(Modifier::BOLD),
    )
    .highlight_symbol("▶ ");

    let mut state = TableState::default();
    if !matching.is_empty() {
        state.select(Some(modal.selected_idx.min(matching.len() - 1)));
    }
    frame.render_stateful_widget(table, chunks[1], &mut state);

    let preview_text = modal
        .selected_preset()
        .map(|p| p.yaml)
        .unwrap_or("No matching presets.");
    let preview = Paragraph::new(preview_text)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" YAML Preview "),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(preview, chunks[2]);

    let hint = Paragraph::new(Line::from(Span::styled(
        "[↑/↓] Select   [/] Filter   [Enter] Edit in External Editor & Save   [s] Save Directly   [Esc] Close",
        Style::default().fg(Color::Yellow),
    )));
    frame.render_widget(hint, chunks[3]);
}

fn render_add_fw_rule_modal(frame: &mut Frame, modal: &AddFirewallRuleModal) {
    let px = if frame.area().width < 100 { 88 } else { 62 };
    let area = centered_fixed_height_rect(px, 14, frame.area());
    frame.render_widget(Clear, area);

    let active = Style::default()
        .fg(Color::Yellow)
        .add_modifier(Modifier::BOLD);
    let inactive = Style::default().fg(Color::Cyan);

    let f1_cursor = if modal.active_field == 1 { "_" } else { "" };
    let f3_cursor = if modal.active_field == 3 { "_" } else { "" };
    let f4_cursor = if modal.active_field == 4 { "_" } else { "" };

    let action_color = if modal.action_allow {
        Color::Green
    } else {
        Color::Red
    };

    let content = vec![
        Line::from(vec![
            Span::styled(
                "Action:    ",
                if modal.active_field == 0 {
                    active
                } else {
                    inactive
                },
            ),
            Span::styled(
                format!("< {} >", modal.action_str()),
                Style::default()
                    .fg(action_color)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "  (Space/←/→ to toggle)",
                Style::default().fg(Color::DarkGray),
            ),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                "Port:      ",
                if modal.active_field == 1 {
                    active
                } else {
                    inactive
                },
            ),
            Span::styled(
                format!("{}{f1_cursor}", modal.port),
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "  (e.g. 80, 443, 8000:8100)",
                Style::default().fg(Color::DarkGray),
            ),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                "Protocol:  ",
                if modal.active_field == 2 {
                    active
                } else {
                    inactive
                },
            ),
            Span::styled(
                format!("< {} >", modal.protocol_str()),
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "  (Space/←/→ to cycle)",
                Style::default().fg(Color::DarkGray),
            ),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                "From IP:   ",
                if modal.active_field == 3 {
                    active
                } else {
                    inactive
                },
            ),
            Span::styled(
                format!("{}{f3_cursor}", modal.from_ip),
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                "Comment:   ",
                if modal.active_field == 4 {
                    active
                } else {
                    inactive
                },
            ),
            Span::styled(
                format!("{}{f4_cursor}", modal.comment),
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "[Tab/↑/↓] Next Field   [Enter] Submit Rule   [Esc] Cancel",
            Style::default().fg(Color::Yellow),
        )),
    ];

    let widget = Paragraph::new(content)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan))
                .title(Span::styled(
                    format!(
                        " Add Firewall Rule on {} ({}) ",
                        modal.node_id, modal.backend
                    ),
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                )),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(widget, area);
}

fn render_secrets_vars_tab(frame: &mut Frame, area: Rect, data: &TuiData) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(area);

    // Top pane: Secrets Metadata (never displays values)
    let secret_rows: Vec<Row> = data
        .secrets
        .iter()
        .map(|s| {
            let scope = if s.node_id.is_empty() {
                "global".to_string()
            } else {
                s.node_id.clone()
            };
            let scope_style = if s.node_id.is_empty() {
                Style::default().fg(Color::Cyan)
            } else {
                Style::default().fg(Color::Yellow)
            };
            Row::new(vec![
                Cell::from(s.name.clone()),
                Cell::from(Span::styled(scope, scope_style)),
                Cell::from(format_unix_ts(s.updated_at_unix)),
            ])
        })
        .collect();

    let secrets_border = if data.secrets_vars_focus == SecretsVarsFocus::Secrets {
        Style::default().fg(Color::Cyan)
    } else {
        Style::default().fg(Color::DarkGray)
    };
    let secrets_table = Table::new(
        secret_rows,
        [
            Constraint::Percentage(40),
            Constraint::Percentage(30),
            Constraint::Percentage(30),
        ],
    )
    .header(
        Row::new(["SECRET NAME", "SCOPE / NODE", "UPDATED AT"]).style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(secrets_border)
            .title(format!(
                " Encrypted Secrets ({}) — [s] Add Secret | [d] Delete | [w] Switch Pane ",
                data.secrets.len()
            )),
    )
    .row_highlight_style(
        Style::default()
            .bg(Color::DarkGray)
            .add_modifier(Modifier::BOLD),
    )
    .highlight_symbol("▶ ");

    let mut sec_state = TableState::default();
    if !data.secrets.is_empty() {
        sec_state.select(Some(data.selected_secret_idx.min(data.secrets.len() - 1)));
    }
    frame.render_stateful_widget(secrets_table, chunks[0], &mut sec_state);

    // Bottom pane: Per-Node Variables for selected node
    let vars_title = match data.selected_node_id() {
        Some(id) => format!(
            " Per-Node Variables for {} ({}) — [v] Add Var | [d] Delete | [w] Switch Pane ",
            id,
            data.node_vars.len()
        ),
        None => format!(
            " Per-Node Variables ({}) — [v] Add Var | [d] Delete ",
            data.node_vars.len()
        ),
    };

    let var_rows: Vec<Row> = data
        .node_vars
        .iter()
        .map(|v| {
            Row::new(vec![
                Cell::from(v.node_id.clone()),
                Cell::from(v.key.clone()),
                Cell::from(v.value.clone()),
                Cell::from(format_unix_ts(v.updated_at_unix)),
            ])
        })
        .collect();

    let vars_border = if data.secrets_vars_focus == SecretsVarsFocus::Vars {
        Style::default().fg(Color::Cyan)
    } else {
        Style::default().fg(Color::DarkGray)
    };
    let vars_table = Table::new(
        var_rows,
        [
            Constraint::Percentage(22),
            Constraint::Percentage(25),
            Constraint::Percentage(31),
            Constraint::Percentage(22),
        ],
    )
    .header(
        Row::new(["NODE", "KEY", "VALUE", "UPDATED AT"]).style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(vars_border)
            .title(vars_title),
    )
    .row_highlight_style(
        Style::default()
            .bg(Color::DarkGray)
            .add_modifier(Modifier::BOLD),
    )
    .highlight_symbol("▶ ");

    let mut var_state = TableState::default();
    if !data.node_vars.is_empty() {
        var_state.select(Some(data.selected_var_idx.min(data.node_vars.len() - 1)));
    }
    frame.render_stateful_widget(vars_table, chunks[1], &mut var_state);
}

fn render_add_policy_modal(frame: &mut Frame, modal: &AddPolicyModal) {
    let px = if frame.area().width < 100 { 88 } else { 62 };
    let area = centered_fixed_height_rect(px, 11, frame.area());
    frame.render_widget(Clear, area);

    let active = Style::default()
        .fg(Color::Yellow)
        .add_modifier(Modifier::BOLD);
    let inactive = Style::default().fg(Color::Cyan);

    let f0_cursor = if modal.active_field == 0 { "_" } else { "" };
    let f2_cursor = if modal.active_field == 2 { "_" } else { "" };

    let content = vec![
        Line::from(vec![
            Span::styled(
                "Manifest YAML Path: ",
                if modal.active_field == 0 {
                    active
                } else {
                    inactive
                },
            ),
            Span::styled(
                format!("{}{f0_cursor}", modal.manifest_path),
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                "Drift Policy:       ",
                if modal.active_field == 1 {
                    active
                } else {
                    inactive
                },
            ),
            Span::styled(
                format!("< {} >", modal.policy_str()),
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "  (Space/←/→ to toggle)",
                Style::default().fg(Color::DarkGray),
            ),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                "Interval (secs):    ",
                if modal.active_field == 2 {
                    active
                } else {
                    inactive
                },
            ),
            Span::styled(
                format!("{}{f2_cursor}", modal.interval_secs),
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "[Tab/↑/↓] Next Field   [Enter] Register Policy   [Esc] Cancel",
            Style::default().fg(Color::Yellow),
        )),
    ];

    let widget = Paragraph::new(content)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan))
                .title(Span::styled(
                    " Add Policy / Managed Manifest ",
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                )),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(widget, area);
}

fn render_teardown_modal(frame: &mut Frame, modal: &TeardownModal) {
    let px = if frame.area().width < 100 { 92 } else { 68 };
    let area = centered_fixed_height_rect(px, 14, frame.area());
    frame.render_widget(Clear, area);

    let pkg_box = if modal.remove_packages { "[x]" } else { "[ ]" };
    let del_box = if modal.delete_after { "[x]" } else { "[ ]" };

    let content = vec![
        Line::from(vec![
            Span::styled("Config: ", Style::default().fg(Color::Cyan)),
            Span::styled(
                modal.manifest_name.clone(),
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "WARNING: Stops services, brings down Compose stacks, removes managed files",
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled("[t/Space] ", Style::default().fg(Color::Yellow)),
            Span::styled("Target Scope: ", Style::default().fg(Color::Cyan)),
            Span::styled(
                format!("< {} >", modal.target_scope_label()),
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled("[p] ", Style::default().fg(Color::Yellow)),
            Span::styled(
                format!("{pkg_box} Also uninstall packages"),
                Style::default().fg(if modal.remove_packages {
                    Color::Red
                } else {
                    Color::White
                }),
            ),
        ]),
        Line::from(vec![
            Span::styled("[k] ", Style::default().fg(Color::Yellow)),
            Span::styled(
                format!("{del_box} Delete config from Control Plane after teardown"),
                Style::default().fg(if modal.delete_after {
                    Color::Yellow
                } else {
                    Color::White
                }),
            ),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "[Enter] Confirm Teardown   [Esc] Cancel",
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        )),
    ];

    let widget = Paragraph::new(content)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Red))
                .title(Span::styled(
                    " Teardown / Destroy Config ",
                    Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                )),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(widget, area);
}

fn render_ntp_config_modal(frame: &mut Frame, modal: &NtpConfigModal) {
    let px = if frame.area().width < 100 { 92 } else { 68 };
    let area = centered_fixed_height_rect(px, 11, frame.area());
    frame.render_widget(Clear, area);

    let active = Style::default()
        .fg(Color::Yellow)
        .add_modifier(Modifier::BOLD);
    let inactive = Style::default().fg(Color::Cyan);

    let f0_cursor = if modal.active_field == 0 { "_" } else { "" };
    let f1_cursor = if modal.active_field == 1 { "_" } else { "" };
    let ntp_box = if modal.ntp_enabled {
        "[x] Enabled"
    } else {
        "[ ] Disabled"
    };
    let ntp_color = if modal.ntp_enabled {
        Color::Green
    } else {
        Color::DarkGray
    };

    let content = vec![
        Line::from(vec![
            Span::styled(
                "NTP Servers: ",
                if modal.active_field == 0 {
                    active
                } else {
                    inactive
                },
            ),
            Span::styled(
                format!("{}{f0_cursor}", modal.ntp_servers),
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("  (space-separated)", Style::default().fg(Color::DarkGray)),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                "Timezone:    ",
                if modal.active_field == 1 {
                    active
                } else {
                    inactive
                },
            ),
            Span::styled(
                format!("{}{f1_cursor}", modal.timezone),
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "  (e.g. Europe/Warsaw, UTC)",
                Style::default().fg(Color::DarkGray),
            ),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                "NTP Enabled: ",
                if modal.active_field == 2 {
                    active
                } else {
                    inactive
                },
            ),
            Span::styled(
                ntp_box,
                Style::default().fg(ntp_color).add_modifier(Modifier::BOLD),
            ),
            Span::styled("  (Space to toggle)", Style::default().fg(Color::DarkGray)),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "[Tab/↑/↓] Field   [Space] Toggle   [Enter] Apply   [Esc] Cancel",
            Style::default().fg(Color::Gray),
        )),
    ];

    let widget = Paragraph::new(content)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan))
                .title(Span::styled(
                    format!(" Time & NTP Configuration — {} ", modal.node_id),
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                )),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(widget, area);
}

fn render_bootstrap_node_modal(frame: &mut Frame, modal: &BootstrapNodeModal) {
    let wide = frame.area().width >= 100;
    let compact = frame.area().height < 26;
    let px = if wide { 76 } else { 94 };
    let height = if compact { 12 } else { 19 };
    let area = centered_fixed_height_rect(px, height, frame.area());
    frame.render_widget(Clear, area);

    let active = Style::default()
        .fg(Color::Yellow)
        .add_modifier(Modifier::BOLD);
    let inactive = Style::default().fg(Color::Cyan);
    let val_style = Style::default()
        .fg(Color::White)
        .add_modifier(Modifier::BOLD);
    let hint_style = Style::default().fg(Color::DarkGray);

    let fields: [(&str, &str, &str); 7] = [
        ("SSH Host / IP:    ", &modal.host, "  (e.g. 10.0.1.25)"),
        ("SSH Port:         ", &modal.port, "  (1-65535)"),
        ("Username:         ", &modal.username, "  (e.g. root)"),
        ("SSH Key Path:     ", &modal.ssh_key_path, "  (~ expanded)"),
        (
            "Tags (comma-sep): ",
            &modal.tags,
            "  (e.g. role:web,env:prod)",
        ),
        ("Node ID (opt):    ", &modal.node_id, "  (empty = auto)"),
        (
            "Server Addr (opt):",
            &modal.server_address,
            "  (e.g. host.docker.internal)",
        ),
    ];

    let mut content: Vec<Line> = Vec::with_capacity(if compact { 10 } else { 17 });
    for (idx, (label, value, hint)) in fields.iter().enumerate() {
        let is_active = modal.active_field == idx;
        let cursor = if is_active { "_" } else { "" };
        let mut spans = vec![
            Span::styled(*label, if is_active { active } else { inactive }),
            Span::styled(format!("{value}{cursor}"), val_style),
        ];
        if wide {
            spans.push(Span::styled(*hint, hint_style));
        }
        content.push(Line::from(spans));
        if !compact {
            content.push(Line::from(""));
        }
    }

    if compact {
        content.push(Line::from(""));
    }
    content.push(Line::from(Span::styled(
        "[Tab/↑/↓] Field   [Ctrl+U] Clear   [Enter] Bootstrap   [Esc] Cancel",
        Style::default().fg(Color::Gray),
    )));

    let widget = Paragraph::new(content)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan))
                .title(Span::styled(
                    " Bootstrap / Add Node via SSH ",
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                )),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(widget, area);
}

fn render_help_popup(frame: &mut Frame, popup: &HelpPopup) {
    let px = if frame.area().width < 100 { 94 } else { 80 };
    let py = if frame.area().height < 28 { 90 } else { 82 };
    let area = centered_rect(px, py, frame.area());
    frame.render_widget(Clear, area);

    let total = popup.lines.len();
    let visible_height = area.height.saturating_sub(2) as usize;
    let start = popup.scroll.min(total.saturating_sub(1));
    let end = (start + visible_height.max(1)).min(total);

    let lines: Vec<Line> = popup.lines[start..end]
        .iter()
        .map(|l| {
            if l.starts_with("===") {
                Line::from(Span::styled(
                    l.clone(),
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                ))
            } else {
                Line::from(l.clone())
            }
        })
        .collect();

    let title = format!(
        " Help & Configuration Guide (lines {}-{}/{}) — [↑/↓/PgUp/PgDn] Scroll, [Esc/?/q] Close ",
        if total == 0 { 0 } else { start + 1 },
        end,
        total
    );

    let widget = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan))
                .title(Span::styled(
                    title,
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                )),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(widget, area);
}

fn render_add_secret_modal(frame: &mut Frame, modal: &AddSecretModal) {
    let px = if frame.area().width < 100 { 88 } else { 60 };
    let area = centered_fixed_height_rect(px, 11, frame.area());
    frame.render_widget(Clear, area);

    let active = Style::default()
        .fg(Color::Yellow)
        .add_modifier(Modifier::BOLD);
    let inactive = Style::default().fg(Color::Cyan);

    let f0_cursor = if modal.active_field == 0 { "_" } else { "" };
    let f1_cursor = if modal.active_field == 1 { "_" } else { "" };
    let masked_value = "*".repeat(modal.value.chars().count());

    let content = vec![
        Line::from(vec![
            Span::styled(
                "Secret Name:  ",
                if modal.active_field == 0 {
                    active
                } else {
                    inactive
                },
            ),
            Span::styled(
                format!("{}{f0_cursor}", modal.name),
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                "Secret Value: ",
                if modal.active_field == 1 {
                    active
                } else {
                    inactive
                },
            ),
            Span::styled(
                format!("{masked_value}{f1_cursor}"),
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                "Scope:        ",
                if modal.active_field == 2 {
                    active
                } else {
                    inactive
                },
            ),
            Span::styled(
                format!("< {} >", modal.scope_label()),
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "  (Space/←/→ to toggle)",
                Style::default().fg(Color::DarkGray),
            ),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "[Tab/↑/↓] Next Field   [Enter] Save Encrypted Secret   [Esc] Cancel",
            Style::default().fg(Color::Yellow),
        )),
    ];

    let widget = Paragraph::new(content)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan))
                .title(Span::styled(
                    " Add Encrypted Secret ",
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                )),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(widget, area);
}

fn render_add_var_modal(frame: &mut Frame, modal: &AddVarModal) {
    let px = if frame.area().width < 100 { 88 } else { 58 };
    let area = centered_fixed_height_rect(px, 9, frame.area());
    frame.render_widget(Clear, area);

    let active = Style::default()
        .fg(Color::Yellow)
        .add_modifier(Modifier::BOLD);
    let inactive = Style::default().fg(Color::Cyan);

    let f0_cursor = if modal.active_field == 0 { "_" } else { "" };
    let f1_cursor = if modal.active_field == 1 { "_" } else { "" };

    let content = vec![
        Line::from(vec![
            Span::styled(
                "Key:   ",
                if modal.active_field == 0 {
                    active
                } else {
                    inactive
                },
            ),
            Span::styled(
                format!("{}{f0_cursor}", modal.key),
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                "Value: ",
                if modal.active_field == 1 {
                    active
                } else {
                    inactive
                },
            ),
            Span::styled(
                format!("{}{f1_cursor}", modal.value),
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "[Tab/↑/↓] Next Field   [Enter] Save Variable   [Esc] Cancel",
            Style::default().fg(Color::Yellow),
        )),
    ];

    let widget = Paragraph::new(content)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan))
                .title(Span::styled(
                    format!(" Add Node Variable ({}) ", modal.node_id),
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                )),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(widget, area);
}

fn render_audit_tab(frame: &mut Frame, area: Rect, data: &TuiData) {
    let filtered = data.filtered_audit_logs();
    let total = data.audit_logs.len();
    let shown = filtered.len();
    let narrow = area.width < 95;

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(5)])
        .split(area);

    let filter_border = if data.audit_filter_editing {
        Style::default().fg(Color::Yellow)
    } else if !data.audit_filter.is_empty() {
        Style::default().fg(Color::Cyan)
    } else {
        Style::default().fg(Color::DarkGray)
    };
    let cursor = if data.audit_filter_editing { "_" } else { "" };
    let filter_text = if data.audit_filter.is_empty() && !data.audit_filter_editing {
        Span::styled(
            "(press / to filter by actor, action, node, status, or details)",
            Style::default().fg(Color::DarkGray),
        )
    } else {
        Span::styled(
            format!("{}{cursor}", data.audit_filter),
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        )
    };

    let filter_bar = Paragraph::new(Line::from(vec![
        Span::styled(
            "Filter: ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        filter_text,
        Span::raw("   "),
        Span::styled(
            format!("showing {shown} / {total}"),
            Style::default().fg(Color::Yellow),
        ),
    ]))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(filter_border)
            .title(" Audit Filter ([/] Edit | [Esc/Ctrl+U] Clear) "),
    );
    frame.render_widget(filter_bar, chunks[0]);

    let audit_rows: Vec<Row> = filtered
        .iter()
        .map(|e| {
            let status_style = if e.status.eq_ignore_ascii_case("ok")
                || e.status.eq_ignore_ascii_case("success")
            {
                Style::default().fg(Color::Green)
            } else if e.status.eq_ignore_ascii_case("error")
                || e.status.eq_ignore_ascii_case("failed")
            {
                Style::default().fg(Color::Red)
            } else {
                Style::default().fg(Color::Yellow)
            };
            if narrow {
                Row::new(vec![
                    Cell::from(e.action.clone()),
                    Cell::from(dash_if_empty(&e.target_node_id)),
                    Cell::from(Span::styled(e.status.clone(), status_style)),
                    Cell::from(dash_if_empty(&e.details_json)),
                ])
            } else {
                Row::new(vec![
                    Cell::from(format_unix_ts(e.timestamp_unix)),
                    Cell::from(dash_if_empty(&e.actor)),
                    Cell::from(e.action.clone()),
                    Cell::from(dash_if_empty(&e.target_node_id)),
                    Cell::from(Span::styled(e.status.clone(), status_style)),
                    Cell::from(dash_if_empty(&e.details_json)),
                ])
            }
        })
        .collect();

    let (hdr, cols) = if narrow {
        (
            Row::new(["ACTION", "TARGET", "STATUS", "DETAILS"]),
            vec![
                Constraint::Percentage(24),
                Constraint::Percentage(20),
                Constraint::Percentage(14),
                Constraint::Percentage(42),
            ],
        )
    } else {
        (
            Row::new([
                "TIMESTAMP",
                "ACTOR",
                "ACTION",
                "TARGET",
                "STATUS",
                "DETAILS",
            ]),
            vec![
                Constraint::Percentage(18),
                Constraint::Percentage(14),
                Constraint::Percentage(16),
                Constraint::Percentage(14),
                Constraint::Percentage(10),
                Constraint::Percentage(28),
            ],
        )
    };

    let audit_table = Table::new(audit_rows, cols)
        .header(
            hdr.style(
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
        )
        .block(Block::default().borders(Borders::ALL).title(format!(
            " Audit Log (showing {shown} / {total}) — [↑/↓] Scroll | [/] Filter "
        )))
        .row_highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▶ ");

    let mut state = TableState::default();
    if shown > 0 {
        state.select(Some(data.selected_audit_idx.min(shown - 1)));
    }
    frame.render_stateful_widget(audit_table, chunks[1], &mut state);
}

fn drift_status_style(status: &str) -> Style {
    match status.to_ascii_lowercase().as_str() {
        "in_sync" | "clean" | "ok" => Style::default()
            .fg(Color::Green)
            .add_modifier(Modifier::BOLD),
        "drifted" | "drift_detected" => Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD),
        "reconciled" | "auto_reconciled" => Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
        "error" | "failed" => Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        _ => Style::default().fg(Color::White),
    }
}

fn dash_if_empty(s: &str) -> String {
    if s.trim().is_empty() {
        "-".to_string()
    } else {
        s.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cm_core::{
        DockerComposeProjectInfo, DockerContainerInfo, ListeningPortInfo, OsInfo, PackageInfo,
        SystemdUnitInfo,
    };
    use ratatui::backend::TestBackend;

    fn sample_tui_data() -> TuiData {
        let mut data = TuiData::new("https://127.0.0.1:8443".to_string());
        data.nodes = vec![
            NodeInfo {
                node_id: "node-web-01".into(),
                hostname: "web-01.prod".into(),
                arch: "x86_64".into(),
                tags: vec!["role:web".into(), "env:prod".into()],
                status: "online".into(),
                cert_serial: "aa:bb:cc".into(),
                cert_expires_at_unix: 1_800_000_000,
                last_seen_unix: 1_750_000_000,
                created_at_unix: 1_700_000_000,
                agent_version: "0.2.1".into(),
                address: "10.0.1.10".into(),
                load_avg_1m: 0.42,
                cpu_usage_percent: 23.5,
                memory_used_bytes: 6 * 1024 * 1024 * 1024,
                memory_total_bytes: 16 * 1024 * 1024 * 1024,
                disk_used_bytes: 80 * 1024 * 1024 * 1024,
                disk_total_bytes: 200 * 1024 * 1024 * 1024,
                available_package_managers: vec!["apt".into()],
            },
            NodeInfo {
                node_id: "node-db-01".into(),
                hostname: "db-01.prod".into(),
                arch: "aarch64".into(),
                tags: vec!["role:db".into()],
                status: "offline".into(),
                cert_serial: "dd:ee:ff".into(),
                cert_expires_at_unix: 1_800_000_000,
                last_seen_unix: 1_749_999_000,
                created_at_unix: 1_700_000_000,
                agent_version: "0.2.0".into(),
                address: "10.0.1.20".into(),
                load_avg_1m: 0.0,
                cpu_usage_percent: 0.0,
                memory_used_bytes: 0,
                memory_total_bytes: 0,
                disk_used_bytes: 0,
                disk_total_bytes: 0,
                available_package_managers: vec![],
            },
        ];

        data.inventory_node_id = Some("node-web-01".into());
        data.inventory_collected_at = Some(1_750_000_000);
        data.inventory = Some(InventorySnapshot {
            node_id: "node-web-01".into(),
            collected_at: Utc::now(),
            os: OsInfo {
                hostname: "web-01.prod".into(),
                distro: "Ubuntu".into(),
                distro_version: "24.04".into(),
                kernel_version: "6.8.0".into(),
                arch: "x86_64".into(),
                uptime_secs: 90_120,
                cpu_count: 8,
                memory_total_bytes: 16 * 1024 * 1024 * 1024,
                memory_available_bytes: 10 * 1024 * 1024 * 1024,
                disk_total_bytes: 200 * 1024 * 1024 * 1024,
                disk_available_bytes: 120 * 1024 * 1024 * 1024,
            },
            packages: vec![PackageInfo {
                name: "nginx".into(),
                version: "1.24.0".into(),
                arch: Some("amd64".into()),
                manager: "dpkg".into(),
            }],
            systemd_units: vec![SystemdUnitInfo {
                name: "nginx.service".into(),
                load_state: "loaded".into(),
                active_state: "active".into(),
                sub_state: "running".into(),
                enabled: true,
                main_pid: Some(1234),
                memory_bytes: Some(32 * 1024 * 1024),
                description: Some("A high performance web server".into()),
            }],
            docker_containers: vec![DockerContainerInfo {
                id: "abc123".into(),
                name: "app-web".into(),
                image: "nginx:1.27".into(),
                state: "running".into(),
                status: "Up 2 days".into(),
                compose_project: Some("stack-nginx".into()),
                ports: vec!["80->80/tcp".into()],
                networks: vec!["bridge".into()],
            }],
            docker_compose_projects: vec![DockerComposeProjectInfo {
                name: "stack-nginx".into(),
                status: "running(1)".into(),
                working_dir: Some("/opt/stack-nginx".into()),
                config_files: vec!["/opt/stack-nginx/docker-compose.yml".into()],
                services: vec!["web".into()],
            }],
            listening_ports: vec![ListeningPortInfo {
                protocol: "tcp".into(),
                local_addr: "0.0.0.0".into(),
                local_port: 80,
                pid: Some(1234),
                process_name: Some("nginx".into()),
            }],
            hosts_content: Some("127.0.0.1 localhost\n10.0.1.10 web-01.prod\n".into()),
            time_sync: Some(cm_core::TimeSyncInfo {
                timezone: "Europe/Warsaw".into(),
                ntp_enabled: true,
                ntp_synchronized: true,
                ntp_service: "systemd-timesyncd".into(),
                ntp_servers: vec!["0.pool.ntp.org".into(), "1.pool.ntp.org".into()],
                local_time: "2026-12-22 22:00:00 CET".into(),
            }),
        });

        data.manifests = vec![ManagedManifestSummary {
            name: "stack-nginx".into(),
            drift_policy: "auto_reconcile".into(),
            check_interval_secs: 60,
            enabled: true,
            updated_at_unix: 1_750_000_000,
            manifest_yaml: "name: stack-nginx".into(),
        }];

        data.drift_events = vec![
            DriftEventEntry {
                id: "evt-1".into(),
                timestamp_unix: 1_750_000_000,
                node_id: "node-web-01".into(),
                manifest_name: "stack-nginx".into(),
                status: "reconciled".into(),
                changes_count: 1,
                details_json: r#"{"changed":["/etc/nginx/conf.d/app.conf"]}"#.into(),
                auto_reconciled: true,
            },
            DriftEventEntry {
                id: "evt-2".into(),
                timestamp_unix: 1_750_000_060,
                node_id: "node-web-01".into(),
                manifest_name: "stack-nginx".into(),
                status: "in_sync".into(),
                changes_count: 0,
                details_json: "{}".into(),
                auto_reconciled: false,
            },
        ];

        data.secrets = vec![
            SecretMetadata {
                name: "db_password".into(),
                node_id: String::new(),
                updated_at_unix: 1_750_000_000,
            },
            SecretMetadata {
                name: "tls_key".into(),
                node_id: "node-web-01".into(),
                updated_at_unix: 1_750_000_010,
            },
        ];

        data.node_vars = vec![NodeVariableEntry {
            node_id: "node-web-01".into(),
            key: "listen_port".into(),
            value: "8080".into(),
            updated_at_unix: 1_750_000_000,
        }];

        data.audit_logs = vec![
            AuditLogEntry {
                id: "aud-1".into(),
                timestamp_unix: 1_750_000_000,
                actor: "admin".into(),
                action: "apply_manifest".into(),
                target_node_id: "node-web-01".into(),
                status: "success".into(),
                details_json: r#"{"manifest":"stack-nginx"}"#.into(),
            },
            AuditLogEntry {
                id: "aud-2".into(),
                timestamp_unix: 1_750_000_120,
                actor: "ops-bot".into(),
                action: "package_operation".into(),
                target_node_id: "node-db-01".into(),
                status: "failed".into(),
                details_json: r#"{"op":"upgrade_all","err":"timeout"}"#.into(),
            },
        ];

        data.firewall_node_id = Some("node-web-01".into());
        data.firewall_status = Some(FirewallOperationResponse {
            node_id: "node-web-01".into(),
            success: true,
            backend: "ufw".into(),
            enabled: true,
            default_policy: "deny (incoming), allow (outgoing)".into(),
            rules: vec![
                cm_proto::FirewallRuleEntry {
                    id: "1".into(),
                    action: "ALLOW".into(),
                    direction: "IN".into(),
                    port: "22".into(),
                    protocol: "tcp".into(),
                    from_ip: "Anywhere".into(),
                    raw: "22/tcp ALLOW IN Anywhere".into(),
                    comment: "SSH".into(),
                },
                cm_proto::FirewallRuleEntry {
                    id: "2".into(),
                    action: "ALLOW".into(),
                    direction: "IN".into(),
                    port: "443".into(),
                    protocol: "tcp".into(),
                    from_ip: "10.0.0.0/8".into(),
                    raw: "443/tcp ALLOW IN 10.0.0.0/8 # HTTPS".into(),
                    comment: "HTTPS".into(),
                },
            ],
            output: "Status: active".into(),
            error_message: String::new(),
        });

        data.status_message = Some("Synced".into());
        data
    }

    fn buffer_to_string(terminal: &Terminal<TestBackend>) -> String {
        let buf = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn renders_all_six_tabs_with_mock_data() {
        let mut data = sample_tui_data();
        let backend = TestBackend::new(140, 40);
        let mut terminal = Terminal::new(backend).expect("create test terminal");

        for (tab, expected_substr) in [
            (Tab::Nodes, "node-web-01"),
            (Tab::Inventory, "nginx.service"),
            (Tab::Drift, "stack-nginx"),
            (Tab::SecretsVars, "db_password"),
            (Tab::Audit, "apply_manifest"),
            (Tab::Firewall, "443/tcp"),
        ] {
            data.active_tab = tab;
            terminal
                .draw(|f| draw_ui(f, &data))
                .unwrap_or_else(|e| panic!("failed to draw tab {tab:?}: {e}"));
            let rendered = buffer_to_string(&terminal);
            assert!(
                rendered.contains("ConfigManager TUI"),
                "header missing on tab {tab:?}"
            );
            assert!(
                rendered.contains("1/2 online"),
                "online node counter missing on tab {tab:?}"
            );
            assert!(
                rendered.contains(expected_substr),
                "expected '{expected_substr}' on tab {tab:?}"
            );
        }
    }

    #[test]
    fn renders_nodes_tab_with_ip_agent_and_resource_metrics() {
        let data = sample_tui_data();
        let backend = TestBackend::new(140, 35);
        let mut terminal = Terminal::new(backend).expect("create test terminal");
        terminal
            .draw(|f| draw_ui(f, &data))
            .expect("draw nodes tab");

        let rendered = buffer_to_string(&terminal);
        assert!(rendered.contains("IP"));
        assert!(rendered.contains("AGENT"));
        assert!(rendered.contains("CPU"));
        assert!(rendered.contains("RAM"));
        assert!(rendered.contains("DISK"));
        assert!(rendered.contains("10.0.1.10"));
        assert!(rendered.contains("0.2.1"));
        assert!(rendered.contains("23.5%"));
        assert!(rendered.contains("38%"));
        assert!(rendered.contains("40%"));
    }

    #[test]
    fn renders_inventory_gauges_and_package_manager_indicator() {
        let mut data = sample_tui_data();
        data.active_tab = Tab::Inventory;
        data.cycle_package_manager(); // auto -> apt
        assert_eq!(data.selected_package_manager, PackageManagerChoice::Apt);

        let backend = TestBackend::new(140, 40);
        let mut terminal = Terminal::new(backend).expect("create test terminal");
        terminal
            .draw(|f| draw_ui(f, &data))
            .expect("draw inventory tab");

        let rendered = buffer_to_string(&terminal);
        assert!(rendered.contains("10.0.1.10"));
        assert!(rendered.contains("0.2.1"));
        assert!(rendered.contains("Pkg Mgr [m]: apt"));
        assert!(rendered.contains("CPU"));
        assert!(rendered.contains("23.5%"));
        assert!(rendered.contains("RAM"));
        assert!(rendered.contains("38%"));
        assert!(rendered.contains("Disk (/)"));
        assert!(rendered.contains("40%"));
    }

    #[test]
    fn renders_all_five_tabs_when_empty_without_panicking() {
        let mut data = TuiData::new("https://127.0.0.1:8443".to_string());
        data.error_message = Some("connection refused".to_string());
        let backend = TestBackend::new(100, 30);
        let mut terminal = Terminal::new(backend).expect("create test terminal");

        for tab in Tab::ALL {
            data.active_tab = tab;
            terminal
                .draw(|f| draw_ui(f, &data))
                .unwrap_or_else(|e| panic!("failed to draw empty tab {tab:?}: {e}"));
            let rendered = buffer_to_string(&terminal);
            assert!(rendered.contains("connection refused"));
        }
    }

    #[test]
    fn tab_navigation_and_selection_wrap_cleanly() {
        let mut data = sample_tui_data();
        assert_eq!(data.active_tab, Tab::Nodes);
        assert_eq!(data.selected_node_idx, 0);

        data.select_next();
        assert_eq!(data.selected_node_idx, 1);
        data.select_next();
        assert_eq!(data.selected_node_idx, 0);
        data.select_prev();
        assert_eq!(data.selected_node_idx, 1);

        assert_eq!(Tab::Nodes.next(), Tab::Inventory);
        assert_eq!(Tab::Audit.next(), Tab::Firewall);
        assert_eq!(Tab::Firewall.next(), Tab::Nodes);
        assert_eq!(Tab::Nodes.prev(), Tab::Firewall);
    }

    #[test]
    fn inventory_section_cycling_and_rendering() {
        let mut data = sample_tui_data();
        data.active_tab = Tab::Inventory;
        let backend = TestBackend::new(140, 40);
        let mut terminal = Terminal::new(backend).expect("create test terminal");

        let expected = [
            (InventorySection::Services, "nginx.service"),
            (InventorySection::Containers, "app-web"),
            (InventorySection::Compose, "stack-nginx"),
            (InventorySection::Packages, "1.24.0"),
        ];

        for (section, expected_text) in expected {
            assert_eq!(data.inventory_section, section);
            terminal
                .draw(|f| draw_ui(f, &data))
                .unwrap_or_else(|e| panic!("failed to draw section {section:?}: {e}"));
            let rendered = buffer_to_string(&terminal);
            assert!(
                rendered.contains(expected_text),
                "expected '{expected_text}' in Inventory section {section:?}"
            );
            assert!(
                rendered.contains("[v] Section"),
                "inventory footer action hints missing"
            );
            data.cycle_inventory_section();
        }
        assert_eq!(data.inventory_section, InventorySection::Services);
    }

    #[test]
    fn renders_logs_popup_overlay_without_panicking() {
        let mut data = sample_tui_data();
        data.active_tab = Tab::Inventory;
        data.logs_popup = Some(LogsPopup {
            node_id: "node-web-01".into(),
            source_type: "systemd".into(),
            target: "nginx.service".into(),
            working_dir: String::new(),
            lines: vec![
                "2026-12-20T19:00:00Z nginx started".into(),
                "2026-12-20T19:00:01Z listening on :80".into(),
                "2026-12-20T19:00:02Z GET /healthz 200 OK".into(),
            ],
            scroll: 1,
        });

        let backend = TestBackend::new(120, 35);
        let mut terminal = Terminal::new(backend).expect("create test terminal");
        terminal
            .draw(|f| draw_ui(f, &data))
            .expect("draw logs popup");

        let rendered = buffer_to_string(&terminal);
        assert!(rendered.contains("Live Logs: systemd/nginx.service"));
        assert!(rendered.contains("listening on :80"));
        assert!(rendered.contains("GET /healthz 200 OK"));
    }

    #[test]
    fn renders_package_install_popup_without_panicking() {
        let mut data = sample_tui_data();
        data.active_tab = Tab::Inventory;
        data.package_modal = Some(PackageInstallModal {
            node_id: "node-web-01".into(),
            input: "htop".into(),
        });

        let backend = TestBackend::new(120, 35);
        let mut terminal = Terminal::new(backend).expect("create test terminal");
        terminal
            .draw(|f| draw_ui(f, &data))
            .expect("draw package modal");

        let rendered = buffer_to_string(&terminal);
        assert!(rendered.contains("Install Package"));
        assert!(rendered.contains("node-web-01"));
        assert!(rendered.contains("> htop_"));
    }

    #[test]
    fn renders_package_search_popup_without_panicking() {
        let mut data = sample_tui_data();
        data.active_tab = Tab::Inventory;
        let mut modal = PackageSearchModal::new("node-web-01".into(), "apt".into());
        modal.query = "nginx".into();
        modal.searched = true;
        modal.focus_results = true;
        modal.results = vec![
            PackageSearchResult {
                name: "nginx".into(),
                version: "1.24.0-2ubuntu7".into(),
                description: "small, powerful, scalable web/proxy server".into(),
                manager: "apt".into(),
            },
            PackageSearchResult {
                name: "nginx-extras".into(),
                version: "1.24.0-2ubuntu7".into(),
                description: "nginx web/proxy server (extended version)".into(),
                manager: "apt".into(),
            },
        ];
        modal.status = Some("Found 2 packages via apt for 'nginx'".into());
        data.package_search_modal = Some(modal);

        let backend = TestBackend::new(120, 35);
        let mut terminal = Terminal::new(backend).expect("create test terminal");
        terminal
            .draw(|f| draw_ui(f, &data))
            .expect("draw package search modal");

        let rendered = buffer_to_string(&terminal);
        assert!(rendered.contains("Repo Package Search on node-web-01"));
        assert!(rendered.contains("nginx-extras"));
        assert!(rendered.contains("1.24.0-2ubuntu7"));
    }

    #[test]
    fn renders_audit_log_filter_bar_and_filters_entries() {
        let mut data = sample_tui_data();
        data.active_tab = Tab::Audit;
        data.audit_filter = "UPGRADE_ALL".into();
        data.audit_filter_editing = true;
        data.clamp_selections();

        assert_eq!(data.filtered_audit_logs().len(), 1);
        assert_eq!(data.filtered_audit_logs()[0].action, "package_operation");

        let backend = TestBackend::new(130, 35);
        let mut terminal = Terminal::new(backend).expect("create test terminal");
        terminal
            .draw(|f| draw_ui(f, &data))
            .expect("draw audit filter");

        let rendered = buffer_to_string(&terminal);
        assert!(rendered.contains("Audit Filter"));
        assert!(rendered.contains("UPGRADE_ALL_"));
        assert!(rendered.contains("showing 1 / 2"));
        assert!(rendered.contains("package_operation"));
        assert!(!rendered.contains("apply_manifest"));
    }

    #[test]
    fn renders_narrow_80x24_terminal_with_active_progress_bar_without_panicking() {
        let mut data = sample_tui_data();
        data.in_flight = Some(InFlightTask {
            id: 1,
            label: "Upgrading all packages on node-web-01 (apt)...".into(),
            started_at: Instant::now(),
        });
        data.spinner_tick = 3;

        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).expect("create narrow test terminal");

        for tab in Tab::ALL {
            data.active_tab = tab;
            terminal
                .draw(|f| draw_ui(f, &data))
                .unwrap_or_else(|e| panic!("failed narrow 80x24 draw on {tab:?}: {e}"));
            let rendered = buffer_to_string(&terminal);
            assert!(
                rendered.contains("Upgrading all packages on node-web-01"),
                "progress bar label missing on narrow {tab:?}"
            );
            if tab == Tab::Nodes {
                assert!(rendered.contains("10.0.1.10"));
                assert!(rendered.contains("0.2.1"));
                assert!(rendered.contains("23.5%"));
            }
        }
    }

    #[test]
    fn renders_add_policy_and_add_secret_modals_without_panicking() {
        let mut data = sample_tui_data();
        data.active_tab = Tab::Drift;
        let mut policy_modal = AddPolicyModal::new();
        policy_modal.manifest_path = "examples/stack-nginx.yaml".into();
        policy_modal.auto_reconcile = true;
        policy_modal.interval_secs = "120".into();
        data.add_policy_modal = Some(policy_modal);

        let backend = TestBackend::new(120, 35);
        let mut terminal = Terminal::new(backend).expect("create test terminal");
        terminal
            .draw(|f| draw_ui(f, &data))
            .expect("draw add policy modal");
        let rendered = buffer_to_string(&terminal);
        assert!(rendered.contains("Add Policy / Managed Manifest"));
        assert!(rendered.contains("examples/stack-nginx.yaml"));
        assert!(rendered.contains("< auto_reconcile >"));
        assert!(rendered.contains("120"));

        data.add_policy_modal = None;
        data.active_tab = Tab::SecretsVars;
        let mut secret_modal = AddSecretModal::new(Some("node-web-01".into()));
        secret_modal.name = "api_token".into();
        secret_modal.value = "super-secret-value".into();
        secret_modal.scope_to_node = true;
        secret_modal.active_field = 1;
        data.add_secret_modal = Some(secret_modal);

        terminal
            .draw(|f| draw_ui(f, &data))
            .expect("draw add secret modal");
        let rendered_sec = buffer_to_string(&terminal);
        assert!(rendered_sec.contains("Add Encrypted Secret"));
        assert!(rendered_sec.contains("api_token"));
        assert!(rendered_sec.contains("******************"));
        assert!(!rendered_sec.contains("super-secret-value"));
        assert!(rendered_sec.contains("< node-web-01 >"));

        data.add_secret_modal = None;
        let mut var_modal = AddVarModal::new("node-web-01".into());
        var_modal.key = "http_port".into();
        var_modal.value = "8443".into();
        data.add_var_modal = Some(var_modal);

        terminal
            .draw(|f| draw_ui(f, &data))
            .expect("draw add var modal");
        let rendered_var = buffer_to_string(&terminal);
        assert!(rendered_var.contains("Add Node Variable (node-web-01)"));
        assert!(rendered_var.contains("http_port"));
        assert!(rendered_var.contains("8443"));
    }

    #[test]
    fn inline_quick_action_manifests_are_valid_yaml() {
        let svc_yaml = build_service_manifest_yaml("nginx.service", "restarted", Some(true));
        let svc_manifest: cm_core::Manifest =
            cm_core::parse_manifest_yaml(&svc_yaml).expect("valid service manifest");
        assert_eq!(svc_manifest.services.len(), 1);
        assert_eq!(svc_manifest.services[0].name, "nginx.service");
        assert_eq!(svc_manifest.services[0].enabled, Some(true));

        let pkg_yaml = build_package_manifest_yaml("htop", "present");
        let pkg_manifest: cm_core::Manifest =
            cm_core::parse_manifest_yaml(&pkg_yaml).expect("valid package manifest");
        assert_eq!(pkg_manifest.packages.len(), 1);
        assert_eq!(pkg_manifest.packages[0].name, "htop");
    }

    #[test]
    fn renders_config_search_filter_and_preset_picker_without_panicking() {
        let mut data = sample_tui_data();
        data.active_tab = Tab::Drift;
        data.config_filter = "nginx".into();
        data.config_filter_editing = true;
        data.clamp_selections();

        assert_eq!(data.filtered_manifests().len(), 1);
        assert_eq!(filtered_builtin_presets("nginx").len(), 1);
        assert_eq!(filtered_builtin_presets("redis").len(), 1);

        let backend = TestBackend::new(130, 35);
        let mut terminal = Terminal::new(backend).expect("create test terminal");
        terminal
            .draw(|f| draw_ui(f, &data))
            .expect("draw config search filter");
        let rendered = buffer_to_string(&terminal);
        assert!(rendered.contains("Config Catalog Filter"));
        assert!(rendered.contains("nginx_"));
        assert!(rendered.contains("stack-nginx"));
        assert!(rendered.contains("1 built-in presets match"));

        // Open preset picker modal and render on both normal and 80x24
        data.config_filter_editing = false;
        let mut picker = PresetPickerModal::new("ssh".into());
        picker.filter_editing = true;
        picker.clamp();
        assert_eq!(picker.matching_presets().len(), 1);
        assert_eq!(picker.selected_preset().unwrap().name, "ssh-hardening");
        data.preset_picker_modal = Some(picker);

        terminal
            .draw(|f| draw_ui(f, &data))
            .expect("draw preset picker modal");
        let rendered_picker = buffer_to_string(&terminal);
        assert!(rendered_picker.contains("Built-in Config Presets"));
        assert!(rendered_picker.contains("ssh-hardening"));
        assert!(rendered_picker.contains("YAML Preview"));

        let narrow_backend = TestBackend::new(80, 24);
        let mut narrow_term = Terminal::new(narrow_backend).expect("narrow terminal");
        narrow_term
            .draw(|f| draw_ui(f, &data))
            .expect("draw preset picker on 80x24");
    }

    #[test]
    fn renders_firewall_tab_and_add_rule_modal_without_panicking() {
        let mut data = sample_tui_data();
        data.active_tab = Tab::Firewall;

        let backend = TestBackend::new(130, 35);
        let mut terminal = Terminal::new(backend).expect("create test terminal");
        terminal
            .draw(|f| draw_ui(f, &data))
            .expect("draw firewall tab");
        let rendered = buffer_to_string(&terminal);
        assert!(rendered.contains("Firewall: node-web-01"));
        assert!(rendered.contains("ACTIVE"));
        assert!(rendered.contains("ufw"));
        assert!(rendered.contains("22/tcp"));
        assert!(rendered.contains("443/tcp"));
        assert!(rendered.contains("HTTPS"));

        // Open Add Firewall Rule modal
        let mut modal = AddFirewallRuleModal::new("node-web-01".into(), "ufw".into());
        modal.port = "8080".into();
        modal.from_ip = "10.0.0.0/8".into();
        modal.comment = "Internal API".into();
        modal.cycle_protocol(true); // tcp -> udp
        assert_eq!(modal.protocol_str(), "udp");
        data.add_fw_rule_modal = Some(modal);

        terminal
            .draw(|f| draw_ui(f, &data))
            .expect("draw add fw rule modal");
        let rendered_modal = buffer_to_string(&terminal);
        assert!(rendered_modal.contains("Add Firewall Rule on node-web-01 (ufw)"));
        assert!(rendered_modal.contains("< allow >"));
        assert!(rendered_modal.contains("8080"));
        assert!(rendered_modal.contains("< udp >"));
        assert!(rendered_modal.contains("10.0.0.0/8"));
        assert!(rendered_modal.contains("Internal API"));

        // Also verify Add Firewall Rule modal renders cleanly on 80x24
        let narrow_backend = TestBackend::new(80, 24);
        let mut narrow_term = Terminal::new(narrow_backend).expect("narrow terminal");
        narrow_term
            .draw(|f| draw_ui(f, &data))
            .expect("draw add fw rule modal on 80x24");
    }

    #[test]
    fn builtin_presets_and_new_template_are_valid_yaml() {
        assert!(BUILTIN_PRESETS.len() >= 5);
        for preset in BUILTIN_PRESETS {
            let parsed = cm_core::parse_manifest_yaml(preset.yaml)
                .unwrap_or_else(|e| panic!("preset '{}' invalid YAML: {e}", preset.name));
            assert_eq!(parsed.name, preset.name);
        }
        let template = cm_core::parse_manifest_yaml(NEW_CONFIG_TEMPLATE)
            .expect("NEW_CONFIG_TEMPLATE must be valid YAML");
        assert_eq!(template.name, "custom-config");
    }

    #[test]
    fn renders_teardown_modal_without_panicking() {
        let mut data = sample_tui_data();
        data.active_tab = Tab::Drift;

        // First verify Tab 3 footer includes [X] Teardown and [?] Help
        let backend = TestBackend::new(130, 35);
        let mut terminal = Terminal::new(backend).expect("create test terminal");
        terminal
            .draw(|f| draw_ui(f, &data))
            .expect("draw drift tab");
        let base_rendered = buffer_to_string(&terminal);
        assert!(base_rendered.contains("[X] Teardown"));
        assert!(base_rendered.contains("[?] Help"));

        // Open TeardownModal with default options
        let mut modal = TeardownModal::new("stack-nginx".into(), Some("node-web-01".into()));
        assert!(modal.target_selected_node);
        assert!(!modal.remove_packages);
        assert!(modal.delete_after);
        assert_eq!(modal.target_node_ids(), vec!["node-web-01"]);
        data.teardown_modal = Some(modal.clone());

        terminal
            .draw(|f| draw_ui(f, &data))
            .expect("draw teardown modal");
        let rendered = buffer_to_string(&terminal);
        assert!(rendered.contains("Teardown / Destroy Config"));
        assert!(rendered.contains("stack-nginx"));
        assert!(
            rendered.contains("Stops services, brings down Compose stacks, removes managed files")
        );
        assert!(rendered.contains("Selected Node (node-web-01)"));
        assert!(rendered.contains("[ ] Also uninstall packages"));
        assert!(rendered.contains("[x] Delete config from Control Plane after teardown"));

        // Toggle scope, packages, and delete_after and render on 80x24
        modal.toggle_target_scope();
        modal.remove_packages = true;
        modal.delete_after = false;
        assert!(!modal.target_selected_node);
        assert!(modal.target_node_ids().is_empty());
        data.teardown_modal = Some(modal);

        let narrow_backend = TestBackend::new(80, 24);
        let mut narrow_term = Terminal::new(narrow_backend).expect("narrow terminal");
        narrow_term
            .draw(|f| draw_ui(f, &data))
            .expect("draw teardown modal on 80x24");
        let narrow_rendered = buffer_to_string(&narrow_term);
        assert!(narrow_rendered.contains("All Matching Online Nodes"));
        assert!(narrow_rendered.contains("[x] Also uninstall packages"));
        assert!(narrow_rendered.contains("[ ] Delete config from Control Plane after teardown"));
    }

    #[test]
    fn renders_help_popup_without_panicking() {
        let mut data = sample_tui_data();
        data.active_tab = Tab::Nodes;
        let mut help = HelpPopup::new();
        assert!(!help.lines.is_empty());
        data.help_popup = Some(help.clone());

        let backend = TestBackend::new(120, 35);
        let mut terminal = Terminal::new(backend).expect("create test terminal");
        terminal
            .draw(|f| draw_ui(f, &data))
            .expect("draw help popup");
        let rendered = buffer_to_string(&terminal);
        assert!(rendered.contains("Help & Configuration Guide"));
        assert!(rendered.contains("TAB 1: NODES"));
        assert!(rendered.contains("TAB 3: CONFIGS & DRIFT"));

        // Scroll down to YAML reference & render on 80x24
        help.scroll_down(40);
        data.help_popup = Some(help);
        let narrow_backend = TestBackend::new(80, 24);
        let mut narrow_term = Terminal::new(narrow_backend).expect("narrow terminal");
        narrow_term
            .draw(|f| draw_ui(f, &data))
            .expect("draw help popup on 80x24");
        let narrow_rendered = buffer_to_string(&narrow_term);
        assert!(narrow_rendered.contains("YAML MANIFEST"));
    }

    #[test]
    fn renders_audit_detail_popup_without_panicking() {
        let mut data = sample_tui_data();
        data.active_tab = Tab::Audit;

        let entry = data.filtered_audit_logs()[0].clone();
        let popup = format_audit_detail_popup(&entry);
        assert_eq!(popup.source_type, "audit");
        assert!(!popup.is_refreshable_log());
        assert!(popup.target.contains("Audit #"));
        assert!(popup.target.contains(&entry.action));
        assert!(popup.lines.iter().any(|l| l.contains("Actor:")));
        assert!(popup.lines.iter().any(|l| l.contains("Timestamp:")));
        assert!(popup.lines.iter().any(|l| l.contains("--- Details ---")));

        data.logs_popup = Some(popup);

        let backend = TestBackend::new(120, 35);
        let mut terminal = Terminal::new(backend).expect("create test terminal");
        terminal
            .draw(|f| draw_ui(f, &data))
            .expect("draw audit detail popup");
        let rendered = buffer_to_string(&terminal);
        assert!(rendered.contains("Audit #"));
        assert!(rendered.contains("Timestamp:"));
        assert!(rendered.contains("--- Details ---"));

        // Also verify non-JSON fallback renders cleanly on 80x24
        let raw_entry = AuditLogEntry {
            id: "99".into(),
            timestamp_unix: 1_750_000_100,
            actor: "admin".into(),
            action: "raw_event".into(),
            target_node_id: String::new(),
            status: "ok".into(),
            details_json: "plain-text-not-json".into(),
        };
        data.logs_popup = Some(format_audit_detail_popup(&raw_entry));
        let narrow_backend = TestBackend::new(80, 24);
        let mut narrow_term = Terminal::new(narrow_backend).expect("narrow terminal");
        narrow_term
            .draw(|f| draw_ui(f, &data))
            .expect("draw audit detail popup on 80x24");
        let narrow_rendered = buffer_to_string(&narrow_term);
        assert!(narrow_rendered.contains("Audit #99"));
        assert!(narrow_rendered.contains("plain-text-not-json"));
    }

    #[test]
    fn renders_ntp_config_modal_and_builds_manifests_without_panicking() {
        let mut data = sample_tui_data();
        data.active_tab = Tab::Inventory;

        // Verify Inventory OS header renders Time/NTP summary
        let backend = TestBackend::new(130, 35);
        let mut terminal = Terminal::new(backend).expect("create test terminal");
        terminal
            .draw(|f| draw_ui(f, &data))
            .expect("draw inventory with time_sync");
        let inv_rendered = buffer_to_string(&terminal);
        assert!(inv_rendered.contains("TZ: Europe/Warsaw | NTP: synced"));

        // Open NtpConfigModal pre-filled from inventory
        let ts = data.inventory.as_ref().and_then(|i| i.time_sync.as_ref());
        let modal = NtpConfigModal::from_inventory("node-web-01".into(), ts);
        assert_eq!(modal.timezone, "Europe/Warsaw");
        assert_eq!(modal.ntp_servers, "0.pool.ntp.org 1.pool.ntp.org");
        assert!(modal.ntp_enabled);

        // Verify manifest generation & validation
        let ntp_yaml = build_ntp_manifest_yaml(&modal).expect("valid ntp manifest");
        let parsed_ntp = cm_core::parse_manifest_yaml(&ntp_yaml).expect("parse ntp manifest");
        assert_eq!(parsed_ntp.files.len(), 1);
        assert_eq!(parsed_ntp.files[0].path, "/etc/systemd/timesyncd.conf");
        assert_eq!(parsed_ntp.services.len(), 1);
        assert_eq!(parsed_ntp.services[0].name, "systemd-timesyncd");

        let hosts_yaml = build_hosts_manifest_yaml("127.0.0.1 localhost\n".into())
            .expect("valid hosts manifest");
        let parsed_hosts = cm_core::parse_manifest_yaml(&hosts_yaml).expect("parse hosts manifest");
        assert_eq!(parsed_hosts.files.len(), 1);
        assert_eq!(parsed_hosts.files[0].path, "/etc/hosts");

        let mut invalid_modal = modal.clone();
        invalid_modal.timezone = "Europe/Warsaw; rm -rf /".into();
        assert!(build_ntp_manifest_yaml(&invalid_modal).is_err());

        // Render NtpConfigModal on normal 120x35 and narrow 80x24
        data.ntp_modal = Some(modal);
        terminal
            .draw(|f| draw_ui(f, &data))
            .expect("draw ntp modal");
        let rendered = buffer_to_string(&terminal);
        assert!(rendered.contains("Time & NTP Configuration"));
        assert!(rendered.contains("0.pool.ntp.org 1.pool.ntp.org"));
        assert!(rendered.contains("Europe/Warsaw"));
        assert!(rendered.contains("[x] Enabled"));

        let narrow_backend = TestBackend::new(80, 24);
        let mut narrow_term = Terminal::new(narrow_backend).expect("narrow terminal");
        narrow_term
            .draw(|f| draw_ui(f, &data))
            .expect("draw ntp modal on 80x24");
        let narrow_rendered = buffer_to_string(&narrow_term);
        assert!(narrow_rendered.contains("Time & NTP Configuration"));
        assert!(narrow_rendered.contains("Europe/Warsaw"));
    }

    #[test]
    fn expand_tilde_path_expands_home_prefix() {
        let fake_home = Path::new("/home/tester");
        assert_eq!(
            expand_tilde_path_with_home("~/.ssh/id_ed25519", Some(fake_home)),
            fake_home.join(".ssh/id_ed25519")
        );
        assert_eq!(
            expand_tilde_path_with_home("~\\.ssh\\id_rsa", Some(fake_home)),
            fake_home.join(".ssh\\id_rsa")
        );
        assert_eq!(
            expand_tilde_path_with_home("~", Some(fake_home)),
            fake_home.to_path_buf()
        );
        assert_eq!(
            expand_tilde_path_with_home("/etc/ssh/key", Some(fake_home)),
            PathBuf::from("/etc/ssh/key")
        );
        assert_eq!(
            expand_tilde_path_with_home("~/.ssh/id_ed25519", None),
            PathBuf::from("~/.ssh/id_ed25519")
        );

        // Verify env-based expand_tilde_path uses HOME or USERPROFILE when set
        if let Some(env_home) = std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
        {
            assert_eq!(
                expand_tilde_path("~/.ssh/id_ed25519"),
                PathBuf::from(env_home).join(".ssh/id_ed25519")
            );
        }
    }

    #[test]
    fn renders_bootstrap_node_modal_without_panicking() {
        let mut data = sample_tui_data();
        data.active_tab = Tab::Nodes;

        // Verify Tab 1 footer shows [b] Bootstrap Node
        let backend = TestBackend::new(120, 35);
        let mut terminal = Terminal::new(backend).expect("create test terminal");
        terminal
            .draw(|f| draw_ui(f, &data))
            .expect("draw nodes tab");
        let nodes_rendered = buffer_to_string(&terminal);
        assert!(nodes_rendered.contains("[b] Bootstrap Node"));

        // Verify Help popup includes Bootstrap Node under Tab 1
        let help = HelpPopup::new();
        assert!(help.lines.iter().any(|l| l.contains("Bootstrap Node")));

        // Validate modal defaults and error checks
        let mut modal = BootstrapNodeModal::new();
        assert_eq!(modal.port, "22");
        assert_eq!(modal.username, "root");
        assert_eq!(modal.ssh_key_path, "~/.ssh/id_ed25519");
        assert!(validate_bootstrap_modal(&modal).is_err()); // empty host

        modal.host = "10.0.1.25".to_string();
        modal.port = "70000".to_string();
        assert!(validate_bootstrap_modal(&modal).is_err()); // port out of range
        modal.port = "22".to_string();
        modal.tags = "role:web, env:prod".to_string();
        modal.node_id = "node-web-02".to_string();
        modal.server_address = "host.docker.internal".to_string();

        // Render BootstrapNodeModal on 120x35
        data.bootstrap_modal = Some(modal);
        terminal
            .draw(|f| draw_ui(f, &data))
            .expect("draw bootstrap modal on 120x35");
        let rendered = buffer_to_string(&terminal);
        assert!(rendered.contains("Bootstrap / Add Node via SSH"));
        assert!(rendered.contains("10.0.1.25"));
        assert!(rendered.contains("~/.ssh/id_ed25519"));
        assert!(rendered.contains("role:web, env:prod"));
        assert!(rendered.contains("host.docker.internal"));

        // Render BootstrapNodeModal on narrow 80x24
        let narrow_backend = TestBackend::new(80, 24);
        let mut narrow_term = Terminal::new(narrow_backend).expect("narrow terminal");
        narrow_term
            .draw(|f| draw_ui(f, &data))
            .expect("draw bootstrap modal on 80x24");
        let narrow_rendered = buffer_to_string(&narrow_term);
        assert!(narrow_rendered.contains("Bootstrap / Add Node via SSH"));
        assert!(narrow_rendered.contains("10.0.1.25"));
    }
}
