use bollard::container::ListContainersOptions;
use bollard::models::ContainerSummary;
use bollard::Docker;
use chrono::{Local, Utc};
use cm_core::{
    DockerComposeProjectInfo, DockerContainerInfo, InventorySnapshot, ListeningPortInfo, OsInfo,
    PackageInfo, SystemdUnitInfo, TimeSyncInfo,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use tokio::process::Command;

/// Lightweight live resource metrics sent with each periodic `Heartbeat`.
#[derive(Debug, Clone, Default)]
pub struct LiveMetrics {
    pub cpu_usage_percent: f64,
    pub memory_used_bytes: u64,
    pub memory_total_bytes: u64,
    pub disk_used_bytes: u64,
    pub disk_total_bytes: u64,
    pub load_avg_1m: f64,
    pub uptime_secs: u64,
}

static PREV_CPU_STAT: Mutex<Option<(u64, u64)>> = Mutex::new(None);
static AVAILABLE_PKG_MANAGERS: OnceLock<Vec<String>> = OnceLock::new();

/// Collects a full point-in-time inventory snapshot for `node_id`.
pub async fn collect_inventory(node_id: &str) -> InventorySnapshot {
    collect_inventory_with_options(node_id, true, true).await
}

/// Collects an inventory snapshot with optional package and listening-port scans.
pub async fn collect_inventory_with_options(
    node_id: &str,
    include_packages: bool,
    include_ports: bool,
) -> InventorySnapshot {
    let os = collect_os_info().await;
    let systemd_units = collect_systemd_units().await;
    let (docker_containers, docker_compose_projects) = collect_docker_inventory().await;
    let packages = if include_packages {
        collect_packages().await
    } else {
        Vec::new()
    };
    let listening_ports = if include_ports {
        collect_listening_ports().await
    } else {
        Vec::new()
    };
    let hosts_content = collect_hosts_content();
    let time_sync = collect_time_sync().await;

    InventorySnapshot {
        node_id: node_id.to_string(),
        collected_at: Utc::now(),
        os,
        systemd_units,
        docker_containers,
        docker_compose_projects,
        packages,
        listening_ports,
        hosts_content,
        time_sync,
    }
}

/// Detects the system hostname cleanly on both Linux and Windows.
pub fn detect_hostname() -> String {
    if let Ok(raw) = fs::read_to_string("/etc/hostname") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(name) = std::env::var("HOSTNAME") {
        if !name.trim().is_empty() {
            return name.trim().to_string();
        }
    }
    if let Ok(name) = std::env::var("COMPUTERNAME") {
        if !name.trim().is_empty() {
            return name.trim().to_string();
        }
    }
    "unknown".to_string()
}

/// Reads system uptime in seconds from `/proc/uptime` on Linux; returns `0` elsewhere.
pub fn read_uptime_secs() -> u64 {
    fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next().map(str::to_string))
        .and_then(|first| first.parse::<f64>().ok())
        .map(|v| v.max(0.0) as u64)
        .unwrap_or(0)
}

/// Reads 1-minute load average from `/proc/loadavg` on Linux; returns `0.0` elsewhere.
pub fn read_load_avg_1m() -> f64 {
    fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| s.split_whitespace().next().map(str::to_string))
        .and_then(|first| first.parse::<f64>().ok())
        .unwrap_or(0.0)
}

/// Parses the aggregate `cpu` line from `/proc/stat` into `(total_jiffies, idle_jiffies)`.
/// Sums the first 8 columns (`user`, `nice`, `system`, `idle`, `iowait`, `irq`, `softirq`, `steal`)
/// to avoid double-counting `guest`/`guest_nice`, and treats `idle + iowait` as idle time.
pub fn parse_proc_stat_cpu(content: &str) -> Option<(u64, u64)> {
    let cpu_line = content
        .lines()
        .find(|line| line.starts_with("cpu ") || line.starts_with("cpu\t"))?;
    let fields: Vec<u64> = cpu_line
        .split_whitespace()
        .skip(1)
        .take(8)
        .filter_map(|v| v.parse::<u64>().ok())
        .collect();
    if fields.len() < 4 {
        return None;
    }
    let total: u64 = fields.iter().copied().sum();
    let idle = fields[3].saturating_add(fields.get(4).copied().unwrap_or(0));
    Some((total, idle))
}

/// Computes CPU utilization percentage in `[0.0, 100.0]` from two `(total, idle)` `/proc/stat` samples.
pub fn compute_cpu_usage_percent(prev: (u64, u64), curr: (u64, u64)) -> f64 {
    let total_delta = curr.0.saturating_sub(prev.0);
    if total_delta == 0 {
        return 0.0;
    }
    let idle_delta = curr.1.saturating_sub(prev.1).min(total_delta);
    let busy = total_delta - idle_delta;
    ((busy as f64 / total_delta as f64) * 100.0).clamp(0.0, 100.0)
}

fn read_cpu_usage_percent(load_avg_1m: f64) -> f64 {
    let Ok(raw) = fs::read_to_string("/proc/stat") else {
        return 0.0;
    };
    let Some(curr) = parse_proc_stat_cpu(&raw) else {
        return 0.0;
    };

    let mut guard = match PREV_CPU_STAT.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    if let Some(prev) = *guard {
        *guard = Some(curr);
        compute_cpu_usage_percent(prev, curr)
    } else {
        *guard = Some(curr);
        let cpu_count = std::thread::available_parallelism()
            .map(|n| n.get() as f64)
            .unwrap_or(1.0)
            .max(1.0);
        ((load_avg_1m / cpu_count) * 100.0).clamp(0.0, 100.0)
    }
}

/// Collects live CPU, memory, root disk, load average, and uptime metrics.
/// Gracefully returns `0` / `0.0` for unavailable counters on non-Linux hosts.
pub fn collect_live_metrics() -> LiveMetrics {
    let uptime_secs = read_uptime_secs();
    let load_avg_1m = read_load_avg_1m();
    let cpu_usage_percent = read_cpu_usage_percent(load_avg_1m);

    let (memory_total_bytes, memory_available_bytes) = fs::read_to_string("/proc/meminfo")
        .map(|raw| parse_proc_meminfo(&raw))
        .unwrap_or((0, 0));
    let memory_used_bytes = memory_total_bytes.saturating_sub(memory_available_bytes);

    let (disk_total_bytes, disk_available_bytes) = collect_root_disk_usage_sync();
    let disk_used_bytes = disk_total_bytes.saturating_sub(disk_available_bytes);

    LiveMetrics {
        cpu_usage_percent,
        memory_used_bytes,
        memory_total_bytes,
        disk_used_bytes,
        disk_total_bytes,
        load_avg_1m,
        uptime_secs,
    }
}

/// Checks whether a binary exists and is executable on `PATH` (or standard Unix bin dirs).
pub(crate) fn is_executable_available(binary: &str) -> bool {
    let is_exec_file = |path: &Path| -> bool {
        let Ok(meta) = fs::metadata(path) else {
            return false;
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            meta.is_file() && (meta.permissions().mode() & 0o111 != 0)
        }
        #[cfg(not(unix))]
        {
            meta.is_file()
        }
    };

    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if is_exec_file(&dir.join(binary)) {
                return true;
            }
            #[cfg(windows)]
            {
                if is_exec_file(&dir.join(format!("{binary}.exe"))) {
                    return true;
                }
            }
        }
    }

    #[cfg(unix)]
    {
        for dir in ["/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/local/bin"] {
            if is_exec_file(&Path::new(dir).join(binary)) {
                return true;
            }
        }
    }

    false
}

/// Detects available Linux package managers in priority order (`apt`, `dnf`, `pacman`).
/// Result is cached for the lifetime of the agent process.
pub fn detect_available_package_managers() -> Vec<String> {
    AVAILABLE_PKG_MANAGERS
        .get_or_init(|| {
            let mut managers = Vec::new();
            if is_executable_available("apt-get") {
                managers.push("apt".to_string());
            }
            if is_executable_available("dnf") {
                managers.push("dnf".to_string());
            }
            if is_executable_available("pacman") {
                managers.push("pacman".to_string());
            }
            managers
        })
        .clone()
}

async fn collect_os_info() -> OsInfo {
    let hostname = detect_hostname();
    let (distro, distro_version) = fs::read_to_string("/etc/os-release")
        .map(|raw| parse_os_release(&raw))
        .unwrap_or_else(|_| (std::env::consts::OS.to_string(), String::new()));

    let kernel_version = fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| std::env::consts::OS.to_string());

    let arch = std::env::consts::ARCH.to_string();
    let uptime_secs = read_uptime_secs();
    let cpu_count = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1);

    let (memory_total_bytes, memory_available_bytes) = fs::read_to_string("/proc/meminfo")
        .map(|raw| parse_proc_meminfo(&raw))
        .unwrap_or((0, 0));

    let (disk_total_bytes, disk_available_bytes) = collect_root_disk_usage().await;

    OsInfo {
        hostname,
        distro,
        distro_version,
        kernel_version,
        arch,
        uptime_secs,
        cpu_count,
        memory_total_bytes,
        memory_available_bytes,
        disk_total_bytes,
        disk_available_bytes,
    }
}

/// Parses `/etc/os-release` content into `(distro, distro_version)`.
pub fn parse_os_release(content: &str) -> (String, String) {
    let mut name = None;
    let mut id = None;
    let mut version_id = None;

    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
            match k.trim() {
                "NAME" => name = Some(val),
                "ID" => id = Some(val),
                "VERSION_ID" => version_id = Some(val),
                _ => {}
            }
        }
    }

    let distro = name
        .or(id)
        .unwrap_or_else(|| std::env::consts::OS.to_string());
    let version = version_id.unwrap_or_default();
    (distro, version)
}

/// Parses `/proc/meminfo` for `(MemTotal, MemAvailable)` in bytes.
pub fn parse_proc_meminfo(content: &str) -> (u64, u64) {
    let mut total_kb = 0u64;
    let mut avail_kb = 0u64;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kb = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kb = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
        }
    }
    (total_kb.saturating_mul(1024), avail_kb.saturating_mul(1024))
}

/// Parses `df -B1 --output=size,avail /` output into `(total_bytes, avail_bytes)`.
pub fn parse_df_size_avail(text: &str) -> (u64, u64) {
    if let Some(data_line) = text.lines().nth(1) {
        let mut parts = data_line.split_whitespace();
        let total = parts
            .next()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let avail = parts
            .next()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        return (total, avail);
    }
    (0, 0)
}

fn collect_root_disk_usage_sync() -> (u64, u64) {
    #[cfg(target_os = "linux")]
    {
        let out = std::process::Command::new("df")
            .args(["-B1", "--output=size,avail", "/"])
            .output();
        if let Ok(output) = out {
            if output.status.success() {
                return parse_df_size_avail(&String::from_utf8_lossy(&output.stdout));
            }
        }
    }
    (0, 0)
}

async fn collect_root_disk_usage() -> (u64, u64) {
    #[cfg(target_os = "linux")]
    {
        let out = Command::new("df")
            .args(["-B1", "--output=size,avail", "/"])
            .output()
            .await;
        if let Ok(output) = out {
            if output.status.success() {
                return parse_df_size_avail(&String::from_utf8_lossy(&output.stdout));
            }
        }
    }
    (0, 0)
}

async fn collect_systemd_units() -> Vec<SystemdUnitInfo> {
    let out = Command::new("systemctl")
        .args([
            "list-units",
            "--type=service",
            "--all",
            "--no-pager",
            "--no-legend",
            "--plain",
        ])
        .output()
        .await;

    let Ok(output) = out else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }

    let mut units = parse_systemctl_list_units(&String::from_utf8_lossy(&output.stdout));

    // Best-effort check of enabled unit files
    if let Ok(uf_out) = Command::new("systemctl")
        .args([
            "list-unit-files",
            "--type=service",
            "--no-pager",
            "--no-legend",
            "--plain",
        ])
        .output()
        .await
    {
        if uf_out.status.success() {
            let enabled_set = parse_enabled_unit_files(&String::from_utf8_lossy(&uf_out.stdout));
            for unit in &mut units {
                if enabled_set.contains(&unit.name) {
                    unit.enabled = true;
                }
            }
        }
    }

    units
}

/// Parses `systemctl list-units --type=service --all --no-pager --no-legend --plain` output.
pub fn parse_systemctl_list_units(output: &str) -> Vec<SystemdUnitInfo> {
    let mut units = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(name) = parts.next() else { continue };
        let Some(load_state) = parts.next() else {
            continue;
        };
        let Some(active_state) = parts.next() else {
            continue;
        };
        let Some(sub_state) = parts.next() else {
            continue;
        };
        let desc_parts: Vec<&str> = parts.collect();
        let description = if desc_parts.is_empty() {
            None
        } else {
            Some(desc_parts.join(" "))
        };

        units.push(SystemdUnitInfo {
            name: name.to_string(),
            load_state: load_state.to_string(),
            active_state: active_state.to_string(),
            sub_state: sub_state.to_string(),
            enabled: false,
            main_pid: None,
            memory_bytes: None,
            description,
        });
    }
    units
}

fn parse_enabled_unit_files(output: &str) -> BTreeSet<String> {
    let mut enabled = BTreeSet::new();
    for line in output.lines() {
        let mut parts = line.split_whitespace();
        if let (Some(unit), Some(state)) = (parts.next(), parts.next()) {
            if state == "enabled" || state == "enabled-runtime" {
                enabled.insert(unit.to_string());
            }
        }
    }
    enabled
}

async fn collect_docker_inventory() -> (Vec<DockerContainerInfo>, Vec<DockerComposeProjectInfo>) {
    let Ok(docker) = Docker::connect_with_local_defaults() else {
        return (Vec::new(), Vec::new());
    };

    let options = ListContainersOptions::<String> {
        all: true,
        ..Default::default()
    };

    let Ok(containers) = docker.list_containers(Some(options)).await else {
        return (Vec::new(), Vec::new());
    };

    summarize_docker_containers(containers)
}

/// Converts raw Docker `ContainerSummary` entries (including stopped/exited containers)
/// into normalized `DockerContainerInfo` and `DockerComposeProjectInfo` lists.
pub fn summarize_docker_containers(
    containers: Vec<ContainerSummary>,
) -> (Vec<DockerContainerInfo>, Vec<DockerComposeProjectInfo>) {
    #[derive(Default)]
    struct ComposeProjectAcc {
        working_dir: Option<String>,
        config_files: BTreeSet<String>,
        services: BTreeSet<String>,
        running: usize,
        total: usize,
    }

    let mut container_infos = Vec::with_capacity(containers.len());
    let mut compose_map: BTreeMap<String, ComposeProjectAcc> = BTreeMap::new();

    for c in containers {
        let id = c.id.unwrap_or_default();
        let short_id = if id.len() > 12 {
            id[..12].to_string()
        } else {
            id
        };
        let name = c
            .names
            .as_ref()
            .and_then(|v| v.first())
            .map(|n| n.trim_start_matches('/').to_string())
            .unwrap_or_else(|| short_id.clone());
        let image = c.image.unwrap_or_default();
        let state = c.state.unwrap_or_default();
        let status = c.status.unwrap_or_default();

        let labels = c.labels.unwrap_or_default();
        let compose_project = labels.get("com.docker.compose.project").cloned();

        if let Some(ref proj) = compose_project {
            let entry = compose_map.entry(proj.clone()).or_default();
            if entry.working_dir.is_none() {
                entry.working_dir = labels
                    .get("com.docker.compose.project.working_dir")
                    .cloned();
            }
            if let Some(cfgs) = labels.get("com.docker.compose.project.config_files") {
                for f in cfgs.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    entry.config_files.insert(f.to_string());
                }
            }
            if let Some(svc) = labels.get("com.docker.compose.service") {
                entry.services.insert(svc.clone());
            }
            entry.total += 1;
            if state.eq_ignore_ascii_case("running") {
                entry.running += 1;
            }
        }

        let ports = c
            .ports
            .unwrap_or_default()
            .into_iter()
            .map(|p| {
                let proto = p
                    .typ
                    .map(|t| t.to_string().to_lowercase())
                    .unwrap_or_else(|| "tcp".to_string());
                match (p.ip, p.public_port) {
                    (Some(ip), Some(pub_port)) => {
                        format!("{ip}:{pub_port}->{}/{proto}", p.private_port)
                    }
                    (None, Some(pub_port)) => format!("{pub_port}->{}/{proto}", p.private_port),
                    _ => format!("{}/{proto}", p.private_port),
                }
            })
            .collect();

        let networks = c
            .network_settings
            .and_then(|ns| ns.networks)
            .map(|nets| nets.into_keys().collect())
            .unwrap_or_default();

        container_infos.push(DockerContainerInfo {
            id: short_id,
            name,
            image,
            state,
            status,
            compose_project,
            ports,
            networks,
        });
    }

    let compose_projects = compose_map
        .into_iter()
        .map(|(name, acc)| {
            let status = if acc.running == acc.total && acc.total > 0 {
                format!("running({})", acc.running)
            } else if acc.running == 0 {
                format!("exited({})", acc.total)
            } else {
                format!("running({}/{})", acc.running, acc.total)
            };
            DockerComposeProjectInfo {
                name,
                working_dir: acc.working_dir,
                config_files: acc.config_files.into_iter().collect(),
                services: acc.services.into_iter().collect(),
                status,
            }
        })
        .collect();

    (container_infos, compose_projects)
}

async fn collect_packages() -> Vec<PackageInfo> {
    // 1. Debian / Ubuntu: dpkg-query
    if let Ok(out) = Command::new("dpkg-query")
        .args(["-W", "-f=${Package}\t${Version}\t${Architecture}\n"])
        .output()
        .await
    {
        if out.status.success() {
            return parse_dpkg_query(&String::from_utf8_lossy(&out.stdout));
        }
    }

    // 2. RHEL / Fedora / Rocky / Alma: rpm
    if let Ok(out) = Command::new("rpm")
        .args(["-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n"])
        .output()
        .await
    {
        if out.status.success() {
            return parse_rpm_qa(&String::from_utf8_lossy(&out.stdout));
        }
    }

    // 3. Arch Linux: pacman
    if let Ok(out) = Command::new("pacman").args(["-Q"]).output().await {
        if out.status.success() {
            return parse_pacman_q(&String::from_utf8_lossy(&out.stdout));
        }
    }

    Vec::new()
}

/// Parses `dpkg-query -W -f='${Package}\t${Version}\t${Architecture}\n'` output.
pub fn parse_dpkg_query(output: &str) -> Vec<PackageInfo> {
    output
        .lines()
        .filter_map(|line| {
            let mut parts = line.split('\t');
            let name = parts.next()?.trim();
            let version = parts.next()?.trim();
            if name.is_empty() {
                return None;
            }
            let arch = parts
                .next()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            Some(PackageInfo {
                name: name.to_string(),
                version: version.to_string(),
                arch,
                manager: "apt".to_string(),
            })
        })
        .collect()
}

/// Parses `rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n'` output.
pub fn parse_rpm_qa(output: &str) -> Vec<PackageInfo> {
    output
        .lines()
        .filter_map(|line| {
            let mut parts = line.split('\t');
            let name = parts.next()?.trim();
            let version = parts.next()?.trim();
            if name.is_empty() {
                return None;
            }
            let arch = parts
                .next()
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "(none)")
                .map(str::to_string);
            Some(PackageInfo {
                name: name.to_string(),
                version: version.to_string(),
                arch,
                manager: "rpm".to_string(),
            })
        })
        .collect()
}

/// Parses `pacman -Q` output (`<name> <version>`).
pub fn parse_pacman_q(output: &str) -> Vec<PackageInfo> {
    output
        .lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let name = parts.next()?;
            let version = parts.next()?;
            Some(PackageInfo {
                name: name.to_string(),
                version: version.to_string(),
                arch: None,
                manager: "pacman".to_string(),
            })
        })
        .collect()
}

async fn collect_listening_ports() -> Vec<ListeningPortInfo> {
    if let Ok(out) = Command::new("ss").args(["-tulnpH"]).output().await {
        if out.status.success() {
            return parse_ss_output(&String::from_utf8_lossy(&out.stdout));
        }
    }

    // Fallback to /proc/net/tcp & /proc/net/tcp6 on Linux
    let mut ports = Vec::new();
    if let Ok(raw) = fs::read_to_string("/proc/net/tcp") {
        ports.extend(parse_proc_net_tcp(&raw, "tcp", false));
    }
    if let Ok(raw) = fs::read_to_string("/proc/net/tcp6") {
        ports.extend(parse_proc_net_tcp(&raw, "tcp6", true));
    }
    ports
}

/// Parses `ss -tulnp` / `ss -tulnpH` output into `ListeningPortInfo` records.
pub fn parse_ss_output(output: &str) -> Vec<ListeningPortInfo> {
    let mut ports = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("Netid") {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 5 {
            continue;
        }
        let protocol = cols[0].to_lowercase();
        let state = cols[1];
        if protocol.starts_with("tcp") && state != "LISTEN" {
            continue;
        }
        let local_endpoint = cols[4];
        let Some((local_addr, local_port)) = split_host_port(local_endpoint) else {
            continue;
        };

        let proc_col = cols.get(6).copied().unwrap_or("");
        let (process_name, pid) = parse_ss_process(proc_col);

        ports.push(ListeningPortInfo {
            protocol,
            local_addr,
            local_port,
            pid,
            process_name,
        });
    }
    ports
}

fn split_host_port(endpoint: &str) -> Option<(String, u16)> {
    let idx = endpoint.rfind(':')?;
    let host = endpoint[..idx]
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let port = endpoint[idx + 1..].parse::<u16>().ok()?;
    Some((host, port))
}

fn parse_ss_process(field: &str) -> (Option<String>, Option<u32>) {
    // Example: users:(("nginx",pid=1234,fd=6))
    let proc_name = field.split('"').nth(1).map(str::to_string);
    let pid = field.find("pid=").and_then(|start| {
        let rest = &field[start + 4..];
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        digits.parse::<u32>().ok()
    });
    (proc_name, pid)
}

/// Parses `/proc/net/tcp` or `/proc/net/tcp6` lines in `LISTEN` state (`0A`).
pub fn parse_proc_net_tcp(content: &str, protocol: &str, ipv6: bool) -> Vec<ListeningPortInfo> {
    let mut ports = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        // State 0A == TCP_LISTEN
        if cols[3] != "0A" {
            continue;
        }
        let Some((addr_hex, port_hex)) = cols[1].split_once(':') else {
            continue;
        };
        let Ok(local_port) = u16::from_str_radix(port_hex, 16) else {
            continue;
        };
        let local_addr = if ipv6 {
            decode_proc_ipv6(addr_hex).unwrap_or_else(|| "::".to_string())
        } else {
            decode_proc_ipv4(addr_hex).unwrap_or_else(|| "0.0.0.0".to_string())
        };
        ports.push(ListeningPortInfo {
            protocol: protocol.to_string(),
            local_addr,
            local_port,
            pid: None,
            process_name: None,
        });
    }
    ports
}

fn decode_proc_ipv4(hex_str: &str) -> Option<String> {
    let raw = u32::from_str_radix(hex_str, 16).ok()?;
    let bytes = raw.to_ne_bytes();
    Some(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string())
}

fn decode_proc_ipv6(hex_str: &str) -> Option<String> {
    if hex_str.len() != 32 {
        return None;
    }
    let mut octets = [0u8; 16];
    for i in 0..4 {
        let word = u32::from_str_radix(&hex_str[i * 8..(i + 1) * 8], 16).ok()?;
        let bytes = word.to_ne_bytes();
        octets[i * 4..i * 4 + 4].copy_from_slice(&bytes);
    }
    Some(Ipv6Addr::from(octets).to_string())
}

/// Maximum number of bytes read from `/etc/hosts` (128 KiB).
#[cfg(unix)]
const MAX_HOSTS_BYTES: u64 = 128 * 1024;

/// Reads `/etc/hosts` on Unix systems, capped to 128 KiB.
/// Returns `None` if unavailable or on non-Unix platforms.
pub fn collect_hosts_content() -> Option<String> {
    #[cfg(unix)]
    {
        use std::io::Read;
        let file = fs::File::open("/etc/hosts").ok()?;
        let mut buf = Vec::new();
        file.take(MAX_HOSTS_BYTES).read_to_end(&mut buf).ok()?;
        Some(String::from_utf8_lossy(&buf).into_owned())
    }
    #[cfg(not(unix))]
    {
        None
    }
}

/// Parses `timedatectl show` key=value output into `(timezone, ntp_enabled, ntp_synchronized)`.
pub fn parse_timedatectl_show(output: &str) -> (Option<String>, bool, bool) {
    let mut timezone = None;
    let mut ntp_enabled = false;
    let mut ntp_synchronized = false;

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, val)) = trimmed.split_once('=') else {
            continue;
        };
        let val = val.trim();
        match key.trim() {
            "Timezone" if !val.is_empty() => {
                timezone = Some(val.to_string());
            }
            "NTP" => {
                ntp_enabled = val.eq_ignore_ascii_case("yes") || val == "true" || val == "1";
            }
            "NTPSynchronized" => {
                ntp_synchronized = val.eq_ignore_ascii_case("yes") || val == "true" || val == "1";
            }
            _ => {}
        }
    }

    (timezone, ntp_enabled, ntp_synchronized)
}

/// Parses configured NTP servers from `timesyncd.conf`, `chrony.conf`, and `ntp.conf`,
/// deduplicating while preserving order.
pub fn parse_ntp_servers_from_conf(
    timesyncd: Option<&str>,
    chrony: Option<&str>,
    ntp_conf: Option<&str>,
) -> Vec<String> {
    let mut servers = Vec::new();
    let mut seen = BTreeSet::new();

    let mut push_unique = |srv: &str| {
        let s = srv.trim();
        if !s.is_empty() && seen.insert(s.to_string()) {
            servers.push(s.to_string());
        }
    };

    if let Some(content) = timesyncd {
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            let rest = trimmed
                .strip_prefix("NTP=")
                .or_else(|| trimmed.strip_prefix("FallbackNTP="));
            if let Some(values) = rest {
                let without_comment = values.split('#').next().unwrap_or(values);
                for token in without_comment.split_whitespace() {
                    push_unique(token);
                }
            }
        }
    }

    for conf in [chrony, ntp_conf].into_iter().flatten() {
        for line in conf.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let mut parts = trimmed.split_whitespace();
            let Some(directive) = parts.next() else {
                continue;
            };
            if directive == "server" || directive == "pool" {
                if let Some(host) = parts.next() {
                    if !host.starts_with('#') {
                        push_unique(host);
                    }
                }
            }
        }
    }

    servers
}

async fn is_systemd_unit_active(unit: &str) -> bool {
    Command::new("systemctl")
        .args(["is-active", "--quiet", unit])
        .status()
        .await
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Collects timezone and NTP synchronization information from the host.
pub async fn collect_time_sync() -> Option<TimeSyncInfo> {
    let (mut timezone, mut ntp_enabled, mut ntp_synchronized) = (None, false, false);

    if let Ok(out) = Command::new("timedatectl").args(["show"]).output().await {
        if out.status.success() {
            let parsed = parse_timedatectl_show(&String::from_utf8_lossy(&out.stdout));
            timezone = parsed.0;
            ntp_enabled = parsed.1;
            ntp_synchronized = parsed.2;
        }
    }

    let timezone = timezone
        .or_else(|| {
            fs::read_to_string("/etc/timezone")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "UTC".to_string());

    let ntp_service = if Path::new("/etc/systemd/timesyncd.conf").exists()
        || is_systemd_unit_active("systemd-timesyncd.service").await
    {
        "systemd-timesyncd"
    } else if Path::new("/etc/chrony/chrony.conf").exists()
        || Path::new("/etc/chrony.conf").exists()
        || is_systemd_unit_active("chrony.service").await
        || is_systemd_unit_active("chronyd.service").await
    {
        "chrony"
    } else if Path::new("/etc/ntp.conf").exists()
        || is_systemd_unit_active("ntp.service").await
        || is_systemd_unit_active("ntpd.service").await
    {
        "ntpd"
    } else {
        "unknown"
    }
    .to_string();

    let timesyncd_conf = fs::read_to_string("/etc/systemd/timesyncd.conf").ok();
    let chrony_conf = fs::read_to_string("/etc/chrony/chrony.conf")
        .or_else(|_| fs::read_to_string("/etc/chrony.conf"))
        .ok();
    let ntp_conf = fs::read_to_string("/etc/ntp.conf").ok();

    let ntp_servers = parse_ntp_servers_from_conf(
        timesyncd_conf.as_deref(),
        chrony_conf.as_deref(),
        ntp_conf.as_deref(),
    );

    let local_time = Local::now().format("%Y-%m-%d %H:%M:%S %Z").to_string();

    Some(TimeSyncInfo {
        timezone,
        ntp_enabled,
        ntp_synchronized,
        ntp_service,
        ntp_servers,
        local_time,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn collect_inventory_does_not_panic_on_any_platform() {
        let snap = collect_inventory("test-node-01").await;
        assert_eq!(snap.node_id, "test-node-01");
        assert!(!snap.os.arch.is_empty());
        assert!(snap.os.cpu_count >= 1);
    }

    #[test]
    fn parse_os_release_and_meminfo() {
        let os_rel = r#"
NAME="Ubuntu"
VERSION_ID="24.04"
ID=ubuntu
"#;
        let (distro, version) = parse_os_release(os_rel);
        assert_eq!(distro, "Ubuntu");
        assert_eq!(version, "24.04");

        let meminfo = "MemTotal:       16384000 kB\nMemFree:         2000000 kB\nMemAvailable:    8192000 kB\n";
        let (total, avail) = parse_proc_meminfo(meminfo);
        assert_eq!(total, 16_384_000 * 1024);
        assert_eq!(avail, 8_192_000 * 1024);
    }

    #[test]
    fn parse_systemd_packages_and_ss_outputs() {
        let units = parse_systemctl_list_units(
            "nginx.service loaded active running A high performance web server\n\
             ssh.service loaded active running OpenBSD Secure Shell server\n",
        );
        assert_eq!(units.len(), 2);
        assert_eq!(units[0].name, "nginx.service");
        assert_eq!(units[0].active_state, "active");
        assert_eq!(
            units[0].description.as_deref(),
            Some("A high performance web server")
        );

        let dpkg = parse_dpkg_query("nginx\t1.24.0-2ubuntu7\tamd64\ncurl\t8.5.0\tamd64\n");
        assert_eq!(dpkg.len(), 2);
        assert_eq!(dpkg[0].manager, "apt");
        assert_eq!(dpkg[0].name, "nginx");

        let rpm = parse_rpm_qa("httpd\t2.4.57-5.el9\tx86_64\n");
        assert_eq!(rpm.len(), 1);
        assert_eq!(rpm[0].manager, "rpm");

        let pacman = parse_pacman_q("systemd 256.4-1\n");
        assert_eq!(pacman.len(), 1);
        assert_eq!(pacman[0].manager, "pacman");

        let ss_out = r#"Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=1234,fd=6))
tcp LISTEN 0 128 [::]:443 [::]:* users:(("nginx",pid=1234,fd=7))
"#;
        let ports = parse_ss_output(ss_out);
        assert_eq!(ports.len(), 2);
        assert_eq!(ports[0].local_addr, "0.0.0.0");
        assert_eq!(ports[0].local_port, 80);
        assert_eq!(ports[0].pid, Some(1234));
        assert_eq!(ports[0].process_name.as_deref(), Some("nginx"));
        assert_eq!(ports[1].local_addr, "::");
        assert_eq!(ports[1].local_port, 443);
    }

    #[test]
    fn parse_proc_stat_and_compute_cpu_delta() {
        let sample1 = "cpu  1000 100 400 8000 500 0 0 0 10 0\ncpu0 500 50 200 4000 250 0 0 0 5 0\n";
        let sample2 =
            "cpu  1200 100 500 8600 600 0 0 0 20 0\ncpu0 600 50 250 4300 300 0 0 0 10 0\n";

        let s1 = parse_proc_stat_cpu(sample1).expect("parse sample1");
        let s2 = parse_proc_stat_cpu(sample2).expect("parse sample2");
        // total1 = 1000+100+400+8000+500 = 10000, idle1 = 8000+500 = 8500
        assert_eq!(s1, (10000, 8500));
        // total2 = 1200+100+500+8600+600 = 11000, idle2 = 8600+600 = 9200
        assert_eq!(s2, (11000, 9200));

        // delta total = 1000, delta idle = 700, busy = 300 => 30.0%
        let pct = compute_cpu_usage_percent(s1, s2);
        assert!((pct - 30.0).abs() < 1e-6, "expected 30.0%, got {pct}");

        // Zero delta returns 0.0%
        assert_eq!(compute_cpu_usage_percent(s2, s2), 0.0);

        // 100% busy
        assert!((compute_cpu_usage_percent((100, 50), (200, 50)) - 100.0).abs() < 1e-6);

        // 0% busy (all idle)
        assert_eq!(compute_cpu_usage_percent((100, 50), (200, 150)), 0.0);

        let df_out = "     1B-blocks        Avail\n  107374182400  42949672960\n";
        assert_eq!(
            parse_df_size_avail(df_out),
            (107_374_182_400, 42_949_672_960)
        );
    }

    #[test]
    fn collect_live_metrics_is_safe_on_any_platform() {
        let m = collect_live_metrics();
        assert!((0.0..=100.0).contains(&m.cpu_usage_percent));
        assert!(m.memory_used_bytes <= m.memory_total_bytes);
        assert!(m.disk_used_bytes <= m.disk_total_bytes);
        let _managers = detect_available_package_managers();
    }

    #[test]
    fn summarize_docker_containers_retains_stopped_containers_and_exited_compose_projects() {
        use std::collections::HashMap;

        let mut labels_stopped = HashMap::new();
        labels_stopped.insert(
            "com.docker.compose.project".to_string(),
            "webapp".to_string(),
        );
        labels_stopped.insert(
            "com.docker.compose.project.working_dir".to_string(),
            "/srv/webapp".to_string(),
        );
        labels_stopped.insert(
            "com.docker.compose.project.config_files".to_string(),
            "/srv/webapp/docker-compose.yml".to_string(),
        );
        labels_stopped.insert("com.docker.compose.service".to_string(), "web".to_string());

        let mut labels_partial_1 = HashMap::new();
        labels_partial_1.insert(
            "com.docker.compose.project".to_string(),
            "stack".to_string(),
        );
        labels_partial_1.insert(
            "com.docker.compose.project.working_dir".to_string(),
            "/srv/stack".to_string(),
        );
        labels_partial_1.insert("com.docker.compose.service".to_string(), "api".to_string());

        let mut labels_partial_2 = labels_partial_1.clone();
        labels_partial_2.insert("com.docker.compose.service".to_string(), "db".to_string());

        let containers = vec![
            ContainerSummary {
                id: Some("abcdef1234567890".to_string()),
                names: Some(vec!["/webapp-web-1".to_string()]),
                image: Some("nginx:alpine".to_string()),
                state: Some("exited".to_string()),
                status: Some("Exited (0) 2 minutes ago".to_string()),
                labels: Some(labels_stopped),
                ..Default::default()
            },
            ContainerSummary {
                id: Some("1111222233334444".to_string()),
                names: Some(vec!["/stack-api-1".to_string()]),
                image: Some("myapi:latest".to_string()),
                state: Some("running".to_string()),
                status: Some("Up 10 minutes".to_string()),
                labels: Some(labels_partial_1),
                ..Default::default()
            },
            ContainerSummary {
                id: Some("5555666677778888".to_string()),
                names: Some(vec!["/stack-db-1".to_string()]),
                image: Some("postgres:16".to_string()),
                state: Some("exited".to_string()),
                status: Some("Exited (0) 1 minute ago".to_string()),
                labels: Some(labels_partial_2),
                ..Default::default()
            },
        ];

        let (c_infos, projects) = summarize_docker_containers(containers);
        assert_eq!(c_infos.len(), 3);
        assert_eq!(c_infos[0].name, "webapp-web-1");
        assert_eq!(c_infos[0].state, "exited");
        assert_eq!(c_infos[0].compose_project.as_deref(), Some("webapp"));

        assert_eq!(projects.len(), 2);
        // BTreeMap sorts alphabetically: "stack", then "webapp"
        assert_eq!(projects[0].name, "stack");
        assert_eq!(projects[0].status, "running(1/2)");
        assert_eq!(projects[0].working_dir.as_deref(), Some("/srv/stack"));
        assert_eq!(projects[0].services, vec!["api", "db"]);

        assert_eq!(projects[1].name, "webapp");
        assert_eq!(projects[1].status, "exited(1)");
        assert_eq!(projects[1].working_dir.as_deref(), Some("/srv/webapp"));
        assert_eq!(
            projects[1].config_files,
            vec!["/srv/webapp/docker-compose.yml"]
        );
        assert_eq!(projects[1].services, vec!["web"]);
    }

    #[test]
    fn parse_timedatectl_show_parses_fields_and_defaults() {
        let sample = "\
Timezone=Europe/Warsaw
LocalRTC=no
CanNTP=yes
NTP=yes
NTPSynchronized=yes
TimeUSec=Tue 2026-12-22 22:00:00 CET
";
        let (tz, enabled, synced) = parse_timedatectl_show(sample);
        assert_eq!(tz.as_deref(), Some("Europe/Warsaw"));
        assert!(enabled);
        assert!(synced);

        let disabled = "Timezone=UTC\nNTP=no\nNTPSynchronized=no\n";
        let (tz, enabled, synced) = parse_timedatectl_show(disabled);
        assert_eq!(tz.as_deref(), Some("UTC"));
        assert!(!enabled);
        assert!(!synced);

        let empty = "Timezone=\n# comment\ninvalid_line\n";
        let (tz, enabled, synced) = parse_timedatectl_show(empty);
        assert_eq!(tz, None);
        assert!(!enabled);
        assert!(!synced);
    }

    #[test]
    fn parse_ntp_servers_from_conf_parses_and_deduplicates() {
        let timesyncd = r#"
[Time]
#NTP=ignored.example.com
NTP=0.ubuntu.pool.ntp.org 1.ubuntu.pool.ntp.org
FallbackNTP=ntp.ubuntu.com 0.ubuntu.pool.ntp.org # inline comment
"#;
        let chrony = r#"
# Use public servers
pool 2.debian.pool.ntp.org iburst
server time.cloudflare.com iburst
server 0.ubuntu.pool.ntp.org
"#;
        let ntp_conf = r#"
# Commented server
# server commented.example.org
server time.google.com iburst
pool ntp.ubuntu.com
"#;

        let servers = parse_ntp_servers_from_conf(Some(timesyncd), Some(chrony), Some(ntp_conf));
        assert_eq!(
            servers,
            vec![
                "0.ubuntu.pool.ntp.org",
                "1.ubuntu.pool.ntp.org",
                "ntp.ubuntu.com",
                "2.debian.pool.ntp.org",
                "time.cloudflare.com",
                "time.google.com",
            ]
        );

        assert!(parse_ntp_servers_from_conf(None, None, None).is_empty());
    }
}
