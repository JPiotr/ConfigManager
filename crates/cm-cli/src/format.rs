use chrono::{DateTime, Utc};
use cm_core::{ApplyReport, ChangeAction, DiffReport, InventorySnapshot};
use cm_proto::{
    AuditLogEntry, BootstrapNodeResponse, DeleteManagedManifestResponse, DriftEventEntry,
    FetchLogsResponse, FirewallOperationResponse, GetInventoryResponse, ManagedManifestSummary,
    NodeApplyResult, NodeDiffResult, NodeInfo, NodeUpgradeResult, NodeVariableEntry,
    PackageOperationResponse, PutManagedManifestResponse, RevokeNodeResponse, SecretMetadata,
    TeardownManagedManifestResponse, UpgradeNodeResponse,
};
use serde_json::{json, Value};

/// Simple color-free ASCII table renderer with automatic column sizing.
pub struct Table {
    headers: Vec<String>,
    rows: Vec<Vec<String>>,
}

impl Table {
    pub fn new(headers: &[&str]) -> Self {
        Self {
            headers: headers.iter().map(|s| (*s).to_string()).collect(),
            rows: Vec::new(),
        }
    }

    pub fn add_row(&mut self, row: Vec<String>) {
        self.rows.push(row);
    }

    pub fn render(&self) -> String {
        let mut widths: Vec<usize> = self.headers.iter().map(|h| h.len()).collect();
        for row in &self.rows {
            for (idx, cell) in row.iter().enumerate() {
                if idx < widths.len() {
                    widths[idx] = widths[idx].max(cell.len());
                }
            }
        }

        let mut out = String::new();
        // Header row
        for (i, h) in self.headers.iter().enumerate() {
            if i > 0 {
                out.push_str("  ");
            }
            out.push_str(&format!("{:<width$}", h, width = widths[i]));
        }
        out.push('\n');

        // Separator
        for (i, w) in widths.iter().enumerate() {
            if i > 0 {
                out.push_str("  ");
            }
            out.push_str(&"-".repeat(*w));
        }
        out.push('\n');

        // Data rows
        for row in &self.rows {
            for (i, w) in widths.iter().enumerate() {
                if i > 0 {
                    out.push_str("  ");
                }
                let cell = row.get(i).map(String::as_str).unwrap_or("");
                out.push_str(&format!("{:<width$}", cell, width = *w));
            }
            out.push('\n');
        }
        out
    }
}

pub fn format_unix_ts(ts: i64) -> String {
    if ts <= 0 {
        return "-".to_string();
    }
    DateTime::<Utc>::from_timestamp(ts, 0)
        .map(|dt| dt.format("%Y-%m-%d %H:%M:%SZ").to_string())
        .unwrap_or_else(|| ts.to_string())
}

pub(crate) fn format_bytes(bytes: u64) -> String {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    if bytes as f64 >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB)
    } else if bytes as f64 >= MIB {
        format!("{:.1} MiB", bytes as f64 / MIB)
    } else {
        format!("{} B", bytes)
    }
}

pub(crate) fn format_uptime(secs: u64) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    let mins = (secs % 3_600) / 60;
    if days > 0 {
        format!("{days}d {hours}h {mins}m")
    } else if hours > 0 {
        format!("{hours}h {mins}m")
    } else {
        format!("{mins}m")
    }
}

fn format_action(action: ChangeAction) -> &'static str {
    match action {
        ChangeAction::Create => "CREATE",
        ChangeAction::Update => "UPDATE",
        ChangeAction::Delete => "DELETE",
        ChangeAction::Start => "START",
        ChangeAction::Stop => "STOP",
        ChangeAction::Restart => "RESTART",
        ChangeAction::Reload => "RELOAD",
        ChangeAction::NoOp => "NOOP",
    }
}

pub(crate) fn percent_of(used: u64, total: u64) -> Option<f64> {
    if total == 0 {
        None
    } else {
        Some(((used as f64 / total as f64) * 100.0).clamp(0.0, 100.0))
    }
}

pub(crate) fn node_cpu_percent(n: &NodeInfo) -> Option<f64> {
    if n.cpu_usage_percent > 0.0 || n.memory_total_bytes > 0 || n.load_avg_1m > 0.0 {
        Some(n.cpu_usage_percent.clamp(0.0, 100.0))
    } else {
        None
    }
}

fn format_node_resources_summary(n: &NodeInfo) -> String {
    let cpu = node_cpu_percent(n)
        .map(|v| format!("{v:.1}%"))
        .unwrap_or_else(|| "-".to_string());
    let ram = percent_of(n.memory_used_bytes, n.memory_total_bytes)
        .map(|v| format!("{v:.0}%"))
        .unwrap_or_else(|| "-".to_string());
    let disk = percent_of(n.disk_used_bytes, n.disk_total_bytes)
        .map(|v| format!("{v:.0}%"))
        .unwrap_or_else(|| "-".to_string());

    if cpu == "-" && ram == "-" && disk == "-" {
        "-".to_string()
    } else {
        format!("{cpu} / {ram} / {disk}")
    }
}

fn node_to_json(n: &NodeInfo) -> Value {
    json!({
        "node_id": n.node_id,
        "hostname": n.hostname,
        "arch": n.arch,
        "tags": n.tags,
        "status": n.status,
        "cert_serial": n.cert_serial,
        "cert_expires_at_unix": n.cert_expires_at_unix,
        "last_seen_unix": n.last_seen_unix,
        "created_at_unix": n.created_at_unix,
        "agent_version": n.agent_version,
        "address": n.address,
        "load_avg_1m": n.load_avg_1m,
        "cpu_usage_percent": n.cpu_usage_percent,
        "memory_used_bytes": n.memory_used_bytes,
        "memory_total_bytes": n.memory_total_bytes,
        "disk_used_bytes": n.disk_used_bytes,
        "disk_total_bytes": n.disk_total_bytes,
        "available_package_managers": n.available_package_managers,
    })
}

pub fn format_nodes_list(nodes: &[NodeInfo], as_json: bool) -> String {
    if as_json {
        let items: Vec<Value> = nodes.iter().map(node_to_json).collect();
        return format!(
            "{}\n",
            serde_json::to_string_pretty(&items).unwrap_or_else(|_| "[]".into())
        );
    }

    if nodes.is_empty() {
        return "No nodes registered.\n".to_string();
    }

    let mut table = Table::new(&[
        "NODE ID",
        "HOSTNAME",
        "IP",
        "AGENT VER",
        "STATUS",
        "CPU / RAM / DISK",
        "ARCH",
        "TAGS",
        "LAST SEEN",
    ]);
    for n in nodes {
        table.add_row(vec![
            n.node_id.clone(),
            fallback_dash(&n.hostname),
            fallback_dash(&n.address),
            fallback_dash(&n.agent_version),
            n.status.clone(),
            format_node_resources_summary(n),
            fallback_dash(&n.arch),
            if n.tags.is_empty() {
                "-".to_string()
            } else {
                n.tags.join(",")
            },
            format_unix_ts(n.last_seen_unix),
        ]);
    }
    table.render()
}

pub fn print_nodes_list(nodes: &[NodeInfo], as_json: bool) {
    print!("{}", format_nodes_list(nodes, as_json));
}

pub fn format_node_status(node: &NodeInfo, as_json: bool) -> String {
    if as_json {
        return format!(
            "{}\n",
            serde_json::to_string_pretty(&node_to_json(node)).unwrap_or_else(|_| "{}".into())
        );
    }

    let cpu_str = node_cpu_percent(node)
        .map(|v| format!("{v:.1}% (load 1m: {:.2})", node.load_avg_1m))
        .unwrap_or_else(|| "-".to_string());
    let ram_str = percent_of(node.memory_used_bytes, node.memory_total_bytes)
        .map(|v| {
            format!(
                "{} / {} ({v:.0}%)",
                format_bytes(node.memory_used_bytes),
                format_bytes(node.memory_total_bytes)
            )
        })
        .unwrap_or_else(|| "-".to_string());
    let disk_str = percent_of(node.disk_used_bytes, node.disk_total_bytes)
        .map(|v| {
            format!(
                "{} / {} ({v:.0}%)",
                format_bytes(node.disk_used_bytes),
                format_bytes(node.disk_total_bytes)
            )
        })
        .unwrap_or_else(|| "-".to_string());
    let pkg_mgrs = if node.available_package_managers.is_empty() {
        "-".to_string()
    } else {
        node.available_package_managers.join(", ")
    };

    let mut out = String::new();
    out.push_str(&format!("Node ID:      {}\n", node.node_id));
    out.push_str(&format!(
        "Hostname:     {}\n",
        fallback_dash(&node.hostname)
    ));
    out.push_str(&format!("IP:           {}\n", fallback_dash(&node.address)));
    out.push_str(&format!(
        "Agent Ver:    {}\n",
        fallback_dash(&node.agent_version)
    ));
    out.push_str(&format!("Status:       {}\n", node.status));
    out.push_str(&format!("Architecture: {}\n", fallback_dash(&node.arch)));
    out.push_str(&format!("CPU:          {cpu_str}\n"));
    out.push_str(&format!("RAM:          {ram_str}\n"));
    out.push_str(&format!("Disk:         {disk_str}\n"));
    out.push_str(&format!("Pkg Managers: {pkg_mgrs}\n"));
    out.push_str(&format!(
        "Tags:         {}\n",
        if node.tags.is_empty() {
            "-".to_string()
        } else {
            node.tags.join(", ")
        }
    ));
    out.push_str(&format!(
        "Cert Serial:  {}\n",
        fallback_dash(&node.cert_serial)
    ));
    out.push_str(&format!(
        "Cert Expires: {}\n",
        format_unix_ts(node.cert_expires_at_unix)
    ));
    out.push_str(&format!(
        "Last Seen:    {}\n",
        format_unix_ts(node.last_seen_unix)
    ));
    out.push_str(&format!(
        "Created At:   {}\n",
        format_unix_ts(node.created_at_unix)
    ));
    out
}

pub fn print_node_status(node: &NodeInfo, as_json: bool) {
    print!("{}", format_node_status(node, as_json));
}

pub fn print_bootstrap_result(resp: &BootstrapNodeResponse, as_json: bool) {
    if as_json {
        let val = json!({
            "node_id": resp.node_id,
            "detected_arch": resp.detected_arch,
            "success": resp.success,
            "message": resp.message,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&val).unwrap_or_else(|_| "{}".into())
        );
        return;
    }

    println!(
        "Bootstrap {}: node_id={} arch={}",
        if resp.success { "SUCCEEDED" } else { "FAILED" },
        fallback_dash(&resp.node_id),
        fallback_dash(&resp.detected_arch)
    );
    if !resp.message.is_empty() {
        println!("Message: {}", resp.message);
    }
}

pub fn print_revoke_result(node_id: &str, resp: &RevokeNodeResponse, as_json: bool) {
    if as_json {
        let val = json!({
            "node_id": node_id,
            "success": resp.success,
            "revoked_serial": resp.revoked_serial,
            "message": resp.message,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&val).unwrap_or_else(|_| "{}".into())
        );
        return;
    }

    println!(
        "Revoke {}: node_id={} serial={}",
        if resp.success { "SUCCEEDED" } else { "FAILED" },
        node_id,
        fallback_dash(&resp.revoked_serial)
    );
    if !resp.message.is_empty() {
        println!("Message: {}", resp.message);
    }
}

fn upgrade_status(r: &NodeUpgradeResult) -> &'static str {
    if r.upgraded {
        "UPGRADED"
    } else if r.up_to_date {
        "UP-TO-DATE"
    } else {
        "FAILED"
    }
}

pub fn format_upgrade_results(resp: &UpgradeNodeResponse, as_json: bool) -> String {
    if as_json {
        let items: Vec<Value> = resp
            .results
            .iter()
            .map(|r| {
                json!({
                    "node_id": r.node_id,
                    "status": upgrade_status(r),
                    "upgraded": r.upgraded,
                    "up_to_date": r.up_to_date,
                    "target_sha256": r.target_sha256,
                    "message": r.message,
                })
            })
            .collect();
        return format!(
            "{}\n",
            serde_json::to_string_pretty(&items).unwrap_or_else(|_| "[]".into())
        );
    }

    if resp.results.is_empty() {
        return "No eligible online nodes found.\n".to_string();
    }

    let mut table = Table::new(&["NODE ID", "STATUS", "TARGET SHA256", "MESSAGE"]);
    for r in &resp.results {
        table.add_row(vec![
            fallback_dash(&r.node_id),
            upgrade_status(r).to_string(),
            fallback_dash(&r.target_sha256),
            fallback_dash(&r.message),
        ]);
    }
    table.render()
}

pub fn print_upgrade_results(resp: &UpgradeNodeResponse, as_json: bool) {
    print!("{}", format_upgrade_results(resp, as_json));
}

pub fn print_inventory(resp: &GetInventoryResponse, show_all_packages: bool, as_json: bool) {
    if as_json {
        let snapshot_val: Value = serde_json::from_str(&resp.snapshot_json)
            .unwrap_or_else(|_| Value::String(resp.snapshot_json.clone()));
        let val = json!({
            "node_id": resp.node_id,
            "collected_at_unix": resp.collected_at_unix,
            "snapshot": snapshot_val,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&val).unwrap_or_else(|_| "{}".into())
        );
        return;
    }

    let snap: InventorySnapshot = match serde_json::from_str(&resp.snapshot_json) {
        Ok(s) => s,
        Err(_) => {
            println!("Node: {}", resp.node_id);
            println!("Collected At: {}", format_unix_ts(resp.collected_at_unix));
            println!("Raw Snapshot:\n{}", resp.snapshot_json);
            return;
        }
    };

    println!("=== Inventory: {} ===", snap.node_id);
    println!(
        "Collected At: {}",
        snap.collected_at.format("%Y-%m-%d %H:%M:%SZ")
    );
    println!();

    // OS section
    let os = &snap.os;
    let mem_used = os
        .memory_total_bytes
        .saturating_sub(os.memory_available_bytes);
    let disk_used = os.disk_total_bytes.saturating_sub(os.disk_available_bytes);
    println!("[OS & Hardware]");
    println!("  Hostname: {}", os.hostname);
    println!("  Distro:   {} {}", os.distro, os.distro_version);
    println!("  Kernel:   {} ({})", os.kernel_version, os.arch);
    println!("  Uptime:   {}", format_uptime(os.uptime_secs));
    println!("  CPUs:     {}", os.cpu_count);
    println!(
        "  Memory:   {} used / {} total",
        format_bytes(mem_used),
        format_bytes(os.memory_total_bytes)
    );
    println!(
        "  Disk (/): {} used / {} total",
        format_bytes(disk_used),
        format_bytes(os.disk_total_bytes)
    );
    println!();

    // Systemd Services
    println!("[Systemd Services] ({})", snap.systemd_units.len());
    if snap.systemd_units.is_empty() {
        println!("  (none)");
    } else {
        let mut table = Table::new(&["UNIT", "LOAD", "ACTIVE", "SUB", "ENABLED", "PID"]);
        for u in &snap.systemd_units {
            table.add_row(vec![
                u.name.clone(),
                u.load_state.clone(),
                u.active_state.clone(),
                u.sub_state.clone(),
                if u.enabled { "yes" } else { "no" }.to_string(),
                u.main_pid
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "-".into()),
            ]);
        }
        print!("{}", table.render());
    }
    println!();

    // Docker Containers
    println!("[Docker Containers] ({})", snap.docker_containers.len());
    if snap.docker_containers.is_empty() {
        println!("  (none)");
    } else {
        let mut table = Table::new(&["NAME", "IMAGE", "STATE", "STATUS", "PROJECT", "PORTS"]);
        for c in &snap.docker_containers {
            table.add_row(vec![
                c.name.clone(),
                c.image.clone(),
                c.state.clone(),
                c.status.clone(),
                c.compose_project.clone().unwrap_or_else(|| "-".into()),
                if c.ports.is_empty() {
                    "-".to_string()
                } else {
                    c.ports.join(", ")
                },
            ]);
        }
        print!("{}", table.render());
    }
    println!();

    // Docker Compose Projects
    println!(
        "[Docker Compose Projects] ({})",
        snap.docker_compose_projects.len()
    );
    if snap.docker_compose_projects.is_empty() {
        println!("  (none)");
    } else {
        let mut table = Table::new(&["PROJECT", "STATUS", "SERVICES", "WORKING DIR"]);
        for p in &snap.docker_compose_projects {
            table.add_row(vec![
                p.name.clone(),
                p.status.clone(),
                if p.services.is_empty() {
                    "-".to_string()
                } else {
                    p.services.join(", ")
                },
                p.working_dir.clone().unwrap_or_else(|| "-".into()),
            ]);
        }
        print!("{}", table.render());
    }
    println!();

    // Listening Ports
    println!("[Listening Ports] ({})", snap.listening_ports.len());
    if snap.listening_ports.is_empty() {
        println!("  (none)");
    } else {
        let mut table = Table::new(&["PROTO", "ADDRESS", "PORT", "PID", "PROCESS"]);
        for p in &snap.listening_ports {
            table.add_row(vec![
                p.protocol.clone(),
                p.local_addr.clone(),
                p.local_port.to_string(),
                p.pid.map(|v| v.to_string()).unwrap_or_else(|| "-".into()),
                p.process_name.clone().unwrap_or_else(|| "-".into()),
            ]);
        }
        print!("{}", table.render());
    }
    println!();

    // Packages
    println!("[Packages] ({} installed)", snap.packages.len());
    if snap.packages.is_empty() {
        println!("  (none)");
    } else {
        const DEFAULT_LIMIT: usize = 20;
        let limit = if show_all_packages {
            snap.packages.len()
        } else {
            snap.packages.len().min(DEFAULT_LIMIT)
        };
        let mut table = Table::new(&["NAME", "VERSION", "ARCH", "MANAGER"]);
        for pkg in snap.packages.iter().take(limit) {
            table.add_row(vec![
                pkg.name.clone(),
                pkg.version.clone(),
                pkg.arch.clone().unwrap_or_else(|| "-".into()),
                pkg.manager.clone(),
            ]);
        }
        print!("{}", table.render());
        if !show_all_packages && snap.packages.len() > DEFAULT_LIMIT {
            println!(
                "... and {} more packages (pass --packages to display full list)",
                snap.packages.len() - DEFAULT_LIMIT
            );
        }
    }
}

pub fn print_diff_results(results: &[NodeDiffResult], as_json: bool) {
    if as_json {
        let items: Vec<Value> = results
            .iter()
            .map(|r| {
                let report_val: Value = serde_json::from_str(&r.diff_report_json)
                    .unwrap_or_else(|_| Value::String(r.diff_report_json.clone()));
                json!({
                    "node_id": r.node_id,
                    "success": r.success,
                    "error_message": r.error_message,
                    "report": report_val,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&items).unwrap_or_else(|_| "[]".into())
        );
        return;
    }

    if results.is_empty() {
        println!("No target nodes matched.");
        return;
    }

    for r in results {
        println!("=== Diff: {} ===", r.node_id);
        if !r.success {
            println!("Status: ERROR - {}", r.error_message);
            println!();
            continue;
        }

        match serde_json::from_str::<DiffReport>(&r.diff_report_json) {
            Ok(report) => {
                println!(
                    "Manifest: {} | Has Changes: {}",
                    report.manifest_name,
                    if report.has_changes { "yes" } else { "no" }
                );
                if report.changes.is_empty() {
                    println!("No changes required.");
                } else {
                    let mut table = Table::new(&["ACTION", "TYPE", "RESOURCE", "CHANGE"]);
                    for c in &report.changes {
                        let summary = match (&c.before, &c.after) {
                            (Some(b), Some(a)) => format!("{b} -> {a}"),
                            (None, Some(a)) => format!("-> {a}"),
                            (Some(b), None) => format!("{b} -> (removed)"),
                            (None, None) => "-".to_string(),
                        };
                        table.add_row(vec![
                            format_action(c.action).to_string(),
                            c.resource_type.clone(),
                            c.resource_id.clone(),
                            summary,
                        ]);
                    }
                    print!("{}", table.render());

                    for c in &report.changes {
                        if let Some(diff_text) = &c.diff {
                            if !diff_text.trim().is_empty() {
                                println!("--- diff {} ({}) ---", c.resource_id, c.resource_type);
                                for line in diff_text.lines() {
                                    println!("  {line}");
                                }
                            }
                        }
                    }
                }
            }
            Err(_) => {
                println!("{}", r.diff_report_json);
            }
        }
        println!();
    }
}

pub fn print_apply_results(results: &[NodeApplyResult], as_json: bool) {
    if as_json {
        let items: Vec<Value> = results
            .iter()
            .map(|r| {
                let report_val: Value = serde_json::from_str(&r.apply_report_json)
                    .unwrap_or_else(|_| Value::String(r.apply_report_json.clone()));
                json!({
                    "node_id": r.node_id,
                    "success": r.success,
                    "error_message": r.error_message,
                    "report": report_val,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&items).unwrap_or_else(|_| "[]".into())
        );
        return;
    }

    if results.is_empty() {
        println!("No target nodes matched.");
        return;
    }

    for r in results {
        println!("=== Apply: {} ===", r.node_id);
        match serde_json::from_str::<ApplyReport>(&r.apply_report_json) {
            Ok(report) => {
                println!(
                    "Manifest: {} | Tx: {} | Status: {}",
                    report.manifest_name, report.transaction_id, report.status
                );
                if !report.changes.is_empty() {
                    let mut table = Table::new(&["ACTION", "TYPE", "RESOURCE"]);
                    for c in &report.changes {
                        table.add_row(vec![
                            format_action(c.action).to_string(),
                            c.resource_type.clone(),
                            c.resource_id.clone(),
                        ]);
                    }
                    print!("{}", table.render());
                }
                if let Some(err) = &report.error {
                    println!("Error: {err}");
                }
                if report.rollback_performed {
                    println!("Rollback: PERFORMED");
                    if let Some(rb_err) = &report.rollback_error {
                        println!("Rollback Error: {rb_err}");
                    }
                }
            }
            Err(_) => {
                println!("Status: {}", if r.success { "SUCCESS" } else { "FAILED" });
                if !r.error_message.is_empty() {
                    println!("Error: {}", r.error_message);
                }
                if !r.apply_report_json.is_empty() {
                    println!("Details: {}", r.apply_report_json);
                }
            }
        }
        println!();
    }
}

pub fn print_audit_logs(entries: &[AuditLogEntry], as_json: bool) {
    if as_json {
        let items: Vec<Value> = entries
            .iter()
            .map(|e| {
                let details_val: Value = serde_json::from_str(&e.details_json)
                    .unwrap_or_else(|_| Value::String(e.details_json.clone()));
                json!({
                    "id": e.id,
                    "timestamp_unix": e.timestamp_unix,
                    "actor": e.actor,
                    "action": e.action,
                    "target_node_id": e.target_node_id,
                    "status": e.status,
                    "details": details_val,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&items).unwrap_or_else(|_| "[]".into())
        );
        return;
    }

    if entries.is_empty() {
        println!("No audit log entries found.");
        return;
    }

    let mut table = Table::new(&["TIMESTAMP", "ACTOR", "ACTION", "NODE", "STATUS", "DETAILS"]);
    for e in entries {
        let details = truncate(&e.details_json, 60);
        table.add_row(vec![
            format_unix_ts(e.timestamp_unix),
            fallback_dash(&e.actor),
            e.action.clone(),
            fallback_dash(&e.target_node_id),
            e.status.clone(),
            fallback_dash(&details),
        ]);
    }
    print!("{}", table.render());
}

pub fn print_secret_mutation(
    action: &str,
    name: &str,
    node_id: &str,
    success: bool,
    message: &str,
    as_json: bool,
) {
    let scope = if node_id.is_empty() {
        "global"
    } else {
        node_id
    };
    if as_json {
        let val = json!({
            "action": action,
            "name": name,
            "scope": scope,
            "node_id": node_id,
            "success": success,
            "message": message,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&val).unwrap_or_else(|_| "{}".into())
        );
        return;
    }

    println!(
        "Secret {} {}: name={} scope={}",
        action,
        if success { "SUCCEEDED" } else { "FAILED" },
        name,
        scope
    );
    if !message.is_empty() {
        println!("Message: {message}");
    }
}

pub fn print_secrets_list(secrets: &[SecretMetadata], as_json: bool) {
    if as_json {
        let items: Vec<Value> = secrets
            .iter()
            .map(|s| {
                json!({
                    "name": s.name,
                    "scope": if s.node_id.is_empty() { "global" } else { s.node_id.as_str() },
                    "node_id": s.node_id,
                    "updated_at_unix": s.updated_at_unix,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&items).unwrap_or_else(|_| "[]".into())
        );
        return;
    }

    if secrets.is_empty() {
        println!("No secrets stored.");
        return;
    }

    let mut table = Table::new(&["NAME", "SCOPE", "UPDATED AT"]);
    for s in secrets {
        let scope = if s.node_id.is_empty() {
            "global".to_string()
        } else {
            s.node_id.clone()
        };
        table.add_row(vec![
            s.name.clone(),
            scope,
            format_unix_ts(s.updated_at_unix),
        ]);
    }
    print!("{}", table.render());
}

pub fn print_var_mutation(
    action: &str,
    node_id: &str,
    key: &str,
    success: bool,
    message: &str,
    as_json: bool,
) {
    if as_json {
        let val = json!({
            "action": action,
            "node_id": node_id,
            "key": key,
            "success": success,
            "message": message,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&val).unwrap_or_else(|_| "{}".into())
        );
        return;
    }

    println!(
        "Variable {} {}: node_id={} key={}",
        action,
        if success { "SUCCEEDED" } else { "FAILED" },
        node_id,
        key
    );
    if !message.is_empty() {
        println!("Message: {message}");
    }
}

pub fn print_node_vars_list(vars: &[NodeVariableEntry], as_json: bool) {
    if as_json {
        let items: Vec<Value> = vars
            .iter()
            .map(|v| {
                json!({
                    "node_id": v.node_id,
                    "key": v.key,
                    "value": v.value,
                    "updated_at_unix": v.updated_at_unix,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&items).unwrap_or_else(|_| "[]".into())
        );
        return;
    }

    if vars.is_empty() {
        println!("No variables set.");
        return;
    }

    let mut table = Table::new(&["NODE ID", "KEY", "VALUE", "UPDATED AT"]);
    for v in vars {
        table.add_row(vec![
            v.node_id.clone(),
            v.key.clone(),
            v.value.clone(),
            format_unix_ts(v.updated_at_unix),
        ]);
    }
    print!("{}", table.render());
}

pub fn print_manifest_register_result(resp: &PutManagedManifestResponse, as_json: bool) {
    if as_json {
        let val = json!({
            "name": resp.name,
            "success": resp.success,
            "message": resp.message,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&val).unwrap_or_else(|_| "{}".into())
        );
        return;
    }

    println!(
        "Manifest register {}: name={}",
        if resp.success { "SUCCEEDED" } else { "FAILED" },
        fallback_dash(&resp.name)
    );
    if !resp.message.is_empty() {
        println!("Message: {}", resp.message);
    }
}

pub fn print_managed_manifests_list(manifests: &[ManagedManifestSummary], as_json: bool) {
    if as_json {
        let items: Vec<Value> = manifests
            .iter()
            .map(|m| {
                json!({
                    "name": m.name,
                    "drift_policy": m.drift_policy,
                    "check_interval_secs": m.check_interval_secs,
                    "enabled": m.enabled,
                    "updated_at_unix": m.updated_at_unix,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&items).unwrap_or_else(|_| "[]".into())
        );
        return;
    }

    if manifests.is_empty() {
        println!("No managed manifests registered.");
        return;
    }

    let mut table = Table::new(&["NAME", "POLICY", "INTERVAL", "ENABLED", "UPDATED AT"]);
    for m in manifests {
        table.add_row(vec![
            m.name.clone(),
            m.drift_policy.clone(),
            format!("{}s", m.check_interval_secs),
            if m.enabled { "yes" } else { "no" }.to_string(),
            format_unix_ts(m.updated_at_unix),
        ]);
    }
    print!("{}", table.render());
}

pub fn print_manifest_delete_result(
    name: &str,
    resp: &DeleteManagedManifestResponse,
    as_json: bool,
) {
    if as_json {
        let val = json!({
            "name": name,
            "success": resp.success,
            "message": resp.message,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&val).unwrap_or_else(|_| "{}".into())
        );
        return;
    }

    println!(
        "Manifest delete {}: name={}",
        if resp.success { "SUCCEEDED" } else { "FAILED" },
        name
    );
    if !resp.message.is_empty() {
        println!("Message: {}", resp.message);
    }
}

pub fn format_manifest_teardown_result(
    resp: &TeardownManagedManifestResponse,
    as_json: bool,
) -> String {
    if as_json {
        let items: Vec<Value> = resp
            .results
            .iter()
            .map(|r| {
                let report_val: Value = serde_json::from_str(&r.apply_report_json)
                    .unwrap_or_else(|_| Value::String(r.apply_report_json.clone()));
                json!({
                    "node_id": r.node_id,
                    "success": r.success,
                    "error_message": r.error_message,
                    "report": report_val,
                })
            })
            .collect();
        let val = json!({
            "name": resp.name,
            "manifest_deleted": resp.manifest_deleted,
            "results": items,
        });
        return format!(
            "{}\n",
            serde_json::to_string_pretty(&val).unwrap_or_else(|_| "{}".into())
        );
    }

    let mut out = String::new();
    out.push_str(&format!(
        "=== Teardown: {} ===\n",
        fallback_dash(&resp.name)
    ));
    out.push_str(&format!(
        "Manifest Deleted: {}\n",
        if resp.manifest_deleted {
            "yes"
        } else {
            "no (kept in Control Plane)"
        }
    ));

    if resp.results.is_empty() {
        out.push_str("No target nodes matched.\n");
        return out;
    }

    out.push('\n');
    for r in &resp.results {
        out.push_str(&format!("--- Node: {} ---\n", r.node_id));
        match serde_json::from_str::<ApplyReport>(&r.apply_report_json) {
            Ok(report) => {
                out.push_str(&format!(
                    "Manifest: {} | Tx: {} | Status: {}\n",
                    report.manifest_name, report.transaction_id, report.status
                ));
                if !report.changes.is_empty() {
                    let mut table = Table::new(&["ACTION", "TYPE", "RESOURCE"]);
                    for c in &report.changes {
                        table.add_row(vec![
                            format_action(c.action).to_string(),
                            c.resource_type.clone(),
                            c.resource_id.clone(),
                        ]);
                    }
                    out.push_str(&table.render());
                } else {
                    out.push_str("No resources needed teardown.\n");
                }
                if let Some(err) = &report.error {
                    out.push_str(&format!("Error: {err}\n"));
                }
                if report.rollback_performed {
                    out.push_str("Rollback: PERFORMED\n");
                    if let Some(rb_err) = &report.rollback_error {
                        out.push_str(&format!("Rollback Error: {rb_err}\n"));
                    }
                }
            }
            Err(_) => {
                out.push_str(&format!(
                    "Status: {}\n",
                    if r.success { "SUCCESS" } else { "FAILED" }
                ));
                if !r.error_message.is_empty() {
                    out.push_str(&format!("Error: {}\n", r.error_message));
                }
                if !r.apply_report_json.is_empty() {
                    out.push_str(&format!("Details: {}\n", r.apply_report_json));
                }
            }
        }
        out.push('\n');
    }

    out
}

pub fn print_manifest_teardown_result(resp: &TeardownManagedManifestResponse, as_json: bool) {
    print!("{}", format_manifest_teardown_result(resp, as_json));
}

pub fn print_drift_events(events: &[DriftEventEntry], as_json: bool) {
    if as_json {
        let items: Vec<Value> = events
            .iter()
            .map(|e| {
                let details_val: Value = serde_json::from_str(&e.details_json)
                    .unwrap_or_else(|_| Value::String(e.details_json.clone()));
                json!({
                    "id": e.id,
                    "timestamp_unix": e.timestamp_unix,
                    "node_id": e.node_id,
                    "manifest_name": e.manifest_name,
                    "status": e.status,
                    "changes_count": e.changes_count,
                    "auto_reconciled": e.auto_reconciled,
                    "details": details_val,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&items).unwrap_or_else(|_| "[]".into())
        );
        return;
    }

    if events.is_empty() {
        println!("No drift events found.");
        return;
    }

    let mut table = Table::new(&[
        "TIMESTAMP",
        "NODE",
        "MANIFEST",
        "STATUS",
        "CHANGES",
        "AUTO-RECONCILED",
        "DETAILS",
    ]);
    for e in events {
        let details = truncate(&e.details_json, 50);
        table.add_row(vec![
            format_unix_ts(e.timestamp_unix),
            fallback_dash(&e.node_id),
            fallback_dash(&e.manifest_name),
            e.status.clone(),
            e.changes_count.to_string(),
            if e.auto_reconciled { "yes" } else { "no" }.to_string(),
            fallback_dash(&details),
        ]);
    }
    print!("{}", table.render());
}

pub fn format_logs(resp: &FetchLogsResponse, as_json: bool) -> String {
    if as_json {
        let val = json!({
            "node_id": resp.node_id,
            "source_type": resp.source_type,
            "target": resp.target,
            "success": resp.success,
            "logs": resp.logs,
            "error_message": resp.error_message,
        });
        return format!(
            "{}\n",
            serde_json::to_string_pretty(&val).unwrap_or_else(|_| "{}".into())
        );
    }

    if !resp.success {
        return format!(
            "Failed to fetch logs for {}/{} on {}: {}\n",
            fallback_dash(&resp.source_type),
            fallback_dash(&resp.target),
            fallback_dash(&resp.node_id),
            fallback_dash(&resp.error_message)
        );
    }

    if resp.logs.is_empty() {
        return "(no log output)\n".to_string();
    }

    if resp.logs.ends_with('\n') {
        resp.logs.clone()
    } else {
        format!("{}\n", resp.logs)
    }
}

pub fn print_logs(resp: &FetchLogsResponse, as_json: bool) {
    print!("{}", format_logs(resp, as_json));
}

pub fn format_package_operation_result(
    operation: &str,
    resp: &PackageOperationResponse,
    as_json: bool,
) -> String {
    if as_json {
        let results: Vec<Value> = resp
            .results
            .iter()
            .map(|r| {
                json!({
                    "name": r.name,
                    "version": r.version,
                    "description": r.description,
                    "manager": r.manager,
                })
            })
            .collect();
        let val = json!({
            "operation": operation,
            "node_id": resp.node_id,
            "success": resp.success,
            "package_manager_used": resp.package_manager_used,
            "output": resp.output,
            "results": results,
            "error_message": resp.error_message,
        });
        return format!(
            "{}\n",
            serde_json::to_string_pretty(&val).unwrap_or_else(|_| "{}".into())
        );
    }

    let mut out = String::new();
    out.push_str(&format!(
        "Package {} {}: node={} manager={}\n",
        operation,
        if resp.success { "SUCCEEDED" } else { "FAILED" },
        fallback_dash(&resp.node_id),
        fallback_dash(&resp.package_manager_used),
    ));

    if !resp.success && !resp.error_message.is_empty() {
        out.push_str(&format!("Error: {}\n", resp.error_message));
    }

    if !resp.results.is_empty() {
        let mut table = Table::new(&["NAME", "VERSION", "MANAGER", "DESCRIPTION"]);
        for pkg in &resp.results {
            table.add_row(vec![
                pkg.name.clone(),
                fallback_dash(&pkg.version),
                fallback_dash(&pkg.manager),
                fallback_dash(&truncate(&pkg.description, 60)),
            ]);
        }
        out.push_str(&table.render());
    } else if operation == "search" && resp.success {
        out.push_str("No matching packages found.\n");
    }

    if !resp.output.trim().is_empty() {
        out.push_str(&resp.output);
        if !resp.output.ends_with('\n') {
            out.push('\n');
        }
    }

    out
}

pub fn print_package_operation_result(
    operation: &str,
    resp: &PackageOperationResponse,
    as_json: bool,
) {
    print!(
        "{}",
        format_package_operation_result(operation, resp, as_json)
    );
}

pub fn format_firewall_port_proto(port: &str, protocol: &str) -> String {
    let p = port.trim();
    let proto = protocol.trim();
    match (p.is_empty(), proto.is_empty()) {
        (true, true) => "-".to_string(),
        (false, true) => p.to_string(),
        (true, false) => proto.to_string(),
        (false, false) => format!("{p}/{proto}"),
    }
}

pub fn format_firewall_operation_result(
    operation: &str,
    resp: &FirewallOperationResponse,
    as_json: bool,
) -> String {
    if as_json {
        let rules: Vec<Value> = resp
            .rules
            .iter()
            .map(|r| {
                json!({
                    "id": r.id,
                    "action": r.action,
                    "direction": r.direction,
                    "port": r.port,
                    "protocol": r.protocol,
                    "from_ip": r.from_ip,
                    "raw": r.raw,
                    "comment": r.comment,
                })
            })
            .collect();
        let val = json!({
            "operation": operation,
            "node_id": resp.node_id,
            "success": resp.success,
            "backend": resp.backend,
            "enabled": resp.enabled,
            "default_policy": resp.default_policy,
            "rules": rules,
            "output": resp.output,
            "error_message": resp.error_message,
        });
        return format!(
            "{}\n",
            serde_json::to_string_pretty(&val).unwrap_or_else(|_| "{}".into())
        );
    }

    let mut out = String::new();
    out.push_str(&format!(
        "Firewall {} {}: node={} backend={} status={} default={}\n",
        operation,
        if resp.success { "SUCCEEDED" } else { "FAILED" },
        fallback_dash(&resp.node_id),
        fallback_dash(&resp.backend),
        if resp.enabled { "ACTIVE" } else { "INACTIVE" },
        fallback_dash(&resp.default_policy),
    ));

    if !resp.success && !resp.error_message.is_empty() {
        out.push_str(&format!("Error: {}\n", resp.error_message));
    }

    if !resp.rules.is_empty() {
        let mut table = Table::new(&["ID", "ACTION", "PORT/PROTO", "FROM", "COMMENT", "RAW"]);
        for rule in &resp.rules {
            table.add_row(vec![
                fallback_dash(&rule.id),
                fallback_dash(&rule.action),
                format_firewall_port_proto(&rule.port, &rule.protocol),
                fallback_dash(&rule.from_ip),
                fallback_dash(&rule.comment),
                fallback_dash(&truncate(&rule.raw, 48)),
            ]);
        }
        out.push_str(&table.render());
    } else if operation == "status" && resp.success {
        out.push_str("No firewall rules configured.\n");
    }

    if !resp.output.trim().is_empty() {
        out.push_str(&resp.output);
        if !resp.output.ends_with('\n') {
            out.push('\n');
        }
    }

    out
}

pub fn print_firewall_operation_result(
    operation: &str,
    resp: &FirewallOperationResponse,
    as_json: bool,
) {
    print!(
        "{}",
        format_firewall_operation_result(operation, resp, as_json)
    );
}

fn fallback_dash(s: &str) -> String {
    if s.trim().is_empty() {
        "-".to_string()
    } else {
        s.to_string()
    }
}

fn truncate(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let truncated: String = s.chars().take(max_chars.saturating_sub(3)).collect();
        format!("{truncated}...")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_upgrade_results_table_and_json() {
        let resp = UpgradeNodeResponse {
            results: vec![
                NodeUpgradeResult {
                    node_id: "node-01".into(),
                    upgraded: true,
                    up_to_date: false,
                    target_sha256: "abc123def456".into(),
                    message: "agent upgraded and restarting".into(),
                },
                NodeUpgradeResult {
                    node_id: "node-02".into(),
                    upgraded: false,
                    up_to_date: true,
                    target_sha256: "abc123def456".into(),
                    message: "already running latest binary".into(),
                },
                NodeUpgradeResult {
                    node_id: "node-03".into(),
                    upgraded: false,
                    up_to_date: false,
                    target_sha256: String::new(),
                    message: "node offline".into(),
                },
            ],
        };

        let table = format_upgrade_results(&resp, false);
        assert!(table.contains("NODE ID"));
        assert!(table.contains("STATUS"));
        assert!(table.contains("TARGET SHA256"));
        assert!(table.contains("MESSAGE"));
        assert!(table.contains("UPGRADED"));
        assert!(table.contains("UP-TO-DATE"));
        assert!(table.contains("FAILED"));
        assert!(table.contains("node-01"));
        assert!(table.contains("node-02"));
        assert!(table.contains("node-03"));

        let json_out = format_upgrade_results(&resp, true);
        let parsed: Value = serde_json::from_str(&json_out).expect("valid JSON");
        let arr = parsed.as_array().expect("JSON array");
        assert_eq!(arr.len(), 3);
        assert_eq!(arr[0]["status"], "UPGRADED");
        assert_eq!(arr[1]["status"], "UP-TO-DATE");
        assert_eq!(arr[2]["status"], "FAILED");
        assert_eq!(arr[0]["target_sha256"], "abc123def456");
    }

    #[test]
    fn format_nodes_list_and_status_include_ip_agent_and_resources() {
        let node = NodeInfo {
            node_id: "node-web-01".into(),
            hostname: "web-01.prod".into(),
            arch: "x86_64".into(),
            tags: vec!["role:web".into()],
            status: "online".into(),
            cert_serial: "aa:bb".into(),
            cert_expires_at_unix: 1_800_000_000,
            last_seen_unix: 1_750_000_000,
            created_at_unix: 1_700_000_000,
            agent_version: "0.2.1".into(),
            address: "10.0.1.10".into(),
            load_avg_1m: 0.42,
            cpu_usage_percent: 23.5,
            memory_used_bytes: 4 * 1024 * 1024 * 1024,
            memory_total_bytes: 16 * 1024 * 1024 * 1024,
            disk_used_bytes: 50 * 1024 * 1024 * 1024,
            disk_total_bytes: 200 * 1024 * 1024 * 1024,
            available_package_managers: vec!["apt".into()],
        };

        let list = format_nodes_list(std::slice::from_ref(&node), false);
        assert!(list.contains("IP"));
        assert!(list.contains("AGENT VER"));
        assert!(list.contains("CPU / RAM / DISK"));
        assert!(list.contains("10.0.1.10"));
        assert!(list.contains("0.2.1"));
        assert!(list.contains("23.5% / 25% / 25%"));

        let status = format_node_status(&node, false);
        assert!(status.contains("IP:           10.0.1.10"));
        assert!(status.contains("Agent Ver:    0.2.1"));
        assert!(status.contains("CPU:          23.5% (load 1m: 0.42)"));
        assert!(status.contains("RAM:          4.0 GiB / 16.0 GiB (25%)"));
        assert!(status.contains("Disk:         50.0 GiB / 200.0 GiB (25%)"));
        assert!(status.contains("Pkg Managers: apt"));
    }

    #[test]
    fn format_package_operation_table_and_json() {
        let resp = PackageOperationResponse {
            node_id: "node-web-01".into(),
            success: true,
            package_manager_used: "apt".into(),
            output: "Hit:1 http://archive.ubuntu.com/ubuntu noble InRelease\n".into(),
            results: vec![cm_proto::PackageSearchResult {
                name: "nginx".into(),
                version: "1.24.0-2ubuntu7".into(),
                description: "small, powerful, scalable web/proxy server".into(),
                manager: "apt".into(),
            }],
            error_message: String::new(),
        };

        let table = format_package_operation_result("search", &resp, false);
        assert!(table.contains("Package search SUCCEEDED: node=node-web-01 manager=apt"));
        assert!(table.contains("NAME"));
        assert!(table.contains("VERSION"));
        assert!(table.contains("nginx"));
        assert!(table.contains("1.24.0-2ubuntu7"));
        assert!(table.contains("Hit:1 http://archive.ubuntu.com"));

        let json_out = format_package_operation_result("search", &resp, true);
        let parsed: Value = serde_json::from_str(&json_out).expect("valid JSON");
        assert_eq!(parsed["operation"], "search");
        assert_eq!(parsed["node_id"], "node-web-01");
        assert_eq!(parsed["package_manager_used"], "apt");
        assert_eq!(parsed["results"].as_array().unwrap().len(), 1);
        assert_eq!(parsed["results"][0]["name"], "nginx");
    }

    #[test]
    fn format_firewall_operation_table_and_json() {
        let resp = FirewallOperationResponse {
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
                    raw: "22/tcp ALLOW IN Anywhere # SSH".into(),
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
            output: "Status: active\n".into(),
            error_message: String::new(),
        };

        let table = format_firewall_operation_result("status", &resp, false);
        assert!(
            table.contains("Firewall status SUCCEEDED: node=node-web-01 backend=ufw status=ACTIVE")
        );
        assert!(table.contains("ID"));
        assert!(table.contains("ACTION"));
        assert!(table.contains("PORT/PROTO"));
        assert!(table.contains("FROM"));
        assert!(table.contains("COMMENT"));
        assert!(table.contains("22/tcp"));
        assert!(table.contains("443/tcp"));
        assert!(table.contains("10.0.0.0/8"));
        assert!(table.contains("HTTPS"));

        let json_out = format_firewall_operation_result("status", &resp, true);
        let parsed: Value = serde_json::from_str(&json_out).expect("valid JSON");
        assert_eq!(parsed["operation"], "status");
        assert_eq!(parsed["node_id"], "node-web-01");
        assert_eq!(parsed["backend"], "ufw");
        assert_eq!(parsed["enabled"], true);
        assert_eq!(parsed["rules"].as_array().unwrap().len(), 2);
        assert_eq!(parsed["rules"][1]["port"], "443");
        assert_eq!(parsed["rules"][1]["comment"], "HTTPS");
    }

    #[test]
    fn format_manifest_teardown_table_and_json() {
        let now = Utc::now();
        let report = ApplyReport {
            transaction_id: "tx-1".into(),
            manifest_name: "stack-nginx".into(),
            node_id: "node-web-01".into(),
            status: cm_core::ApplyStatus::Applied,
            changes: vec![cm_core::ResourceChange {
                resource_type: "service".into(),
                resource_id: "nginx".into(),
                action: ChangeAction::Stop,
                before: Some("running".into()),
                after: Some("stopped".into()),
                diff: None,
            }],
            error: None,
            rollback_performed: false,
            rollback_error: None,
            started_at: now,
            finished_at: now,
        };
        let resp = TeardownManagedManifestResponse {
            name: "stack-nginx".into(),
            manifest_deleted: true,
            results: vec![NodeApplyResult {
                node_id: "node-web-01".into(),
                success: true,
                error_message: String::new(),
                apply_report_json: serde_json::to_string(&report).expect("serialize report"),
            }],
        };

        let text = format_manifest_teardown_result(&resp, false);
        assert!(text.contains("=== Teardown: stack-nginx ==="));
        assert!(text.contains("Manifest Deleted: yes"));
        assert!(text.contains("node-web-01"));
        assert!(text.contains("STOP"));
        assert!(text.contains("nginx"));

        let json_out = format_manifest_teardown_result(&resp, true);
        let parsed: Value = serde_json::from_str(&json_out).expect("valid JSON");
        assert_eq!(parsed["name"], "stack-nginx");
        assert_eq!(parsed["manifest_deleted"], true);
        assert_eq!(parsed["results"].as_array().unwrap().len(), 1);
        assert_eq!(parsed["results"][0]["node_id"], "node-web-01");
        assert_eq!(parsed["results"][0]["success"], true);
    }
}
