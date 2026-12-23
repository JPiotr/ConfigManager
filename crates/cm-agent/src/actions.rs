use crate::inventory;
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::process::Command;

/// Maximum log/command output size returned to the control plane (512 KiB).
pub const MAX_OUTPUT_BYTES: usize = 512 * 1024;

/// Maximum package operation output size returned to the control plane (256 KiB).
pub const MAX_PACKAGE_OUTPUT_BYTES: usize = 256 * 1024;

/// Maximum number of package search results returned from a single query.
pub const MAX_SEARCH_RESULTS: usize = 100;

/// Default number of log lines fetched when `tail_lines == 0`.
pub const DEFAULT_TAIL_LINES: u32 = 200;

/// Maximum number of log lines allowed in a single fetch request.
pub const MAX_TAIL_LINES: u32 = 2000;

/// Maximum allowed length for a systemd unit, container, or compose project name.
pub const MAX_TARGET_NAME_LEN: usize = 256;

/// Validates a systemd unit, Docker container, or Compose project target name
/// to prevent CLI argument injection.
pub fn validate_target_name(target: &str) -> Result<()> {
    if target.is_empty() || target.trim().is_empty() {
        bail!("target name must not be empty");
    }
    if target.len() > MAX_TARGET_NAME_LEN {
        bail!("target name exceeds maximum length of {MAX_TARGET_NAME_LEN} bytes");
    }
    if target.contains('\0') {
        bail!("target name must not contain NUL bytes");
    }
    if target.starts_with('-') {
        bail!("target name must not start with '-'");
    }
    Ok(())
}

/// Truncates `input` to at most `max_bytes` from the tail (keeping the most recent
/// output), advancing to the next valid UTF-8 character boundary if needed.
pub fn truncate_tail_utf8(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_string();
    }
    let mut start = input.len() - max_bytes;
    while start < input.len() && !input.is_char_boundary(start) {
        start += 1;
    }
    input[start..].to_string()
}

fn combine_output(stdout: &[u8], stderr: &[u8]) -> String {
    let out = String::from_utf8_lossy(stdout);
    let err = String::from_utf8_lossy(stderr);
    match (out.is_empty(), err.is_empty()) {
        (true, true) => String::new(),
        (false, true) => out.into_owned(),
        (true, false) => err.into_owned(),
        (false, false) => {
            if out.ends_with('\n') {
                format!("{out}{err}")
            } else {
                format!("{out}\n{err}")
            }
        }
    }
}

/// Fetches recent logs for a `systemd` unit, `docker` container, or `compose` project.
pub fn fetch_logs(
    source_type: &str,
    target: &str,
    tail_lines: u32,
    working_dir: &str,
) -> Result<String> {
    validate_target_name(target)?;

    let tail = if tail_lines == 0 {
        DEFAULT_TAIL_LINES
    } else {
        tail_lines.clamp(1, MAX_TAIL_LINES)
    };
    let tail_str = tail.to_string();

    let (program, mut cmd) = match source_type {
        "systemd" => {
            let mut c = Command::new("journalctl");
            c.args(["-u", target, "-n", &tail_str, "--no-pager"]);
            ("journalctl", c)
        }
        "docker" => {
            let mut c = Command::new("docker");
            c.args(["logs", "--tail", &tail_str, "--timestamps", target]);
            ("docker", c)
        }
        "compose" => {
            let mut c = Command::new("docker");
            c.args([
                "compose",
                "-p",
                target,
                "logs",
                "--tail",
                &tail_str,
                "--no-color",
            ]);
            if !working_dir.is_empty() {
                let dir = Path::new(working_dir);
                if dir.exists() {
                    c.current_dir(dir);
                }
            }
            ("docker", c)
        }
        other => {
            bail!(
                "unsupported log source_type '{other}'; expected 'systemd', 'docker', or 'compose'"
            );
        }
    };

    let output = cmd.output().with_context(|| {
        format!("failed to spawn '{program}' to fetch {source_type} logs for '{target}'")
    })?;

    let combined = combine_output(&output.stdout, &output.stderr);
    if !output.status.success() {
        let code = output
            .status
            .code()
            .map(|c| c.to_string())
            .unwrap_or_else(|| "signal".to_string());
        let detail = truncate_tail_utf8(combined.trim(), 4096);
        return Err(anyhow!(
            "'{program}' exited with status {code} while fetching {source_type} logs for '{target}': {detail}"
        ));
    }

    Ok(truncate_tail_utf8(&combined, MAX_OUTPUT_BYTES))
}

/// Executes a lifecycle action on a `docker` container or `compose` project.
pub fn run_container_action(
    target_type: &str,
    target: &str,
    action: &str,
    working_dir: &str,
) -> Result<String> {
    validate_target_name(target)?;

    let mut cmd = Command::new("docker");
    match target_type {
        "docker" => {
            if !matches!(action, "start" | "stop" | "restart") {
                bail!(
                    "unsupported docker action '{action}'; allowed actions are 'start', 'stop', 'restart'"
                );
            }
            cmd.args([action, target]);
        }
        "compose" => {
            if !matches!(action, "up" | "down" | "restart" | "start" | "stop") {
                bail!(
                    "unsupported compose action '{action}'; allowed actions are 'up', 'down', 'restart', 'start', 'stop'"
                );
            }
            if action == "up" {
                cmd.args(["compose", "-p", target, "up", "-d"]);
            } else {
                cmd.args(["compose", "-p", target, action]);
            }
            if !working_dir.is_empty() {
                let dir = Path::new(working_dir);
                if dir.exists() {
                    cmd.current_dir(dir);
                }
            }
        }
        other => {
            bail!("unsupported target_type '{other}'; expected 'docker' or 'compose'");
        }
    }

    let output = cmd.output().with_context(|| {
        format!("failed to spawn 'docker' for {target_type} action '{action}' on '{target}'")
    })?;

    let combined = combine_output(&output.stdout, &output.stderr);
    if !output.status.success() {
        let code = output
            .status
            .code()
            .map(|c| c.to_string())
            .unwrap_or_else(|| "signal".to_string());
        let detail = truncate_tail_utf8(combined.trim(), 4096);
        return Err(anyhow!(
            "'docker' exited with status {code} for {target_type} action '{action}' on '{target}': {detail}"
        ));
    }

    Ok(truncate_tail_utf8(&combined, MAX_OUTPUT_BYTES))
}

/// A single package matched by a repository search operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageSearchItem {
    pub name: String,
    pub version: String,
    pub description: String,
    pub manager: String,
}

/// Output returned from a `PackageOperationCommand`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageOpOutput {
    pub package_manager_used: String,
    pub output: String,
    pub results: Vec<PackageSearchItem>,
}

/// Validates a package repository search query, allowing alphanumeric characters,
/// spaces, `-`, `_`, `.`, and `+`, while rejecting empty queries, NUL bytes, and
/// leading `-` flags.
pub fn validate_search_query(query: &str) -> Result<()> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        bail!("search query must not be empty");
    }
    if query.len() > MAX_TARGET_NAME_LEN {
        bail!("search query exceeds maximum length of {MAX_TARGET_NAME_LEN} bytes");
    }
    if query.contains('\0') {
        bail!("search query must not contain NUL bytes");
    }
    if trimmed.starts_with('-') || trimmed.split_whitespace().any(|tok| tok.starts_with('-')) {
        bail!("search query tokens must not start with '-'");
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.' | '+'))
    {
        bail!("search query contains unsupported characters");
    }
    Ok(())
}

/// Resolves the package manager name (`"auto"` / `""` / `"apt"` / `"dnf"` / `"pacman"`)
/// against a list of available package managers on the host.
fn resolve_package_manager(requested: &str, available: &[String]) -> Result<String> {
    let req = requested.trim();
    match req {
        "" | "auto" => {
            for preferred in ["apt", "dnf", "pacman"] {
                if available.iter().any(|m| m == preferred) {
                    return Ok(preferred.to_string());
                }
            }
            bail!("no supported package manager (apt, dnf, pacman) is available on this host");
        }
        "apt" | "dnf" | "pacman" => {
            if available.iter().any(|m| m == req) {
                Ok(req.to_string())
            } else {
                bail!(
                    "requested package manager '{req}' is not available on this host (available: {})",
                    if available.is_empty() {
                        "none".to_string()
                    } else {
                        available.join(", ")
                    }
                );
            }
        }
        other => {
            bail!(
                "unsupported package_manager '{other}'; expected 'auto', 'apt', 'dnf', or 'pacman'"
            );
        }
    }
}

/// Parses `apt-cache search <query>` output (`<name> - <description>`), capped at `MAX_SEARCH_RESULTS`.
pub fn parse_apt_cache_search(output: &str) -> Vec<PackageSearchItem> {
    output
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                return None;
            }
            let (name, desc) = trimmed.split_once(" - ")?;
            let name = name.trim();
            if name.is_empty() {
                return None;
            }
            Some(PackageSearchItem {
                name: name.to_string(),
                version: String::new(),
                description: desc.trim().to_string(),
                manager: "apt".to_string(),
            })
        })
        .take(MAX_SEARCH_RESULTS)
        .collect()
}

/// Parses `dnf search -q <query>` output (`<name>.<arch> : <description>`), capped at `MAX_SEARCH_RESULTS`.
pub fn parse_dnf_search(output: &str) -> Vec<PackageSearchItem> {
    output
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty()
                || trimmed.starts_with('=')
                || trimmed.starts_with("Last metadata")
                || trimmed.starts_with("No matches")
            {
                return None;
            }
            let (pkg_arch, desc) = trimmed.split_once(" : ")?;
            let pkg_arch = pkg_arch.trim();
            if pkg_arch.is_empty() {
                return None;
            }
            let name = pkg_arch
                .rsplit_once('.')
                .map(|(n, _arch)| n)
                .unwrap_or(pkg_arch);
            if name.is_empty() {
                return None;
            }
            Some(PackageSearchItem {
                name: name.to_string(),
                version: String::new(),
                description: desc.trim().to_string(),
                manager: "dnf".to_string(),
            })
        })
        .take(MAX_SEARCH_RESULTS)
        .collect()
}

/// Parses `pacman -Ss <query>` output (repo/name version + indented description pairs),
/// capped at `MAX_SEARCH_RESULTS`.
pub fn parse_pacman_search(output: &str) -> Vec<PackageSearchItem> {
    let mut results = Vec::new();
    let mut lines = output.lines().peekable();

    while let Some(line) = lines.next() {
        if results.len() >= MAX_SEARCH_RESULTS {
            break;
        }
        if line.trim().is_empty() || line.starts_with(char::is_whitespace) {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(repo_pkg) = parts.next() else {
            continue;
        };
        let version = parts.next().unwrap_or("").to_string();
        let name = repo_pkg
            .split_once('/')
            .map(|(_repo, pkg)| pkg)
            .unwrap_or(repo_pkg);
        if name.is_empty() {
            continue;
        }

        let description = if let Some(next_line) = lines.peek() {
            if next_line.starts_with(char::is_whitespace) {
                lines.next().unwrap_or("").trim().to_string()
            } else {
                String::new()
            }
        } else {
            String::new()
        };

        results.push(PackageSearchItem {
            name: name.to_string(),
            version,
            description,
            manager: "pacman".to_string(),
        });
    }

    results
}

fn run_cmd_capture(
    program: &str,
    args: &[&str],
    env_vars: &[(&str, &str)],
) -> Result<(bool, String, String)> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    for (k, v) in env_vars {
        cmd.env(k, v);
    }
    let output = cmd
        .output()
        .with_context(|| format!("failed to spawn '{program}'"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let combined = combine_output(&output.stdout, &output.stderr);
    Ok((output.status.success(), stdout, combined))
}

fn format_cmd_failure(program: &str, op: &str, combined: &str) -> anyhow::Error {
    let detail = truncate_tail_utf8(combined.trim(), 4096);
    anyhow!("'{program}' failed during package operation '{op}': {detail}")
}

/// Executes a package manager operation (`search`, `install`, `remove`, `update_cache`, `upgrade_all`)
/// using the selected or auto-detected package manager (`auto`, `apt`, `dnf`, `pacman`).
pub fn run_package_operation(
    operation: &str,
    package_manager: &str,
    query: &str,
) -> Result<PackageOpOutput> {
    // 1. Validate operation & query upfront before probing host package managers.
    match operation {
        "search" => validate_search_query(query)?,
        "install" | "remove" => validate_target_name(query)?,
        "update_cache" | "upgrade_all" => {}
        other => {
            bail!(
                "unsupported package operation '{other}'; expected 'search', 'install', 'remove', 'update_cache', or 'upgrade_all'"
            );
        }
    }

    let available = inventory::detect_available_package_managers();
    let manager = resolve_package_manager(package_manager, &available)?;
    let query = query.trim();

    let apt_env = [("DEBIAN_FRONTEND", "noninteractive")];

    match operation {
        "search" => match manager.as_str() {
            "apt" => {
                let (mut ok, mut stdout, mut combined) =
                    run_cmd_capture("apt-cache", &["search", query], &[])?;
                let mut results = parse_apt_cache_search(&stdout);
                if results.is_empty() {
                    // Cache may be empty on a fresh container/host; refresh once and retry.
                    let _ = run_cmd_capture("apt-get", &["update", "-qq"], &apt_env);
                    let retry = run_cmd_capture("apt-cache", &["search", query], &[])?;
                    ok = retry.0;
                    stdout = retry.1;
                    combined = retry.2;
                    results = parse_apt_cache_search(&stdout);
                }
                if !ok {
                    return Err(format_cmd_failure("apt-cache", operation, &combined));
                }
                Ok(PackageOpOutput {
                    package_manager_used: manager,
                    output: truncate_tail_utf8(&combined, MAX_PACKAGE_OUTPUT_BYTES),
                    results,
                })
            }
            "dnf" => {
                let (ok, stdout, combined) = run_cmd_capture("dnf", &["search", "-q", query], &[])?;
                let results = parse_dnf_search(&stdout);
                if !ok && results.is_empty() && !combined.contains("No matches") {
                    return Err(format_cmd_failure("dnf", operation, &combined));
                }
                Ok(PackageOpOutput {
                    package_manager_used: manager,
                    output: truncate_tail_utf8(&combined, MAX_PACKAGE_OUTPUT_BYTES),
                    results,
                })
            }
            "pacman" => {
                let (ok, stdout, combined) = run_cmd_capture("pacman", &["-Ss", query], &[])?;
                let results = parse_pacman_search(&stdout);
                // `pacman -Ss` exits with status 1 when no packages match.
                if !ok && !combined.trim().is_empty() && results.is_empty() {
                    return Err(format_cmd_failure("pacman", operation, &combined));
                }
                Ok(PackageOpOutput {
                    package_manager_used: manager,
                    output: truncate_tail_utf8(&combined, MAX_PACKAGE_OUTPUT_BYTES),
                    results,
                })
            }
            _ => unreachable!(),
        },
        "install" => match manager.as_str() {
            "apt" => {
                let (ok, _stdout, combined) =
                    run_cmd_capture("apt-get", &["install", "-y", query], &apt_env)?;
                if ok {
                    return Ok(PackageOpOutput {
                        package_manager_used: manager,
                        output: truncate_tail_utf8(&combined, MAX_PACKAGE_OUTPUT_BYTES),
                        results: Vec::new(),
                    });
                }
                // Automatic cache refresh + single retry on failure.
                let (_upd_ok, _upd_out, upd_combined) =
                    run_cmd_capture("apt-get", &["update", "-qq"], &apt_env)?;
                let (retry_ok, _retry_out, retry_combined) =
                    run_cmd_capture("apt-get", &["install", "-y", query], &apt_env)?;
                let full_out = if upd_combined.trim().is_empty() {
                    retry_combined
                } else {
                    format!("{upd_combined}\n{retry_combined}")
                };
                if !retry_ok {
                    return Err(format_cmd_failure("apt-get", operation, &full_out));
                }
                Ok(PackageOpOutput {
                    package_manager_used: manager,
                    output: truncate_tail_utf8(&full_out, MAX_PACKAGE_OUTPUT_BYTES),
                    results: Vec::new(),
                })
            }
            "dnf" => {
                let (ok, _stdout, combined) =
                    run_cmd_capture("dnf", &["install", "-y", query], &[])?;
                if !ok {
                    return Err(format_cmd_failure("dnf", operation, &combined));
                }
                Ok(PackageOpOutput {
                    package_manager_used: manager,
                    output: truncate_tail_utf8(&combined, MAX_PACKAGE_OUTPUT_BYTES),
                    results: Vec::new(),
                })
            }
            "pacman" => {
                let (ok, _stdout, combined) =
                    run_cmd_capture("pacman", &["-S", "--noconfirm", "--needed", query], &[])?;
                if !ok {
                    return Err(format_cmd_failure("pacman", operation, &combined));
                }
                Ok(PackageOpOutput {
                    package_manager_used: manager,
                    output: truncate_tail_utf8(&combined, MAX_PACKAGE_OUTPUT_BYTES),
                    results: Vec::new(),
                })
            }
            _ => unreachable!(),
        },
        "remove" => match manager.as_str() {
            "apt" => {
                let (ok, _stdout, combined) =
                    run_cmd_capture("apt-get", &["remove", "-y", query], &apt_env)?;
                if !ok {
                    return Err(format_cmd_failure("apt-get", operation, &combined));
                }
                Ok(PackageOpOutput {
                    package_manager_used: manager,
                    output: truncate_tail_utf8(&combined, MAX_PACKAGE_OUTPUT_BYTES),
                    results: Vec::new(),
                })
            }
            "dnf" => {
                let (ok, _stdout, combined) =
                    run_cmd_capture("dnf", &["remove", "-y", query], &[])?;
                if !ok {
                    return Err(format_cmd_failure("dnf", operation, &combined));
                }
                Ok(PackageOpOutput {
                    package_manager_used: manager,
                    output: truncate_tail_utf8(&combined, MAX_PACKAGE_OUTPUT_BYTES),
                    results: Vec::new(),
                })
            }
            "pacman" => {
                let (ok, _stdout, combined) =
                    run_cmd_capture("pacman", &["-R", "--noconfirm", query], &[])?;
                if !ok {
                    return Err(format_cmd_failure("pacman", operation, &combined));
                }
                Ok(PackageOpOutput {
                    package_manager_used: manager,
                    output: truncate_tail_utf8(&combined, MAX_PACKAGE_OUTPUT_BYTES),
                    results: Vec::new(),
                })
            }
            _ => unreachable!(),
        },
        "update_cache" => match manager.as_str() {
            "apt" => {
                let (ok, _stdout, combined) = run_cmd_capture("apt-get", &["update"], &apt_env)?;
                if !ok {
                    return Err(format_cmd_failure("apt-get", operation, &combined));
                }
                Ok(PackageOpOutput {
                    package_manager_used: manager,
                    output: truncate_tail_utf8(&combined, MAX_PACKAGE_OUTPUT_BYTES),
                    results: Vec::new(),
                })
            }
            "dnf" => {
                let (ok, _stdout, combined) = run_cmd_capture("dnf", &["makecache"], &[])?;
                if !ok {
                    return Err(format_cmd_failure("dnf", operation, &combined));
                }
                Ok(PackageOpOutput {
                    package_manager_used: manager,
                    output: truncate_tail_utf8(&combined, MAX_PACKAGE_OUTPUT_BYTES),
                    results: Vec::new(),
                })
            }
            "pacman" => {
                let (ok, _stdout, combined) =
                    run_cmd_capture("pacman", &["-Sy", "--noconfirm"], &[])?;
                if !ok {
                    return Err(format_cmd_failure("pacman", operation, &combined));
                }
                Ok(PackageOpOutput {
                    package_manager_used: manager,
                    output: truncate_tail_utf8(&combined, MAX_PACKAGE_OUTPUT_BYTES),
                    results: Vec::new(),
                })
            }
            _ => unreachable!(),
        },
        "upgrade_all" => match manager.as_str() {
            "apt" => {
                let (upd_ok, _upd_out, upd_combined) =
                    run_cmd_capture("apt-get", &["update"], &apt_env)?;
                if !upd_ok {
                    return Err(format_cmd_failure("apt-get", operation, &upd_combined));
                }
                let (upg_ok, _upg_out, upg_combined) =
                    run_cmd_capture("apt-get", &["upgrade", "-y"], &apt_env)?;
                let full_out = format!("{upd_combined}\n{upg_combined}");
                if !upg_ok {
                    return Err(format_cmd_failure("apt-get", operation, &full_out));
                }
                Ok(PackageOpOutput {
                    package_manager_used: manager,
                    output: truncate_tail_utf8(&full_out, MAX_PACKAGE_OUTPUT_BYTES),
                    results: Vec::new(),
                })
            }
            "dnf" => {
                let (ok, _stdout, combined) = run_cmd_capture("dnf", &["upgrade", "-y"], &[])?;
                if !ok {
                    return Err(format_cmd_failure("dnf", operation, &combined));
                }
                Ok(PackageOpOutput {
                    package_manager_used: manager,
                    output: truncate_tail_utf8(&combined, MAX_PACKAGE_OUTPUT_BYTES),
                    results: Vec::new(),
                })
            }
            "pacman" => {
                let (ok, _stdout, combined) =
                    run_cmd_capture("pacman", &["-Syu", "--noconfirm"], &[])?;
                if !ok {
                    return Err(format_cmd_failure("pacman", operation, &combined));
                }
                Ok(PackageOpOutput {
                    package_manager_used: manager,
                    output: truncate_tail_utf8(&combined, MAX_PACKAGE_OUTPUT_BYTES),
                    results: Vec::new(),
                })
            }
            _ => unreachable!(),
        },
        _ => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_target_name_accepts_valid_names() {
        assert!(validate_target_name("nginx.service").is_ok());
        assert!(validate_target_name("my-app_1").is_ok());
        assert!(validate_target_name("docker-compose.stack").is_ok());
        assert!(validate_target_name(&"a".repeat(MAX_TARGET_NAME_LEN)).is_ok());
    }

    #[test]
    fn validate_target_name_rejects_invalid_inputs() {
        assert!(validate_target_name("").is_err());
        assert!(validate_target_name("   ").is_err());
        assert!(validate_target_name("-u").is_err());
        assert!(validate_target_name("--exec=evil").is_err());
        assert!(validate_target_name("nginx\0extra").is_err());
        assert!(validate_target_name(&"a".repeat(MAX_TARGET_NAME_LEN + 1)).is_err());
    }

    #[test]
    fn fetch_logs_rejects_invalid_source_type_and_target() {
        let err = fetch_logs("invalid", "nginx", 100, "").unwrap_err();
        assert!(err.to_string().contains("unsupported log source_type"));

        let err = fetch_logs("systemd", "-bad", 100, "").unwrap_err();
        assert!(err.to_string().contains("must not start with '-'"));
    }

    #[test]
    fn container_action_rejects_invalid_target_type_and_actions() {
        let err = run_container_action("systemd", "nginx", "restart", "").unwrap_err();
        assert!(err.to_string().contains("unsupported target_type"));

        let err = run_container_action("docker", "nginx", "up", "").unwrap_err();
        assert!(err.to_string().contains("unsupported docker action"));

        let err = run_container_action("docker", "nginx", "rm", "").unwrap_err();
        assert!(err.to_string().contains("unsupported docker action"));

        let err = run_container_action("compose", "stack", "exec", "").unwrap_err();
        assert!(err.to_string().contains("unsupported compose action"));

        let err = run_container_action("compose", "--bad", "up", "").unwrap_err();
        assert!(err.to_string().contains("must not start with '-'"));
    }

    #[test]
    fn truncate_tail_utf8_preserves_char_boundaries() {
        assert_eq!(truncate_tail_utf8("hello", 10), "hello");
        assert_eq!(truncate_tail_utf8("hello", 5), "hello");
        assert_eq!(truncate_tail_utf8("hello", 3), "llo");
        assert_eq!(truncate_tail_utf8("hello", 0), "");

        // Each '🚀' is 4 bytes in UTF-8; "a🚀🚀" is 1 + 4 + 4 = 9 bytes.
        let s = "a🚀🚀";
        assert_eq!(s.len(), 9);
        // Taking last 5 bytes lands inside the first '🚀' (byte index 4),
        // so it must advance to byte index 5 -> single "🚀" (4 bytes).
        assert_eq!(truncate_tail_utf8(s, 5), "🚀");
        assert_eq!(truncate_tail_utf8(s, 4), "🚀");
        // Taking last 3 bytes lands inside the second '🚀' -> empty string.
        assert_eq!(truncate_tail_utf8(s, 3), "");
        assert_eq!(truncate_tail_utf8(s, 8), "🚀🚀");
        assert_eq!(truncate_tail_utf8(s, 9), "a🚀🚀");
    }

    #[test]
    fn parse_apt_cache_search_parses_and_caps_results() {
        let sample = "\
nginx - small, powerful, scalable web/proxy server
nginx-common - small, powerful, scalable web/proxy server - common files
libnginx-mod-http-geoip - GeoIP HTTP module for Nginx
malformed line without separator
";
        let items = parse_apt_cache_search(sample);
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].name, "nginx");
        assert_eq!(items[0].version, "");
        assert_eq!(
            items[0].description,
            "small, powerful, scalable web/proxy server"
        );
        assert_eq!(items[0].manager, "apt");
        assert_eq!(
            items[1].description,
            "small, powerful, scalable web/proxy server - common files"
        );

        // Verify cap at MAX_SEARCH_RESULTS (100)
        let many: String = (0..150)
            .map(|i| format!("pkg-{i} - description {i}\n"))
            .collect();
        assert_eq!(parse_apt_cache_search(&many).len(), MAX_SEARCH_RESULTS);
    }

    #[test]
    fn parse_dnf_search_parses_and_skips_headers() {
        let sample = "\
Last metadata expiration check: 0:12:34 ago on Sat 20 Dec 2026.
==================== Name Exactly Matched: nginx ====================
nginx.x86_64 : A high performance web server and reverse proxy server
==================== Name & Summary Matched: nginx ====================
nginx-filesystem.noarch : The basic directory layout for the Nginx server
python3.11.x86_64 : Version 3.11 of the Python programming language
";
        let items = parse_dnf_search(sample);
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].name, "nginx");
        assert_eq!(
            items[0].description,
            "A high performance web server and reverse proxy server"
        );
        assert_eq!(items[0].manager, "dnf");
        assert_eq!(items[1].name, "nginx-filesystem");
        assert_eq!(items[2].name, "python3.11");
    }

    #[test]
    fn parse_pacman_search_parses_pairs_and_versions() {
        let sample = "\
extra/nginx 1.26.2-1 [installed]
    Lightweight HTTP server and IMAP/POP3 proxy server
extra/nginx-mainline 1.27.2-1
    Lightweight HTTP server and IMAP/POP3 proxy server (mainline)
core/curl 8.10.1-1
    command line tool and library for transferring data with URLs
";
        let items = parse_pacman_search(sample);
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].name, "nginx");
        assert_eq!(items[0].version, "1.26.2-1");
        assert_eq!(
            items[0].description,
            "Lightweight HTTP server and IMAP/POP3 proxy server"
        );
        assert_eq!(items[0].manager, "pacman");
        assert_eq!(items[1].name, "nginx-mainline");
        assert_eq!(items[1].version, "1.27.2-1");
        assert_eq!(items[2].name, "curl");
    }

    #[test]
    fn package_operation_rejects_invalid_operations_managers_and_queries() {
        let err = run_package_operation("purge", "auto", "nginx").unwrap_err();
        assert!(err.to_string().contains("unsupported package operation"));

        let err = run_package_operation("search", "auto", "").unwrap_err();
        assert!(err.to_string().contains("must not be empty"));

        let err = run_package_operation("search", "auto", "--flag").unwrap_err();
        assert!(err.to_string().contains("must not start with '-'"));

        let err = run_package_operation("search", "auto", "nginx;whoami").unwrap_err();
        assert!(err.to_string().contains("unsupported characters"));

        let err = run_package_operation("install", "auto", "-bad").unwrap_err();
        assert!(err.to_string().contains("must not start with '-'"));

        let err = run_package_operation("update_cache", "yum", "").unwrap_err();
        assert!(err.to_string().contains("unsupported package_manager"));

        // Test manager resolution priority and missing manager rejection
        let avail = vec!["dnf".to_string(), "pacman".to_string()];
        assert_eq!(resolve_package_manager("auto", &avail).unwrap(), "dnf");
        assert_eq!(resolve_package_manager("", &avail).unwrap(), "dnf");
        assert_eq!(resolve_package_manager("pacman", &avail).unwrap(), "pacman");
        assert!(resolve_package_manager("apt", &avail)
            .unwrap_err()
            .to_string()
            .contains("is not available"));
        assert!(resolve_package_manager("auto", &[])
            .unwrap_err()
            .to_string()
            .contains("no supported package manager"));
    }
}
