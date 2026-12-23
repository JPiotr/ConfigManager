use anyhow::{anyhow, bail, Context, Result};
use cm_proto::FirewallCommand;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::process::Command;
use std::str::FromStr;

/// Maximum firewall command output size returned to the control plane (128 KiB).
pub const MAX_FIREWALL_OUTPUT_BYTES: usize = 128 * 1024;

/// A single normalized firewall rule parsed from `ufw`, `firewalld`, or `iptables`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallRule {
    pub id: String,
    pub action: String,
    pub direction: String,
    pub port: String,
    pub protocol: String,
    pub from_ip: String,
    pub raw: String,
    pub comment: String,
}

/// Result returned from a `FirewallCommand` execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallResult {
    pub backend: String,
    pub enabled: bool,
    pub default_policy: String,
    pub rules: Vec<FirewallRule>,
    pub output: String,
}

// ============================================================================
// Input Validation Helpers
// ============================================================================

/// Validates a port number (`1..=65535`), port range (`start:end` with `1 <= start <= end <= 65535`),
/// or safe service name (e.g. `ssh`, `http`, `https`, `http-alt`).
/// Rejects leading `-`, whitespace, NUL bytes, and shell metacharacters.
pub fn validate_port(port: &str) -> Result<()> {
    if port.is_empty() {
        bail!("port must not be empty");
    }
    if port.len() > 64 {
        bail!("port exceeds maximum length of 64 bytes");
    }
    if port.contains('\0') {
        bail!("port must not contain NUL bytes");
    }
    if port.chars().any(char::is_whitespace) {
        bail!("port must not contain whitespace");
    }
    if port.starts_with('-') {
        bail!("port must not start with '-'");
    }

    if let Some((start_s, end_s)) = port.split_once(':') {
        if end_s.contains(':') {
            bail!("invalid port range '{port}': multiple ':' separators");
        }
        let start = parse_port_u16(start_s)?;
        let end = parse_port_u16(end_s)?;
        if start > end {
            bail!("invalid port range '{port}': start ({start}) > end ({end})");
        }
        return Ok(());
    }

    if port.chars().all(|c| c.is_ascii_digit()) {
        parse_port_u16(port)?;
        return Ok(());
    }

    // Safe service name: starts with ASCII letter, followed by ASCII alphanumeric, '-', or '_'
    let mut chars = port.chars();
    let first = chars.next().unwrap();
    if !first.is_ascii_alphabetic() {
        bail!("invalid port or service name '{port}'");
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_')) {
        bail!("service name '{port}' contains unsupported characters");
    }

    Ok(())
}

fn parse_port_u16(s: &str) -> Result<u16> {
    if s.is_empty() || !s.chars().all(|c| c.is_ascii_digit()) {
        bail!("invalid port number '{s}'");
    }
    let val: u16 = s
        .parse()
        .map_err(|_| anyhow!("port '{s}' is out of range (1..=65535)"))?;
    if val == 0 {
        bail!("port number must be between 1 and 65535");
    }
    Ok(val)
}

/// Validates a protocol (`""`, `"any"`, `"tcp"`, or `"udp"`).
pub fn validate_protocol(proto: &str) -> Result<()> {
    if proto.contains('\0') {
        bail!("protocol must not contain NUL bytes");
    }
    if proto.chars().any(char::is_whitespace) {
        bail!("protocol must not contain whitespace");
    }
    match proto.to_ascii_lowercase().as_str() {
        "" | "any" | "tcp" | "udp" => Ok(()),
        other => bail!("unsupported protocol '{other}'; expected '', 'any', 'tcp', or 'udp'"),
    }
}

/// Validates a firewall rule action (`"allow"`, `"deny"`, or `"reject"`).
pub fn validate_action(action: &str) -> Result<()> {
    if action.contains('\0') {
        bail!("action must not contain NUL bytes");
    }
    if action.chars().any(char::is_whitespace) {
        bail!("action must not contain whitespace");
    }
    match action.to_ascii_lowercase().as_str() {
        "allow" | "deny" | "reject" => Ok(()),
        other => bail!("unsupported action '{other}'; expected 'allow', 'deny', or 'reject'"),
    }
}

/// Validates a source IP filter: `""`, `"any"`, a valid IPv4/IPv6 address, or a valid CIDR (`ip/prefix`).
pub fn validate_from_ip(ip: &str) -> Result<()> {
    if ip.contains('\0') {
        bail!("from_ip must not contain NUL bytes");
    }
    if ip.chars().any(char::is_whitespace) {
        bail!("from_ip must not contain whitespace");
    }
    if ip.is_empty() || ip.eq_ignore_ascii_case("any") {
        return Ok(());
    }
    if ip.starts_with('-') {
        bail!("from_ip must not start with '-'");
    }

    if let Some((addr_part, prefix_part)) = ip.split_once('/') {
        if prefix_part.contains('/') {
            bail!("invalid CIDR '{ip}': multiple '/' separators");
        }
        let addr = IpAddr::from_str(addr_part)
            .map_err(|_| anyhow!("invalid IP address in CIDR '{ip}'"))?;
        if prefix_part.is_empty() || !prefix_part.chars().all(|c| c.is_ascii_digit()) {
            bail!("invalid CIDR prefix length in '{ip}'");
        }
        let prefix: u8 = prefix_part
            .parse()
            .map_err(|_| anyhow!("CIDR prefix out of range in '{ip}'"))?;
        let max_prefix = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > max_prefix {
            bail!("CIDR prefix /{prefix} exceeds maximum /{max_prefix} in '{ip}'");
        }
        return Ok(());
    }

    IpAddr::from_str(ip).map_err(|_| anyhow!("invalid IP address '{ip}'"))?;
    Ok(())
}

/// Validates a firewall rule identifier used for deletion (e.g. ufw rule number,
/// iptables line number, firewalld port/service spec, or firewalld rich rule).
pub fn validate_rule_id(id: &str) -> Result<()> {
    let trimmed = id.trim();
    if trimmed.is_empty() {
        bail!("rule_id must not be empty");
    }
    if id.len() > 512 {
        bail!("rule_id exceeds maximum length of 512 bytes");
    }
    if id.contains('\0') || id.contains('\n') || id.contains('\r') {
        bail!("rule_id must not contain NUL or newline characters");
    }
    if trimmed.starts_with('-') {
        bail!("rule_id must not start with '-'");
    }
    if trimmed
        .chars()
        .any(|c| matches!(c, ';' | '|' | '&' | '`' | '$'))
    {
        bail!("rule_id contains forbidden metacharacters");
    }
    Ok(())
}

/// Validates an optional rule comment.
pub fn validate_comment(comment: &str) -> Result<()> {
    if comment.is_empty() {
        return Ok(());
    }
    if comment.len() > 256 {
        bail!("comment exceeds maximum length of 256 bytes");
    }
    if comment.contains('\0') || comment.contains('\n') || comment.contains('\r') {
        bail!("comment must not contain NUL or newline characters");
    }
    if comment.trim_start().starts_with('-') {
        bail!("comment must not start with '-'");
    }
    Ok(())
}

// ============================================================================
// Output Parsers
// ============================================================================

/// Parses `ufw status verbose` to extract `(enabled, default_policy)`.
pub fn parse_ufw_status_verbose(output: &str) -> (bool, String) {
    let mut enabled = false;
    let mut default_policy = String::new();

    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Status:") {
            enabled = rest.trim().eq_ignore_ascii_case("active");
        } else if let Some(rest) = trimmed.strip_prefix("Default:") {
            default_policy = rest.trim().to_string();
        }
    }

    (enabled, default_policy)
}

/// Parses `ufw status numbered` output into structured `FirewallRule` entries.
///
/// Handles IPv4/IPv6 `(v6)`, `ALLOW IN`, `DENY IN`, `REJECT IN`, `LIMIT IN`,
/// `OUT` / `FWD` variants, custom source CIDRs, and `# comments`.
pub fn parse_ufw_status_numbered(output: &str) -> Vec<FirewallRule> {
    let mut rules = Vec::new();

    for line in output.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('[') {
            continue;
        }
        let Some(bracket_end) = trimmed.find(']') else {
            continue;
        };
        let id = trimmed[1..bracket_end].trim().to_string();
        if id.is_empty() || !id.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }

        let after_bracket = trimmed[bracket_end + 1..].trim();
        let (body, comment) = match after_bracket.split_once('#') {
            Some((b, c)) => (b.trim(), c.trim().to_string()),
            None => (after_bracket, String::new()),
        };

        let Some((to_part, action, direction, from_part)) = split_ufw_rule_columns(body) else {
            continue;
        };

        let (port, protocol) = parse_ufw_to_field(to_part);
        let from_ip = normalize_ufw_from_field(from_part);

        rules.push(FirewallRule {
            id,
            action,
            direction,
            port,
            protocol,
            from_ip,
            raw: trimmed.to_string(),
            comment,
        });
    }

    rules
}

fn split_ufw_rule_columns(body: &str) -> Option<(&str, String, String, &str)> {
    // Check two-word actions first so "ALLOW IN" matches before "ALLOW".
    const ACTION_PATTERNS: &[(&str, &str, &str)] = &[
        ("ALLOW IN", "allow", "in"),
        ("DENY IN", "deny", "in"),
        ("REJECT IN", "reject", "in"),
        ("LIMIT IN", "limit", "in"),
        ("ALLOW OUT", "allow", "out"),
        ("DENY OUT", "deny", "out"),
        ("REJECT OUT", "reject", "out"),
        ("LIMIT OUT", "limit", "out"),
        ("ALLOW FWD", "allow", "fwd"),
        ("DENY FWD", "deny", "fwd"),
        ("REJECT FWD", "reject", "fwd"),
        ("LIMIT FWD", "limit", "fwd"),
        ("ALLOW", "allow", "in"),
        ("DENY", "deny", "in"),
        ("REJECT", "reject", "in"),
        ("LIMIT", "limit", "in"),
    ];

    for &(pattern, action, direction) in ACTION_PATTERNS {
        // Match pattern bounded by whitespace so we don't match inside a service name.
        if let Some(pos) = find_token_phrase(body, pattern) {
            let to_part = body[..pos].trim();
            let from_part = body[pos + pattern.len()..].trim();
            return Some((
                to_part,
                action.to_string(),
                direction.to_string(),
                from_part,
            ));
        }
    }

    None
}

fn find_token_phrase(haystack: &str, needle: &str) -> Option<usize> {
    let mut search_start = 0;
    while let Some(rel) = haystack[search_start..].find(needle) {
        let idx = search_start + rel;
        let before_ok = idx == 0 || haystack[..idx].ends_with(char::is_whitespace);
        let after_idx = idx + needle.len();
        let after_ok =
            after_idx == haystack.len() || haystack[after_idx..].starts_with(char::is_whitespace);
        if before_ok && after_ok {
            return Some(idx);
        }
        search_start = idx + 1;
    }
    None
}

fn parse_ufw_to_field(to_part: &str) -> (String, String) {
    let cleaned = to_part
        .trim()
        .strip_suffix("(v6)")
        .map(str::trim)
        .unwrap_or_else(|| to_part.trim());

    if let Some((port, proto)) = cleaned.rsplit_once('/') {
        let proto_lc = proto.trim().to_ascii_lowercase();
        if matches!(proto_lc.as_str(), "tcp" | "udp") {
            return (port.trim().to_string(), proto_lc);
        }
    }

    (cleaned.to_string(), "any".to_string())
}

fn normalize_ufw_from_field(from_part: &str) -> String {
    let trimmed = from_part.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("anywhere") {
        "any".to_string()
    } else if trimmed.eq_ignore_ascii_case("anywhere (v6)") {
        "any (v6)".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Parses `firewall-cmd --list-all` output into `(default_policy, Vec<FirewallRule>)`.
///
/// Extracts `target:`, `ports:`, `services:`, and indented `rich rules:` entries.
pub fn parse_firewalld_list_all(output: &str) -> (String, Vec<FirewallRule>) {
    let mut default_policy = String::new();
    let mut rules = Vec::new();
    let mut in_rich_rules = false;

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        // Rich rules appear on indented lines following "rich rules:" until the next key or EOF.
        if in_rich_rules {
            if trimmed.starts_with("rule ") {
                rules.push(parse_firewalld_rich_rule(trimmed));
                continue;
            } else if trimmed.contains(':') && !trimmed.starts_with("rule ") {
                in_rich_rules = false;
            }
        }

        if let Some(val) = trimmed.strip_prefix("target:") {
            default_policy = val.trim().to_string();
        } else if let Some(val) = trimmed.strip_prefix("services:") {
            for svc in val.split_whitespace() {
                rules.push(FirewallRule {
                    id: format!("service:{svc}"),
                    action: "allow".to_string(),
                    direction: "in".to_string(),
                    port: svc.to_string(),
                    protocol: "any".to_string(),
                    from_ip: "any".to_string(),
                    raw: format!("service: {svc}"),
                    comment: "service".to_string(),
                });
            }
        } else if let Some(val) = trimmed.strip_prefix("ports:") {
            for port_spec in val.split_whitespace() {
                let (port, proto) = match port_spec.split_once('/') {
                    Some((p, pr)) => (p.to_string(), pr.to_ascii_lowercase()),
                    None => (port_spec.to_string(), "any".to_string()),
                };
                rules.push(FirewallRule {
                    id: port_spec.to_string(),
                    action: "allow".to_string(),
                    direction: "in".to_string(),
                    port,
                    protocol: proto,
                    from_ip: "any".to_string(),
                    raw: format!("port: {port_spec}"),
                    comment: String::new(),
                });
            }
        } else if let Some(val) = trimmed.strip_prefix("rich rules:") {
            in_rich_rules = true;
            let inline = val.trim();
            if inline.starts_with("rule ") {
                rules.push(parse_firewalld_rich_rule(inline));
            }
        }
    }

    (default_policy, rules)
}

fn parse_firewalld_rich_rule(rule_str: &str) -> FirewallRule {
    let from_ip =
        extract_quoted_attr(rule_str, "source address=").unwrap_or_else(|| "any".to_string());
    let port = extract_quoted_attr(rule_str, "port port=")
        .or_else(|| extract_quoted_attr(rule_str, "service name="))
        .unwrap_or_else(|| "any".to_string());
    let protocol = extract_quoted_attr(rule_str, "protocol=")
        .map(|p| p.to_ascii_lowercase())
        .unwrap_or_else(|| "any".to_string());

    let last_token = rule_str.split_whitespace().last().unwrap_or("");
    let action = match last_token {
        "accept" => "allow",
        "drop" => "deny",
        "reject" => "reject",
        other if rule_str.contains(" reject") => {
            let _ = other;
            "reject"
        }
        _ => "allow",
    }
    .to_string();

    FirewallRule {
        id: rule_str.to_string(),
        action,
        direction: "in".to_string(),
        port,
        protocol,
        from_ip,
        raw: rule_str.to_string(),
        comment: "rich rule".to_string(),
    }
}

fn extract_quoted_attr(haystack: &str, key_eq: &str) -> Option<String> {
    let start = haystack.find(key_eq)? + key_eq.len();
    let rest = &haystack[start..];
    if let Some(after_quote) = rest.strip_prefix('"') {
        let end = after_quote.find('"')?;
        Some(after_quote[..end].to_string())
    } else {
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        Some(rest[..end].to_string())
    }
}

/// Parses `iptables -L INPUT -n --line-numbers` output into `(default_policy, Vec<FirewallRule>)`.
pub fn parse_iptables_input_lines(output: &str) -> (String, Vec<FirewallRule>) {
    let mut default_policy = String::new();
    let mut rules = Vec::new();

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix("Chain INPUT") {
            if let Some(pol_start) = rest.find("(policy ") {
                let after = &rest[pol_start + "(policy ".len()..];
                if let Some(pol_end) = after.find(')') {
                    default_policy = after[..pol_end].trim().to_ascii_lowercase();
                }
            }
            continue;
        }

        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() < 5 {
            continue;
        }
        // Rule rows begin with a numeric line number.
        if !parts[0].chars().all(|c| c.is_ascii_digit()) {
            continue;
        }

        let id = parts[0].to_string();
        let target = parts[1];
        let protocol = match parts[2].to_ascii_lowercase().as_str() {
            "all" | "0" => "any".to_string(),
            "6" => "tcp".to_string(),
            "17" => "udp".to_string(),
            other => other.to_string(),
        };

        // Standard iptables output has an `opt` column (usually `--`) at index 3;
        // some nftables variants omit `opt`, putting `source` directly at index 3.
        let (source, extra_start) = if parts.len() >= 6 && looks_like_iptables_opt(parts[3]) {
            (parts[4], 6)
        } else {
            (parts[3], 5)
        };

        let from_ip = if source == "0.0.0.0/0" || source == "::/0" {
            "any".to_string()
        } else {
            source.to_string()
        };

        let extra_tokens = if extra_start < parts.len() {
            &parts[extra_start..]
        } else {
            &[]
        };

        let port = extract_iptables_dport(extra_tokens);
        let comment = extract_iptables_comment(trimmed);
        let action = match target {
            "ACCEPT" => "allow".to_string(),
            "DROP" => "deny".to_string(),
            "REJECT" => "reject".to_string(),
            other => other.to_ascii_lowercase(),
        };

        rules.push(FirewallRule {
            id,
            action,
            direction: "in".to_string(),
            port,
            protocol,
            from_ip,
            raw: trimmed.to_string(),
            comment,
        });
    }

    (default_policy, rules)
}

fn looks_like_iptables_opt(tok: &str) -> bool {
    tok == "--" || (tok.starts_with('-') && !tok.contains('.') && !tok.contains(':'))
}

fn extract_iptables_dport(tokens: &[&str]) -> String {
    for (i, tok) in tokens.iter().enumerate() {
        if let Some(p) = tok.strip_prefix("dpt:") {
            return p.to_string();
        }
        if let Some(p) = tok.strip_prefix("dpts:") {
            return p.to_string();
        }
        if *tok == "dports" {
            if let Some(next) = tokens.get(i + 1) {
                return (*next).to_string();
            }
        }
    }
    "any".to_string()
}

fn extract_iptables_comment(line: &str) -> String {
    if let Some(start) = line.find("/*") {
        let rest = &line[start + 2..];
        if let Some(end) = rest.find("*/") {
            return rest[..end].trim().to_string();
        }
    }
    String::new()
}

// ============================================================================
// Command Execution & Backend Detection
// ============================================================================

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

fn truncate_output(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_string();
    }
    let mut start = input.len() - max_bytes;
    while start < input.len() && !input.is_char_boundary(start) {
        start += 1;
    }
    input[start..].to_string()
}

/// Resolves a firewall binary name, checking `PATH` first and falling back to `/usr/sbin` / `/sbin` on Unix.
fn resolve_binary(program: &str) -> String {
    if Command::new(program).arg("--version").output().is_ok() {
        return program.to_string();
    }
    #[cfg(unix)]
    {
        for dir in ["/usr/sbin", "/sbin", "/usr/bin", "/bin"] {
            let candidate = format!("{dir}/{program}");
            if std::path::Path::new(&candidate).exists() {
                return candidate;
            }
        }
    }
    program.to_string()
}

fn binary_available(program: &str) -> bool {
    let bin = resolve_binary(program);
    Command::new(&bin).arg("--version").output().is_ok()
}

fn run_cmd(program: &str, args: &[&str]) -> Result<(bool, String, String)> {
    let bin = resolve_binary(program);
    let output = Command::new(&bin)
        .args(args)
        .output()
        .with_context(|| format!("failed to spawn '{program}'"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let combined = combine_output(&output.stdout, &output.stderr);
    Ok((output.status.success(), stdout, combined))
}

fn is_ufw_active() -> bool {
    run_cmd("ufw", &["status"])
        .map(|(ok, stdout, _)| ok && parse_ufw_status_verbose(&stdout).0)
        .unwrap_or(false)
}

fn is_firewalld_active() -> bool {
    run_cmd("firewall-cmd", &["--state"])
        .map(|(ok, stdout, _)| ok && stdout.trim().eq_ignore_ascii_case("running"))
        .unwrap_or(false)
}

fn is_iptables_active() -> bool {
    run_cmd("iptables", &["-L", "INPUT", "-n", "--line-numbers"])
        .map(|(ok, stdout, _)| {
            if !ok {
                return false;
            }
            let (policy, rules) = parse_iptables_input_lines(&stdout);
            !rules.is_empty() || matches!(policy.as_str(), "drop" | "reject")
        })
        .unwrap_or(false)
}

/// Detects or validates the requested firewall backend (`"auto"`, `""`, `"ufw"`, `"firewalld"`, `"iptables"`).
///
/// For `"auto"` / `""`, probes `ufw` -> `firewalld` (`firewall-cmd`) -> `iptables`,
/// preferring an active backend if multiple are installed, otherwise the first installed backend.
pub fn detect_backend(requested: &str) -> Result<String> {
    let req = requested.trim().to_ascii_lowercase();
    match req.as_str() {
        "" | "auto" => {
            type BackendCandidate<'a> = (&'a str, &'a str, fn() -> bool);
            let candidates: [BackendCandidate<'_>; 3] = [
                ("ufw", "ufw", is_ufw_active),
                ("firewalld", "firewall-cmd", is_firewalld_active),
                ("iptables", "iptables", is_iptables_active),
            ];

            let mut first_installed: Option<&str> = None;
            for (name, bin, is_active) in candidates {
                if binary_available(bin) {
                    if first_installed.is_none() {
                        first_installed = Some(name);
                    }
                    if is_active() {
                        return Ok(name.to_string());
                    }
                }
            }

            if let Some(installed) = first_installed {
                Ok(installed.to_string())
            } else {
                bail!("no supported firewall backend (ufw, firewalld, iptables) is installed on this host")
            }
        }
        "ufw" => {
            if binary_available("ufw") {
                Ok("ufw".to_string())
            } else {
                bail!("requested firewall backend 'ufw' is not installed on this host")
            }
        }
        "firewalld" => {
            if binary_available("firewall-cmd") {
                Ok("firewalld".to_string())
            } else {
                bail!("requested firewall backend 'firewalld' (firewall-cmd) is not installed on this host")
            }
        }
        "iptables" => {
            if binary_available("iptables") {
                Ok("iptables".to_string())
            } else {
                bail!("requested firewall backend 'iptables' is not installed on this host")
            }
        }
        other => {
            bail!("unsupported firewall backend '{other}'; expected 'auto', 'ufw', 'firewalld', or 'iptables'")
        }
    }
}

// ============================================================================
// Status Fetching per Backend
// ============================================================================

fn fetch_status(backend: &str) -> Result<FirewallResult> {
    match backend {
        "ufw" => {
            let (ok_v, stdout_v, combined_v) = run_cmd("ufw", &["status", "verbose"])?;
            if !ok_v {
                bail!(
                    "'ufw status verbose' failed: {}",
                    truncate_output(combined_v.trim(), 4096)
                );
            }
            let (enabled, default_policy) = parse_ufw_status_verbose(&stdout_v);

            let (ok_n, stdout_n, combined_n) = run_cmd("ufw", &["status", "numbered"])?;
            if !ok_n {
                bail!(
                    "'ufw status numbered' failed: {}",
                    truncate_output(combined_n.trim(), 4096)
                );
            }
            let rules = parse_ufw_status_numbered(&stdout_n);

            Ok(FirewallResult {
                backend: "ufw".to_string(),
                enabled,
                default_policy,
                rules,
                output: truncate_output(&combined_v, MAX_FIREWALL_OUTPUT_BYTES),
            })
        }
        "firewalld" => {
            let (ok_state, stdout_state, combined_state) = run_cmd("firewall-cmd", &["--state"])?;
            let enabled = ok_state && stdout_state.trim().eq_ignore_ascii_case("running");

            if !enabled {
                return Ok(FirewallResult {
                    backend: "firewalld".to_string(),
                    enabled: false,
                    default_policy: String::new(),
                    rules: Vec::new(),
                    output: truncate_output(&combined_state, MAX_FIREWALL_OUTPUT_BYTES),
                });
            }

            let (ok_list, stdout_list, combined_list) = run_cmd("firewall-cmd", &["--list-all"])?;
            if !ok_list {
                bail!(
                    "'firewall-cmd --list-all' failed: {}",
                    truncate_output(combined_list.trim(), 4096)
                );
            }
            let (default_policy, rules) = parse_firewalld_list_all(&stdout_list);

            Ok(FirewallResult {
                backend: "firewalld".to_string(),
                enabled: true,
                default_policy,
                rules,
                output: truncate_output(&combined_list, MAX_FIREWALL_OUTPUT_BYTES),
            })
        }
        "iptables" => {
            let (ok, stdout, combined) =
                run_cmd("iptables", &["-L", "INPUT", "-n", "--line-numbers"])?;
            if !ok {
                bail!(
                    "'iptables -L INPUT -n --line-numbers' failed: {}",
                    truncate_output(combined.trim(), 4096)
                );
            }
            let (default_policy, rules) = parse_iptables_input_lines(&stdout);
            let enabled = !rules.is_empty() || matches!(default_policy.as_str(), "drop" | "reject");

            Ok(FirewallResult {
                backend: "iptables".to_string(),
                enabled,
                default_policy,
                rules,
                output: truncate_output(&combined, MAX_FIREWALL_OUTPUT_BYTES),
            })
        }
        other => bail!("unsupported firewall backend '{other}'"),
    }
}

// ============================================================================
// Command Builders (pure helpers for testability)
// ============================================================================

fn build_ufw_add_args(
    action: &str,
    port: &str,
    protocol: &str,
    from_ip: &str,
    comment: &str,
) -> Vec<String> {
    let action_lc = action.to_ascii_lowercase();
    let proto_lc = protocol.to_ascii_lowercase();
    let has_proto = matches!(proto_lc.as_str(), "tcp" | "udp");
    let has_from = !from_ip.is_empty() && !from_ip.eq_ignore_ascii_case("any");

    let mut args = vec![action_lc];
    if has_from {
        args.push("from".to_string());
        args.push(from_ip.to_string());
        args.push("to".to_string());
        args.push("any".to_string());
        args.push("port".to_string());
        args.push(port.to_string());
        if has_proto {
            args.push("proto".to_string());
            args.push(proto_lc);
        }
    } else if has_proto {
        args.push(format!("{port}/{proto_lc}"));
    } else {
        args.push(port.to_string());
    }

    if !comment.is_empty() {
        args.push("comment".to_string());
        args.push(comment.to_string());
    }

    args
}

fn build_firewalld_add_args(
    action: &str,
    port: &str,
    protocol: &str,
    from_ip: &str,
) -> Vec<String> {
    let action_lc = action.to_ascii_lowercase();
    let proto_lc = protocol.to_ascii_lowercase();
    let fw_proto = match proto_lc.as_str() {
        "udp" => "udp",
        _ => "tcp",
    };
    let has_from = !from_ip.is_empty() && !from_ip.eq_ignore_ascii_case("any");
    let is_service = port.chars().next().is_some_and(|c| c.is_ascii_alphabetic());
    let fw_port = port.replace(':', "-");

    if !has_from && action_lc == "allow" {
        if is_service {
            return vec!["--permanent".to_string(), format!("--add-service={port}")];
        }
        return vec![
            "--permanent".to_string(),
            format!("--add-port={fw_port}/{fw_proto}"),
        ];
    }

    // Use a rich rule when source IP filtering or deny/reject is requested.
    let family = if from_ip.contains(':') {
        "ipv6"
    } else {
        "ipv4"
    };
    let mut rule = format!("rule family=\"{family}\"");
    if has_from {
        rule.push_str(&format!(" source address=\"{from_ip}\""));
    }
    if is_service {
        rule.push_str(&format!(" service name=\"{port}\""));
    } else {
        rule.push_str(&format!(" port port=\"{fw_port}\" protocol=\"{fw_proto}\""));
    }
    let fw_action = match action_lc.as_str() {
        "allow" => "accept",
        "deny" => "drop",
        "reject" => "reject",
        _ => "drop",
    };
    rule.push_str(&format!(" {fw_action}"));

    vec!["--permanent".to_string(), format!("--add-rich-rule={rule}")]
}

fn build_iptables_add_args(
    action: &str,
    port: &str,
    protocol: &str,
    from_ip: &str,
    comment: &str,
) -> Vec<String> {
    let target = match action.to_ascii_lowercase().as_str() {
        "allow" => "ACCEPT",
        "deny" => "DROP",
        "reject" => "REJECT",
        _ => "DROP",
    };
    let proto_lc = protocol.to_ascii_lowercase();
    let has_from = !from_ip.is_empty() && !from_ip.eq_ignore_ascii_case("any");

    let mut args = vec!["-A".to_string(), "INPUT".to_string()];
    if has_from {
        args.push("-s".to_string());
        args.push(from_ip.to_string());
    }
    if !port.is_empty() {
        let ipt_proto = match proto_lc.as_str() {
            "udp" => "udp",
            _ => "tcp",
        };
        args.push("-p".to_string());
        args.push(ipt_proto.to_string());
        args.push("--dport".to_string());
        args.push(port.to_string());
    } else if matches!(proto_lc.as_str(), "tcp" | "udp") {
        args.push("-p".to_string());
        args.push(proto_lc);
    }

    if !comment.is_empty() {
        args.push("-m".to_string());
        args.push("comment".to_string());
        args.push("--comment".to_string());
        args.push(comment.to_string());
    }

    args.push("-j".to_string());
    args.push(target.to_string());
    args
}

// ============================================================================
// Main Dispatcher
// ============================================================================

/// Executes a `FirewallCommand` (`status`, `enable`, `disable`, `add_rule`, `delete_rule`, `reload`)
/// across `ufw`, `firewalld`, or `iptables` (with auto-detection).
///
/// After every mutating operation, fresh status is fetched so the returned `FirewallResult`
/// always reflects the updated `enabled`, `default_policy`, and `rules`.
pub fn run_firewall_command(cmd: &FirewallCommand) -> Result<FirewallResult> {
    let op = cmd.operation.trim().to_ascii_lowercase();

    // Validate operation and parameters upfront before probing host binaries.
    match op.as_str() {
        "status" | "enable" | "disable" | "reload" => {}
        "add_rule" => {
            validate_port(&cmd.port)?;
            validate_protocol(&cmd.protocol)?;
            validate_action(&cmd.action)?;
            validate_from_ip(&cmd.from_ip)?;
            validate_comment(&cmd.comment)?;
        }
        "delete_rule" => {
            validate_rule_id(&cmd.rule_id)?;
        }
        other => {
            bail!(
                "unsupported firewall operation '{other}'; expected 'status', 'enable', 'disable', 'add_rule', 'delete_rule', or 'reload'"
            );
        }
    }

    let backend = detect_backend(&cmd.backend)?;

    if op == "status" {
        return fetch_status(&backend);
    }

    let mutation_output = match op.as_str() {
        "enable" => match backend.as_str() {
            "ufw" => {
                let (ok, _out, combined) = run_cmd("ufw", &["--force", "enable"])?;
                if !ok {
                    bail!(
                        "'ufw --force enable' failed: {}",
                        truncate_output(combined.trim(), 4096)
                    );
                }
                combined
            }
            "firewalld" => {
                let (ok, _out, combined) = run_cmd("systemctl", &["enable", "--now", "firewalld"])?;
                if !ok {
                    bail!(
                        "'systemctl enable --now firewalld' failed: {}",
                        truncate_output(combined.trim(), 4096)
                    );
                }
                combined
            }
            "iptables" => {
                // Ensure loopback and established/related rules exist so iptables transitions
                // cleanly to ACTIVE without cutting off SSH or the agent connection.
                let mut logs = Vec::new();
                for check_and_add in [
                    vec!["-i", "lo", "-j", "ACCEPT"],
                    vec![
                        "-m",
                        "conntrack",
                        "--ctstate",
                        "ESTABLISHED,RELATED",
                        "-j",
                        "ACCEPT",
                    ],
                ] {
                    let mut check_args = vec!["-C", "INPUT"];
                    check_args.extend_from_slice(&check_and_add);
                    let (exists, _, _) = run_cmd("iptables", &check_args)?;
                    if !exists {
                        let mut add_args = vec!["-A", "INPUT"];
                        add_args.extend_from_slice(&check_and_add);
                        let (ok, _out, combined) = run_cmd("iptables", &add_args)?;
                        if !ok {
                            bail!(
                                "'iptables {}' failed: {}",
                                add_args.join(" "),
                                truncate_output(combined.trim(), 4096)
                            );
                        }
                        if !combined.trim().is_empty() {
                            logs.push(combined.trim().to_string());
                        }
                    }
                }
                if logs.is_empty() {
                    "iptables INPUT chain enabled (loopback + established traffic allowed)"
                        .to_string()
                } else {
                    logs.join("\n")
                }
            }
            _ => unreachable!(),
        },
        "disable" => match backend.as_str() {
            "ufw" => {
                let (ok, _out, combined) = run_cmd("ufw", &["--force", "disable"])?;
                if !ok {
                    bail!(
                        "'ufw --force disable' failed: {}",
                        truncate_output(combined.trim(), 4096)
                    );
                }
                combined
            }
            "firewalld" => {
                let (ok, _out, combined) = run_cmd("systemctl", &["stop", "firewalld"])?;
                if !ok {
                    bail!(
                        "'systemctl stop firewalld' failed: {}",
                        truncate_output(combined.trim(), 4096)
                    );
                }
                combined
            }
            "iptables" => {
                let (ok_p, _out_p, combined_p) = run_cmd("iptables", &["-P", "INPUT", "ACCEPT"])?;
                if !ok_p {
                    bail!(
                        "'iptables -P INPUT ACCEPT' failed: {}",
                        truncate_output(combined_p.trim(), 4096)
                    );
                }
                let (ok_f, _out_f, combined_f) = run_cmd("iptables", &["-F", "INPUT"])?;
                if !ok_f {
                    bail!(
                        "'iptables -F INPUT' failed: {}",
                        truncate_output(combined_f.trim(), 4096)
                    );
                }
                format!("{}\n{}", combined_p.trim(), combined_f.trim())
                    .trim()
                    .to_string()
            }
            _ => unreachable!(),
        },
        "add_rule" => match backend.as_str() {
            "ufw" => {
                let args = build_ufw_add_args(
                    &cmd.action,
                    &cmd.port,
                    &cmd.protocol,
                    &cmd.from_ip,
                    &cmd.comment,
                );
                let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
                let (ok, _out, combined) = run_cmd("ufw", &arg_refs)?;
                if !ok {
                    bail!(
                        "'ufw {}' failed: {}",
                        args.join(" "),
                        truncate_output(combined.trim(), 4096)
                    );
                }
                combined
            }
            "firewalld" => {
                let args =
                    build_firewalld_add_args(&cmd.action, &cmd.port, &cmd.protocol, &cmd.from_ip);
                let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
                let (ok, _out, combined) = run_cmd("firewall-cmd", &arg_refs)?;
                if !ok {
                    bail!(
                        "'firewall-cmd {}' failed: {}",
                        args.join(" "),
                        truncate_output(combined.trim(), 4096)
                    );
                }
                let (ok_r, _out_r, combined_r) = run_cmd("firewall-cmd", &["--reload"])?;
                if !ok_r {
                    bail!(
                        "'firewall-cmd --reload' failed after add_rule: {}",
                        truncate_output(combined_r.trim(), 4096)
                    );
                }
                format!("{}\n{}", combined.trim(), combined_r.trim())
            }
            "iptables" => {
                let args = build_iptables_add_args(
                    &cmd.action,
                    &cmd.port,
                    &cmd.protocol,
                    &cmd.from_ip,
                    &cmd.comment,
                );
                let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
                let (ok, _out, combined) = run_cmd("iptables", &arg_refs)?;
                if !ok {
                    bail!(
                        "'iptables {}' failed: {}",
                        args.join(" "),
                        truncate_output(combined.trim(), 4096)
                    );
                }
                combined
            }
            _ => unreachable!(),
        },
        "delete_rule" => {
            let rule_id = cmd.rule_id.trim();
            match backend.as_str() {
                "ufw" => {
                    let (ok, _out, combined) = run_cmd("ufw", &["--force", "delete", rule_id])?;
                    if !ok {
                        bail!(
                            "'ufw --force delete {rule_id}' failed: {}",
                            truncate_output(combined.trim(), 4096)
                        );
                    }
                    combined
                }
                "firewalld" => {
                    let remove_arg = if let Some(svc) = rule_id.strip_prefix("service:") {
                        format!("--remove-service={svc}")
                    } else if rule_id.starts_with("rule ") {
                        format!("--remove-rich-rule={rule_id}")
                    } else {
                        format!("--remove-port={rule_id}")
                    };
                    let (ok, _out, combined) =
                        run_cmd("firewall-cmd", &["--permanent", &remove_arg])?;
                    if !ok {
                        bail!(
                            "'firewall-cmd --permanent {remove_arg}' failed: {}",
                            truncate_output(combined.trim(), 4096)
                        );
                    }
                    let (ok_r, _out_r, combined_r) = run_cmd("firewall-cmd", &["--reload"])?;
                    if !ok_r {
                        bail!(
                            "'firewall-cmd --reload' failed after delete_rule: {}",
                            truncate_output(combined_r.trim(), 4096)
                        );
                    }
                    format!("{}\n{}", combined.trim(), combined_r.trim())
                }
                "iptables" => {
                    let (ok, _out, combined) = run_cmd("iptables", &["-D", "INPUT", rule_id])?;
                    if !ok {
                        bail!(
                            "'iptables -D INPUT {rule_id}' failed: {}",
                            truncate_output(combined.trim(), 4096)
                        );
                    }
                    combined
                }
                _ => unreachable!(),
            }
        }
        "reload" => match backend.as_str() {
            "ufw" => {
                let (ok, _out, combined) = run_cmd("ufw", &["reload"])?;
                if !ok {
                    bail!(
                        "'ufw reload' failed: {}",
                        truncate_output(combined.trim(), 4096)
                    );
                }
                combined
            }
            "firewalld" => {
                let (ok, _out, combined) = run_cmd("firewall-cmd", &["--reload"])?;
                if !ok {
                    bail!(
                        "'firewall-cmd --reload' failed: {}",
                        truncate_output(combined.trim(), 4096)
                    );
                }
                combined
            }
            "iptables" => "iptables rules are applied immediately via kernel netfilter".to_string(),
            _ => unreachable!(),
        },
        _ => unreachable!(),
    };

    // Always refresh status after a mutating operation so the caller gets up-to-date state.
    let mut status = fetch_status(&backend)?;
    if !mutation_output.trim().is_empty() {
        status.output = truncate_output(mutation_output.trim(), MAX_FIREWALL_OUTPUT_BYTES);
    }
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ufw_status_verbose_extracts_state_and_policy() {
        let active_sample = "\
Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip
";
        let (enabled, policy) = parse_ufw_status_verbose(active_sample);
        assert!(enabled);
        assert_eq!(
            policy,
            "deny (incoming), allow (outgoing), disabled (routed)"
        );

        let inactive_sample = "Status: inactive\n";
        let (enabled, policy) = parse_ufw_status_verbose(inactive_sample);
        assert!(!enabled);
        assert_eq!(policy, "");
    }

    #[test]
    fn parse_ufw_status_numbered_handles_comments_ipv6_actions_and_cidrs() {
        let sample = "\
Status: active

     To                         Action      From
     --                         ------      ----
[ 1] 22/tcp                     ALLOW IN    Anywhere
[ 2] 80/tcp                     ALLOW IN    Anywhere                   # Allow HTTP
[ 3] 443/tcp                    ALLOW IN    10.0.0.0/8                 # Internal HTTPS
[ 4] 8080/tcp                   DENY IN     192.168.1.50
[ 5] 22/tcp (v6)                ALLOW IN    Anywhere (v6)
[ 6] 6000:6010/udp              REJECT IN   172.16.0.0/12              # Media range
[ 7] 53                         ALLOW IN    Anywhere
[ 8] Anywhere                   DENY OUT    198.51.100.1
";

        let rules = parse_ufw_status_numbered(sample);
        assert_eq!(rules.len(), 8);

        assert_eq!(rules[0].id, "1");
        assert_eq!(rules[0].port, "22");
        assert_eq!(rules[0].protocol, "tcp");
        assert_eq!(rules[0].action, "allow");
        assert_eq!(rules[0].direction, "in");
        assert_eq!(rules[0].from_ip, "any");
        assert_eq!(rules[0].comment, "");

        assert_eq!(rules[1].id, "2");
        assert_eq!(rules[1].port, "80");
        assert_eq!(rules[1].protocol, "tcp");
        assert_eq!(rules[1].action, "allow");
        assert_eq!(rules[1].from_ip, "any");
        assert_eq!(rules[1].comment, "Allow HTTP");

        assert_eq!(rules[2].id, "3");
        assert_eq!(rules[2].port, "443");
        assert_eq!(rules[2].protocol, "tcp");
        assert_eq!(rules[2].action, "allow");
        assert_eq!(rules[2].from_ip, "10.0.0.0/8");
        assert_eq!(rules[2].comment, "Internal HTTPS");

        assert_eq!(rules[3].id, "4");
        assert_eq!(rules[3].port, "8080");
        assert_eq!(rules[3].protocol, "tcp");
        assert_eq!(rules[3].action, "deny");
        assert_eq!(rules[3].direction, "in");
        assert_eq!(rules[3].from_ip, "192.168.1.50");

        assert_eq!(rules[4].id, "5");
        assert_eq!(rules[4].port, "22");
        assert_eq!(rules[4].protocol, "tcp");
        assert_eq!(rules[4].action, "allow");
        assert_eq!(rules[4].from_ip, "any (v6)");
        assert!(rules[4].raw.contains("(v6)"));

        assert_eq!(rules[5].id, "6");
        assert_eq!(rules[5].port, "6000:6010");
        assert_eq!(rules[5].protocol, "udp");
        assert_eq!(rules[5].action, "reject");
        assert_eq!(rules[5].from_ip, "172.16.0.0/12");
        assert_eq!(rules[5].comment, "Media range");

        assert_eq!(rules[6].id, "7");
        assert_eq!(rules[6].port, "53");
        assert_eq!(rules[6].protocol, "any");

        assert_eq!(rules[7].id, "8");
        assert_eq!(rules[7].action, "deny");
        assert_eq!(rules[7].direction, "out");
        assert_eq!(rules[7].from_ip, "198.51.100.1");
    }

    #[test]
    fn parse_firewalld_list_all_parses_ports_services_and_rich_rules() {
        let sample = "\
public (active)
  target: default
  icmp-block-inversion: no
  interfaces: eth0
  sources:
  services: cockpit ssh https
  ports: 8080/tcp 9090/udp 6000-6010/tcp
  protocols:
  forward: yes
  masquerade: no
  forward-ports:
  source-ports:
  icmp-blocks:
  rich rules:
        rule family=\"ipv4\" source address=\"10.0.0.0/8\" port port=\"5432\" protocol=\"tcp\" accept
        rule family=\"ipv4\" source address=\"192.168.1.100\" port port=\"22\" protocol=\"tcp\" drop
        rule family=\"ipv6\" source address=\"2001:db8::/32\" port port=\"443\" protocol=\"tcp\" reject
";

        let (policy, rules) = parse_firewalld_list_all(sample);
        assert_eq!(policy, "default");
        assert_eq!(rules.len(), 9);

        // Services
        assert_eq!(rules[0].id, "service:cockpit");
        assert_eq!(rules[0].port, "cockpit");
        assert_eq!(rules[0].action, "allow");
        assert_eq!(rules[1].id, "service:ssh");
        assert_eq!(rules[2].id, "service:https");

        // Ports
        assert_eq!(rules[3].id, "8080/tcp");
        assert_eq!(rules[3].port, "8080");
        assert_eq!(rules[3].protocol, "tcp");
        assert_eq!(rules[3].action, "allow");
        assert_eq!(rules[3].from_ip, "any");

        assert_eq!(rules[4].id, "9090/udp");
        assert_eq!(rules[4].port, "9090");
        assert_eq!(rules[4].protocol, "udp");

        assert_eq!(rules[5].id, "6000-6010/tcp");
        assert_eq!(rules[5].port, "6000-6010");
        assert_eq!(rules[5].protocol, "tcp");

        // Rich rules
        assert_eq!(rules[6].action, "allow");
        assert_eq!(rules[6].from_ip, "10.0.0.0/8");
        assert_eq!(rules[6].port, "5432");
        assert_eq!(rules[6].protocol, "tcp");
        assert!(rules[6].id.starts_with("rule family=\"ipv4\""));

        assert_eq!(rules[7].action, "deny");
        assert_eq!(rules[7].from_ip, "192.168.1.100");
        assert_eq!(rules[7].port, "22");
        assert_eq!(rules[7].protocol, "tcp");

        assert_eq!(rules[8].action, "reject");
        assert_eq!(rules[8].from_ip, "2001:db8::/32");
        assert_eq!(rules[8].port, "443");
        assert_eq!(rules[8].protocol, "tcp");
    }

    #[test]
    fn parse_iptables_input_lines_parses_policy_and_numbered_rules() {
        let sample = "\
Chain INPUT (policy DROP)
num  target     prot opt source               destination
1    ACCEPT     all  --  0.0.0.0/0            0.0.0.0/0            state RELATED,ESTABLISHED
2    ACCEPT     tcp  --  0.0.0.0/0            0.0.0.0/0            tcp dpt:22
3    ACCEPT     tcp  --  10.0.0.0/8           0.0.0.0/0            tcp dpt:443 /* internal https */
4    DROP       tcp  --  192.168.1.50         0.0.0.0/0            tcp dpt:8080
5    REJECT     udp  --  172.16.0.0/12        0.0.0.0/0            udp dpts:6000:6010 reject-with icmp-port-unreachable
";

        let (policy, rules) = parse_iptables_input_lines(sample);
        assert_eq!(policy, "drop");
        assert_eq!(rules.len(), 5);

        assert_eq!(rules[0].id, "1");
        assert_eq!(rules[0].action, "allow");
        assert_eq!(rules[0].protocol, "any");
        assert_eq!(rules[0].from_ip, "any");
        assert_eq!(rules[0].port, "any");

        assert_eq!(rules[1].id, "2");
        assert_eq!(rules[1].action, "allow");
        assert_eq!(rules[1].protocol, "tcp");
        assert_eq!(rules[1].from_ip, "any");
        assert_eq!(rules[1].port, "22");

        assert_eq!(rules[2].id, "3");
        assert_eq!(rules[2].action, "allow");
        assert_eq!(rules[2].protocol, "tcp");
        assert_eq!(rules[2].from_ip, "10.0.0.0/8");
        assert_eq!(rules[2].port, "443");
        assert_eq!(rules[2].comment, "internal https");

        assert_eq!(rules[3].id, "4");
        assert_eq!(rules[3].action, "deny");
        assert_eq!(rules[3].protocol, "tcp");
        assert_eq!(rules[3].from_ip, "192.168.1.50");
        assert_eq!(rules[3].port, "8080");

        assert_eq!(rules[4].id, "5");
        assert_eq!(rules[4].action, "reject");
        assert_eq!(rules[4].protocol, "udp");
        assert_eq!(rules[4].from_ip, "172.16.0.0/12");
        assert_eq!(rules[4].port, "6000:6010");
    }

    #[test]
    fn validate_port_accepts_valid_and_rejects_injection() {
        assert!(validate_port("22").is_ok());
        assert!(validate_port("1").is_ok());
        assert!(validate_port("65535").is_ok());
        assert!(validate_port("8000:8080").is_ok());
        assert!(validate_port("ssh").is_ok());
        assert!(validate_port("http").is_ok());
        assert!(validate_port("https").is_ok());
        assert!(validate_port("http-alt").is_ok());

        // Invalid / injection attempts
        assert!(validate_port("").is_err());
        assert!(validate_port("0").is_err());
        assert!(validate_port("65536").is_err());
        assert!(validate_port("8080:8000").is_err());
        assert!(validate_port("80:90:100").is_err());
        assert!(validate_port("-p").is_err());
        assert!(validate_port("--force").is_err());
        assert!(validate_port("80; rm -rf /").is_err());
        assert!(validate_port("80\0tcp").is_err());
        assert!(validate_port("80/tcp").is_err());
        assert!(validate_port("ssh $(id)").is_err());
        assert!(validate_port("80 443").is_err());
    }

    #[test]
    fn validate_protocol_accepts_valid_and_rejects_invalid() {
        assert!(validate_protocol("").is_ok());
        assert!(validate_protocol("any").is_ok());
        assert!(validate_protocol("tcp").is_ok());
        assert!(validate_protocol("udp").is_ok());
        assert!(validate_protocol("TCP").is_ok());

        assert!(validate_protocol("icmp").is_err());
        assert!(validate_protocol("tcp;id").is_err());
        assert!(validate_protocol("-p").is_err());
        assert!(validate_protocol("tcp\0").is_err());
        assert!(validate_protocol("tcp udp").is_err());
    }

    #[test]
    fn validate_action_accepts_valid_and_rejects_invalid() {
        assert!(validate_action("allow").is_ok());
        assert!(validate_action("deny").is_ok());
        assert!(validate_action("reject").is_ok());
        assert!(validate_action("ALLOW").is_ok());

        assert!(validate_action("").is_err());
        assert!(validate_action("accept").is_err());
        assert!(validate_action("drop").is_err());
        assert!(validate_action("--force").is_err());
        assert!(validate_action("allow; reboot").is_err());
        assert!(validate_action("allow\0").is_err());
    }

    #[test]
    fn validate_from_ip_accepts_valid_and_rejects_invalid() {
        assert!(validate_from_ip("").is_ok());
        assert!(validate_from_ip("any").is_ok());
        assert!(validate_from_ip("ANY").is_ok());
        assert!(validate_from_ip("10.0.0.1").is_ok());
        assert!(validate_from_ip("192.168.1.0/24").is_ok());
        assert!(validate_from_ip("0.0.0.0/0").is_ok());
        assert!(validate_from_ip("2001:db8::1").is_ok());
        assert!(validate_from_ip("2001:db8::/32").is_ok());
        assert!(validate_from_ip("::1/128").is_ok());

        // Invalid / injection attempts
        assert!(validate_from_ip("999.999.999.999").is_err());
        assert!(validate_from_ip("10.0.0.0/33").is_err());
        assert!(validate_from_ip("2001:db8::/129").is_err());
        assert!(validate_from_ip("10.0.0.1/24/8").is_err());
        assert!(validate_from_ip("-s 10.0.0.1").is_err());
        assert!(validate_from_ip("10.0.0.1;whoami").is_err());
        assert!(validate_from_ip("10.0.0.1\0").is_err());
        assert!(validate_from_ip("10.0.0.1 ").is_err());
    }

    #[test]
    fn validate_rule_id_accepts_valid_and_rejects_injection() {
        assert!(validate_rule_id("1").is_ok());
        assert!(validate_rule_id("8080/tcp").is_ok());
        assert!(validate_rule_id("service:http").is_ok());
        assert!(validate_rule_id(
            "rule family=\"ipv4\" source address=\"10.0.0.0/8\" port port=\"5432\" protocol=\"tcp\" accept"
        )
        .is_ok());

        assert!(validate_rule_id("").is_err());
        assert!(validate_rule_id("   ").is_err());
        assert!(validate_rule_id("--force").is_err());
        assert!(validate_rule_id("1; rm -rf /").is_err());
        assert!(validate_rule_id("1 | cat /etc/shadow").is_err());
        assert!(validate_rule_id("1\n2").is_err());
        assert!(validate_rule_id("1\0").is_err());
    }

    #[test]
    fn command_builders_produce_expected_arguments() {
        assert_eq!(
            build_ufw_add_args("allow", "80", "tcp", "", "Allow HTTP"),
            vec!["allow", "80/tcp", "comment", "Allow HTTP"]
        );
        assert_eq!(
            build_ufw_add_args("deny", "8080", "tcp", "10.0.0.0/8", ""),
            vec![
                "deny",
                "from",
                "10.0.0.0/8",
                "to",
                "any",
                "port",
                "8080",
                "proto",
                "tcp"
            ]
        );

        assert_eq!(
            build_firewalld_add_args("allow", "8080", "tcp", ""),
            vec!["--permanent", "--add-port=8080/tcp"]
        );
        assert_eq!(
            build_firewalld_add_args("deny", "22", "tcp", "192.168.1.50"),
            vec![
                "--permanent",
                "--add-rich-rule=rule family=\"ipv4\" source address=\"192.168.1.50\" port port=\"22\" protocol=\"tcp\" drop"
            ]
        );

        assert_eq!(
            build_iptables_add_args("allow", "443", "tcp", "10.0.0.0/8", "https"),
            vec![
                "-A",
                "INPUT",
                "-s",
                "10.0.0.0/8",
                "-p",
                "tcp",
                "--dport",
                "443",
                "-m",
                "comment",
                "--comment",
                "https",
                "-j",
                "ACCEPT"
            ]
        );
    }

    #[test]
    fn run_firewall_command_rejects_invalid_operation_and_inputs_upfront() {
        let bad_op = FirewallCommand {
            operation: "flush_all".to_string(),
            backend: "auto".to_string(),
            ..Default::default()
        };
        let err = run_firewall_command(&bad_op).unwrap_err();
        assert!(err.to_string().contains("unsupported firewall operation"));

        let bad_port = FirewallCommand {
            operation: "add_rule".to_string(),
            backend: "auto".to_string(),
            port: "80;evil".to_string(),
            protocol: "tcp".to_string(),
            action: "allow".to_string(),
            ..Default::default()
        };
        assert!(run_firewall_command(&bad_port).is_err());

        let bad_delete = FirewallCommand {
            operation: "delete_rule".to_string(),
            backend: "auto".to_string(),
            rule_id: "--all".to_string(),
            ..Default::default()
        };
        assert!(run_firewall_command(&bad_delete).is_err());
    }
}
