use crate::bootstrap::{agent_binary_filename, normalize_arch};
use crate::state::ControlPlaneState;
use anyhow::{Context, Result};
use chrono::Utc;
use cm_proto::server_command::Payload as ServerPayload;
use cm_proto::{NodeUpgradeResult, ServerCommand, UpgradeAgentCommand};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;
use std::time::{Duration, Instant, SystemTime};
use tracing::{info, warn};
use uuid::Uuid;

/// Default cooldown between automatic OTA upgrade attempts for the same `(node_id, target_sha256)`.
pub const DEFAULT_UPGRADE_COOLDOWN: Duration = Duration::from_secs(120);

/// Timeout waiting for an agent to acknowledge an `UpgradeAgentCommand`.
pub const UPGRADE_COMMAND_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
struct CachedBinaryHash {
    mtime: Option<SystemTime>,
    len: u64,
    sha256_hex: String,
}

/// Metadata for a resolved static `cm-agent` binary in `agent_bins_dir`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAgentBinary {
    pub path: PathBuf,
    pub normalized_arch: String,
    pub sha256_hex: String,
    pub size_bytes: u64,
}

/// In-memory cache of `cm-agent` binary SHA-256 digests keyed by `(path, mtime, len)`,
/// plus a per-`(node_id, target_sha256)` cooldown map to prevent upgrade loops.
#[derive(Debug)]
pub struct AgentBinaryCache {
    hashes: RwLock<HashMap<PathBuf, CachedBinaryHash>>,
    recent_attempts: RwLock<HashMap<(String, String), Instant>>,
    cooldown: Duration,
    hash_computations: AtomicU64,
}

impl Default for AgentBinaryCache {
    fn default() -> Self {
        Self::new(DEFAULT_UPGRADE_COOLDOWN)
    }
}

impl AgentBinaryCache {
    pub fn new(cooldown: Duration) -> Self {
        Self {
            hashes: RwLock::new(HashMap::new()),
            recent_attempts: RwLock::new(HashMap::new()),
            cooldown,
            hash_computations: AtomicU64::new(0),
        }
    }

    /// Number of times a binary file has actually been hashed from disk (useful for diagnostics/tests).
    pub fn hash_computations(&self) -> u64 {
        self.hash_computations.load(Ordering::Relaxed)
    }

    /// Resolves `agent_bins_dir/cm-agent-linux-<normalized_arch>` and returns its cached SHA-256 hex digest.
    ///
    /// Returns `Ok(None)` if the binary file does not exist on disk.
    /// Only re-hashes the file if its `(mtime, len)` changed since the last lookup.
    pub fn resolve_and_hash(
        &self,
        agent_bins_dir: &Path,
        arch: &str,
    ) -> Result<Option<ResolvedAgentBinary>> {
        let normalized = normalize_arch(arch)?;
        let path = agent_bins_dir.join(agent_binary_filename(normalized));

        let meta = match fs::metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("failed to stat agent binary '{}'", path.display()));
            }
        };

        let len = meta.len();
        let mtime = meta.modified().ok();

        {
            let guard = self
                .hashes
                .read()
                .expect("binary_cache hashes lock poisoned");
            if let Some(entry) = guard.get(&path) {
                if entry.len == len && entry.mtime == mtime {
                    return Ok(Some(ResolvedAgentBinary {
                        path,
                        normalized_arch: normalized.to_string(),
                        sha256_hex: entry.sha256_hex.clone(),
                        size_bytes: len,
                    }));
                }
            }
        }

        let sha256_hex = compute_file_sha256(&path)?;
        self.hash_computations.fetch_add(1, Ordering::Relaxed);

        {
            let mut guard = self
                .hashes
                .write()
                .expect("binary_cache hashes lock poisoned");
            guard.insert(
                path.clone(),
                CachedBinaryHash {
                    mtime,
                    len,
                    sha256_hex: sha256_hex.clone(),
                },
            );
        }

        Ok(Some(ResolvedAgentBinary {
            path,
            normalized_arch: normalized.to_string(),
            sha256_hex,
            size_bytes: len,
        }))
    }

    /// Returns `true` if `(node_id, target_sha256)` was attempted within the cooldown window.
    pub fn is_in_cooldown(&self, node_id: &str, target_sha256: &str) -> bool {
        let key = (node_id.to_string(), target_sha256.to_ascii_lowercase());
        let guard = self
            .recent_attempts
            .read()
            .expect("binary_cache attempts lock poisoned");
        guard
            .get(&key)
            .map(|ts| ts.elapsed() < self.cooldown)
            .unwrap_or(false)
    }

    /// Atomically checks cooldown (unless `force` is true) and records the attempt timestamp.
    /// Returns `true` if the upgrade is permitted to proceed, `false` if suppressed by cooldown.
    pub fn try_begin_upgrade(&self, node_id: &str, target_sha256: &str, force: bool) -> bool {
        let key = (node_id.to_string(), target_sha256.to_ascii_lowercase());
        let now = Instant::now();
        let mut guard = self
            .recent_attempts
            .write()
            .expect("binary_cache attempts lock poisoned");

        if !force {
            if let Some(prev) = guard.get(&key) {
                if now.saturating_duration_since(*prev) < self.cooldown {
                    return false;
                }
            }
        }

        guard.insert(key, now);
        true
    }
}

fn compute_file_sha256(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path)
        .with_context(|| format!("failed to open agent binary '{}'", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .with_context(|| format!("failed to read agent binary '{}'", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Resolves and hashes the target agent binary for `arch` using `state.binary_cache`.
pub fn upgrade_agent_binary(
    state: &ControlPlaneState,
    arch: &str,
) -> Result<Option<ResolvedAgentBinary>> {
    state
        .binary_cache
        .resolve_and_hash(&state.agent_bins_dir, arch)
}

/// Checks if `node_id` needs an OTA agent binary upgrade and, if so, pushes
/// `UpgradeAgentCommand` over its active mTLS 1.3 control stream.
pub async fn upgrade_node_if_needed(
    state: &ControlPlaneState,
    node_id: &str,
    arch: &str,
    current_sha256: &str,
    force: bool,
) -> Result<NodeUpgradeResult> {
    upgrade_node_if_needed_with_actor(state, "control-plane", node_id, arch, current_sha256, force)
        .await
}

/// Same as [`upgrade_node_if_needed`], attributing the audit log entry to `actor`.
pub async fn upgrade_node_if_needed_with_actor(
    state: &ControlPlaneState,
    actor: &str,
    node_id: &str,
    arch: &str,
    current_sha256: &str,
    force: bool,
) -> Result<NodeUpgradeResult> {
    let resolved = match upgrade_agent_binary(state, arch) {
        Ok(Some(bin)) => bin,
        Ok(None) => {
            return Ok(NodeUpgradeResult {
                node_id: node_id.to_string(),
                upgraded: false,
                up_to_date: false,
                target_sha256: String::new(),
                message: format!(
                    "no agent binary found for arch '{}' in {}",
                    arch,
                    state.agent_bins_dir.display()
                ),
            });
        }
        Err(e) => {
            return Ok(NodeUpgradeResult {
                node_id: node_id.to_string(),
                upgraded: false,
                up_to_date: false,
                target_sha256: String::new(),
                message: format!("no agent binary found for arch '{arch}': {e}"),
            });
        }
    };

    if !force
        && !current_sha256.is_empty()
        && current_sha256.eq_ignore_ascii_case(&resolved.sha256_hex)
    {
        return Ok(NodeUpgradeResult {
            node_id: node_id.to_string(),
            upgraded: false,
            up_to_date: true,
            target_sha256: resolved.sha256_hex,
            message: "agent binary is already up to date".to_string(),
        });
    }

    if !state
        .binary_cache
        .try_begin_upgrade(node_id, &resolved.sha256_hex, force)
    {
        return Ok(NodeUpgradeResult {
            node_id: node_id.to_string(),
            upgraded: false,
            up_to_date: false,
            target_sha256: resolved.sha256_hex,
            message: "upgrade skipped: cooldown active for target binary".to_string(),
        });
    }

    let binary_data = tokio::fs::read(&resolved.path)
        .await
        .with_context(|| format!("failed to read agent binary '{}'", resolved.path.display()))?;

    let target_version = env!("CARGO_PKG_VERSION").to_string();
    let cmd = ServerCommand {
        command_id: Uuid::new_v4().to_string(),
        timestamp_unix: Utc::now().timestamp(),
        payload: Some(ServerPayload::UpgradeAgent(UpgradeAgentCommand {
            target_version: target_version.clone(),
            expected_sha256: resolved.sha256_hex.clone(),
            binary_data,
        })),
    };

    info!(
        %node_id,
        arch = %resolved.normalized_arch,
        target_sha256 = %resolved.sha256_hex,
        size_bytes = resolved.size_bytes,
        %actor,
        "pushing OTA agent binary upgrade"
    );

    match state
        .registry
        .send_command_and_await(node_id, cmd, UPGRADE_COMMAND_TIMEOUT)
        .await
    {
        Ok(res) if res.success => {
            let msg = if res.status.is_empty() {
                "agent binary upgraded; restarting".to_string()
            } else {
                res.status
            };
            let _ = state
                .db
                .record_audit(
                    actor,
                    "upgrade_agent",
                    node_id,
                    &json!({
                        "arch": resolved.normalized_arch,
                        "target_version": target_version,
                        "target_sha256": resolved.sha256_hex,
                        "size_bytes": resolved.size_bytes,
                        "status": msg,
                    })
                    .to_string(),
                    true,
                )
                .await;
            Ok(NodeUpgradeResult {
                node_id: node_id.to_string(),
                upgraded: true,
                up_to_date: false,
                target_sha256: resolved.sha256_hex,
                message: msg,
            })
        }
        Ok(res) => {
            let err_msg = if !res.error_message.is_empty() {
                res.error_message
            } else if !res.status.is_empty() {
                format!("agent rejected upgrade: {}", res.status)
            } else {
                "agent upgrade failed".to_string()
            };
            warn!(%node_id, error = %err_msg, "OTA agent upgrade failed on node");
            let _ = state
                .db
                .record_audit(
                    actor,
                    "upgrade_agent",
                    node_id,
                    &json!({
                        "arch": resolved.normalized_arch,
                        "target_version": target_version,
                        "target_sha256": resolved.sha256_hex,
                        "error": err_msg,
                    })
                    .to_string(),
                    false,
                )
                .await;
            Ok(NodeUpgradeResult {
                node_id: node_id.to_string(),
                upgraded: false,
                up_to_date: false,
                target_sha256: resolved.sha256_hex,
                message: err_msg,
            })
        }
        Err(e) => {
            let err_msg = format!("failed to deliver upgrade command: {e}");
            warn!(%node_id, error = %err_msg, "OTA agent upgrade delivery failed");
            let _ = state
                .db
                .record_audit(
                    actor,
                    "upgrade_agent",
                    node_id,
                    &json!({
                        "arch": resolved.normalized_arch,
                        "target_version": target_version,
                        "target_sha256": resolved.sha256_hex,
                        "error": err_msg,
                    })
                    .to_string(),
                    false,
                )
                .await;
            Ok(NodeUpgradeResult {
                node_id: node_id.to_string(),
                upgraded: false,
                up_to_date: false,
                target_sha256: resolved.sha256_hex,
                message: err_msg,
            })
        }
    }
}

/// Resolves the best-known `(arch, current_binary_sha256)` for `node_id` from
/// the live `AgentRegistry` runtime info and the persisted SQLite node record.
pub async fn resolve_node_arch_and_sha(
    state: &ControlPlaneState,
    node_id: &str,
) -> Result<(String, String)> {
    let runtime = state.registry.get_agent_runtime(node_id);
    let mut arch = runtime.as_ref().map(|r| r.arch.clone()).unwrap_or_default();
    let current_sha = runtime
        .as_ref()
        .map(|r| r.binary_sha256.clone())
        .unwrap_or_default();

    if arch.is_empty() {
        if let Some(node) = state.db.get_node(node_id).await? {
            arch = node.arch;
        }
    }

    Ok((arch, current_sha))
}
