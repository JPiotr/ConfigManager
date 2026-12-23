use crate::db::Database;
use crate::registry::AgentRegistry;
use crate::upgrade::AgentBinaryCache;
use anyhow::{Context, Result};
use cm_core::{redact_diff_report, redact_secrets, DiffReport};
use cm_pki::{CertificateAuthority, SecretBox};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use uuid::Uuid;

/// Generates a random 64-character hex authentication token (256 bits of UUIDv4 entropy).
pub fn generate_random_token() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

/// Constant-time byte slice comparison using XOR accumulation to prevent timing side-channels.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// In-memory sliding-window rate limiter for enrollment attempts per peer IP.
#[derive(Debug)]
pub struct EnrollmentRateLimiter {
    max_attempts: usize,
    window: Duration,
    buckets: Mutex<HashMap<String, Vec<Instant>>>,
}

impl Default for EnrollmentRateLimiter {
    fn default() -> Self {
        Self::new(10, Duration::from_secs(60))
    }
}

impl EnrollmentRateLimiter {
    pub fn new(max_attempts: usize, window: Duration) -> Self {
        Self {
            max_attempts,
            window,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Records an attempt for `key` and returns `true` if within limit, or `false` if rate-limited.
    pub fn check_and_record(&self, key: &str) -> bool {
        let now = Instant::now();
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let entries = map.entry(key.to_string()).or_default();
        entries.retain(|ts| now.duration_since(*ts) < self.window);
        if entries.len() >= self.max_attempts {
            return false;
        }
        entries.push(now);
        true
    }
}

/// Shared state passed to all gRPC services, HTTP API, and background tasks in `cm-server`.
#[derive(Clone)]
pub struct ControlPlaneState {
    pub db: Database,
    pub ca: Arc<CertificateAuthority>,
    pub registry: Arc<AgentRegistry>,
    pub secret_box: Arc<SecretBox>,
    pub agent_bins_dir: PathBuf,
    pub node_cert_ttl_days: u32,
    pub bootstrap_token_ttl_secs: i64,
    pub command_timeout: Duration,
    pub default_enroll_addr: String,
    pub default_mtls_addr: String,
    pub auto_upgrade_agents: bool,
    pub binary_cache: Arc<AgentBinaryCache>,
    pub http_auth_token: Arc<String>,
    pub enrollment_rate_limiter: Arc<EnrollmentRateLimiter>,
}

impl ControlPlaneState {
    pub fn new(
        db: Database,
        ca: Arc<CertificateAuthority>,
        registry: Arc<AgentRegistry>,
        agent_bins_dir: PathBuf,
        default_enroll_addr: String,
        default_mtls_addr: String,
    ) -> Self {
        Self {
            db,
            ca,
            registry,
            secret_box: Arc::new(SecretBox::generate()),
            agent_bins_dir,
            node_cert_ttl_days: 14,
            bootstrap_token_ttl_secs: 900, // 15 minutes
            command_timeout: Duration::from_secs(60),
            default_enroll_addr,
            default_mtls_addr,
            auto_upgrade_agents: true,
            binary_cache: Arc::new(AgentBinaryCache::default()),
            http_auth_token: Arc::new(generate_random_token()),
            enrollment_rate_limiter: Arc::new(EnrollmentRateLimiter::default()),
        }
    }

    pub fn with_http_auth_token(mut self, token: impl Into<String>) -> Self {
        self.http_auth_token = Arc::new(token.into());
        self
    }

    pub fn with_enrollment_rate_limiter(mut self, limiter: Arc<EnrollmentRateLimiter>) -> Self {
        self.enrollment_rate_limiter = limiter;
        self
    }

    pub fn with_secret_box(mut self, secret_box: Arc<SecretBox>) -> Self {
        self.secret_box = secret_box;
        self
    }

    pub fn with_auto_upgrade_agents(mut self, enabled: bool) -> Self {
        self.auto_upgrade_agents = enabled;
        self
    }

    pub fn with_binary_cache(mut self, cache: Arc<AgentBinaryCache>) -> Self {
        self.binary_cache = cache;
        self
    }

    /// Resolves effective template variables and decrypted secrets for `node_id`.
    ///
    /// Precedence (lowest to highest):
    /// 1. Per-node variables from `node_variables`
    /// 2. Global encrypted secrets (`node_id == ""`) injected as `"secrets.<name>"`
    /// 3. Node-specific encrypted secrets (`node_id == node_id`) injected as `"secrets.<name>"`
    /// 4. Explicit `request_overrides`
    ///
    /// Returns `(merged_vars, plaintext_secret_values)` so callers can pass `merged_vars`
    /// to the agent and redact `plaintext_secret_values` from all returned diffs, reports,
    /// and audit logs.
    pub async fn resolve_node_vars_and_secrets(
        &self,
        node_id: &str,
        request_overrides: &HashMap<String, String>,
    ) -> Result<(HashMap<String, String>, Vec<String>)> {
        let mut merged = HashMap::new();

        // 1. Per-node variables
        let node_vars = self
            .db
            .list_node_variables(Some(node_id))
            .await
            .with_context(|| format!("failed to load node variables for '{node_id}'"))?;
        for var in node_vars {
            merged.insert(var.key, var.value);
        }

        // 2 & 3. Global + node-specific secrets (DB returns global first, then node-specific)
        let encrypted_secrets = self
            .db
            .get_secrets_for_node(node_id)
            .await
            .with_context(|| format!("failed to load secrets for '{node_id}'"))?;

        let mut secret_values = Vec::with_capacity(encrypted_secrets.len());
        for sec in encrypted_secrets {
            let plaintext = self.secret_box.decrypt(&sec.ciphertext).with_context(|| {
                format!(
                    "failed to decrypt secret '{}' (scope='{}')",
                    sec.name, sec.node_id
                )
            })?;
            merged.insert(format!("secrets.{}", sec.name), plaintext.clone());
            secret_values.push(plaintext);
        }

        // 4. Request-level overrides
        for (k, v) in request_overrides {
            merged.insert(k.clone(), v.clone());
        }

        Ok((merged, secret_values))
    }
}

/// Redacts all secret values from a serialized `DiffReport` JSON string (using both
/// structured [`redact_diff_report`] and raw string [`redact_secrets`] as defense-in-depth).
pub fn redact_diff_report_json(raw_json: &str, secret_values: &[String]) -> String {
    if raw_json.is_empty() || secret_values.is_empty() {
        return raw_json.to_string();
    }

    if let Ok(mut report) = serde_json::from_str::<DiffReport>(raw_json) {
        redact_diff_report(&mut report, secret_values);
        if let Ok(serialized) = serde_json::to_string(&report) {
            return redact_secrets(&serialized, secret_values);
        }
    }

    redact_secrets(raw_json, secret_values)
}
