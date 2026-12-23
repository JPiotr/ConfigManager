use anyhow::{Context, Result};
use chrono::Utc;
use cm_core::sha256_hex;
use cm_proto::{
    AuditLogEntry, DriftEventEntry, ManagedManifestSummary, NodeInfo, NodeVariableEntry,
    SecretMetadata,
};
use serde::{Deserialize, Serialize};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use sqlx::{QueryBuilder, Row, Sqlite, SqlitePool};
use std::collections::HashMap;
use std::path::Path;
use std::str::FromStr;
use uuid::Uuid;

/// Persistent representation of a managed node in SQLite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeRecord {
    pub node_id: String,
    pub hostname: String,
    pub arch: String,
    pub tags: Vec<String>,
    pub status: String,
    pub last_seen_unix: i64,
    pub cert_serial: String,
    pub cert_expires_unix: i64,
    pub enrolled_at_unix: i64,
    pub agent_version: String,
    pub address: String,
}

impl From<NodeRecord> for NodeInfo {
    fn from(r: NodeRecord) -> Self {
        Self {
            node_id: r.node_id,
            hostname: r.hostname,
            arch: r.arch,
            tags: r.tags,
            status: r.status,
            cert_serial: r.cert_serial,
            cert_expires_at_unix: r.cert_expires_unix,
            last_seen_unix: r.last_seen_unix,
            created_at_unix: r.enrolled_at_unix,
            agent_version: r.agent_version,
            address: r.address,
            load_avg_1m: 0.0,
            cpu_usage_percent: 0.0,
            memory_used_bytes: 0,
            memory_total_bytes: 0,
            disk_used_bytes: 0,
            disk_total_bytes: 0,
            available_package_managers: Vec::new(),
        }
    }
}

/// Server-side filter parameters for querying `audit_logs`.
#[derive(Debug, Clone, Default)]
pub struct AuditLogFilter {
    pub node_id: Option<String>,
    pub action: Option<String>,
    pub status: Option<String>,
    pub search: Option<String>,
    pub limit: u32,
}

/// Persistent representation of an audit log entry in SQLite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLogRecord {
    pub id: String,
    pub timestamp_unix: i64,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub details: String,
    pub success: bool,
}

impl From<AuditLogRecord> for AuditLogEntry {
    fn from(r: AuditLogRecord) -> Self {
        Self {
            id: r.id,
            timestamp_unix: r.timestamp_unix,
            actor: r.actor,
            action: r.action,
            target_node_id: r.target,
            status: if r.success {
                "success".to_string()
            } else {
                "failed".to_string()
            },
            details_json: r.details,
        }
    }
}

/// Encrypted secret row (internal; contains ciphertext, NEVER expose over API).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretRecord {
    pub name: String,
    pub node_id: String,
    pub ciphertext: String,
    pub updated_at_unix: i64,
}

/// Public metadata for an encrypted secret (never carries ciphertext or plaintext).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretMetadataRow {
    pub name: String,
    pub node_id: String,
    pub updated_at_unix: i64,
}

impl From<SecretMetadataRow> for SecretMetadata {
    fn from(r: SecretMetadataRow) -> Self {
        Self {
            name: r.name,
            node_id: r.node_id,
            updated_at_unix: r.updated_at_unix,
        }
    }
}

/// Persistent representation of a per-node variable in SQLite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeVariableRow {
    pub node_id: String,
    pub key: String,
    pub value: String,
    pub updated_at_unix: i64,
}

impl From<NodeVariableRow> for NodeVariableEntry {
    fn from(r: NodeVariableRow) -> Self {
        Self {
            node_id: r.node_id,
            key: r.key,
            value: r.value,
            updated_at_unix: r.updated_at_unix,
        }
    }
}

/// Persistent representation of a managed manifest in SQLite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedManifestRow {
    pub name: String,
    pub manifest_yaml: String,
    pub template_files: HashMap<String, String>,
    pub drift_policy: String,
    pub check_interval_secs: u64,
    pub enabled: bool,
    pub updated_at_unix: i64,
}

impl From<ManagedManifestRow> for ManagedManifestSummary {
    fn from(r: ManagedManifestRow) -> Self {
        Self {
            name: r.name,
            drift_policy: r.drift_policy,
            check_interval_secs: r.check_interval_secs,
            enabled: r.enabled,
            updated_at_unix: r.updated_at_unix,
            manifest_yaml: r.manifest_yaml,
        }
    }
}

/// Persistent representation of a drift detection / auto-reconciliation event in SQLite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriftEventRow {
    pub id: i64,
    pub timestamp_unix: i64,
    pub node_id: String,
    pub manifest_name: String,
    pub status: String,
    pub changes_count: u32,
    pub details_json: String,
    pub auto_reconciled: bool,
}

impl From<DriftEventRow> for DriftEventEntry {
    fn from(r: DriftEventRow) -> Self {
        Self {
            id: r.id.to_string(),
            timestamp_unix: r.timestamp_unix,
            node_id: r.node_id,
            manifest_name: r.manifest_name,
            status: r.status,
            changes_count: r.changes_count,
            details_json: r.details_json,
            auto_reconciled: r.auto_reconciled,
        }
    }
}

/// SQLite-backed control plane database.
#[derive(Debug, Clone)]
pub struct Database {
    pool: SqlitePool,
}

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS nodes (
    node_id TEXT PRIMARY KEY NOT NULL,
    hostname TEXT NOT NULL DEFAULT '',
    arch TEXT NOT NULL DEFAULT '',
    tags_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'pending',
    last_seen_unix INTEGER NOT NULL DEFAULT 0,
    cert_serial TEXT NOT NULL DEFAULT '',
    cert_expires_unix INTEGER NOT NULL DEFAULT 0,
    enrolled_at_unix INTEGER NOT NULL DEFAULT 0,
    agent_version TEXT NOT NULL DEFAULT '',
    address TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS bootstrap_tokens (
    token_hash TEXT PRIMARY KEY NOT NULL,
    node_id TEXT NOT NULL,
    tags_json TEXT NOT NULL DEFAULT '[]',
    expires_at_unix INTEGER NOT NULL,
    used INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS revoked_certs (
    serial_hex TEXT PRIMARY KEY NOT NULL,
    node_id TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    revoked_at_unix INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS inventories (
    node_id TEXT PRIMARY KEY NOT NULL,
    snapshot_json TEXT NOT NULL,
    collected_at_unix INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id TEXT PRIMARY KEY NOT NULL,
    timestamp_unix INTEGER NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    details TEXT NOT NULL DEFAULT '{}',
    success INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp ON audit_logs (timestamp_unix DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_target ON audit_logs (target);

CREATE TABLE IF NOT EXISTS secrets (
    name TEXT NOT NULL,
    node_id TEXT NOT NULL,
    ciphertext TEXT NOT NULL,
    updated_at_unix INTEGER NOT NULL,
    PRIMARY KEY (name, node_id)
);

CREATE TABLE IF NOT EXISTS node_variables (
    node_id TEXT NOT NULL,
    key TEXT NOT NULL,
    value TEXT NOT NULL,
    updated_at_unix INTEGER NOT NULL,
    PRIMARY KEY (node_id, key)
);

CREATE TABLE IF NOT EXISTS managed_manifests (
    name TEXT PRIMARY KEY NOT NULL,
    manifest_yaml TEXT NOT NULL,
    template_files_json TEXT NOT NULL DEFAULT '{}',
    drift_policy TEXT NOT NULL DEFAULT 'alert',
    check_interval_secs INTEGER NOT NULL DEFAULT 300,
    enabled INTEGER NOT NULL DEFAULT 1,
    updated_at_unix INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS drift_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_unix INTEGER NOT NULL,
    node_id TEXT NOT NULL,
    manifest_name TEXT NOT NULL,
    status TEXT NOT NULL,
    changes_count INTEGER NOT NULL DEFAULT 0,
    details_json TEXT NOT NULL DEFAULT '{}',
    auto_reconciled INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_drift_events_timestamp ON drift_events (timestamp_unix DESC);
CREATE INDEX IF NOT EXISTS idx_drift_events_node_id ON drift_events (node_id);
"#;

impl Database {
    /// Opens (or creates) a SQLite database at `path` and runs embedded schema initialization.
    pub async fn connect(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).with_context(|| {
                    format!("failed to create database directory {}", parent.display())
                })?;
            }
        }

        let opts = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal);

        let pool = SqlitePoolOptions::new()
            .max_connections(8)
            .connect_with(opts)
            .await
            .with_context(|| format!("failed to open SQLite database at {}", path.display()))?;

        let db = Self { pool };
        db.init_schema().await?;
        Ok(db)
    }

    /// Creates an isolated in-memory SQLite database (useful for tests).
    pub async fn connect_in_memory() -> Result<Self> {
        let opts = SqliteConnectOptions::from_str("sqlite::memory:")?;
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await
            .context("failed to open in-memory SQLite database")?;

        let db = Self { pool };
        db.init_schema().await?;
        Ok(db)
    }

    async fn init_schema(&self) -> Result<()> {
        for stmt in SCHEMA_SQL.split(';') {
            let trimmed = stmt.trim();
            if trimmed.is_empty() {
                continue;
            }
            sqlx::query(trimmed)
                .execute(&self.pool)
                .await
                .with_context(|| format!("failed to execute migration statement: {trimmed}"))?;
        }
        // Seamlessly upgrade older cm.db files that may lack `agent_version` or `address` columns.
        for alter_sql in [
            "ALTER TABLE nodes ADD COLUMN agent_version TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE nodes ADD COLUMN address TEXT NOT NULL DEFAULT ''",
        ] {
            if let Err(e) = sqlx::query(alter_sql).execute(&self.pool).await {
                let msg = e.to_string().to_ascii_lowercase();
                if !msg.contains("duplicate column") {
                    return Err(e)
                        .with_context(|| format!("failed to execute migration: {alter_sql}"));
                }
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------------------
    // Bootstrap tokens
    // ------------------------------------------------------------------------

    /// Stores a one-time bootstrap token (hashed with SHA-256) bound to `node_id`.
    pub async fn create_bootstrap_token(
        &self,
        raw_token: &str,
        node_id: &str,
        tags: &[String],
        expires_at_unix: i64,
    ) -> Result<()> {
        let token_hash = sha256_hex(raw_token.as_bytes());
        let tags_json = serde_json::to_string(tags)?;

        sqlx::query(
            "INSERT INTO bootstrap_tokens (token_hash, node_id, tags_json, expires_at_unix, used)
             VALUES (?, ?, ?, ?, 0)",
        )
        .bind(token_hash)
        .bind(node_id)
        .bind(tags_json)
        .bind(expires_at_unix)
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    /// Atomically validates and consumes a one-time bootstrap token.
    ///
    /// Returns `Ok(Some(tags))` if the token matched `expected_node_id`, was unused, and had not expired.
    /// Returns `Ok(None)` otherwise.
    pub async fn consume_bootstrap_token(
        &self,
        raw_token: &str,
        expected_node_id: &str,
        now_unix: i64,
    ) -> Result<Option<Vec<String>>> {
        let token_hash = sha256_hex(raw_token.as_bytes());
        let mut tx = self.pool.begin().await?;

        let row = sqlx::query(
            "SELECT tags_json, expires_at_unix, used
             FROM bootstrap_tokens
             WHERE token_hash = ? AND node_id = ?",
        )
        .bind(&token_hash)
        .bind(expected_node_id)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(row) = row else {
            tx.rollback().await?;
            return Ok(None);
        };

        let used: i64 = row.try_get("used")?;
        let expires_at_unix: i64 = row.try_get("expires_at_unix")?;
        if used != 0 || expires_at_unix <= now_unix {
            tx.rollback().await?;
            return Ok(None);
        }

        let updated =
            sqlx::query("UPDATE bootstrap_tokens SET used = 1 WHERE token_hash = ? AND used = 0")
                .bind(&token_hash)
                .execute(&mut *tx)
                .await?;

        if updated.rows_affected() != 1 {
            tx.rollback().await?;
            return Ok(None);
        }

        tx.commit().await?;

        let tags_json: String = row.try_get("tags_json")?;
        let tags: Vec<String> = serde_json::from_str(&tags_json).unwrap_or_default();
        Ok(Some(tags))
    }

    // ------------------------------------------------------------------------
    // Nodes
    // ------------------------------------------------------------------------

    pub async fn upsert_node(&self, node: &NodeRecord) -> Result<()> {
        let tags_json = serde_json::to_string(&node.tags)?;
        sqlx::query(
            "INSERT INTO nodes (
                node_id, hostname, arch, tags_json, status,
                last_seen_unix, cert_serial, cert_expires_unix,
                enrolled_at_unix, agent_version, address
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(node_id) DO UPDATE SET
                hostname = excluded.hostname,
                arch = excluded.arch,
                tags_json = excluded.tags_json,
                status = excluded.status,
                last_seen_unix = excluded.last_seen_unix,
                cert_serial = excluded.cert_serial,
                cert_expires_unix = excluded.cert_expires_unix,
                enrolled_at_unix = excluded.enrolled_at_unix,
                agent_version = excluded.agent_version,
                address = excluded.address",
        )
        .bind(&node.node_id)
        .bind(&node.hostname)
        .bind(&node.arch)
        .bind(&tags_json)
        .bind(&node.status)
        .bind(node.last_seen_unix)
        .bind(&node.cert_serial)
        .bind(node.cert_expires_unix)
        .bind(node.enrolled_at_unix)
        .bind(&node.agent_version)
        .bind(&node.address)
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    pub async fn get_node(&self, node_id: &str) -> Result<Option<NodeRecord>> {
        let row = sqlx::query(
            "SELECT node_id, hostname, arch, tags_json, status,
                    last_seen_unix, cert_serial, cert_expires_unix,
                    enrolled_at_unix, agent_version, address
             FROM nodes
             WHERE node_id = ?",
        )
        .bind(node_id)
        .fetch_optional(&self.pool)
        .await?;

        match row {
            Some(r) => Ok(Some(row_to_node(&r)?)),
            None => Ok(None),
        }
    }

    pub async fn list_nodes(&self, filter_tags: &[String]) -> Result<Vec<NodeRecord>> {
        let rows = sqlx::query(
            "SELECT node_id, hostname, arch, tags_json, status,
                    last_seen_unix, cert_serial, cert_expires_unix,
                    enrolled_at_unix, agent_version, address
             FROM nodes
             ORDER BY node_id ASC",
        )
        .fetch_all(&self.pool)
        .await?;

        let mut nodes = Vec::with_capacity(rows.len());
        for r in rows {
            let node = row_to_node(&r)?;
            if filter_tags.is_empty() || filter_tags.iter().all(|t| node.tags.contains(t)) {
                nodes.push(node);
            }
        }
        Ok(nodes)
    }

    pub async fn update_node_heartbeat(
        &self,
        node_id: &str,
        agent_version: &str,
        last_seen_unix: i64,
        address: Option<&str>,
    ) -> Result<()> {
        if let Some(addr) = address {
            sqlx::query(
                "UPDATE nodes
                 SET status = CASE WHEN status = 'revoked' THEN 'revoked' ELSE 'online' END,
                     last_seen_unix = ?,
                     agent_version = CASE WHEN ? != '' THEN ? ELSE agent_version END,
                     address = CASE WHEN ? != '' THEN ? ELSE address END
                 WHERE node_id = ?",
            )
            .bind(last_seen_unix)
            .bind(agent_version)
            .bind(agent_version)
            .bind(addr)
            .bind(addr)
            .bind(node_id)
            .execute(&self.pool)
            .await?;
        } else {
            sqlx::query(
                "UPDATE nodes
                 SET status = CASE WHEN status = 'revoked' THEN 'revoked' ELSE 'online' END,
                     last_seen_unix = ?,
                     agent_version = CASE WHEN ? != '' THEN ? ELSE agent_version END
                 WHERE node_id = ?",
            )
            .bind(last_seen_unix)
            .bind(agent_version)
            .bind(agent_version)
            .bind(node_id)
            .execute(&self.pool)
            .await?;
        }
        Ok(())
    }

    pub async fn update_node_status(&self, node_id: &str, status: &str) -> Result<()> {
        sqlx::query("UPDATE nodes SET status = ? WHERE node_id = ?")
            .bind(status)
            .bind(node_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn mark_node_offline_if_not_revoked(&self, node_id: &str) -> Result<()> {
        sqlx::query(
            "UPDATE nodes
             SET status = 'offline'
             WHERE node_id = ? AND status != 'revoked'",
        )
        .bind(node_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn update_node_cert(
        &self,
        node_id: &str,
        cert_serial: &str,
        cert_expires_unix: i64,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE nodes
             SET cert_serial = ?, cert_expires_unix = ?
             WHERE node_id = ?",
        )
        .bind(cert_serial)
        .bind(cert_expires_unix)
        .bind(node_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    // ------------------------------------------------------------------------
    // Certificate Revocation List
    // ------------------------------------------------------------------------

    pub async fn revoke_cert(
        &self,
        serial_hex: &str,
        node_id: &str,
        reason: &str,
        revoked_at_unix: i64,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO revoked_certs (serial_hex, node_id, reason, revoked_at_unix)
             VALUES (?, ?, ?, ?)
             ON CONFLICT(serial_hex) DO UPDATE SET
                reason = excluded.reason,
                revoked_at_unix = excluded.revoked_at_unix",
        )
        .bind(serial_hex)
        .bind(node_id)
        .bind(reason)
        .bind(revoked_at_unix)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn is_revoked(&self, serial_hex: &str) -> Result<bool> {
        let row = sqlx::query("SELECT 1 FROM revoked_certs WHERE serial_hex = ?")
            .bind(serial_hex)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.is_some())
    }

    // ------------------------------------------------------------------------
    // Inventories
    // ------------------------------------------------------------------------

    pub async fn save_inventory(
        &self,
        node_id: &str,
        snapshot_json: &str,
        collected_at_unix: i64,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO inventories (node_id, snapshot_json, collected_at_unix)
             VALUES (?, ?, ?)
             ON CONFLICT(node_id) DO UPDATE SET
                snapshot_json = excluded.snapshot_json,
                collected_at_unix = excluded.collected_at_unix",
        )
        .bind(node_id)
        .bind(snapshot_json)
        .bind(collected_at_unix)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn get_inventory(&self, node_id: &str) -> Result<Option<(String, i64)>> {
        let row = sqlx::query(
            "SELECT snapshot_json, collected_at_unix FROM inventories WHERE node_id = ?",
        )
        .bind(node_id)
        .fetch_optional(&self.pool)
        .await?;

        match row {
            Some(r) => Ok(Some((
                r.try_get::<String, _>("snapshot_json")?,
                r.try_get::<i64, _>("collected_at_unix")?,
            ))),
            None => Ok(None),
        }
    }

    // ------------------------------------------------------------------------
    // Audit Logs
    // ------------------------------------------------------------------------

    pub async fn record_audit(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        details: &str,
        success: bool,
    ) -> Result<String> {
        let id = Uuid::new_v4().to_string();
        let now = Utc::now().timestamp();
        sqlx::query(
            "INSERT INTO audit_logs (id, timestamp_unix, actor, action, target, details, success)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(now)
        .bind(actor)
        .bind(action)
        .bind(target)
        .bind(details)
        .bind(if success { 1_i64 } else { 0_i64 })
        .execute(&self.pool)
        .await?;
        Ok(id)
    }

    pub async fn list_audit_logs(
        &self,
        target_filter: Option<&str>,
        limit: u32,
    ) -> Result<Vec<AuditLogRecord>> {
        let effective_limit = if limit == 0 { 100 } else { limit.min(1000) } as i64;
        let rows = if let Some(target) = target_filter.filter(|s| !s.is_empty()) {
            sqlx::query(
                "SELECT id, timestamp_unix, actor, action, target, details, success
                 FROM audit_logs
                 WHERE target = ?
                 ORDER BY timestamp_unix DESC, rowid DESC
                 LIMIT ?",
            )
            .bind(target)
            .bind(effective_limit)
            .fetch_all(&self.pool)
            .await?
        } else {
            sqlx::query(
                "SELECT id, timestamp_unix, actor, action, target, details, success
                 FROM audit_logs
                 ORDER BY timestamp_unix DESC, rowid DESC
                 LIMIT ?",
            )
            .bind(effective_limit)
            .fetch_all(&self.pool)
            .await?
        };

        let mut entries = Vec::with_capacity(rows.len());
        for r in rows {
            entries.push(AuditLogRecord {
                id: r.try_get("id")?,
                timestamp_unix: r.try_get("timestamp_unix")?,
                actor: r.try_get("actor")?,
                action: r.try_get("action")?,
                target: r.try_get("target")?,
                details: r.try_get("details")?,
                success: r.try_get::<i64, _>("success")? != 0,
            });
        }
        Ok(entries)
    }

    /// Queries audit logs with optional server-side filters (`node_id`, `action`, `status`, `search`, `limit`).
    pub async fn list_audit_logs_filtered(
        &self,
        filter: &AuditLogFilter,
    ) -> Result<Vec<AuditLogRecord>> {
        let effective_limit = if filter.limit == 0 {
            100
        } else {
            filter.limit.min(1000)
        } as i64;

        let mut qb: QueryBuilder<Sqlite> = QueryBuilder::new(
            "SELECT id, timestamp_unix, actor, action, target, details, success FROM audit_logs",
        );

        let mut has_where = false;
        let mut push_cond = |qb: &mut QueryBuilder<Sqlite>| {
            if has_where {
                qb.push(" AND ");
            } else {
                qb.push(" WHERE ");
                has_where = true;
            }
        };

        if let Some(node_id) = filter
            .node_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            push_cond(&mut qb);
            qb.push("target = ");
            qb.push_bind(node_id.to_string());
        }

        if let Some(action) = filter
            .action
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            push_cond(&mut qb);
            qb.push("action = ");
            qb.push_bind(action.to_string());
        }

        if let Some(status) = filter
            .status
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let st = status.to_ascii_lowercase();
            match st.as_str() {
                "success" => {
                    push_cond(&mut qb);
                    qb.push("success != 0");
                }
                "failed" => {
                    push_cond(&mut qb);
                    qb.push("success = 0");
                }
                "drifted" => {
                    push_cond(&mut qb);
                    qb.push("(action = 'drift_alert' OR LOWER(details) LIKE '%\"status\":\"drifted\"%')");
                }
                "reconciled" => {
                    push_cond(&mut qb);
                    qb.push("(action = 'drift_reconcile' OR LOWER(details) LIKE '%\"status\":\"reconciled\"%')");
                }
                other => {
                    let pat = format!("%{}%", other);
                    push_cond(&mut qb);
                    qb.push("LOWER(details) LIKE ");
                    qb.push_bind(pat);
                }
            }
        }

        if let Some(search) = filter
            .search
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let pat = format!("%{}%", search.to_ascii_lowercase());
            push_cond(&mut qb);
            qb.push("(LOWER(actor) LIKE ");
            qb.push_bind(pat.clone());
            qb.push(" OR LOWER(action) LIKE ");
            qb.push_bind(pat.clone());
            qb.push(" OR LOWER(target) LIKE ");
            qb.push_bind(pat.clone());
            qb.push(" OR LOWER(details) LIKE ");
            qb.push_bind(pat);
            qb.push(")");
        }

        qb.push(" ORDER BY timestamp_unix DESC, rowid DESC LIMIT ");
        qb.push_bind(effective_limit);

        let rows = qb.build().fetch_all(&self.pool).await?;
        let mut entries = Vec::with_capacity(rows.len());
        for r in rows {
            entries.push(AuditLogRecord {
                id: r.try_get("id")?,
                timestamp_unix: r.try_get("timestamp_unix")?,
                actor: r.try_get("actor")?,
                action: r.try_get("action")?,
                target: r.try_get("target")?,
                details: r.try_get("details")?,
                success: r.try_get::<i64, _>("success")? != 0,
            });
        }
        Ok(entries)
    }

    // ------------------------------------------------------------------------
    // Encrypted Secrets
    // ------------------------------------------------------------------------

    pub async fn set_secret(
        &self,
        name: &str,
        node_id: &str,
        ciphertext: &str,
        updated_at_unix: i64,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO secrets (name, node_id, ciphertext, updated_at_unix)
             VALUES (?, ?, ?, ?)
             ON CONFLICT(name, node_id) DO UPDATE SET
                ciphertext = excluded.ciphertext,
                updated_at_unix = excluded.updated_at_unix",
        )
        .bind(name)
        .bind(node_id)
        .bind(ciphertext)
        .bind(updated_at_unix)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Lists secret metadata only (never returns ciphertext or plaintext).
    pub async fn list_secret_metadata(
        &self,
        node_id_filter: Option<&str>,
    ) -> Result<Vec<SecretMetadataRow>> {
        let rows = if let Some(nid) = node_id_filter.filter(|s| !s.is_empty()) {
            sqlx::query(
                "SELECT name, node_id, updated_at_unix
                 FROM secrets
                 WHERE node_id = ?
                 ORDER BY name ASC, node_id ASC",
            )
            .bind(nid)
            .fetch_all(&self.pool)
            .await?
        } else {
            sqlx::query(
                "SELECT name, node_id, updated_at_unix
                 FROM secrets
                 ORDER BY node_id ASC, name ASC",
            )
            .fetch_all(&self.pool)
            .await?
        };

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(SecretMetadataRow {
                name: r.try_get("name")?,
                node_id: r.try_get("node_id")?,
                updated_at_unix: r.try_get("updated_at_unix")?,
            });
        }
        Ok(out)
    }

    /// Returns global (`node_id = ''`) and node-specific (`node_id = ?`) encrypted secrets,
    /// ordered with global secrets first so node-specific entries override global ones.
    pub async fn get_secrets_for_node(&self, node_id: &str) -> Result<Vec<SecretRecord>> {
        let rows = sqlx::query(
            "SELECT name, node_id, ciphertext, updated_at_unix
             FROM secrets
             WHERE node_id = '' OR node_id = ?
             ORDER BY CASE WHEN node_id = '' THEN 0 ELSE 1 END ASC, name ASC",
        )
        .bind(node_id)
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(SecretRecord {
                name: r.try_get("name")?,
                node_id: r.try_get("node_id")?,
                ciphertext: r.try_get("ciphertext")?,
                updated_at_unix: r.try_get("updated_at_unix")?,
            });
        }
        Ok(out)
    }

    pub async fn delete_secret(&self, name: &str, node_id: &str) -> Result<bool> {
        let res = sqlx::query("DELETE FROM secrets WHERE name = ? AND node_id = ?")
            .bind(name)
            .bind(node_id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    // ------------------------------------------------------------------------
    // Per-Node Variables
    // ------------------------------------------------------------------------

    pub async fn set_node_variable(
        &self,
        node_id: &str,
        key: &str,
        value: &str,
        updated_at_unix: i64,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO node_variables (node_id, key, value, updated_at_unix)
             VALUES (?, ?, ?, ?)
             ON CONFLICT(node_id, key) DO UPDATE SET
                value = excluded.value,
                updated_at_unix = excluded.updated_at_unix",
        )
        .bind(node_id)
        .bind(key)
        .bind(value)
        .bind(updated_at_unix)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn list_node_variables(
        &self,
        node_id_filter: Option<&str>,
    ) -> Result<Vec<NodeVariableRow>> {
        let rows = if let Some(nid) = node_id_filter.filter(|s| !s.is_empty()) {
            sqlx::query(
                "SELECT node_id, key, value, updated_at_unix
                 FROM node_variables
                 WHERE node_id = ?
                 ORDER BY key ASC",
            )
            .bind(nid)
            .fetch_all(&self.pool)
            .await?
        } else {
            sqlx::query(
                "SELECT node_id, key, value, updated_at_unix
                 FROM node_variables
                 ORDER BY node_id ASC, key ASC",
            )
            .fetch_all(&self.pool)
            .await?
        };

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(NodeVariableRow {
                node_id: r.try_get("node_id")?,
                key: r.try_get("key")?,
                value: r.try_get("value")?,
                updated_at_unix: r.try_get("updated_at_unix")?,
            });
        }
        Ok(out)
    }

    pub async fn delete_node_variable(&self, node_id: &str, key: &str) -> Result<bool> {
        let res = sqlx::query("DELETE FROM node_variables WHERE node_id = ? AND key = ?")
            .bind(node_id)
            .bind(key)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    // ------------------------------------------------------------------------
    // Managed Manifests
    // ------------------------------------------------------------------------

    pub async fn put_managed_manifest(&self, row: &ManagedManifestRow) -> Result<()> {
        let template_files_json = serde_json::to_string(&row.template_files)?;
        sqlx::query(
            "INSERT INTO managed_manifests (
                name, manifest_yaml, template_files_json, drift_policy,
                check_interval_secs, enabled, updated_at_unix
             ) VALUES (?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(name) DO UPDATE SET
                manifest_yaml = excluded.manifest_yaml,
                template_files_json = excluded.template_files_json,
                drift_policy = excluded.drift_policy,
                check_interval_secs = excluded.check_interval_secs,
                enabled = excluded.enabled,
                updated_at_unix = excluded.updated_at_unix",
        )
        .bind(&row.name)
        .bind(&row.manifest_yaml)
        .bind(&template_files_json)
        .bind(&row.drift_policy)
        .bind(row.check_interval_secs as i64)
        .bind(if row.enabled { 1_i64 } else { 0_i64 })
        .bind(row.updated_at_unix)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn list_managed_manifests(&self) -> Result<Vec<ManagedManifestRow>> {
        let rows = sqlx::query(
            "SELECT name, manifest_yaml, template_files_json, drift_policy,
                    check_interval_secs, enabled, updated_at_unix
             FROM managed_manifests
             ORDER BY name ASC",
        )
        .fetch_all(&self.pool)
        .await?;

        rows.iter().map(row_to_managed_manifest).collect()
    }

    pub async fn list_enabled_managed_manifests(&self) -> Result<Vec<ManagedManifestRow>> {
        let rows = sqlx::query(
            "SELECT name, manifest_yaml, template_files_json, drift_policy,
                    check_interval_secs, enabled, updated_at_unix
             FROM managed_manifests
             WHERE enabled != 0
             ORDER BY name ASC",
        )
        .fetch_all(&self.pool)
        .await?;

        rows.iter().map(row_to_managed_manifest).collect()
    }

    pub async fn get_managed_manifest(&self, name: &str) -> Result<Option<ManagedManifestRow>> {
        let row = sqlx::query(
            "SELECT name, manifest_yaml, template_files_json, drift_policy,
                    check_interval_secs, enabled, updated_at_unix
             FROM managed_manifests
             WHERE name = ?",
        )
        .bind(name)
        .fetch_optional(&self.pool)
        .await?;

        match row {
            Some(r) => Ok(Some(row_to_managed_manifest(&r)?)),
            None => Ok(None),
        }
    }

    pub async fn delete_managed_manifest(&self, name: &str) -> Result<bool> {
        let res = sqlx::query("DELETE FROM managed_manifests WHERE name = ?")
            .bind(name)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    // ------------------------------------------------------------------------
    // Drift Events
    // ------------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub async fn record_drift_event(
        &self,
        timestamp_unix: i64,
        node_id: &str,
        manifest_name: &str,
        status: &str,
        changes_count: u32,
        details_json: &str,
        auto_reconciled: bool,
    ) -> Result<DriftEventRow> {
        let res = sqlx::query(
            "INSERT INTO drift_events (
                timestamp_unix, node_id, manifest_name, status,
                changes_count, details_json, auto_reconciled
             ) VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(timestamp_unix)
        .bind(node_id)
        .bind(manifest_name)
        .bind(status)
        .bind(changes_count as i64)
        .bind(details_json)
        .bind(if auto_reconciled { 1_i64 } else { 0_i64 })
        .execute(&self.pool)
        .await?;

        Ok(DriftEventRow {
            id: res.last_insert_rowid(),
            timestamp_unix,
            node_id: node_id.to_string(),
            manifest_name: manifest_name.to_string(),
            status: status.to_string(),
            changes_count,
            details_json: details_json.to_string(),
            auto_reconciled,
        })
    }

    pub async fn list_drift_events(
        &self,
        node_id_filter: Option<&str>,
        limit: u32,
    ) -> Result<Vec<DriftEventRow>> {
        let effective_limit = if limit == 0 { 100 } else { limit.min(1000) } as i64;
        let rows = if let Some(nid) = node_id_filter.filter(|s| !s.is_empty()) {
            sqlx::query(
                "SELECT id, timestamp_unix, node_id, manifest_name, status,
                        changes_count, details_json, auto_reconciled
                 FROM drift_events
                 WHERE node_id = ?
                 ORDER BY timestamp_unix DESC, id DESC
                 LIMIT ?",
            )
            .bind(nid)
            .bind(effective_limit)
            .fetch_all(&self.pool)
            .await?
        } else {
            sqlx::query(
                "SELECT id, timestamp_unix, node_id, manifest_name, status,
                        changes_count, details_json, auto_reconciled
                 FROM drift_events
                 ORDER BY timestamp_unix DESC, id DESC
                 LIMIT ?",
            )
            .bind(effective_limit)
            .fetch_all(&self.pool)
            .await?
        };

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(DriftEventRow {
                id: r.try_get("id")?,
                timestamp_unix: r.try_get("timestamp_unix")?,
                node_id: r.try_get("node_id")?,
                manifest_name: r.try_get("manifest_name")?,
                status: r.try_get("status")?,
                changes_count: r.try_get::<i64, _>("changes_count")?.max(0) as u32,
                details_json: r.try_get("details_json")?,
                auto_reconciled: r.try_get::<i64, _>("auto_reconciled")? != 0,
            });
        }
        Ok(out)
    }
}

fn row_to_managed_manifest(r: &sqlx::sqlite::SqliteRow) -> Result<ManagedManifestRow> {
    let tf_json: String = r.try_get("template_files_json")?;
    let template_files: HashMap<String, String> =
        serde_json::from_str(&tf_json).unwrap_or_default();
    Ok(ManagedManifestRow {
        name: r.try_get("name")?,
        manifest_yaml: r.try_get("manifest_yaml")?,
        template_files,
        drift_policy: r.try_get("drift_policy")?,
        check_interval_secs: r.try_get::<i64, _>("check_interval_secs")?.max(0) as u64,
        enabled: r.try_get::<i64, _>("enabled")? != 0,
        updated_at_unix: r.try_get("updated_at_unix")?,
    })
}

fn row_to_node(r: &sqlx::sqlite::SqliteRow) -> Result<NodeRecord> {
    let tags_json: String = r.try_get("tags_json")?;
    let tags: Vec<String> = serde_json::from_str(&tags_json).unwrap_or_default();
    Ok(NodeRecord {
        node_id: r.try_get("node_id")?,
        hostname: r.try_get("hostname")?,
        arch: r.try_get("arch")?,
        tags,
        status: r.try_get("status")?,
        last_seen_unix: r.try_get("last_seen_unix")?,
        cert_serial: r.try_get("cert_serial")?,
        cert_expires_unix: r.try_get("cert_expires_unix")?,
        enrolled_at_unix: r.try_get("enrolled_at_unix")?,
        agent_version: r.try_get("agent_version")?,
        address: r.try_get("address")?,
    })
}
