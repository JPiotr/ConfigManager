use crate::CoreError;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

/// Policy controlling how the control plane responds when a managed manifest drifts on a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftPolicy {
    /// Record drift events and surface alerts without modifying the node.
    #[default]
    Alert,
    /// Automatically apply the managed manifest when drift is detected.
    AutoReconcile,
}

impl DriftPolicy {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Alert => "alert",
            Self::AutoReconcile => "auto_reconcile",
        }
    }
}

impl fmt::Display for DriftPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DriftPolicy {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "alert" => Ok(Self::Alert),
            "auto_reconcile" | "auto-reconcile" => Ok(Self::AutoReconcile),
            _ => Err(CoreError::InvalidDriftPolicy(s.to_string())),
        }
    }
}

/// Outcome status of a drift check or auto-reconciliation attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftStatus {
    InSync,
    Drifted,
    Reconciled,
    Error,
}

impl DriftStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::InSync => "in_sync",
            Self::Drifted => "drifted",
            Self::Reconciled => "reconciled",
            Self::Error => "error",
        }
    }
}

impl fmt::Display for DriftStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DriftStatus {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "in_sync" | "in-sync" => Ok(Self::InSync),
            "drifted" => Ok(Self::Drifted),
            "reconciled" => Ok(Self::Reconciled),
            "error" => Ok(Self::Error),
            _ => Err(CoreError::InvalidDriftStatus(s.to_string())),
        }
    }
}

/// A manifest registered on the control plane for periodic drift detection and optional auto-reconciliation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedManifest {
    pub name: String,
    pub manifest_yaml: String,
    #[serde(default)]
    pub template_files: BTreeMap<String, String>,
    #[serde(default)]
    pub drift_policy: DriftPolicy,
    pub check_interval_secs: u64,
    pub enabled: bool,
    pub updated_at: DateTime<Utc>,
}

/// A recorded drift check or auto-reconciliation event for a node and managed manifest.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DriftEvent {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub node_id: String,
    pub manifest_name: String,
    pub status: DriftStatus,
    pub changes_count: u32,
    #[serde(default)]
    pub details: serde_json::Value,
    pub auto_reconciled: bool,
}

/// Metadata for an encrypted secret (never carries plaintext secret values).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretMetadata {
    pub name: String,
    /// `None` indicates a global secret; `Some(node_id)` scopes the secret to a specific node.
    #[serde(default)]
    pub node_id: Option<String>,
    pub updated_at: DateTime<Utc>,
}

/// A per-node template variable stored on the control plane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeVariable {
    pub node_id: String,
    pub key: String,
    pub value: String,
    pub updated_at: DateTime<Utc>,
}
