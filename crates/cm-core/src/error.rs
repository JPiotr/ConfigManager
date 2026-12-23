use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("failed to parse manifest YAML: {0}")]
    ManifestParse(#[from] serde_yaml::Error),

    #[error("invalid manifest: {0}")]
    ManifestValidation(String),

    #[error("template error: {0}")]
    Template(#[from] minijinja::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("invalid drift policy '{0}' (expected 'alert' or 'auto_reconcile')")]
    InvalidDriftPolicy(String),

    #[error(
        "invalid drift status '{0}' (expected 'in_sync', 'drifted', 'reconciled', or 'error')"
    )]
    InvalidDriftStatus(String),
}
