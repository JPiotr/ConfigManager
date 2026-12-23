//! Linux Node Agent (`cm-agent`) for ConfigManager.
//!
//! Provides enrollment and mTLS 1.3 transport with automatic certificate renewal,
//! host inventory collection (OS, systemd, Docker/Compose, packages, listening ports),
//! and transactional configuration reconciliation with validation and automatic rollback.

pub mod actions;
pub mod client;
pub mod config;
pub mod firewall;
pub mod inventory;
pub mod reconcile;
pub mod upgrade;

pub const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");
