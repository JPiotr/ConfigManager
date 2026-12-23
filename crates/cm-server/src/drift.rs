use crate::db::{DriftEventRow, ManagedManifestRow};
use crate::state::ControlPlaneState;
use anyhow::Result;
use chrono::Utc;
use cm_core::{
    parse_manifest_yaml, redact_diff_report, redact_secrets, ApplyReport, ApplyStatus,
    ChangeAction, DiffReport, DriftPolicy,
};
use cm_proto::server_command::Payload as ServerPayload;
use cm_proto::{ApplyManifestCommand, DiffManifestCommand, ServerCommand};
use serde_json::json;
use std::collections::HashMap;
use std::str::FromStr;
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use uuid::Uuid;

/// Runs a single drift check pass across all enabled managed manifests (optionally filtered to
/// a single `filter_node_id`) and returns all recorded [`DriftEventRow`]s.
pub async fn run_drift_check_once(
    state: &ControlPlaneState,
    filter_node_id: Option<&str>,
) -> Result<Vec<DriftEventRow>> {
    let manifests = state.db.list_enabled_managed_manifests().await?;
    let mut all_events = Vec::new();

    for managed in &manifests {
        match check_manifest_drift(state, managed, filter_node_id).await {
            Ok(mut events) => all_events.append(&mut events),
            Err(e) => {
                warn!(
                    manifest = %managed.name,
                    error = %e,
                    "drift check failed for managed manifest"
                );
            }
        }
    }

    Ok(all_events)
}

/// Runs a drift check (and optional auto-reconciliation) for a single managed manifest across all
/// matching online nodes.
pub async fn check_manifest_drift(
    state: &ControlPlaneState,
    managed: &ManagedManifestRow,
    filter_node_id: Option<&str>,
) -> Result<Vec<DriftEventRow>> {
    let manifest = parse_manifest_yaml(&managed.manifest_yaml)?;
    let policy = DriftPolicy::from_str(&managed.drift_policy).unwrap_or(DriftPolicy::Alert);

    let all_nodes = state.db.list_nodes(&[]).await?;
    let filter = filter_node_id.map(str::trim).filter(|s| !s.is_empty());

    let matching_nodes: Vec<_> = all_nodes
        .into_iter()
        .filter(|n| n.status != "revoked")
        .filter(|n| state.registry.is_connected(&n.node_id))
        .filter(|n| filter.map(|f| f == n.node_id).unwrap_or(true))
        .filter(|n| manifest.targets.matches(&n.node_id, &n.tags))
        .collect();

    let mut events = Vec::with_capacity(matching_nodes.len());

    for node in matching_nodes {
        let now = Utc::now().timestamp();

        let (merged_vars, secret_values) = match state
            .resolve_node_vars_and_secrets(&node.node_id, &HashMap::new())
            .await
        {
            Ok(pair) => pair,
            Err(e) => {
                let err_msg = format!("failed to resolve variables/secrets: {e}");
                let details = json!({ "error": err_msg }).to_string();
                let ev = state
                    .db
                    .record_drift_event(
                        now,
                        &node.node_id,
                        &managed.name,
                        "error",
                        0,
                        &details,
                        false,
                    )
                    .await?;
                events.push(ev);
                continue;
            }
        };

        let diff_cmd = ServerCommand {
            command_id: Uuid::new_v4().to_string(),
            timestamp_unix: now,
            payload: Some(ServerPayload::DiffManifest(DiffManifestCommand {
                manifest_yaml: managed.manifest_yaml.clone(),
                template_files: managed.template_files.clone(),
                variables: merged_vars.clone(),
            })),
        };

        let diff_res = match state
            .registry
            .send_command_and_await(&node.node_id, diff_cmd, state.command_timeout)
            .await
        {
            Ok(r) => r,
            Err(e) => {
                let redacted_err = redact_secrets(&e.to_string(), &secret_values);
                let details = json!({ "error": redacted_err }).to_string();
                let ev = state
                    .db
                    .record_drift_event(
                        now,
                        &node.node_id,
                        &managed.name,
                        "error",
                        0,
                        &details,
                        false,
                    )
                    .await?;
                events.push(ev);
                continue;
            }
        };

        if !diff_res.success {
            let redacted_err = redact_secrets(&diff_res.error_message, &secret_values);
            let details = json!({
                "error": redacted_err,
                "status": diff_res.status,
            })
            .to_string();
            let ev = state
                .db
                .record_drift_event(
                    now,
                    &node.node_id,
                    &managed.name,
                    "error",
                    0,
                    &details,
                    false,
                )
                .await?;
            events.push(ev);
            continue;
        }

        let mut diff_report: DiffReport = match serde_json::from_str(&diff_res.report_json) {
            Ok(r) => r,
            Err(e) => {
                let details = json!({
                    "error": format!("failed to parse DiffReport JSON: {e}")
                })
                .to_string();
                let ev = state
                    .db
                    .record_drift_event(
                        now,
                        &node.node_id,
                        &managed.name,
                        "error",
                        0,
                        &details,
                        false,
                    )
                    .await?;
                events.push(ev);
                continue;
            }
        };

        // Always redact secret values before storing or returning any diff details.
        redact_diff_report(&mut diff_report, &secret_values);

        let changes_count = diff_report
            .changes
            .iter()
            .filter(|c| c.action != ChangeAction::NoOp)
            .count() as u32;

        let redacted_diff_json = redact_secrets(
            &serde_json::to_string(&diff_report).unwrap_or_else(|_| "{}".to_string()),
            &secret_values,
        );

        if changes_count == 0 {
            let ev = state
                .db
                .record_drift_event(
                    now,
                    &node.node_id,
                    &managed.name,
                    "in_sync",
                    0,
                    &redacted_diff_json,
                    false,
                )
                .await?;
            events.push(ev);
            continue;
        }

        // Drift detected (changes_count > 0)
        match policy {
            DriftPolicy::Alert => {
                let ev = state
                    .db
                    .record_drift_event(
                        now,
                        &node.node_id,
                        &managed.name,
                        "drifted",
                        changes_count,
                        &redacted_diff_json,
                        false,
                    )
                    .await?;

                let _ = state
                    .db
                    .record_audit(
                        "drift-detector",
                        "drift_alert",
                        &node.node_id,
                        &json!({
                            "manifest": managed.name,
                            "changes_count": changes_count,
                            "policy": "alert",
                        })
                        .to_string(),
                        true,
                    )
                    .await;

                info!(
                    node_id = %node.node_id,
                    manifest = %managed.name,
                    changes_count,
                    "drift detected (alert policy)"
                );
                events.push(ev);
            }
            DriftPolicy::AutoReconcile => {
                let apply_cmd = ServerCommand {
                    command_id: Uuid::new_v4().to_string(),
                    timestamp_unix: Utc::now().timestamp(),
                    payload: Some(ServerPayload::ApplyManifest(ApplyManifestCommand {
                        manifest_yaml: managed.manifest_yaml.clone(),
                        template_files: managed.template_files.clone(),
                        variables: merged_vars,
                        dry_run: false,
                    })),
                };

                let diff_val: serde_json::Value =
                    serde_json::from_str(&redacted_diff_json).unwrap_or(json!({}));

                let (status, details_json, succeeded) = match state
                    .registry
                    .send_command_and_await(&node.node_id, apply_cmd, state.command_timeout)
                    .await
                {
                    Ok(apply_res) => {
                        let redacted_report =
                            redact_secrets(&apply_res.report_json, &secret_values);
                        let redacted_err = redact_secrets(&apply_res.error_message, &secret_values);

                        let parsed_apply =
                            serde_json::from_str::<ApplyReport>(&redacted_report).ok();
                        let apply_ok = apply_res.success
                            && parsed_apply
                                .as_ref()
                                .map(|r| {
                                    matches!(
                                        r.status,
                                        ApplyStatus::Applied | ApplyStatus::NoChanges
                                    )
                                })
                                .unwrap_or(true);

                        let apply_val: serde_json::Value = serde_json::from_str(&redacted_report)
                            .unwrap_or_else(|_| json!({ "raw": redacted_report }));

                        let details = json!({
                            "diff": diff_val,
                            "apply": apply_val,
                            "error": redacted_err,
                        })
                        .to_string();

                        if apply_ok {
                            ("reconciled", details, true)
                        } else {
                            ("error", details, false)
                        }
                    }
                    Err(e) => {
                        let redacted_err = redact_secrets(&e.to_string(), &secret_values);
                        let details = json!({
                            "diff": diff_val,
                            "error": redacted_err,
                        })
                        .to_string();
                        ("error", details, false)
                    }
                };

                let ev = state
                    .db
                    .record_drift_event(
                        Utc::now().timestamp(),
                        &node.node_id,
                        &managed.name,
                        status,
                        changes_count,
                        &details_json,
                        true,
                    )
                    .await?;

                let _ = state
                    .db
                    .record_audit(
                        "drift-reconciler",
                        "drift_auto_reconcile",
                        &node.node_id,
                        &json!({
                            "manifest": managed.name,
                            "changes_count": changes_count,
                            "status": status,
                        })
                        .to_string(),
                        succeeded,
                    )
                    .await;

                info!(
                    node_id = %node.node_id,
                    manifest = %managed.name,
                    changes_count,
                    status,
                    "drift auto-reconcile completed"
                );
                events.push(ev);
            }
        }
    }

    Ok(events)
}

/// Spawns a background Tokio task that periodically evaluates due managed manifests for drift.
///
/// Ticks every 10 seconds and tracks the last check time per manifest based on
/// `check_interval_secs`. Exits cleanly when `shutdown_rx` receives `true`.
pub fn spawn_drift_monitor(
    state: ControlPlaneState,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(10));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Consume the immediate first tick so server startup is not delayed by a check.
        ticker.tick().await;

        let mut last_checked: HashMap<String, Instant> = HashMap::new();

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        debug!("drift monitor received shutdown signal");
                        break;
                    }
                }
                _ = ticker.tick() => {
                    let manifests = match state.db.list_enabled_managed_manifests().await {
                        Ok(m) => m,
                        Err(e) => {
                            warn!(error = %e, "drift monitor failed to query managed manifests");
                            continue;
                        }
                    };

                    let now = Instant::now();
                    for managed in manifests {
                        if *shutdown_rx.borrow() {
                            return;
                        }
                        let interval = Duration::from_secs(managed.check_interval_secs.max(10));
                        let due = last_checked
                            .get(&managed.name)
                            .map(|prev| now.duration_since(*prev) >= interval)
                            .unwrap_or(true);
                        if !due {
                            continue;
                        }

                        last_checked.insert(managed.name.clone(), now);
                        if let Err(e) = check_manifest_drift(&state, &managed, None).await {
                            warn!(
                                manifest = %managed.name,
                                error = %e,
                                "periodic drift check failed"
                            );
                        }
                    }
                }
            }
        }
    })
}
