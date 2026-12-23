use anyhow::{bail, Context, Result};
use chrono::Utc;
use cm_core::{
    render_template, sha256_hex, ApplyReport, ApplyStatus, ChangeAction, DiffReport,
    DockerComposeSpec, DockerComposeState, FileSpec, FileState, Manifest, PackageSpec,
    PackageState, ResourceChange, ServiceSpec, ServiceState,
};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use uuid::Uuid;

/// Computes a non-mutating [`DiffReport`] for `manifest` against local host state.
pub fn diff_manifest(manifest: &Manifest) -> Result<DiffReport> {
    let empty_templates = HashMap::new();
    let empty_vars = HashMap::new();
    diff_manifest_with_context("local", manifest, &empty_templates, &empty_vars)
}

/// Computes a non-mutating [`DiffReport`] using external template files and variable overrides.
pub fn diff_manifest_with_context(
    node_id: &str,
    manifest: &Manifest,
    template_files: &HashMap<String, String>,
    extra_vars: &HashMap<String, String>,
) -> Result<DiffReport> {
    let vars = merge_variables(&manifest.variables, extra_vars);
    let mut changes = Vec::new();

    // 1. Files
    for file in &manifest.files {
        let change = diff_file(file, template_files, &vars)?;
        changes.push(change);
    }

    // 2. Packages
    for pkg in &manifest.packages {
        changes.push(diff_package(pkg));
    }

    // 3. Systemd services
    for svc in &manifest.services {
        changes.push(diff_service(svc));
    }

    // 4. Docker Compose stacks
    for dc in &manifest.docker_compose {
        let change = diff_docker_compose(dc, template_files, &vars)?;
        changes.push(change);
    }

    let has_changes = changes.iter().any(|c| c.action != ChangeAction::NoOp);

    Ok(DiffReport {
        manifest_name: manifest.name.clone(),
        node_id: node_id.to_string(),
        has_changes,
        changes,
        generated_at: Utc::now(),
    })
}

/// Applies `manifest` transactionally using `backup_root` for pre-change backups.
/// Automatically rolls back all file mutations if any validation or apply step fails.
pub fn apply_manifest(manifest: &Manifest, backup_root: &Path) -> ApplyReport {
    let empty_templates = HashMap::new();
    let empty_vars = HashMap::new();
    apply_manifest_with_context(
        "local",
        manifest,
        &empty_templates,
        &empty_vars,
        backup_root,
    )
}

/// Applies `manifest` transactionally with external templates and variable overrides.
pub fn apply_manifest_with_context(
    node_id: &str,
    manifest: &Manifest,
    template_files: &HashMap<String, String>,
    extra_vars: &HashMap<String, String>,
    backup_root: &Path,
) -> ApplyReport {
    let started_at = Utc::now();
    let tx_id = Uuid::new_v4().to_string();
    let tx_backup_dir = backup_root.join(&tx_id);

    let vars = merge_variables(&manifest.variables, extra_vars);
    let mut changes: Vec<ResourceChange> = Vec::new();
    let mut backups: Vec<BackupRecord> = Vec::new();
    let mut notified_services: BTreeSet<String> = BTreeSet::new();

    let result: Result<()> = (|| {
        fs::create_dir_all(&tx_backup_dir).with_context(|| {
            format!(
                "failed to create transaction backup directory {}",
                tx_backup_dir.display()
            )
        })?;

        let is_teardown = is_teardown_manifest(manifest);

        if is_teardown {
            // Teardown order: 1. docker_compose (down) -> 2. services (stop/disable)
            // -> 3. files (delete absent files) -> 4. packages (remove absent packages)
            for (idx, dc) in manifest.docker_compose.iter().enumerate() {
                let change = apply_docker_compose(
                    dc,
                    manifest.files.len() + idx,
                    &tx_id,
                    &tx_backup_dir,
                    template_files,
                    &vars,
                    &mut backups,
                )?;
                changes.push(change);
            }

            let mut stopped_services: BTreeSet<String> = BTreeSet::new();
            for svc in &manifest.services {
                let change = apply_service(svc)?;
                if matches!(
                    svc.state,
                    ServiceState::Stopped | ServiceState::Restarted | ServiceState::Reloaded
                ) {
                    stopped_services.insert(svc.name.clone());
                }
                changes.push(change);
            }

            for (idx, file) in manifest.files.iter().enumerate() {
                let change = apply_file(
                    file,
                    idx,
                    &tx_id,
                    &tx_backup_dir,
                    template_files,
                    &vars,
                    &mut backups,
                )?;
                if change.action != ChangeAction::NoOp {
                    if let Some(ref svc) = file.notify_service {
                        if !stopped_services.contains(svc) {
                            notified_services.insert(svc.clone());
                        }
                    }
                }
                changes.push(change);
            }

            for svc_name in notified_services {
                reload_or_restart_service(&svc_name)?;
                changes.push(ResourceChange {
                    resource_type: "service".to_string(),
                    resource_id: svc_name,
                    action: ChangeAction::Reload,
                    before: None,
                    after: Some("reloaded".to_string()),
                    diff: None,
                });
            }

            for pkg in &manifest.packages {
                let change = apply_package(pkg)?;
                changes.push(change);
            }
        } else {
            // Normal order: 1. packages -> 2. files -> 3. services -> 4. docker_compose
            for pkg in &manifest.packages {
                let change = apply_package(pkg)?;
                changes.push(change);
            }

            // 2. Files (render -> backup -> stage -> perms -> validate -> atomic swap)
            for (idx, file) in manifest.files.iter().enumerate() {
                let change = apply_file(
                    file,
                    idx,
                    &tx_id,
                    &tx_backup_dir,
                    template_files,
                    &vars,
                    &mut backups,
                )?;
                if change.action != ChangeAction::NoOp {
                    if let Some(ref svc) = file.notify_service {
                        notified_services.insert(svc.clone());
                    }
                }
                changes.push(change);
            }

            // 3. Systemd services
            for svc in &manifest.services {
                let change = apply_service(svc)?;
                // If service was already restarted or reloaded explicitly, remove from notified set
                if matches!(svc.state, ServiceState::Restarted | ServiceState::Reloaded) {
                    notified_services.remove(&svc.name);
                }
                changes.push(change);
            }

            // 4. Notified services from changed files
            for svc_name in notified_services {
                reload_or_restart_service(&svc_name)?;
                changes.push(ResourceChange {
                    resource_type: "service".to_string(),
                    resource_id: svc_name,
                    action: ChangeAction::Reload,
                    before: None,
                    after: Some("reloaded".to_string()),
                    diff: None,
                });
            }

            // 5. Docker Compose stacks
            for (idx, dc) in manifest.docker_compose.iter().enumerate() {
                let change = apply_docker_compose(
                    dc,
                    manifest.files.len() + idx,
                    &tx_id,
                    &tx_backup_dir,
                    template_files,
                    &vars,
                    &mut backups,
                )?;
                changes.push(change);
            }
        }

        Ok(())
    })();

    let finished_at = Utc::now();

    match result {
        Ok(()) => {
            let any_change = changes.iter().any(|c| c.action != ChangeAction::NoOp);
            ApplyReport {
                transaction_id: tx_id,
                manifest_name: manifest.name.clone(),
                node_id: node_id.to_string(),
                status: if any_change {
                    ApplyStatus::Applied
                } else {
                    ApplyStatus::NoChanges
                },
                changes,
                error: None,
                rollback_performed: false,
                rollback_error: None,
                started_at,
                finished_at,
            }
        }
        Err(err) => {
            let err_msg = format!("{err:#}");
            tracing::error!(
                transaction_id = %tx_id,
                manifest = %manifest.name,
                error = %err_msg,
                "manifest apply failed; initiating transactional rollback"
            );

            let (rollback_performed, rollback_error) = if !backups.is_empty() {
                match perform_rollback(&backups) {
                    Ok(()) => (true, None),
                    Err(rb_err) => (true, Some(format!("{rb_err:#}"))),
                }
            } else {
                (false, None)
            };

            let status = if rollback_performed {
                ApplyStatus::RolledBack
            } else {
                ApplyStatus::Failed
            };

            ApplyReport {
                transaction_id: tx_id,
                manifest_name: manifest.name.clone(),
                node_id: node_id.to_string(),
                status,
                changes,
                error: Some(err_msg),
                rollback_performed,
                rollback_error,
                started_at,
                finished_at,
            }
        }
    }
}

fn is_teardown_manifest(manifest: &Manifest) -> bool {
    if manifest.name.ends_with("-teardown") {
        return true;
    }
    let has_teardown_action = manifest
        .docker_compose
        .iter()
        .any(|dc| dc.state == DockerComposeState::Down)
        || manifest.files.iter().any(|f| f.state == FileState::Absent)
        || manifest
            .packages
            .iter()
            .any(|p| p.state == PackageState::Absent)
        || manifest
            .services
            .iter()
            .any(|s| s.state == ServiceState::Stopped);
    let has_present_packages_or_files = manifest
        .packages
        .iter()
        .any(|p| matches!(p.state, PackageState::Present | PackageState::Latest))
        || manifest.files.iter().any(|f| f.state == FileState::Present);
    has_teardown_action && !has_present_packages_or_files
}

struct BackupRecord {
    target_path: PathBuf,
    backup_path: Option<PathBuf>,
    #[cfg(unix)]
    original_mode: Option<u32>,
}

fn perform_rollback(backups: &[BackupRecord]) -> Result<()> {
    let mut errors = Vec::new();
    for record in backups.iter().rev() {
        match &record.backup_path {
            Some(backup_path) => {
                if let Err(e) = fs::copy(backup_path, &record.target_path) {
                    errors.push(format!(
                        "restore {} from {}: {e}",
                        record.target_path.display(),
                        backup_path.display()
                    ));
                } else {
                    #[cfg(unix)]
                    if let Some(mode) = record.original_mode {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = fs::set_permissions(
                            &record.target_path,
                            fs::Permissions::from_mode(mode),
                        );
                    }
                }
            }
            None => {
                if record.target_path.exists() {
                    if let Err(e) = fs::remove_file(&record.target_path) {
                        errors.push(format!(
                            "remove newly created {}: {e}",
                            record.target_path.display()
                        ));
                    }
                }
            }
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        bail!("rollback encountered errors: {}", errors.join("; "))
    }
}

fn merge_variables(
    manifest_vars: &BTreeMap<String, serde_json::Value>,
    extra_vars: &HashMap<String, String>,
) -> BTreeMap<String, serde_json::Value> {
    let mut merged = manifest_vars.clone();
    let mut secrets_map = match merged.get("secrets") {
        Some(serde_json::Value::Object(map)) => map.clone(),
        _ => serde_json::Map::new(),
    };
    let mut has_secrets = !secrets_map.is_empty();

    for (k, v) in extra_vars {
        if let Some(secret_name) = k.strip_prefix("secrets.") {
            secrets_map.insert(
                secret_name.to_string(),
                serde_json::Value::String(v.clone()),
            );
            has_secrets = true;
        } else {
            merged.insert(k.clone(), serde_json::Value::String(v.clone()));
        }
    }

    if has_secrets {
        merged.insert(
            "secrets".to_string(),
            serde_json::Value::Object(secrets_map),
        );
    }
    merged
}

fn render_source_content(
    content: Option<&str>,
    template: Option<&str>,
    template_files: &HashMap<String, String>,
    vars: &BTreeMap<String, serde_json::Value>,
    resource_label: &str,
) -> Result<Option<String>> {
    if let Some(tmpl_key) = template {
        let tmpl_src = if let Some(src) = template_files.get(tmpl_key) {
            src.clone()
        } else if Path::new(tmpl_key).is_file() {
            fs::read_to_string(tmpl_key)
                .with_context(|| format!("failed to read template file '{tmpl_key}'"))?
        } else {
            bail!(
                "template '{tmpl_key}' for {resource_label} not found in template_files or on disk"
            );
        };
        let mut rendered = render_template(&tmpl_src, vars).with_context(|| {
            format!("failed to render template '{tmpl_key}' for {resource_label}")
        })?;
        if tmpl_src.ends_with('\n') && !rendered.ends_with('\n') {
            rendered.push('\n');
        }
        Ok(Some(rendered))
    } else if let Some(inline) = content {
        let mut rendered = render_template(inline, vars)
            .with_context(|| format!("failed to render inline content for {resource_label}"))?;
        if inline.ends_with('\n') && !rendered.ends_with('\n') {
            rendered.push('\n');
        }
        Ok(Some(rendered))
    } else {
        Ok(None)
    }
}

fn parse_octal_mode(mode_str: &str) -> Result<u32> {
    let trimmed = mode_str.trim().trim_start_matches("0o");
    u32::from_str_radix(trimmed, 8).with_context(|| format!("invalid octal file mode '{mode_str}'"))
}

fn diff_file(
    file: &FileSpec,
    template_files: &HashMap<String, String>,
    vars: &BTreeMap<String, serde_json::Value>,
) -> Result<ResourceChange> {
    let target = Path::new(&file.path);

    if file.state == FileState::Absent {
        if target.is_file() {
            let existing_bytes =
                fs::read(target).with_context(|| format!("failed to read {}", target.display()))?;
            let existing_sha = Some(sha256_hex(&existing_bytes));
            return Ok(ResourceChange {
                resource_type: "file".to_string(),
                resource_id: file.path.clone(),
                action: ChangeAction::Delete,
                before: existing_sha,
                after: None,
                diff: Some("-<file removed>".to_string()),
            });
        } else {
            return Ok(ResourceChange {
                resource_type: "file".to_string(),
                resource_id: file.path.clone(),
                action: ChangeAction::NoOp,
                before: None,
                after: None,
                diff: None,
            });
        }
    }

    let desired_opt = render_source_content(
        file.content.as_deref(),
        file.template.as_deref(),
        template_files,
        vars,
        &file.path,
    )?;

    let existing_bytes = if target.is_file() {
        Some(fs::read(target).with_context(|| format!("failed to read {}", target.display()))?)
    } else {
        None
    };

    let desired_bytes = desired_opt.as_deref().map(str::as_bytes);
    let desired_sha = desired_bytes.map(sha256_hex);
    let existing_sha = existing_bytes.as_deref().map(sha256_hex);

    let mode_differs = check_mode_differs(target, file.mode.as_deref())?;

    let (action, diff) = match (&existing_bytes, desired_bytes) {
        (None, Some(new_b)) => (
            ChangeAction::Create,
            Some(simple_line_diff("", &String::from_utf8_lossy(new_b))),
        ),
        (Some(old_b), Some(new_b)) => {
            if existing_sha != desired_sha || mode_differs {
                (
                    ChangeAction::Update,
                    Some(simple_line_diff(
                        &String::from_utf8_lossy(old_b),
                        &String::from_utf8_lossy(new_b),
                    )),
                )
            } else {
                (ChangeAction::NoOp, None)
            }
        }
        (Some(_), None) => {
            if mode_differs {
                (ChangeAction::Update, Some("mode change".to_string()))
            } else {
                (ChangeAction::NoOp, None)
            }
        }
        (None, None) => (ChangeAction::NoOp, None),
    };

    Ok(ResourceChange {
        resource_type: "file".to_string(),
        resource_id: file.path.clone(),
        action,
        before: existing_sha,
        after: desired_sha,
        diff,
    })
}

fn check_mode_differs(target: &Path, desired_mode: Option<&str>) -> Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Some(mode_str) = desired_mode {
            let wanted = parse_octal_mode(mode_str)?;
            if let Ok(meta) = fs::metadata(target) {
                let current = meta.permissions().mode() & 0o7777;
                return Ok(current != wanted);
            }
        }
    }
    #[cfg(not(unix))]
    {
        if let Some(mode_str) = desired_mode {
            let _ = parse_octal_mode(mode_str)?;
        }
        let _ = target;
    }
    Ok(false)
}

fn apply_file(
    file: &FileSpec,
    idx: usize,
    tx_id: &str,
    tx_backup_dir: &Path,
    template_files: &HashMap<String, String>,
    vars: &BTreeMap<String, serde_json::Value>,
    backups: &mut Vec<BackupRecord>,
) -> Result<ResourceChange> {
    let target = Path::new(&file.path);

    if file.state == FileState::Absent {
        if !target.exists() {
            return Ok(ResourceChange {
                resource_type: "file".to_string(),
                resource_id: file.path.clone(),
                action: ChangeAction::NoOp,
                before: None,
                after: None,
                diff: None,
            });
        }
        if target.is_file() {
            let existing_bytes =
                fs::read(target).with_context(|| format!("failed to read {}", target.display()))?;
            let existing_sha = Some(sha256_hex(&existing_bytes));
            let backup_record = create_backup_record(target, idx, tx_backup_dir)?;
            fs::remove_file(target)
                .with_context(|| format!("failed to remove {}", target.display()))?;
            backups.push(backup_record);
            return Ok(ResourceChange {
                resource_type: "file".to_string(),
                resource_id: file.path.clone(),
                action: ChangeAction::Delete,
                before: existing_sha,
                after: None,
                diff: Some("-<file removed>".to_string()),
            });
        }
        return Ok(ResourceChange {
            resource_type: "file".to_string(),
            resource_id: file.path.clone(),
            action: ChangeAction::NoOp,
            before: None,
            after: None,
            diff: None,
        });
    }

    let desired_opt = render_source_content(
        file.content.as_deref(),
        file.template.as_deref(),
        template_files,
        vars,
        &file.path,
    )?;

    let existing_bytes = if target.is_file() {
        Some(fs::read(target).with_context(|| format!("failed to read {}", target.display()))?)
    } else {
        None
    };

    let existing_sha = existing_bytes.as_deref().map(sha256_hex);
    let desired_bytes = desired_opt.as_deref().map(str::as_bytes);
    let desired_sha = desired_bytes.map(sha256_hex);
    let mode_differs = check_mode_differs(target, file.mode.as_deref())?;

    if existing_sha == desired_sha && !mode_differs {
        return Ok(ResourceChange {
            resource_type: "file".to_string(),
            resource_id: file.path.clone(),
            action: ChangeAction::NoOp,
            before: existing_sha,
            after: desired_sha,
            diff: None,
        });
    }

    let Some(new_bytes) = desired_bytes else {
        // Only permissions/ownership update on an existing file
        if target.is_file() {
            apply_unix_metadata(target, file.mode.as_deref(), file.owner.as_deref())?;
            return Ok(ResourceChange {
                resource_type: "file".to_string(),
                resource_id: file.path.clone(),
                action: ChangeAction::Update,
                before: existing_sha.clone(),
                after: existing_sha,
                diff: Some("metadata updated".to_string()),
            });
        }
        return Ok(ResourceChange {
            resource_type: "file".to_string(),
            resource_id: file.path.clone(),
            action: ChangeAction::NoOp,
            before: None,
            after: None,
            diff: None,
        });
    };

    let action = if existing_bytes.is_some() {
        ChangeAction::Update
    } else {
        ChangeAction::Create
    };

    let diff_text = simple_line_diff(
        &existing_bytes
            .as_deref()
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .unwrap_or_default(),
        &String::from_utf8_lossy(new_bytes),
    );

    // Ensure parent directory exists
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .with_context(|| format!("failed to create parent dir {}", parent.display()))?;

    // Back up existing file (or record that it did not exist so rollback can delete it)
    let backup_record = create_backup_record(target, idx, tx_backup_dir)?;

    // Write to staged temporary file in the same directory so rename is atomic
    let staged_name = format!(".cm-staged-{tx_id}-{idx}.tmp");
    let staged_path = parent.join(staged_name);
    {
        let mut f = File::create(&staged_path)
            .with_context(|| format!("failed to create staged file {}", staged_path.display()))?;
        f.write_all(new_bytes)
            .with_context(|| format!("failed to write staged file {}", staged_path.display()))?;
        f.sync_all()
            .with_context(|| format!("failed to fsync staged file {}", staged_path.display()))?;
    }

    if let Err(e) = apply_unix_metadata(&staged_path, file.mode.as_deref(), file.owner.as_deref()) {
        let _ = fs::remove_file(&staged_path);
        return Err(e);
    }

    // Handle validation command cleanly:
    // - If `validate_cmd` references `CM_STAGED_FILE`, validate before swapping.
    // - Otherwise (e.g. `nginx -t`), swap atomically, validate, and rely on rollback if it fails.
    match file.validate_cmd.as_deref() {
        Some(cmd) if cmd.contains("CM_STAGED_FILE") => {
            if let Err(e) = run_validation_cmd(cmd, Some(&staged_path)) {
                let _ = fs::remove_file(&staged_path);
                return Err(e);
            }
            atomic_replace(&staged_path, target)?;
            backups.push(backup_record);
        }
        Some(cmd) => {
            atomic_replace(&staged_path, target)?;
            backups.push(backup_record);
            run_validation_cmd(cmd, None)?;
        }
        None => {
            atomic_replace(&staged_path, target)?;
            backups.push(backup_record);
        }
    }

    Ok(ResourceChange {
        resource_type: "file".to_string(),
        resource_id: file.path.clone(),
        action,
        before: existing_sha,
        after: desired_sha,
        diff: Some(diff_text),
    })
}

fn create_backup_record(target: &Path, idx: usize, tx_backup_dir: &Path) -> Result<BackupRecord> {
    if target.is_file() {
        let file_name = target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file");
        let backup_path = tx_backup_dir.join(format!("{idx}_{file_name}.bak"));

        #[cfg(unix)]
        let original_mode = {
            use std::os::unix::fs::PermissionsExt;
            fs::metadata(target).ok().map(|m| m.permissions().mode())
        };

        fs::copy(target, &backup_path).with_context(|| {
            format!(
                "failed to back up {} to {}",
                target.display(),
                backup_path.display()
            )
        })?;

        Ok(BackupRecord {
            target_path: target.to_path_buf(),
            backup_path: Some(backup_path),
            #[cfg(unix)]
            original_mode,
        })
    } else {
        Ok(BackupRecord {
            target_path: target.to_path_buf(),
            backup_path: None,
            #[cfg(unix)]
            original_mode: None,
        })
    }
}

fn atomic_replace(staged: &Path, target: &Path) -> Result<()> {
    match fs::rename(staged, target) {
        Ok(()) => Ok(()),
        Err(err) => {
            // On Windows, fall back if rename fails on an existing destination
            #[cfg(windows)]
            {
                if target.exists() {
                    fs::copy(staged, target).with_context(|| {
                        format!(
                            "failed to replace {} from {}: {err}",
                            target.display(),
                            staged.display()
                        )
                    })?;
                    let _ = fs::remove_file(staged);
                    return Ok(());
                }
            }
            let _ = fs::remove_file(staged);
            Err(err).with_context(|| {
                format!(
                    "failed to atomically rename {} -> {}",
                    staged.display(),
                    target.display()
                )
            })
        }
    }
}

fn apply_unix_metadata(path: &Path, mode: Option<&str>, owner: Option<&str>) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Some(mode_str) = mode {
            let parsed = parse_octal_mode(mode_str)?;
            fs::set_permissions(path, fs::Permissions::from_mode(parsed))
                .with_context(|| format!("failed to set mode {mode_str} on {}", path.display()))?;
        }
        if let Some(owner_str) = owner {
            let status = Command::new("chown")
                .arg(owner_str)
                .arg(path)
                .status()
                .with_context(|| format!("failed to execute chown {owner_str}"))?;
            if !status.success() {
                bail!("chown {owner_str} {} failed with {status}", path.display());
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode, owner);
    }
    Ok(())
}

fn run_validation_cmd(cmd: &str, staged_file: Option<&Path>) -> Result<()> {
    let mut command = if cfg!(windows) {
        let mut c = Command::new("cmd");
        c.args(["/C", cmd]);
        c
    } else {
        let mut c = Command::new("sh");
        c.args(["-c", cmd]);
        c
    };

    if let Some(staged) = staged_file {
        command.env("CM_STAGED_FILE", staged);
    }

    let output = command
        .output()
        .with_context(|| format!("failed to spawn validate_cmd '{cmd}'"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        bail!(
            "validate_cmd '{cmd}' failed (exit {:?}): stdout='{}' stderr='{}'",
            output.status.code(),
            stdout.trim(),
            stderr.trim()
        );
    }
    Ok(())
}

// ============================================================================
// Packages
// ============================================================================

#[derive(Debug, Clone, Copy)]
enum PackageManager {
    Apt,
    Dnf,
    Pacman,
}

fn detect_package_manager() -> Option<PackageManager> {
    if command_exists("apt-get") {
        Some(PackageManager::Apt)
    } else if command_exists("dnf") {
        Some(PackageManager::Dnf)
    } else if command_exists("pacman") {
        Some(PackageManager::Pacman)
    } else {
        None
    }
}

fn command_exists(bin: &str) -> bool {
    Command::new(bin)
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn is_package_installed(name: &str) -> Option<bool> {
    if let Ok(out) = Command::new("dpkg-query")
        .args(["-W", "-f=${Status}", name])
        .output()
    {
        let s = String::from_utf8_lossy(&out.stdout);
        return Some(out.status.success() && s.contains("install ok installed"));
    }
    if let Ok(out) = Command::new("rpm").args(["-q", name]).output() {
        return Some(out.status.success());
    }
    if let Ok(out) = Command::new("pacman").args(["-Q", name]).output() {
        return Some(out.status.success());
    }
    None
}

fn diff_package(pkg: &PackageSpec) -> ResourceChange {
    let installed = is_package_installed(&pkg.name);
    let action = match (installed, &pkg.state) {
        (Some(true), PackageState::Present) => ChangeAction::NoOp,
        (Some(false), PackageState::Present) | (None, PackageState::Present) => {
            ChangeAction::Create
        }
        (Some(true), PackageState::Absent) => ChangeAction::Delete,
        (Some(false), PackageState::Absent) | (None, PackageState::Absent) => ChangeAction::NoOp,
        (_, PackageState::Latest) => ChangeAction::Update,
    };

    ResourceChange {
        resource_type: "package".to_string(),
        resource_id: pkg.name.clone(),
        action,
        before: installed.map(|b| if b { "installed" } else { "absent" }.to_string()),
        after: Some(format!("{:?}", pkg.state).to_lowercase()),
        diff: None,
    }
}

fn apply_package(pkg: &PackageSpec) -> Result<ResourceChange> {
    let diff = diff_package(pkg);
    if diff.action == ChangeAction::NoOp {
        return Ok(diff);
    }

    let Some(pm) = detect_package_manager() else {
        bail!(
            "no supported package manager (apt-get, dnf, pacman) available to manage package '{}'",
            pkg.name
        );
    };

    let target_spec = match &pkg.version {
        Some(ver) if matches!(pm, PackageManager::Apt) => format!("{}={ver}", pkg.name),
        Some(ver) if matches!(pm, PackageManager::Dnf) => format!("{}-{ver}", pkg.name),
        _ => pkg.name.clone(),
    };

    let output = match (pm, &pkg.state) {
        (PackageManager::Apt, PackageState::Latest) => {
            let _ = Command::new("apt-get")
                .env("DEBIAN_FRONTEND", "noninteractive")
                .args(["update", "-qq"])
                .output();
            Command::new("apt-get")
                .env("DEBIAN_FRONTEND", "noninteractive")
                .args(["install", "-y", &target_spec])
                .output()
                .context("failed to run apt-get install")?
        }
        (PackageManager::Apt, PackageState::Present) => {
            let first = Command::new("apt-get")
                .env("DEBIAN_FRONTEND", "noninteractive")
                .args(["install", "-y", &target_spec])
                .output()
                .context("failed to run apt-get install")?;
            if first.status.success() {
                first
            } else {
                let _ = Command::new("apt-get")
                    .env("DEBIAN_FRONTEND", "noninteractive")
                    .args(["update", "-qq"])
                    .output();
                Command::new("apt-get")
                    .env("DEBIAN_FRONTEND", "noninteractive")
                    .args(["install", "-y", &target_spec])
                    .output()
                    .context("failed to run apt-get install after apt-get update")?
            }
        }
        (PackageManager::Apt, PackageState::Absent) => Command::new("apt-get")
            .env("DEBIAN_FRONTEND", "noninteractive")
            .args(["remove", "-y", &pkg.name])
            .output()
            .context("failed to run apt-get remove")?,
        (PackageManager::Dnf, PackageState::Present | PackageState::Latest) => Command::new("dnf")
            .args(["install", "-y", &target_spec])
            .output()
            .context("failed to run dnf install")?,
        (PackageManager::Dnf, PackageState::Absent) => Command::new("dnf")
            .args(["remove", "-y", &pkg.name])
            .output()
            .context("failed to run dnf remove")?,
        (PackageManager::Pacman, PackageState::Present | PackageState::Latest) => {
            Command::new("pacman")
                .args(["-S", "--noconfirm", "--needed", &pkg.name])
                .output()
                .context("failed to run pacman -S")?
        }
        (PackageManager::Pacman, PackageState::Absent) => Command::new("pacman")
            .args(["-R", "--noconfirm", &pkg.name])
            .output()
            .context("failed to run pacman -R")?,
    };

    if !output.status.success() {
        bail!(
            "package '{}' operation {:?} failed: {}",
            pkg.name,
            pkg.state,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }

    Ok(diff)
}

// ============================================================================
// Systemd Services
// ============================================================================

fn diff_service(svc: &ServiceSpec) -> ResourceChange {
    let active = Command::new("systemctl")
        .args(["is-active", &svc.name])
        .output()
        .ok()
        .map(|o| o.status.success());

    let action = match (active, &svc.state) {
        (Some(true), ServiceState::Running) => ChangeAction::NoOp,
        (Some(false), ServiceState::Running) | (None, ServiceState::Running) => ChangeAction::Start,
        (Some(true), ServiceState::Stopped) | (None, ServiceState::Stopped) => ChangeAction::Stop,
        (Some(false), ServiceState::Stopped) => ChangeAction::NoOp,
        (_, ServiceState::Restarted) => ChangeAction::Restart,
        (_, ServiceState::Reloaded) => ChangeAction::Reload,
    };

    ResourceChange {
        resource_type: "service".to_string(),
        resource_id: svc.name.clone(),
        action,
        before: active.map(|a| if a { "active" } else { "inactive" }.to_string()),
        after: Some(format!("{:?}", svc.state).to_lowercase()),
        diff: None,
    }
}

fn apply_service(svc: &ServiceSpec) -> Result<ResourceChange> {
    if let Some(enabled) = svc.enabled {
        let sub = if enabled { "enable" } else { "disable" };
        run_systemctl(&[sub, &svc.name])?;
    }

    let change = diff_service(svc);
    match svc.state {
        ServiceState::Running if change.action != ChangeAction::NoOp => {
            run_systemctl(&["start", &svc.name])?;
        }
        ServiceState::Stopped if change.action != ChangeAction::NoOp => {
            run_systemctl(&["stop", &svc.name])?;
        }
        ServiceState::Restarted => {
            run_systemctl(&["restart", &svc.name])?;
        }
        ServiceState::Reloaded => {
            run_systemctl(&["reload-or-restart", &svc.name])?;
        }
        _ => {}
    }

    Ok(change)
}

fn reload_or_restart_service(name: &str) -> Result<()> {
    run_systemctl(&["reload-or-restart", name])
}

fn run_systemctl(args: &[&str]) -> Result<()> {
    let output = Command::new("systemctl")
        .args(args)
        .output()
        .with_context(|| format!("failed to run systemctl {}", args.join(" ")))?;
    if !output.status.success() {
        bail!(
            "systemctl {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

// ============================================================================
// Docker Compose
// ============================================================================

fn diff_docker_compose(
    dc: &DockerComposeSpec,
    template_files: &HashMap<String, String>,
    vars: &BTreeMap<String, serde_json::Value>,
) -> Result<ResourceChange> {
    let desired_opt = render_source_content(
        dc.content.as_deref(),
        dc.content_template.as_deref(),
        template_files,
        vars,
        &dc.path,
    )?;

    let target = Path::new(&dc.path);
    if dc.state == DockerComposeState::Down && !target.is_file() {
        return Ok(ResourceChange {
            resource_type: "docker_compose".to_string(),
            resource_id: format!("{}:{}", dc.project, dc.path),
            action: ChangeAction::NoOp,
            before: None,
            after: None,
            diff: None,
        });
    }

    let existing_sha = if target.is_file() {
        Some(sha256_hex(fs::read(target)?))
    } else {
        None
    };
    let desired_sha = desired_opt.as_deref().map(sha256_hex);

    let action = match dc.state {
        DockerComposeState::Down => {
            if existing_sha.is_some() {
                ChangeAction::Stop
            } else {
                ChangeAction::NoOp
            }
        }
        DockerComposeState::Restarted => ChangeAction::Restart,
        DockerComposeState::Up => {
            if desired_sha.is_some() && existing_sha != desired_sha {
                if existing_sha.is_none() {
                    ChangeAction::Create
                } else {
                    ChangeAction::Update
                }
            } else {
                ChangeAction::Start
            }
        }
    };

    Ok(ResourceChange {
        resource_type: "docker_compose".to_string(),
        resource_id: format!("{}:{}", dc.project, dc.path),
        action,
        before: existing_sha,
        after: desired_sha,
        diff: None,
    })
}

fn apply_docker_compose(
    dc: &DockerComposeSpec,
    idx: usize,
    tx_id: &str,
    tx_backup_dir: &Path,
    template_files: &HashMap<String, String>,
    vars: &BTreeMap<String, serde_json::Value>,
    backups: &mut Vec<BackupRecord>,
) -> Result<ResourceChange> {
    let desired_opt = render_source_content(
        dc.content.as_deref(),
        dc.content_template.as_deref(),
        template_files,
        vars,
        &dc.path,
    )?;

    let target = Path::new(&dc.path);
    if dc.state == DockerComposeState::Down && !target.is_file() {
        return Ok(ResourceChange {
            resource_type: "docker_compose".to_string(),
            resource_id: format!("{}:{}", dc.project, dc.path),
            action: ChangeAction::NoOp,
            before: None,
            after: None,
            diff: None,
        });
    }

    let existing_sha = if target.is_file() {
        Some(sha256_hex(fs::read(target)?))
    } else {
        None
    };
    let desired_sha = desired_opt.as_deref().map(sha256_hex);

    if let Some(ref rendered) = desired_opt {
        if existing_sha != desired_sha {
            let parent = target
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            fs::create_dir_all(parent)?;
            let backup_record = create_backup_record(target, idx, tx_backup_dir)?;
            let staged_path = parent.join(format!(".cm-compose-{tx_id}-{idx}.tmp"));
            fs::write(&staged_path, rendered.as_bytes())?;
            atomic_replace(&staged_path, target)?;
            backups.push(backup_record);
        }
    }

    let args: Vec<&str> = match dc.state {
        DockerComposeState::Up => vec!["compose", "-p", &dc.project, "-f", &dc.path, "up", "-d"],
        DockerComposeState::Down => vec!["compose", "-p", &dc.project, "-f", &dc.path, "down"],
        DockerComposeState::Restarted => {
            vec!["compose", "-p", &dc.project, "-f", &dc.path, "restart"]
        }
    };

    let output = Command::new("docker")
        .args(&args)
        .output()
        .with_context(|| format!("failed to run docker {}", args.join(" ")))?;
    if !output.status.success() {
        bail!(
            "docker {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }

    let action = match dc.state {
        DockerComposeState::Up => {
            if existing_sha.is_none() {
                ChangeAction::Create
            } else if existing_sha != desired_sha {
                ChangeAction::Update
            } else {
                ChangeAction::Start
            }
        }
        DockerComposeState::Down => ChangeAction::Stop,
        DockerComposeState::Restarted => ChangeAction::Restart,
    };

    Ok(ResourceChange {
        resource_type: "docker_compose".to_string(),
        resource_id: format!("{}:{}", dc.project, dc.path),
        action,
        before: existing_sha,
        after: desired_sha,
        diff: None,
    })
}

fn simple_line_diff(before: &str, after: &str) -> String {
    let mut out = String::new();
    for line in before.lines() {
        out.push('-');
        out.push_str(line);
        out.push('\n');
    }
    for line in after.lines() {
        out.push('+');
        out.push_str(line);
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use cm_core::TargetSelector;
    use tempfile::tempdir;

    fn file_manifest(files: Vec<FileSpec>, vars: BTreeMap<String, serde_json::Value>) -> Manifest {
        Manifest {
            name: "test-manifest".to_string(),
            targets: TargetSelector::default(),
            variables: vars,
            packages: vec![],
            files,
            services: vec![],
            docker_compose: vec![],
        }
    }

    #[test]
    fn diff_manifest_detects_create_update_and_noop_via_sha256() {
        let dir = tempdir().expect("tempdir");
        let new_file = dir.path().join("new.conf");
        let existing_same = dir.path().join("same.conf");
        let existing_changed = dir.path().join("changed.conf");

        fs::write(&existing_same, "port=8080\n").expect("write same");
        fs::write(&existing_changed, "port=80\n").expect("write changed");

        let mut vars = BTreeMap::new();
        vars.insert("port".to_string(), serde_json::json!(8080));

        let manifest = file_manifest(
            vec![
                FileSpec {
                    path: new_file.to_string_lossy().into_owned(),
                    state: FileState::Present,
                    content: Some("port={{ port }}\n".to_string()),
                    template: None,
                    owner: None,
                    mode: None,
                    validate_cmd: None,
                    notify_service: None,
                },
                FileSpec {
                    path: existing_same.to_string_lossy().into_owned(),
                    state: FileState::Present,
                    content: Some("port={{ port }}\n".to_string()),
                    template: None,
                    owner: None,
                    mode: None,
                    validate_cmd: None,
                    notify_service: None,
                },
                FileSpec {
                    path: existing_changed.to_string_lossy().into_owned(),
                    state: FileState::Present,
                    content: Some("port={{ port }}\n".to_string()),
                    template: None,
                    owner: None,
                    mode: None,
                    validate_cmd: None,
                    notify_service: None,
                },
            ],
            vars,
        );

        let report = diff_manifest(&manifest).expect("diff_manifest");
        assert!(report.has_changes);
        assert_eq!(report.changes.len(), 3);
        assert_eq!(report.changes[0].action, ChangeAction::Create);
        assert_eq!(report.changes[1].action, ChangeAction::NoOp);
        assert_eq!(report.changes[2].action, ChangeAction::Update);
        assert_ne!(report.changes[2].before, report.changes[2].after);
    }

    #[test]
    fn apply_manifest_creates_and_updates_files_with_templates() {
        let dir = tempdir().expect("tempdir");
        let backup_root = dir.path().join("backups");
        let target_a = dir.path().join("etc").join("app.conf");
        let target_b = dir.path().join("etc").join("web.conf");

        let mut vars = BTreeMap::new();
        vars.insert("host".to_string(), serde_json::json!("app.internal"));
        vars.insert("port".to_string(), serde_json::json!(9000));

        let mut templates = HashMap::new();
        templates.insert(
            "templates/web.conf.j2".to_string(),
            "server_name {{ host }};\nlisten {{ port }};\n".to_string(),
        );

        let manifest = file_manifest(
            vec![
                FileSpec {
                    path: target_a.to_string_lossy().into_owned(),
                    state: FileState::Present,
                    content: Some("upstream={{ host }}:{{ port }}\n".to_string()),
                    template: None,
                    owner: None,
                    mode: Some("0644".to_string()),
                    validate_cmd: None,
                    notify_service: None,
                },
                FileSpec {
                    path: target_b.to_string_lossy().into_owned(),
                    state: FileState::Present,
                    content: None,
                    template: Some("templates/web.conf.j2".to_string()),
                    owner: None,
                    mode: Some("0644".to_string()),
                    validate_cmd: None,
                    notify_service: None,
                },
            ],
            vars,
        );

        let report = apply_manifest_with_context(
            "node-1",
            &manifest,
            &templates,
            &HashMap::new(),
            &backup_root,
        );
        assert_eq!(
            report.status,
            ApplyStatus::Applied,
            "error: {:?}",
            report.error
        );
        assert!(!report.rollback_performed);
        assert_eq!(
            fs::read_to_string(&target_a).expect("read a"),
            "upstream=app.internal:9000\n"
        );
        assert_eq!(
            fs::read_to_string(&target_b).expect("read b"),
            "server_name app.internal;\nlisten 9000;\n"
        );

        // Second apply should be idempotent (NoChanges)
        let report2 = apply_manifest_with_context(
            "node-1",
            &manifest,
            &templates,
            &HashMap::new(),
            &backup_root,
        );
        assert_eq!(report2.status, ApplyStatus::NoChanges);
    }

    #[test]
    fn apply_manifest_rolls_back_all_files_when_validate_cmd_fails() {
        let dir = tempdir().expect("tempdir");
        let backup_root = dir.path().join("backups");
        let original_file = dir.path().join("nginx.conf");
        let brand_new_file = dir.path().join("extra.conf");

        fs::write(&original_file, "good_config=true\n").expect("write original");

        let failing_cmd = if cfg!(windows) { "exit /b 1" } else { "exit 1" };

        let manifest = file_manifest(
            vec![
                // File 1: newly created file in the same transaction
                FileSpec {
                    path: brand_new_file.to_string_lossy().into_owned(),
                    state: FileState::Present,
                    content: Some("temporary_new_file\n".to_string()),
                    template: None,
                    owner: None,
                    mode: None,
                    validate_cmd: None,
                    notify_service: None,
                },
                // File 2: updates existing file and fails validation
                FileSpec {
                    path: original_file.to_string_lossy().into_owned(),
                    state: FileState::Present,
                    content: Some("BROKEN_CONFIG!!!\n".to_string()),
                    template: None,
                    owner: None,
                    mode: None,
                    validate_cmd: Some(failing_cmd.to_string()),
                    notify_service: None,
                },
            ],
            BTreeMap::new(),
        );

        let report = apply_manifest(&manifest, &backup_root);
        assert_eq!(report.status, ApplyStatus::RolledBack);
        assert!(report.rollback_performed);
        assert!(report.rollback_error.is_none());
        assert!(report.error.is_some());

        // Original file MUST be restored to its exact prior content
        assert_eq!(
            fs::read_to_string(&original_file).expect("read restored"),
            "good_config=true\n"
        );
        // Newly created file from the same transaction MUST be removed on rollback
        assert!(
            !brand_new_file.exists(),
            "newly created file should be removed during rollback"
        );
    }

    #[test]
    fn apply_manifest_validates_staged_file_env_var_before_swap() {
        let dir = tempdir().expect("tempdir");
        let backup_root = dir.path().join("backups");
        let target_file = dir.path().join("staged.conf");
        fs::write(&target_file, "original\n").expect("write original");

        // Command that fails while referencing CM_STAGED_FILE
        let fail_staged_cmd = if cfg!(windows) {
            "if defined CM_STAGED_FILE (exit /b 1) else (exit /b 0)"
        } else {
            "test -n \"$CM_STAGED_FILE\" && exit 1"
        };

        let manifest = file_manifest(
            vec![FileSpec {
                path: target_file.to_string_lossy().into_owned(),
                state: FileState::Present,
                content: Some("updated\n".to_string()),
                template: None,
                owner: None,
                mode: None,
                validate_cmd: Some(fail_staged_cmd.to_string()),
                notify_service: None,
            }],
            BTreeMap::new(),
        );

        let report = apply_manifest(&manifest, &backup_root);
        assert!(matches!(
            report.status,
            ApplyStatus::Failed | ApplyStatus::RolledBack
        ));
        assert_eq!(
            fs::read_to_string(&target_file).expect("read original"),
            "original\n"
        );
    }

    #[test]
    fn diff_manifest_detects_absent_file_delete_and_noop() {
        let dir = tempdir().expect("tempdir");
        let existing_file = dir.path().join("obsolete.conf");
        let missing_file = dir.path().join("already-gone.conf");

        let original_content = "legacy=true\n";
        fs::write(&existing_file, original_content).expect("write existing");

        let manifest = file_manifest(
            vec![
                FileSpec {
                    path: existing_file.to_string_lossy().into_owned(),
                    state: FileState::Absent,
                    content: None,
                    template: None,
                    owner: None,
                    mode: None,
                    validate_cmd: None,
                    notify_service: None,
                },
                FileSpec {
                    path: missing_file.to_string_lossy().into_owned(),
                    state: FileState::Absent,
                    content: None,
                    template: None,
                    owner: None,
                    mode: None,
                    validate_cmd: None,
                    notify_service: None,
                },
            ],
            BTreeMap::new(),
        );

        let report = diff_manifest(&manifest).expect("diff_manifest");
        assert!(report.has_changes);
        assert_eq!(report.changes.len(), 2);

        assert_eq!(report.changes[0].action, ChangeAction::Delete);
        assert_eq!(
            report.changes[0].before,
            Some(sha256_hex(original_content.as_bytes()))
        );
        assert_eq!(report.changes[0].after, None);
        assert_eq!(report.changes[0].diff.as_deref(), Some("-<file removed>"));

        assert_eq!(report.changes[1].action, ChangeAction::NoOp);
        assert_eq!(report.changes[1].before, None);
        assert_eq!(report.changes[1].after, None);
        assert_eq!(report.changes[1].diff, None);
    }

    #[test]
    fn apply_manifest_deletes_absent_file_cleanly_and_is_idempotent() {
        let dir = tempdir().expect("tempdir");
        let backup_root = dir.path().join("backups");
        let target_file = dir.path().join("to-delete.conf");

        fs::write(&target_file, "secret=123\n").expect("write target");
        assert!(target_file.exists());

        let manifest = file_manifest(
            vec![FileSpec {
                path: target_file.to_string_lossy().into_owned(),
                state: FileState::Absent,
                content: None,
                template: None,
                owner: None,
                mode: None,
                validate_cmd: None,
                notify_service: None,
            }],
            BTreeMap::new(),
        );

        let report = apply_manifest(&manifest, &backup_root);
        assert_eq!(
            report.status,
            ApplyStatus::Applied,
            "error: {:?}",
            report.error
        );
        assert!(!report.rollback_performed);
        assert_eq!(report.changes.len(), 1);
        assert_eq!(report.changes[0].action, ChangeAction::Delete);
        assert_eq!(report.changes[0].diff.as_deref(), Some("-<file removed>"));
        assert!(
            !target_file.exists(),
            "absent file should have been deleted"
        );

        // Second apply should be a no-op
        let report2 = apply_manifest(&manifest, &backup_root);
        assert_eq!(report2.status, ApplyStatus::NoChanges);
        assert_eq!(report2.changes[0].action, ChangeAction::NoOp);
    }

    #[test]
    fn apply_manifest_rolls_back_deleted_absent_file_when_later_step_fails() {
        let dir = tempdir().expect("tempdir");
        let backup_root = dir.path().join("backups");
        let deleted_file = dir.path().join("important.conf");
        let failing_file = dir.path().join("broken.conf");

        let original_contents = "precious_data=keep_me\nline2=42\n";
        fs::write(&deleted_file, original_contents).expect("write important file");

        let failing_cmd = if cfg!(windows) { "exit /b 1" } else { "exit 1" };

        let manifest = file_manifest(
            vec![
                // Step 1: delete an existing file
                FileSpec {
                    path: deleted_file.to_string_lossy().into_owned(),
                    state: FileState::Absent,
                    content: None,
                    template: None,
                    owner: None,
                    mode: None,
                    validate_cmd: None,
                    notify_service: None,
                },
                // Step 2: later step fails validation
                FileSpec {
                    path: failing_file.to_string_lossy().into_owned(),
                    state: FileState::Present,
                    content: Some("invalid\n".to_string()),
                    template: None,
                    owner: None,
                    mode: None,
                    validate_cmd: Some(failing_cmd.to_string()),
                    notify_service: None,
                },
            ],
            BTreeMap::new(),
        );

        let report = apply_manifest(&manifest, &backup_root);
        assert_eq!(report.status, ApplyStatus::RolledBack);
        assert!(report.rollback_performed);
        assert!(report.rollback_error.is_none());
        assert!(report.error.is_some());

        // The deleted file MUST be restored with its exact original contents
        assert!(
            deleted_file.exists(),
            "deleted file must be restored on rollback"
        );
        assert_eq!(
            fs::read_to_string(&deleted_file).expect("read restored deleted file"),
            original_contents
        );
        assert!(
            !failing_file.exists(),
            "failed new file must be removed on rollback"
        );
    }

    #[test]
    fn teardown_detection_and_idempotent_compose_down_when_missing() {
        let dir = tempdir().expect("tempdir");
        let backup_root = dir.path().join("backups");
        let missing_compose = dir.path().join("docker-compose.yml");
        let old_cfg = dir.path().join("stack.env");
        fs::write(&old_cfg, "KEY=VAL\n").expect("write stack.env");

        let manifest = Manifest {
            name: "app-teardown".to_string(),
            targets: TargetSelector::default(),
            variables: BTreeMap::new(),
            packages: vec![],
            files: vec![FileSpec {
                path: old_cfg.to_string_lossy().into_owned(),
                state: FileState::Absent,
                content: None,
                template: None,
                owner: None,
                mode: None,
                validate_cmd: None,
                notify_service: None,
            }],
            services: vec![],
            docker_compose: vec![DockerComposeSpec {
                project: "app".to_string(),
                path: missing_compose.to_string_lossy().into_owned(),
                content: None,
                content_template: None,
                state: DockerComposeState::Down,
            }],
        };

        assert!(is_teardown_manifest(&manifest));

        let report = apply_manifest(&manifest, &backup_root);
        assert_eq!(
            report.status,
            ApplyStatus::Applied,
            "error: {:?}",
            report.error
        );
        // Teardown order: docker_compose (index 0) ran BEFORE files (index 1)
        assert_eq!(report.changes.len(), 2);
        assert_eq!(report.changes[0].resource_type, "docker_compose");
        assert_eq!(report.changes[0].action, ChangeAction::NoOp);
        assert_eq!(report.changes[1].resource_type, "file");
        assert_eq!(report.changes[1].action, ChangeAction::Delete);
        assert!(!old_cfg.exists());
    }
}
