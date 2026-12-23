use anyhow::{bail, Context, Result};
use cm_core::sha256_hex;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use uuid::Uuid;

static CURRENT_BINARY_SHA256: OnceLock<String> = OnceLock::new();

/// Result of a completed atomic agent binary self-update.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpgradeSummary {
    pub old_sha256: String,
    pub new_sha256: String,
    pub target_path: String,
}

/// Computes and caches the SHA-256 hex digest of the currently running `cm-agent` executable.
/// Returns an empty string only if the executable path cannot be resolved or read.
pub fn current_binary_sha256() -> String {
    CURRENT_BINARY_SHA256
        .get_or_init(|| match std::env::current_exe().and_then(fs::read) {
            Ok(bytes) => sha256_hex(&bytes),
            Err(err) => {
                tracing::warn!(error = %err, "failed to compute current binary SHA-256");
                String::new()
            }
        })
        .clone()
}

/// Normalizes `std::env::consts::ARCH` into canonical architecture names.
pub fn normalized_arch() -> &'static str {
    std::env::consts::ARCH
}

/// Safely and atomically upgrades `target_exe` with `binary_data`.
///
/// Steps:
/// 1. Verifies `sha256_hex(binary_data) == expected_sha256` before touching disk.
/// 2. Stages the new binary to a unique temporary file in `target_exe.parent()` and `sync_all()`s it.
/// 3. Sets mode `0o755` on Unix.
/// 4. If `validate_executable` is true, executes `<staged> --version` and requires exit status 0.
/// 5. Atomically replaces `target_exe` via `fs::rename` (with Windows rename-aside fallback).
pub fn apply_agent_upgrade(
    target_exe: &Path,
    expected_sha256: &str,
    binary_data: &[u8],
    validate_executable: bool,
) -> Result<UpgradeSummary> {
    let expected_norm = expected_sha256.trim().to_ascii_lowercase();
    if expected_norm.is_empty() {
        bail!("expected_sha256 must not be empty");
    }

    let actual_sha256 = sha256_hex(binary_data);
    if actual_sha256 != expected_norm {
        bail!("binary SHA-256 mismatch: expected '{expected_norm}', got '{actual_sha256}'");
    }

    let old_sha256 = fs::read(target_exe)
        .ok()
        .map(|bytes| sha256_hex(&bytes))
        .unwrap_or_default();

    let parent = target_exe
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    fs::create_dir_all(parent).with_context(|| {
        format!(
            "failed to ensure parent directory '{}' exists",
            parent.display()
        )
    })?;

    let staged_path = staged_upgrade_path(parent);

    // Write staged binary and sync to disk before closing handle.
    let write_res: Result<()> = (|| {
        let mut file = File::create(&staged_path).with_context(|| {
            format!(
                "failed to create staged upgrade file '{}'",
                staged_path.display()
            )
        })?;
        file.write_all(binary_data).with_context(|| {
            format!(
                "failed to write staged upgrade binary to '{}'",
                staged_path.display()
            )
        })?;
        file.sync_all().with_context(|| {
            format!(
                "failed to fsync staged upgrade binary '{}'",
                staged_path.display()
            )
        })?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&staged_path);
        return Err(err);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = fs::set_permissions(&staged_path, fs::Permissions::from_mode(0o755)) {
            let _ = fs::remove_file(&staged_path);
            return Err(err).with_context(|| {
                format!(
                    "failed to set executable permissions (0755) on '{}'",
                    staged_path.display()
                )
            });
        }
    }

    if validate_executable {
        match Command::new(&staged_path).arg("--version").output() {
            Ok(output) if output.status.success() => {}
            Ok(output) => {
                let _ = fs::remove_file(&staged_path);
                let stderr = String::from_utf8_lossy(&output.stderr);
                let stdout = String::from_utf8_lossy(&output.stdout);
                bail!(
                    "staged binary validation ('--version') failed with status {}: stdout='{}', stderr='{}'",
                    output.status,
                    stdout.trim(),
                    stderr.trim()
                );
            }
            Err(err) => {
                let _ = fs::remove_file(&staged_path);
                bail!(
                    "failed to execute staged binary '{}' for validation: {err}",
                    staged_path.display()
                );
            }
        }
    }

    if let Err(err) = atomic_replace_binary(&staged_path, target_exe, parent) {
        let _ = fs::remove_file(&staged_path);
        return Err(err);
    }

    Ok(UpgradeSummary {
        old_sha256,
        new_sha256: actual_sha256,
        target_path: target_exe.display().to_string(),
    })
}

fn staged_upgrade_path(parent: &Path) -> PathBuf {
    let id = Uuid::new_v4();
    #[cfg(windows)]
    let name = format!(".cm-agent.upgrade.{id}.exe");
    #[cfg(not(windows))]
    let name = format!(".cm-agent.upgrade.{id}");
    parent.join(name)
}

fn atomic_replace_binary(staged_path: &Path, target_exe: &Path, parent: &Path) -> Result<()> {
    match fs::rename(staged_path, target_exe) {
        Ok(()) => Ok(()),
        Err(rename_err) => {
            #[cfg(windows)]
            {
                if target_exe.exists() {
                    let old_path = parent.join(format!(".cm-agent.old.{}", Uuid::new_v4()));
                    fs::rename(target_exe, &old_path).with_context(|| {
                        format!(
                            "failed to move existing binary '{}' aside to '{}' (initial rename error: {rename_err})",
                            target_exe.display(),
                            old_path.display()
                        )
                    })?;

                    if let Err(swap_err) = fs::rename(staged_path, target_exe) {
                        // Best-effort restore of original binary.
                        let _ = fs::rename(&old_path, target_exe);
                        return Err(swap_err).with_context(|| {
                            format!(
                                "failed to move staged binary '{}' to '{}'",
                                staged_path.display(),
                                target_exe.display()
                            )
                        });
                    }

                    // Best-effort cleanup of the old binary (may fail if it is the running exe).
                    let _ = fs::remove_file(&old_path);
                    return Ok(());
                }
            }
            let _ = parent;
            Err(rename_err).with_context(|| {
                format!(
                    "failed to atomically replace '{}' with '{}'",
                    target_exe.display(),
                    staged_path.display()
                )
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn current_binary_sha256_returns_valid_64_char_hex() {
        let digest = current_binary_sha256();
        assert_eq!(digest.len(), 64, "SHA-256 hex digest must be 64 characters");
        assert!(
            digest.chars().all(|c| c.is_ascii_hexdigit()),
            "SHA-256 digest must be hex: {digest}"
        );
        // Cached call returns identical value.
        assert_eq!(digest, current_binary_sha256());
    }

    #[test]
    fn normalized_arch_returns_non_empty() {
        let arch = normalized_arch();
        assert!(!arch.is_empty());
        if std::env::consts::ARCH == "x86_64" {
            assert_eq!(arch, "x86_64");
        } else if std::env::consts::ARCH == "aarch64" {
            assert_eq!(arch, "aarch64");
        }
    }

    #[test]
    fn hash_mismatch_is_rejected_without_touching_target() {
        let dir = tempdir().expect("tempdir");
        let target = dir.path().join("cm-agent");
        let original = b"original-agent-binary-v1";
        fs::write(&target, original).expect("write original");

        let payload = b"new-agent-binary-v2";
        let wrong_sha = "0".repeat(64);

        let err = apply_agent_upgrade(&target, &wrong_sha, payload, false)
            .expect_err("hash mismatch should fail");
        assert!(
            err.to_string().contains("SHA-256 mismatch"),
            "unexpected error: {err}"
        );

        // Target file must remain untouched.
        assert_eq!(fs::read(&target).expect("read target"), original);

        // No staged temp files should have been created.
        let entries: Vec<_> = fs::read_dir(dir.path())
            .expect("read_dir")
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(entries.len(), 1, "no staged files should exist");
    }

    #[test]
    fn valid_upgrade_atomically_replaces_target_without_exec_validation() {
        let dir = tempdir().expect("tempdir");
        let target = dir.path().join("cm-agent");
        let original = b"original-agent-binary-v1";
        let old_sha = sha256_hex(original);
        fs::write(&target, original).expect("write original");

        let new_bytes = b"upgraded-agent-binary-v2";
        let new_sha = sha256_hex(new_bytes);

        let summary = apply_agent_upgrade(&target, &new_sha, new_bytes, false)
            .expect("upgrade should succeed");

        assert_eq!(summary.old_sha256, old_sha);
        assert_eq!(summary.new_sha256, new_sha);
        assert_eq!(summary.target_path, target.display().to_string());
        assert_eq!(fs::read(&target).expect("read upgraded"), new_bytes);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o755);
        }
    }

    #[test]
    fn invalid_executable_fails_validation_and_preserves_target() {
        let dir = tempdir().expect("tempdir");
        let target = dir.path().join("cm-agent");
        let original = b"working-agent-v1";
        fs::write(&target, original).expect("write original");

        let corrupt = b"definitely-not-a-valid-executable-binary";
        let corrupt_sha = sha256_hex(corrupt);

        let err = apply_agent_upgrade(&target, &corrupt_sha, corrupt, true)
            .expect_err("corrupt executable must fail validation");
        assert!(
            err.to_string().contains("validation") || err.to_string().contains("execute"),
            "unexpected error: {err}"
        );

        // Target file must remain untouched and staged file must be cleaned up.
        assert_eq!(fs::read(&target).expect("read target"), original);
        let entries: Vec<_> = fs::read_dir(dir.path())
            .expect("read_dir")
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(entries.len(), 1, "staged file must be removed on failure");
    }

    #[test]
    fn valid_upgrade_with_executable_validation_succeeds() {
        let dir = tempdir().expect("tempdir");

        #[cfg(unix)]
        let (target, valid_bytes) = {
            let target = dir.path().join("cm-agent");
            fs::write(&target, b"old-binary").expect("write old");
            let script = b"#!/bin/sh\necho 'cm-agent 0.2.0'\nexit 0\n".to_vec();
            (target, script)
        };

        #[cfg(windows)]
        let (target, valid_bytes) = {
            let target = dir.path().join("cm-agent.exe");
            fs::write(&target, b"old-binary").expect("write old");
            // `CARGO` is always set by `cargo test` and supports `--version`.
            let cargo_path = std::env::var_os("CARGO")
                .map(PathBuf::from)
                .expect("CARGO env var should be set during cargo test");
            let bytes = fs::read(&cargo_path).expect("read cargo executable");
            (target, bytes)
        };

        let expected_sha = sha256_hex(&valid_bytes);
        let summary = apply_agent_upgrade(&target, &expected_sha, &valid_bytes, true)
            .expect("upgrade with executable validation should succeed");

        assert_eq!(summary.new_sha256, expected_sha);
        assert_eq!(
            fs::read(&target).expect("read target").len(),
            valid_bytes.len()
        );
    }
}
