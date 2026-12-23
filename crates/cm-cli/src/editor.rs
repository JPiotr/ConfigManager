use anyhow::{anyhow, bail, Context, Result};
use crossterm::{
    cursor::{Hide, Show},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{backend::Backend, Terminal};
use std::env;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Detects the user's preferred external terminal editor.
///
/// Checks in order:
/// 1. `$VISUAL`
/// 2. `$EDITOR`
/// 3. `PATH` lookup for `nvim`, `vim`, `nano`, `vi`
/// 4. On Windows, `notepad.exe` as a final fallback.
pub fn detect_editor() -> Option<String> {
    for var in ["VISUAL", "EDITOR"] {
        if let Ok(val) = env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }

    for candidate in ["nvim", "vim", "nano", "vi"] {
        if let Some(found) = find_in_path(candidate) {
            return Some(found);
        }
    }

    #[cfg(windows)]
    {
        if let Some(found) = find_in_path("notepad.exe") {
            return Some(found);
        }
        Some("notepad.exe".to_string())
    }

    #[cfg(not(windows))]
    None
}

fn find_in_path(binary: &str) -> Option<String> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        if let Some(found) = probe_dir_for_binary(&dir, binary) {
            return Some(found.to_string_lossy().into_owned());
        }
    }
    None
}

fn probe_dir_for_binary(dir: &Path, binary: &str) -> Option<PathBuf> {
    let direct = dir.join(binary);
    if direct.is_file() {
        return Some(direct);
    }

    #[cfg(windows)]
    {
        if Path::new(binary).extension().is_none() {
            for ext in ["exe", "cmd", "bat"] {
                let candidate = dir.join(format!("{binary}.{ext}"));
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }

    None
}

/// Splits an editor specification (e.g. `"nvim"`, `"code --wait"`, `"\"C:\\Program Files\\vim\\vim.exe\" -u NONE"`)
/// into `(program, args)`.
fn split_editor_command(editor_spec: &str) -> Result<(String, Vec<String>)> {
    let trimmed = editor_spec.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("editor command is empty"));
    }

    // If the entire spec points directly to an existing executable (e.g. an unquoted
    // Windows path containing spaces like `C:\Program Files\Neovim\bin\nvim.exe`),
    // do not split it on whitespace.
    if Path::new(trimmed).is_file() {
        return Ok((trimmed.to_string(), Vec::new()));
    }

    let mut parts = Vec::new();
    let mut current = String::new();
    let mut in_quotes: Option<char> = None;

    for ch in trimmed.chars() {
        match in_quotes {
            Some(q) if ch == q => {
                in_quotes = None;
            }
            Some(_) => current.push(ch),
            None if ch == '"' || ch == '\'' => {
                in_quotes = Some(ch);
            }
            None if ch.is_whitespace() => {
                if !current.is_empty() {
                    parts.push(std::mem::take(&mut current));
                }
            }
            None => current.push(ch),
        }
    }
    if !current.is_empty() {
        parts.push(current);
    }

    let mut iter = parts.into_iter();
    let program = iter
        .next()
        .ok_or_else(|| anyhow!("editor command is empty"))?;
    let args: Vec<String> = iter.collect();
    Ok((program, args))
}

fn sanitize_filename_hint(hint: &str) -> String {
    let sanitized: String = hint
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .take(40)
        .collect();
    let trimmed = sanitized.trim_matches('-');
    if trimmed.is_empty() {
        "config".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Suspends the interactive TUI, opens `initial_yaml` in the user's external editor
/// (`$VISUAL` / `$EDITOR` / `nvim` / `vim` / `nano` / `vi`), always restores the TUI
/// cleanly even on error, and returns `Ok(Some(edited_yaml))` if modified or `Ok(None)` if unchanged.
pub fn edit_yaml_in_external_editor<B: Backend>(
    terminal: &mut Terminal<B>,
    initial_yaml: &str,
    filename_hint: &str,
) -> Result<Option<String>> {
    let editor_spec = detect_editor().ok_or_else(|| {
        anyhow!("No external editor found. Set $VISUAL or $EDITOR, or install nvim/vim/nano.")
    })?;
    let (program, args) = split_editor_command(&editor_spec)?;

    let prefix = format!("cmctl-{}-", sanitize_filename_hint(filename_hint));
    let mut temp = tempfile::Builder::new()
        .prefix(&prefix)
        .suffix(".yaml")
        .tempfile()
        .context("failed to create temporary YAML file for external editor")?;
    temp.write_all(initial_yaml.as_bytes())
        .context("failed to write initial YAML to temporary file")?;
    temp.flush()
        .context("failed to flush temporary YAML file")?;
    // Close the open file handle before launching the editor (critical on Windows
    // so editors like Neovim can write/rename the file without sharing violations).
    let temp_path = temp.into_temp_path();

    // Suspend TUI cleanly
    let _ = disable_raw_mode();
    let _ = execute!(io::stdout(), LeaveAlternateScreen, Show);

    let spawn_result = Command::new(&program)
        .args(&args)
        .arg(temp_path.as_os_str())
        .status();

    // Always restore TUI even if the editor fails to spawn or exits non-zero
    let _ = execute!(io::stdout(), EnterAlternateScreen, Hide);
    let _ = enable_raw_mode();
    let _ = terminal.clear();

    let status = spawn_result
        .with_context(|| format!("failed to launch external editor '{editor_spec}'"))?;

    if !status.success() {
        bail!(
            "external editor '{}' exited with status {}",
            program,
            status
                .code()
                .map(|c| c.to_string())
                .unwrap_or_else(|| "signal".to_string())
        );
    }

    let edited = std::fs::read_to_string(&temp_path)
        .context("failed to read edited YAML from temporary file")?;

    if edited == initial_yaml {
        Ok(None)
    } else {
        Ok(Some(edited))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_editor_does_not_panic() {
        let detected = detect_editor();
        #[cfg(windows)]
        assert!(
            detected.is_some(),
            "Windows should at least fall back to notepad.exe"
        );
        if let Some(ed) = detected {
            assert!(!ed.trim().is_empty());
        }
    }

    #[test]
    fn split_editor_command_handles_args_and_quotes() {
        let (prog, args) = split_editor_command("nvim -u NONE").expect("split nvim");
        assert_eq!(prog, "nvim");
        assert_eq!(args, vec!["-u", "NONE"]);

        let (prog2, args2) =
            split_editor_command(r#""C:\Program Files\Neovim\bin\nvim.exe" --clean"#)
                .expect("split quoted");
        assert_eq!(prog2, r"C:\Program Files\Neovim\bin\nvim.exe");
        assert_eq!(args2, vec!["--clean"]);

        // Unquoted path with spaces pointing to an existing file must not be split
        let dir = tempfile::tempdir().expect("tempdir");
        let spaced_dir = dir.path().join("Program Files").join("Neovim");
        std::fs::create_dir_all(&spaced_dir).expect("mkdir");
        let fake_exe = spaced_dir.join("nvim.exe");
        std::fs::write(&fake_exe, b"").expect("write");
        let (prog3, args3) =
            split_editor_command(&fake_exe.to_string_lossy()).expect("split unquoted file path");
        assert_eq!(prog3, fake_exe.to_string_lossy());
        assert!(args3.is_empty());

        assert!(split_editor_command("   ").is_err());
    }

    #[test]
    fn sanitize_filename_hint_strips_unsafe_chars() {
        assert_eq!(sanitize_filename_hint("stack-nginx"), "stack-nginx");
        assert_eq!(sanitize_filename_hint("my/bad:name*1"), "my-bad-name-1");
        assert_eq!(sanitize_filename_hint("///"), "config");
    }
}
