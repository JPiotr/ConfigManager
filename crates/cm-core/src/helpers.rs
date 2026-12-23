use crate::{CoreError, DiffReport, Manifest};
use minijinja::Environment;
use serde::Serialize;
use sha2::{Digest, Sha256};

/// Placeholder substituted when redacting secret values from diffs and logs.
pub const REDACTED_PLACEHOLDER: &str = "***REDACTED***";

/// Parses a YAML string into a validated [`Manifest`].
pub fn parse_manifest_yaml(yaml: &str) -> Result<Manifest, CoreError> {
    let manifest: Manifest = serde_yaml::from_str(yaml)?;
    if manifest.name.trim().is_empty() {
        return Err(CoreError::ManifestValidation(
            "manifest 'name' must not be empty".to_string(),
        ));
    }
    for file in &manifest.files {
        if file.path.trim().is_empty() {
            return Err(CoreError::ManifestValidation(
                "file 'path' must not be empty".to_string(),
            ));
        }
        if file.content.is_some() && file.template.is_some() {
            return Err(CoreError::ManifestValidation(format!(
                "file '{}' cannot specify both 'content' and 'template'",
                file.path
            )));
        }
    }
    for dc in &manifest.docker_compose {
        if dc.project.trim().is_empty() || dc.path.trim().is_empty() {
            return Err(CoreError::ManifestValidation(
                "docker_compose 'project' and 'path' must not be empty".to_string(),
            ));
        }
        if dc.content.is_some() && dc.content_template.is_some() {
            return Err(CoreError::ManifestValidation(format!(
                "docker_compose '{}' cannot specify both 'content' and 'content_template'",
                dc.project
            )));
        }
    }
    Ok(manifest)
}

/// Computes the lowercase hex-encoded SHA-256 digest of `data`.
pub fn sha256_hex(data: impl AsRef<[u8]>) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data.as_ref());
    hex::encode(hasher.finalize())
}

/// Renders a Jinja2-compatible template string using `minijinja` with the given serializable context.
pub fn render_template<S: Serialize>(template_src: &str, context: &S) -> Result<String, CoreError> {
    let mut env = Environment::new();
    env.set_undefined_behavior(minijinja::UndefinedBehavior::Strict);
    env.add_template("inline", template_src)?;
    let tmpl = env.get_template("inline")?;
    let rendered = tmpl.render(context)?;
    Ok(rendered)
}

/// Replaces any non-empty secret value of length >= 3 in `input` with `"***REDACTED***"`.
///
/// Secret values are applied from longest to shortest so overlapping secrets do not leave
/// partial fragments behind.
pub fn redact_secrets(input: &str, secret_values: &[String]) -> String {
    if input.is_empty() || secret_values.is_empty() {
        return input.to_string();
    }

    let mut filtered: Vec<&str> = secret_values
        .iter()
        .map(String::as_str)
        .filter(|s| s.len() >= 3)
        .collect();
    if filtered.is_empty() {
        return input.to_string();
    }

    filtered.sort_by_key(|a| std::cmp::Reverse(a.len()));
    filtered.dedup();

    let mut redacted = input.to_string();
    for secret in filtered {
        if redacted.contains(secret) {
            redacted = redacted.replace(secret, REDACTED_PLACEHOLDER);
        }
    }
    redacted
}

/// Redacts any secret values present in `diff`, `before`, and `after` fields of a [`DiffReport`].
pub fn redact_diff_report(report: &mut DiffReport, secret_values: &[String]) {
    if secret_values.is_empty() {
        return;
    }

    for change in &mut report.changes {
        if let Some(ref mut before) = change.before {
            *before = redact_secrets(before, secret_values);
        }
        if let Some(ref mut after) = change.after {
            *after = redact_secrets(after, secret_values);
        }
        if let Some(ref mut diff) = change.diff {
            *diff = redact_secrets(diff, secret_values);
        }
    }
}
