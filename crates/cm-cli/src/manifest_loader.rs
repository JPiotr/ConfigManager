use anyhow::{bail, Context, Result};
use cm_core::{parse_manifest_yaml, Manifest};
use std::collections::HashMap;
use std::path::Path;

/// Locally validated manifest together with any referenced template files and CLI variable overrides.
#[derive(Debug, Clone)]
pub struct ManifestBundle {
    #[allow(dead_code)]
    pub manifest: Manifest,
    pub manifest_yaml: String,
    pub template_files: HashMap<String, String>,
    pub variables: HashMap<String, String>,
}

/// Reads and validates a YAML manifest from disk, loads any referenced template files relative
/// to the manifest's directory, and parses `key=value` CLI variable overrides.
pub fn load_manifest_bundle(manifest_path: &Path, raw_vars: &[String]) -> Result<ManifestBundle> {
    let manifest_yaml = std::fs::read_to_string(manifest_path)
        .with_context(|| format!("failed to read manifest file: {}", manifest_path.display()))?;

    let manifest = parse_manifest_yaml(&manifest_yaml)
        .with_context(|| format!("manifest validation failed for {}", manifest_path.display()))?;

    let base_dir = manifest_path.parent().unwrap_or_else(|| Path::new("."));
    let mut template_files = HashMap::new();

    for file_spec in &manifest.files {
        if let Some(tpl_rel) = &file_spec.template {
            load_template_entry(base_dir, tpl_rel, &mut template_files)?;
        }
    }

    for compose_spec in &manifest.docker_compose {
        if let Some(tpl_rel) = &compose_spec.content_template {
            load_template_entry(base_dir, tpl_rel, &mut template_files)?;
        }
    }

    let variables = parse_key_val_pairs(raw_vars)?;

    Ok(ManifestBundle {
        manifest,
        manifest_yaml,
        template_files,
        variables,
    })
}

fn load_template_entry(
    base_dir: &Path,
    tpl_key: &str,
    out: &mut HashMap<String, String>,
) -> Result<()> {
    if out.contains_key(tpl_key) {
        return Ok(());
    }
    let candidate = Path::new(tpl_key);
    let full_path = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        base_dir.join(candidate)
    };
    let content = std::fs::read_to_string(&full_path).with_context(|| {
        format!(
            "failed to read referenced template '{}' (resolved to {})",
            tpl_key,
            full_path.display()
        )
    })?;
    out.insert(tpl_key.to_string(), content);
    Ok(())
}

/// Parses `key=value` strings into a map.
pub fn parse_key_val_pairs(raw: &[String]) -> Result<HashMap<String, String>> {
    let mut map = HashMap::with_capacity(raw.len());
    for item in raw {
        let Some((k, v)) = item.split_once('=') else {
            bail!("invalid variable override '{}': expected key=value", item);
        };
        let key = k.trim();
        if key.is_empty() {
            bail!("invalid variable override '{}': key cannot be empty", item);
        }
        map.insert(key.to_string(), v.to_string());
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn loads_valid_manifest_with_inline_content_and_vars() {
        let dir = tempdir().expect("tempdir");
        let manifest_path = dir.path().join("stack.yaml");
        std::fs::write(
            &manifest_path,
            r#"
name: web-stack
targets:
  tags: ["role:web"]
packages:
  - name: nginx
    state: present
files:
  - path: /etc/nginx/conf.d/app.conf
    content: "server { listen 80; }"
    validate_cmd: "nginx -t"
services:
  - name: nginx
    enabled: true
    state: running
"#,
        )
        .expect("write manifest");

        let bundle = load_manifest_bundle(&manifest_path, &["env=prod".to_string()])
            .expect("load valid manifest");
        assert_eq!(bundle.manifest.name, "web-stack");
        assert!(bundle.template_files.is_empty());
        assert_eq!(
            bundle.variables.get("env").map(String::as_str),
            Some("prod")
        );
    }

    #[test]
    fn loads_referenced_templates_relative_to_manifest() {
        let dir = tempdir().expect("tempdir");
        let tpl_dir = dir.path().join("templates");
        std::fs::create_dir_all(&tpl_dir).expect("mkdir templates");
        std::fs::write(tpl_dir.join("app.conf.j2"), "server { listen {{ port }}; }")
            .expect("write template");

        let manifest_path = dir.path().join("stack.yaml");
        std::fs::write(
            &manifest_path,
            r#"
name: templated-stack
files:
  - path: /etc/nginx/conf.d/app.conf
    template: templates/app.conf.j2
    validate_cmd: "nginx -t"
"#,
        )
        .expect("write manifest");

        let bundle = load_manifest_bundle(&manifest_path, &[]).expect("load templated manifest");
        assert_eq!(
            bundle
                .template_files
                .get("templates/app.conf.j2")
                .map(String::as_str),
            Some("server { listen {{ port }}; }")
        );
    }

    #[test]
    fn rejects_invalid_manifest_and_bad_vars() {
        let dir = tempdir().expect("tempdir");
        let bad_manifest = dir.path().join("bad.yaml");
        std::fs::write(&bad_manifest, "name: \"   \"\n").expect("write bad manifest");
        assert!(load_manifest_bundle(&bad_manifest, &[]).is_err());

        assert!(parse_key_val_pairs(&["missing_equals".to_string()]).is_err());
        assert!(parse_key_val_pairs(&["=empty_key".to_string()]).is_err());
    }

    #[test]
    fn loads_example_stack_nginx_manifest() {
        let example_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("examples")
            .join("stack-nginx.yaml");
        let bundle =
            load_manifest_bundle(&example_path, &[]).expect("load examples/stack-nginx.yaml");
        assert_eq!(bundle.manifest.name, "stack-nginx");
        assert_eq!(bundle.manifest.packages.len(), 2);
        assert_eq!(bundle.manifest.files.len(), 1);
        assert_eq!(
            bundle.manifest.files[0].validate_cmd.as_deref(),
            Some("nginx -t")
        );
        assert_eq!(bundle.manifest.services.len(), 1);
        assert_eq!(bundle.manifest.docker_compose.len(), 1);
        assert!(bundle
            .template_files
            .contains_key("templates/nginx-app.conf.j2"));
    }
}
