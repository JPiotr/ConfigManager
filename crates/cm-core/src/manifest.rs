use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Top-level declarative configuration manifest.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Manifest {
    pub name: String,
    #[serde(default)]
    pub targets: TargetSelector,
    #[serde(default)]
    pub variables: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    pub packages: Vec<PackageSpec>,
    #[serde(default)]
    pub files: Vec<FileSpec>,
    #[serde(default)]
    pub services: Vec<ServiceSpec>,
    #[serde(default)]
    pub docker_compose: Vec<DockerComposeSpec>,
}

/// Selects which managed nodes a manifest applies to.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetSelector {
    #[serde(default)]
    pub nodes: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
}

impl TargetSelector {
    /// Returns `true` if a node with `node_id` and `node_tags` matches this selector.
    /// An empty selector (no nodes and no tags) matches all nodes.
    pub fn matches(&self, node_id: &str, node_tags: &[String]) -> bool {
        if self.nodes.is_empty() && self.tags.is_empty() {
            return true;
        }
        if self.nodes.iter().any(|n| n == node_id) {
            return true;
        }
        if !self.tags.is_empty()
            && self
                .tags
                .iter()
                .all(|req| node_tags.iter().any(|t| t == req))
        {
            return true;
        }
        false
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageState {
    #[default]
    Present,
    Absent,
    Latest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageSpec {
    pub name: String,
    #[serde(default)]
    pub state: PackageState,
    #[serde(default)]
    pub version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileState {
    #[default]
    Present,
    Absent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileSpec {
    pub path: String,
    #[serde(default)]
    pub state: FileState,
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub template: Option<String>,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub validate_cmd: Option<String>,
    #[serde(default)]
    pub notify_service: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceState {
    #[default]
    Running,
    Stopped,
    Restarted,
    Reloaded,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceSpec {
    pub name: String,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub state: ServiceState,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DockerComposeState {
    #[default]
    Up,
    Down,
    Restarted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerComposeSpec {
    pub project: String,
    pub path: String,
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub content_template: Option<String>,
    #[serde(default)]
    pub state: DockerComposeState,
}

impl Manifest {
    /// Converts this manifest into a safe teardown/destroy manifest that reverses its resources:
    /// - `docker_compose` -> `state: down` (clears content/template so files aren't rewritten)
    /// - `services` -> `state: stopped`, `enabled: Some(false)`
    /// - `files` -> `state: absent` (removes managed files, clearing content/template/validate_cmd)
    /// - `packages` -> if `remove_packages` is true, sets `state: absent`; otherwise omitted for safety.
    pub fn to_teardown_manifest(&self, remove_packages: bool) -> Manifest {
        let packages = if remove_packages {
            self.packages
                .iter()
                .map(|p| PackageSpec {
                    name: p.name.clone(),
                    state: PackageState::Absent,
                    version: None,
                })
                .collect()
        } else {
            Vec::new()
        };

        let files = self
            .files
            .iter()
            .map(|f| FileSpec {
                path: f.path.clone(),
                state: FileState::Absent,
                content: None,
                template: None,
                owner: None,
                mode: None,
                validate_cmd: None,
                notify_service: None,
            })
            .collect();

        let services = self
            .services
            .iter()
            .map(|s| ServiceSpec {
                name: s.name.clone(),
                enabled: Some(false),
                state: ServiceState::Stopped,
            })
            .collect();

        let docker_compose = self
            .docker_compose
            .iter()
            .map(|dc| DockerComposeSpec {
                project: dc.project.clone(),
                path: dc.path.clone(),
                content: None,
                content_template: None,
                state: DockerComposeState::Down,
            })
            .collect();

        Manifest {
            name: format!("{}-teardown", self.name),
            targets: self.targets.clone(),
            variables: self.variables.clone(),
            packages,
            files,
            services,
            docker_compose,
        }
    }
}
