//! The project manifest: `binstore.toml`.
//!
//! Committed next to `Cargo.toml`, so it names the endpoint but never carries a
//! credential. Credentials resolve separately, keyed by that endpoint.

use std::path::{Path, PathBuf};

pub const MANIFEST_NAME: &str = "binstore.toml";

#[derive(Debug, Clone, serde::Deserialize)]
pub struct Manifest {
    pub endpoint: String,
    #[serde(default, rename = "artifact")]
    pub artifacts: Vec<ArtifactEntry>,
    #[serde(skip)]
    pub path: PathBuf,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct ArtifactEntry {
    pub group: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub arch: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub bin: Option<String>,
    #[serde(default)]
    pub pin: Option<String>,
    #[serde(default)]
    pub install: Option<PathBuf>,
    /// Appended to `install`. Empty by default: a version-bearing default would
    /// vacate the stable path that service units point at.
    #[serde(default)]
    pub suffix: String,
}

#[derive(Debug, thiserror::Error)]
pub enum ManifestError {
    #[error("no {MANIFEST_NAME} found in {0} or any parent directory")]
    NotFound(PathBuf),
    #[error("reading {path}: {source}")]
    Io { path: PathBuf, source: std::io::Error },
    #[error("{path}: {reason}")]
    Toml { path: PathBuf, reason: String },
    #[error("{0}: declares no [[artifact]]")]
    Empty(PathBuf),
    #[error("{path}: {count} artifacts declared, so every [[artifact]] needs an explicit `name`")]
    Unnamed { path: PathBuf, count: usize },
    #[error("no artifact named `{wanted}` in the manifest (have: {have})")]
    NoSuchArtifact { wanted: String, have: String },
    #[error("the manifest declares {count} artifacts; pass --name to choose one (have: {have})")]
    Ambiguous { count: usize, have: String },
    #[error("no credentials for {endpoint}; tried {tried}")]
    NoCredentials { endpoint: String, tried: String },
}

/// Walk up from `start` looking for `binstore.toml`, the way Cargo finds
/// `Cargo.toml`.
pub fn discover(start: &Path) -> Option<PathBuf> {
    let mut dir = Some(start);
    while let Some(d) = dir {
        let candidate = d.join(MANIFEST_NAME);
        if candidate.is_file() {
            return Some(candidate);
        }
        dir = d.parent();
    }
    None
}

pub fn parse(text: &str, path: &Path) -> Result<Manifest, ManifestError> {
    let mut m: Manifest = toml::from_str(text).map_err(|e| ManifestError::Toml {
        path: path.into(),
        reason: e.to_string(),
    })?;
    m.path = path.into();

    if m.artifacts.is_empty() {
        return Err(ManifestError::Empty(path.into()));
    }
    // With several entries the names are the only handle a command has, so an
    // unnamed one would be unreachable.
    if m.artifacts.len() > 1 && m.artifacts.iter().any(|a| a.name.is_none()) {
        return Err(ManifestError::Unnamed {
            path: path.into(),
            count: m.artifacts.len(),
        });
    }
    Ok(m)
}

pub fn load(path: &Path) -> Result<Manifest, ManifestError> {
    let text = std::fs::read_to_string(path).map_err(|source| ManifestError::Io {
        path: path.into(),
        source,
    })?;
    parse(&text, path)
}

impl Manifest {
    /// Names of the declared artifacts, for error messages.
    fn names(&self) -> String {
        self.artifacts
            .iter()
            .map(|a| a.name.clone().unwrap_or_else(|| a.group.clone()))
            .collect::<Vec<_>>()
            .join(", ")
    }

    pub fn select(&self, name: Option<&str>) -> Result<&ArtifactEntry, ManifestError> {
        match name {
            Some(want) => self
                .artifacts
                .iter()
                .find(|a| a.name.as_deref() == Some(want))
                .ok_or_else(|| ManifestError::NoSuchArtifact {
                    wanted: want.to_string(),
                    have: self.names(),
                }),
            None if self.artifacts.len() == 1 => Ok(&self.artifacts[0]),
            None => Err(ManifestError::Ambiguous {
                count: self.artifacts.len(),
                have: self.names(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE: &str = r#"
endpoint = "https://binstore.internal:8080/"

[[artifact]]
group = "tools"
name = "tlsproxy"
pin = "5.0"
install = "/usr/local/bin/tlsproxy"
"#;

    fn p() -> PathBuf { PathBuf::from("/proj/binstore.toml") }

    #[test]
    fn parses_a_single_artifact_with_defaults() {
        let m = parse(ONE, &p()).unwrap();
        assert_eq!(m.endpoint, "https://binstore.internal:8080/");
        assert_eq!(m.artifacts.len(), 1);
        let a = &m.artifacts[0];
        assert_eq!(a.group, "tools");
        assert_eq!(a.name.as_deref(), Some("tlsproxy"));
        assert_eq!(a.suffix, "", "suffix defaults to empty, never a version");
        assert!(a.version.is_none(), "version is absent so Cargo.toml supplies it");
    }

    #[test]
    fn a_manifest_with_no_artifacts_is_an_error() {
        let err = parse(r#"endpoint = "https://x""#, &p()).unwrap_err();
        assert!(matches!(err, ManifestError::Empty(_)), "got {err}");
    }

    #[test]
    fn several_artifacts_each_need_an_explicit_name() {
        let text = r#"
endpoint = "https://x"
[[artifact]]
group = "tools"
[[artifact]]
group = "tools"
name = "other"
"#;
        let err = parse(text, &p()).unwrap_err();
        assert!(matches!(err, ManifestError::Unnamed { .. }), "got {err}");
    }

    #[test]
    fn select_returns_the_only_artifact_without_a_name() {
        let m = parse(ONE, &p()).unwrap();
        assert_eq!(m.select(None).unwrap().group, "tools");
    }

    #[test]
    fn select_is_ambiguous_when_several_and_no_name_given() {
        let text = r#"
endpoint = "https://x"
[[artifact]]
group = "tools"
name = "a"
[[artifact]]
group = "tools"
name = "b"
"#;
        let m = parse(text, &p()).unwrap();
        let err = m.select(None).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("--name"), "must say how to disambiguate: {msg}");
        assert!(msg.contains('a') && msg.contains('b'), "must list choices: {msg}");
        assert_eq!(m.select(Some("b")).unwrap().name.as_deref(), Some("b"));
    }

    #[test]
    fn select_reports_an_unknown_name() {
        let m = parse(ONE, &p()).unwrap();
        let err = m.select(Some("nope")).unwrap_err();
        assert!(err.to_string().contains("nope"), "{err}");
    }

    #[test]
    fn discover_walks_up_to_the_project_root() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let nested = root.join("crates/inner/src");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(root.join(MANIFEST_NAME), ONE).unwrap();
        assert_eq!(discover(&nested).unwrap(), root.join(MANIFEST_NAME));
        assert!(discover(std::path::Path::new("/")).is_none());
    }
}
