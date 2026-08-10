# Manifest, Publish, Sync and UI Redesign — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give binstore a committed project manifest that drives both publishing and pulling, a cargo-aware `publish` command, a `sync` command, and a web UI that shows which build is live.

**Architecture:** Two new pure-ish modules (`src/manifest.rs`, `src/cargo.rs`) feed two new CLI subcommands in `src/main.rs`, reusing the existing `Client` unchanged. The UI moves from one 558-line file to a `src/ui/` directory split by responsibility, gaining an artifact page, a prune preview, and a visual system built around a "serving rail" that marks the build clients resolve to.

**Tech Stack:** Rust 2021, tokio, axum 0.8, clap derive, serde/toml, reqwest 0.13. Server-rendered HTML with hand-written CSS. No new runtime dependencies except `toml` and `serde` which are already present.

## Global Constraints

- Spec: `docs/superpowers/specs/2026-08-09-manifest-publish-ui-design.md`. Every requirement there is in scope.
- Versions are exactly three numeric components. Pre-release cargo versions are **refused, never stripped**.
- Credentials never appear in `binstore.toml`. That file is committed.
- Endpoint matching normalizes trailing slashes away.
- Manifest filename constant: `binstore.toml`. Discovery walks up from the working directory.
- Default `suffix` is the empty string.
- Exit codes are fixed: 0 current, 10 updated/repinned, 11 rolled back, 20 unresolved, 21 refused backward, 30 network, 40 auth, 50 local.
- Existing behaviour must not regress: all 90 tests pass after every task.
- Tests for pure functions live in `#[cfg(test)] mod tests` inside the source file, matching `model.rs`, `keys.rs`, `config.rs`. HTTP-level tests go in `tests/api_test.rs`.
- No external CSS, fonts, or JavaScript. System font stacks only.
- Commit after every task.

---

## File Structure

**Create:**
- `src/manifest.rs` — manifest schema, discovery, entry selection, credential resolution, coordinate resolution
- `src/cargo.rs` — `cargo metadata` invocation and parsing, bin selection, arch mapping, binary paths
- `src/ui/mod.rs` — router, page shell, HTML helpers, login/logout, error page
- `src/ui/style.rs` — the CSS design system as one `pub const STYLE: &str`
- `src/ui/pages.rs` — index, artifact, builds, prune preview
- `src/ui/actions.rs` — POST handlers and CSRF checking

**Modify:**
- `src/lib.rs` — declare the two new modules
- `src/main.rs` — `Publish` and `Sync` subcommands
- `src/client.rs` — `SyncItem` and `aggregate`
- `tests/api_test.rs` — UI assertions
- `README.md`

**Delete:**
- `src/ui.rs` — replaced by `src/ui/`

---

### Task 1: Manifest schema, discovery and entry selection

**Files:**
- Create: `src/manifest.rs`
- Modify: `src/lib.rs`

**Interfaces:**
- Consumes: `crate::model::{Ident, Pin, Version}`
- Produces:
  - `pub const MANIFEST_NAME: &str = "binstore.toml"`
  - `pub struct Manifest { pub endpoint: String, pub artifacts: Vec<ArtifactEntry>, pub path: PathBuf }`
  - `pub struct ArtifactEntry { pub group: String, pub name: Option<String>, pub arch: Option<String>, pub version: Option<String>, pub bin: Option<String>, pub pin: Option<String>, pub install: Option<PathBuf>, pub suffix: String }`
  - `pub enum ManifestError` (thiserror)
  - `pub fn discover(start: &Path) -> Option<PathBuf>`
  - `pub fn parse(text: &str, path: &Path) -> Result<Manifest, ManifestError>`
  - `pub fn load(path: &Path) -> Result<Manifest, ManifestError>`
  - `impl Manifest { pub fn select(&self, name: Option<&str>) -> Result<&ArtifactEntry, ManifestError> }`

- [ ] **Step 1: Write the failing tests**

Add to `src/manifest.rs`:

```rust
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
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `cargo test --lib manifest`
Expected: FAIL — `could not find manifest in the crate root` / unresolved module.

- [ ] **Step 3: Write the implementation**

Create `src/manifest.rs`:

```rust
//! The project manifest: `binstore.toml`.
//!
//! Committed next to `Cargo.toml`, so it names the endpoint but never carries a
//! credential. Credentials resolve separately, keyed by that endpoint — see
//! [`resolve_credentials`].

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
```

Add to `src/lib.rs` after `pub mod keys;`:

```rust
pub mod manifest;
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `cargo test --lib manifest`
Expected: PASS, 7 tests.

- [ ] **Step 5: Commit**

```bash
git add src/manifest.rs src/lib.rs
git commit -m "Add binstore.toml manifest schema, discovery and entry selection"
```

---

### Task 2: Credential resolution keyed by endpoint

**Files:**
- Modify: `src/manifest.rs`

**Interfaces:**
- Consumes: `ManifestError` from Task 1
- Produces:
  - `pub struct Credentials { pub read_token: Option<String>, pub admin: Option<(String, String)>, pub source: String }`
  - `pub struct CredentialsFile { pub stores: Vec<StoreCredentials> }`
  - `pub struct StoreCredentials { pub endpoint: String, pub read_token: Option<String>, pub admin_user: Option<String>, pub admin_password: Option<String> }`
  - `pub fn normalize_endpoint(e: &str) -> String`
  - `pub fn credentials_from_env(get: &dyn Fn(&str) -> Option<String>) -> Option<Credentials>`
  - `pub fn credentials_from_file(f: &CredentialsFile, endpoint: &str) -> Option<Credentials>`
  - `pub struct CredentialSources<'a> { pub env: &'a dyn Fn(&str) -> Option<String>, pub explicit: Option<Credentials>, pub user_file: Option<CredentialsFile>, pub machine: Option<Credentials> }`
  - `pub fn resolve_credentials(endpoint: &str, s: &CredentialSources<'_>) -> Result<Credentials, ManifestError>`
  - `pub fn user_credentials_path() -> Option<PathBuf>`

- [ ] **Step 1: Write the failing tests**

Append inside the existing `mod tests` in `src/manifest.rs`:

```rust
    fn no_env(_: &str) -> Option<String> { None }

    fn creds_file() -> CredentialsFile {
        toml::from_str(
            r#"
[[store]]
endpoint = "https://binstore.internal:8080"
read_token = "tok"
admin_user = "admin"
admin_password = "pw"

[[store]]
endpoint = "https://other:9000"
read_token = "other-tok"
"#,
        )
        .unwrap()
    }

    #[test]
    fn endpoint_matching_ignores_trailing_slashes() {
        assert_eq!(normalize_endpoint("https://x:8080/"), "https://x:8080");
        assert_eq!(normalize_endpoint("https://x:8080///"), "https://x:8080");
        let f = creds_file();
        let c = credentials_from_file(&f, "https://binstore.internal:8080/").unwrap();
        assert_eq!(c.read_token.as_deref(), Some("tok"));
        assert_eq!(c.admin, Some(("admin".into(), "pw".into())));
    }

    #[test]
    fn a_store_without_admin_yields_read_only_credentials() {
        let c = credentials_from_file(&creds_file(), "https://other:9000").unwrap();
        assert_eq!(c.read_token.as_deref(), Some("other-tok"));
        assert!(c.admin.is_none(), "half an admin pair must not become one");
    }

    #[test]
    fn an_unknown_endpoint_matches_nothing() {
        assert!(credentials_from_file(&creds_file(), "https://nope").is_none());
    }

    #[test]
    fn env_beats_every_file() {
        let env = |k: &str| match k {
            "BINSTORE_READ_TOKEN" => Some("env-tok".to_string()),
            _ => None,
        };
        let s = CredentialSources {
            env: &env,
            explicit: None,
            user_file: Some(creds_file()),
            machine: None,
        };
        let c = resolve_credentials("https://binstore.internal:8080", &s).unwrap();
        assert_eq!(c.read_token.as_deref(), Some("env-tok"));
        assert!(c.source.contains("environment"), "source was {}", c.source);
    }

    #[test]
    fn env_needs_both_halves_of_an_admin_pair() {
        let env = |k: &str| match k {
            "BINSTORE_ADMIN_USER" => Some("admin".to_string()),
            _ => None,
        };
        assert!(
            credentials_from_env(&env).is_none(),
            "a user with no password is not a credential"
        );
    }

    #[test]
    fn explicit_config_beats_the_user_file() {
        let explicit = Credentials {
            read_token: Some("explicit".into()),
            admin: None,
            source: "--client-config".into(),
        };
        let s = CredentialSources {
            env: &no_env,
            explicit: Some(explicit),
            user_file: Some(creds_file()),
            machine: None,
        };
        let c = resolve_credentials("https://binstore.internal:8080", &s).unwrap();
        assert_eq!(c.read_token.as_deref(), Some("explicit"));
    }

    #[test]
    fn nothing_anywhere_lists_what_was_tried() {
        let s = CredentialSources {
            env: &no_env,
            explicit: None,
            user_file: None,
            machine: None,
        };
        let err = resolve_credentials("https://binstore.internal:8080", &s).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("BINSTORE_READ_TOKEN"), "{msg}");
        assert!(msg.contains("credentials.toml"), "{msg}");
        assert!(msg.contains("/etc/binstore/config"), "{msg}");
    }
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `cargo test --lib manifest`
Expected: FAIL — `cannot find function normalize_endpoint`.

- [ ] **Step 3: Write the implementation**

Append to `src/manifest.rs` before `#[cfg(test)]`:

```rust
/// Resolved credentials for one endpoint, plus which source supplied them so a
/// surprising result can be explained without guessing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Credentials {
    pub read_token: Option<String>,
    pub admin: Option<(String, String)>,
    pub source: String,
}

#[derive(Debug, Clone, Default, serde::Deserialize)]
pub struct CredentialsFile {
    #[serde(default, rename = "store")]
    pub stores: Vec<StoreCredentials>,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct StoreCredentials {
    pub endpoint: String,
    #[serde(default)]
    pub read_token: Option<String>,
    #[serde(default)]
    pub admin_user: Option<String>,
    #[serde(default)]
    pub admin_password: Option<String>,
}

/// Trailing slashes carry no meaning in an endpoint, and requiring them to
/// match would be a trap: the manifest and the credentials file are edited by
/// hand, months apart.
pub fn normalize_endpoint(e: &str) -> String {
    e.trim_end_matches('/').to_string()
}

fn pair(user: Option<String>, password: Option<String>) -> Option<(String, String)> {
    match (user, password) {
        (Some(u), Some(p)) => Some((u, p)),
        // Half a pair is not a credential; treating it as one would produce a
        // confusing 401 instead of a clear "no credentials" error.
        _ => None,
    }
}

pub fn credentials_from_env(get: &dyn Fn(&str) -> Option<String>) -> Option<Credentials> {
    let read_token = get("BINSTORE_READ_TOKEN");
    let admin = pair(get("BINSTORE_ADMIN_USER"), get("BINSTORE_ADMIN_PASSWORD"));
    if read_token.is_none() && admin.is_none() {
        return None;
    }
    Some(Credentials {
        read_token,
        admin,
        source: "the environment".into(),
    })
}

pub fn credentials_from_file(f: &CredentialsFile, endpoint: &str) -> Option<Credentials> {
    let want = normalize_endpoint(endpoint);
    let s = f
        .stores
        .iter()
        .find(|s| normalize_endpoint(&s.endpoint) == want)?;
    Some(Credentials {
        read_token: s.read_token.clone(),
        admin: pair(s.admin_user.clone(), s.admin_password.clone()),
        source: format!("credentials.toml entry for {want}"),
    })
}

pub struct CredentialSources<'a> {
    pub env: &'a dyn Fn(&str) -> Option<String>,
    pub explicit: Option<Credentials>,
    pub user_file: Option<CredentialsFile>,
    pub machine: Option<Credentials>,
}

/// First hit wins: environment, `--client-config`, the per-user file, then the
/// machine-wide file. Servers keep working with nothing but `/etc/binstore/config`.
pub fn resolve_credentials(
    endpoint: &str,
    s: &CredentialSources<'_>,
) -> Result<Credentials, ManifestError> {
    if let Some(c) = credentials_from_env(s.env) {
        return Ok(c);
    }
    if let Some(c) = s.explicit.clone() {
        return Ok(c);
    }
    if let Some(f) = &s.user_file {
        if let Some(c) = credentials_from_file(f, endpoint) {
            return Ok(c);
        }
    }
    if let Some(c) = s.machine.clone() {
        return Ok(c);
    }
    Err(ManifestError::NoCredentials {
        endpoint: normalize_endpoint(endpoint),
        tried: "BINSTORE_READ_TOKEN/BINSTORE_ADMIN_USER+BINSTORE_ADMIN_PASSWORD, \
                --client-config, ~/.config/binstore/credentials.toml, /etc/binstore/config"
            .into(),
    })
}

pub fn user_credentials_path() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .map(|h| PathBuf::from(h).join(".config/binstore/credentials.toml"))
}

/// Warn, do not fail, when the credentials file is readable beyond its owner.
/// Refusing outright would strand a deploy over a permission bit.
#[cfg(unix)]
pub fn warn_if_permissive(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(md) = std::fs::metadata(path) {
        let mode = md.permissions().mode() & 0o077;
        if mode != 0 {
            eprintln!(
                "binstore: warning: {} is readable by group or other (mode {:o}); chmod 600 it",
                path.display(),
                md.permissions().mode() & 0o777
            );
        }
    }
}
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `cargo test --lib manifest`
Expected: PASS, 14 tests.

- [ ] **Step 5: Commit**

```bash
git add src/manifest.rs
git commit -m "Resolve credentials by endpoint, never from the committed manifest"
```

---

### Task 3: Cargo metadata, bin selection, arch mapping

**Files:**
- Create: `src/cargo.rs`
- Modify: `src/lib.rs`

**Interfaces:**
- Produces:
  - `pub struct CargoPackage { pub name: String, pub version: String, pub target_directory: PathBuf, pub bins: Vec<String> }`
  - `pub enum CargoError` (thiserror)
  - `pub fn parse_metadata(json: &str, manifest_dir: &Path) -> Result<CargoPackage, CargoError>`
  - `pub fn run_metadata(dir: &Path) -> Result<CargoPackage, CargoError>`
  - `pub fn select_bin(pkg: &CargoPackage, requested: Option<&str>) -> Result<String, CargoError>`
  - `pub fn map_arch(triple: &str) -> String`
  - `pub fn profile_dir(profile: &str) -> String`
  - `pub fn binary_path(pkg: &CargoPackage, triple: Option<&str>, profile: &str, bin: &str) -> PathBuf`

- [ ] **Step 1: Write the failing tests**

Create `src/cargo.rs` containing only:

```rust
#[cfg(test)]
mod tests {
    use super::*;

    const META: &str = r#"{
      "packages": [
        {"name":"tlsproxy","version":"5.0.1","manifest_path":"/proj/Cargo.toml",
         "targets":[{"kind":["lib"],"name":"tlsproxy"},{"kind":["bin"],"name":"tlsproxy"}]},
        {"name":"helper","version":"0.1.0","manifest_path":"/proj/helper/Cargo.toml",
         "targets":[{"kind":["bin"],"name":"helper"}]}
      ],
      "target_directory": "/proj/target"
    }"#;

    #[test]
    fn picks_the_package_whose_directory_matches() {
        let p = parse_metadata(META, Path::new("/proj")).unwrap();
        assert_eq!(p.name, "tlsproxy");
        assert_eq!(p.version, "5.0.1");
        assert_eq!(p.target_directory, PathBuf::from("/proj/target"));
        assert_eq!(p.bins, vec!["tlsproxy".to_string()], "lib targets are not bins");

        let h = parse_metadata(META, Path::new("/proj/helper")).unwrap();
        assert_eq!(h.name, "helper");
    }

    #[test]
    fn select_bin_needs_a_choice_when_there_are_several() {
        let mut p = parse_metadata(META, Path::new("/proj")).unwrap();
        assert_eq!(select_bin(&p, None).unwrap(), "tlsproxy");

        p.bins = vec!["a".into(), "b".into()];
        let err = select_bin(&p, None).unwrap_err().to_string();
        assert!(err.contains("--bin"), "{err}");
        assert!(err.contains('a') && err.contains('b'), "{err}");
        assert_eq!(select_bin(&p, Some("b")).unwrap(), "b");
        assert!(select_bin(&p, Some("nope")).is_err());

        p.bins.clear();
        assert!(select_bin(&p, None).is_err(), "a package with no bin cannot publish");
    }

    #[test]
    fn arch_maps_to_the_names_already_in_the_store() {
        assert_eq!(map_arch("x86_64-unknown-linux-gnu"), "amd64");
        assert_eq!(map_arch("aarch64-unknown-linux-gnu"), "arm64");
        assert_eq!(map_arch("x86_64"), "amd64");
        assert_eq!(map_arch("aarch64"), "arm64");
        assert_eq!(map_arch("riscv64gc-unknown-linux-gnu"), "riscv64gc");
    }

    #[test]
    fn profile_dir_knows_dev_is_called_debug() {
        assert_eq!(profile_dir("dev"), "debug");
        assert_eq!(profile_dir("release"), "release");
        assert_eq!(profile_dir("bench"), "bench");
    }

    #[test]
    fn binary_path_accounts_for_cross_compilation() {
        let p = parse_metadata(META, Path::new("/proj")).unwrap();
        assert_eq!(
            binary_path(&p, None, "release", "tlsproxy"),
            PathBuf::from("/proj/target/release/tlsproxy")
        );
        assert_eq!(
            binary_path(&p, Some("aarch64-unknown-linux-gnu"), "release", "tlsproxy"),
            PathBuf::from("/proj/target/aarch64-unknown-linux-gnu/release/tlsproxy")
        );
        assert_eq!(
            binary_path(&p, None, "dev", "tlsproxy"),
            PathBuf::from("/proj/target/debug/tlsproxy")
        );
    }

    #[test]
    fn a_directory_with_no_matching_package_is_an_error() {
        assert!(parse_metadata(META, Path::new("/elsewhere")).is_err());
    }
}
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `cargo test --lib cargo`
Expected: FAIL — module not declared / `parse_metadata` not found.

- [ ] **Step 3: Write the implementation**

Prepend to `src/cargo.rs`:

```rust
//! Reading a Rust project's identity from `cargo metadata`.
//!
//! Not by parsing `Cargo.toml`: `version.workspace = true` is common and
//! defeats naive parsing, and the metadata also reports `target_directory`, so
//! workspaces and `CARGO_TARGET_DIR` resolve correctly.

use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CargoPackage {
    pub name: String,
    pub version: String,
    pub target_directory: PathBuf,
    pub bins: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum CargoError {
    #[error("running cargo metadata: {0}")]
    Spawn(String),
    #[error("cargo metadata failed: {0}")]
    Failed(String),
    #[error("parsing cargo metadata: {0}")]
    Parse(String),
    #[error("no package found in {0}; is this a Rust project?")]
    NoPackage(PathBuf),
    #[error("package `{pkg}` has no [[bin]] target, so there is nothing to publish")]
    NoBin { pkg: String },
    #[error("package `{pkg}` has several bin targets; pass --bin to choose one (have: {have})")]
    ManyBins { pkg: String, have: String },
    #[error("no bin target named `{wanted}` (have: {have})")]
    NoSuchBin { wanted: String, have: String },
}

#[derive(serde::Deserialize)]
struct RawMeta {
    packages: Vec<RawPackage>,
    target_directory: PathBuf,
}

#[derive(serde::Deserialize)]
struct RawPackage {
    name: String,
    version: String,
    manifest_path: PathBuf,
    targets: Vec<RawTarget>,
}

#[derive(serde::Deserialize)]
struct RawTarget {
    kind: Vec<String>,
    name: String,
}

pub fn parse_metadata(json: &str, manifest_dir: &Path) -> Result<CargoPackage, CargoError> {
    let meta: RawMeta = serde_json::from_str(json).map_err(|e| CargoError::Parse(e.to_string()))?;

    // `--no-deps` lists workspace members, so pick the one rooted at this
    // directory rather than assuming there is only one.
    let pkg = meta
        .packages
        .iter()
        .find(|p| p.manifest_path.parent() == Some(manifest_dir))
        .ok_or_else(|| CargoError::NoPackage(manifest_dir.into()))?;

    Ok(CargoPackage {
        name: pkg.name.clone(),
        version: pkg.version.clone(),
        target_directory: meta.target_directory.clone(),
        bins: pkg
            .targets
            .iter()
            .filter(|t| t.kind.iter().any(|k| k == "bin"))
            .map(|t| t.name.clone())
            .collect(),
    })
}

pub fn run_metadata(dir: &Path) -> Result<CargoPackage, CargoError> {
    let out = std::process::Command::new("cargo")
        .args(["metadata", "--format-version", "1", "--no-deps"])
        .current_dir(dir)
        .output()
        .map_err(|e| CargoError::Spawn(format!("{e} (is cargo on PATH?)")))?;
    if !out.status.success() {
        return Err(CargoError::Failed(
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        ));
    }
    let dir = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    parse_metadata(&String::from_utf8_lossy(&out.stdout), &dir)
}

pub fn select_bin(pkg: &CargoPackage, requested: Option<&str>) -> Result<String, CargoError> {
    let have = pkg.bins.join(", ");
    match requested {
        Some(want) if pkg.bins.iter().any(|b| b == want) => Ok(want.to_string()),
        Some(want) => Err(CargoError::NoSuchBin {
            wanted: want.to_string(),
            have,
        }),
        None => match pkg.bins.len() {
            0 => Err(CargoError::NoBin {
                pkg: pkg.name.clone(),
            }),
            1 => Ok(pkg.bins[0].clone()),
            _ => Err(CargoError::ManyBins {
                pkg: pkg.name.clone(),
                have,
            }),
        },
    }
}

/// Map a target triple, or a bare architecture, to the names already used in
/// the store. Anything unrecognised passes through untouched.
pub fn map_arch(triple: &str) -> String {
    let arch = triple.split('-').next().unwrap_or(triple);
    match arch {
        "x86_64" => "amd64".to_string(),
        "aarch64" => "arm64".to_string(),
        other => other.to_string(),
    }
}

/// Cargo puts the `dev` profile in `target/debug`; every other profile uses its
/// own name.
pub fn profile_dir(profile: &str) -> String {
    if profile == "dev" {
        "debug".to_string()
    } else {
        profile.to_string()
    }
}

pub fn binary_path(
    pkg: &CargoPackage,
    triple: Option<&str>,
    profile: &str,
    bin: &str,
) -> PathBuf {
    let mut p = pkg.target_directory.clone();
    if let Some(t) = triple {
        p.push(t);
    }
    p.push(profile_dir(profile));
    p.push(bin);
    p
}
```

Add to `src/lib.rs`:

```rust
pub mod cargo;
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `cargo test --lib cargo`
Expected: PASS, 6 tests.

- [ ] **Step 5: Commit**

```bash
git add src/cargo.rs src/lib.rs
git commit -m "Read project identity from cargo metadata, not Cargo.toml"
```

---

### Task 4: Coordinate resolution and `binstore publish`

**Files:**
- Modify: `src/manifest.rs`, `src/main.rs`

**Interfaces:**
- Consumes: `ArtifactEntry`, `ManifestError` (Task 1); `CargoPackage` (Task 3); `Client::push_file`, `client_for` (existing)
- Produces:
  - `pub struct CoordFlags { pub group: Option<String>, pub name: Option<String>, pub arch: Option<String>, pub version: Option<String> }`
  - `pub struct ResolvedCoords { pub group: String, pub name: String, pub arch: String, pub version: String, pub note: Option<String> }`
  - `pub fn resolve_coords(entry: &ArtifactEntry, flags: &CoordFlags, cargo: Option<&CargoPackage>, host_arch: &str) -> Result<ResolvedCoords, ManifestError>`
  - `Command::Publish` CLI arm

- [ ] **Step 1: Write the failing tests**

Append inside `mod tests` in `src/manifest.rs`:

```rust
    use crate::cargo::CargoPackage;

    fn pkg(version: &str) -> CargoPackage {
        CargoPackage {
            name: "tlsproxy".into(),
            version: version.into(),
            target_directory: PathBuf::from("/proj/target"),
            bins: vec!["tlsproxy".into()],
        }
    }

    fn entry() -> ArtifactEntry {
        parse(ONE, &p()).unwrap().artifacts.remove(0)
    }

    fn no_flags() -> CoordFlags {
        CoordFlags { group: None, name: None, arch: None, version: None }
    }

    #[test]
    fn version_comes_from_cargo_when_the_manifest_omits_it() {
        let r = resolve_coords(&entry(), &no_flags(), Some(&pkg("5.0.1")), "amd64").unwrap();
        assert_eq!(r.group, "tools");
        assert_eq!(r.name, "tlsproxy");
        assert_eq!(r.arch, "amd64");
        assert_eq!(r.version, "5.0.1");
        assert!(r.note.is_none(), "nothing was overridden");
    }

    #[test]
    fn a_manifest_version_wins_and_says_so() {
        let mut e = entry();
        e.version = Some("9.9.9".into());
        let r = resolve_coords(&e, &no_flags(), Some(&pkg("5.0.1")), "amd64").unwrap();
        assert_eq!(r.version, "9.9.9");
        let note = r.note.expect("an override must be announced");
        assert!(note.contains("5.0.1") && note.contains("9.9.9"), "{note}");
    }

    #[test]
    fn a_flag_beats_the_manifest() {
        let mut e = entry();
        e.version = Some("9.9.9".into());
        let flags = CoordFlags { version: Some("7.0.0".into()), ..no_flags() };
        let r = resolve_coords(&e, &flags, Some(&pkg("5.0.1")), "amd64").unwrap();
        assert_eq!(r.version, "7.0.0");
    }

    #[test]
    fn a_prerelease_cargo_version_is_refused_not_stripped() {
        let err = resolve_coords(&entry(), &no_flags(), Some(&pkg("1.0.0-rc.1")), "amd64")
            .unwrap_err()
            .to_string();
        assert!(err.contains("1.0.0-rc.1"), "{err}");
        assert!(err.contains("--version"), "must say how to proceed: {err}");
        assert!(
            !err.contains("stripped"),
            "publishing an rc as the plain release would let it outrank the real one"
        );
    }

    #[test]
    fn a_non_rust_project_needs_a_version_in_the_manifest() {
        let err = resolve_coords(&entry(), &no_flags(), None, "amd64").unwrap_err();
        assert!(err.to_string().contains("version"), "{err}");
    }

    #[test]
    fn the_name_defaults_to_the_cargo_package_name() {
        let mut e = entry();
        e.name = None;
        let r = resolve_coords(&e, &no_flags(), Some(&pkg("5.0.1")), "amd64").unwrap();
        assert_eq!(r.name, "tlsproxy");
    }
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `cargo test --lib manifest`
Expected: FAIL — `cannot find struct CoordFlags`.

- [ ] **Step 3: Write the implementation**

Append to `src/manifest.rs` before `#[cfg(test)]`:

```rust
#[derive(Debug, Clone, Default)]
pub struct CoordFlags {
    pub group: Option<String>,
    pub name: Option<String>,
    pub arch: Option<String>,
    pub version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedCoords {
    pub group: String,
    pub name: String,
    pub arch: String,
    pub version: String,
    /// Set when the manifest overrode a value cargo also supplied, so publish
    /// can print it before any bytes move.
    pub note: Option<String>,
}

/// Flag beats manifest beats cargo beats default.
pub fn resolve_coords(
    entry: &ArtifactEntry,
    flags: &CoordFlags,
    cargo: Option<&crate::cargo::CargoPackage>,
    host_arch: &str,
) -> Result<ResolvedCoords, ManifestError> {
    let group = flags.group.clone().unwrap_or_else(|| entry.group.clone());

    let name = flags
        .name
        .clone()
        .or_else(|| entry.name.clone())
        .or_else(|| cargo.map(|c| c.name.clone()))
        .ok_or_else(|| ManifestError::MissingField {
            field: "name",
            hint: "set `name` in the manifest or pass --name",
        })?;

    let arch = flags
        .arch
        .clone()
        .or_else(|| entry.arch.clone())
        .unwrap_or_else(|| host_arch.to_string());

    let mut note = None;
    let version = match (&flags.version, &entry.version, cargo) {
        (Some(v), _, _) => v.clone(),
        (None, Some(v), Some(c)) => {
            if v != &c.version {
                note = Some(format!(
                    "manifest version {v} overrides Cargo.toml {}",
                    c.version
                ));
            }
            v.clone()
        }
        (None, Some(v), None) => v.clone(),
        (None, None, Some(c)) => c.version.clone(),
        (None, None, None) => {
            return Err(ManifestError::MissingField {
                field: "version",
                hint: "set `version` in the manifest or pass --version",
            })
        }
    };

    // Refuse rather than strip: publishing `1.0.0-rc.1` as plain `1.0.0` would
    // let a release candidate outrank and impersonate the real release.
    if version.parse::<crate::model::Version>().is_err() {
        return Err(ManifestError::BadVersion {
            version: version.clone(),
        });
    }

    Ok(ResolvedCoords {
        group,
        name,
        arch,
        version,
        note,
    })
}
```

Add these two variants to `ManifestError`:

```rust
    #[error("no {field} could be determined; {hint}")]
    MissingField { field: &'static str, hint: &'static str },
    #[error("`{version}` is not a binstore version (exactly three numeric components, e.g. 5.0.1); pass --version to publish it under a different one")]
    BadVersion { version: String },
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `cargo test --lib manifest`
Expected: PASS, 20 tests.

- [ ] **Step 5: Add the `publish` subcommand**

Add to `enum Command` in `src/main.rs`:

```rust
    /// Publish a build using binstore.toml, taking name and version from Cargo.toml.
    Publish {
        /// Binary to publish. Given explicitly, no build is run.
        file: Option<PathBuf>,
        /// Which [[artifact]] to publish, when the manifest declares several.
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        group: Option<String>,
        #[arg(long)]
        version: Option<String>,
        #[arg(long)]
        arch: Option<String>,
        /// Cross-compile target triple.
        #[arg(long)]
        target: Option<String>,
        /// Cargo bin target, when the package has more than one.
        #[arg(long)]
        bin: Option<String>,
        #[arg(long, default_value = "release")]
        profile: String,
        /// Comma-separated cargo features.
        #[arg(long)]
        features: Option<String>,
        /// Publish what is already built.
        #[arg(long)]
        no_build: bool,
        /// Resolve and print, upload nothing.
        #[arg(long)]
        dry_run: bool,
        /// Manifest path; by default binstore.toml is found by walking up.
        #[arg(long)]
        manifest: Option<PathBuf>,
    },
```

Add these helpers to `src/main.rs`:

```rust
use binstore::manifest::{self, ArtifactEntry, CoordFlags, Credentials, Manifest};

/// Load the manifest named by `--manifest`, or find one by walking up.
fn load_manifest(explicit: &Option<PathBuf>) -> anyhow::Result<Manifest> {
    let path = match explicit {
        Some(p) => p.clone(),
        None => {
            let cwd = std::env::current_dir()?;
            manifest::discover(&cwd)
                .ok_or_else(|| manifest::ManifestError::NotFound(cwd))?
        }
    };
    Ok(manifest::load(&path)?)
}

/// Build a `Client` for a manifest's endpoint, resolving credentials through
/// the documented chain.
fn client_for_manifest(m: &Manifest, config: &std::path::Path) -> anyhow::Result<Client> {
    let explicit = ClientConfig::load(config).ok().map(|c| Credentials {
        read_token: c.read_token.clone(),
        admin: match (&c.admin_user, &c.admin_password) {
            (Some(u), Some(p)) => Some((u.clone(), p.clone())),
            _ => None,
        },
        source: config.display().to_string(),
    });

    let user_file = manifest::user_credentials_path().and_then(|p| {
        let text = std::fs::read_to_string(&p).ok()?;
        #[cfg(unix)]
        manifest::warn_if_permissive(&p);
        toml::from_str::<manifest::CredentialsFile>(&text).ok()
    });

    let env = |k: &str| std::env::var(k).ok();
    let sources = manifest::CredentialSources {
        env: &env,
        explicit,
        user_file,
        machine: None,
    };
    let endpoint =
        std::env::var("BINSTORE_ENDPOINT").unwrap_or_else(|_| m.endpoint.clone());
    let creds = manifest::resolve_credentials(&endpoint, &sources)?;
    Ok(Client::new(
        &endpoint,
        creds.read_token,
        creds.admin,
        false,
    )?)
}

/// Compile, unless the caller supplied a path or asked not to.
fn cargo_build(
    profile: &str,
    target: &Option<String>,
    bin: &str,
    features: &Option<String>,
) -> anyhow::Result<()> {
    let mut cmd = std::process::Command::new("cargo");
    cmd.args(["build", "--profile", profile, "--bin", bin]);
    if let Some(t) = target {
        cmd.args(["--target", t]);
    }
    if let Some(f) = features {
        cmd.args(["--features", f]);
    }
    // Inherit stdio so cargo's own diagnostics reach the operator unchanged.
    let status = cmd.status()?;
    if !status.success() {
        anyhow::bail!("cargo build failed; nothing was published");
    }
    Ok(())
}
```

Add the dispatch arm inside `run()`:

```rust
        Command::Publish {
            file, name, group, version, arch, target, bin,
            profile, features, no_build, dry_run, manifest: manifest_path,
        } => {
            let m = load_manifest(&manifest_path)?;
            let entry: &ArtifactEntry = m.select(name.as_deref())?;

            let dir = std::env::current_dir()?;
            // A non-Rust project has no metadata; that is not an error until
            // something actually needs a field only cargo could supply.
            let pkg = match binstore::cargo::run_metadata(&dir) {
                Ok(p) => Some(p),
                Err(_) if file.is_some() || entry.version.is_some() => None,
                Err(e) => return Err(e.into()),
            };

            let host = binstore::cargo::map_arch(std::env::consts::ARCH);
            // `--name` selects which [[artifact]] to publish; it is not an
            // override of the artifact's name, so it is not a coordinate flag.
            let flags = CoordFlags {
                group: group.clone(),
                name: None,
                arch: arch.clone(),
                version: version.clone(),
            };
            let r = manifest::resolve_coords(entry, &flags, pkg.as_ref(), &host)?;
            if let Some(note) = &r.note {
                println!("note: {note}");
            }

            let path = match (&file, &pkg) {
                (Some(f), _) => f.clone(),
                (None, Some(p)) => {
                    let chosen = binstore::cargo::select_bin(p, bin.as_deref())?;
                    if !no_build {
                        cargo_build(&profile, &target, &chosen, &features)?;
                    }
                    binstore::cargo::binary_path(p, target.as_deref(), &profile, &chosen)
                }
                (None, None) => anyhow::bail!(
                    "not a Rust project; give the binary as an argument"
                ),
            };

            println!(
                "publishing {}/{} {} {} from {}",
                r.group, r.name, r.version, r.arch, path.display()
            );
            if dry_run {
                return Ok(ExitCode::SUCCESS);
            }

            let c = Coords {
                group: Ident::new(&r.group)?,
                name: Ident::new(&r.name)?,
                arch: Ident::new(&r.arch)?,
            };
            let v: Version = r.version.parse()?;
            let client = client_for_manifest(&m, &cli.config)?;
            let build = match client.push_file(&c, &v, &path).await {
                Ok(b) => b,
                Err(e) => return Ok(report(e)),
            };
            println!("published {}", build.full_id());
            Ok(ExitCode::SUCCESS)
        }
```

- [ ] **Step 6: Verify the whole suite still passes and publish for real**

```bash
cargo test
cat > binstore.toml.example <<'EOF'
endpoint = "http://127.0.0.1:8899"

[[artifact]]
group = "tools"
name = "binstore"
install = "/usr/local/bin/binstore"
pin = "0.1"
EOF
cp binstore.toml.example /tmp/bs-manifest-check/binstore.toml 2>/dev/null || true
./target/release/binstore publish --dry-run --manifest binstore.toml.example
```

Expected: prints resolved coordinates including the version from `Cargo.toml`, uploads nothing.

- [ ] **Step 7: Commit**

```bash
git add src/manifest.rs src/main.rs binstore.toml.example
git commit -m "Add binstore publish: manifest plus Cargo.toml, building by default"
```

---

### Task 5: `binstore sync`

**Files:**
- Modify: `src/client.rs`, `src/main.rs`

**Interfaces:**
- Consumes: `UpdateOutcome`, `ClientError`, `exit::*` (existing); `Manifest`, `ArtifactEntry` (Task 1)
- Produces:
  - `pub enum SyncItem { Ok(UpdateOutcome), Failed(i32) }`
  - `pub fn aggregate(items: &[SyncItem]) -> i32`
  - `Command::Sync` CLI arm

- [ ] **Step 1: Write the failing test**

Append to `mod tests` in `src/client.rs`:

```rust
    fn upd() -> UpdateOutcome {
        UpdateOutcome::Updated { from: "5.0.1.1".into(), to: "5.0.1.2".into() }
    }
    fn back() -> UpdateOutcome {
        UpdateOutcome::RolledBack { from: "5.0.1.2".into(), to: "5.0.1.1".into() }
    }
    fn cur() -> UpdateOutcome {
        UpdateOutcome::AlreadyCurrent { id: "5.0.1.1".into() }
    }

    #[test]
    fn aggregate_is_zero_only_when_everything_was_current() {
        assert_eq!(aggregate(&[]), 0);
        assert_eq!(aggregate(&[SyncItem::Ok(cur()), SyncItem::Ok(cur())]), 0);
    }

    #[test]
    fn aggregate_reports_a_change_so_the_deploy_script_restarts() {
        assert_eq!(aggregate(&[SyncItem::Ok(cur()), SyncItem::Ok(upd())]), exit::UPDATED);
    }

    #[test]
    fn a_rollback_outranks_an_update() {
        assert_eq!(
            aggregate(&[SyncItem::Ok(upd()), SyncItem::Ok(back())]),
            exit::ROLLED_BACK,
            "a rollback is the more alarming event and both mean restart"
        );
    }

    #[test]
    fn any_failure_outranks_every_success_and_the_worst_one_wins() {
        let items = [
            SyncItem::Ok(upd()),
            SyncItem::Failed(exit::NETWORK),
            SyncItem::Failed(exit::LOCAL),
        ];
        assert_eq!(
            aggregate(&items),
            exit::LOCAL,
            "the numerically largest failure is the most actionable"
        );
    }

    #[test]
    fn a_repin_counts_as_an_ordinary_change() {
        let items = [SyncItem::Ok(UpdateOutcome::Repinned {
            from: "5.0.1.1".into(),
            to: "6.0.0.1".into(),
        })];
        assert_eq!(aggregate(&items), exit::UPDATED);
    }
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `cargo test --lib client::tests::aggregate`
Expected: FAIL — `cannot find function aggregate`.

- [ ] **Step 3: Write the implementation**

Append to `src/client.rs` before `#[cfg(test)]`:

```rust
/// One artifact's result during a sync.
#[derive(Debug, PartialEq, Eq)]
pub enum SyncItem {
    Ok(UpdateOutcome),
    Failed(i32),
}

/// Collapse per-artifact results into one exit code, preserving the contract a
/// deploy script already relies on.
///
/// A failure on one artifact does not stop the others, so the code has to say
/// "something failed" without hiding that other things moved.
pub fn aggregate(items: &[SyncItem]) -> i32 {
    let worst_failure = items
        .iter()
        .filter_map(|i| match i {
            SyncItem::Failed(c) => Some(*c),
            SyncItem::Ok(_) => None,
        })
        .max();
    if let Some(code) = worst_failure {
        return code;
    }
    let outcomes = || {
        items.iter().filter_map(|i| match i {
            SyncItem::Ok(o) => Some(o),
            SyncItem::Failed(_) => None,
        })
    };
    if outcomes().any(|o| matches!(o, UpdateOutcome::RolledBack { .. })) {
        return exit::ROLLED_BACK;
    }
    if outcomes().any(|o| {
        matches!(
            o,
            UpdateOutcome::Updated { .. } | UpdateOutcome::Repinned { .. }
        )
    }) {
        return exit::UPDATED;
    }
    exit::CURRENT
}
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `cargo test --lib client`
Expected: PASS, all client tests including the 5 new ones.

- [ ] **Step 5: Add the `sync` subcommand**

Add to `enum Command` in `src/main.rs`:

```rust
    /// Install or update every artifact declared in binstore.toml.
    Sync {
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Report what would change without touching any file.
        #[arg(long)]
        dry_run: bool,
    },
```

Add the dispatch arm inside `run()`:

```rust
        Command::Sync { manifest: manifest_path, dry_run } => {
            let m = load_manifest(&manifest_path)?;
            let client = client_for_manifest(&m, &cli.config)?;
            let host = binstore::cargo::map_arch(std::env::consts::ARCH);
            let mut results = Vec::new();

            for entry in &m.artifacts {
                let Some(install) = &entry.install else {
                    continue; // publish-only entry
                };
                // The suffix is purely a filename; the sidecar follows it,
                // because Sidecar::path_for appends to whatever path it is given.
                let mut target = install.clone().into_os_string();
                target.push(&entry.suffix);
                let target = PathBuf::from(target);

                let name = entry.name.clone().unwrap_or_else(|| entry.group.clone());
                let arch = entry.arch.clone().unwrap_or_else(|| host.clone());
                let pin: Pin = entry.pin.clone().unwrap_or_default().parse()?;
                let c = Coords {
                    group: Ident::new(&entry.group)?,
                    name: Ident::new(&name)?,
                    arch: Ident::new(&arch)?,
                };

                let outcome = sync_one(&client, &c, &pin, &target, &m.endpoint, dry_run).await;
                match outcome {
                    Ok(o) => {
                        println!("{name}: {}", describe(&o));
                        results.push(client::SyncItem::Ok(o));
                    }
                    Err(e) => {
                        // Keep going: a partly updated machine beats one that
                        // stopped at the first artifact.
                        eprintln!("{name}: {e}");
                        results.push(client::SyncItem::Failed(e.exit_code()));
                    }
                }
            }
            Ok(ExitCode::from(client::aggregate(&results) as u8))
        }
```

Add these two helpers to `src/main.rs`:

```rust
fn describe(o: &UpdateOutcome) -> String {
    match o {
        UpdateOutcome::AlreadyCurrent { id } => format!("{id} already current"),
        UpdateOutcome::Updated { from, to } => format!("updated {from} -> {to}"),
        UpdateOutcome::RolledBack { from, to } => format!("rolled back {from} -> {to}"),
        UpdateOutcome::Repinned { from, to } => format!("re-pinned {from} -> {to}"),
    }
}

/// Install or update one artifact, reusing the same rules `update` applies.
async fn sync_one(
    client: &Client,
    c: &Coords,
    pin: &Pin,
    target: &std::path::Path,
    endpoint: &str,
    dry_run: bool,
) -> Result<UpdateOutcome, client::ClientError> {
    let build = client.resolve(c, pin).await?;
    let meta_path = client::sidecar_path(target);

    let Ok(sidecar) = Sidecar::read(&meta_path) else {
        // No sidecar: a first install, so there is nothing to move backward from.
        if dry_run {
            return Ok(UpdateOutcome::Updated {
                from: "(absent)".into(),
                to: build.full_id(),
            });
        }
        client.install(&build, target).await?;
        Sidecar::from_build(&build, pin.clone(), endpoint.to_string())
            .write(&meta_path)
            .map_err(|e| client::ClientError::Local(e.to_string()))?;
        return Ok(UpdateOutcome::Updated {
            from: "(absent)".into(),
            to: build.full_id(),
        });
    };

    let still_valid = client
        .exists_unyanked(c, &sidecar.version, sidecar.build)
        .await?;
    let local = client::LocalState {
        version: &sidecar.version,
        seq: sidecar.build,
        sha256: &sidecar.sha256,
        still_valid,
        matches_pin: pin.matches(&sidecar.version, sidecar.build),
    };
    let outcome = client::decide(local, &build)?;

    if !dry_run && !matches!(outcome, UpdateOutcome::AlreadyCurrent { .. }) {
        client.install(&build, target).await?;
        Sidecar::from_build(&build, pin.clone(), endpoint.to_string())
            .write(&meta_path)
            .map_err(|e| client::ClientError::Local(e.to_string()))?;
    }
    Ok(outcome)
}
```

- [ ] **Step 6: Verify end to end against the running server**

```bash
cargo build --release
mkdir -p /tmp/bs-sync && cd /tmp/bs-sync
cat > binstore.toml <<'EOF'
endpoint = "http://127.0.0.1:8899"

[[artifact]]
group = "tlsproxy"
name = "tlsproxy"
pin = "5.0"
install = "/tmp/bs-sync/tlsproxy"
suffix = ".new"
EOF
BINSTORE_READ_TOKEN=readtok-abc123 /home/code/workspace/binary_store/target/release/binstore sync
echo "exit=$?"
ls -la /tmp/bs-sync/
```

Expected: creates `tlsproxy.new` and `tlsproxy.new.meta`, exit 10. Re-running exits 0.

- [ ] **Step 7: Commit**

```bash
git add src/client.rs src/main.rs
git commit -m "Add binstore sync: manifest-driven pulls with aggregated exit codes"
```

---

### Task 6: Split `src/ui.rs` into a directory (no behaviour change)

**Files:**
- Create: `src/ui/mod.rs`, `src/ui/style.rs`, `src/ui/pages.rs`, `src/ui/actions.rs`
- Delete: `src/ui.rs`

**Interfaces:**
- Produces (unchanged public surface): `pub fn router(state: AppState) -> Router`, `pub type SharedAuth`
- Internal, used by later tasks: `pub(crate) fn esc(s: &str) -> String`, `pub(crate) fn page(title: &str, user: &str, body: &str) -> Html<String>`, `pub(crate) fn error_page(user: &str, message: &str) -> Response`

This task is a pure refactor. It exists on its own so the redesign that follows is reviewable as a diff of content rather than a diff of everything.

- [ ] **Step 1: Confirm the current suite is green**

Run: `cargo test`
Expected: PASS, 90 tests. Record the number.

- [ ] **Step 2: Move the code**

Split `src/ui.rs` verbatim, changing only module paths and visibility:

- `src/ui/style.rs` — the `STYLE` constant, as `pub(crate) const STYLE: &str`
- `src/ui/mod.rs` — `mod style; mod pages; mod actions;`, `esc`, `page`, `error_page`, `login_page`, `LoginForm`, `do_login`, `do_logout`, `router`, `SharedAuth`; re-export `pub(crate) use style::STYLE;`
- `src/ui/pages.rs` — `index`, `upload_form`, `builds_page`
- `src/ui/actions.rs` — `ActionForm`, `PruneForm`, `action_coords`, `check_csrf`, `ui_yank`, `ui_protect`, `ui_delete`, `ui_upload`, `ui_prune`

Keep the `esc_neutralizes_html` test in `src/ui/mod.rs`.

Then delete `src/ui.rs`.

- [ ] **Step 3: Run the full suite**

Run: `cargo test`
Expected: PASS, same 90 tests, no change in count.

- [ ] **Step 4: Commit**

```bash
git rm src/ui.rs
git add src/ui/
git commit -m "Split ui.rs into a module directory ahead of the redesign"
```

---

### Task 7: The design system and the restructured index

**Files:**
- Modify: `src/ui/style.rs`, `src/ui/mod.rs`, `src/ui/pages.rs`
- Test: `tests/api_test.rs`

**Interfaces:**
- Consumes: `Store::all_builds`, `Build::coords`, `Build::order_key`, `fmt_time`, `fmt_age`
- Produces:
  - `pub(crate) fn fmt_size(bytes: u64) -> String`
  - `pub(crate) fn chip(class: &str, label: &str) -> String`
  - Route `/` grouped by `(group, name)` with a `?q=` filter
  - Route `/a/{group}/{name}` registered (handler added in Task 8)

**Design direction — "the ledger".** A binary store is an append-only register of builds where exactly one entry is live. The palette is indigo-violet ink on cool paper, not the current washed grey; the display face is monospace, because the headings *are* identifiers; and semantic colour is spent on exactly two states, live and dead, with "kept" left as a neutral outline so the eye is not asked to track three hues.

- [ ] **Step 1: Write the failing tests**

Append to `tests/api_test.rs`:

```rust
#[tokio::test]
async fn index_lists_one_row_per_artifact_not_per_arch() {
    let f = Fixture::new().await;
    f.push("tools", "tlsproxy", "amd64", "5.0.1", b"a").await;
    f.push("tools", "tlsproxy", "arm64", "5.0.1", b"b").await;
    let html = f.ui_get("/").await;

    let rows = html.matches("<tr").count() - 1; // minus the header row
    assert_eq!(rows, 1, "two arches of one artifact are one row, not two");
    assert!(html.contains("amd64") && html.contains("arm64"), "both arches are chips");
}

#[tokio::test]
async fn index_filters_by_query() {
    let f = Fixture::new().await;
    f.push("tools", "tlsproxy", "amd64", "5.0.1", b"a").await;
    f.push("tools", "otherthing", "amd64", "1.0.0", b"b").await;

    let all = f.ui_get("/").await;
    assert!(all.contains("tlsproxy") && all.contains("otherthing"));

    let filtered = f.ui_get("/?q=tlsp").await;
    assert!(filtered.contains("tlsproxy"));
    assert!(!filtered.contains("otherthing"), "q must exclude non-matches");
}

#[tokio::test]
async fn sizes_are_human_readable_not_raw_bytes() {
    let f = Fixture::new().await;
    let big = vec![0u8; 1_500_000];
    f.push("tools", "tlsproxy", "amd64", "5.0.1", &big).await;
    let html = f.ui_get("/a/tools/tlsproxy/amd64/5.0.1").await;
    assert!(html.contains("1.4 MB"), "expected a human size, got:\n{html}");
    assert!(!html.contains("1500000"), "raw byte counts are not for reading");
}
```

Add this helper to the `Fixture` impl in `tests/api_test.rs` (it logs in and follows the session cookie):

```rust
    /// GET a UI page as the signed-in admin, returning the HTML body.
    async fn ui_get(&self, path: &str) -> String {
        let cookie = self.login_cookie().await;
        let resp = self
            .http
            .get(format!("{}{}", self.base, path))
            .header("cookie", cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200, "GET {path}");
        resp.text().await.unwrap()
    }
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `cargo test --test api_test index_lists_one_row`
Expected: FAIL — two rows, or `ui_get` not found.

- [ ] **Step 3: Replace the design system**

Replace the whole contents of `src/ui/style.rs`:

```rust
//! The visual system.
//!
//! Direction: a ledger. A binary store is an append-only register of builds
//! where exactly one entry is live, so state lives at the reading-start edge of
//! each row — a rail — rather than in a column the eye has to hunt for.
//!
//! Monospace is the display face, because the headings are identifiers.
//! Semantic colour is spent on two states only, live and dead; "kept" is a
//! neutral outline so the eye tracks two hues, not three.

pub(crate) const STYLE: &str = r#"
:root{
  --bg:#f6f6fb; --panel:#fff; --ink:#16161f; --ink-2:#5a5a6e; --line:#e3e3ee;
  --accent:#4f46e5; --accent-soft:rgba(79,70,229,.10);
  --live:#0d8a63;  --live-soft:rgba(13,138,99,.12);
  --dead:#b4460f;  --dead-soft:rgba(180,70,15,.10);
  --mono:ui-monospace,SFMono-Regular,"SF Mono","Cascadia Mono",Menlo,Consolas,monospace;
  --ui:system-ui,-apple-system,"Segoe UI",sans-serif;
  --r:6px;
}
:root:not([data-theme="light"]){}
@media(prefers-color-scheme:dark){:root{
  --bg:#101018; --panel:#17171f; --ink:#e8e8f0; --ink-2:#9a9ab0; --line:#262633;
  --accent:#9d9bff; --accent-soft:rgba(157,155,255,.14);
  --live:#3ecf9a;  --live-soft:rgba(62,207,154,.14);
  --dead:#ff9b6a;  --dead-soft:rgba(255,155,106,.14);
}}
*{box-sizing:border-box}
html{color-scheme:light dark}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 var(--ui);
  font-variant-numeric:tabular-nums}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px;border-radius:3px}

/* ---- chrome: a status line, not a nav bar ---- */
header{display:flex;align-items:center;gap:.75rem;padding:.7rem 1.25rem;
  background:var(--panel);border-bottom:1px solid var(--line);
  font-family:var(--mono);font-size:.8rem}
header .mark{font-weight:700;letter-spacing:-.02em;color:var(--ink)}
header .sep{color:var(--ink-2)}
header .spacer{margin-left:auto}
header .who{color:var(--ink-2)}
main{max-width:1180px;margin:0 auto;padding:1.5rem 1.25rem 4rem}

/* ---- panels ---- */
.panel{background:var(--panel);border:1px solid var(--line);border-radius:var(--r);
  margin:0 0 1.5rem;overflow:hidden}
.eyebrow{font-family:var(--mono);font-size:.68rem;text-transform:uppercase;
  letter-spacing:.11em;color:var(--ink-2);padding:.7rem 1rem;
  border-bottom:1px solid var(--line);display:flex;align-items:center;gap:.6rem}
.eyebrow .spacer{margin-left:auto}
h1{font-family:var(--mono);font-size:1.15rem;font-weight:600;letter-spacing:-.01em;
  margin:0 0 1.1rem}
h1 .dim{color:var(--ink-2);font-weight:400}

/* ---- tables ---- */
table{width:100%;border-collapse:collapse;font-size:.82rem}
th{text-align:left;font-family:var(--mono);font-weight:500;font-size:.66rem;
  text-transform:uppercase;letter-spacing:.1em;color:var(--ink-2);
  padding:.55rem 1rem;border-bottom:1px solid var(--line);white-space:nowrap}
td{padding:.55rem 1rem;border-bottom:1px solid var(--line);vertical-align:middle}
tbody tr:last-child td{border-bottom:0}
tbody tr:hover td{background:var(--accent-soft)}
.mono{font-family:var(--mono)}
.dim{color:var(--ink-2)}
.num{text-align:right;font-family:var(--mono)}

/* ---- the signature: a rail carrying build state ---- */
.rail{width:2.2rem;padding-left:1rem;padding-right:0}
.dot{display:inline-block;width:9px;height:9px;border-radius:50%;
  border:1.5px solid var(--ink-2);background:transparent}
tr.is-live td{background:var(--live-soft)}
tr.is-live:hover td{background:var(--live-soft)}
tr.is-live .dot{background:var(--live);border-color:var(--live);
  box-shadow:0 0 0 3px var(--live-soft)}
tr.is-live td:first-child{box-shadow:inset 2px 0 0 var(--live)}
tr.is-dead td{color:var(--ink-2)}
tr.is-dead td:first-child{box-shadow:inset 2px 0 0 var(--dead)}
tr.is-dead .dot{border-color:var(--dead);position:relative}
tr.is-dead .dot::after{content:"";position:absolute;left:-3px;top:3px;width:13px;
  height:1.5px;background:var(--dead);transform:rotate(-45deg)}
tr.is-dead .id{text-decoration:line-through}

/* ---- chips ---- */
.chip{display:inline-block;font-family:var(--mono);font-size:.66rem;
  text-transform:uppercase;letter-spacing:.07em;padding:.1rem .4rem;
  border-radius:3px;border:1px solid transparent;white-space:nowrap}
.chip.live{background:var(--live-soft);color:var(--live)}
.chip.dead{background:var(--dead-soft);color:var(--dead)}
.chip.kept{border-color:var(--line);color:var(--ink-2)}
.chip.arch{border-color:var(--line);color:var(--ink-2);text-transform:none}

/* ---- controls ---- */
button,.btn{font:inherit;font-size:.75rem;font-family:var(--mono);
  padding:.25rem .6rem;border:1px solid var(--line);background:var(--panel);
  color:var(--ink);border-radius:4px;cursor:pointer}
button:hover{border-color:var(--accent);color:var(--accent)}
button.danger:hover{border-color:var(--dead);color:var(--dead)}
button.primary{background:var(--accent);border-color:var(--accent);color:#fff}
button.primary:hover{opacity:.9;color:#fff}
form.inline{display:inline}
label{display:block;font-family:var(--mono);font-size:.66rem;text-transform:uppercase;
  letter-spacing:.09em;color:var(--ink-2);margin:0 0 .25rem}
input{font:inherit;font-size:.85rem;padding:.4rem .55rem;border:1px solid var(--line);
  border-radius:4px;background:var(--bg);color:var(--ink);width:100%}
.field{flex:1 1 9rem;min-width:0}
.row{display:flex;gap:.9rem;flex-wrap:wrap;padding:1rem}
.actions{padding:0 1rem 1rem;display:flex;align-items:center;gap:.8rem;flex-wrap:wrap}

/* ---- misc ---- */
.msg{padding:.6rem .85rem;margin:0 0 1.25rem;border-radius:var(--r);font-size:.85rem;
  background:var(--dead-soft);color:var(--dead)}
.empty{padding:2.5rem 1rem;text-align:center;color:var(--ink-2);font-size:.85rem}
.empty code{font-family:var(--mono);color:var(--ink);background:var(--accent-soft);
  padding:.15rem .4rem;border-radius:3px}
.copy{border:0;background:transparent;color:var(--ink-2);padding:0 0 0 .35rem;
  cursor:pointer;font-size:.7rem}
.copy:hover{color:var(--accent)}
.search{padding:.5rem 1rem;border-bottom:1px solid var(--line)}
.search input{max-width:22rem}
@media(max-width:640px){
  main{padding:1rem .75rem 3rem}
  th,td{padding:.5rem .6rem}
  .panel{overflow-x:auto}
}
@media(prefers-reduced-motion:reduce){*{transition:none!important;animation:none!important}}
"#;

/// Clipboard copy. The only script on the page; without it the text is still
/// selectable, so nothing is lost.
pub(crate) const COPY_JS: &str = r#"
document.addEventListener('click',function(e){
  var b=e.target.closest('[data-copy]'); if(!b) return;
  navigator.clipboard.writeText(b.getAttribute('data-copy'));
  var t=b.textContent; b.textContent='copied'; setTimeout(function(){b.textContent=t},1200);
});
"#;
```

- [ ] **Step 4: Add the helpers and rewrite the index**

In `src/ui/mod.rs`, add:

```rust
/// Human-readable size. Raw byte counts are for machines.
pub(crate) fn fmt_size(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    let b = bytes as f64;
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let (val, unit) = if b < KB * KB {
        (b / KB, "KB")
    } else if b < KB * KB * KB {
        (b / (KB * KB), "MB")
    } else {
        (b / (KB * KB * KB), "GB")
    };
    format!("{val:.1} {unit}")
}

pub(crate) fn chip(class: &str, label: &str) -> String {
    format!(r#"<span class="chip {class}">{}</span>"#, esc(label))
}

pub(crate) fn copy_button(value: &str) -> String {
    format!(
        r#"<button class="copy" data-copy="{}" title="Copy">copy</button>"#,
        esc(value)
    )
}
```

Add a `fmt_size` test in `src/ui/mod.rs`:

```rust
    #[test]
    fn fmt_size_is_readable_at_every_scale() {
        assert_eq!(fmt_size(512), "512 B");
        assert_eq!(fmt_size(1024), "1.0 KB");
        assert_eq!(fmt_size(1_500_000), "1.4 MB");
        assert_eq!(fmt_size(3_221_225_472), "3.0 GB");
    }
```

Update `page()` in `src/ui/mod.rs` to emit the new chrome and include `COPY_JS`:

```rust
pub(crate) fn page(title: &str, user: &str, body: &str) -> Html<String> {
    Html(format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{t} — binstore</title><style>{style}</style></head><body>
<header><a class="mark" href="/">binstore</a><span class="sep">▸</span>
<span class="dim">{t}</span><span class="spacer"></span>
<span class="who">{u}</span>
<form class="inline" method="post" action="/ui/logout"><button>sign out</button></form>
</header><main>{body}</main><script>{js}</script></body></html>"#,
        t = esc(title),
        u = esc(user),
        style = STYLE,
        js = COPY_JS,
        body = body
    ))
}
```

Rewrite `index` in `src/ui/pages.rs` to group by `(group, name)`:

```rust
#[derive(serde::Deserialize, Default)]
pub(crate) struct IndexQuery {
    #[serde(default)]
    pub q: String,
}

pub(crate) async fn index(
    session: UiSession,
    State(st): State<AppState>,
    axum::extract::Query(query): axum::extract::Query<IndexQuery>,
) -> Response {
    let builds = match st.store.all_builds().await {
        Ok(b) => b,
        Err(e) => return crate::ui::error_page(&session.user, &e.to_string()),
    };

    // One row per artifact. The index previously emitted one per arch, which
    // showed a multi-arch artifact several times and hid the version list.
    let mut by_artifact: BTreeMap<(Ident, Ident), Vec<Build>> = BTreeMap::new();
    for b in builds {
        by_artifact
            .entry((b.group.clone(), b.name.clone()))
            .or_default()
            .push(b);
    }

    let needle = query.q.trim().to_lowercase();
    let now = crate::now_ms();
    let mut rows = String::new();
    for ((group, name), mut bs) in by_artifact {
        if !needle.is_empty()
            && !format!("{group}/{name}").to_lowercase().contains(&needle)
        {
            continue;
        }
        bs.sort_by(|a, b| b.order_key().cmp(&a.order_key()));
        let latest = bs.iter().find(|b| !b.yanked);

        let mut arches: Vec<String> = bs.iter().map(|b| b.arch.to_string()).collect();
        arches.sort();
        arches.dedup();
        let arch_chips: String = arches
            .iter()
            .map(|a| crate::ui::chip("arch", a))
            .collect::<Vec<_>>()
            .join(" ");

        let mut versions: Vec<String> = bs.iter().map(|b| b.version.to_string()).collect();
        versions.dedup();

        rows.push_str(&format!(
            r#"<tr><td><a class="mono" href="/a/{g}/{n}">{n}</a>
<div class="dim mono" style="font-size:.72rem">{g}</div></td>
<td>{arch_chips}</td><td class="mono">{live}</td>
<td class="mono">{when}<span class="dim"> · {age}</span></td>
<td class="num dim">{vcount}</td><td class="num dim">{bcount}</td></tr>"#,
            g = crate::ui::esc(group.as_str()),
            n = crate::ui::esc(name.as_str()),
            arch_chips = arch_chips,
            live = latest
                .map(|b| crate::ui::esc(&b.full_id()))
                .unwrap_or_else(|| crate::ui::chip("dead", "all yanked")),
            when = latest
                .map(|b| crate::fmt_time(b.build_time_ms))
                .unwrap_or_default(),
            age = latest
                .map(|b| crate::fmt_age(b.build_time_ms, now))
                .unwrap_or_default(),
            vcount = versions.len(),
            bcount = bs.len(),
        ));
    }

    let table = if rows.is_empty() && needle.is_empty() {
        r#"<div class="empty">Nothing published yet. Push a build with
<code>binstore publish</code>.</div>"#
            .to_string()
    } else if rows.is_empty() {
        format!(
            r#"<div class="empty">No artifact matches “{}”.</div>"#,
            crate::ui::esc(&query.q)
        )
    } else {
        format!(
            r#"<table><thead><tr><th>Artifact</th><th>Arch</th><th>Serving</th>
<th>Built</th><th class="num">Versions</th><th class="num">Builds</th></tr></thead>
<tbody>{rows}</tbody></table>"#
        )
    };

    let body = format!(
        r#"<h1>Artifacts</h1>
<div class="panel">
<form class="search" method="get" action="/">
<input name="q" value="{q}" placeholder="Filter by group or name" aria-label="Filter artifacts">
</form>
{table}
</div>
{upload}"#,
        q = crate::ui::esc(&query.q),
        table = table,
        upload = upload_form(&session.csrf)
    );

    crate::ui::page("Artifacts", &session.user, &body).into_response()
}
```

Wrap `upload_form`'s markup in the new panel classes:

```rust
pub(crate) fn upload_form(csrf: &str) -> String {
    // The file input is last on purpose: multipart fields arrive in order, and
    // the handler needs the coordinates before it starts streaming bytes.
    format!(
        r#"<div class="panel">
<div class="eyebrow">Upload a build</div>
<form method="post" action="/ui/upload" enctype="multipart/form-data">
<input type="hidden" name="csrf" value="{csrf}">
<div class="row">
<div class="field"><label>Group</label><input name="group" required placeholder="tools"></div>
<div class="field"><label>Name</label><input name="name" required placeholder="tlsproxy"></div>
<div class="field"><label>Arch</label><input name="arch" required value="amd64"></div>
<div class="field"><label>Version</label><input name="version" required placeholder="5.0.1"></div>
<div class="field"><label>File</label><input type="file" name="file" required></div>
</div>
<div class="actions"><button class="primary" type="submit">Upload</button>
<span class="dim" style="font-size:.78rem">Pushing the same version again creates a new build.</span>
</div></form></div>"#,
        csrf = crate::ui::esc(csrf)
    )
}
```

In `builds_page`, replace `size = b.size` with `size = crate::ui::fmt_size(b.size)`.

- [ ] **Step 5: Run the tests to verify they pass**

Run: `cargo test`
Expected: PASS, 94 tests (90 + 3 new HTTP + 1 new unit).

- [ ] **Step 6: Look at it**

```bash
cargo build --release
pkill -f 'binstore serve' ; sleep 1
./target/release/binstore serve --server-config binstore.toml &
sleep 3 && curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8899/login
```

Open `http://127.0.0.1:8899/` and confirm the index shows one row per artifact with arch chips.

- [ ] **Step 7: Commit**

```bash
git add src/ui/ tests/api_test.rs
git commit -m "Redesign the UI shell and collapse the index to one row per artifact"
```

---

### Task 8: The artifact page and the serving rail

**Files:**
- Modify: `src/ui/pages.rs`, `src/ui/mod.rs`
- Test: `tests/api_test.rs`

**Interfaces:**
- Consumes: `crate::model::resolve`, `Pin::any`, `Build::order_key`, `fmt_size`, `chip`, `copy_button`
- Produces:
  - `pub(crate) async fn artifact_page(...)` on route `/a/{group}/{name}`

Both pages call `crate::model::resolve` directly rather than wrapping it. It is
the function clients use, so the marker cannot disagree with what a machine
receives, and a wrapper would only add a name to mistrust.

- [ ] **Step 1: Write the failing tests**

Append to `tests/api_test.rs`:

```rust
#[tokio::test]
async fn artifact_page_lists_every_version_not_just_the_newest() {
    let f = Fixture::new().await;
    f.push("tools", "tlsproxy", "amd64", "5.0.0", b"a").await;
    f.push("tools", "tlsproxy", "amd64", "5.0.1", b"b").await;
    f.push("tools", "tlsproxy", "amd64", "5.0.2", b"c").await;

    let html = f.ui_get("/a/tools/tlsproxy").await;
    for v in ["5.0.0", "5.0.1", "5.0.2"] {
        assert!(html.contains(v), "older versions must be reachable; missing {v}");
    }
}

#[tokio::test]
async fn the_serving_build_is_marked_and_a_yanked_one_never_is() {
    let f = Fixture::new().await;
    f.push("tools", "tlsproxy", "amd64", "5.0.1", b"one").await;   // seq 1
    f.push("tools", "tlsproxy", "amd64", "5.0.1", b"two").await;   // seq 2
    f.yank("tools", "tlsproxy", "amd64", "5.0.1", 2).await;

    let html = f.ui_get("/a/tools/tlsproxy/amd64/5.0.1").await;

    let live_rows: Vec<&str> = html.split("<tr").filter(|r| r.contains("is-live")).collect();
    assert_eq!(live_rows.len(), 1, "exactly one build serves a pin");
    assert!(
        live_rows[0].contains("5.0.1.1"),
        "yanking build 2 must move serving to build 1, got:\n{}",
        live_rows[0]
    );

    let dead_rows: Vec<&str> = html.split("<tr").filter(|r| r.contains("is-dead")).collect();
    assert_eq!(dead_rows.len(), 1);
    assert!(dead_rows[0].contains("5.0.1.2"));
}

#[tokio::test]
async fn a_build_page_offers_a_copyable_install_command() {
    let f = Fixture::new().await;
    f.push("tools", "tlsproxy", "amd64", "5.0.1", b"x").await;
    let html = f.ui_get("/a/tools/tlsproxy/amd64/5.0.1").await;
    assert!(html.contains("data-copy="), "copy buttons are the point of the page");
    assert!(html.contains("binstore get"), "the command must be ready to paste");
}
```

Add the `yank` helper to `Fixture` in `tests/api_test.rs`:

```rust
    async fn yank(&self, g: &str, n: &str, a: &str, v: &str, seq: u64) {
        let resp = self
            .http
            .post(format!("{}/api/v1/builds/{g}/{n}/{a}/{v}/{seq}/yank", self.base))
            .basic_auth("admin", Some("admin-secret-123"))
            .json(&serde_json::json!({"value": true}))
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success(), "yank failed: {:?}", resp.status());
    }
```

Verify the yank route and body shape against `src/api.rs` before writing this helper; adjust the path and payload to match the existing handler exactly.

- [ ] **Step 2: Run the tests to verify they fail**

Run: `cargo test --test api_test artifact_page_lists`
Expected: FAIL — 404, the route does not exist.

- [ ] **Step 3: Add `serving_seqs` and the artifact page**

Add to `src/ui/pages.rs`:

```rust
pub(crate) async fn artifact_page(
    session: UiSession,
    State(st): State<AppState>,
    Path((group, name)): Path<(String, String)>,
) -> Response {
    let (Ok(g), Ok(n)) = (Ident::new(&group), Ident::new(&name)) else {
        return crate::ui::error_page(&session.user, "invalid identifier");
    };

    let all = match st.store.all_builds().await {
        Ok(b) => b,
        Err(e) => return crate::ui::error_page(&session.user, &e.to_string()),
    };
    // O(store) rather than O(artifact), matching the index. Acceptable at the
    // scale this tool targets; revisit if a store ever holds many artifacts.
    let mut mine: Vec<Build> = all
        .into_iter()
        .filter(|b| b.group == g && b.name == n)
        .collect();
    mine.sort_by(|a, b| b.order_key().cmp(&a.order_key()));

    if mine.is_empty() {
        return crate::ui::error_page(&session.user, "no such artifact");
    }

    // Group by (arch, version) so each row is a version line a pin can select.
    let mut by_key: BTreeMap<(Ident, Version), Vec<Build>> = BTreeMap::new();
    for b in &mine {
        by_key
            .entry((b.arch.clone(), b.version))
            .or_default()
            .push(b.clone());
    }

    let now = crate::now_ms();
    let global_live = crate::model::resolve(mine.iter(), &Pin::any()).map(|b| b.full_id());

    let mut keys: Vec<_> = by_key.into_iter().collect();
    keys.sort_by(|a, b| {
        b.0 .1
            .cmp(&a.0 .1)
            .then_with(|| a.0 .0.as_str().cmp(b.0 .0.as_str()))
    });

    let mut rows = String::new();
    for ((arch, version), builds) in keys {
        let live = crate::model::resolve(builds.iter(), &Pin::any());
        let newest = builds.iter().max_by_key(|b| b.order_key());
        let class = match live {
            Some(b) if Some(b.full_id()) == global_live => "is-live",
            Some(_) => "",
            None => "is-dead",
        };
        rows.push_str(&format!(
            r#"<tr class="{class}"><td class="rail"><span class="dot"></span></td>
<td><a class="mono" href="/a/{g}/{n}/{a}/{v}">{v}</a></td>
<td>{arch_chip}</td>
<td class="mono id">{serving}</td>
<td class="mono">{when}<span class="dim"> · {age}</span></td>
<td class="num dim">{count}</td></tr>"#,
            class = class,
            g = crate::ui::esc(g.as_str()),
            n = crate::ui::esc(n.as_str()),
            a = crate::ui::esc(arch.as_str()),
            v = crate::ui::esc(&version.to_string()),
            arch_chip = crate::ui::chip("arch", arch.as_str()),
            serving = live
                .map(|b| crate::ui::esc(&b.full_id()))
                .unwrap_or_else(|| crate::ui::chip("dead", "all yanked")),
            when = newest.map(|b| crate::fmt_time(b.build_time_ms)).unwrap_or_default(),
            age = newest
                .map(|b| crate::fmt_age(b.build_time_ms, now))
                .unwrap_or_default(),
            count = builds.len(),
        ));
    }

    let body = format!(
        r#"<h1>{n} <span class="dim">{g}</span></h1>
<div class="panel">
<div class="eyebrow">Versions<span class="spacer"></span>
<span>filled marker = what an unpinned client receives</span></div>
<table><thead><tr><th class="rail"></th><th>Version</th><th>Arch</th>
<th>Serving</th><th>Newest build</th><th class="num">Builds</th></tr></thead>
<tbody>{rows}</tbody></table>
</div>"#,
        g = crate::ui::esc(g.as_str()),
        n = crate::ui::esc(n.as_str()),
        rows = rows
    );

    crate::ui::page(n.as_str(), &session.user, &body).into_response()
}
```

- [ ] **Step 4: Add the rail to `builds_page`**

In `src/ui/pages.rs`, before building the rows, compute the serving build:

```rust
    let live_seq = crate::model::resolve(builds.iter(), &pin).map(|b| b.seq);
```

Then change the row template to lead with the rail and carry state classes:

```rust
        let class = if Some(b.seq) == live_seq {
            "is-live"
        } else if b.yanked {
            "is-dead"
        } else {
            ""
        };
        let install_cmd = format!(
            "binstore get --group {} --name {} --arch {} --pin {} -o /usr/local/bin/{}",
            c.group, c.name, c.arch, v, c.name
        );
        rows.push_str(&format!(
            r#"<tr class="{class}"><td class="rail"><span class="dot"></span></td>
<td class="mono id">{full}</td>
<td>{when}<span class="dim"> · {age}</span></td>
<td class="mono">{size}</td>
<td class="mono dim" title="{sha}">{short}{copy_sha}</td>
<td>{flags}</td><td>{yank}{protect}{del}{download}</td></tr>"#,
            class = class,
            full = crate::ui::esc(&full),
            when = crate::fmt_time(b.build_time_ms),
            age = crate::fmt_age(b.build_time_ms, now),
            size = crate::ui::fmt_size(b.size),
            sha = crate::ui::esc(&b.sha256),
            short = crate::ui::esc(&b.sha256.chars().take(12).collect::<String>()),
            copy_sha = crate::ui::copy_button(&b.sha256),
            flags = flags,
            yank = yank_button,
            protect = protect_button,
            del = delete_button,
            download = format!(
                r#"<a class="btn" href="/api/v1/download/{}/{}/{}/{}/{}">download</a>"#,
                c.group, c.name, c.arch, v, b.seq
            ),
        ));
```

Where `flags` now uses chips and drops the yanked tag when the rail already says it:

```rust
        let flags = if b.protected { crate::ui::chip("kept", "kept") } else { String::new() };
```

Add the copyable install command below the table in `builds_page`'s body:

```rust
    let install_cmd = format!(
        "binstore get --group {} --name {} --arch {} --pin {} -o /usr/local/bin/{}",
        c.group, c.name, c.arch, v, c.name
    );
    // ... in the body format string:
    // <div class="panel"><div class="eyebrow">Install<span class="spacer"></span>
    // {copy}</div><div class="row"><code class="mono">{cmd}</code></div></div>
```

- [ ] **Step 5: Register the route**

In `src/ui/mod.rs`:

```rust
        .route("/a/{group}/{name}", get(pages::artifact_page))
```

Place it before the four-segment route. Axum's matcher distinguishes them by segment count, so order is not load-bearing, but keeping them adjacent is.

- [ ] **Step 6: Run the tests to verify they pass**

Run: `cargo test`
Expected: PASS, 97 tests.

- [ ] **Step 7: Commit**

```bash
git add src/ui/ tests/api_test.rs
git commit -m "Add the artifact page and mark the build each pin resolves to"
```

---

### Task 9: Prune preview

**Files:**
- Modify: `src/ui/pages.rs`, `src/ui/mod.rs`, `src/ui/actions.rs`
- Test: `tests/api_test.rs`

**Interfaces:**
- Consumes: `Store::prune_all(keep, dry_run)`, `Store::sweep(grace, dry_run)`, `Store::retention`
- Produces: `pub(crate) async fn prune_page(...)` on route `/prune`

- [ ] **Step 1: Write the failing test**

Append to `tests/api_test.rs`:

```rust
#[tokio::test]
async fn the_prune_preview_destroys_nothing() {
    let f = Fixture::new().await;
    // keep_per_version in the fixture is 2, so pushing 4 makes 2 prunable.
    for body in [b"1".as_ref(), b"2".as_ref(), b"3".as_ref(), b"4".as_ref()] {
        f.push("tools", "tlsproxy", "amd64", "5.0.1", body).await;
    }

    let html = f.ui_get("/prune").await;
    assert!(html.contains("5.0.1.1"), "the preview must name what would go:\n{html}");

    let after = f.list("tools", "tlsproxy", "amd64", "5.0.1").await;
    assert_eq!(after.len(), 4, "a preview is a GET and must delete nothing");

    assert!(
        html.contains(r#"action="/ui/prune""#),
        "the preview must offer the confirm that actually prunes"
    );
}
```

Confirm the fixture's `keep_per_version` and its `list` helper signature in `tests/api_test.rs` and adjust the numbers to match.

- [ ] **Step 2: Run the test to verify it fails**

Run: `cargo test --test api_test the_prune_preview`
Expected: FAIL — 404 on `/prune`.

- [ ] **Step 3: Write the implementation**

Add to `src/ui/pages.rs`:

```rust
/// Preview retention before applying it.
///
/// The confirm posts to `/ui/prune`, which previously had a route but nothing
/// linking to it — and destroyed without showing what it would take.
pub(crate) async fn prune_page(session: UiSession, State(st): State<AppState>) -> Response {
    let keep = st.store.retention.keep_per_version;
    let grace = st.store.retention.sweep_grace_secs;

    let doomed = match st.store.prune_all(keep, true).await {
        Ok(b) => b,
        Err(e) => return crate::ui::error_page(&session.user, &e.to_string()),
    };
    let sweep = match st.store.sweep(grace, true).await {
        Ok(r) => r,
        Err(e) => return crate::ui::error_page(&session.user, &e.to_string()),
    };

    let freed: u64 = doomed.iter().map(|b| b.size).sum();
    let now = crate::now_ms();

    let rows: String = doomed
        .iter()
        .map(|b| {
            format!(
                r#"<tr class="is-dead"><td class="rail"><span class="dot"></span></td>
<td class="mono id">{id}</td><td>{when}<span class="dim"> · {age}</span></td>
<td class="mono">{size}</td></tr>"#,
                id = crate::ui::esc(&b.full_id()),
                when = crate::fmt_time(b.build_time_ms),
                age = crate::fmt_age(b.build_time_ms, now),
                size = crate::ui::fmt_size(b.size),
            )
        })
        .collect();

    let table = if doomed.is_empty() {
        format!(
            r#"<div class="empty">Nothing to prune. Every version is within its
last {keep} builds.</div>"#
        )
    } else {
        format!(
            r#"<table><thead><tr><th class="rail"></th><th>Build</th><th>Built</th>
<th>Size</th></tr></thead><tbody>{rows}</tbody></table>"#
        )
    };

    let confirm = if doomed.is_empty() {
        String::new()
    } else {
        format!(
            r#"<form method="post" action="/ui/prune" class="actions"
onsubmit="return confirm('Delete {n} builds permanently? Yanking is what rolls clients back; this does not.')">
<input type="hidden" name="csrf" value="{csrf}">
<button class="danger" type="submit">Prune {n} builds</button>
<span class="dim" style="font-size:.78rem">Frees {freed}. Protected builds are exempt.</span>
</form>"#,
            n = doomed.len(),
            csrf = crate::ui::esc(&session.csrf),
            freed = crate::ui::fmt_size(freed),
        )
    };

    let body = format!(
        r#"<h1>Prune <span class="dim">keep {keep} per version</span></h1>
<div class="panel"><div class="eyebrow">Would delete<span class="spacer"></span>
<span>{n} builds · {freed}</span></div>{table}{confirm}</div>
<div class="panel"><div class="eyebrow">Would sweep</div>
<div class="row"><span class="dim">{orphans} unreferenced objects, none younger than
{grace}s — an upload writes its blob before committing its row.</span></div></div>"#,
        keep = keep,
        n = doomed.len(),
        freed = crate::ui::fmt_size(freed),
        table = table,
        confirm = confirm,
        orphans = sweep.deleted.len(),
        grace = grace,
    );

    crate::ui::page("Prune", &session.user, &body).into_response()
}
```

Check `SweepReport`'s field name in `src/store.rs` and use the real one in place of `deleted`.

Register the route in `src/ui/mod.rs`:

```rust
        .route("/prune", get(pages::prune_page))
```

Add a link in the header of `page()` so it is reachable:

```rust
<span class="spacer"></span><a href="/prune">prune</a>
```

Redirect `ui_prune` to `/prune` instead of `/` in `src/ui/actions.rs`, so the operator sees the result:

```rust
    Redirect::to("/prune").into_response()
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `cargo test`
Expected: PASS, 98 tests.

- [ ] **Step 5: Commit**

```bash
git add src/ui/ tests/api_test.rs
git commit -m "Add a prune preview so retention shows its work before destroying it"
```

---

### Task 10: Documentation

**Files:**
- Modify: `README.md`
- Create: `binstore.toml.example`

- [ ] **Step 1: Update the README**

Add a "Publishing from a Rust project" section after "Daily use":

````markdown
### Publishing from a Rust project

`binstore.toml` sits in the repository root and is committed. It names the
endpoint but never a credential.

```toml
endpoint = "https://binstore.internal:8080"

[[artifact]]
group   = "tools"
pin     = "5.0"
install = "/usr/local/bin/tlsproxy"
```

Name, version and the binary path come from `Cargo.toml` via `cargo metadata`,
so workspace-inherited versions work.

```sh
binstore publish              # builds, then publishes
binstore publish --no-build   # publishes what is already built
binstore publish --dry-run    # resolves and prints, uploads nothing
```

A pre-release version such as `1.0.0-rc.1` is refused rather than stripped:
published as plain `1.0.0` it would outrank the real release.

Credentials resolve by endpoint, so nothing has to stay in sync:

```toml
# ~/.config/binstore/credentials.toml, chmod 600
[[store]]
endpoint       = "https://binstore.internal:8080"
read_token     = "..."
admin_user     = "admin"
admin_password = "..."
```

Order: `BINSTORE_*` environment variables, `--config`,
`~/.config/binstore/credentials.toml`, then `/etc/binstore/config`.

### Deploying with a manifest

Copy the same file to a server and `binstore sync` installs or updates every
declared artifact:

```sh
binstore sync
case $? in
  0)     ;;                            # everything current
  10|11) systemctl restart tlsproxy ;; # something changed
  *)     echo "sync failed" >&2; exit 1 ;;
esac
```

One artifact failing does not stop the others; the exit code reports the worst
outcome. `suffix = ".new"` stages the download beside the live binary — move
**both** files, or the next sync re-downloads:

```sh
mv tlsproxy.new tlsproxy && mv tlsproxy.new.meta tlsproxy.meta
```
````

Update the "Web UI" section:

````markdown
## Web UI

Sign in at the server root. Artifacts collapse to one row each with their
arches; an artifact opens to its versions, and a version to its builds. The
filled marker on a row's left rail is the build that pin currently resolves to —
what your machines receive — and it moves on its own when you yank. Prune shows
exactly what it would delete before it deletes anything.

There is no edit form: builds are immutable, and re-pushing a version creates a
new build.
````

Rename the server config in the README from `binstore.toml` to
`binstore-server.toml` throughout, since `binstore.toml` is now the project
manifest. The `serve` command already takes the path explicitly, so nothing
breaks.

- [ ] **Step 2: Add the example manifest**

Create `binstore.toml.example`:

```toml
# Project manifest. Commit this; it holds no credentials.
endpoint = "http://127.0.0.1:8899"

[[artifact]]
group = "tools"
# name, version and the binary come from Cargo.toml
pin     = "0.1"
install = "/usr/local/bin/binstore"
```

- [ ] **Step 3: Verify every documented command actually runs**

```bash
cargo build --release
./target/release/binstore publish --help
./target/release/binstore sync --help
./target/release/binstore publish --dry-run --manifest binstore.toml.example
```

Expected: all three succeed; the dry run prints resolved coordinates.

- [ ] **Step 4: Full suite and commit**

```bash
cargo test
git add README.md binstore.toml.example
git commit -m "Document the manifest, publish, sync and the redesigned UI"
```

---

## Self-Review

**Spec coverage:**

| Spec section | Task |
|---|---|
| §3 manifest schema, discovery | 1 |
| §3.1 credentials split, resolution order, permissive warning | 2 |
| §3.2 field resolution, version override note | 4 |
| §4 publish, cargo metadata, bin, arch, build, dry-run | 3, 4 |
| §5 sync, suffix, exit aggregation, continue-on-error | 5 |
| §6.1 information architecture | 7, 8, 9 |
| §6.2 serving badge | 8 |
| §6.3 visual system | 7 |
| §6.4 prune preview | 9 |
| §7 error handling | 1, 2, 3 (error enums) |
| §8 testing | every task |
| §10 deferred | not implemented, by design |

**Known gaps, deliberate:** `/storage` health page and `binstore activate` stay
deferred per the spec.

**Verification points where the plan defers to the code:** Task 8's yank helper,
Task 9's `SweepReport` field name, and Task 9's fixture `keep_per_version` must
be checked against the current source before writing the test. Each step says so
explicitly.

---

### Task 11: Config generators

**Files:**
- Create: `src/gen.rs`
- Modify: `src/lib.rs`, `src/main.rs`

**Interfaces:**
- Consumes: `config::{ServerConfig, ClientConfig}`, `auth::hash_password`, `cargo::{run_metadata, map_arch, select_bin}`, `manifest::MANIFEST_NAME`
- Produces:
  - `pub fn random_token() -> String`
  - `pub fn server_config(o: &ServerOpts) -> String`
  - `pub fn client_config(o: &ClientOpts) -> String`
  - `pub fn credentials(o: &CredOpts) -> String`
  - `pub fn project_manifest(o: &ManifestOpts) -> String`
  - `pub fn write_new(path: &Path, body: &str, secret: bool) -> Result<(), GenError>`
  - Subcommands `gen-server-config`, `gen-client-config`, `gen-credentials`, `init`

Four config kinds are written by hand today, and three of them carry secrets. The
friction worth removing is the `hash-password` round trip: today you run it,
copy the PHC string, and paste it into a file you also hand-wrote.

**Rules that make these safe:**

- Every generator writes mode **0600** and **refuses an existing path**. A
  regenerate that silently replaced a server's `read_token` would orphan every
  machine still presenting the old one — the failure would show up as fleet-wide
  401s, far from its cause.
- `-` as the output path writes to stdout instead, for piping. Secrets then land
  in scrollback, so that is opt-in, never the default.
- `read_token` is minted with 32 bytes from the OS RNG, hex-encoded — the same
  source `auth::Sessions::create` already uses. A human-chosen token is the
  weakest part of an otherwise sound auth model.
- The admin password is argon2-hashed inline via `auth::hash_password`; the
  plaintext never reaches the generated server file.

- [ ] **Step 1: Write the failing tests**

Create `src/gen.rs` containing only:

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_generated_server_config_parses_back_as_one() {
        let o = ServerOpts {
            endpoint: "https://minio.internal:9000".into(),
            bucket: "binarystore".into(),
            prefix: "prod".into(),
            access_key: "AK".into(),
            secret_key: "SK".into(),
            region: "us-east-1".into(),
            path_style: true,
            tls_skip_verify: false,
            listen: "0.0.0.0:8080".into(),
            admin_user: "admin".into(),
            admin_password: "s3cret".into(),
            keep_per_version: 20,
            sweep_grace_secs: 3600,
        };
        let text = server_config(&o);
        // The point of generating it is that it loads without hand-editing.
        let parsed: crate::config::ServerConfig = toml::from_str(&text).unwrap();
        assert_eq!(parsed.store.bucket, "binarystore");
        assert_eq!(parsed.store.prefix, "prod");
        assert_eq!(parsed.server.listen, "0.0.0.0:8080");
        assert_eq!(parsed.retention.keep_per_version, 20);

        assert!(
            !text.contains("s3cret"),
            "the plaintext admin password must never reach the file"
        );
        assert!(
            crate::auth::verify_password("s3cret", &parsed.auth.admin_password_hash),
            "the embedded hash must actually verify the password"
        );
        assert_eq!(parsed.auth.read_token.len(), 64, "32 random bytes, hex");
    }

    #[test]
    fn a_generated_client_config_parses_back_as_one() {
        let o = ClientOpts {
            endpoint: "https://binstore.internal:8080".into(),
            read_token: "tok".into(),
            tls_skip_verify: true,
            admin_user: Some("admin".into()),
            admin_password: Some("pw".into()),
        };
        let text = client_config(&o);
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("config");
        std::fs::write(&p, &text).unwrap();
        let parsed = crate::config::ClientConfig::load(&p).unwrap();
        assert_eq!(parsed.endpoint, "https://binstore.internal:8080");
        assert_eq!(parsed.read_token.as_deref(), Some("tok"));
        assert!(parsed.tls_skip_verify);
        assert_eq!(parsed.admin_user.as_deref(), Some("admin"));
    }

    #[test]
    fn a_generated_credentials_file_matches_its_endpoint() {
        let o = CredOpts {
            endpoint: "https://binstore.internal:8080/".into(),
            read_token: Some("tok".into()),
            admin_user: None,
            admin_password: None,
            tls_skip_verify: false,
        };
        let f: crate::manifest::CredentialsFile = toml::from_str(&credentials(&o)).unwrap();
        // The whole point of this file is that lookup by endpoint finds it.
        let c = crate::manifest::credentials_from_file(&f, "https://binstore.internal:8080")
            .expect("the generated entry must be findable by its own endpoint");
        assert_eq!(c.read_token.as_deref(), Some("tok"));
    }

    #[test]
    fn a_generated_manifest_parses_back_as_one() {
        let o = ManifestOpts {
            endpoint: "https://binstore.internal:8080".into(),
            group: "tools".into(),
            name: Some("tlsproxy".into()),
            install: Some("/usr/local/bin/tlsproxy".into()),
            pin: Some("5.0".into()),
        };
        let text = project_manifest(&o);
        let m = crate::manifest::parse(&text, std::path::Path::new("/p/binstore.toml")).unwrap();
        assert_eq!(m.endpoint, "https://binstore.internal:8080");
        assert_eq!(m.artifacts.len(), 1);
        assert_eq!(m.artifacts[0].group, "tools");
        assert!(
            !text.contains("token") && !text.contains("password"),
            "the manifest is committed; it must never carry a credential"
        );
    }

    #[test]
    fn write_new_refuses_to_clobber() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("c.toml");
        write_new(&p, "first", true).unwrap();
        let err = write_new(&p, "second", true).unwrap_err();
        assert!(err.to_string().contains("exists"), "{err}");
        assert_eq!(
            std::fs::read_to_string(&p).unwrap(),
            "first",
            "a refused write must leave the original untouched"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_secret_file_is_written_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("s.toml");
        write_new(&p, "x", true).unwrap();
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "got {mode:o}");

        let q = dir.path().join("m.toml");
        write_new(&q, "x", false).unwrap();
        let mode = std::fs::metadata(&q).unwrap().permissions().mode() & 0o777;
        assert_ne!(mode, 0o600, "a committed manifest is not a secret");
    }

    #[test]
    fn tokens_are_random_and_hex() {
        let a = random_token();
        let b = random_token();
        assert_ne!(a, b);
        assert_eq!(a.len(), 64);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
    }
}
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `cargo test --lib gen`
Expected: FAIL — module not declared, `ServerOpts` not found.

- [ ] **Step 3: Write the implementation**

Prepend to `src/gen.rs`:

```rust
//! Generators for the files an operator would otherwise hand-write.
//!
//! Three of the four carry secrets, so every generated file is written
//! owner-only and never overwrites: silently replacing a live `read_token`
//! would orphan every machine still presenting the old one, and the symptom
//! (fleet-wide 401s) appears nowhere near the cause.

use std::path::Path;

#[derive(Debug, thiserror::Error)]
pub enum GenError {
    #[error("{0} already exists; refusing to overwrite a config that may be in use")]
    Exists(std::path::PathBuf),
    #[error("writing {path}: {source}")]
    Io {
        path: std::path::PathBuf,
        source: std::io::Error,
    },
    #[error("hashing the admin password: {0}")]
    Hash(String),
}

/// 32 bytes from the OS RNG, hex-encoded — the same source sessions use. A
/// human-chosen token is the weakest link in an otherwise sound auth model.
pub fn random_token() -> String {
    hex::encode(rand::random::<[u8; 32]>())
}

pub struct ServerOpts {
    pub endpoint: String,
    pub bucket: String,
    pub prefix: String,
    pub access_key: String,
    pub secret_key: String,
    pub region: String,
    pub path_style: bool,
    pub tls_skip_verify: bool,
    pub listen: String,
    pub admin_user: String,
    pub admin_password: String,
    pub keep_per_version: usize,
    pub sweep_grace_secs: u64,
}

pub struct ClientOpts {
    pub endpoint: String,
    pub read_token: String,
    pub tls_skip_verify: bool,
    pub admin_user: Option<String>,
    pub admin_password: Option<String>,
}

pub struct CredOpts {
    pub endpoint: String,
    pub read_token: Option<String>,
    pub admin_user: Option<String>,
    pub admin_password: Option<String>,
    pub tls_skip_verify: bool,
}

pub struct ManifestOpts {
    pub endpoint: String,
    pub group: String,
    pub name: Option<String>,
    pub install: Option<String>,
    pub pin: Option<String>,
}

fn q(s: &str) -> String {
    // TOML basic strings: only the backslash and the quote need escaping, and
    // config values are paths, URLs and tokens — no control characters.
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

pub fn server_config(o: &ServerOpts) -> String {
    let hash = crate::auth::hash_password(&o.admin_password)
        .unwrap_or_else(|e| format!("ERROR-hashing-password: {e}"));
    format!(
        "# binstore server config. Contains secrets: keep this mode 0600.\n\
         # Exactly one server may run against a prefix — SlateDB is single-writer.\n\
         \n[store]\nendpoint = {endpoint}\nbucket = {bucket}\nprefix = {prefix}\n\
         access_key = {ak}\nsecret_key = {sk}\nregion = {region}\n\
         path_style = {path_style}\ntls_skip_verify = {tls}\n\
         \n[server]\nlisten = {listen}\n\
         \n[auth]\n# Machines present this, read-only.\nread_token = {token}\n\
         admin_user = {admin_user}\nadmin_password_hash = {hash}\n\
         \n[retention]\nkeep_per_version = {keep}\nsweep_grace_secs = {grace}\n",
        endpoint = q(&o.endpoint),
        bucket = q(&o.bucket),
        prefix = q(&o.prefix),
        ak = q(&o.access_key),
        sk = q(&o.secret_key),
        region = q(&o.region),
        path_style = o.path_style,
        tls = o.tls_skip_verify,
        listen = q(&o.listen),
        token = q(&random_token()),
        admin_user = q(&o.admin_user),
        hash = q(&hash),
        keep = o.keep_per_version,
        grace = o.sweep_grace_secs,
    )
}

pub fn client_config(o: &ClientOpts) -> String {
    let mut s = String::from(
        "# binstore client config. Contains secrets: keep this mode 0600.\n\
         # key=value so a shell script can source it.\n",
    );
    s.push_str(&format!("endpoint={}\n", o.endpoint));
    s.push_str(&format!("read_token={}\n", o.read_token));
    s.push_str(&format!("tls_skip_verify={}\n", o.tls_skip_verify));
    match (&o.admin_user, &o.admin_password) {
        (Some(u), Some(p)) => {
            s.push_str("# Only needed for push/yank/protect/prune.\n");
            s.push_str(&format!("admin_user={u}\n"));
            s.push_str(&format!("admin_password={p}\n"));
        }
        // Half a pair authenticates nothing; emit it commented so the shape is
        // visible without producing a config that half-works.
        _ => s.push_str("# admin_user=\n# admin_password=\n"),
    }
    s
}

pub fn credentials(o: &CredOpts) -> String {
    let mut s = String::from(
        "# Per-user credentials, matched to a manifest by endpoint.\n\
         # Never commit this file. Mode 0600.\n\n[[store]]\n",
    );
    s.push_str(&format!("endpoint = {}\n", q(&o.endpoint)));
    if let Some(t) = &o.read_token {
        s.push_str(&format!("read_token = {}\n", q(t)));
    }
    if let (Some(u), Some(p)) = (&o.admin_user, &o.admin_password) {
        s.push_str(&format!("admin_user = {}\n", q(u)));
        s.push_str(&format!("admin_password = {}\n", q(p)));
    }
    if o.tls_skip_verify {
        s.push_str("tls_skip_verify = true\n");
    }
    s
}

pub fn project_manifest(o: &ManifestOpts) -> String {
    let mut s = String::from(
        "# binstore project manifest. Commit this — it holds no credentials.\n\
         # Credentials resolve separately, keyed by the endpoint below.\n\n",
    );
    s.push_str(&format!("endpoint = {}\n\n[[artifact]]\n", q(&o.endpoint)));
    s.push_str(&format!("group = {}\n", q(&o.group)));
    match &o.name {
        Some(n) => s.push_str(&format!("name = {}\n", q(n))),
        None => s.push_str("# name and version come from Cargo.toml\n"),
    }
    if let Some(p) = &o.pin {
        s.push_str(&format!("pin = {}\n", q(p)));
    }
    if let Some(i) = &o.install {
        s.push_str(&format!("install = {}\n", q(i)));
    }
    s
}

/// Write a file that must not already exist. `secret` files are owner-only.
pub fn write_new(path: &Path, body: &str, secret: bool) -> Result<(), GenError> {
    if path.exists() {
        return Err(GenError::Exists(path.into()));
    }
    let io = |source| GenError::Io {
        path: path.into(),
        source,
    };
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(io)?;
        }
    }

    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        // create_new plus mode in one call: the file is never briefly
        // world-readable between creation and a later chmod.
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(if secret { 0o600 } else { 0o644 })
            .open(path)
            .map_err(io)?;
        f.write_all(body.as_bytes()).map_err(io)?;
        return Ok(());
    }

    #[cfg(not(unix))]
    {
        let _ = secret;
        std::fs::write(path, body).map_err(io)
    }
}
```

Add to `src/lib.rs`:

```rust
pub mod gen;
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `cargo test --lib gen`
Expected: PASS, 7 tests.

- [ ] **Step 5: Add the four subcommands**

Add to `enum Command` in `src/main.rs`. Every generator takes `--out`, where `-`
means stdout:

```rust
    /// Write a server config, minting a read token and hashing the admin password.
    GenServerConfig {
        #[arg(long, default_value = "binstore-server.toml")]
        out: PathBuf,
        #[arg(long)]
        endpoint: String,
        #[arg(long)]
        bucket: String,
        #[arg(long, default_value = "")]
        prefix: String,
        #[arg(long)]
        access_key: String,
        #[arg(long)]
        secret_key: String,
        #[arg(long, default_value = "us-east-1")]
        region: String,
        #[arg(long, default_value_t = true)]
        path_style: bool,
        #[arg(long)]
        tls_skip_verify: bool,
        #[arg(long, default_value = "0.0.0.0:8080")]
        listen: String,
        #[arg(long, default_value = "admin")]
        admin_user: String,
        #[arg(long)]
        admin_password: String,
        #[arg(long, default_value_t = 20)]
        keep_per_version: usize,
        #[arg(long, default_value_t = 3600)]
        sweep_grace_secs: u64,
    },
    /// Write a machine client config.
    GenClientConfig {
        #[arg(long, default_value = "/etc/binstore/config")]
        out: PathBuf,
        #[arg(long)]
        endpoint: String,
        #[arg(long)]
        read_token: String,
        #[arg(long)]
        tls_skip_verify: bool,
        #[arg(long)]
        admin_user: Option<String>,
        #[arg(long)]
        admin_password: Option<String>,
    },
    /// Write the per-user credentials file for one endpoint.
    GenCredentials {
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        endpoint: String,
        #[arg(long)]
        read_token: Option<String>,
        #[arg(long)]
        admin_user: Option<String>,
        #[arg(long)]
        admin_password: Option<String>,
        #[arg(long)]
        tls_skip_verify: bool,
    },
    /// Write a project manifest, prefilled from Cargo.toml when there is one.
    Init {
        #[arg(long, default_value = "binstore.toml")]
        out: PathBuf,
        #[arg(long)]
        endpoint: String,
        #[arg(long)]
        group: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        install: Option<String>,
        #[arg(long)]
        pin: Option<String>,
    },
```

Add one shared emit helper to `src/main.rs`:

```rust
/// Write a generated file, or print it when `--out -` was given.
fn emit(out: &std::path::Path, body: &str, secret: bool) -> anyhow::Result<ExitCode> {
    if out.as_os_str() == "-" {
        print!("{body}");
        return Ok(ExitCode::SUCCESS);
    }
    binstore::gen::write_new(out, body, secret)?;
    println!("wrote {}", out.display());
    if secret {
        println!("mode 0600 — this file contains secrets");
    }
    Ok(ExitCode::SUCCESS)
}
```

Add the four dispatch arms inside `run()`. `Init` fills the name from cargo
metadata when the current directory is a Rust project, because that is the whole
point of running it there:

```rust
        Command::GenServerConfig {
            out, endpoint, bucket, prefix, access_key, secret_key, region,
            path_style, tls_skip_verify, listen, admin_user, admin_password,
            keep_per_version, sweep_grace_secs,
        } => {
            let o = binstore::gen::ServerOpts {
                endpoint, bucket, prefix, access_key, secret_key, region,
                path_style, tls_skip_verify, listen, admin_user, admin_password,
                keep_per_version, sweep_grace_secs,
            };
            emit(&out, &binstore::gen::server_config(&o), true)
        }

        Command::GenClientConfig {
            out, endpoint, read_token, tls_skip_verify, admin_user, admin_password,
        } => {
            let o = binstore::gen::ClientOpts {
                endpoint, read_token, tls_skip_verify, admin_user, admin_password,
            };
            emit(&out, &binstore::gen::client_config(&o), true)
        }

        Command::GenCredentials {
            out, endpoint, read_token, admin_user, admin_password, tls_skip_verify,
        } => {
            let path = match out {
                Some(p) => p,
                None => binstore::manifest::user_credentials_path()
                    .ok_or_else(|| anyhow::anyhow!("HOME is not set; pass --out"))?,
            };
            let o = binstore::gen::CredOpts {
                endpoint, read_token, admin_user, admin_password, tls_skip_verify,
            };
            emit(&path, &binstore::gen::credentials(&o), true)
        }

        Command::Init { out, endpoint, group, name, install, pin } => {
            let cwd = std::env::current_dir()?;
            let pkg = binstore::cargo::run_metadata(&cwd).ok();
            let name = name.or_else(|| pkg.as_ref().map(|p| p.name.clone()));
            let install = install.or_else(|| {
                name.as_ref().map(|n| format!("/usr/local/bin/{n}"))
            });
            let o = binstore::gen::ManifestOpts {
                endpoint, group, name, install, pin,
            };
            // Not a secret: this file is meant to be committed.
            emit(&out, &binstore::gen::project_manifest(&o), false)
        }
```

- [ ] **Step 6: Verify the generated files actually load**

```bash
cargo build --release
D=$(mktemp -d)
./target/release/binstore gen-server-config --out $D/server.toml \
  --endpoint https://example:9000 --bucket b --prefix p \
  --access-key AK --secret-key SK --admin-password hunter2
stat -c '%a' $D/server.toml          # expect 600
./target/release/binstore serve --server-config $D/server.toml --help >/dev/null 2>&1 || true
./target/release/binstore gen-server-config --out $D/server.toml \
  --endpoint x --bucket b --access-key A --secret-key S --admin-password p ; echo "exit=$? (expect non-zero: refuses to clobber)"
./target/release/binstore init --out $D/binstore.toml --endpoint http://127.0.0.1:8899 --group tools
cat $D/binstore.toml
stat -c '%a' $D/binstore.toml        # expect 644, it is committed
./target/release/binstore gen-credentials --out - --endpoint http://127.0.0.1:8899 --read-token t
```

Expected: the server file is 0600 and the second write fails; the manifest is
0644 and names the crate; the credentials print to stdout.

- [ ] **Step 7: Commit**

```bash
git add src/gen.rs src/lib.rs src/main.rs
git commit -m "Generate the four config files instead of hand-writing them"
```
