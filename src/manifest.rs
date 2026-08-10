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
    #[error("no {field} could be determined; {hint}")]
    MissingField { field: &'static str, hint: &'static str },
    #[error("`{version}` is not a binstore version (exactly three numeric components, e.g. 5.0.1); pass --version to publish it under a different one")]
    BadVersion { version: String },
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

/// Resolved credentials for one endpoint, plus which source supplied them so a
/// surprising result can be explained without guessing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Credentials {
    pub read_token: Option<String>,
    pub admin: Option<(String, String)>,
    pub source: String,
    /// Endpoint-scoped, like the credentials themselves: an internal endpoint
    /// with a self-signed cert has no bearing on any other endpoint's TLS.
    pub tls_skip_verify: bool,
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
    #[serde(default)]
    pub tls_skip_verify: bool,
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

/// Only `"1"` or `"true"` (any case) mean yes; anything else, including unset
/// or garbled, must not silently disable certificate checking.
fn env_bool(v: Option<String>) -> bool {
    matches!(v.as_deref(), Some(s) if s == "1" || s.eq_ignore_ascii_case("true"))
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
        tls_skip_verify: env_bool(get("BINSTORE_TLS_SKIP_VERIFY")),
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
        tls_skip_verify: s.tls_skip_verify,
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

/// Read and parse the per-user credentials file, if any.
///
/// A missing file is the common case — most machines authenticate through
/// `--client-config` or the environment instead — and is not an error. But a
/// file that exists and fails to read or parse (most likely a hand-edit gone
/// wrong) must not collapse into the same "not set up" silence: that reads to
/// the operator as never having configured credentials at all, when in fact
/// they did and it is broken.
pub fn load_user_credentials(path: &Path) -> Result<Option<CredentialsFile>, ManifestError> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(ManifestError::Io {
                path: path.into(),
                source,
            });
        }
    };
    #[cfg(unix)]
    warn_if_permissive(path);
    toml::from_str(&text)
        .map(Some)
        .map_err(|e| ManifestError::Toml {
            path: path.into(),
            reason: e.to_string(),
        })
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

    fn no_env(_: &str) -> Option<String> { None }

    fn creds_file() -> CredentialsFile {
        toml::from_str(
            r#"
[[store]]
endpoint = "https://binstore.internal:8080"
read_token = "tok"
admin_user = "admin"
admin_password = "pw"
tls_skip_verify = true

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
    fn tls_skip_verify_survives_a_credentials_file_match() {
        let c = credentials_from_file(&creds_file(), "https://binstore.internal:8080").unwrap();
        assert!(c.tls_skip_verify, "the store entry set tls_skip_verify = true");

        let other = credentials_from_file(&creds_file(), "https://other:9000").unwrap();
        assert!(
            !other.tls_skip_verify,
            "an entry that omits the field must default to false, not inherit another store's"
        );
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
    fn tls_skip_verify_env_accepts_only_true_or_1() {
        let with = |val: &'static str| {
            let env = move |k: &str| match k {
                "BINSTORE_READ_TOKEN" => Some("tok".to_string()),
                "BINSTORE_TLS_SKIP_VERIFY" => Some(val.to_string()),
                _ => None,
            };
            credentials_from_env(&env).unwrap().tls_skip_verify
        };
        assert!(with("1"));
        assert!(with("true"));
        assert!(with("TRUE"), "the flag must be case-insensitive");
        assert!(with("True"));
        assert!(!with("0"));
        assert!(!with("yes"), "only 1/true are accepted, not other truthy-looking words");
        assert!(!with(""));

        let no_var = |k: &str| match k {
            "BINSTORE_READ_TOKEN" => Some("tok".to_string()),
            _ => None,
        };
        assert!(
            !credentials_from_env(&no_var).unwrap().tls_skip_verify,
            "unset must not silently disable certificate checking"
        );
    }

    #[test]
    fn explicit_config_beats_the_user_file() {
        let explicit = Credentials {
            read_token: Some("explicit".into()),
            admin: None,
            source: "--client-config".into(),
            tls_skip_verify: false,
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

    #[test]
    fn load_user_credentials_treats_a_missing_file_as_absent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("credentials.toml");
        assert!(
            load_user_credentials(&path).unwrap().is_none(),
            "no file is the common case, not an error"
        );
    }

    #[test]
    fn load_user_credentials_surfaces_a_malformed_file_instead_of_pretending_absence() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("credentials.toml");
        std::fs::write(&path, "this is not [[ valid toml").unwrap();
        let err = load_user_credentials(&path).unwrap_err();
        assert!(matches!(err, ManifestError::Toml { .. }), "got {err}");
        assert!(
            err.to_string().contains(&path.display().to_string()),
            "the error must name the broken file, not just say credentials were never found: {err}"
        );
    }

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
}
