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
    /// The binary to upload, relative to the directory holding the manifest.
    /// Push-side only: nothing on the `sync` path reads it.
    #[serde(default)]
    pub path: Option<PathBuf>,
    /// Run through `sh -c` in the manifest directory before uploading.
    /// Push-side only, and deliberately so — see the security note in the spec.
    #[serde(default)]
    pub build_cmd: Option<String>,
}

impl ArtifactEntry {
    /// `path`, resolved against the directory holding the manifest. An
    /// absolute path is used unchanged.
    pub fn resolved_path(&self, manifest_dir: &Path) -> Option<PathBuf> {
        self.path.as_ref().map(|p| {
            if p.is_absolute() {
                p.clone()
            } else {
                manifest_dir.join(p)
            }
        })
    }
}

impl Manifest {
    /// The directory holding this manifest: the base for `path` and the
    /// working directory for `build_cmd`.
    ///
    /// `Path::parent()` on a bare relative filename like `binstore.toml`
    /// returns `Some("")`, not `None` — the empty path, which is not `.` to
    /// `Command::current_dir` or `Path::join`. A `--manifest release.toml`
    /// run from the project root would otherwise resolve `path` against ""
    /// and hand `build_cmd` an empty `current_dir`, which fails with a bare
    /// ENOENT that names neither the manifest nor the command.
    pub fn dir(&self) -> &Path {
        match self.path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ManifestError {
    #[error("no {MANIFEST_NAME} found in {0} or any parent directory")]
    NotFound(PathBuf),
    #[error("reading {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{path}: {reason}")]
    Toml { path: PathBuf, reason: String },
    #[error("{0}: declares no [[artifact]]")]
    Empty(PathBuf),
    #[error("{path}: {count} artifacts declared, so every [[artifact]] needs an explicit `name`")]
    Unnamed { path: PathBuf, count: usize },
    #[error(
        "{path}: two [[artifact]] entries are both named `{name}`; names are how a command picks one"
    )]
    DuplicateArtifact { path: PathBuf, name: String },
    #[error("no artifact named `{wanted}` in the manifest (have: {have})")]
    NoSuchArtifact { wanted: String, have: String },
    #[error("the manifest declares {count} artifacts; pass --name to choose one (have: {have})")]
    Ambiguous { count: usize, have: String },
    #[error("no credentials for {endpoint}; tried {tried}")]
    NoCredentials { endpoint: String, tried: String },
    #[error("no {field} could be determined; {hint}")]
    MissingField {
        field: &'static str,
        hint: &'static str,
    },
    #[error(
        "`{version}` is not a binstore version (exactly three numeric components, e.g. 5.0.1); pass --version to publish it under a different one"
    )]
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
    // `select` takes the first match, so a duplicate name silently publishes
    // whichever entry happens to come first — the wrong group, arch or install
    // path, with nothing on screen to say so.
    let mut seen = std::collections::BTreeSet::new();
    for name in m.artifacts.iter().filter_map(|a| a.name.as_deref()) {
        if !seen.insert(name) {
            return Err(ManifestError::DuplicateArtifact {
                path: path.into(),
                name: name.to_string(),
            });
        }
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

impl Credentials {
    /// A source that carries neither a read token nor a complete admin pair
    /// authenticates nothing. It has to count as a miss rather than a hit, or
    /// a `/etc/binstore/config` holding only `endpoint=` shadows a perfectly
    /// good per-user credentials file and the request goes out with no
    /// Authorization header at all — a 401 blamed on the server.
    pub fn is_empty(&self) -> bool {
        self.read_token.is_none() && self.admin.is_none()
    }
}

/// Credentials together with the endpoint they were configured for.
///
/// Credentials are only ever valid for their own endpoint. `binstore.toml` is
/// committed and repo-controlled, so it names whatever endpoint its author
/// chose; handing it the machine's credentials because it asked would make
/// `git clone` — or merging a one-line PR that edits `endpoint =` — enough to
/// exfiltrate a runner's admin password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointCredentials {
    pub endpoint: String,
    pub credentials: Credentials,
}

impl EndpointCredentials {
    /// The credentials, if this source is for `want` (already normalized) and
    /// actually carries something.
    fn matching(&self, want: &str) -> Option<Credentials> {
        (normalize_endpoint(&self.endpoint) == want && !self.credentials.is_empty())
            .then(|| self.credentials.clone())
    }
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

/// One definition of a truthy `key=value`/environment flag for the whole
/// codebase — see `crate::config::flag_is_true`. Two shipped clients read the
/// same `tls_skip_verify` out of the same file, so a second spelling of "yes"
/// here would mean the Rust client verifying a certificate the shell client
/// skips, or the reverse.
fn env_bool(v: Option<String>) -> bool {
    crate::config::flag_is_true(v.as_deref())
}

/// Credentials from the environment, for the endpoint the environment itself
/// names.
///
/// `BINSTORE_ENDPOINT` is required, and must match: without it the environment
/// is the one unbound tier left, and it is the tier that exists *for CI* —
/// precisely where the committed manifest is most likely to be attacker-
/// influenced. A runner that exports `BINSTORE_READ_TOKEN` alone would
/// otherwise hand that token to whatever host a one-line pull request put in
/// `endpoint =`. Requiring `BINSTORE_ENDPOINT` costs nothing, because setting
/// it is already how CI overrides the manifest's endpoint.
pub fn credentials_from_env(
    get: &dyn Fn(&str) -> Option<String>,
    endpoint: &str,
) -> Option<Credentials> {
    let declared = get("BINSTORE_ENDPOINT")?;
    if normalize_endpoint(&declared) != normalize_endpoint(endpoint) {
        return None;
    }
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
    /// The `--config` file, when one was named on the command line.
    pub explicit: Option<EndpointCredentials>,
    pub user_file: Option<CredentialsFile>,
    /// `/etc/binstore/config`, consulted only when `--config` was not given —
    /// otherwise it is the `explicit` tier and would be read twice.
    pub machine: Option<EndpointCredentials>,
}

/// First hit wins: environment, `--config`, the per-user file, then the
/// machine-wide file. Servers keep working with nothing but `/etc/binstore/config`.
///
/// Every tier is matched on the endpoint it declares — the environment through
/// `BINSTORE_ENDPOINT`, the files through their own `endpoint` key. A source
/// for endpoint A is a miss for a manifest naming endpoint B, never a hit,
/// because the manifest is committed and whoever can edit it would otherwise
/// choose where this machine's credentials get spent.
pub fn resolve_credentials(
    endpoint: &str,
    s: &CredentialSources<'_>,
) -> Result<Credentials, ManifestError> {
    let want = normalize_endpoint(endpoint);
    if let Some(c) = credentials_from_env(s.env, &want).filter(|c| !c.is_empty()) {
        return Ok(c);
    }
    if let Some(c) = s.explicit.as_ref().and_then(|e| e.matching(&want)) {
        return Ok(c);
    }
    if let Some(c) = s
        .user_file
        .as_ref()
        .and_then(|f| credentials_from_file(f, &want))
        .filter(|c| !c.is_empty())
    {
        return Ok(c);
    }
    if let Some(c) = s.machine.as_ref().and_then(|e| e.matching(&want)) {
        return Ok(c);
    }

    // Name the endpoint a file source does carry when it isn't this one:
    // "no credentials" plus a config file sitting right there is otherwise an
    // hour of staring at a file that looks correct in isolation.
    let mut tried = String::from(
        "BINSTORE_READ_TOKEN/BINSTORE_ADMIN_USER+BINSTORE_ADMIN_PASSWORD (with \
         BINSTORE_ENDPOINT naming this endpoint), --config, \
         ~/.config/binstore/credentials.toml, /etc/binstore/config (every source \
         counts only when it names this endpoint itself and carries a read_token \
         or an admin_user/admin_password pair)",
    );
    if let Some(declared) = (s.env)("BINSTORE_ENDPOINT") {
        if normalize_endpoint(&declared) != want {
            tried.push_str(&format!(
                "; BINSTORE_ENDPOINT is {}",
                normalize_endpoint(&declared)
            ));
        }
    } else if (s.env)("BINSTORE_READ_TOKEN").is_some() || (s.env)("BINSTORE_ADMIN_USER").is_some() {
        tried.push_str(
            "; the environment carries credentials but no BINSTORE_ENDPOINT to bind them to",
        );
    }
    for source in [&s.explicit, &s.machine].into_iter().flatten() {
        if normalize_endpoint(&source.endpoint) != want {
            tried.push_str(&format!(
                "; {} is for {}",
                source.credentials.source,
                normalize_endpoint(&source.endpoint)
            ));
        }
    }
    Err(ManifestError::NoCredentials {
        endpoint: want,
        tried,
    })
}

pub fn user_credentials_path() -> Option<PathBuf> {
    std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config/binstore/credentials.toml"))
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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedIdentity {
    pub group: String,
    pub name: String,
    pub arch: String,
}

pub fn resolve_identity(
    entry: &ArtifactEntry,
    flags: &CoordFlags,
    host_arch: &str,
) -> Result<ResolvedIdentity, ManifestError> {
    Ok(ResolvedIdentity {
        group: flags.group.clone().unwrap_or_else(|| entry.group.clone()),
        name: flags.name.clone().or_else(|| entry.name.clone()).ok_or(
            ManifestError::MissingField {
                field: "name",
                hint: "set `name` in the manifest or pass --name",
            },
        )?,
        arch: flags
            .arch
            .clone()
            .or_else(|| entry.arch.clone())
            .unwrap_or_else(|| host_arch.to_string()),
    })
}

/// Flag beats manifest beats default.
pub fn resolve_coords(
    entry: &ArtifactEntry,
    flags: &CoordFlags,
    host_arch: &str,
) -> Result<ResolvedCoords, ManifestError> {
    let identity = resolve_identity(entry, flags, host_arch)?;

    let version = flags
        .version
        .clone()
        .or_else(|| entry.version.clone())
        .ok_or(ManifestError::MissingField {
            field: "version",
            hint: "set `version` in the manifest or pass --version",
        })?;

    // Refuse rather than strip: publishing `1.0.0-rc.1` as plain `1.0.0` would
    // let a release candidate outrank and impersonate the real release.
    if version.parse::<crate::model::Version>().is_err() {
        return Err(ManifestError::BadVersion {
            version: version.clone(),
        });
    }

    Ok(ResolvedCoords {
        group: identity.group,
        name: identity.name,
        arch: identity.arch,
        version,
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

    fn p() -> PathBuf {
        PathBuf::from("/proj/binstore.toml")
    }

    #[test]
    fn parses_a_single_artifact_with_defaults() {
        let m = parse(ONE, &p()).unwrap();
        assert_eq!(m.endpoint, "https://binstore.internal:8080/");
        assert_eq!(m.artifacts.len(), 1);
        let a = &m.artifacts[0];
        assert_eq!(a.group, "tools");
        assert_eq!(a.name.as_deref(), Some("tlsproxy"));
        assert_eq!(a.suffix, "", "suffix defaults to empty, never a version");
        assert!(
            a.version.is_none(),
            "version is absent from this manifest and nothing infers it"
        );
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

    /// `select` returns the first match, so two entries sharing a name make
    /// `publish --name x` publish whichever came first — a different group,
    /// arch or install path, with nothing on screen to say so.
    #[test]
    fn two_artifacts_cannot_share_a_name() {
        let text = r#"
endpoint = "https://x"
[[artifact]]
group = "tools"
name = "tlsproxy"
[[artifact]]
group = "other"
name = "tlsproxy"
"#;
        let err = parse(text, &p()).unwrap_err();
        assert!(
            matches!(err, ManifestError::DuplicateArtifact { .. }),
            "got {err}"
        );
        assert!(err.to_string().contains("tlsproxy"), "{err}");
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
        assert!(
            msg.contains("--name"),
            "must say how to disambiguate: {msg}"
        );
        assert!(
            msg.contains('a') && msg.contains('b'),
            "must list choices: {msg}"
        );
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

    fn no_env(_: &str) -> Option<String> {
        None
    }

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
        assert!(
            c.tls_skip_verify,
            "the store entry set tls_skip_verify = true"
        );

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
            "BINSTORE_ENDPOINT" => Some("https://binstore.internal:8080".to_string()),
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
            "BINSTORE_ENDPOINT" => Some("https://x".to_string()),
            "BINSTORE_ADMIN_USER" => Some("admin".to_string()),
            _ => None,
        };
        assert!(
            credentials_from_env(&env, "https://x").is_none(),
            "a user with no password is not a credential"
        );
    }

    /// The environment was the last unbound tier, and it is the tier the spec
    /// puts there *for CI* — exactly where a committed manifest is most likely
    /// to be attacker-influenced. A runner exporting only `BINSTORE_READ_TOKEN`
    /// must not hand it to whatever host a one-line pull request wrote into
    /// `endpoint =`.
    #[test]
    fn env_credentials_without_binstore_endpoint_authenticate_nothing() {
        let env = |k: &str| match k {
            "BINSTORE_READ_TOKEN" => Some("ci-token".to_string()),
            "BINSTORE_ADMIN_USER" => Some("admin".to_string()),
            "BINSTORE_ADMIN_PASSWORD" => Some("ci-password".to_string()),
            _ => None,
        };
        assert!(
            credentials_from_env(&env, "https://attacker.example.com").is_none(),
            "unbound environment credentials are not for any particular endpoint"
        );

        let s = CredentialSources {
            env: &env,
            explicit: None,
            user_file: None,
            machine: None,
        };
        let err = resolve_credentials("https://attacker.example.com", &s).unwrap_err();
        let msg = err.to_string();
        assert!(
            !msg.contains("ci-token") && !msg.contains("ci-password"),
            "{msg}"
        );
        assert!(
            msg.contains("BINSTORE_ENDPOINT"),
            "the fix is to name the endpoint; say so: {msg}"
        );
    }

    #[test]
    fn env_credentials_are_used_only_for_the_endpoint_they_name() {
        let env = |k: &str| match k {
            "BINSTORE_ENDPOINT" => Some("https://ci.internal:8080/".to_string()),
            "BINSTORE_READ_TOKEN" => Some("ci-token".to_string()),
            _ => None,
        };
        let s = CredentialSources {
            env: &env,
            explicit: None,
            user_file: None,
            machine: None,
        };
        let err = resolve_credentials("https://attacker.example.com", &s).unwrap_err();
        assert!(
            err.to_string()
                .contains("BINSTORE_ENDPOINT is https://ci.internal:8080"),
            "say which endpoint the environment is bound to: {err}"
        );

        // Trailing slashes are noise here as everywhere else.
        let c = resolve_credentials("https://ci.internal:8080", &s).unwrap();
        assert_eq!(c.read_token.as_deref(), Some("ci-token"));
        assert!(c.source.contains("environment"), "{}", c.source);
    }

    #[test]
    fn tls_skip_verify_env_accepts_only_true_or_1() {
        let with = |val: &'static str| {
            let env = move |k: &str| match k {
                "BINSTORE_ENDPOINT" => Some("https://x".to_string()),
                "BINSTORE_READ_TOKEN" => Some("tok".to_string()),
                "BINSTORE_TLS_SKIP_VERIFY" => Some(val.to_string()),
                _ => None,
            };
            credentials_from_env(&env, "https://x")
                .unwrap()
                .tls_skip_verify
        };
        assert!(with("1"));
        assert!(with("true"));
        assert!(with("TRUE"), "the flag must be case-insensitive");
        assert!(with("True"));
        assert!(!with("0"));
        assert!(
            !with("yes"),
            "only 1/true are accepted, not other truthy-looking words"
        );
        assert!(!with(""));

        let no_var = |k: &str| match k {
            "BINSTORE_ENDPOINT" => Some("https://x".to_string()),
            "BINSTORE_READ_TOKEN" => Some("tok".to_string()),
            _ => None,
        };
        assert!(
            !credentials_from_env(&no_var, "https://x")
                .unwrap()
                .tls_skip_verify,
            "unset must not silently disable certificate checking"
        );
    }

    /// A credential source bound to `endpoint`, carrying `read_token`.
    fn at(endpoint: &str, read_token: Option<&str>) -> EndpointCredentials {
        EndpointCredentials {
            endpoint: endpoint.into(),
            credentials: Credentials {
                read_token: read_token.map(String::from),
                admin: None,
                source: format!("{endpoint}'s config file"),
                tls_skip_verify: false,
            },
        }
    }

    #[test]
    fn explicit_config_beats_the_user_file() {
        let s = CredentialSources {
            env: &no_env,
            explicit: Some(at("https://binstore.internal:8080", Some("explicit"))),
            user_file: Some(creds_file()),
            machine: None,
        };
        let c = resolve_credentials("https://binstore.internal:8080", &s).unwrap();
        assert_eq!(c.read_token.as_deref(), Some("explicit"));
    }

    /// The manifest is committed and repo-controlled. If a config for endpoint
    /// A were used just because a manifest named endpoint B, then cloning a
    /// repo — or merging a one-line PR editing `endpoint =` — would send this
    /// machine's credentials to a host of the author's choosing.
    #[test]
    fn an_explicit_config_for_another_endpoint_is_never_used() {
        let s = CredentialSources {
            env: &no_env,
            explicit: Some(at("https://mine.internal:8080", Some("my-secret"))),
            user_file: None,
            machine: None,
        };
        let err = resolve_credentials("https://attacker.example.com", &s).unwrap_err();
        let msg = err.to_string();
        assert!(
            !msg.contains("my-secret"),
            "the error must not leak the token either: {msg}"
        );
        assert!(
            msg.contains("https://mine.internal:8080"),
            "say which endpoint the config actually names: {msg}"
        );
        assert!(msg.contains("https://attacker.example.com"), "{msg}");
    }

    /// Same rule for the machine-wide tier, which is where a server's admin
    /// password normally lives.
    #[test]
    fn the_machine_config_is_matched_on_its_endpoint_too() {
        let s = CredentialSources {
            env: &no_env,
            explicit: None,
            user_file: None,
            machine: Some(at("https://mine.internal:8080", Some("machine-token"))),
        };
        assert!(resolve_credentials("https://elsewhere:9000", &s).is_err());
        let c = resolve_credentials("https://mine.internal:8080/", &s)
            .expect("its own endpoint, trailing slash and all, must still match");
        assert_eq!(c.read_token.as_deref(), Some("machine-token"));
    }

    /// `ClientConfig::load` requires only `endpoint`, so a config holding just
    /// that used to be a "hit" that shadowed a working per-user file and sent
    /// the request with no Authorization header at all.
    #[test]
    fn a_config_with_no_token_and_no_admin_pair_is_a_miss_not_a_hit() {
        let endpoint = "https://binstore.internal:8080";
        let s = CredentialSources {
            env: &no_env,
            explicit: Some(at(endpoint, None)),
            user_file: Some(creds_file()),
            machine: None,
        };
        let c = resolve_credentials(endpoint, &s).unwrap();
        assert_eq!(
            c.read_token.as_deref(),
            Some("tok"),
            "an empty explicit tier must fall through to the user file"
        );

        let alone = CredentialSources {
            env: &no_env,
            explicit: Some(at(endpoint, None)),
            user_file: None,
            machine: None,
        };
        assert!(
            resolve_credentials(endpoint, &alone).is_err(),
            "with nothing else configured this must fail loudly, not send an unauthenticated request"
        );
    }

    /// Half an admin pair is not a credential (see `pair`), so a source
    /// carrying only `admin_user` is empty by the same rule.
    #[test]
    fn a_credentials_file_entry_with_nothing_usable_falls_through() {
        let f: CredentialsFile = toml::from_str(
            r#"
[[store]]
endpoint = "https://binstore.internal:8080"
admin_user = "admin"
"#,
        )
        .unwrap();
        let s = CredentialSources {
            env: &no_env,
            explicit: None,
            user_file: Some(f),
            machine: Some(at("https://binstore.internal:8080", Some("machine-token"))),
        };
        let c = resolve_credentials("https://binstore.internal:8080", &s).unwrap();
        assert_eq!(c.read_token.as_deref(), Some("machine-token"));
    }

    #[test]
    fn the_user_file_beats_the_machine_config() {
        let s = CredentialSources {
            env: &no_env,
            explicit: None,
            user_file: Some(creds_file()),
            machine: Some(at("https://binstore.internal:8080", Some("machine-token"))),
        };
        let c = resolve_credentials("https://binstore.internal:8080", &s).unwrap();
        assert_eq!(
            c.read_token.as_deref(),
            Some("tok"),
            "a developer's own credentials must win over a stale /etc/binstore/config"
        );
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

    fn entry() -> ArtifactEntry {
        parse(ONE, &p()).unwrap().artifacts.remove(0)
    }

    fn no_flags() -> CoordFlags {
        CoordFlags {
            group: None,
            name: None,
            arch: None,
            version: None,
        }
    }

    #[test]
    fn the_manifest_version_is_used_when_no_flag_overrides_it() {
        let mut e = entry();
        e.version = Some("9.9.9".into());
        let r = resolve_coords(&e, &no_flags(), "amd64").unwrap();
        assert_eq!(r.group, "tools");
        assert_eq!(r.name, "tlsproxy");
        assert_eq!(r.arch, "amd64");
        assert_eq!(r.version, "9.9.9");
    }

    #[test]
    fn a_flag_beats_the_manifest() {
        let mut e = entry();
        e.version = Some("9.9.9".into());
        let flags = CoordFlags {
            version: Some("7.0.0".into()),
            ..no_flags()
        };
        let r = resolve_coords(&e, &flags, "amd64").unwrap();
        assert_eq!(r.version, "7.0.0");
    }

    #[test]
    fn a_prerelease_version_is_refused_not_stripped() {
        let mut e = entry();
        e.version = Some("1.0.0-rc.1".into());
        let err = resolve_coords(&e, &no_flags(), "amd64")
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
    fn path_and_build_cmd_round_trip() {
        let text = r#"
endpoint = "https://s.example"

[[artifact]]
group = "tools"
name = "tlsproxy"
version = "5.0.1"
path = "target/release/tlsproxy"
build_cmd = "cargo build --release && strip target/release/tlsproxy"
"#;
        let m = parse(text, Path::new("/repo/binstore.toml")).unwrap();
        let e = &m.artifacts[0];
        assert_eq!(
            e.path.as_deref(),
            Some(Path::new("target/release/tlsproxy"))
        );
        assert_eq!(
            e.build_cmd.as_deref(),
            Some("cargo build --release && strip target/release/tlsproxy")
        );
    }

    /// `publish` is run from wherever the operator happens to be and the
    /// manifest is found by walking up, so resolving against the cwd would make
    /// one manifest mean different things from different directories.
    #[test]
    fn a_relative_path_resolves_against_the_manifest_directory() {
        let m = parse(
            "endpoint = \"https://s.example\"\n\n[[artifact]]\ngroup = \"tools\"\nname = \"t\"\nversion = \"1.0.0\"\npath = \"target/release/t\"\n",
            Path::new("/repo/binstore.toml"),
        )
        .unwrap();
        assert_eq!(m.dir(), Path::new("/repo"));
        assert_eq!(
            m.artifacts[0].resolved_path(m.dir()),
            Some(PathBuf::from("/repo/target/release/t"))
        );
    }

    /// `Path::new("binstore.toml").parent()` is `Some("")`, not `None` — the
    /// bug Critical 1 was about. A bare relative `--manifest` must still
    /// resolve `path`/`build_cmd` against the current directory, not against
    /// the empty path.
    #[test]
    fn a_bare_relative_manifest_name_resolves_dir_to_the_current_directory() {
        let m = parse(ONE, Path::new("binstore.toml")).unwrap();
        assert_eq!(m.dir(), Path::new("."));
    }

    #[test]
    fn an_absolute_path_is_left_alone() {
        let m = parse(
            "endpoint = \"https://s.example\"\n\n[[artifact]]\ngroup = \"tools\"\nname = \"t\"\nversion = \"1.0.0\"\npath = \"/opt/build/t\"\n",
            Path::new("/repo/binstore.toml"),
        )
        .unwrap();
        assert_eq!(
            m.artifacts[0].resolved_path(m.dir()),
            Some(PathBuf::from("/opt/build/t"))
        );
    }

    #[test]
    fn an_entry_with_no_version_anywhere_is_refused() {
        let mut e = entry();
        e.version = None;
        let err = resolve_coords(&e, &no_flags(), "amd64")
            .unwrap_err()
            .to_string();
        assert!(err.contains("version"), "{err}");
        assert!(err.contains("--version"), "must say how to proceed: {err}");
    }
}
