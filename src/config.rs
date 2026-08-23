//! Configuration: server/client TOML, legacy client `key=value`, and sidecars.
//!
//! The client config and the sidecar are both `key=value` so a shell script can
//! `source` them directly and get `$read_token` / `$sha256` as variables without
//! needing `jq` on every box.

use crate::model::{Build, Ident, Pin, Version};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("reading {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("parsing {path}: {source}")]
    Toml {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },
    #[error("{path}: missing required key {key:?}")]
    Missing { path: PathBuf, key: &'static str },
    #[error("{path}: key {key:?} is invalid: {reason}")]
    Invalid {
        path: PathBuf,
        key: &'static str,
        reason: String,
    },
}

// ---------------------------------------------------------------- server

#[derive(Debug, Clone, serde::Deserialize)]
pub struct ServerConfig {
    pub store: StoreConfig,
    #[serde(default)]
    pub server: ListenConfig,
    pub auth: AuthConfig,
    #[serde(default)]
    pub retention: RetentionConfig,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct StoreConfig {
    pub endpoint: String,
    pub bucket: String,
    /// Store namespace inside the bucket, e.g. `localtest`. One bucket can host
    /// several independent stores.
    #[serde(default)]
    pub prefix: String,
    pub access_key: String,
    pub secret_key: String,
    #[serde(default = "default_region")]
    pub region: String,
    /// Most S3-compatible servers want path-style addressing.
    #[serde(default = "default_true")]
    pub path_style: bool,
    #[serde(default)]
    pub tls_skip_verify: bool,
    /// SlateDB polls object storage for manifests and compaction work even with
    /// one process. This store is deliberately single-instance, so a slower
    /// maintenance cadence avoids idle S3 reads without delaying local writes.
    #[serde(default = "default_slatedb_poll")]
    pub slatedb_poll_interval_secs: u64,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct ListenConfig {
    #[serde(default = "default_listen")]
    pub listen: String,
    /// Expose `/public/{group}/{artifact}/latest` without authentication.
    #[serde(default = "default_true")]
    pub default_public_download: bool,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct AuthConfig {
    /// Bearer token for machines. Read-only.
    pub read_token: String,
    pub admin_user: String,
    /// argon2 PHC string.
    pub admin_password_hash: String,
    /// Add Secure to browser session cookies. Enable behind HTTPS.
    #[serde(default = "default_true")]
    pub cookie_secure: bool,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct RetentionConfig {
    /// Builds kept per (group, name, arch, version). Protected builds are exempt
    /// and do not count against this.
    #[serde(default = "default_keep")]
    pub keep_per_version: usize,
    /// Objects younger than this are never swept, so a prune cannot delete a
    /// blob belonging to an upload whose metadata row is not yet committed.
    #[serde(default = "default_grace")]
    pub sweep_grace_secs: u64,
    /// Run retention and orphan/staging sweep periodically. Zero disables the
    /// background task.
    #[serde(default = "default_prune_interval")]
    pub prune_interval_secs: u64,
}

fn default_region() -> String {
    "us-east-1".into()
}
fn default_listen() -> String {
    "0.0.0.0:8080".into()
}
fn default_true() -> bool {
    true
}
fn default_keep() -> usize {
    20
}
fn default_grace() -> u64 {
    3600
}
fn default_prune_interval() -> u64 {
    3600
}
fn default_slatedb_poll() -> u64 {
    60
}

impl Default for ListenConfig {
    fn default() -> Self {
        ListenConfig {
            listen: default_listen(),
            default_public_download: true,
        }
    }
}

impl Default for RetentionConfig {
    fn default() -> Self {
        RetentionConfig {
            keep_per_version: default_keep(),
            sweep_grace_secs: default_grace(),
            prune_interval_secs: default_prune_interval(),
        }
    }
}

impl ServerConfig {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.into(),
            source,
        })?;
        toml::from_str(&text).map_err(|source| ConfigError::Toml {
            path: path.into(),
            source,
        })
    }
}

// ---------------------------------------------------------------- key=value

/// Parse shell-style `key=value` lines. Blank lines and `#` comments are
/// ignored; surrounding single or double quotes on a value are stripped so a
/// file written for `source` safety still parses.
pub fn parse_kv(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let k = k.trim().trim_start_matches("export ").trim();
        let v = v.trim();
        let v = if v.len() >= 2
            && ((v.starts_with('\'') && v.ends_with('\''))
                || (v.starts_with('"') && v.ends_with('"')))
        {
            &v[1..v.len() - 1]
        } else {
            v
        };
        map.insert(k.to_string(), v.to_string());
    }
    map
}

/// The one definition of a truthy `key=value` (or environment) flag.
///
/// `1` or `true`, case-insensitively; anything else, including unset or
/// garbled, is false. There is exactly one of these because `tls_skip_verify`
/// is read out of the same file by three readers — this parser, the credential
/// resolver, and `assets/client.sh` — and three spellings of "yes" meant one
/// client verifying a certificate another skips.
pub fn flag_is_true(v: Option<&str>) -> bool {
    matches!(v, Some(s) if s == "1" || s.eq_ignore_ascii_case("true"))
}

/// Render `key=value` lines in the order given.
pub fn render_kv(pairs: &[(&str, String)]) -> String {
    let mut out = String::new();
    for (k, v) in pairs {
        out.push_str(k);
        out.push('=');
        out.push_str(v);
        out.push('\n');
    }
    out
}

// ---------------------------------------------------------------- client

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    pub endpoint: String,
    #[serde(default)]
    pub read_token: Option<String>,
    #[serde(default)]
    pub tls_skip_verify: bool,
    /// Admin credentials, only needed for push/yank/protect/prune.
    #[serde(default)]
    pub admin_user: Option<String>,
    #[serde(default)]
    pub admin_password: Option<String>,
}

impl ClientConfig {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.into(),
            source,
        })?;
        if path.extension().is_some_and(|e| e == "toml") {
            let mut config: ClientConfig =
                toml::from_str(&text).map_err(|source| ConfigError::Toml {
                    path: path.into(),
                    source,
                })?;
            config.endpoint = config.endpoint.trim_end_matches('/').to_string();
            return Ok(config);
        }
        let kv = parse_kv(&text);
        let endpoint = kv
            .get("endpoint")
            .cloned()
            .ok_or(ConfigError::Missing {
                path: path.into(),
                key: "endpoint",
            })?
            .trim_end_matches('/')
            .to_string();
        Ok(ClientConfig {
            endpoint,
            read_token: kv.get("read_token").cloned().filter(|s| !s.is_empty()),
            tls_skip_verify: flag_is_true(kv.get("tls_skip_verify").map(String::as_str)),
            admin_user: kv.get("admin_user").cloned().filter(|s| !s.is_empty()),
            admin_password: kv.get("admin_password").cloned().filter(|s| !s.is_empty()),
        })
    }
}

// ---------------------------------------------------------------- sidecar

/// The `<binary>.meta` file: what this machine currently has, plus the pin that
/// says what it wants.
///
/// Credentials never appear here — the tool rewrites this file on every update,
/// and it is designed to travel alongside the binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sidecar {
    pub group: Ident,
    pub name: Ident,
    pub arch: Ident,
    pub version: Version,
    pub build: u64,
    pub build_time_ms: u64,
    pub sha256: String,
    pub md5: String,
    pub size: u64,
    pub pin: Pin,
    pub source: String,
}

/// Characters a POSIX shell treats specially. `assets/client.sh`'s
/// `cmd_update` sources a sidecar directly (`. "$meta"`), same as it does the
/// client config, so any field that can carry one of these is exposed to the
/// same class of corruption/expansion bug `generate::client_config` guards
/// against with single-quoting. Every `Sidecar` field except `source` is
/// `Ident`/`Version`/`Pin`-validated, a server-computed hex digest, or an
/// integer, and provably cannot contain any of these; `source` is a plain
/// `String` copied verbatim from the caller's own configured endpoint
/// (`ClientConfig`'s `endpoint`, or a project manifest's `endpoint`), so it
/// is the one field this actually needs to check.
///
/// Public and the only copy: `generate` validates the endpoints it writes
/// against this same predicate, so no generator can mint a value that later
/// makes `Sidecar::write` fail. Two lists would drift, and the drift was the
/// bug — `gen-client-config` accepted `https://x/$(touch PWNED)` as an
/// endpoint, and `assets/client.sh` wrote it unquoted into a sidecar it then
/// sourced.
pub fn shell_unsafe(v: &str) -> bool {
    v.contains(|c: char| c.is_whitespace() || "$`\"'\\;&|<>()".contains(c))
}

impl Sidecar {
    /// Conventional sidecar path for a binary: `tlsproxy` -> `tlsproxy.meta`.
    pub fn path_for(binary: &Path) -> PathBuf {
        let mut s = binary.as_os_str().to_os_string();
        s.push(".meta");
        PathBuf::from(s)
    }

    pub fn from_build(b: &Build, pin: Pin, source: String) -> Self {
        Sidecar {
            group: b.group.clone(),
            name: b.name.clone(),
            arch: b.arch.clone(),
            version: b.version,
            build: b.seq,
            build_time_ms: b.build_time_ms,
            sha256: b.sha256.clone(),
            md5: b.md5.clone(),
            size: b.size,
            pin,
            source,
        }
    }

    pub fn render(&self) -> String {
        render_kv(&[
            ("group", self.group.to_string()),
            ("name", self.name.to_string()),
            ("arch", self.arch.to_string()),
            ("version", self.version.to_string()),
            ("build", self.build.to_string()),
            ("build_time", crate::fmt_time(self.build_time_ms)),
            ("build_time_ms", self.build_time_ms.to_string()),
            ("sha256", self.sha256.clone()),
            ("md5", self.md5.clone()),
            ("size", self.size.to_string()),
            ("pin", self.pin.to_string()),
            ("source", self.source.clone()),
        ])
    }

    pub fn parse(text: &str, path: &Path) -> Result<Self, ConfigError> {
        let kv = parse_kv(text);
        let req = |key: &'static str| -> Result<String, ConfigError> {
            kv.get(key).cloned().ok_or(ConfigError::Missing {
                path: path.into(),
                key,
            })
        };
        let invalid = |key: &'static str, e: String| ConfigError::Invalid {
            path: path.into(),
            key,
            reason: e,
        };
        Ok(Sidecar {
            group: Ident::new(req("group")?).map_err(|e| invalid("group", e.to_string()))?,
            name: Ident::new(req("name")?).map_err(|e| invalid("name", e.to_string()))?,
            arch: Ident::new(req("arch")?).map_err(|e| invalid("arch", e.to_string()))?,
            version: req("version")?
                .parse()
                .map_err(|e: crate::model::ParseError| invalid("version", e.to_string()))?,
            build: req("build")?
                .parse()
                .map_err(|e: std::num::ParseIntError| invalid("build", e.to_string()))?,
            build_time_ms: kv
                .get("build_time_ms")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0),
            sha256: req("sha256")?,
            md5: kv.get("md5").cloned().unwrap_or_default(),
            size: kv.get("size").and_then(|s| s.parse().ok()).unwrap_or(0),
            // An absent pin means "newest of anything", same as an empty one.
            pin: kv
                .get("pin")
                .map(|s| s.parse())
                .transpose()
                .map_err(|e: crate::model::ParseError| invalid("pin", e.to_string()))?
                .unwrap_or_default(),
            source: kv.get("source").cloned().unwrap_or_default(),
        })
    }

    pub fn read(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.into(),
            source,
        })?;
        Sidecar::parse(&text, path)
    }

    /// The check `write` performs on `source`, callable before anything has
    /// been installed.
    ///
    /// `source` is the one field not restricted to a safe charset by
    /// construction (see `shell_unsafe`). Discovering it at write time is too
    /// late: the binary is already on disk by then, and a binary with no
    /// sidecar is the one state neither command can leave — `update` says to
    /// run `get`, and `get` fails the same way every time.
    pub fn check_source(source: &str, path: &Path) -> Result<(), ConfigError> {
        if shell_unsafe(source) {
            return Err(ConfigError::Invalid {
                path: path.into(),
                key: "source",
                reason: format!(
                    "{source:?} contains a character a POSIX shell treats specially; \
                     assets/client.sh sources this file directly with `. \"$meta\"`"
                ),
            });
        }
        Ok(())
    }

    pub fn write(&self, path: &Path) -> Result<(), ConfigError> {
        Sidecar::check_source(&self.source, path)?;
        std::fs::write(path, self.render()).map_err(|source| ConfigError::Io {
            path: path.into(),
            source,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sidecar() -> Sidecar {
        Sidecar {
            group: Ident::new("tools").unwrap(),
            name: Ident::new("tlsproxy").unwrap(),
            arch: Ident::new("amd64").unwrap(),
            version: "5.0.1".parse().unwrap(),
            build: 131,
            build_time_ms: 1786312987412,
            sha256: "abc123".into(),
            md5: "def456".into(),
            size: 31457280,
            pin: "5.0".parse().unwrap(),
            source: "https://binstore.internal:8080".into(),
        }
    }

    #[test]
    fn sidecar_roundtrips() {
        let s = sidecar();
        let parsed = Sidecar::parse(&s.render(), Path::new("t.meta")).unwrap();
        assert_eq!(s, parsed);
    }

    #[test]
    fn sidecar_is_shell_sourceable() {
        // Every line must be a bare key=value with no spaces around '=' and no
        // shell metacharacters, so `. tlsproxy.meta` works. Uses the same
        // `shell_unsafe` check `Sidecar::write` enforces on `source`, so this
        // test and that guard cannot silently drift apart.
        for line in sidecar().render().lines() {
            let (k, v) = line.split_once('=').expect("every line is key=value");
            assert!(!k.contains(' '), "key {k:?} has a space");
            assert!(
                k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
                "key {k:?} is not a valid shell identifier"
            );
            assert!(!shell_unsafe(v), "value {v:?} needs quoting");
        }
    }

    /// `group`/`name`/`arch` are `Ident`-validated, `version`/`pin` parse
    /// from a restricted grammar, `sha256`/`md5` are server-computed hex
    /// digests, and `build`/`build_time_ms`/`size` are integers — none of
    /// those can carry a shell metacharacter. `source` is a plain `String`
    /// copied from the caller's own configured endpoint, so it is the one
    /// field that must be checked at write time rather than assumed safe.
    #[test]
    fn write_refuses_a_source_a_real_shell_would_expand() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("t.meta");
        let mut s = sidecar();
        s.source = "https://x/$(whoami)".into();
        let err = s.write(&p).unwrap_err();
        assert!(matches!(err, ConfigError::Invalid { .. }), "{err}");
        assert!(err.to_string().contains("source"), "{err}");
        assert!(!p.exists(), "a refused sidecar must not be written at all");
    }

    /// The other client writes sidecars too. `assets/client.sh`'s
    /// `write_sidecar` emitted every value bare, so an endpoint containing
    /// `$(...)` produced a sidecar that `cmd_update`'s own `. "$meta"` then
    /// executed — and that the Rust writer would have refused outright.
    ///
    /// Runs the real function out of the shipped script (the same bytes
    /// `api.rs` serves via `include_str!`) rather than a copy of it, so this
    /// cannot pass against a version of the script that no longer quotes.
    #[test]
    fn the_shell_clients_sidecar_is_literal_and_parses_back() {
        let script = include_str!("../assets/client.sh");
        let start = script
            .find("write_sidecar() {")
            .expect("assets/client.sh must define write_sidecar");
        let rest = &script[start..];
        let func = &rest[..rest.find("\n}\n").expect("unterminated function") + 3];

        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("tlsproxy");
        let hostile = "https://x/$(touch PWNED)`id`";
        let harness = format!(
            "set -eu\n\
             die() {{ echo \"$2\" >&2; exit \"$1\"; }}\n\
             endpoint='{hostile}'\n\
             r_group=tools; r_name=tlsproxy; r_arch=amd64; r_version=5.0.1; r_build=131\n\
             r_build_time=2026-08-09T12:00:00Z; r_build_time_ms=1786312987412\n\
             r_sha256=abc123; r_md5=def456; r_size=31457280\n\
             {func}\n\
             write_sidecar '{dest}' 5.0\n\
             . '{dest}.meta'\n\
             printf %s \"$source\"\n",
            dest = dest.display(),
        );
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(&harness)
            .current_dir(dir.path())
            .output()
            .expect("sh must be on PATH to run this check");
        assert!(
            out.status.success(),
            "the shell client's own sidecar failed to source: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            hostile,
            "a real shell expanded the sidecar's source"
        );
        assert!(
            !dir.path().join("PWNED").exists(),
            "writing or sourcing the sidecar executed the endpoint's command substitution"
        );

        let meta = Sidecar::path_for(&dest);
        let parsed = Sidecar::parse(&std::fs::read_to_string(&meta).unwrap(), &meta).unwrap();
        assert_eq!(
            parsed.source, hostile,
            "the Rust reader must agree byte-for-byte"
        );
        assert_eq!(parsed.build, 131);
        assert_eq!(parsed.pin.to_string(), "5.0");
        assert_eq!(parsed.version.to_string(), "5.0.1");
    }

    #[test]
    fn write_accepts_an_ordinary_endpoint_as_source() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("t.meta");
        sidecar().write(&p).unwrap();
        assert!(p.exists());
    }

    #[test]
    fn sidecar_path_appends_meta() {
        assert_eq!(
            Sidecar::path_for(Path::new("/usr/local/bin/tlsproxy")),
            PathBuf::from("/usr/local/bin/tlsproxy.meta")
        );
    }

    #[test]
    fn absent_pin_means_any() {
        let text = "group=tools\nname=t\narch=amd64\nversion=1.0.0\nbuild=1\nsha256=x\n";
        let s = Sidecar::parse(text, Path::new("t.meta")).unwrap();
        assert!(s.pin.is_empty());
    }

    #[test]
    fn kv_ignores_comments_and_strips_quotes() {
        let kv = parse_kv("# comment\n\nendpoint='https://x'\nread_token=\"abc\"\nexport n=1\n");
        assert_eq!(kv.get("endpoint").unwrap(), "https://x");
        assert_eq!(kv.get("read_token").unwrap(), "abc");
        assert_eq!(kv.get("n").unwrap(), "1");
    }

    /// One definition, three readers. `ClientConfig` used to accept `yes` as
    /// well and to compare case-sensitively, while the credential resolver
    /// accepted `1|true` case-insensitively and `assets/client.sh` accepted
    /// only `true` — two shipped clients reading the same file and disagreeing
    /// about whether to verify a certificate.
    #[test]
    fn tls_skip_verify_has_exactly_one_spelling() {
        for yes in ["1", "true", "TRUE", "True"] {
            assert!(flag_is_true(Some(yes)), "{yes:?} must be true");
        }
        for no in ["0", "yes", "on", "false", "", "truthy"] {
            assert!(!flag_is_true(Some(no)), "{no:?} must be false");
        }
        assert!(!flag_is_true(None), "unset must never skip verification");
    }

    #[test]
    fn client_config_reads_tls_skip_verify_with_that_one_spelling() {
        let dir = tempfile::tempdir().unwrap();
        let load = |line: &str| {
            let p = dir.path().join("config");
            let _ = std::fs::remove_file(&p);
            std::fs::write(&p, format!("endpoint=https://x\n{line}\n")).unwrap();
            ClientConfig::load(&p).unwrap().tls_skip_verify
        };
        assert!(load("tls_skip_verify=TRUE"), "the flag is case-insensitive");
        assert!(load("tls_skip_verify=1"));
        assert!(
            !load("tls_skip_verify=yes"),
            "`yes` was accepted here and nowhere else; one spelling only"
        );
        assert!(!load("# nothing"));
    }

    #[test]
    fn toml_client_config_is_strict_while_legacy_config_remains_compatible() {
        let dir = tempfile::tempdir().unwrap();
        let toml_path = dir.path().join("remote.toml");
        std::fs::write(
            &toml_path,
            "endpoint = 'https://x/'\nread_token = 'token'\ntls_skip_verify = true\n",
        )
        .unwrap();
        let parsed = ClientConfig::load(&toml_path).unwrap();
        assert_eq!(parsed.endpoint, "https://x");
        assert!(parsed.tls_skip_verify);

        std::fs::write(&toml_path, "endpoint = 'https://x'\nread_tokn = 'typo'\n").unwrap();
        assert!(matches!(
            ClientConfig::load(&toml_path),
            Err(ConfigError::Toml { .. })
        ));

        let legacy = dir.path().join("config");
        std::fs::write(
            &legacy,
            "endpoint=https://x\ntls_skip_verify=TRUE\nunknown=ignored\n",
        )
        .unwrap();
        assert!(ClientConfig::load(&legacy).unwrap().tls_skip_verify);
    }

    #[test]
    fn server_config_parses_with_defaults() {
        let cfg: ServerConfig = toml::from_str(
            r#"
            [store]
            endpoint = "https://rusts3api.wushilin.net"
            bucket = "binarystore"
            prefix = "localtest"
            access_key = "k"
            secret_key = "s"

            [auth]
            read_token = "t"
            admin_user = "admin"
            admin_password_hash = "$argon2id$x"
            "#,
        )
        .unwrap();
        assert_eq!(cfg.store.prefix, "localtest");
        assert!(cfg.store.path_style, "path style defaults on");
        assert!(!cfg.store.tls_skip_verify);
        assert_eq!(cfg.store.slatedb_poll_interval_secs, 60);
        assert!(
            cfg.auth.cookie_secure,
            "browser cookies are secure by default"
        );
        assert_eq!(cfg.retention.keep_per_version, 20);
        assert_eq!(cfg.retention.sweep_grace_secs, 3600);
        assert_eq!(cfg.retention.prune_interval_secs, 3600);
        assert_eq!(cfg.server.listen, "0.0.0.0:8080");
        assert!(cfg.server.default_public_download);
    }
}
