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
    /// Every `client_config` value is emitted single-quoted (`key='value'`)
    /// so that neither of its two readers — `config::parse_kv`, and the real
    /// POSIX shell `assets/client.sh` uses to `. "$CONFIG"` this file
    /// directly — expands anything inside it: `parse_kv` strips exactly one
    /// matching pair of surrounding quotes with no escape processing, and
    /// POSIX `.` treats a single-quoted string as fully literal. The two
    /// agree on every byte except one: a single quote itself has no escape
    /// inside a single-quoted string on either side, so it cannot be
    /// represented at all. A newline, CR, or NUL is just as unrepresentable
    /// for the same reason (there is no way to fit it into one quoted
    /// `key=value` line both parsers still agree on). Refusing is the only
    /// option in each case — there is nothing to encode it as.
    #[error(
        "{field} cannot go in a key=value file: it contains a newline, carriage return, NUL byte, or single quote"
    )]
    Unrepresentable { field: &'static str },
    /// An endpoint is not just stored — every download made through it copies
    /// it verbatim into the installed binary's sidecar, which
    /// `assets/client.sh` sources with a real shell. `config::shell_unsafe` is
    /// the predicate `Sidecar::write` enforces there, so generating a value it
    /// would refuse only defers the failure to the moment a machine has
    /// already fetched the binary.
    #[error(
        "{field} {value:?} contains a character a POSIX shell treats specially; \
         every sidecar written for this endpoint copies it verbatim, and \
         assets/client.sh sources sidecars directly with `. \"$meta\"`"
    )]
    ShellUnsafe { field: &'static str, value: String },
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
    pub default_public_download: bool,
    pub admin_user: String,
    pub admin_password: String,
    pub cookie_secure: bool,
    pub slatedb_poll_interval_secs: u64,
    pub keep_per_version: usize,
    pub sweep_grace_secs: u64,
    pub prune_interval_secs: u64,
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

/// Render a TOML value using the real serializer instead of hand-rolled
/// escaping. A hand-rolled escaper that only handles `\` and `"` mishandles
/// two real cases that reach these fields (`secret_key`, `admin_password`,
/// tokens, endpoints, paths): a literal newline produces an unrelated,
/// confusing parse error ("key with no value, expected =") instead of
/// round-tripping, and a raw control byte is rejected by the TOML parser
/// outright. `toml::Value::String` already knows how to represent any
/// string, falling back to a literal `'''...'''` string when a basic string
/// can't hold the content.
fn q(s: &str) -> String {
    toml::Value::String(s.to_string()).to_string()
}

/// Renders a server config, minting a fresh `read_token` and argon2-hashing
/// the admin password inline so the plaintext never reaches the file.
///
/// Returns `Result` rather than swallowing a hashing failure into a
/// placeholder string: a config containing something like
/// "ERROR-hashing-password" would still be syntactically valid TOML, so the
/// generator would happily write it and the failure would only surface later,
/// confusingly, when the server tried to parse that string as a PHC hash.
pub fn server_config(o: &ServerOpts) -> Result<String, GenError> {
    let hash = crate::auth::hash_password(&o.admin_password).map_err(GenError::Hash)?;
    Ok(format!(
        "# binstore server config. Contains secrets: keep this mode 0600.\n\
         # Exactly one server may run against a prefix — SlateDB is single-writer.\n\
         \n[store]\nendpoint = {endpoint}\nbucket = {bucket}\nprefix = {prefix}\n\
         access_key = {ak}\nsecret_key = {sk}\nregion = {region}\n\
         path_style = {path_style}\ntls_skip_verify = {tls}\nslatedb_poll_interval_secs = {poll}\n\
         \n[server]\nlisten = {listen}\ndefault_public_download = {public_download}\n\
         \n[auth]\n# Machines present this, read-only.\nread_token = {token}\n\
         admin_user = {admin_user}\nadmin_password_hash = {hash}\ncookie_secure = {cookie_secure}\n\
         \n[retention]\nkeep_per_version = {keep}\nsweep_grace_secs = {grace}\n\
         prune_interval_secs = {prune_interval}\n",
        endpoint = q(&o.endpoint),
        bucket = q(&o.bucket),
        prefix = q(&o.prefix),
        ak = q(&o.access_key),
        sk = q(&o.secret_key),
        region = q(&o.region),
        path_style = o.path_style,
        tls = o.tls_skip_verify,
        poll = o.slatedb_poll_interval_secs,
        listen = q(&o.listen),
        public_download = o.default_public_download,
        token = q(&random_token()),
        admin_user = q(&o.admin_user),
        hash = q(&hash),
        cookie_secure = o.cookie_secure,
        keep = o.keep_per_version,
        grace = o.sweep_grace_secs,
        prune_interval = o.prune_interval_secs,
    ))
}

/// `key=value` is parsed line-by-line both by `config::parse_kv` and by the
/// real POSIX shell that `assets/client.sh:40` uses to `. "$CONFIG"` this
/// file directly. Refuse anything neither reader can represent inside a
/// single-quoted value (see `GenError::Unrepresentable` for why each of
/// these specifically) rather than write a file that loads back truncated,
/// mangled, or — for an unquoted `$`, backtick, or embedded quote — evaluated
/// as live shell syntax.
fn kv_safe(field: &'static str, value: &str) -> Result<(), GenError> {
    if value.contains(['\n', '\r', '\0', '\'']) {
        return Err(GenError::Unrepresentable { field });
    }
    Ok(())
}

/// An endpoint has to clear the bar `Sidecar::write` will hold it to later.
///
/// Single-quoting keeps a `$` or a backtick literal inside the config file
/// itself, but the endpoint does not stay there: it is copied into `source=`
/// in every sidecar that endpoint's downloads write, and the shell client
/// re-emits it. One predicate, `config::shell_unsafe`, decides for both, so
/// the generator can never accept what the writer refuses.
fn endpoint_safe(field: &'static str, value: &str) -> Result<(), GenError> {
    if crate::config::shell_unsafe(value) {
        return Err(GenError::ShellUnsafe {
            field,
            value: value.to_string(),
        });
    }
    Ok(())
}

pub fn client_config(o: &ClientOpts) -> Result<String, GenError> {
    kv_safe("endpoint", &o.endpoint)?;
    endpoint_safe("endpoint", &o.endpoint)?;
    kv_safe("read_token", &o.read_token)?;
    if let Some(u) = &o.admin_user {
        kv_safe("admin_user", u)?;
    }
    if let Some(p) = &o.admin_password {
        kv_safe("admin_password", p)?;
    }

    let mut s = String::from(
        "# binstore client config. Contains secrets: keep this mode 0600.\n\
         # key=value so a shell script can source it. Values are\n\
         # single-quoted so `$`, backticks and quotes inside them are never\n\
         # expanded — assets/client.sh sources this file with a real shell.\n",
    );
    // Single-quoted: `parse_kv` strips exactly one matching pair of quotes
    // with no escape processing, and POSIX `.` treats a single-quoted string
    // as fully literal, so the two readers agree on every byte.
    s.push_str(&format!("endpoint='{}'\n", o.endpoint));
    s.push_str(&format!("read_token='{}'\n", o.read_token));
    s.push_str(&format!("tls_skip_verify={}\n", o.tls_skip_verify));
    match (&o.admin_user, &o.admin_password) {
        (Some(u), Some(p)) => {
            s.push_str("# Only needed for push/yank/protect/prune.\n");
            s.push_str(&format!("admin_user='{u}'\n"));
            s.push_str(&format!("admin_password='{p}'\n"));
        }
        // Half a pair authenticates nothing; emit it commented so the shape is
        // visible without producing a config that half-works.
        _ => s.push_str("# admin_user=\n# admin_password=\n"),
    }
    Ok(s)
}

pub fn credentials(o: &CredOpts) -> Result<String, GenError> {
    // Same bar as everywhere else: this endpoint's only job is to match a
    // manifest's, and a manifest endpoint that would be refused as a sidecar
    // `source` can never be the right thing to match.
    endpoint_safe("endpoint", &o.endpoint)?;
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
    Ok(s)
}

pub fn project_manifest(o: &ManifestOpts) -> Result<String, GenError> {
    // `sync` writes this endpoint into every sidecar it creates, so it has to
    // clear the same bar `Sidecar::write` will hold it to — otherwise the
    // failure lands after the binary is installed and before its sidecar
    // exists.
    endpoint_safe("endpoint", &o.endpoint)?;
    let mut s = String::from(
        "# binstore project manifest. Commit this — it holds no credentials.\n\
         # Credentials resolve separately, keyed by the endpoint below.\n\n",
    );
    s.push_str(&format!("endpoint = {}\n\n[[artifact]]\n", q(&o.endpoint)));
    s.push_str(&format!("group = {}\n", q(&o.group)));
    match &o.name {
        Some(n) => s.push_str(&format!("name = {}\n", q(n))),
        None => s.push_str("# name = \"...\"\n"),
    }
    s.push_str("# version = \"1.0.0\"                    # or pass --version\n");
    s.push_str("# path = \"target/release/BINARY\"       # the binary to upload\n");
    s.push_str("# build_cmd = \"cargo build --release\"  # run before uploading\n");
    if let Some(p) = &o.pin {
        s.push_str(&format!("pin = {}\n", q(p)));
    }
    if let Some(i) = &o.install {
        s.push_str(&format!("install = {}\n", q(i)));
    }
    Ok(s)
}

/// Write a file that must not already exist. `secret` files are owner-only.
#[allow(clippy::needless_return)]
pub fn write_new(path: &Path, body: &str, secret: bool) -> Result<(), GenError> {
    if path.exists() {
        return Err(GenError::Exists(path.into()));
    }
    let io = |source| GenError::Io {
        path: path.into(),
        source,
    };
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(io)?;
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
            default_public_download: true,
            admin_user: "admin".into(),
            admin_password: "s3cret".into(),
            cookie_secure: true,
            slatedb_poll_interval_secs: 60,
            keep_per_version: 20,
            sweep_grace_secs: 3600,
            prune_interval_secs: 3600,
        };
        let text = server_config(&o).unwrap();
        // The point of generating it is that it loads without hand-editing.
        let parsed: crate::config::ServerConfig = toml::from_str(&text).unwrap();
        assert_eq!(parsed.store.bucket, "binarystore");
        assert!(parsed.server.default_public_download);
        assert_eq!(parsed.store.prefix, "prod");
        assert_eq!(parsed.server.listen, "0.0.0.0:8080");
        assert_eq!(parsed.retention.keep_per_version, 20);
        assert_eq!(parsed.store.slatedb_poll_interval_secs, 60);
        assert!(parsed.auth.cookie_secure);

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
        let text = client_config(&o).unwrap();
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
        let f: crate::manifest::CredentialsFile =
            toml::from_str(&credentials(&o).unwrap()).unwrap();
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
        let text = project_manifest(&o).unwrap();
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

    #[test]
    fn server_config_returns_a_result_so_a_hash_failure_cannot_become_a_placeholder_string() {
        // `hash_password` cannot practically be made to fail from here (argon2
        // happily hashes even an empty password), so this cannot exercise the
        // Err branch end-to-end. What it does verify is the signature itself:
        // `server_config` returns `Result<String, GenError>` rather than
        // swallowing a hashing error into a string like "ERROR-hashing-password"
        // that would parse as valid TOML and fail confusingly at server start.
        let o = ServerOpts {
            endpoint: "https://x".into(),
            bucket: "b".into(),
            prefix: "".into(),
            access_key: "AK".into(),
            secret_key: "SK".into(),
            region: "us-east-1".into(),
            path_style: true,
            tls_skip_verify: false,
            listen: "0.0.0.0:8080".into(),
            default_public_download: true,
            admin_user: "admin".into(),
            admin_password: "hunter2".into(),
            cookie_secure: true,
            slatedb_poll_interval_secs: 60,
            keep_per_version: 20,
            sweep_grace_secs: 3600,
            prune_interval_secs: 3600,
        };
        let result: Result<String, GenError> = server_config(&o);
        assert!(result.is_ok());
    }

    /// A value containing a quote, a backslash, a tab and a newline — every
    /// character the old hand-rolled `q()` either mishandled (a raw control
    /// byte is rejected by the TOML parser outright) or didn't attempt to
    /// handle at all (a literal newline produced an unrelated, confusing
    /// "key with no value, expected =" parse error). None of the other tests
    /// in this file put any of these into a value, so a regression that
    /// deleted the escaping would still pass all of them.
    const TRICKY: &str = "has \"quotes\", a \\backslash\\, a\ttab, and\na newline";

    #[test]
    fn server_config_round_trips_a_tricky_secret_through_the_real_toml_loader() {
        let o = ServerOpts {
            endpoint: "https://x".into(),
            bucket: "b".into(),
            prefix: "".into(),
            access_key: TRICKY.into(),
            secret_key: TRICKY.into(),
            region: "us-east-1".into(),
            path_style: true,
            tls_skip_verify: false,
            listen: "0.0.0.0:8080".into(),
            default_public_download: true,
            admin_user: "admin".into(),
            admin_password: "hunter2".into(),
            cookie_secure: true,
            slatedb_poll_interval_secs: 60,
            keep_per_version: 20,
            sweep_grace_secs: 3600,
            prune_interval_secs: 3600,
        };
        let text = server_config(&o).unwrap();
        let parsed: crate::config::ServerConfig = toml::from_str(&text).unwrap();
        assert_eq!(parsed.store.access_key, TRICKY, "{text}");
        assert_eq!(parsed.store.secret_key, TRICKY, "{text}");
    }

    #[test]
    fn credentials_round_trips_a_tricky_token_through_the_real_toml_loader() {
        let o = CredOpts {
            endpoint: "https://x".into(),
            read_token: Some(TRICKY.into()),
            admin_user: None,
            admin_password: None,
            tls_skip_verify: false,
        };
        let text = credentials(&o).unwrap();
        let f: crate::manifest::CredentialsFile = toml::from_str(&text).unwrap();
        let c = crate::manifest::credentials_from_file(&f, "https://x").unwrap();
        assert_eq!(c.read_token.as_deref(), Some(TRICKY), "{text}");
    }

    #[test]
    fn project_manifest_round_trips_a_tricky_name_through_the_real_toml_loader() {
        let o = ManifestOpts {
            endpoint: "https://x".into(),
            group: "tools".into(),
            name: Some(TRICKY.into()),
            install: None,
            pin: None,
        };
        let text = project_manifest(&o).unwrap();
        let m = crate::manifest::parse(&text, std::path::Path::new("/p/binstore.toml")).unwrap();
        assert_eq!(m.artifacts[0].name.as_deref(), Some(TRICKY), "{text}");
    }

    #[test]
    fn client_config_refuses_a_newline_and_names_the_field() {
        let o = ClientOpts {
            endpoint: "https://x".into(),
            read_token: "tok".into(),
            tls_skip_verify: false,
            admin_user: None,
            admin_password: Some("line1\nline2".into()),
        };
        let err = client_config(&o).unwrap_err();
        assert!(err.to_string().contains("admin_password"), "{err}");
    }

    #[test]
    fn client_config_refuses_carriage_return_and_nul_too() {
        let cr = ClientOpts {
            endpoint: "https://x".into(),
            read_token: "a\rb".into(),
            tls_skip_verify: false,
            admin_user: None,
            admin_password: None,
        };
        let err = client_config(&cr).unwrap_err();
        assert!(err.to_string().contains("read_token"), "{err}");

        let nul = ClientOpts {
            endpoint: "https://x".into(),
            read_token: "a\0b".into(),
            tls_skip_verify: false,
            admin_user: None,
            admin_password: None,
        };
        assert!(client_config(&nul).is_err());
    }

    #[test]
    fn client_config_round_trips_a_shell_dangerous_password_through_binstores_own_loader() {
        // A password containing '"', '$', a backtick and a tab — everything
        // single-quoting is meant to neutralize — must come back byte-for-
        // byte through binstore's own parser, not just avoid an error.
        let tricky = "has \"quotes\", a$dollar, a`backtick`, and a\tmid-value tab";
        let o = ClientOpts {
            endpoint: "https://x".into(),
            read_token: "tok".into(),
            tls_skip_verify: false,
            admin_user: Some("admin".into()),
            admin_password: Some(tricky.into()),
        };
        let text = client_config(&o).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("config");
        std::fs::write(&p, &text).unwrap();
        let parsed = crate::config::ClientConfig::load(&p).unwrap();
        assert_eq!(parsed.admin_password.as_deref(), Some(tricky), "{text}");
    }

    #[test]
    fn client_config_round_trips_a_shell_dangerous_password_through_a_real_shell() {
        // The property that actually matters: assets/client.sh:40 does
        // `. "$CONFIG"` with a real POSIX shell, not just binstore's own
        // parser. A parse-only test would not have caught the bug this round
        // fixes — the file must come back unexpanded when a real shell
        // actually sources it, not merely when re-parsed by parse_kv.
        let tricky = "$(whoami)`id`\"$USER\"";
        let o = ClientOpts {
            endpoint: "https://x".into(),
            read_token: "tok".into(),
            tls_skip_verify: false,
            admin_user: Some("admin".into()),
            admin_password: Some(tricky.into()),
        };
        let text = client_config(&o).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("config");
        std::fs::write(&p, &text).unwrap();

        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!(
                ". \"{}\"; printf %s \"$admin_password\"",
                p.display()
            ))
            .output()
            .expect("sh must be on PATH to run this check");
        assert!(
            out.status.success(),
            "sourcing the generated file failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            tricky,
            "a real shell expanded something inside the quoted value; generated file:\n{text}"
        );
    }

    #[test]
    fn client_config_refuses_a_single_quote_and_names_the_field() {
        // A single quote is the one byte single-quoting itself cannot
        // represent — neither `parse_kv` nor POSIX `.` has an escape for it
        // inside a single-quoted string.
        let o = ClientOpts {
            endpoint: "https://x".into(),
            read_token: "tok".into(),
            tls_skip_verify: false,
            admin_user: None,
            admin_password: Some("it's a secret".into()),
        };
        let err = client_config(&o).unwrap_err();
        assert!(err.to_string().contains("admin_password"), "{err}");
    }

    /// Same spirit as `config::tests::sidecar_is_shell_sourceable`: walk
    /// every non-comment line and check the property that actually keeps the
    /// file safe to source, rather than re-testing one hand-picked value.
    /// Sidecar values stay bare because they are restricted-charset by
    /// construction (`Ident`, hex, integers); client-config values are
    /// free-form operator input, so the equivalent property here is
    /// "single-quoted", not "no special characters".
    #[test]
    fn client_config_values_are_always_single_quoted_or_a_bare_boolean() {
        let o = ClientOpts {
            endpoint: "https://x:8080".into(),
            read_token: "tok$with`stuff".into(),
            tls_skip_verify: true,
            admin_user: Some("admin".into()),
            admin_password: Some("p@ss\"word".into()),
        };
        let text = client_config(&o).unwrap();
        for line in text.lines() {
            if line.starts_with('#') || line.is_empty() {
                continue;
            }
            let (k, v) = line.split_once('=').expect("every line is key=value");
            assert!(!k.contains(' '), "key {k:?} has a space");
            if k == "tls_skip_verify" {
                assert!(v == "true" || v == "false", "{k}={v:?}");
            } else {
                assert!(
                    v.len() >= 2 && v.starts_with('\'') && v.ends_with('\''),
                    "value for {k} is not single-quoted: {v:?}"
                );
            }
        }
    }

    /// The generator and the sidecar writer must agree on what an endpoint may
    /// contain. They did not: `kv_safe` refused only newline/CR/NUL/quote, so
    /// `gen-client-config --endpoint 'https://x/$(touch PWNED)'` was accepted,
    /// and `assets/client.sh` re-emitted that value into a sidecar it then
    /// sourced. Anything `config::shell_unsafe` rejects must be rejected here,
    /// in every generator that writes an endpoint a sidecar will carry.
    #[test]
    fn generators_refuse_an_endpoint_the_sidecar_writer_would_refuse() {
        for endpoint in [
            "https://x/$(touch PWNED)",
            "https://x/`id`",
            "https://x;rm -rf /",
            "https://x y",
            "https://x|tee",
            "https://x&",
            "https://x>out",
        ] {
            assert!(
                crate::config::shell_unsafe(endpoint),
                "test input {endpoint:?} is not actually shell-unsafe"
            );

            let err = client_config(&ClientOpts {
                endpoint: endpoint.into(),
                read_token: "tok".into(),
                tls_skip_verify: false,
                admin_user: None,
                admin_password: None,
            })
            .unwrap_err();
            assert!(
                matches!(
                    err,
                    GenError::ShellUnsafe {
                        field: "endpoint",
                        ..
                    }
                ),
                "client_config accepted {endpoint:?}: {err}"
            );

            let err = project_manifest(&ManifestOpts {
                endpoint: endpoint.into(),
                group: "tools".into(),
                name: Some("tlsproxy".into()),
                install: None,
                pin: None,
            })
            .unwrap_err();
            assert!(
                matches!(err, GenError::ShellUnsafe { .. }),
                "project_manifest accepted {endpoint:?}: {err}"
            );

            let err = credentials(&CredOpts {
                endpoint: endpoint.into(),
                read_token: Some("tok".into()),
                admin_user: None,
                admin_password: None,
                tls_skip_verify: false,
            })
            .unwrap_err();
            assert!(
                matches!(err, GenError::ShellUnsafe { .. }),
                "credentials accepted {endpoint:?}: {err}"
            );
        }
    }

    /// The corollary: whatever the generator does accept must survive the
    /// sidecar writer, or an endpoint could be configured that makes every
    /// install fail after the bytes have already landed.
    #[test]
    fn a_generated_endpoint_is_always_writable_as_a_sidecar_source() {
        for endpoint in [
            "https://binstore.internal:8080",
            "http://127.0.0.1:8080/",
            "https://binstore.example.com/base-path",
        ] {
            let text = client_config(&ClientOpts {
                endpoint: endpoint.into(),
                read_token: "tok".into(),
                tls_skip_verify: false,
                admin_user: None,
                admin_password: None,
            })
            .unwrap();
            let dir = tempfile::tempdir().unwrap();
            let p = dir.path().join("config");
            std::fs::write(&p, &text).unwrap();
            let loaded = crate::config::ClientConfig::load(&p).unwrap();
            crate::config::Sidecar::check_source(&loaded.endpoint, &p)
                .expect("a generated endpoint must be writable into a sidecar");
        }
    }

    #[test]
    fn project_manifest_offers_the_fields_publish_actually_needs() {
        let o = ManifestOpts {
            endpoint: "https://x".into(),
            group: "tools".into(),
            name: Some("tlsproxy".into()),
            install: None,
            pin: None,
        };
        let text = project_manifest(&o).unwrap();
        // It still has to parse.
        let m = crate::manifest::parse(&text, std::path::Path::new("/p/binstore.toml")).unwrap();
        assert_eq!(m.artifacts[0].name.as_deref(), Some("tlsproxy"));

        for field in ["version", "path", "build_cmd"] {
            assert!(
                text.contains(field),
                "the template must show the operator what publish needs: {text}"
            );
        }
        assert!(
            !text.to_lowercase().contains("cargo.toml"),
            "nothing reads Cargo.toml any more: {text}"
        );
    }
}
