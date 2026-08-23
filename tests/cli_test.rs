//! End-to-end tests for the two commands nothing else reaches: `publish` and
//! `sync`.
//!
//! They run the real binary (`CARGO_BIN_EXE_binstore`) against a real server,
//! because both commands are mostly wiring — manifest discovery, credential
//! resolution, cargo, exit codes — and wiring is exactly what a unit test of
//! the pieces cannot check. The server is the same in-process axum stack
//! `api_test` uses, on an ephemeral port over a temp-dir object store: no
//! shared prefix, no shared port, nothing to clean up outside the temp dir.
//!
//! Every test here runs on a multi-thread runtime: the CLI is driven with a
//! blocking `Command::output()`, which would otherwise never yield to the
//! current-thread runtime and the spawned server would never answer.

use binstore::api::{self, AppState};
use binstore::auth::AuthContext;
use binstore::config::{AuthConfig, RetentionConfig, Sidecar};
use binstore::store::Store;
use object_store::ObjectStore;
use object_store::local::LocalFileSystem;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::Arc;

const ADMIN_PASS: &str = "admin-test-pw";
const READ_TOKEN: &str = "read-token-xyz";

struct Server {
    base: String,
    http: reqwest::Client,
    _dir: tempfile::TempDir,
}

async fn server() -> Server {
    let dir = tempfile::tempdir().unwrap();
    let os: Arc<dyn ObjectStore> = Arc::new(LocalFileSystem::new_with_prefix(dir.path()).unwrap());
    let store = Store::open(os, "clitest", RetentionConfig::default())
        .await
        .unwrap();
    let auth = AuthConfig {
        read_token: READ_TOKEN.into(),
        admin_user: "admin".into(),
        admin_password_hash: binstore::auth::hash_password(ADMIN_PASS).unwrap(),
        cookie_secure: false,
    };
    let state = AppState {
        store: Arc::new(store),
        auth: Arc::new(AuthContext::new(auth)),
        default_public_download: true,
    };
    let app = api::router(state.clone()).merge(binstore::ui::router(state));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    Server {
        base: format!("http://{addr}"),
        http: reqwest::Client::new(),
        _dir: dir,
    }
}

impl Server {
    async fn push(&self, version: &str, body: &'static str) {
        let resp = self
            .http
            .post(format!(
                "{}/api/v1/artifacts/tools/tlsproxy/amd64/{version}",
                self.base
            ))
            .basic_auth("admin", Some(ADMIN_PASS))
            .body(body)
            .send()
            .await
            .unwrap();
        assert!(
            resp.status().is_success(),
            "push failed: {:?}",
            resp.status()
        );
    }

    async fn yank(&self, version: &str, seq: u64) {
        let resp = self
            .http
            .post(format!(
                "{}/api/v1/artifacts/tools/tlsproxy/amd64/{version}/{seq}/yank",
                self.base
            ))
            .basic_auth("admin", Some(ADMIN_PASS))
            .json(&serde_json::json!({"value": true}))
            .send()
            .await
            .unwrap();
        assert!(
            resp.status().is_success(),
            "yank failed: {:?}",
            resp.status()
        );
    }

    /// Every build the store holds for tools/tlsproxy/amd64, newest first.
    async fn builds(&self) -> Vec<serde_json::Value> {
        let resp = self
            .http
            .get(format!(
                "{}/api/v1/artifacts/tools/tlsproxy/amd64/builds",
                self.base
            ))
            .bearer_auth(READ_TOKEN)
            .send()
            .await
            .unwrap();
        if resp.status() == 404 {
            return Vec::new();
        }
        assert!(
            resp.status().is_success(),
            "list failed: {:?}",
            resp.status()
        );
        resp.json().await.unwrap()
    }
}

/// Run the real CLI in `dir` with a hermetic environment.
///
/// `HOME` points at a scratch directory and every `BINSTORE_*` variable is
/// cleared, so a developer's own `~/.config/binstore/credentials.toml` or a
/// stray `BINSTORE_READ_TOKEN` cannot decide the result of a credential test.
fn binstore(dir: &Path, args: &[&str]) -> Output {
    binstore_with(dir, args, &[])
}

/// `binstore`, plus environment overrides applied last — for the tests whose
/// subject *is* the environment.
fn binstore_with(dir: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
    let home = dir.join(".home");
    std::fs::create_dir_all(&home).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_binstore"));
    cmd.current_dir(dir)
        .args(args)
        .env("HOME", &home)
        .env_remove("BINSTORE_ENDPOINT")
        .env_remove("BINSTORE_READ_TOKEN")
        .env_remove("BINSTORE_ADMIN_USER")
        .env_remove("BINSTORE_ADMIN_PASSWORD")
        .env_remove("BINSTORE_TLS_SKIP_VERIFY")
        .env_remove("BINSTORE_CONFIG");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().expect("the binstore binary must be built")
}

fn code(out: &Output) -> i32 {
    out.status.code().expect("the process must exit normally")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn write(path: &Path, body: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, body).unwrap();
}

/// A client config for one endpoint, in the `key=value` format the machine
/// tier uses. Carries admin credentials because `publish` uploads.
fn client_config(dir: &Path, endpoint: &str) -> String {
    let p = dir.join("client.conf");
    write(
        &p,
        &format!(
            "endpoint='{endpoint}'\nread_token='{READ_TOKEN}'\n\
             admin_user='admin'\nadmin_password='{ADMIN_PASS}'\n"
        ),
    );
    p.display().to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn default_remote_and_meta_configs_publish_then_pull_end_to_end() {
    let s = server().await;
    let dir = tempfile::tempdir().unwrap();
    let remote = dir.path().join("remote.toml");
    let meta = dir.path().join("meta.toml");
    let payload = dir.path().join("payload");
    let installed = dir.path().join("installed/tlsproxy");
    std::fs::create_dir_all(installed.parent().unwrap()).unwrap();

    write(
        &remote,
        &format!(
            "endpoint='{endpoint}'\nread_token='{READ_TOKEN}'\n\
             admin_user='admin'\nadmin_password='{ADMIN_PASS}'\n",
            endpoint = s.base
        ),
    );
    write(&payload, "nested client bytes");
    write(
        &meta,
        &format!(
            r#"
endpoint = "{}"

[[artifact]]
group = "tools"
name = "tlsproxy"
arch = "amd64"
version = "5.0.1"
path = "payload"
install = "{}"
"#,
            s.base,
            installed.display()
        ),
    );

    let publish = binstore(dir.path(), &["client", "publish", "--no-build"]);
    assert_eq!(code(&publish), 0, "{}", stderr(&publish));
    assert!(
        stdout(&publish).contains("published 5.0.1.1"),
        "{}",
        stdout(&publish)
    );

    let pull = binstore(dir.path(), &["client", "pull"]);
    assert_eq!(code(&pull), 10, "{}", stderr(&pull));
    assert_eq!(
        std::fs::read_to_string(&installed).unwrap(),
        "nested client bytes"
    );
    let sidecar = Sidecar::read(&Sidecar::path_for(&installed)).unwrap();
    assert_eq!(sidecar.source, s.base);
    assert_eq!(sidecar.build, 1);
}

#[test]
fn serve_uses_server_toml_by_default() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("server.toml");
    write(&config, "this is deliberately not TOML\n");

    let out = binstore(dir.path(), &["serve"]);
    assert_eq!(code(&out), 50, "{}", stdout(&out));
    assert!(
        stderr(&out).contains("parsing server.toml"),
        "the parse error must identify the default server.toml: {}",
        stderr(&out)
    );
}

#[test]
fn help_displays_local_config_defaults_and_overrides() {
    let dir = tempfile::tempdir().unwrap();
    let client = stdout(&binstore(dir.path(), &["client", "--help"]));
    for expected in [
        "-r, --remote <REMOTE>",
        "[default: remote.toml]",
        "-m, --meta <META>",
        "[default: meta.toml]",
    ] {
        assert!(client.contains(expected), "missing {expected:?}: {client}");
    }
    assert!(
        !client.contains("--config"),
        "stale global config option: {client}"
    );

    let publish = stdout(&binstore(dir.path(), &["client", "publish", "--help"]));
    assert!(
        !publish.contains("--manifest"),
        "nested publish must use client --meta: {publish}"
    );

    let serve = stdout(&binstore(dir.path(), &["serve", "--help"]));
    for expected in [
        "-s, --server-config <SERVER_CONFIG>",
        "[default: server.toml]",
    ] {
        assert!(serve.contains(expected), "missing {expected:?}: {serve}");
    }
    assert!(
        !serve.contains("--config"),
        "client config leaked into serve help: {serve}"
    );

    for (command, default) in [
        ("gen-server-config", "[default: server.toml]"),
        ("gen-client-config", "[default: remote.toml]"),
        ("init", "[default: meta.toml]"),
    ] {
        let help = stdout(&binstore(dir.path(), &[command, "--help"]));
        assert!(help.contains(default), "missing {default:?}: {help}");
    }
    let gen_client = stdout(&binstore(dir.path(), &["gen-client-config", "--help"]));
    assert!(gen_client.contains("[default: meta.toml]"), "{gen_client}");
}

#[test]
fn gen_client_config_writes_matching_remote_and_meta_files_atomically() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let out = binstore(
        dir.path(),
        &[
            "gen-client-config",
            "--endpoint",
            "https://binstore.example",
            "--group",
            "tools",
            "--name",
            "tlsproxy",
            "--read-token",
            "reader",
            "--admin-user",
            "admin",
            "--admin-password",
            "secret",
            "--install",
            "/usr/local/bin/tlsproxy",
            "--pin",
            "5",
        ],
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let remote = dir.path().join("remote.toml");
    let meta = dir.path().join("meta.toml");
    let parsed_remote = binstore::config::ClientConfig::load(&remote).unwrap();
    let parsed_meta = binstore::manifest::load(&meta).unwrap();
    assert_eq!(parsed_remote.endpoint, parsed_meta.endpoint);
    let artifact = &parsed_meta.artifacts[0];
    assert_eq!(artifact.group, "tools");
    assert_eq!(artifact.name.as_deref(), Some("tlsproxy"));
    assert_eq!(artifact.pin.as_deref(), Some("5"));
    assert_eq!(
        std::fs::metadata(&remote).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::metadata(&meta).unwrap().permissions().mode() & 0o777,
        0o644
    );

    std::fs::remove_file(&remote).unwrap();
    let refused = binstore(
        dir.path(),
        &[
            "gen-client-config",
            "--endpoint",
            "https://binstore.example",
            "--group",
            "tools",
            "--read-token",
            "reader",
        ],
    );
    assert_eq!(code(&refused), 50);
    assert!(
        !remote.exists(),
        "remote.toml must not be left behind when meta.toml exists"
    );
}

#[test]
fn gen_server_config_writes_parseable_owner_only_server_toml() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let out = binstore(
        dir.path(),
        &[
            "gen-server-config",
            "--endpoint",
            "https://s3.example",
            "--bucket",
            "binaries",
            "--prefix",
            "prod",
            "--access-key",
            "access",
            "--secret-key",
            "secret",
            "--admin-password",
            "admin-secret",
        ],
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let path = dir.path().join("server.toml");
    let parsed = binstore::config::ServerConfig::load(&path).unwrap();
    assert_eq!(parsed.store.bucket, "binaries");
    assert_eq!(parsed.store.prefix, "prod");
    assert!(!parsed.auth.read_token.is_empty());
    assert_eq!(
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn publish_dry_run_resolves_coordinates_and_uploads_nothing() {
    let s = server().await;
    let dir = tempfile::tempdir().unwrap();
    write(
        &dir.path().join("binstore.toml"),
        &format!(
            r#"
endpoint = "{}"

[[artifact]]
group = "tools"
name = "tlsproxy"
version = "5.0.1"
"#,
            s.base
        ),
    );
    write(&dir.path().join("payload"), "some bytes");

    let out = binstore(
        dir.path(),
        &[
            "--config",
            &client_config(dir.path(), &s.base),
            "publish",
            "--dry-run",
            "payload",
        ],
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let said = stdout(&out);
    for part in ["tools/tlsproxy", "5.0.1", "amd64", "payload"] {
        assert!(
            said.contains(part),
            "resolved coordinates must be printed: {said}"
        );
    }
    assert!(
        s.builds().await.is_empty(),
        "--dry-run must upload nothing at all"
    );
}

/// The environment tier is bound to `BINSTORE_ENDPOINT` like every other tier
/// is bound to its own endpoint. A CI runner that exports only a token must not
/// hand it to whatever host the committed manifest names.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn env_credentials_need_binstore_endpoint_to_be_used() {
    let s = server().await;
    let dir = tempfile::tempdir().unwrap();
    write(
        &dir.path().join("binstore.toml"),
        &format!(
            "endpoint = \"{}\"\n\n[[artifact]]\ngroup = \"tools\"\nname = \"tlsproxy\"\nversion = \"5.0.1\"\n",
            s.base
        ),
    );
    write(&dir.path().join("payload"), "ci bytes");

    let unbound = binstore_with(
        dir.path(),
        &["publish", "payload"],
        &[
            ("BINSTORE_ADMIN_USER", "admin"),
            ("BINSTORE_ADMIN_PASSWORD", ADMIN_PASS),
        ],
    );
    assert_eq!(code(&unbound), 50, "{}", stdout(&unbound));
    assert!(
        stderr(&unbound).contains("BINSTORE_ENDPOINT"),
        "the error must say what binds the environment: {}",
        stderr(&unbound)
    );
    assert!(
        s.builds().await.is_empty(),
        "unbound environment credentials must reach no endpoint at all"
    );

    let bound = binstore_with(
        dir.path(),
        &["publish", "payload"],
        &[
            ("BINSTORE_ENDPOINT", &s.base),
            ("BINSTORE_ADMIN_USER", "admin"),
            ("BINSTORE_ADMIN_PASSWORD", ADMIN_PASS),
        ],
    );
    assert_eq!(code(&bound), 0, "{}", stderr(&bound));
    assert_eq!(
        s.builds().await.len(),
        1,
        "naming the endpoint makes CI work"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn publish_uploads_and_names_the_build_it_created() {
    let s = server().await;
    let dir = tempfile::tempdir().unwrap();
    write(
        &dir.path().join("binstore.toml"),
        &format!(
            "endpoint = \"{}\"\n\n[[artifact]]\ngroup = \"tools\"\nname = \"tlsproxy\"\nversion = \"5.0.1\"\n",
            s.base
        ),
    );
    write(&dir.path().join("payload"), "real bytes");

    let out = binstore(
        dir.path(),
        &[
            "--config",
            &client_config(dir.path(), &s.base),
            "publish",
            "payload",
        ],
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(
        stdout(&out).contains("published 5.0.1.1"),
        "{}",
        stdout(&out)
    );

    let builds = s.builds().await;
    assert_eq!(
        builds.len(),
        1,
        "exactly one build should exist: {builds:?}"
    );
    assert_eq!(builds[0]["version"], "5.0.1");
    assert_eq!(builds[0]["seq"], 1);
    assert_eq!(builds[0]["size"], "real bytes".len());
}

/// The credential rule, end to end: `binstore.toml` is committed, so a manifest
/// naming a different endpoint than the machine's config must not be handed the
/// machine's credentials — it must fail, naming both endpoints.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn publish_refuses_a_manifest_endpoint_the_config_was_not_issued_for() {
    let s = server().await;
    let dir = tempfile::tempdir().unwrap();
    write(
        &dir.path().join("binstore.toml"),
        &format!(
            "endpoint = \"{}\"\n\n[[artifact]]\ngroup = \"tools\"\nname = \"tlsproxy\"\nversion = \"5.0.1\"\n",
            s.base
        ),
    );
    write(&dir.path().join("payload"), "real bytes");
    // A config issued for somewhere else entirely.
    let config = client_config(dir.path(), "https://elsewhere.internal:8080");

    let out = binstore(dir.path(), &["--config", &config, "publish", "payload"]);
    assert_eq!(code(&out), 50, "{}", stdout(&out));
    let err = stderr(&out);
    assert!(err.contains("no credentials for"), "{err}");
    assert!(
        err.contains("https://elsewhere.internal:8080"),
        "the error must name the endpoint the config is actually for: {err}"
    );
    assert!(
        !err.contains(READ_TOKEN),
        "and must not print the token itself: {err}"
    );
    assert!(
        s.builds().await.is_empty(),
        "nothing may be uploaded to an endpoint we hold no credentials for"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sync_installs_the_good_entry_and_still_reports_the_bad_one() {
    let s = server().await;
    s.push("5.0.1", "installed bytes").await;

    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("bin")).unwrap();
    let good = dir.path().join("bin/tlsproxy");
    let bad = dir.path().join("bin/broken");
    write(
        &dir.path().join("binstore.toml"),
        &format!(
            r#"
endpoint = "{base}"

# Sorted first on purpose: a per-entry failure must not stop what follows.
[[artifact]]
group = "tools"
name = "broken"
arch = "not/an/arch"
install = "{bad}"

[[artifact]]
group = "tools"
name = "tlsproxy"
arch = "amd64"
install = "{good}"
"#,
            base = s.base,
            bad = bad.display(),
            good = good.display(),
        ),
    );

    let out = binstore(
        dir.path(),
        &["--config", &client_config(dir.path(), &s.base), "sync"],
    );
    assert_eq!(
        code(&out),
        50,
        "the aggregate code must report the worst failure: {}",
        stderr(&out)
    );
    assert!(
        stderr(&out).contains("broken"),
        "the failing entry must be named: {}",
        stderr(&out)
    );
    assert_eq!(
        std::fs::read_to_string(&good).unwrap(),
        "installed bytes",
        "a partly updated machine beats one that stopped at the first artifact"
    );
    assert!(!bad.exists(), "the malformed entry installed nothing");
}

/// `update` replaces the binary and then writes the sidecar, so it needs the
/// same pre-flight `get` and `sync` have: a `source` the sidecar writer will
/// refuse must fail before anything is installed, and say why. Without the
/// check the run gets as far as the network and reports whatever the mangled
/// URL happened to produce.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn update_validates_the_sidecar_source_before_touching_the_binary() {
    let s = server().await;
    s.push("5.0.1", "installed bytes").await;

    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("bin")).unwrap();
    let installed = dir.path().join("bin/tlsproxy");
    write(
        &dir.path().join("binstore.toml"),
        &format!(
            "endpoint = \"{base}\"\n\n[[artifact]]\ngroup = \"tools\"\nname = \"tlsproxy\"\narch = \"amd64\"\ninstall = \"{p}\"\n",
            base = s.base,
            p = installed.display(),
        ),
    );
    let good = binstore(
        dir.path(),
        &["--config", &client_config(dir.path(), &s.base), "sync"],
    );
    assert_eq!(code(&good), 10, "{}", stderr(&good));

    // A hand-written config — `gen-client-config` refuses this endpoint, but
    // nothing stops an operator writing the file themselves.
    let hostile = dir.path().join("hostile.conf");
    write(
        &hostile,
        &format!(
            "endpoint='{}/$(touch PWNED)'\nread_token='{READ_TOKEN}'\n",
            s.base
        ),
    );

    let out = binstore(
        dir.path(),
        &[
            "--config",
            &hostile.display().to_string(),
            "update",
            &installed.display().to_string(),
        ],
    );
    assert_eq!(
        code(&out),
        50,
        "a local refusal, not a network round trip: {}",
        stdout(&out)
    );
    assert!(
        stderr(&out).contains("source"),
        "the error must name the field it refused: {}",
        stderr(&out)
    );
    assert_eq!(
        std::fs::read_to_string(&installed).unwrap(),
        "installed bytes",
        "nothing may be installed when the sidecar could not be written"
    );
    assert!(!dir.path().join("PWNED").exists());
}

/// Regression for the sidecar handling fixed in 28dc878: only a genuinely
/// *absent* sidecar is a first install. A present-but-malformed one used to
/// fall into the same branch, so `decide` never ran — and with the pin's
/// target now older than what is installed, that is a silent downgrade
/// reported as an ordinary update.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sync_refuses_a_corrupt_sidecar_instead_of_treating_it_as_a_first_install() {
    let s = server().await;
    s.push("5.0.0", "old bytes").await;
    s.push("5.0.1", "new bytes").await;

    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("bin")).unwrap();
    let installed = dir.path().join("bin/tlsproxy");
    write(
        &dir.path().join("binstore.toml"),
        &format!(
            "endpoint = \"{base}\"\n\n[[artifact]]\ngroup = \"tools\"\nname = \"tlsproxy\"\narch = \"amd64\"\ninstall = \"{p}\"\n",
            base = s.base,
            p = installed.display(),
        ),
    );
    let config = client_config(dir.path(), &s.base);

    let first = binstore(dir.path(), &["--config", &config, "sync"]);
    assert_eq!(code(&first), 10, "{}", stderr(&first));
    assert_eq!(std::fs::read_to_string(&installed).unwrap(), "new bytes");

    // Now the two conditions that used to combine into a downgrade: the
    // sidecar is unreadable, and the pin's newest build is older than what is
    // on disk.
    write(
        &binstore::client::sidecar_path(&installed),
        "this file was truncated by a full disk\n",
    );
    s.yank("5.0.1", 1).await;

    let out = binstore(dir.path(), &["--config", &config, "sync"]);
    assert_eq!(
        code(&out),
        50,
        "a corrupt sidecar is a local error, not a first install: {}",
        stdout(&out)
    );
    assert!(
        stderr(&out).contains("sidecar"),
        "the error must point at the sidecar: {}",
        stderr(&out)
    );
    assert_eq!(
        std::fs::read_to_string(&installed).unwrap(),
        "new bytes",
        "the installed binary must not be silently replaced with an older build"
    );
}

/// A credential file that exists but cannot be read must say so. Folding every
/// failure into `None` reported an unreadable `/etc/binstore/config` as merely
/// "tried", when what actually happened was that the process was blocked
/// reading the very file holding the credentials it wanted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreadable_config_is_reported_not_treated_as_absent() {
    use std::os::unix::fs::PermissionsExt;

    let s = server().await;
    let dir = tempfile::tempdir().unwrap();
    write(
        &dir.path().join("binstore.toml"),
        &format!(
            "endpoint = \"{}\"\n\n[[artifact]]\ngroup = \"tools\"\nname = \"tlsproxy\"\nversion = \"5.0.1\"\n",
            s.base
        ),
    );
    write(&dir.path().join("payload"), "some bytes");

    let conf = dir.path().join("unreadable.conf");
    write(
        &conf,
        &format!("endpoint='{}'\nread_token='{READ_TOKEN}'\n", s.base),
    );
    std::fs::set_permissions(&conf, std::fs::Permissions::from_mode(0o000)).unwrap();
    // root can read anything, so the premise of this test does not hold there.
    if std::fs::read_to_string(&conf).is_ok() {
        return;
    }

    let out = binstore(
        dir.path(),
        &[
            "--config",
            &conf.display().to_string(),
            "publish",
            "payload",
        ],
    );
    assert_eq!(code(&out), 50, "{}", stdout(&out));
    let err = stderr(&out);
    assert!(
        err.contains("could not be read"),
        "the operator must be told the file was unreadable: {err}"
    );
    assert!(
        err.contains(&conf.display().to_string()),
        "and which file it was: {err}"
    );
    assert!(
        !err.contains("no credentials for"),
        "a file that exists but cannot be read is not an absent one: {err}"
    );
    assert!(s.builds().await.is_empty());
}

/// `--dry-run` exists to tell you whether the real thing would work. Returning
/// before credentials are resolved made it exit 0 on a machine where `publish`
/// then failed at 50 — the check that mattered was the one it skipped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dry_run_fails_where_the_real_publish_would_fail_on_credentials() {
    let s = server().await;
    let dir = tempfile::tempdir().unwrap();
    write(
        &dir.path().join("binstore.toml"),
        &format!(
            "endpoint = \"{}\"\n\n[[artifact]]\ngroup = \"tools\"\nname = \"tlsproxy\"\nversion = \"5.0.1\"\n",
            s.base
        ),
    );
    write(&dir.path().join("payload"), "some bytes");

    // No --config, no BINSTORE_* env: nothing can supply credentials.
    let out = binstore(dir.path(), &["publish", "--dry-run", "payload"]);
    assert_eq!(code(&out), 50, "{}", stdout(&out));
    assert!(
        stderr(&out).contains("no credentials for"),
        "a dry run that cannot reach its endpoint is not a successful dry run: {}",
        stderr(&out)
    );
}

/// The manifest is found by walking up, so `build_cmd` must run where the
/// manifest lives — otherwise `publish` from a subdirectory either fails or,
/// worse, uploads a stale binary from an unexpected tree.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn build_cmd_runs_in_the_manifest_directory_and_its_output_is_published() {
    let s = server().await;
    let dir = tempfile::tempdir().unwrap();
    write(
        &dir.path().join("binstore.toml"),
        &format!(
            r#"
endpoint = "{}"

[[artifact]]
group = "tools"
name = "tlsproxy"
version = "5.0.1"
path = "build/tlsproxy"
build_cmd = "mkdir -p build && printf 'built bytes' > build/tlsproxy"
"#,
            s.base
        ),
    );
    let deep = dir.path().join("src/deep");
    std::fs::create_dir_all(&deep).unwrap();

    // Run from a subdirectory: the manifest is discovered by walking up.
    let out = binstore(
        &deep,
        &["--config", &client_config(dir.path(), &s.base), "publish"],
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(
        dir.path().join("build/tlsproxy").exists(),
        "build_cmd must run in the manifest directory, not the cwd"
    );
    assert!(!deep.join("build").exists(), "and not in the cwd");

    let builds = s.builds().await;
    assert_eq!(builds.len(), 1, "{builds:?}");
    assert_eq!(builds[0]["size"], "built bytes".len());
}

/// A failed build must stop the publish, not upload whatever binary happens to
/// be lying around from the last successful one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn publish_aborts_before_uploading_when_build_cmd_fails() {
    let s = server().await;
    let dir = tempfile::tempdir().unwrap();
    write(
        &dir.path().join("binstore.toml"),
        &format!(
            "endpoint = \"{}\"\n\n[[artifact]]\ngroup = \"tools\"\nname = \"tlsproxy\"\nversion = \"5.0.1\"\npath = \"stale\"\nbuild_cmd = \"exit 3\"\n",
            s.base
        ),
    );
    write(&dir.path().join("stale"), "stale bytes from an older build");

    let out = binstore(
        dir.path(),
        &["--config", &client_config(dir.path(), &s.base), "publish"],
    );
    assert_eq!(code(&out), 50, "a local failure exits 50: {}", stderr(&out));
    assert!(
        stderr(&out).contains("build_cmd failed"),
        "the operator must be told the build is why: {}",
        stderr(&out)
    );
    assert!(
        s.builds().await.is_empty(),
        "nothing may reach the store when the build failed"
    );
}

/// A `path` that is accidentally relative to the cwd is the mistake this check
/// exists to catch, so the message has to name the directory it resolved from.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_build_that_produces_nothing_at_path_is_an_error() {
    let s = server().await;
    let dir = tempfile::tempdir().unwrap();
    write(
        &dir.path().join("binstore.toml"),
        &format!(
            "endpoint = \"{}\"\n\n[[artifact]]\ngroup = \"tools\"\nname = \"tlsproxy\"\nversion = \"5.0.1\"\npath = \"build/tlsproxy\"\nbuild_cmd = \"true\"\n",
            s.base
        ),
    );

    let out = binstore(
        dir.path(),
        &["--config", &client_config(dir.path(), &s.base), "publish"],
    );
    assert_eq!(code(&out), 50, "{}", stdout(&out));
    let err = stderr(&out);
    assert!(err.contains("build/tlsproxy"), "must name the path: {err}");
    assert!(
        err.contains(&dir.path().display().to_string()),
        "and the directory it resolved against: {err}"
    );
    assert!(s.builds().await.is_empty());
}

/// `--dry-run` says "upload nothing"; running an arbitrary build command is a
/// side effect that promise does not cover.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dry_run_does_not_run_build_cmd() {
    let s = server().await;
    let dir = tempfile::tempdir().unwrap();
    write(
        &dir.path().join("binstore.toml"),
        &format!(
            "endpoint = \"{}\"\n\n[[artifact]]\ngroup = \"tools\"\nname = \"tlsproxy\"\nversion = \"5.0.1\"\npath = \"out\"\nbuild_cmd = \"touch SENTINEL\"\n",
            s.base
        ),
    );

    let out = binstore(
        dir.path(),
        &[
            "--config",
            &client_config(dir.path(), &s.base),
            "publish",
            "--dry-run",
        ],
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(
        !dir.path().join("SENTINEL").exists(),
        "--dry-run must not execute build_cmd"
    );
    assert!(
        !dir.path().join("out").exists(),
        "and must not require the binary to exist either"
    );
    assert!(s.builds().await.is_empty());
}

/// With cargo gone, not executing arbitrary code is `--no-build`'s only
/// remaining job. It must skip `build_cmd` entirely and upload whatever bytes
/// are already sitting at `path`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_build_skips_build_cmd_and_uploads_what_is_already_at_path() {
    let s = server().await;
    let dir = tempfile::tempdir().unwrap();
    write(
        &dir.path().join("binstore.toml"),
        &format!(
            "endpoint = \"{}\"\n\n[[artifact]]\ngroup = \"tools\"\nname = \"tlsproxy\"\nversion = \"5.0.1\"\npath = \"out\"\nbuild_cmd = \"touch SENTINEL\"\n",
            s.base
        ),
    );
    write(&dir.path().join("out"), "already built bytes");

    let out = binstore(
        dir.path(),
        &[
            "--config",
            &client_config(dir.path(), &s.base),
            "publish",
            "--no-build",
        ],
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(
        !dir.path().join("SENTINEL").exists(),
        "--no-build must not execute build_cmd"
    );

    let builds = s.builds().await;
    assert_eq!(builds.len(), 1, "{builds:?}");
    assert_eq!(
        builds[0]["size"],
        "already built bytes".len(),
        "the pre-existing bytes at path must be what gets uploaded"
    );
}

/// §3.1: with neither a positional `file` nor a declared `path`, `publish` has
/// nothing to upload and must refuse, naming the artifact and how to fix it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_entry_with_neither_file_nor_path_refuses() {
    let s = server().await;
    let dir = tempfile::tempdir().unwrap();
    write(
        &dir.path().join("binstore.toml"),
        &format!(
            "endpoint = \"{}\"\n\n[[artifact]]\ngroup = \"tools\"\nname = \"tlsproxy\"\nversion = \"5.0.1\"\n",
            s.base
        ),
    );

    let out = binstore(
        dir.path(),
        &["--config", &client_config(dir.path(), &s.base), "publish"],
    );
    assert_eq!(code(&out), 50, "{}", stdout(&out));
    let err = stderr(&out);
    assert!(err.contains("tlsproxy"), "must name the artifact: {err}");
    assert!(err.contains("path"), "must say to add `path`: {err}");
    assert!(
        err.contains("argument"),
        "must say a positional binary is the other option: {err}"
    );
    assert!(s.builds().await.is_empty());
}

/// A positional `file` argument wins over `path` and, being an explicit
/// binary, must suppress `build_cmd` too — "an explicit binary means don't run
/// arbitrary code".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_positional_file_suppresses_build_cmd_and_wins_over_path() {
    let s = server().await;
    let dir = tempfile::tempdir().unwrap();
    write(
        &dir.path().join("binstore.toml"),
        &format!(
            "endpoint = \"{}\"\n\n[[artifact]]\ngroup = \"tools\"\nname = \"tlsproxy\"\nversion = \"5.0.1\"\npath = \"out\"\nbuild_cmd = \"touch SENTINEL\"\n",
            s.base
        ),
    );
    write(&dir.path().join("out"), "the manifest's own path, not this");
    write(&dir.path().join("override"), "the explicit binary");

    let out = binstore(
        dir.path(),
        &[
            "--config",
            &client_config(dir.path(), &s.base),
            "publish",
            "override",
        ],
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(
        !dir.path().join("SENTINEL").exists(),
        "an explicit positional binary must not trigger build_cmd"
    );

    let builds = s.builds().await;
    assert_eq!(builds.len(), 1, "{builds:?}");
    assert_eq!(
        builds[0]["size"],
        "the explicit binary".len(),
        "the positional file's bytes must be what gets uploaded, not path's"
    );
}

/// §3.3's existence check runs before credentials are resolved. The sibling
/// `a_build_that_produces_nothing_at_path_is_an_error` supplies working
/// credentials, so it would still pass if the check moved below
/// `client_for_manifest`; this variant supplies none at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_missing_path_check_runs_before_credentials_are_resolved() {
    let s = server().await;
    let dir = tempfile::tempdir().unwrap();
    write(
        &dir.path().join("binstore.toml"),
        &format!(
            "endpoint = \"{}\"\n\n[[artifact]]\ngroup = \"tools\"\nname = \"tlsproxy\"\nversion = \"5.0.1\"\npath = \"build/tlsproxy\"\nbuild_cmd = \"true\"\n",
            s.base
        ),
    );

    // No --config, no BINSTORE_* env: nothing can supply credentials.
    let out = binstore(dir.path(), &["publish"]);
    assert_eq!(code(&out), 50, "{}", stdout(&out));
    let err = stderr(&out);
    assert!(
        err.contains("build/tlsproxy"),
        "must name the missing path: {err}"
    );
    assert!(
        !err.contains("no credentials for"),
        "the existence check must run first, not fall through to credential resolution: {err}"
    );
    assert!(s.builds().await.is_empty());
}

/// `build_cmd` is an arbitrary command in a committed file. `sync` is what runs
/// on servers, pulling binaries, and it must never execute it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sync_never_runs_build_cmd() {
    let s = server().await;
    s.push("5.0.1", "installed bytes").await;

    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("bin")).unwrap();
    let installed = dir.path().join("bin/tlsproxy");
    write(
        &dir.path().join("binstore.toml"),
        &format!(
            "endpoint = \"{base}\"\n\n[[artifact]]\ngroup = \"tools\"\nname = \"tlsproxy\"\narch = \"amd64\"\ninstall = \"{p}\"\npath = \"out\"\nbuild_cmd = \"touch SENTINEL\"\n",
            base = s.base,
            p = installed.display(),
        ),
    );

    let out = binstore(
        dir.path(),
        &["--config", &client_config(dir.path(), &s.base), "sync"],
    );
    assert_eq!(code(&out), 10, "{}", stderr(&out));
    assert_eq!(
        std::fs::read_to_string(&installed).unwrap(),
        "installed bytes"
    );
    assert!(
        !dir.path().join("SENTINEL").exists(),
        "a committed build_cmd must never execute on the pull side"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn publish_probe_accepts_name_and_three_component_version() {
    use std::os::unix::fs::PermissionsExt;
    let s = server().await;
    let dir = tempfile::tempdir().unwrap();
    let probe = dir.path().join("probe-bin");
    write(&probe, "#!/bin/sh\necho 'probe-bin 7.4.2'\n");
    let mut permissions = std::fs::metadata(&probe).unwrap().permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(&probe, permissions).unwrap();
    write(
        &dir.path().join("binstore.toml"),
        &format!(
            "endpoint = \"{}\"\n\n[[artifact]]\ngroup = \"tools\"\nname = \"tlsproxy\"\narch = \"amd64\"\nversion = \"probe\"\npath = \"probe-bin\"\n",
            s.base
        ),
    );
    let out = binstore(
        dir.path(),
        &[
            "--config",
            &client_config(dir.path(), &s.base),
            "publish",
            "--no-build",
        ],
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(
        stdout(&out).contains("published 7.4.2.1"),
        "{}",
        stdout(&out)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn publish_without_version_reuses_remote_latest_semantic_version() {
    let s = server().await;
    s.push("5.4.6", "old").await;
    let dir = tempfile::tempdir().unwrap();
    write(&dir.path().join("payload"), "new");
    write(
        &dir.path().join("binstore.toml"),
        &format!(
            "endpoint = \"{}\"\n\n[[artifact]]\ngroup = \"tools\"\nname = \"tlsproxy\"\narch = \"amd64\"\npath = \"payload\"\n",
            s.base
        ),
    );
    let out = binstore(
        dir.path(),
        &[
            "--config",
            &client_config(dir.path(), &s.base),
            "publish",
            "--no-build",
        ],
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(
        stdout(&out).contains("published 5.4.6.2"),
        "{}",
        stdout(&out)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nested_client_discovers_and_deletes_a_version_series() {
    let s = server().await;
    s.push("5.0.0", "one").await;
    s.push("5.1.0", "two").await;
    s.push("6.0.0", "keep").await;
    let dir = tempfile::tempdir().unwrap();
    write(
        &dir.path().join("remote.toml"),
        &format!(
            "endpoint='{}'\nread_token='{READ_TOKEN}'\nadmin_user='admin'\nadmin_password='{ADMIN_PASS}'\n",
            s.base
        ),
    );

    let listed = binstore(
        dir.path(),
        &[
            "client",
            "list",
            "versions",
            "--group",
            "tools",
            "--artifact",
            "tlsproxy",
            "--arch",
            "amd64",
            "--limit",
            "2",
            "--format",
            "json",
        ],
    );
    assert_eq!(code(&listed), 0, "{}", stderr(&listed));
    assert!(stdout(&listed).contains("6.0.0"));
    assert!(stdout(&listed).contains("5.1.0"));
    assert!(stdout(&listed).contains("next_cursor"));

    let deleted = binstore(
        dir.path(),
        &[
            "client",
            "delete",
            "--group",
            "tools",
            "--artifact",
            "tlsproxy",
            "--arch",
            "amd64",
            "--version",
            "5",
            "--yes",
        ],
    );
    assert_eq!(code(&deleted), 0, "{}", stderr(&deleted));
    assert!(stdout(&deleted).contains("deleted 2 build(s)"));
    let builds = s.builds().await;
    assert_eq!(builds.len(), 1);
    assert_eq!(builds[0]["version"], "6.0.0");
}
