# `path` + `build_cmd` and Explicit Credential Errors — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let `binstore.toml` declare the binary to publish (`path`) and how to build it (`build_cmd`), delete the cargo integration entirely, and stop credential loading from reporting real failures as "this tier is absent".

**Architecture:** `publish` stops asking `cargo metadata` anything. An `[[artifact]]` names its own binary and build command, both resolved against the directory holding the manifest. Version comes from the manifest or `--version` or publish refuses. Separately, `endpoint_credentials` returns `Result` so an unreadable or malformed config file is reported instead of silently skipped, and `--dry-run` resolves credentials so it cannot pass where the real publish fails.

**Tech Stack:** Rust (edition 2024), clap, serde/toml, anyhow + thiserror, tokio, axum (test server), tempfile.

Spec: `docs/superpowers/specs/2026-08-11-path-build-cmd-explicit-errors-design.md`

## Global Constraints

- **Edition 2024.** `gen` is a reserved keyword; `src/generate.rs` is named that way for this reason.
- **Errors print with `Display` only.** `main` does `eprintln!("binstore: {e}")` (`src/main.rs:442`) — *not* `{e:#}`. An `anyhow` context chain will NOT be shown. Every operator-facing error must be a complete single-line message built with `anyhow::bail!`, never `.context()`.
- **Local failures exit 50** (`client::exit::LOCAL`). Anything returning `Err` from `run()` lands there automatically.
- **Baseline is 189 passing tests** (122 lib + 10 bin + 33 api + 9 cli + 15 store). Run `cargo test` at the end of every task; it must be green before you commit.
- **Never open SlateDB prefix `localtest` or bind port 8899.** A dev server is running against them, SlateDB is single-writer, and a second opener permanently fences and kills it. Tests use `tempfile` + ephemeral ports and are safe.
- **No credentials in git.** `binstore.toml` and `client.conf` in this checkout are gitignored and hold real secrets. Never `git add -A`; add named paths only.
- Both new manifest fields are **push-side only**. Nothing on the `sync` path may read them.

---

### Task 1: Credential loading reports why it failed

The bug that made a real deployment failure hard to diagnose: `/etc/binstore/config` was mode `0600 root:root`, `publish` ran as an ordinary user, and the error listed that file among the sources it had "tried".

**Files:**
- Modify: `src/main.rs:310-329` (`endpoint_credentials`), `src/main.rs:338-345` (its two call sites)
- Test: `tests/cli_test.rs` (append)

**Interfaces:**
- Produces: `fn endpoint_credentials(path: &Path) -> anyhow::Result<Option<manifest::EndpointCredentials>>` — `Ok(None)` means only "no such file".

- [ ] **Step 1: Write the failing test**

Append to `tests/cli_test.rs`:

```rust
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
    write(&conf, &format!("endpoint='{}'\nread_token='{READ_TOKEN}'\n", s.base));
    std::fs::set_permissions(&conf, std::fs::Permissions::from_mode(0o000)).unwrap();
    // root can read anything, so the premise of this test does not hold there.
    if std::fs::read_to_string(&conf).is_ok() {
        return;
    }

    let out = binstore(
        dir.path(),
        &["--config", &conf.display().to_string(), "publish", "payload"],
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
```

- [ ] **Step 2: Run the test and watch it fail**

```bash
cargo test --test cli_test an_unreadable_config_is_reported_not_treated_as_absent
```

Expected: FAIL. The message will be `no credentials for ...` and the `could not be read` assertion fails.

- [ ] **Step 3: Make `endpoint_credentials` return a Result**

Replace `src/main.rs:310-329` entirely:

```rust
/// Read a `key=value` client config as a credential source bound to the
/// endpoint that file itself declares.
///
/// Only a genuinely absent file is `Ok(None)`: the credential chain is
/// documented to fall through to the next tier, and a machine with no
/// `~/.config/binstore/credentials.toml` is not misconfigured. Every other
/// failure — permission denied, a malformed line — is a real problem, and
/// reporting it as absence sends the operator looking for a missing file that
/// is in fact sitting right there.
fn endpoint_credentials(
    path: &std::path::Path,
) -> anyhow::Result<Option<manifest::EndpointCredentials>> {
    let c = match ClientConfig::load(path) {
        Ok(c) => c,
        Err(binstore::config::ConfigError::Io { source, .. })
            if source.kind() == std::io::ErrorKind::NotFound =>
        {
            return Ok(None);
        }
        Err(binstore::config::ConfigError::Io { path: p, source }) => {
            anyhow::bail!("{} exists but could not be read: {source}", p.display())
        }
        Err(e) => return Err(e.into()),
    };
    Ok(Some(manifest::EndpointCredentials {
        endpoint: c.endpoint.clone(),
        credentials: Credentials {
            read_token: c.read_token,
            admin: match (c.admin_user, c.admin_password) {
                (Some(u), Some(p)) => Some((u, p)),
                _ => None,
            },
            source: path.display().to_string(),
            tls_skip_verify: c.tls_skip_verify,
        },
    }))
}
```

- [ ] **Step 4: Update the two call sites**

In `client_for_manifest`, replace `src/main.rs:339-345`:

```rust
    let explicit = match config.as_deref() {
        Some(p) => endpoint_credentials(p)?,
        None => None,
    };
    // Only when `--config` was not given, or this file would be both the
    // second tier and the fourth.
    let machine = match config {
        Some(_) => None,
        None => endpoint_credentials(std::path::Path::new(MACHINE_CONFIG))?,
    };
```

- [ ] **Step 5: Run the test and the full suite**

```bash
cargo test --test cli_test an_unreadable_config_is_reported_not_treated_as_absent
cargo test
```

Expected: the new test PASSES; all 190 tests pass.

- [ ] **Step 6: Commit**

```bash
git add src/main.rs tests/cli_test.rs
git commit -m "Report an unreadable credential file instead of calling it absent"
```

---

### Task 2: `--dry-run` resolves credentials

**Files:**
- Modify: `src/main.rs` (`Command::Publish` arm, around `src/main.rs:715-725`)
- Modify: `tests/cli_test.rs:196-226` (an existing test changes behaviour — see Step 3)
- Test: `tests/cli_test.rs` (append)

**Interfaces:**
- Consumes: `endpoint_credentials` from Task 1.

- [ ] **Step 1: Write the failing test**

Append to `tests/cli_test.rs`:

```rust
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
```

- [ ] **Step 2: Run it and watch it fail**

```bash
cargo test --test cli_test dry_run_fails_where_the_real_publish_would_fail_on_credentials
```

Expected: FAIL — `assertion `left == right`` with left `0`, right `50`.

- [ ] **Step 3: Fix the existing dry-run test, which relied on the old behaviour**

`tests/cli_test.rs:216` currently runs a dry run with no `--config` and asserts exit 0. That is exactly the behaviour being removed. Give it credentials — the test's subject is coordinate resolution, not the credential chain.

Replace `tests/cli_test.rs:216`:

```rust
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
```

- [ ] **Step 4: Resolve credentials before the dry-run return**

In the `Command::Publish` arm, the client is currently built after the `if dry_run` early return. Move it above. Find:

```rust
            if dry_run {
                return Ok(ExitCode::SUCCESS);
            }
```

and the later `let client = client_for_manifest(&m, &cli.config)?;`. Delete the later line and put it immediately before the `if dry_run` block:

```rust
            // Resolved before the dry-run return, not after: the whole point
            // of a dry run is to fail wherever the real publish would, and
            // credentials are the tier most likely to be wrong on a machine
            // the operator has not published from before.
            let client = client_for_manifest(&m, &cli.config)?;
            if dry_run {
                return Ok(ExitCode::SUCCESS);
            }
```

- [ ] **Step 5: Run the tests**

```bash
cargo test --test cli_test
cargo test
```

Expected: all pass, including the amended `publish_dry_run_resolves_coordinates_and_uploads_nothing`.

- [ ] **Step 6: Commit**

```bash
git add src/main.rs tests/cli_test.rs
git commit -m "Make --dry-run resolve credentials so it cannot pass where publish fails"
```

---

### Task 3: Move `map_arch` out of the cargo module

`map_arch` maps the host architecture to store names. Three of its call sites have nothing to do with building, so it must outlive `src/cargo.rs`.

**Files:**
- Create: `src/arch.rs`
- Modify: `src/lib.rs:8` (module list), `src/cargo.rs:134-143` and `:212-219` (remove function and its test), `src/main.rs:256`, `:686`, `:748`

**Interfaces:**
- Produces: `binstore::arch::map_arch(triple: &str) -> String`

- [ ] **Step 1: Create `src/arch.rs` with the function and its test**

```rust
//! Architecture names, as the store spells them.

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arch_maps_to_the_names_already_in_the_store() {
        assert_eq!(map_arch("x86_64-unknown-linux-gnu"), "amd64");
        assert_eq!(map_arch("aarch64-unknown-linux-gnu"), "arm64");
        assert_eq!(map_arch("x86_64"), "amd64");
        assert_eq!(map_arch("aarch64"), "arm64");
        assert_eq!(map_arch("riscv64gc-unknown-linux-gnu"), "riscv64gc");
    }
}
```

- [ ] **Step 2: Register the module**

In `src/lib.rs`, add `pub mod arch;` immediately above `pub mod auth;` (the list is alphabetical).

- [ ] **Step 3: Remove the original**

Delete `map_arch` from `src/cargo.rs` (lines 134-143, including its doc comment) and delete the `arch_maps_to_the_names_already_in_the_store` test from its `mod tests` (lines 212-219).

- [ ] **Step 4: Rewire the three call sites**

In `src/main.rs`, replace `binstore::cargo::map_arch` with `binstore::arch::map_arch` at lines 256, 686 and 748:

```bash
grep -n "cargo::map_arch" src/main.rs   # expect exactly 3 hits before, 0 after
```

- [ ] **Step 5: Run the suite**

```bash
cargo test
```

Expected: all pass. The moved test now runs in the lib's `arch` module.

- [ ] **Step 6: Commit**

```bash
git add src/arch.rs src/lib.rs src/cargo.rs src/main.rs
git commit -m "Move map_arch out of the cargo module, which is about to go"
```

---

### Task 4: `path` and `build_cmd` on `ArtifactEntry`; `resolve_coords` drops cargo

**Files:**
- Modify: `src/manifest.rs:19-38` (`ArtifactEntry`), `src/manifest.rs:411-428` (`ResolvedCoords`), `src/manifest.rs:430-492` (`resolve_coords`), `src/manifest.rs:953-1027` (tests)
- Modify: `src/main.rs:695-698` (the one non-test caller)

**Interfaces:**
- Produces:
  - `ArtifactEntry.path: Option<PathBuf>`, `ArtifactEntry.build_cmd: Option<String>`
  - `ArtifactEntry::resolved_path(&self, manifest_dir: &Path) -> Option<PathBuf>`
  - `Manifest::dir(&self) -> &Path`
  - `resolve_coords(entry: &ArtifactEntry, flags: &CoordFlags, host_arch: &str) -> Result<ResolvedCoords, ManifestError>` — three parameters now, and `ResolvedCoords` no longer has `note`.

- [ ] **Step 1: Write the failing tests**

Append inside `mod tests` in `src/manifest.rs`:

```rust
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
        assert_eq!(e.path.as_deref(), Some(Path::new("target/release/tlsproxy")));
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
        let err = resolve_coords(&e, &no_flags(), "amd64").unwrap_err().to_string();
        assert!(err.contains("version"), "{err}");
        assert!(err.contains("--version"), "must say how to proceed: {err}");
    }
```

- [ ] **Step 2: Run them and watch them fail**

```bash
cargo test --lib manifest
```

Expected: compile errors — no field `path`, no method `dir`, `resolve_coords` takes 4 arguments.

- [ ] **Step 3: Add the fields and helpers**

In `src/manifest.rs`, add to `ArtifactEntry` (after `suffix`, before the closing brace):

```rust
    /// The binary to upload, relative to the directory holding the manifest.
    /// Push-side only: nothing on the `sync` path reads it.
    #[serde(default)]
    pub path: Option<PathBuf>,
    /// Run through `sh -c` in the manifest directory before uploading.
    /// Push-side only, and deliberately so — see the security note in the spec.
    #[serde(default)]
    pub build_cmd: Option<String>,
```

Add below the `ArtifactEntry` struct:

```rust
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
```

Add below the `Manifest` struct:

```rust
impl Manifest {
    /// The directory holding this manifest: the base for `path` and the
    /// working directory for `build_cmd`.
    pub fn dir(&self) -> &Path {
        self.path.parent().unwrap_or_else(|| Path::new("."))
    }
}
```

- [ ] **Step 4: Drop cargo and `note` from `resolve_coords`**

Replace the signature and the `name`/`version` resolution in `src/manifest.rs:430-492`:

```rust
/// Flag beats manifest beats default.
pub fn resolve_coords(
    entry: &ArtifactEntry,
    flags: &CoordFlags,
    host_arch: &str,
) -> Result<ResolvedCoords, ManifestError> {
    let group = flags.group.clone().unwrap_or_else(|| entry.group.clone());

    let name = flags
        .name
        .clone()
        .or_else(|| entry.name.clone())
        .ok_or(ManifestError::MissingField {
            field: "name",
            hint: "set `name` in the manifest or pass --name",
        })?;

    let arch = flags
        .arch
        .clone()
        .or_else(|| entry.arch.clone())
        .unwrap_or_else(|| host_arch.to_string());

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
        group,
        name,
        arch,
        version,
    })
}
```

Remove the `note` field from `ResolvedCoords` (`src/manifest.rs:411-428`) and its doc comment.

- [ ] **Step 5: Update the existing tests in `src/manifest.rs`**

Delete the `use crate::cargo::CargoPackage;` line and the `pkg()` helper (around `src/manifest.rs:954-963`).

Delete these two tests outright — their subject was cargo, which no longer exists:
- `version_comes_from_cargo_when_the_manifest_omits_it`
- `the_name_defaults_to_the_cargo_package_name`

Rewrite the remaining three:

```rust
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
        let flags = CoordFlags { version: Some("7.0.0".into()), ..no_flags() };
        let r = resolve_coords(&e, &flags, "amd64").unwrap();
        assert_eq!(r.version, "7.0.0");
    }

    #[test]
    fn a_prerelease_version_is_refused_not_stripped() {
        let mut e = entry();
        e.version = Some("1.0.0-rc.1".into());
        let err = resolve_coords(&e, &no_flags(), "amd64").unwrap_err().to_string();
        assert!(err.contains("1.0.0-rc.1"), "{err}");
        assert!(err.contains("--version"), "must say how to proceed: {err}");
        assert!(
            !err.contains("stripped"),
            "publishing an rc as the plain release would let it outrank the real one"
        );
    }
```

- [ ] **Step 6: Update the one non-test caller so the crate compiles**

In `src/main.rs:695-698`, drop the cargo argument and the note print:

```rust
            let r = manifest::resolve_coords(entry, &flags, &host)?;
```

Delete the `if let Some(note) = &r.note { println!("note: {note}"); }` block. `pkg` is now unused in the `Publish` arm but is still computed; Task 5 removes it. If the compiler warns about it, leave the warning — Task 5 clears it.

- [ ] **Step 7: Run the suite**

```bash
cargo test
```

Expected: all pass.

- [ ] **Step 8: Commit**

```bash
git add src/manifest.rs src/main.rs
git commit -m "Add path and build_cmd to the manifest; resolve_coords stops consulting cargo"
```

---

### Task 5: `publish` builds from the manifest

**Files:**
- Modify: `src/main.rs:133-165` (the `Publish` variant), `src/main.rs:658-737` (the `Publish` arm), `src/main.rs:393-414` (`cargo_build` → `run_build_cmd`)
- Test: `tests/cli_test.rs` (append four tests, rewrite one)

**Interfaces:**
- Consumes: `ArtifactEntry::resolved_path`, `Manifest::dir`, three-argument `resolve_coords` (Task 4).
- Produces: `fn run_build_cmd(cmd: &str, dir: &Path) -> anyhow::Result<()>`

- [ ] **Step 1: Write the failing tests**

Append to `tests/cli_test.rs`:

```rust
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
    assert_eq!(std::fs::read_to_string(&installed).unwrap(), "installed bytes");
    assert!(
        !dir.path().join("SENTINEL").exists(),
        "a committed build_cmd must never execute on the pull side"
    );
}
```

- [ ] **Step 2: Delete the two obsolete cargo tests**

From `tests/cli_test.rs`, delete these whole tests — their subject is the cargo integration being removed:
- `publish_needs_no_cargo_when_the_manifest_supplies_everything` (lines 228-281)
- `publish_aborts_before_uploading_when_cargo_build_fails` (lines 328-358; replaced by `publish_aborts_before_uploading_when_build_cmd_fails` above)

Also delete `preserve_toolchain_paths` (lines 115-129) and its call in `binstore_with` (line 146), plus the `.env("CARGO_TARGET_DIR", dir.join("target"))` line (line 150). Its doc comment says "One test here genuinely compiles something" — after this task, none does.

- [ ] **Step 3: Run the tests and watch them fail**

```bash
cargo test --test cli_test
```

Expected: the five new tests FAIL — `publish` still ignores `path`/`build_cmd` and reports "not a Rust project; give the binary as an argument".

- [ ] **Step 4: Replace `cargo_build` with `run_build_cmd`**

Replace `src/main.rs:393-414` entirely:

```rust
/// Run an artifact's `build_cmd` through a shell, in the manifest's directory.
///
/// A shell, because build lines are written with `&&`, pipes and environment
/// prefixes. Stdio is inherited so the build's own diagnostics reach the
/// operator unchanged.
fn run_build_cmd(cmd: &str, dir: &std::path::Path) -> anyhow::Result<()> {
    println!("running: {cmd}   (in {})", dir.display());
    let status = std::process::Command::new("sh")
        .arg("-c")
        .arg(cmd)
        .current_dir(dir)
        .status()?;
    if !status.success() {
        match status.code() {
            Some(c) => anyhow::bail!("build_cmd failed (exit {c}); nothing was published"),
            None => anyhow::bail!("build_cmd was killed by a signal; nothing was published"),
        }
    }
    Ok(())
}
```

- [ ] **Step 5: Trim the `Publish` variant's flags**

In `src/main.rs:133-165`, delete the `target`, `bin`, `profile` and `features` fields. The variant becomes:

```rust
    Publish {
        /// Binary to publish. Given explicitly, no build is run and the
        /// manifest's `path` is ignored.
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
        /// Publish what is already built, without running build_cmd.
        #[arg(long)]
        no_build: bool,
        /// Resolve and print, build nothing, upload nothing.
        #[arg(long)]
        dry_run: bool,
        /// Manifest path; by default binstore.toml is found by walking up.
        #[arg(long)]
        manifest: Option<PathBuf>,
    },
```

- [ ] **Step 6: Rewrite the `Publish` arm**

Replace the whole arm at `src/main.rs:658-737`:

```rust
        Command::Publish {
            file, name, group, version, arch, no_build, dry_run, manifest: manifest_path,
        } => {
            let m = load_manifest(&manifest_path)?;
            let entry: &ArtifactEntry = m.select(name.as_deref())?;

            let host = binstore::arch::map_arch(std::env::consts::ARCH);
            // `--name` selects which [[artifact]] to publish; it is not an
            // override of the artifact's name, so it is not a coordinate flag.
            let flags = CoordFlags {
                group: group.clone(),
                name: None,
                arch: arch.clone(),
                version: version.clone(),
            };
            let r = manifest::resolve_coords(entry, &flags, &host)?;

            // An explicit binary wins and suppresses the build: that is
            // already what the positional argument means.
            let path = match (&file, entry.resolved_path(m.dir())) {
                (Some(f), _) => f.clone(),
                (None, Some(p)) => p,
                (None, None) => anyhow::bail!(
                    "artifact `{}` declares no `path`; add `path = \"...\"` to {} \
                     or give the binary as an argument",
                    r.name,
                    m.path.display()
                ),
            };

            if dry_run {
                if let (None, Some(cmd)) = (&file, &entry.build_cmd) {
                    println!("would run: {cmd}   (in {})", m.dir().display());
                }
                println!(
                    "would publish {}/{} {} {} from {}",
                    r.group, r.name, r.version, r.arch, path.display()
                );
                // Still resolved: a dry run that cannot reach its endpoint is
                // not a successful dry run.
                client_for_manifest(&m, &cli.config)?;
                return Ok(ExitCode::SUCCESS);
            }

            if file.is_none() && !no_build {
                if let Some(cmd) = &entry.build_cmd {
                    run_build_cmd(cmd, m.dir())?;
                }
            }

            // Checked before credentials are touched. Existence, not
            // freshness: a build that finds nothing to do does not rewrite its
            // output, so an mtime comparison would reject legitimate no-op
            // rebuilds.
            //
            // The base-directory hint belongs only to a manifest `path` — a
            // path accidentally written relative to the cwd is the mistake it
            // exists to catch. A positional argument IS cwd-relative, so
            // saying the same thing about it would be false.
            if !path.is_file() {
                match (&file, &entry.path) {
                    (None, Some(declared)) => anyhow::bail!(
                        "{} does not exist (path is relative to {}, where {} lives)",
                        declared.display(),
                        m.dir().display(),
                        manifest::MANIFEST_NAME
                    ),
                    _ => anyhow::bail!("{} does not exist", path.display()),
                }
            }

            println!(
                "publishing {}/{} {} {} from {}",
                r.group, r.name, r.version, r.arch, path.display()
            );

            let c = Coords {
                group: Ident::new(&r.group)?,
                name: Ident::new(&r.name)?,
                arch: Ident::new(&r.arch)?,
            };
            let v: Version = r.version.parse()?;
            let client = client_for_manifest(&m, &cli.config)?;
            let out = match client.push_file(&c, &v, &path).await {
                Ok(o) => o,
                Err(e) => return Ok(report(e)),
            };
            // push_file returns the raw JSON envelope (build/deduped/pruned), the
            // same shape `Push` already prints from; pull the build back out of it
            // to report the four-component id the operator actually wants.
            let build: binstore::model::Build = serde_json::from_value(out["build"].clone())?;
            println!("published {}", build.full_id());
            Ok(ExitCode::SUCCESS)
        }
```

Note this supersedes Task 2's edit to this arm — the dry-run branch now carries the credential resolution itself. The Task 2 test still passes.

- [ ] **Step 7: Delete `cargo_is_needed` and its tests**

Delete `cargo_is_needed` (`src/main.rs:369-378`) and the `cargo_is_needed_*` test(s) in `src/main.rs`'s `mod tests`. Find them with:

```bash
grep -n "cargo_is_needed" src/main.rs
```

Leave `cargo_metadata_says_no_project` alone — `Init` still uses it until Task 6.

- [ ] **Step 8: Run the tests**

```bash
cargo test --test cli_test
cargo test
```

Expected: all pass.

- [ ] **Step 9: Commit**

```bash
git add src/main.rs tests/cli_test.rs
git commit -m "Publish from the manifest's path and build_cmd instead of cargo"
```

---

### Task 6: Delete the cargo module and rework `init`

`init` is the last consumer of `cargo metadata`, so it and the deletion must land together or the crate will not compile.

**Files:**
- Delete: `src/cargo.rs`
- Modify: `src/lib.rs:8` (remove `pub mod cargo;`), `src/main.rs:834-857` (`Command::Init`), `src/main.rs:380-391` (`cargo_metadata_says_no_project` + its three tests), `src/generate.rs:92-104` (`ManifestOpts`), `src/generate.rs:246-275` (`project_manifest`), `src/generate.rs` tests

**Interfaces:**
- Produces: `ManifestOpts` without `cargo_detected`; `project_manifest` emits commented `version`, `path` and `build_cmd` placeholders.

- [ ] **Step 1: Write the failing test**

In `src/generate.rs`'s `mod tests`, replace `project_manifest_comment_reflects_whether_cargo_was_actually_detected` (around `src/generate.rs:779-800`) with:

```rust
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
```

- [ ] **Step 2: Run it and watch it fail**

```bash
cargo test --lib generate
```

Expected: compile error — `ManifestOpts` still has a `cargo_detected` field.

- [ ] **Step 3: Rework `ManifestOpts` and `project_manifest`**

In `src/generate.rs`, delete the `cargo_detected` field and its doc comment from `ManifestOpts` (lines 98-103). Replace the body of `project_manifest` after the `group` line (lines 258-274):

```rust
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
```

Fix the other `ManifestOpts` literal in the tests (`project_manifest_round_trips_a_tricky_name_through_the_real_toml_loader`, around `src/generate.rs:527-539`) by deleting its `cargo_detected: false,` line.

- [ ] **Step 4: Rework `Command::Init`**

Replace `src/main.rs:834-857`:

```rust
        Command::Init { out, endpoint, group, name, install, pin } => {
            let cwd = std::env::current_dir()?;
            // The directory name is the best guess available now that nothing
            // reads Cargo.toml. It is only a prefill: --name overrides it, and
            // the emitted template shows every field publish needs.
            let name = name.or_else(|| {
                cwd.file_name()
                    .map(|n| n.to_string_lossy().into_owned())
            });
            let install = install.or_else(|| {
                name.as_ref().map(|n| format!("/usr/local/bin/{n}"))
            });
            let o = binstore::generate::ManifestOpts {
                endpoint, group, name, install, pin,
            };
            // Not a secret: this file is meant to be committed.
            emit(&out, &binstore::generate::project_manifest(&o)?, false)
        }
```

- [ ] **Step 5: Delete the cargo module**

```bash
git rm src/cargo.rs
```

Remove `pub mod cargo;` from `src/lib.rs`. Delete `cargo_metadata_says_no_project` (`src/main.rs:380-391`) and its three tests in `src/main.rs`'s `mod tests`:
- `cargo_metadata_says_no_project_matches_cargos_own_missing_manifest_wording`
- `cargo_metadata_says_no_project_rejects_other_cargo_failures`
- `cargo_metadata_says_no_project_rejects_non_failed_variants`

- [ ] **Step 6: Confirm nothing references cargo any more**

```bash
grep -rn "cargo::" src/ tests/    # expect no hits
cargo build 2>&1 | tail -20
```

- [ ] **Step 7: Run the suite**

```bash
cargo test
```

Expected: all pass.

- [ ] **Step 8: Commit**

```bash
git add -u src/ tests/
git add src/lib.rs src/main.rs src/generate.rs
git commit -m "Delete the cargo module; init prefills from the directory name"
```

---

### Task 7: Documentation and a clean-tree verification

**Files:**
- Modify: `README.md` (the publish and manifest sections)

- [ ] **Step 1: Document the two fields**

In `README.md`, find the `binstore.toml` section and add `path` and `build_cmd` to the documented fields, with this example:

```toml
[[artifact]]
group     = "tools"
name      = "tlsproxy"
version   = "5.0.1"                    # or pass --version
path      = "target/release/tlsproxy"  # the binary to upload
build_cmd = "cargo build --release"    # run before uploading

install = "/usr/local/bin/tlsproxy"    # pull side
pin     = "5.x"
```

State plainly, in prose:

- `path` is relative to the directory holding `binstore.toml`; `build_cmd` runs there via `sh -c`.
- **`publish` executes `build_cmd`, and `sync` never does.** `build_cmd` is arbitrary code in a committed file; running it on `publish` is the same bargain `cargo build` makes with `build.rs`, and the pull side — the one that runs on servers — never touches it.
- Version comes from `version` or `--version`. Nothing reads `Cargo.toml`.

- [ ] **Step 2: Remove the stale cargo documentation**

```bash
grep -n -i "cargo" README.md
```

Delete or rewrite every claim that `publish` reads `Cargo.toml` or accepts `--bin`/`--profile`/`--target`/`--features`. A Rust project is now just a project whose `build_cmd` happens to be `cargo build --release`.

- [ ] **Step 3: Full verification on a clean tree**

```bash
cargo test 2>&1 | tail -20
cargo build --release 2>&1 | tail -5
git status --short          # expect only README.md
```

Expected: every suite passes. Record the final counts.

- [ ] **Step 4: Confirm the new `publish` works end to end by hand**

```bash
cd /tmp/claude-1001/-home-code-workspace-binary-store/*/scratchpad
rm -rf pubcheck && mkdir pubcheck && cd pubcheck
cat > binstore.toml <<'EOF'
endpoint = "https://binstore.wushilin.net"

[[artifact]]
group = "tools"
name = "hello"
version = "1.0.0"
path = "build/hello"
build_cmd = "mkdir -p build && printf 'hello bytes' > build/hello"
EOF
/home/code/workspace/binary_store/target/release/binstore publish --dry-run
```

Expected: prints `would run: ...` then `would publish tools/hello 1.0.0 <arch> from .../build/hello`, then fails on credentials with exit 50 (there are none for that endpoint here) — and `build/hello` must NOT exist, because `--dry-run` does not build.

- [ ] **Step 5: Commit**

```bash
git add README.md
git commit -m "Document path, build_cmd, and which command runs a build"
```

---

## Self-Review

**Spec coverage:**

| Spec section | Task |
|---|---|
| §1 schema, §1.1 base directory | 4 |
| §2 version | 4 |
| §3.1 which binary | 5 |
| §3.2 running the build | 5 |
| §3.3 binary must exist | 5 |
| §3.4 `--dry-run` | 2 (credentials), 5 (no build) |
| §4 removing cargo | 3 (`map_arch`), 5 (flags), 6 (module, `init`) |
| §5 explicit errors | 1 |
| §6 security (`sync` never builds) | 5 (`sync_never_runs_build_cmd`) |
| §7 testing | every task |
| §8 order of work | task order, with errors moved first as §8 notes |
| §9 migration | 7 (README) |

**Placeholder scan:** none — every step carries the actual code or the exact command.

**Type consistency:** `resolve_coords` is three-argument from Task 4 onward and every later call site matches. `ResolvedCoords` has no `note` after Task 4, and Task 5's rewritten arm does not reference one. `binstore::arch::map_arch` is used in Task 5's arm and introduced in Task 3. `ManifestOpts` loses `cargo_detected` in Task 6, and both of its literals (the `Init` arm and the two tests) are fixed there.

**Known overlap:** Task 5 rewrites the `Publish` arm that Task 2 edits. This is deliberate — Task 2 ships the credential fix independently, which the spec asks for — and Task 5's replacement preserves the behaviour Task 2's test asserts. Both tests remain green.
