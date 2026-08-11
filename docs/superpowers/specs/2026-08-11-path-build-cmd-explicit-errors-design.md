# binstore: `path` + `build_cmd`, and errors that stop hiding

Date: 2026-08-11
Status: approved

## Problem

Two problems, found together while debugging a failed publish on `mercury`.

**1. Publishing is welded to cargo.** `binstore publish` shells out to `cargo
metadata` to learn the package name, the version, the bin target and the
`target/<profile>/` path. A project that is not a Rust crate — Go, C, a
Makefile, a shell script — can only publish by naming the binary positionally
and building it by hand first. There is no way to say, in the manifest, *this
is the binary and this is how you build it*.

**2. Errors vanish instead of being reported.** `endpoint_credentials`
(`src/main.rs:316`) is `ClientConfig::load(path).ok()?`. Every failure —
permission denied, malformed file, bad UTF-8 — is folded into the same
`None` that means "this tier is absent". On `mercury`, `/etc/binstore/config`
was mode `0600 root:root` and `publish` ran as an ordinary user; the resulting
message listed `/etc/binstore/config` among the sources it had "tried", while
what actually happened was that it was blocked reading the very file holding
the credentials it wanted. Separately, `--dry-run` returns before credentials
are ever resolved, so it exits 0 on a machine where the real publish fails.

## Non-goals

- Building on the pull side. `sync` installs binaries; it never builds one.
- Cross-compilation help. `build_cmd` can do whatever it likes; binstore does
  not model targets any more.
- Dependency-aware or incremental builds. `build_cmd` runs every time unless
  `--no-build` is given.
- A sandbox for `build_cmd`. See Security.

## 1. Manifest schema

Two new optional fields on `[[artifact]]`:

```toml
endpoint = "https://binstore.wushilin.net"

[[artifact]]
group     = "binstore"
name      = "binstore"
version   = "1.0.0"                    # optional; --version wins
arch      = "amd64"                    # optional; defaults to host
path      = "target/release/binstore"  # the binary to upload
build_cmd = "cargo build --release"    # optional; sh -c

install = "/usr/local/bin/binstore"    # pull side, unchanged
pin     = "1.x"
suffix  = ""
```

```rust
pub struct ArtifactEntry {
    // ... existing fields ...
    /// The binary to upload, relative to the manifest directory.
    #[serde(default)]
    pub path: Option<PathBuf>,
    /// Run through `sh -c` in the manifest directory before uploading.
    #[serde(default)]
    pub build_cmd: Option<String>,
}
```

Both are push-side only. `sync` reads neither (§6).

### 1.1 Base directory

`path` resolves against the directory holding `binstore.toml`, and `build_cmd`
runs with that directory as its cwd. An absolute `path` is used unchanged.

The manifest is discovered by walking up from the cwd, so this is what makes
`publish` mean the same thing from anywhere in the tree:

```
/repo/binstore.toml
/repo/target/release/binstore

$ cd /repo/src/deep/dir && binstore publish   # builds in /repo, uploads /repo/target/release/binstore
```

Resolving against the cwd instead would make `publish` from a subdirectory
either fail or, worse, upload a stale binary from an unexpected tree.

An entry that builds elsewhere says so in its command: `build_cmd = "cd
services/api && cargo build --release"`. A per-entry `dir` field was considered
and dropped as unnecessary (§10).

## 2. Version

With cargo gone, nothing infers a version. It comes from `--version`, else the
entry's `version`, else publish refuses:

```
binstore: no version could be determined; set `version` in the manifest or pass --version
```

This is the existing `ManifestError::MissingField` variant and needs no new
error type — dropping the `cargo` parameter simply removes the arm that used
to supply a fallback. The pre-release refusal in `resolve_coords` is unchanged:
`1.0.0-rc.1` is rejected rather than stripped, because publishing it as plain
`1.0.0` would let a release candidate outrank and impersonate the real release.

`ResolvedCoords::note` and the `note:` line in `publish` are removed with it:
the only note ever produced was "manifest version X overrides Cargo.toml Y",
and nothing reads Cargo.toml any more.

## 3. Publish

```
select entry → resolve coords → build → check path → resolve credentials → upload
```

### 3.1 Which binary

In order:

1. A positional `file` argument. Wins, and suppresses `build_cmd` — that is
   already what the flag means today ("Given explicitly, no build is run").
2. The entry's `path`.
3. Neither: refuse.

```
binstore: artifact 'binstore' declares no `path`; add `path = "..."` to binstore.toml
  or give the binary as an argument
```

### 3.2 Running the build

`build_cmd` runs as `sh -c "<build_cmd>"` with cwd set to the manifest
directory, stdio inherited so the build's own diagnostics reach the operator
unchanged. The command is echoed before it runs, so what executed is on screen:

```
$ binstore publish
running: cargo build --release   (in /repo)
   Compiling binstore v1.0.0
publishing binstore/binstore 1.0.0 amd64 from target/release/binstore
published binstore/binstore/amd64/1.0.0#2
```

`--no-build` skips it and uploads whatever is at `path`. An entry that declares
`path` but no `build_cmd` is the same case: nothing is built, and the binary at
`path` is uploaded as it stands. That is how a prebuilt binary is published
from a manifest.

A non-zero exit aborts before anything is uploaded:

```
binstore: build_cmd failed (exit 101); nothing was published
```

Every failure in this section is a local error and exits with the existing
`client::exit::LOCAL` code, the same as today's `cargo build failed`.

### 3.3 The binary must actually be there

After a successful build — and before credentials are touched — `path` must
exist and be a regular file:

```
binstore: build_cmd succeeded but target/release/binstore does not exist
  (path is relative to /repo, where binstore.toml lives)
```

Naming the base directory in the message is deliberate: a `path` that is
accidentally relative to the cwd is the mistake this check exists to catch, and
the message has to be enough to see that.

Existence is checked, not freshness. An mtime comparison against the build's
start time would reject legitimate no-op rebuilds, since a build that finds
nothing to do does not rewrite its output.

### 3.4 `--dry-run`

Resolves everything, runs nothing, uploads nothing:

- does **not** execute `build_cmd`;
- does **not** require `path` to exist;
- **does** resolve credentials, so it fails wherever the real publish would.

Today `--dry-run` builds, because the build happens before the dry-run check.
Executing an arbitrary command under a flag documented as "upload nothing" is
the wrong bargain, and it is a sharper edge with `build_cmd` than it was with
`cargo build`.

```
$ binstore publish --dry-run
would run: cargo build --release   (in /repo)
would publish binstore/binstore 1.0.0 amd64 from target/release/binstore
```

## 4. Removing the cargo integration

`src/cargo.rs` is deleted, along with the `--bin`, `--profile`, `--target` and
`--features` flags, `cargo_build`, `cargo_is_needed`,
`cargo_metadata_says_no_project`, and the `cargo` parameter of
`resolve_coords`. This is a breaking CLI change, accepted because the machinery
behind those flags is what is being removed.

Two things must survive the deletion:

- **`map_arch`** — maps the host `x86_64`/`aarch64` to `amd64`/`arm64`. Three
  of its call sites (`detect_arch`, `publish`, `sync`) have nothing to do with
  building. It moves to a new `src/arch.rs` with its tests.
- **`init`** — currently prefills `name` from `cargo metadata`. It prefills
  from the directory name instead, and emits `path` and `build_cmd` as
  commented placeholders. `ManifestOpts::cargo_detected` and the test asserting
  the Cargo.toml comment go away with it.

```toml
# binstore project manifest. Commit this — it holds no credentials.
# Credentials resolve separately, keyed by the endpoint below.

endpoint = "https://binstore.wushilin.net"

[[artifact]]
group = "tools"
name = "binstore"
# version = "1.0.0"                    # or pass --version
# path = "target/release/binstore"     # the binary to upload
# build_cmd = "cargo build --release"  # run before uploading
install = "/usr/local/bin/binstore"
```

## 5. Errors made explicit

`endpoint_credentials` returns `Result<Option<EndpointCredentials>, _>`.
`NotFound` is the only error that means "this tier is absent"; everything else
is fatal and names the file and the reason:

```
binstore: /etc/binstore/config exists but could not be read: Permission denied
binstore: /etc/binstore/config: line 4: missing `=`
```

This applies to both tiers that read a client config: the explicit `--config`
file and the machine-wide `/etc/binstore/config`. `load_user_credentials`
already returns `Result` and is unchanged.

A tier that is genuinely absent still falls through silently — that is the
documented chain, and a machine with no `~/.config/binstore/credentials.toml`
is not misconfigured.

The `NoCredentials` message keeps its current list of tiers. It was accurate
about *what* was consulted; the defect was that a tier could fail loudly and
still be reported as a miss.

## 6. Security

`build_cmd` is an arbitrary shell command living in a committed file. Two rules
follow, and the split between them is the whole point:

**`sync` must never execute it.** `sync` is what runs on servers, pulling
binaries; it reads only `install`, `pin` and `suffix`. Nothing on the pull side
looks at `build_cmd` or `path`. A test asserts this directly, with a
`build_cmd` that writes a sentinel file, by checking no sentinel exists after
`sync` runs.

**`publish` executes it by design.** You typed `publish` in a tree you already
trust — the same bargain `cargo build` makes with `build.rs`, and `make` with a
Makefile. Echoing the command before running it (§3.2) means it is at least
never a surprise. This will be stated plainly in the README rather than left
implicit.

Note this is a different question from the credential binding already in place:
credentials still resolve by endpoint, so a committed manifest cannot steer
them to a host of the author's choosing. `build_cmd` does not weaken that.

## 7. Testing

**Unit (`manifest.rs`)**

- `path` and `build_cmd` round-trip through the real TOML loader.
- `path` resolves against the manifest directory, not the cwd — asserted with
  a manifest whose directory differs from the cwd.
- An absolute `path` is returned unchanged.
- `resolve_coords` with no version anywhere returns `MissingField`, and the
  message names both `version` and `--version`.

**Unit (`arch.rs`)**

- `map_arch` mappings, moved with the function.

**Unit (`generate.rs`)**

- `init` output parses back through `manifest::parse`.
- The emitted manifest mentions neither `Cargo.toml` nor cargo.

**E2E (`tests/cli_test.rs`), driving the real binary**

- `build_cmd` runs in the manifest directory — asserted by where its output
  lands, from a cwd that is a subdirectory.
- A failing `build_cmd` aborts with a non-zero exit and uploads nothing.
- `build_cmd` succeeds but produces no `path` → the §3.3 error, naming the
  base directory.
- `--no-build` skips `build_cmd` and uploads the existing `path`.
- `--dry-run` does not run `build_cmd` (sentinel file absent afterwards).
- `--dry-run` fails when credentials cannot be resolved.
- An unreadable `--config` file produces the §5 error, not "no credentials".
  Skipped when the test runs as root, which can read anything.
- `sync` never runs `build_cmd` (sentinel absent).
- An entry with neither `file` nor `path` refuses with the §3.1 message.

## 8. Order of work

1. `src/arch.rs`: move `map_arch` with its tests; rewire the three call sites.
2. `manifest.rs`: add `path`/`build_cmd`; drop the `cargo` parameter and
   `note` from `resolve_coords`.
3. Explicit credential errors (§5) + `--dry-run` resolving credentials.
   Independent of everything else; lands first so the fix is not gated on the
   larger change.
4. `publish`: build/check/upload flow (§3), new flags removed.
5. Delete `src/cargo.rs` and its call sites.
6. `init` and `generate::project_manifest` (§4).
7. README: manifest fields, the `build_cmd` trust statement, migration.

## 9. Migration

A manifest with neither field keeps parsing — both are optional — but a Rust
project that relied on cargo inference will now refuse for want of a `version`
and a `path`. The fix is three lines, and the error messages name both fields.
This is a pre-1.0 tool with one known deployment; no compatibility shim.

## 10. Deferred

- **Per-entry `dir`.** `cd x && ...` in `build_cmd` covers it today. Worth
  revisiting if a monorepo publishes several binaries.
- **`version_cmd`.** A command whose stdout is the version, for git-derived
  versioning. Considered and dropped as a second subprocess and a second
  failure mode for no current need.
- **argv-array `build_cmd`.** `sh -c` covers the cases people actually write.
- **Sweeping the remaining `.ok()?` / `unwrap_or_default()` sites.** ~13 others
  exist across `auth.rs`, `config.rs`, `client.rs` and `model.rs`. Scoped out
  deliberately; several are correct as written.
