# binstore: project manifest, cargo-aware publish, sync, and UI redesign

Status: approved
Date: 2026-08-09
Supersedes nothing; extends `2026-08-08-binary-store-design.md`.

## 1. Problem

Three gaps in the shipped tool.

**Publishing repeats itself.** Every push restates coordinates the project already
knows: `binstore push --group tools --name tlsproxy --version 5.0.1
./target/release/tlsproxy`. In a loop that runs many times an hour, the version is
the field most likely to be typed stale.

**Configuration is split by accident, not design.** Coordinates would come from
`Cargo.toml`, but endpoint and credentials live in `client.conf`. Nothing declares,
in one committed place, where a project publishes.

**The web UI is thin and partly unreachable.** Concretely:

- The index links only to each artifact's newest version, so older versions have no
  path in the UI at all.
- `/ui/prune` has a route but nothing renders a control for it, and it prunes with
  no preview of what it will destroy.
- Nothing shows which build a pin currently resolves to — the one fact that matters
  before five machines pull.
- Sizes render as raw byte counts; the index emits one row per arch, so a
  multi-arch artifact appears several times.

## 2. Non-goals

- No lockfile. The manifest declares intent; the sidecar records what landed.
- No dependency resolution between artifacts. Each entry is independent.
- No activation protocol. `suffix` changes where bytes land and nothing else.
- No charts, client-side framework, or live refresh in the UI.
- No new server routes. The UI is built on the API the CLI already uses.

## 3. The manifest: `binstore.toml`

Committed to the repository root, discovered by walking up from the working
directory the way Cargo finds `Cargo.toml`. `--manifest <path>` overrides.

```toml
endpoint = "https://binstore.internal:8080"

[[artifact]]
group   = "tools"
name    = "tlsproxy"                 # default: cargo package name
arch    = "amd64"                    # default: mapped host arch
version = "5.0.1"                    # default: cargo package version
bin     = "tlsproxy"                 # cargo bin target, when ambiguous
pin     = "5.0"                      # consumer side
install = "/usr/local/bin/tlsproxy"  # consumer side
suffix  = ""                         # consumer side; "" means write to `install` itself
```

`group` is the only required field. Publishers ignore `pin`, `install` and
`suffix`; consumers ignore `bin`. Both halves share one file because both describe
the same artifact, and a project that publishes something usually also knows where
it belongs on a machine.

The name collides with the server config only in prose. The server config is always
named explicitly (`serve --server-config …`), so nothing breaks; the README will
call it `binstore-server.toml` to keep the documentation unambiguous.

### 3.1 Credentials are not in the manifest

The manifest is committed — that is what makes it standard. A file holding
`admin_password` cannot be committed, so putting credentials there would force it
into `.gitignore` beside `client.conf`, and it would stop being a shared manifest.
`Cargo.toml`/`~/.cargo/credentials.toml`, `package.json`/`~/.npmrc` and compose
files/`~/.docker/config.json` all split for this reason.

The endpoint is a URL, safe to commit, and is the natural lookup key:

```toml
# ~/.config/binstore/credentials.toml, mode 0600
[[store]]
endpoint       = "https://binstore.internal:8080"
read_token     = "..."
admin_user     = "admin"
admin_password = "..."
```

Matching is by endpoint with trailing slashes normalized away, so nothing has to
stay in sync between the two files and there are no profile names to mistype.

Resolution order, first hit wins:

1. `BINSTORE_ENDPOINT`, `BINSTORE_READ_TOKEN`, `BINSTORE_ADMIN_USER`,
   `BINSTORE_ADMIN_PASSWORD` — for CI, where no file should exist.
   `BINSTORE_ENDPOINT` is **required** for this tier and must name the endpoint
   being resolved; without it the environment carries credentials bound to
   nothing
2. `--config <path>` — the existing `client.conf` format, unchanged — when one
   was named on the command line
3. `~/.config/binstore/credentials.toml`, matched on the manifest's endpoint
4. `/etc/binstore/config` — machine-wide, so servers pulling on restart need no
   new file. Consulted here only when `--config` was not given; naming it with
   `--config` makes it tier 2 instead, not both.

Every tier is matched on the endpoint it declares — the environment through
`BINSTORE_ENDPOINT`, the files through their own `endpoint` key. A source for
endpoint A is a miss for a manifest naming endpoint B, never a hit: the manifest
is committed and repo-controlled, so without that rule cloning a repository — or
merging a one-line pull request that edits `endpoint =` — would send the
machine's own credentials to a host of the author's choosing.

The environment is no exception, and is if anything the tier that needs the rule
most: it exists for CI, which is exactly where the manifest is most likely to be
attacker-influenced. A runner exporting `BINSTORE_READ_TOKEN` alone
authenticates nothing. Requiring `BINSTORE_ENDPOINT` costs CI nothing, because
setting it is already how CI overrides the manifest's endpoint.

A tier that carries neither a `read_token` nor a complete `admin_user` +
`admin_password` pair is a miss as well. `/etc/binstore/config` needs only
`endpoint` to parse, and treating such a file as a hit shadowed a working
per-user credentials file and sent the request with no `Authorization` header
at all.

A credentials file readable by group or other produces a warning on stderr, not a
failure. Refusing outright would strand a deploy over a permission bit, which is a
worse outcome than a warning nobody reads.

`tls_skip_verify` is one definition everywhere it is read — `1` or `true`, case
insensitive — in the client config, in the credentials file, in `BINSTORE_TLS_SKIP_VERIFY`
and in `assets/client.sh`. Two shipped clients read the same key out of the same
file, so a second spelling of "yes" meant one of them verifying a certificate the
other skipped.

### 3.2 Field resolution

For each field: explicit flag → manifest → cargo metadata → default → error.

A manifest `version` that disagrees with `Cargo.toml` wins, and the override is
printed. Publish prints resolved coordinates before uploading, so a stale manifest
version is visible before any bytes move rather than discovered afterwards on five
machines. The normal Rust case is to omit `version` entirely.

If the manifest declares several artifacts, single-artifact commands require
`--name` to pick one; `sync` operates on all of them.

## 4. `binstore publish`

```
binstore publish [FILE]
                 [--name N] [--group G] [--version V] [--arch A]
                 [--target TRIPLE] [--bin NAME] [--features LIST]
                 [--profile release] [--no-build] [--dry-run]
```

Steps:

1. Load the manifest; resolve endpoint and credentials.
2. Run `cargo metadata --format-version 1 --no-deps`. Not hand-parsing `Cargo.toml`:
   `version.workspace = true` is common and defeats naive parsing, and the metadata
   also yields `target_directory`, so workspaces and `CARGO_TARGET_DIR` resolve
   correctly.
3. Select the bin target: exactly one `kind: ["bin"]` → use it; several → require
   `--bin`; none → error.
4. Parse the version as the strict three-numeric-component form. A pre-release such
   as `1.0.0-rc.1` is **refused**, pointing at `--version`. Stripping the suffix
   would publish a release candidate as plain `1.0.0`, where it would outrank and
   impersonate the real release.
5. Map the arch: `x86_64` → `amd64`, `aarch64` → `arm64`, otherwise the raw
   architecture token from the triple. The result must pass `Ident` validation.
   `--target` selects the triple and the corresponding output directory.
6. Unless `--no-build`, run `cargo build --profile …` with `--target`, `--bin` and
   `--features` as given, inheriting stdout and stderr so cargo's own diagnostics
   appear. A non-zero exit aborts before any upload.
7. Resolve the binary at `<target_directory>/[<triple>/]<profile-dir>/<bin>`, where
   the profile directory is `debug` for `dev` and the profile name otherwise.
8. Print resolved coordinates, then push. `--dry-run` stops here.

Non-Rust projects work by declaring `version` in the manifest and giving the binary
as the positional `FILE` argument; steps 2, 3, 6 and 7 are skipped. Passing `FILE`
always skips the build, whether or not `--no-build` is given, since an explicit path
says what to publish.

## 5. `binstore sync`

```
binstore sync [--manifest PATH] [--dry-run]
```

For each `[[artifact]]` that has an `install` path, the target is `install` with
`suffix` appended. If a sidecar exists there, run the `update` decision against it;
otherwise perform a first install at the entry's `pin`. All existing rules —
verify-then-rename, never move backward, roll back off a yanked build — apply
unchanged, because sync only chooses the path and pin and then calls the same code.

Exit codes aggregate so the existing restart pattern keeps working: if anything
failed, exit with the numerically largest failure code, so a local error (50)
outranks a network one (30) and the most actionable problem surfaces; otherwise 11
if anything rolled back, 10 if anything changed, 0 if everything was already
current. Rollback outranks update because it is the more alarming event, and both
already mean "restart" to the calling script.

A failure on one artifact does not stop the others. Sync attempts every entry and
reports at the end, since a machine that is partly updated is more useful than one
that stopped at the first error.

`suffix` is purely a filename. With `suffix = ".new"` the bytes land at
`tlsproxy.new` and, because `Sidecar::path_for` appends to whatever path it is
given, the sidecar lands at `tlsproxy.new.meta`. Re-running sync against a staged
file is therefore already idempotent. A deploy script must move **both** files:

```sh
mv tlsproxy.new tlsproxy && mv tlsproxy.new.meta tlsproxy.meta
```

Moving only the binary leaves no sidecar at the live path, so the next sync treats
it as a first install and re-downloads. That is wasteful, not wrong — the correct
bytes still land.

The default suffix is empty. A version-bearing default was considered and rejected:
it vacates the stable path that service units point at, and `.{version}` does not
even separate the builds this tool exists for, since repeated debug builds share
one version.

## 6. Web UI redesign

### 6.1 Information architecture

| Route | Page | Change |
|---|---|---|
| `/` | Artifacts — one row per **(group, name)**, arches as chips | restructured |
| `/a/{group}/{name}` | Artifact — every version, newest first | new |
| `/a/{group}/{name}/{arch}/{version}` | Builds | URL unchanged |
| `/prune` | Prune preview, then confirm | new |

Collapsing the index to one row per artifact is what makes the middle page
necessary, and it closes the version-browsing gap. The API already serves this data
at `/api/v1/artifacts/{group}/{name}`.

The artifact page needs every build for a `(group, name)` across arches, which means
an `all_builds()` scan and filter. The index already does this. It is O(store)
rather than O(artifact) and is acceptable at the scale this tool targets.

### 6.2 The `serving` badge

Every build row carries a badge when `resolve()` — the same function clients use —
selects it: `serving 5.0.1` for the winner within its version, and `serving *` when
it is also the winner for an unpinned client. A yanked build can never carry it,
which makes the effect of a yank visible rather than inferred.

This is the single highest-value addition. Without it the UI cannot answer "what
will my machines pull".

### 6.3 Visual system

An instrument panel: dense, precise, quiet.

- Monospace with `font-variant-numeric: tabular-nums` for every identifier, hash,
  size, timestamp and sequence number, so digits align down each column
- A cool-neutral ground, one saturated accent for links and actions, and semantic
  colour reserved for meaning: yanked, kept, serving
- Yanked rows take a warn-coloured left border and dimmed text, with strikethrough
  on the build identifier only — striking a whole row makes it unreadable
- Filled-tint chips, replacing the current `currentColor` outline, which renders
  weak in both themes
- Human-readable sizes, a per-build download link, and copy buttons on the SHA-256
  and on a ready-to-paste `binstore get` command
- Server-side `?q=` substring filter over group and name on the index
- Empty states that carry the command to run

Both light and dark palettes are fully specified; every colour is defined on bare
`:root` and only overridden under `prefers-color-scheme: dark`. The only JavaScript
is roughly fifteen lines for clipboard copy, degrading to selectable text.

### 6.4 Prune, made safe

`GET /prune` runs `prune_all(keep, dry_run = true)` and `sweep(grace,
dry_run = true)` and renders exactly which builds and how many bytes would go, then
a CSRF-guarded confirm posting to the existing `/ui/prune`. Today that route
destroys blind and nothing links to it.

## 7. Error handling

Manifest and credential errors reuse the existing `ClientError` exit codes: 40 for
auth, 30 for network, 50 for local problems including a missing, unparseable or
ambiguous manifest. New failure modes and their messages:

- no `binstore.toml` found walking up from the working directory
- manifest declares several artifacts and no `--name` was given
- package version is not three numeric components
- package has no bin target, or several and no `--bin`
- `cargo` is not on `PATH`
- no credentials found for the manifest's endpoint, listing the four sources tried

## 8. Testing

Pure functions, tested hermetically against fixture JSON rather than by shelling out
to cargo: arch mapping, pre-release rejection, bin-target selection at zero, one and
many targets, manifest field precedence including the version override, credential
matching with and without trailing slashes, and suffix path construction.

Sync aggregation is tested as a pure reduction over `UpdateOutcome` values, so the
exit-code contract is verified without a network.

UI tests extend `tests/api_test.rs`: the artifact page lists every version, not just
the newest; `serving` marks the build `resolve()` picks; a yanked build never
carries it; the prune preview deletes nothing; and the index emits one row per
artifact rather than per arch.

One live end-to-end run publishes binstore itself into `binarystore/localtest` and
syncs it back.

## 9. Implementation order

1. `src/manifest.rs` — schema, discovery, field resolution, credential lookup
2. `src/cargo.rs` — `cargo metadata`, bin selection, arch mapping, target paths
3. `binstore publish`
4. `binstore sync`, including suffix handling and exit-code aggregation
5. UI: visual system and the restructured index
6. UI: artifact page and the `serving` badge
7. UI: prune preview
8. README

## 10. Deferred

- **`/storage` health page** — fsck plus dedup totals (logical versus physical
  bytes). Roughly thirty lines on top of the existing `fsck()`; excluded only
  because the approved UI scope did not include it.
- **`binstore activate`** — staged-to-live promotion with a staged exit code. Not
  needed while `suffix` is filename-only and deploy scripts move the pair.
- **Feature fingerprinting** — two builds of `5.0.1` compiled with different
  `--features` are indistinguishable in the store except by SHA-256.
- **`cargo binstore` plugin alias** — a second binary invoked as a cargo
  subcommand.
