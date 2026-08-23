# binstore

A small self-hosted binary store for the case a release process handles badly: you are fixing a bug,
rebuilding the same version many times an hour, and five servers need the newest build without you
minting `0.2.1-debug3` or cutting a GitHub release each time.

One version tag holds **many builds**. Machines pin to a version and ask "is there a newer build of
what I'm pinned to?" A bad build gets **yanked**, and the machines running it roll back on their own.

Metadata lives in [SlateDB](https://slatedb.io); binaries live as content-addressed objects in the
same S3-compatible bucket. The server is a single process with no local state — point a new one at
the bucket and it is whole again.

Full design and rationale: [`docs/superpowers/specs/2026-08-08-binary-store-design.md`](docs/superpowers/specs/2026-08-08-binary-store-design.md).

## Build

```sh
cargo build --release        # produces target/release/binstore
```

One binary is both server and client, so the store can hold its own binary and update itself.

## Generate the config files

Four files carry the store's shape: the server config, a machine's client
config, a user's personal credentials, and a project's manifest. Hand-writing
them works, but `binstore` can generate all four, minting the random
`read_token` and hashing the admin password itself so the plaintext password
never touches a file:

```sh
binstore gen-server-config \
  --endpoint https://minio.internal:9000 --bucket binarystore --prefix prod \
  --access-key AKIA... --secret-key ... --admin-password 'change-me'
# wrote server.toml
# mode 0600 — this file contains secrets

binstore gen-client-config \
  --endpoint https://binstore.internal:8080 --read-token a-long-random-string \
  --group tools --name tlsproxy
# wrote remote.toml
# wrote meta.toml
```

Every generated file that carries a secret is written mode 0600, and every
generator refuses to overwrite a path that already exists:

```
binstore: server.toml already exists; refusing to overwrite a config that may be in use
```

That refusal is deliberate, not an oversight. Regenerating a server config
mints a brand new `read_token`; silently replacing the file a live server
reads its config from would orphan every machine still presenting the old
token, and the symptom — fleet-wide 401s — shows up nowhere near the cause.
Move the old file aside, or point `--out` at a new path, before generating
again.

For single-file generators, `--out -` writes the generated file to stdout
instead of to disk, for piping into something else. That also puts a
`read_token` or an admin password straight into your shell's scrollback and
history, so it is opt-in and never the default. The paired client generator
requires file paths; use `--remote-out` and `--meta-out` to override its two
defaults (`--out` remains an alias for `--remote-out`).

`gen-client-config` creates `remote.toml` and `meta.toml` as one operation: if
either path already exists, neither is changed. `gen-credentials` (per-user
credentials, see below) and `init` (the project manifest, see "Publishing a
project") follow the same two rules.

## Run the server

`server.toml`, written by `gen-server-config` above — or by hand,
the fields are the same either way:

```toml
[store]
endpoint = "https://minio.internal:9000"
bucket   = "binarystore"
prefix   = "prod"                # store namespace; one bucket can host several
access_key = "..."
secret_key = "..."
region   = "us-east-1"
path_style = true                # most S3-compatible servers want this
tls_skip_verify = false          # true for a self-signed MinIO
slatedb_poll_interval_secs = 60  # idle manifest/compaction polling; default 60

[server]
listen = "0.0.0.0:8080"
default_public_download = true   # unauthenticated /public/.../latest endpoint

[auth]
read_token = "a-long-random-string"        # machines, read-only
admin_user = "admin"
admin_password_hash = "$argon2id$..."      # from gen-server-config, or hash-password
cookie_secure = true                       # keep true when the UI is behind HTTPS

[retention]
keep_per_version = 20            # per (group, name, arch, version); protected builds are exempt
sweep_grace_secs = 3600          # never collect a blob younger than this
prune_interval_secs = 3600       # periodic retention + sweep; 0 disables it
```

```sh
./binstore serve                                   # reads ./server.toml
./binstore serve -s /etc/binstore/server.toml      # explicit local server config
```

`server.toml` is the server schema; `meta.toml` is the project manifest (see
"Publishing a project"). The two files share nothing but a directory.

Exactly one server may run against a prefix — SlateDB is single-writer.

`cookie_secure` defaults to `true`. Set it to `false` only when intentionally
using the browser UI over plain HTTP; it does not affect CLI bearer or Basic
authentication.

SlateDB normally polls its object-store manifest every second and its compaction
queues every five seconds. Binstore uses one server by design, so it applies
`slatedb_poll_interval_secs = 60` to those background polls. Local reads and
writes are still immediate; completed compactions may take up to that interval
to become visible to the writer. Lower it when external compaction latency
matters more than idle S3 request volume.

`hash-password` still exists on its own, for pasting a new hash into a config
you are editing by hand rather than regenerating:

```sh
./binstore hash-password 'your-admin-password'    # paste the result into admin_password_hash
```

## Client setup

`gen-client-config` writes `remote.toml` (mode 0600) and a matching `meta.toml`
(mode 0644) by default. Every remote value is single-quoted
so the real shell that `client.sh` uses to `source` this file can't expand
anything inside one — an admin password containing `$`, a backtick or a quote
survives byte-for-byte:

```sh
binstore gen-client-config \
  --endpoint https://binstore.internal:8080 --read-token a-long-random-string \
  --admin-user admin --admin-password your-admin-password \
  --group tools --name tlsproxy --pin 5 --install /usr/local/bin/tlsproxy
# wrote remote.toml
# wrote meta.toml
```

```
# binstore client config. Contains secrets: keep this mode 0600.
endpoint='https://binstore.internal:8080'
read_token='a-long-random-string'
tls_skip_verify=false
# Only needed for push/yank/protect/prune.
admin_user='admin'
admin_password='your-admin-password'
```

`remote.toml` is parsed as strict TOML, so unknown or misspelled keys fail instead
of being silently ignored. The legacy extensionless `/etc/binstore/config` format
remains compatible with shell-sourceable `key=value`; quoting is optional for a value
that doesn't need it — a single quote inside a value cannot be represented at
all, so `gen-client-config` refuses one rather than writing a file that would
load back truncated.

`tls_skip_verify` is `1` or `true` (any case) and nothing else — the same
definition the credentials file, `BINSTORE_TLS_SKIP_VERIFY` and `client.sh` all
use, so the Rust and shell clients can never disagree about whether to check a
certificate.

The `endpoint` is held to a stricter rule than the other values: no whitespace
and none of ``$ ` " ' \ ; & | < > ( )``. It doesn't stay in this file — every
download copies it verbatim into the installed binary's `.meta` sidecar, and
`client.sh` sources sidecars with a real shell. Refusing at generation time is
the difference between a clear error now and a machine that has fetched a
binary it cannot write a sidecar for.

## Daily use

```sh
# publish a build (same version, as many times as you like)
binstore push --group tools --name tlsproxy --version 5.0.1 ./target/release/tlsproxy

# first install on a machine, pinned to the 5.0 line
binstore get --group tools --name tlsproxy --pin 5.0 -o /usr/local/bin/tlsproxy

# thereafter — no arguments; coordinates and pin come from the sidecar
binstore update /usr/local/bin/tlsproxy

# a build turns out bad
binstore yank --group tools --name tlsproxy --version 5.0.1 7
```

`get` writes `tlsproxy` plus `tlsproxy.meta` beside it, recording version, build, checksum and pin.

### Pins

A version is exactly three numeric components. A pin is one to four, matched as a prefix over
`major.minor.patch.build`:

| Pin | Selects |
|---|---|
| *(empty)* | newest build of the newest version |
| `5` | newest build of the newest `5.x.y` |
| `5.0` | newest build of the newest `5.0.y` |
| `5.0.1` | newest build of exactly `5.0.1` |
| `5.0.1.124` | exactly that build — frozen |

Yanked builds are never selected.

### Deploy script

`update` reports what happened through its exit code, so the tool never needs to know about systemd:

```sh
binstore update /usr/local/bin/tlsproxy
case $? in
  0)     ;;                                # already current
  10|11) systemctl restart tlsproxy ;;     # updated, or rolled back off a yanked build
  *)     echo "binstore update failed" >&2; exit 1 ;;
esac
```

| Code | Meaning |
|---|---|
| 0 | already current |
| 10 | updated (including a deliberate re-pin) |
| 11 | rolled back — the installed build was yanked or removed |
| 20 | pin resolves to nothing |
| 21 | refusing to move backward (use `--build N` or `--previous`) |
| 30 | network or server error |
| 40 | auth error |
| 50 | local error (checksum mismatch, disk, permissions) |

### Fetching over plain HTTP

For a minimal unauthenticated restart script, the fixed public namespace serves
the newest unyanked build:

```sh
URL=https://binstore.internal/public/tools/tlsproxy/latest?arch=amd64
BIN=/usr/local/bin/tlsproxy
TMP=$(mktemp)
HDR=$(mktemp)
LOCAL_MD5=$(md5sum "$BIN" 2>/dev/null | awk '{print $1}')
CODE=$(curl -sS -D "$HDR" -o "$TMP" -w '%{http_code}' -H "md5: $LOCAL_MD5" "$URL")
case "$CODE" in
  200) chmod --reference="$BIN" "$TMP"; mv "$TMP" "$BIN"; systemctl restart tlsproxy ;;
  304) rm -f "$TMP" ;;
  *)   rm -f "$TMP" "$HDR"; echo "binstore download failed: HTTP $CODE" >&2; exit 1 ;;
esac
rm -f "$HDR"
```

`GET /public/{group}/{artifact}/latest` requires no authentication. A `200`
response includes `md5: <hex>` and
`Content-Disposition: attachment; filename="<artifact>"`. Send the local file's
hex digest back as the `md5` request header; an unchanged build returns `304`
with no body. If the artifact has several architectures, select one with either
`?arch=<arch>` or the `arch: <arch>` request header; the query parameter wins
when both are present. No architecture defaults to x64. Set
`default_public_download = false` under `[server]` to disable the route with a
404. Because this endpoint is intentionally public and defaults on, every
artifact's bytes are downloadable without a token.

Do not pass `-o "$BIN"` directly: curl opens that file before it knows the
response is `304`, which can destroy the installed binary. Download to a
temporary path and move it only after `200`, as above.

The authenticated read endpoints offer pins, exact builds, and metadata. They
are shaped for `curl`. The third path segment is a **pin** when it is numeric and
dotted, and an **arch** otherwise — versions are always numeric and arch names
never are, so the two cannot collide.

```sh
T="Authorization: Bearer $read_token"
B=https://binstore.internal:8080/api/v1/artifacts/tools/tlsproxy

curl -H "$T" $B/2          # JSON: every build of 2.x.y, newest first
curl -H "$T" $B/2.0        # JSON: every build of 2.0.y
curl -H "$T" $B/2.0.1      # JSON: every build of exactly 2.0.1
curl -H "$T" $B/amd64      # JSON: every build for that arch

curl -OJ -H "$T" $B/2.0.1/latest      # the binary, saved as `tlsproxy`
curl -OJ -H "$T" $B/latest            # newest build of any version
```

`/latest` never serves a yanked build. Ordering is **numeric, not lexicographic** — `5.0.10` outranks
`5.0.9`, which text sorting gets backwards.

If an artifact exists for more than one arch, `/latest` returns `400` listing them rather than
guessing; add `?arch=amd64`. Downloads set `Content-Disposition` to the artifact name, so `curl -OJ`
lands on the right filename.

**Range requests are supported** on every download endpoint, passed straight through to the object
store so a partial fetch costs only the bytes requested:

```sh
curl -H "$T" -H 'Range: bytes=0-1023' $B/2.0.1/latest    # 206 + Content-Range
curl -C - -OJ -H "$T" $B/2.0.1/latest                    # resume an interrupted download
```

Blobs are immutable and content-addressed, so a resumed download can never stitch together bytes from
two different builds. Multi-range requests are declined and served whole, as RFC 9110 permits.

### No Rust on the box?

`curl -H "Authorization: Bearer $read_token" https://binstore.internal:8080/client.sh` is a complete
client needing only `curl` and `sha256sum`, with the same commands and exit codes.

### Publishing a project

`meta.toml` sits in the repository root and is committed. It names the
endpoint but never a credential. `path` and `build_cmd` are what turn an
`[[artifact]]` into something `publish` can act on:

```toml
endpoint = "https://binstore.internal:8080"

[[artifact]]
group     = "tools"
name      = "tlsproxy"
version   = "5.0.1"                    # or pass --version
path      = "target/release/tlsproxy"  # the binary to upload
build_cmd = "cargo build --release"    # run before uploading

install = "/usr/local/bin/tlsproxy"    # pull side
pin     = "5"
```

- `path` is relative to the directory holding `meta.toml` — not to
  wherever you happen to run `binstore` from — so `publish` finds it
  regardless of your working directory; an absolute path is used unchanged.
- `build_cmd` runs through `sh -c` in that same directory, and is echoed
  before it runs.
- Version comes from `--version`, then the entry's `version`. Set
  `version = "probe"` to run the built artifact as `artifact --version` with a
  one-second timeout; exactly `1.0.0` or `artifact 1.0.0` is accepted. With no
  version setting, publish reuses the newest remote semantic version for the
  same group, artifact, and architecture, causing the server to allocate the
  next build ID. A first publish must use an explicit version or `probe`.
  Pre-release strings such as `1.0.0-rc.1` are refused rather than stripped.

**`publish` executes `build_cmd`; `pull` never does.** `build_cmd` is
arbitrary code sitting in a committed file, so running it is the same bargain
`cargo build` already makes with `build.rs` — whoever can land a change to
`meta.toml` can run code on whatever machine executes `publish`. That is
fine on a developer's laptop or in CI, the two places `publish` runs. `pull`
is the pull side — the one that runs unattended on every server in the
fleet — and it never touches `build_cmd`; it only ever installs bytes the
store already accepted. A Rust project is not special-cased any more: it is
just a project whose `build_cmd` happens to be `cargo build --release`.

`binstore init --endpoint https://binstore.internal:8080 --group tools`
writes `meta.toml` as a starting point like this one: `group` and `endpoint` from the flags,
`name` prefilled from the current directory's name (`--name` overrides it),
and commented `version` / `path` / `build_cmd` placeholders to fill in or
uncomment — same refuse-don't-overwrite and mode rules as the other
generators (this file isn't a secret, so it's written world-readable, mode
0644, meant to be committed).

```sh
binstore client publish                     # reads ./remote.toml and ./meta.toml
binstore client publish --no-build
binstore client publish --dry-run
binstore client publish ./some/other/binary
```

`remote.toml` contains the endpoint and credentials (the same `key=value`
format generated by `gen-client-config`), while `meta.toml` has the project
manifest schema documented above. Relative `path` and `build_cmd` values are
resolved from the directory containing `meta.toml`, not the current directory.
The existing top-level `publish --manifest ...` form remains supported.

Discovery and deletion require only `remote.toml`; they do not open the metadata file:

```sh
binstore client list groups
binstore client list artifacts --group tools
```

`binstore client pull` has no coordinate flags and therefore loads `meta.toml`.
The manifest supplies group and artifact identity. An omitted `pin` means the
latest unyanked build; a publish-only artifact may omit `install` and is skipped by pull.

`--dry-run` still resolves credentials — a dry run that can't reach its
endpoint isn't a successful one — so it fails wherever the real `publish`
would fail on auth, even though it builds nothing and `path` need not exist.

Credentials resolve by endpoint, so nothing has to stay in sync between the
manifest and wherever the machine's secrets live:

```toml
# ~/.config/binstore/credentials.toml, mode 0600 — gen-credentials writes this
[[store]]
endpoint       = "https://binstore.internal:8080"
read_token     = "..."
admin_user     = "admin"
admin_password = "..."
```

```sh
binstore gen-credentials --endpoint https://binstore.internal:8080 \
  --admin-user admin --admin-password your-admin-password
# wrote ~/.config/binstore/credentials.toml
```

Order: `BINSTORE_*` environment variables (only with `BINSTORE_ENDPOINT` set,
see below), `--config` (when you passed one),
`~/.config/binstore/credentials.toml`, then `/etc/binstore/config`. First hit
wins — a machine running `publish` or `sync` needs nothing but its normal
`/etc/binstore/config`; a developer's laptop typically uses the per-user file
instead, since `/etc/binstore/config` there would usually not exist. Passing
`--config /etc/binstore/config` explicitly just moves that file to the second
position; it is never read twice.

**Behaviour change:** a `--config` file or `/etc/binstore/config` that exists
but cannot be read (wrong permissions), or that fails to parse, now aborts
`publish`/`sync` with an explicit error instead of being treated as an absent
tier. Previously a broken machine-wide file fell through silently to the
per-user file or the environment, so a fleet could be running for months on
credentials nobody intended before anyone noticed `/etc/binstore/config` was
never actually being read. Only a genuinely missing file still falls through;
fix the permissions or the file's content to restore that machine to its
intended tier.

A file only counts when it names the manifest's endpoint itself, and when it
carries a `read_token` or a complete `admin_user` + `admin_password` pair:

```
binstore: no credentials for https://binstore.example.com; tried BINSTORE_READ_TOKEN/...,
--config, ~/.config/binstore/credentials.toml, /etc/binstore/config (a file source counts
only when it names this endpoint itself and carries a read_token or an
admin_user/admin_password pair); /etc/binstore/config is for https://binstore.internal:8080
```

`meta.toml` is committed, so it names whatever endpoint its author chose.
Matching every source on its own endpoint is what keeps a `git clone` — or a
one-line pull request editing `endpoint =` — from spending this machine's admin
password against someone else's host.

That includes the environment. `BINSTORE_READ_TOKEN` and the admin pair are used
only when `BINSTORE_ENDPOINT` is set and names the same endpoint:

```sh
# CI: bind the credentials to the endpoint they belong to
export BINSTORE_ENDPOINT=https://binstore.internal:8080
export BINSTORE_ADMIN_USER=admin BINSTORE_ADMIN_PASSWORD=...
binstore publish
```

Without `BINSTORE_ENDPOINT` the variables authenticate nothing, and the error
says so. This is the tier CI uses, and CI is exactly where the committed
manifest is most likely to have been edited by someone you are still reviewing.

### Deploying with a manifest

Copy the same metadata file to a server and `client ... pull` installs or
updates every declared artifact:

```sh
binstore client pull # reads ./remote.toml and ./meta.toml
case $? in
  0)     ;;                            # everything current
  10|11) systemctl restart tlsproxy ;; # something changed
  *)     echo "sync failed" >&2; exit 1 ;;
esac
```

`pull` is the explicit-config form of the existing `sync` command; both use
the same sidecars, pinning, rollback rules, and exit codes.

One artifact failing does not stop the others; the exit code reports the worst
outcome. `suffix = ".new"` stages the download beside the live binary — move
**both** files, or the next sync re-downloads the same bytes into `.new` all
over again. Not wrong, since the end state is still correct — just wasteful,
because sync only ever tracks the suffixed path, and moving just one of the
pair leaves that tracking either stale or gone:

```sh
mv tlsproxy.new tlsproxy && mv tlsproxy.new.meta tlsproxy.meta
```

## Yank, don't delete

Deleting a bad build cannot fix a fleet. Delete build 130 and the newest becomes 129, but every
machine is recorded at 130 and the never-move-backward rule freezes exactly the machines running the
bad binary. Yanking keeps the row and the bytes, removes it from pin resolution, and lets clients on
it roll back on their own. `delete` still exists for real cleanup.

## Web UI

Sign in at the server root. Artifacts collapse to one row each with their
arches; an artifact opens to its versions, and a version to its builds. The
filled marker on a row's left rail is the build that pin currently resolves to —
what your machines receive — and it moves on its own when you yank. Prune shows
exactly what it would delete before it deletes anything.

Prune's list is usually empty, though, and that's expected: `push` already
prunes eagerly, every time, right after the upload commits — so retention is
enforced continuously rather than by a periodic sweep finding a backlog. The
page still earns its place for two things eager pruning doesn't reach on its
own: sweeping objects no row references at all, and catching up after you
lower `keep_per_version` or unprotect a build that had been exempted.

There is no edit form: builds are immutable, and re-pushing a version creates a
new build.

## Administration

```sh
binstore client list groups
binstore client list artifacts --group tools
binstore client list versions --group tools --artifact tlsproxy --arch amd64
binstore client list builds --group tools --artifact tlsproxy --arch amd64 --version 5
# Each list accepts --limit 1..500, --cursor TOKEN, and --format table|json.

# Preview is mandatory; without --yes an interactive exact-selector confirmation follows.
binstore client delete --group tools --artifact tlsproxy --arch amd64 --version 5 --dry-run
binstore client delete --group tools --artifact tlsproxy --arch amd64 --version 5 --yes

binstore protect --group tools --name tlsproxy --version 5.0.1 4   # exempt from retention
binstore prune --keep 10 --dry-run
binstore fsck                                     # missing blobs and orphans, changes nothing
```

Delete selectors use the same 1-4 component prefix rules as pins. The server
returns an exact plan and token, then rechecks that token under its mutation lock
before one atomic metadata batch. A concurrent push or flag change returns 409;
protected matches block the whole operation unless `--include-protected` is explicit.
Blob removal remains deferred to the scheduled grace-period sweep.

`GET /healthz` is an unauthenticated process/version check. `GET /readyz` also
performs a SlateDB read and returns an error until metadata storage is usable.

Pruning removes metadata rows, then deletes objects no row references. Uploads stage outside the
object namespace; promotion and the atomic sequence/build-row commit are coordinated with pruning,
so prune cannot observe a newly promoted blob without its row. `sweep_grace_secs` remains the safety
window for crash remnants and abandoned staging data. `push` already applies row retention after
every upload (see the Web UI section), so a manual `prune` mostly matters right after you lower
`keep_per_version` or unprotect something.

The server runs that same prune operation every `prune_interval_secs` (default one hour), so crash
remnants and abandoned staging objects are eventually collected without an external scheduler.
The first run occurs one full interval after startup. Set the value to `0` to keep pruning manual.

## Tests

```sh
cargo test
cargo clippy --all-targets -- -D warnings
```

The current suite has 211 tests: 128 unit tests and 83 integration tests. The integration tests are
split across the HTTP/API surface (37), the compiled CLI (26), and the object-store/SlateDB layer
(20). They are hermetic: each test uses a temporary directory, an ephemeral loopback port, and a
local `ObjectStore`, so `cargo test` needs no credentials and writes nothing to a shared bucket.

The CLI integration suite runs the actual `CARGO_BIN_EXE_binstore` executable rather than calling
command handlers directly. Its default-config end-to-end case creates `remote.toml`, `meta.toml`,
and a payload, then runs:

```sh
binstore client publish --no-build
binstore client pull
```

It verifies that publish creates build `1.0.0.1`, pull exits `10` (updated), the installed bytes are
identical, and the generated sidecar records the endpoint and build. Separate executable tests verify
that `serve` reads `server.toml` implicitly and that help displays `remote.toml`, `meta.toml`, and
`server.toml` as defaults without leaking legacy `--config` or `--manifest` options into nested help.

The remaining coverage includes versions and pins, numeric key ordering, concurrent sequence
allocation, staged-upload cleanup, retention and sweeping, HTTP authentication, CSRF, byte ranges,
UI serving-state labels, credential-to-endpoint binding, rollback after yank, immutable builds,
deduplication, fsck, periodic pruning, catalog pagination, version probing,
implicit remote-version reuse, and race-safe selector deletion.

### Live S3 smoke test

The automated suite deliberately does not require an external service. A separate credentialed smoke
test was run against `https://rusts3api.wushilin.net` using the isolated prefix
`dev/codex-e2e-20260823-072425`. It started the real server through implicit `server.toml`, probed and
published a version through implicit `remote.toml` and `meta.toml`, paginated the catalog, pulled the
build, and verified the downloaded SHA-256 against the uploaded payload. Selector deletion removed the
test build, prune swept its blob, the entire test prefix was removed and confirmed empty, and all
temporary processes and credential copies were deleted. Production data was not modified by the test.
