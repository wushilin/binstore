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
# wrote binstore-server.toml
# mode 0600 — this file contains secrets

binstore gen-client-config \
  --endpoint https://binstore.internal:8080 --read-token a-long-random-string \
  --out /etc/binstore/config
# wrote /etc/binstore/config
# mode 0600 — this file contains secrets
```

Every generated file that carries a secret is written mode 0600, and every
generator refuses to overwrite a path that already exists:

```
binstore: binstore-server.toml already exists; refusing to overwrite a config that may be in use
```

That refusal is deliberate, not an oversight. Regenerating a server config
mints a brand new `read_token`; silently replacing the file a live server
reads its config from would orphan every machine still presenting the old
token, and the symptom — fleet-wide 401s — shows up nowhere near the cause.
Move the old file aside, or point `--out` at a new path, before generating
again.

`--out -` writes the generated file to stdout instead of to disk, for piping
into something else. That also puts a `read_token` or an admin password
straight into your shell's scrollback and history, so it is opt-in and never
the default.

`gen-credentials` (per-user credentials, see below) and `init` (the project
manifest, see "Publishing a project") follow the same two rules.

## Run the server

`binstore-server.toml`, written by `gen-server-config` above — or by hand,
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

[server]
listen = "0.0.0.0:8080"

[auth]
read_token = "a-long-random-string"        # machines, read-only
admin_user = "admin"
admin_password_hash = "$argon2id$..."      # from gen-server-config, or hash-password

[retention]
keep_per_version = 20            # per (group, name, arch, version); protected builds are exempt
sweep_grace_secs = 3600          # never collect a blob younger than this
```

```sh
./binstore serve                                   # reads ./binstore-server.toml
./binstore serve --server-config /etc/binstore/server.toml
```

`binstore-server.toml` is the default because `binstore.toml` is already taken:
that name is the *project manifest* (see "Publishing a project"), a
different schema entirely. The two files share nothing but a directory.

Exactly one server may run against a prefix — SlateDB is single-writer.

`hash-password` still exists on its own, for pasting a new hash into a config
you are editing by hand rather than regenerating:

```sh
./binstore hash-password 'your-admin-password'    # paste the result into admin_password_hash
```

## Client setup

`gen-client-config` writes `/etc/binstore/config`. Every value is single-quoted
so the real shell that `client.sh` uses to `source` this file can't expand
anything inside one — an admin password containing `$`, a backtick or a quote
survives byte-for-byte:

```sh
binstore gen-client-config \
  --endpoint https://binstore.internal:8080 --read-token a-long-random-string \
  --admin-user admin --admin-password your-admin-password
# wrote /etc/binstore/config
# mode 0600 — this file contains secrets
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

Hand-editing works too: it is `key=value`, and quoting is optional for a value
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

The read endpoints are shaped for `curl`. The third path segment is a **pin** when it is numeric and
dotted, and an **arch** otherwise — versions are always numeric and arch names never are, so the two
cannot collide.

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

`binstore.toml` sits in the repository root and is committed. It names the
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
pin     = "5.x"
```

- `path` is relative to the directory holding `binstore.toml` — not to
  wherever you happen to run `binstore` from — so `publish` finds it
  regardless of your working directory; an absolute path is used unchanged.
- `build_cmd` runs through `sh -c` in that same directory, and is echoed
  before it runs.
- Version comes from the entry's `version` or `--version`. Nothing reads
  `Cargo.toml`; with neither, `publish` refuses. A pre-release version such
  as `1.0.0-rc.1` is refused too, rather than stripped: published as plain
  `1.0.0` it would outrank the real release.

**`publish` executes `build_cmd`; `sync` never does.** `build_cmd` is
arbitrary code sitting in a committed file, so running it is the same bargain
`cargo build` already makes with `build.rs` — whoever can land a change to
`binstore.toml` can run code on whatever machine executes `publish`. That is
fine on a developer's laptop or in CI, the two places `publish` runs. `sync`
is the pull side — the one that runs unattended on every server in the
fleet — and it never touches `build_cmd`; it only ever installs bytes the
store already accepted. A Rust project is not special-cased any more: it is
just a project whose `build_cmd` happens to be `cargo build --release`.

`binstore init --endpoint https://binstore.internal:8080 --group tools`
writes a starting point like this one: `group` and `endpoint` from the flags,
`name` prefilled from the current directory's name (`--name` overrides it),
and commented `version` / `path` / `build_cmd` placeholders to fill in or
uncomment — same refuse-don't-overwrite and mode rules as the other
generators (this file isn't a secret, so it's written world-readable, mode
0644, meant to be committed).

```sh
binstore publish                     # runs build_cmd, then publishes path
binstore publish --no-build          # publishes what is already at path; build_cmd does not run
binstore publish --dry-run           # resolves everything and prints; runs no build, uploads nothing
binstore publish ./some/other/binary # an explicit binary wins over `path` and suppresses the build
```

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

`binstore.toml` is committed, so it names whatever endpoint its author chose.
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
binstore list --group tools --name tlsproxy      # builds, newest first
binstore protect --group tools --name tlsproxy --version 5.0.1 4   # exempt from retention
binstore prune --keep 10 --dry-run
binstore fsck                                     # missing blobs and orphans, changes nothing
```

Pruning removes metadata rows, then deletes objects no row references — but never one younger than
`sweep_grace_secs`, since an upload writes its blob before committing its row. `push` already runs
this after every upload (see the Web UI section), so a manual `prune` mostly matters right after you
lower `keep_per_version` or unprotect something.

## Tests

```sh
cargo test
```

Covers versions and pins, key ordering, storage, HTTP, auth and CSRF, plus regression tests for each
finding from the design review: yank rolls clients backward, sequence numbers are never reused,
the sweep grace period protects in-flight uploads, and builds are immutable.
