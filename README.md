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

## Run the server

```sh
./binstore hash-password 'your-admin-password'    # paste the result into the config
```

`binstore.toml`:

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
admin_password_hash = "$argon2id$..."      # from hash-password

[retention]
keep_per_version = 20            # per (group, name, arch, version); protected builds are exempt
sweep_grace_secs = 3600          # never collect a blob younger than this
```

```sh
./binstore serve --server-config binstore.toml
```

Exactly one server may run against a prefix — SlateDB is single-writer.

## Client setup

`/etc/binstore/config`, mode 0600. It is `key=value` so a shell script can `source` it:

```
endpoint=https://binstore.internal:8080
read_token=a-long-random-string
tls_skip_verify=false
# only needed for push/yank/protect/prune:
admin_user=admin
admin_password=your-admin-password
```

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

## Yank, don't delete

Deleting a bad build cannot fix a fleet. Delete build 130 and the newest becomes 129, but every
machine is recorded at 130 and the never-move-backward rule freezes exactly the machines running the
bad binary. Yanking keeps the row and the bytes, removes it from pin resolution, and lets clients on
it roll back on their own. `delete` still exists for real cleanup.

## Web UI

Browse to the server root and sign in with the admin credentials: artifacts, builds (build time
first, sequence trailing), upload, yank/unyank, keep/unkeep, delete, prune. There is no edit form —
builds are immutable, and re-pushing a version creates a new build.

## Administration

```sh
binstore list --group tools --name tlsproxy      # builds, newest first
binstore protect --group tools --name tlsproxy --version 5.0.1 4   # exempt from retention
binstore prune --keep 10 --dry-run
binstore fsck                                     # missing blobs and orphans, changes nothing
```

Pruning removes metadata rows, then deletes objects no row references — but never one younger than
`sweep_grace_secs`, since an upload writes its blob before committing its row.

## Tests

```sh
cargo test
```

Covers versions and pins, key ordering, storage, HTTP, auth and CSRF, plus regression tests for each
finding from the design review: yank rolls clients backward, sequence numbers are never reused,
the sweep grace period protects in-flight uploads, and builds are immutable.
