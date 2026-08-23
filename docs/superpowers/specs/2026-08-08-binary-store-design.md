# Binary Store — Design

**Date:** 2026-08-08
**Status:** Approved for planning

## 1. Problem

Deploying a binary to a small fleet during a bug-fixing session is disproportionately painful. The
binary changes many times an hour, but none of those changes deserve a version bump or a GitHub
release. The usual workarounds are all bad: minting `0.2.1-debug3` pollutes the version space,
`scp` in a loop has no record of what landed where, and a full artifact repository (Nexus,
Artifactory) is a service to operate for an audience of one.

The gap is narrow and specific: **a version tag that can accumulate many builds, and a client that
can ask "is there a newer build of the version I'm pinned to?"** Everything else in this design
exists to support that question.

Target scale: ~5 servers, binaries in the tens of megabytes, many pushes per day to one version tag,
administered by one person.

## 2. Non-goals

- Not a general-purpose artifact repository. No Maven/npm/OCI protocol compatibility.
- Not a deployment agent. It never restarts services or knows about systemd.
- Not multi-tenant. One admin, one read credential.
- No high availability. SlateDB is single-writer; exactly one server instance runs.
- No fleet inventory. The server does not track which machine runs which build.

## 3. Architecture

A single Rust binary, `binstore`, with subcommands. `binstore serve` runs the axum server;
`binstore push|get|update|list` is the client. Shipping one artifact means the store can hold its
own binary and update itself, and a fresh machine needs nothing installed to bootstrap — `curl`
suffices.

Local configuration has conventional defaults: `binstore serve` reads `server.toml`, while
`binstore client publish|pull` reads `remote.toml` and `meta.toml`. `remote.toml` supplies endpoint
credentials; `meta.toml` supplies artifact metadata. `-s`, `-r`, and `-m` override those paths. The
original top-level `publish` and `sync` commands remain compatible for existing automation.

```
┌─────────────┐  curl / CLI / browser   ┌──────────────────┐
│ 5 servers   │ ──────────────────────► │ binstore serve   │
│ shell+curl  │                         │ (axum, single    │
└─────────────┘                         │  writer)         │
┌─────────────┐                         └────────┬─────────┘
│ browser UI  │ ──────────────────────►          │
└─────────────┘                                  ▼
                                    ┌────────────────────────┐
                                    │ S3-compatible bucket   │
                                    │  <prefix>/slatedb/     │ ← metadata
                                    │  <prefix>/objects/<sha>│ ← blobs
                                    └────────────────────────┘
```

Both halves go through the Arrow `object_store` crate — which SlateDB is itself built on — so there
is one set of credentials, one connection pool, and one place where `tls_skip_verify` is configured.

**Blobs never enter the LSM tree.** SlateDB is an LSM store over object storage: a value passes
through WAL → memtable → SST and is rewritten by every compaction it participates in, and there is
no streaming or range read of a partial value. A 30 MB binary would be rewritten repeatedly and
would have to be buffered whole in memory on both read and write. Metadata goes in SlateDB, where
ordered key prefixes make version and build lookup a cheap range scan; bytes go in plain objects.

**Recovery property.** `objects/` holds immutable content-addressed blobs. If SlateDB were lost or
corrupted, every binary is still present and intact — the catalog is lost, not the artifacts.

**Single writer.** The server takes the SlateDB write lock at startup and refuses to start if
another instance holds it, rather than risking two writers on one prefix.

## 4. Storage layout

```
<bucket>/<prefix>/
    slatedb/            SlateDB owns this subtree entirely; never hand-edited
    objects/<sha256>    immutable blobs, flat namespace, content-addressed
```

`<prefix>` is a store namespace, so one bucket can host independent stores (`prod/`, `staging/`,
`scratch/`) without interference.

## 5. Data model

### 5.1 Keys

One metadata row per build:

```
art/{group}/{name}/{arch}/{major}.{minor}.{patch}/{seq}
```

Every numeric component is zero-padded to 10 decimal digits, so byte order matches numeric order and
`5.0.10` sorts above `5.0.9`. Pin resolution is a prefix range scan.

A monotonic sequence allocator, never decremented and never touched by delete or prune:

```
seqmax/{group}/{name}/{arch}/{major}.{minor}.{patch}  →  u64
```

**Identifier validation is a correctness requirement, not hygiene.** `group`, `name`, and `arch`
must match `[A-Za-z0-9._-]{1,64}`. A `/` in any of them would forge key structure and let one
artifact's rows masquerade as another's. Rejected at the API boundary with 400.

### 5.2 Values

Row value is JSON:

```json
{
  "group": "tools", "name": "tlsproxy", "arch": "amd64",
  "version": "5.0.1", "seq": 131,
  "build_time_ms": 1786312987412,
  "size": 31457280,
  "sha256": "…", "md5": "…",
  "protected": false, "yanked": false,
  "uploaded_by": "admin"
}
```

### 5.3 Ordering and display

`build_time_ms` is **assigned by the server at push time**, not supplied by the pusher. It records
when the build entered the store, which is the fact an operator actually reasons about ("the one I
pushed ten minutes ago"), and it cannot be forged or skewed by a client with a bad clock.

`seq` is the ordering key: unambiguous, clock-independent, and the basis for "is there something
newer." Ordering never depends on `build_time_ms`, so even a badly wrong server clock cannot
reorder builds. `build_time_ms` is the *human* field — listings lead with absolute time plus relative age
(`2026-08-08 14:23:07.412  (3m ago)`) and carry `seq` in a narrow trailing column, consulted only
when naming a specific build. Rollback offers `--previous` so the common case needs no number.

Scan results are sorted in memory rather than relying on reverse iteration; at this scale (tens of
versions, ≤N builds each) the cost is irrelevant and it removes a dependency on SlateDB iterator
capabilities.

## 6. Versions and pins

**A version is exactly three numeric components** (`major.minor.patch`). Anything else — `1.0.0-rc1`,
`5.0`, `v2.1.3` — is rejected at upload with a clear error. Fixing the component count removes the
ambiguity where `5`, `5.0`, and `5.0.0` would otherwise be three spellings of one version.

**A pin is one to four numeric components**, interpreted as a prefix over `major.minor.patch.seq`:

| Pin | Resolves to |
|---|---|
| *(empty)* | newest build of the newest version, any major |
| `5` | newest build of the newest `5.x.y` |
| `5.0` | newest build of the newest `5.0.y` |
| `5.0.1` | newest build of exactly `5.0.1` |
| `5.0.1.124` | exactly build 124 of `5.0.1` — frozen |

Comparison is numeric per component. **Yanked builds are never selected by pin resolution.** An
exact four-component pin is the one case that cannot fall back: it names a single build, so if that
build is yanked there is nothing else it could legally resolve to. The client fails with exit 20 and
leaves the binary untouched rather than violating an explicit freeze. Automatic rollback (§7.2)
applies only to pins of one to three components.

Enforcing numeric versions is what makes the suffix hack unnecessary: the reason people mint
`0.2.1-debug3` is that they have no other way to say "same version, newer build," which is precisely
what `seq` provides.

## 7. Build lifecycle

### 7.1 Push

1. Validate identifiers and version format.
2. Stream the body, hashing SHA-256 and MD5 as it goes.
3. If `objects/<sha256>` already exists, skip the upload entirely — an identical rebuild costs
   nothing and dedups across versions and artifacts.
4. Under the server's mutation gate, promote the staged object into `objects/`.
5. Allocate `seq` and atomically write both `seqmax/…` and the metadata row in one SlateDB batch.
   The gate serializes concurrent HTTP handlers; SlateDB's single-writer lock alone only excludes a
   second process. A failed upload therefore consumes no number and concurrent pushes cannot share one.
6. Apply retention (§7.3).

Response: `{seq, sha256, size, deduped}`.

**Builds are immutable.** Re-pushing identical coordinates creates a *new build*, never modifies an
existing one. The only mutable fields are `protected` and `yanked`.

### 7.2 Yank — the bug-fixing verb

Deleting a bad build cannot fix a fleet, and this is the central operational insight of the design.
If build 130 is broken and gets deleted, the newest build becomes 129 — but every machine is
recorded at 130, and a rule of "never move backward" freezes exactly the machines running the bad
binary. Deletion propagates to nobody.

So bad builds are **yanked**, not deleted:

- The metadata row and the bytes remain; the row is flagged `yanked: true`.
- Pin resolution never selects a yanked build.
- A client whose *current* build is yanked moves to the newest non-yanked build **even if that is a
  lower sequence**, and reports it loudly: `build 5.0.1.130 was yanked, rolling back to 5.0.1.129`.
- Clients already on 129 are unaffected and do nothing.
- Clients pinned to an exact four-component build have no fallback and fail loudly instead (§6).

Push a fix as 131 and the fleet converges forward; yank when there is no fix yet and it falls back.
Unyank is available for a mistaken yank.

`DELETE` remains in the API for genuine cleanup, but yank is the verb for a bad build, and it is the
most prominent action in the web UI.

### 7.3 Retention and pruning

Automatic: keep the last **N** builds per `(group, name, arch, version)` — arch included, since
amd64 and arm64 are genuinely different binaries and each keeps N. Default N = 20. Push #N+1 removes
the oldest row. `protected` builds are exempt and do not count against N.

Manual: `POST /api/v1/prune?keep=N&dry_run=`, and per-build delete from CLI or UI.

**Blob sweep is mark-and-sweep with a grace period.** After metadata rows are deleted, remaining rows
are scanned to build the live hash set, and unreferenced objects are deleted — but *only those whose
last-modified is older than `sweep_grace_secs` (default 3600)*.

Uploads stream into `staging/`, outside the sweep namespace. Promotion, metadata commit, and sweep
share the server's mutation gate, so prune cannot observe a final object in the interval before its
row commits. The grace period remains useful for crash remnants, abandoned staging objects, and
operational recovery; stale objects in both namespaces are collected after it expires.

Mark-and-sweep is preferred over maintained refcounts because it cannot drift out of sync, and the
same scan powers `fsck`.

### 7.4 Consequence: pins can be pruned away

An exact pin (`5.0.1.124`) can be removed by retention. The client must **fail loudly** — "pinned
build 5.0.1.124 no longer exists on server", nonzero exit, local binary untouched. It must never
silently resolve to something else; a pin that quietly moves is worse than a pin that breaks. A
generous N plus `protect` covers deliberately-preserved known-good builds.

## 8. HTTP API

### 8.1 Auth

Two credentials, both usable from `curl`:

- **Read** — `Authorization: Bearer <read_token>`. GET endpoints only.
- **Admin** — HTTP Basic (`curl -u admin:pass`) from the CLI, or an HttpOnly `SameSite=Strict`
  session cookie from the browser, obtained at a login form. Password stored argon2-hashed.

The web UI is built strictly on these same endpoints — no private backdoor routes — so the UI and
CLI cannot drift apart. All mutating browser requests carry a CSRF token.

### 8.2 Read endpoints

```
GET /api/v1/artifacts                                     groups and names
GET /api/v1/artifacts/{group}/{name}                      arches and versions
GET /api/v1/artifacts/{group}/{name}/{arch}/builds?pin=   builds, newest first
GET /api/v1/resolve/{group}/{name}/{arch}?pin=5.0.1       one build's metadata
GET /api/v1/download/{group}/{name}/{arch}?pin=5.0.1      bytes, pin-resolved
GET /api/v1/download/{group}/{name}/{arch}/{ver}/{seq}    bytes, exact build
GET /client.sh                                            reference shell client
```

`/client.sh` requires the read token like everything else — a machine bootstrapping needs that token
regardless, so nothing is gained by leaving it open. The login page and UI assets are the only
unauthenticated routes.

`resolve` accepts `?format=env`, returning `key=value` lines — the sidecar format verbatim — so a
shell client never needs `jq`.

Downloads stream through the server rather than redirecting to presigned URLs, so machines need
neither bucket reachability nor their own object-store credentials.

### 8.3 Write endpoints (admin)

```
POST   /api/v1/artifacts/{group}/{name}/{arch}/{version}      new build
DELETE /api/v1/artifacts/{group}/{name}/{arch}/{version}/{seq}
DELETE /api/v1/artifacts/{group}/{name}/{arch}/{version}      all builds of a version
POST   /api/v1/artifacts/.../{seq}/yank      {yanked:    bool}
POST   /api/v1/artifacts/.../{seq}/protect   {protected: bool}
POST   /api/v1/prune?keep=N&dry_run=true
POST   /api/v1/fsck
```

Upload streams to object storage; the full body is never buffered in memory.

## 9. Client contract

### 9.1 Files

| File | Owner | Contents |
|---|---|---|
| `/etc/binstore/config` (0600) | operator | `endpoint`, `read_token`, `tls_skip_verify` |
| `<binary>.meta` | tool writes; operator may edit `pin=` | pin + provenance |
| `<binary>` | tool | the executable |

Credentials never go in the sidecar: the tool rewrites the sidecar on every update, the sidecar is
designed to travel with the binary, and the endpoint is per-host while the sidecar is per-artifact.

Both files are `key=value` so a shell client can `source` them directly.

```
group=tools
name=tlsproxy
arch=amd64
version=5.0.1
build=131
build_time=2026-08-08T14:23:07.412Z
sha256=…
md5=…
size=31457280
pin=5.0
source=https://binstore.internal:8080
```

### 9.2 Commands

- **`binstore get`** — first install. Explicit `--group --name --arch --pin -o <path>`. Creates the
  binary and its sidecar. Idempotent: re-running compares SHA-256 and does nothing if identical.
- **`binstore update <path>`** — no arguments beyond the path. Reads the sidecar for coordinates and
  pin, reads the host config for endpoint and token, resolves, and updates if warranted.
- **`binstore list`**, **`binstore push`**, **`binstore yank`**, **`binstore protect`**,
  **`binstore prune`**, **`binstore fsck`**.
- **`binstore client -r <remote> -m <meta> publish`** — publish using explicitly selected local
  credential and metadata files.
- **`binstore client -r <remote> -m <meta> pull`** — install/update all installable manifest entries;
  behavior and exit codes are identical to `binstore sync`.

`--build N` and `--previous` override the pin for deliberate movement.

### 9.3 Update algorithm

Rule order matters:

1. Resolve the pin server-side. If it resolves to nothing, stop (exit 20) and leave the binary alone.
2. If SHA-256 matches what is on disk, exit 0 without downloading.
3. **If the pin no longer covers the installed build**, the operator edited the pin, so honour it and
   move in whichever direction it points (exit 10). Honouring a pin is the point of having one.
4. If the target is newer, move forward (exit 10).
5. If the installed build has been yanked or removed, **move backward** to the newest non-yanked
   build (exit 11) and say so loudly.
6. Otherwise refuse (exit 21) rather than downgrade silently.

Step 6 is a genuine safety net rather than a common path, and it is worth being precise about why.
If the installed build still exists, is unyanked, and still matches the pin, then it is itself a
resolution candidate — so the server *cannot* offer anything older. Pruning and deletion therefore
never reach step 6: they either leave the installed build alone (step 2), remove something newer
(step 4 is unaffected), or remove the installed build itself (step 5). What actually reaches step 6
is a state that should not arise, which is exactly what a safety net is for.

Downloads use the **exact build coordinates** rather than re-resolving the pin, so a push landing
between resolution and download cannot deliver bytes that differ from the verified checksum.

Installation writes to a temp file **in the destination directory**, verifies SHA-256 and length,
`fsync`s, sets the mode, then `rename()`s over the target.

`rename()` is atomic and safe against a running executable — Linux keeps the running inode alive, so
the file is replaced now and the service restarts whenever convenient. Verify-then-rename means a
truncated or corrupted download can never leave a broken executable in place.

### 9.4 Exit codes

| Code | Meaning |
|---|---|
| 0 | already current |
| 10 | updated (including a deliberate re-pin in either direction) |
| 11 | rolled back — the installed build was yanked or removed |
| 20 | pin resolves to nothing, or a pinned build no longer exists |
| 21 | refusing to move backward — see step 6 above |
| 30 | network or server error |
| 40 | auth error |
| 50 | local error (checksum mismatch, disk, permissions) |

Composable without the tool knowing anything about service management:

```sh
binstore update /usr/local/bin/tlsproxy
case $? in
  0)     ;;                                    # nothing to do
  10|11) systemctl restart tlsproxy ;;         # binary changed, either direction
  *)     echo "binstore update failed" >&2; exit 1 ;;
esac
```

`client.sh` uses this `case` form rather than an `&&`/`||` chain, which is fragile about `$?`.

## 10. Web UI

Server-rendered HTML on the same API, session cookie plus CSRF. Pages:

- `/login`
- `/` — artifacts, grouped
- `/a/{group}/{name}` — arches and versions
- `/a/{group}/{name}/{arch}/{version}` — builds table: build time (absolute + relative) first, then
  size, short SHA-256, flags, and actions; `seq` in a trailing column
- upload form (streamed multipart)

Actions: upload, yank/unyank, protect/unprotect, delete, prune. **There is no edit form** — builds
are immutable, and the UI must not imply otherwise. Destructive actions require confirmation naming
the exact build.

## 11. Error handling

| Condition | Behavior |
|---|---|
| Non-numeric or non-3-component version | 400 at upload |
| Identifier fails charset check | 400 |
| Pin resolves to nothing | 404, client exits 20, binary untouched |
| Pinned build yanked, no alternative | client exits 20, binary untouched |
| Post-download checksum mismatch | temp discarded, exit 50, target never touched |
| Second writer detected | server refuses to start |
| Row references a missing object | 500 on download; `fsck` reports it |

## 12. Testing

**Unit** — version parse and validation; pin resolution across all five specificities including
yank exclusion; key encoding round-trip; a property test asserting byte order matches numeric order
across random version triples.

**Integration** — real SlateDB over an in-memory or local-filesystem `object_store`, exercising
push/get/update/prune/yank end to end.

**Regression tests, one per self-review finding** — these encode the reasoning above and must not be
dropped:

1. A client on a yanked build rolls *backward* to the newest non-yanked build.
2. Sequence numbers are never reused: delete every build of a version, push again, assert the new
   `seq` exceeds the deleted maximum.
3. A blob written within the grace period survives a concurrent prune that sees no reference to it.
4. No endpoint mutates an existing build's bytes, version, or sequence.

**Client contract** — sidecar round-trip; `rename()` over a running executable; checksum mismatch
aborts leaving the target byte-identical; exec bit preserved.

## 13. Configuration reference

Server (`binstore.toml`):

```toml
[store]
endpoint = "https://minio.internal:9000"
bucket   = "artifacts"
prefix   = "prod"
access_key = "…"
secret_key = "…"
region   = "us-east-1"
tls_skip_verify = false

[server]
listen = "0.0.0.0:8080"

[auth]
read_token = "…"
admin_user = "admin"
admin_password_hash = "$argon2id$…"
session_secret = "…"

[retention]
keep_per_version = 20
sweep_grace_secs = 3600
```

Client (`/etc/binstore/config`, mode 0600, shell-sourceable):

```
endpoint=https://binstore.internal:8080
read_token=…
tls_skip_verify=false
```

## 14. Implementation order

Three phases, each independently useful, so the tool is usable before the UI exists:

1. **Store core + REST** — `object_store` config, SlateDB wiring, key encoding, version and pin
   resolution, push/resolve/download, retention and sweep, read + admin auth. Testable entirely
   through HTTP.
2. **CLI + `client.sh`** — `get`, `update`, `push`, `list`, `yank`, `protect`, the sidecar format,
   atomic replace, exit codes. At the end of this phase the original problem is solved.
3. **Web UI** — login, CSRF, browse pages, streamed upload form, yank/protect/delete/prune actions.
   Strictly on top of phase 1's endpoints.

## 15. Deferred

- Central `/etc/binstore/artifacts.conf` manifest plus `binstore sync` for managing many binaries per
  host. The sidecar design grows into this without rework; unnecessary at 5 servers.
- Presigned-URL downloads to offload bandwidth from the server.
- Named users with roles and an audit trail — the move if this ever becomes a shared team repo.
