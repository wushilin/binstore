//! HTTP client and the local install logic.
//!
//! The update algorithm here is the reason the tool exists, so it is worth
//! stating plainly: move forward normally, and refuse to move backward except
//! in the two cases where backward is what the operator actually meant —
//! the build in use has been yanked or removed, or the pin was edited so that
//! it no longer covers what is installed. Without the first exception, deleting
//! a bad build would freeze precisely the machines running it.

use crate::config::Sidecar;
use crate::model::{Build, Coords, Ident, Pin, Version};
use crate::store::DeletePlan;
use futures::StreamExt;
use std::path::{Path, PathBuf};

/// Process exit codes. These are the contract deploy scripts depend on, so they
/// are defined once, here.
pub mod exit {
    pub const CURRENT: i32 = 0;
    pub const UPDATED: i32 = 10;
    pub const ROLLED_BACK: i32 = 11;
    pub const UNRESOLVED: i32 = 20;
    pub const REFUSED_BACKWARD: i32 = 21;
    pub const NETWORK: i32 = 30;
    pub const AUTH: i32 = 40;
    pub const LOCAL: i32 = 50;
}

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("{0}")]
    Network(String),
    #[error("authentication failed: {0}")]
    Auth(String),
    #[error("{0}")]
    Unresolved(String),
    #[error("{0}")]
    Local(String),
    #[error(
        "refusing to move backward: the pin resolves to {server} but {local} is installed and still valid. Use --build or --previous to move deliberately."
    )]
    RefusedBackward { server: String, local: String },
}

impl ClientError {
    pub fn exit_code(&self) -> i32 {
        match self {
            ClientError::Network(_) => exit::NETWORK,
            ClientError::Auth(_) => exit::AUTH,
            ClientError::Unresolved(_) => exit::UNRESOLVED,
            ClientError::RefusedBackward { .. } => exit::REFUSED_BACKWARD,
            ClientError::Local(_) => exit::LOCAL,
        }
    }
}

type Result<T> = std::result::Result<T, ClientError>;

#[derive(Debug, serde::Deserialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
}

pub struct Client {
    http: reqwest::Client,
    endpoint: String,
    read_token: Option<String>,
    admin: Option<(String, String)>,
}

impl Client {
    pub fn new(
        endpoint: &str,
        read_token: Option<String>,
        admin: Option<(String, String)>,
        tls_skip_verify: bool,
    ) -> Result<Self> {
        let http = reqwest::Client::builder()
            .danger_accept_invalid_certs(tls_skip_verify)
            .build()
            .map_err(|e| ClientError::Local(e.to_string()))?;
        Ok(Client {
            http,
            endpoint: endpoint.trim_end_matches('/').to_string(),
            read_token,
            admin,
        })
    }

    fn request(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        let mut req = self
            .http
            .request(method, format!("{}{}", self.endpoint, path));
        // Admin credentials win when present, since they authorize strictly more.
        if let Some((user, pass)) = &self.admin {
            req = req.basic_auth(user, Some(pass));
        } else if let Some(token) = &self.read_token {
            req = req.bearer_auth(token);
        }
        req
    }

    async fn send(&self, req: reqwest::RequestBuilder) -> Result<reqwest::Response> {
        let resp = req
            .send()
            .await
            .map_err(|e| ClientError::Network(e.to_string()))?;
        let status = resp.status();
        if status.is_success() {
            return Ok(resp);
        }
        let body = resp.text().await.unwrap_or_default();
        let message = serde_json::from_str::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(String::from))
            .unwrap_or(body);
        Err(match status.as_u16() {
            401 | 403 => ClientError::Auth(message),
            404 => ClientError::Unresolved(message),
            _ => ClientError::Network(format!("HTTP {status}: {message}")),
        })
    }

    pub async fn resolve(&self, c: &Coords, pin: &Pin) -> Result<Build> {
        let path = format!(
            "/api/v1/resolve/{}/{}/{}?pin={}",
            c.group, c.name, c.arch, pin
        );
        let resp = self.send(self.request(reqwest::Method::GET, &path)).await?;
        resp.json()
            .await
            .map_err(|e| ClientError::Network(e.to_string()))
    }

    /// Does this exact build still exist and remain unyanked?
    pub async fn exists_unyanked(&self, c: &Coords, v: &Version, seq: u64) -> Result<bool> {
        let pin: Pin = format!("{v}.{seq}")
            .parse()
            .map_err(|_| ClientError::Local("bad build coordinates".into()))?;
        match self.resolve(c, &pin).await {
            Ok(_) => Ok(true),
            Err(ClientError::Unresolved(_)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    pub async fn list_builds(&self, c: &Coords, pin: &Pin) -> Result<Vec<Build>> {
        let path = format!(
            "/api/v1/artifacts/{}/{}/{}/builds?pin={}",
            c.group, c.name, c.arch, pin
        );
        let resp = self.send(self.request(reqwest::Method::GET, &path)).await?;
        resp.json()
            .await
            .map_err(|e| ClientError::Network(e.to_string()))
    }

    pub async fn list_artifacts(&self) -> Result<serde_json::Value> {
        let resp = self
            .send(self.request(reqwest::Method::GET, "/api/v1/artifacts"))
            .await?;
        resp.json()
            .await
            .map_err(|e| ClientError::Network(e.to_string()))
    }

    async fn get_page<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<Page<T>> {
        let resp = self.send(self.request(reqwest::Method::GET, path)).await?;
        resp.json()
            .await
            .map_err(|e| ClientError::Network(e.to_string()))
    }

    pub async fn catalog_groups(&self, limit: usize, cursor: Option<&str>) -> Result<Page<String>> {
        self.get_page(&format!(
            "/api/v1/catalog/groups?limit={limit}{}",
            cursor.map(|c| format!("&cursor={c}")).unwrap_or_default()
        ))
        .await
    }

    pub async fn catalog_artifacts(
        &self,
        group: &Ident,
        limit: usize,
        cursor: Option<&str>,
    ) -> Result<Page<serde_json::Value>> {
        self.get_page(&format!(
            "/api/v1/catalog/groups/{group}/artifacts?limit={limit}{}",
            cursor.map(|c| format!("&cursor={c}")).unwrap_or_default()
        ))
        .await
    }

    pub async fn catalog_versions(
        &self,
        group: &Ident,
        name: &Ident,
        arch: Option<&Ident>,
        limit: usize,
        cursor: Option<&str>,
    ) -> Result<Page<String>> {
        let mut path =
            format!("/api/v1/catalog/groups/{group}/artifacts/{name}/versions?limit={limit}");
        if let Some(a) = arch {
            path.push_str(&format!("&arch={a}"));
        }
        if let Some(c) = cursor {
            path.push_str(&format!("&cursor={c}"));
        }
        self.get_page(&path).await
    }

    pub async fn catalog_builds(
        &self,
        c: &Coords,
        pin: &Pin,
        limit: usize,
        cursor: Option<&str>,
    ) -> Result<Page<Build>> {
        let mut path = format!(
            "/api/v1/catalog/groups/{}/artifacts/{}/{}/builds?limit={limit}&pin={pin}",
            c.group, c.name, c.arch
        );
        if let Some(cur) = cursor {
            path.push_str(&format!("&cursor={cur}"));
        }
        self.get_page(&path).await
    }

    pub async fn plan_delete(&self, c: &Coords, selector: &Pin) -> Result<DeletePlan> {
        let path = format!(
            "/api/v1/delete/{}/{}/{}/{selector}/plan",
            c.group, c.name, c.arch
        );
        let resp = self
            .send(self.request(reqwest::Method::POST, &path))
            .await?;
        resp.json()
            .await
            .map_err(|e| ClientError::Network(e.to_string()))
    }

    pub async fn execute_delete(
        &self,
        c: &Coords,
        selector: &Pin,
        token: &str,
        include_protected: bool,
    ) -> Result<Vec<Build>> {
        let path = format!(
            "/api/v1/delete/{}/{}/{}/{selector}",
            c.group, c.name, c.arch
        );
        let resp =
            self.send(self.request(reqwest::Method::POST, &path).json(
                &serde_json::json!({"token": token, "include_protected": include_protected}),
            ))
            .await?;
        resp.json()
            .await
            .map_err(|e| ClientError::Network(e.to_string()))
    }

    pub async fn push_file(
        &self,
        c: &Coords,
        v: &Version,
        file: &Path,
    ) -> Result<serde_json::Value> {
        let handle = tokio::fs::File::open(file)
            .await
            .map_err(|e| ClientError::Local(format!("reading {}: {e}", file.display())))?;
        let size = handle
            .metadata()
            .await
            .map_err(|e| ClientError::Local(format!("reading {} metadata: {e}", file.display())))?
            .len();
        let body = reqwest::Body::wrap_stream(tokio_util::io::ReaderStream::new(handle));
        let path = format!("/api/v1/artifacts/{}/{}/{}/{}", c.group, c.name, c.arch, v);
        let resp = self
            .send(
                self.request(reqwest::Method::POST, &path)
                    .header(reqwest::header::CONTENT_LENGTH, size)
                    .body(body),
            )
            .await?;
        resp.json()
            .await
            .map_err(|e| ClientError::Network(e.to_string()))
    }

    pub async fn set_flag(
        &self,
        c: &Coords,
        v: &Version,
        seq: u64,
        flag: &str,
        value: bool,
    ) -> Result<Build> {
        let path = format!(
            "/api/v1/artifacts/{}/{}/{}/{}/{}/{}",
            c.group, c.name, c.arch, v, seq, flag
        );
        let resp = self
            .send(
                self.request(reqwest::Method::POST, &path)
                    .json(&serde_json::json!({ "value": value })),
            )
            .await?;
        resp.json()
            .await
            .map_err(|e| ClientError::Network(e.to_string()))
    }

    pub async fn prune(&self, keep: Option<usize>, dry_run: bool) -> Result<serde_json::Value> {
        let mut path = format!("/api/v1/prune?dry_run={dry_run}");
        if let Some(k) = keep {
            path.push_str(&format!("&keep={k}"));
        }
        let resp = self
            .send(self.request(reqwest::Method::POST, &path))
            .await?;
        resp.json()
            .await
            .map_err(|e| ClientError::Network(e.to_string()))
    }

    pub async fn fsck(&self) -> Result<serde_json::Value> {
        let resp = self
            .send(self.request(reqwest::Method::POST, "/api/v1/fsck"))
            .await?;
        resp.json()
            .await
            .map_err(|e| ClientError::Network(e.to_string()))
    }

    /// Download one exact build and install it atomically.
    ///
    /// Resolution and download are separate requests, so the download names the
    /// exact build rather than re-resolving the pin — otherwise a push landing
    /// in between would deliver bytes that do not match the verified checksum.
    pub async fn install(&self, b: &Build, dest: &Path) -> Result<()> {
        let path = format!(
            "/api/v1/download/{}/{}/{}/{}/{}",
            b.group, b.name, b.arch, b.version, b.seq
        );
        let resp = self.send(self.request(reqwest::Method::GET, &path)).await?;

        let dir = dest.parent().unwrap_or(Path::new("."));
        let tmp = dir.join(format!(".binstore.{}.tmp", crate::store::random_suffix()));

        let mut file = tokio::fs::File::create(&tmp)
            .await
            .map_err(|e| ClientError::Local(format!("creating {}: {e}", tmp.display())))?;

        use sha2::{Digest, Sha256};
        use tokio::io::AsyncWriteExt;
        let mut hasher = Sha256::new();
        let mut stream = resp.bytes_stream();
        let mut written: u64 = 0;
        let result: Result<()> = async {
            while let Some(chunk) = stream.next().await {
                let chunk = chunk.map_err(|e| ClientError::Network(e.to_string()))?;
                hasher.update(&chunk);
                written += chunk.len() as u64;
                file.write_all(&chunk)
                    .await
                    .map_err(|e| ClientError::Local(e.to_string()))?;
            }
            file.flush()
                .await
                .map_err(|e| ClientError::Local(e.to_string()))?;
            file.sync_all()
                .await
                .map_err(|e| ClientError::Local(e.to_string()))?;
            Ok(())
        }
        .await;
        drop(file);

        let cleanup = |e: ClientError| {
            let _ = std::fs::remove_file(&tmp);
            e
        };
        result.map_err(cleanup)?;

        // Verify before rename, so a truncated download can never leave a broken
        // executable in place.
        let got = hex::encode(hasher.finalize());
        if got != b.sha256 {
            return Err(cleanup(ClientError::Local(format!(
                "checksum mismatch: expected {}, got {got}",
                b.sha256
            ))));
        }
        if written != b.size {
            return Err(cleanup(ClientError::Local(format!(
                "size mismatch: expected {}, got {written}",
                b.size
            ))));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Keep the destination's mode if it already exists; otherwise this is
            // a binary store, so make it executable.
            let mode = std::fs::metadata(dest)
                .map(|m| m.permissions().mode() & 0o7777)
                .unwrap_or(0o755);
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))
                .map_err(|e| cleanup(ClientError::Local(e.to_string())))?;
        }

        // rename(2) is atomic and safe against a running executable: the running
        // inode stays alive, so the service can be restarted whenever convenient.
        std::fs::rename(&tmp, dest).map_err(|e| {
            cleanup(ClientError::Local(format!(
                "replacing {}: {e}",
                dest.display()
            )))
        })?;
        Ok(())
    }
}

/// Outcome of an update, mapped to the documented exit codes.
#[derive(Debug, PartialEq, Eq)]
pub enum UpdateOutcome {
    AlreadyCurrent {
        id: String,
    },
    Updated {
        from: String,
        to: String,
    },
    RolledBack {
        from: String,
        to: String,
    },
    /// The pin no longer covers what is installed, so the operator changed it
    /// deliberately. Honouring a pin is the whole point of having one.
    Repinned {
        from: String,
        to: String,
    },
}

impl UpdateOutcome {
    pub fn exit_code(&self) -> i32 {
        match self {
            UpdateOutcome::AlreadyCurrent { .. } => exit::CURRENT,
            // A re-pin is an ordinary move as far as a deploy script is
            // concerned: the binary changed, so restart the service.
            UpdateOutcome::Updated { .. } | UpdateOutcome::Repinned { .. } => exit::UPDATED,
            UpdateOutcome::RolledBack { .. } => exit::ROLLED_BACK,
        }
    }
}

/// What the caller knows about the build currently installed.
#[derive(Debug, Clone, Copy)]
pub struct LocalState<'a> {
    pub version: &'a Version,
    pub seq: u64,
    pub sha256: &'a str,
    /// Does this build still exist on the server and remain unyanked? This is
    /// the question that separates a legitimate rollback from a downgrade.
    pub still_valid: bool,
    /// Does the current pin still select this build? When it does not, the pin
    /// was edited, and the move is intentional rather than accidental.
    pub matches_pin: bool,
}

/// Decide what an update should do. Pure, so the interesting rules are testable
/// without a server.
///
/// Ordering of the rules matters:
///
/// 1. Same bytes — nothing to do.
/// 2. Pin no longer covers what is installed — the operator re-pinned; move.
/// 3. Target is newer — ordinary forward update.
/// 4. Installed build is yanked or gone — roll back, even though it is backward.
///    This is the case the design exists for: deleting or yanking a bad build
///    must not freeze the machines running it.
/// 5. Otherwise refuse. With a valid, pin-matching local build the server can
///    only offer something older if something is wrong, so stopping is right.
pub fn decide(
    local: LocalState<'_>,
    target: &Build,
) -> std::result::Result<UpdateOutcome, ClientError> {
    let local_id = format!("{}.{}", local.version, local.seq);
    let target_id = target.full_id();

    if target.sha256 == local.sha256 {
        return Ok(UpdateOutcome::AlreadyCurrent { id: local_id });
    }

    if !local.matches_pin {
        return Ok(UpdateOutcome::Repinned {
            from: local_id,
            to: target_id,
        });
    }

    let forward = (
        target.version.major,
        target.version.minor,
        target.version.patch,
        target.seq,
    ) > (
        local.version.major,
        local.version.minor,
        local.version.patch,
        local.seq,
    );

    if forward {
        return Ok(UpdateOutcome::Updated {
            from: local_id,
            to: target_id,
        });
    }

    if local.still_valid {
        return Err(ClientError::RefusedBackward {
            server: target_id,
            local: local_id,
        });
    }

    Ok(UpdateOutcome::RolledBack {
        from: local_id,
        to: target_id,
    })
}

/// Install or update one artifact, reusing the same rules `update` applies.
///
/// Lives here rather than in `main` so it is reachable from an integration
/// test: this is where a corrupt sidecar is told apart from an absent one, and
/// that distinction is the difference between a first install and a silent
/// downgrade.
pub async fn sync_one(
    client: &Client,
    c: &Coords,
    pin: &Pin,
    target: &Path,
    endpoint: &str,
    dry_run: bool,
) -> Result<UpdateOutcome> {
    let build = client.resolve(c, pin).await?;
    let meta_path = sidecar_path(target);

    let sidecar = match Sidecar::read(&meta_path) {
        Ok(s) => s,
        // A genuinely absent sidecar is a first install: there is nothing to
        // move backward from. Anything else — corrupt, truncated, missing a
        // key, unreadable for permissions — must not be folded into that same
        // case, or `decide` never runs and a bad sidecar next to a binary
        // newer than the pin's target gets silently downgraded and reported
        // as an ordinary update instead of refused.
        Err(crate::config::ConfigError::Io { ref source, .. })
            if source.kind() == std::io::ErrorKind::NotFound =>
        {
            if dry_run {
                return Ok(UpdateOutcome::Updated {
                    from: "(absent)".into(),
                    to: build.full_id(),
                });
            }
            client.install(&build, target).await?;
            Sidecar::from_build(&build, pin.clone(), endpoint.to_string())
                .write(&meta_path)
                .map_err(|e| ClientError::Local(e.to_string()))?;
            return Ok(UpdateOutcome::Updated {
                from: "(absent)".into(),
                to: build.full_id(),
            });
        }
        Err(e) => {
            return Err(ClientError::Local(format!(
                "reading sidecar {}: {e}",
                meta_path.display()
            )));
        }
    };

    let still_valid = client
        .exists_unyanked(c, &sidecar.version, sidecar.build)
        .await?;
    let local = LocalState {
        version: &sidecar.version,
        seq: sidecar.build,
        sha256: &sidecar.sha256,
        still_valid,
        matches_pin: pin.matches(&sidecar.version, sidecar.build),
    };
    let outcome = decide(local, &build)?;

    if !dry_run && !matches!(outcome, UpdateOutcome::AlreadyCurrent { .. }) {
        client.install(&build, target).await?;
        Sidecar::from_build(&build, pin.clone(), endpoint.to_string())
            .write(&meta_path)
            .map_err(|e| ClientError::Local(e.to_string()))?;
    }
    Ok(outcome)
}

/// Where the sidecar for a binary lives.
pub fn sidecar_path(binary: &Path) -> PathBuf {
    Sidecar::path_for(binary)
}

/// One artifact's result during a sync.
#[derive(Debug, PartialEq, Eq)]
pub enum SyncItem {
    Ok(UpdateOutcome),
    Failed(i32),
}

/// Collapse per-artifact results into one exit code, preserving the contract a
/// deploy script already relies on.
///
/// A failure on one artifact does not stop the others, so the code has to say
/// "something failed" without hiding that other things moved.
pub fn aggregate(items: &[SyncItem]) -> i32 {
    let worst_failure = items
        .iter()
        .filter_map(|i| match i {
            SyncItem::Failed(c) => Some(*c),
            SyncItem::Ok(_) => None,
        })
        .max();
    if let Some(code) = worst_failure {
        return code;
    }
    let outcomes = || {
        items.iter().filter_map(|i| match i {
            SyncItem::Ok(o) => Some(o),
            SyncItem::Failed(_) => None,
        })
    };
    if outcomes().any(|o| matches!(o, UpdateOutcome::RolledBack { .. })) {
        return exit::ROLLED_BACK;
    }
    if outcomes().any(|o| {
        matches!(
            o,
            UpdateOutcome::Updated { .. } | UpdateOutcome::Repinned { .. }
        )
    }) {
        return exit::UPDATED;
    }
    exit::CURRENT
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Ident;

    fn build(version: &str, seq: u64, sha: &str) -> Build {
        Build {
            group: Ident::new("tools").unwrap(),
            name: Ident::new("tlsproxy").unwrap(),
            arch: Ident::new("amd64").unwrap(),
            version: version.parse().unwrap(),
            seq,
            build_time_ms: 0,
            size: 1,
            sha256: sha.into(),
            md5: "m".into(),
            protected: false,
            yanked: false,
            uploaded_by: "admin".into(),
        }
    }

    fn v(s: &str) -> Version {
        s.parse().unwrap()
    }

    /// A healthy machine: build still exists, pin still covers it.
    fn local<'a>(version: &'a Version, seq: u64, sha: &'a str) -> LocalState<'a> {
        LocalState {
            version,
            seq,
            sha256: sha,
            still_valid: true,
            matches_pin: true,
        }
    }

    #[test]
    fn identical_checksum_is_already_current() {
        let t = build("5.0.1", 130, "same");
        let got = decide(local(&v("5.0.1"), 130, "same"), &t).unwrap();
        assert_eq!(
            got,
            UpdateOutcome::AlreadyCurrent {
                id: "5.0.1.130".into()
            }
        );
        assert_eq!(got.exit_code(), exit::CURRENT);
    }

    #[test]
    fn newer_build_moves_forward() {
        let t = build("5.0.1", 131, "new");
        let got = decide(local(&v("5.0.1"), 130, "old"), &t).unwrap();
        assert_eq!(got.exit_code(), exit::UPDATED);
    }

    #[test]
    fn newer_version_moves_forward() {
        let t = build("5.0.2", 1, "new");
        let got = decide(local(&v("5.0.1"), 999, "old"), &t).unwrap();
        assert_eq!(got.exit_code(), exit::UPDATED);
    }

    /// The central rule: a yanked build must not strand the machines running it.
    #[test]
    fn yanked_local_build_rolls_backward() {
        let t = build("5.0.1", 129, "good");
        let ver = v("5.0.1");
        let mut l = local(&ver, 130, "bad");
        l.still_valid = false;
        let got = decide(l, &t).unwrap();
        assert_eq!(
            got,
            UpdateOutcome::RolledBack {
                from: "5.0.1.130".into(),
                to: "5.0.1.129".into()
            }
        );
        assert_eq!(got.exit_code(), exit::ROLLED_BACK);
    }

    #[test]
    fn rollback_can_cross_versions() {
        let t = build("5.0.1", 200, "good");
        let ver = v("5.1.0");
        let mut l = local(&ver, 1, "bad");
        l.still_valid = false;
        assert_eq!(decide(l, &t).unwrap().exit_code(), exit::ROLLED_BACK);
    }

    #[test]
    fn already_current_wins_even_when_local_is_yanked() {
        // If the bytes match there is nothing to do, whatever the flags say.
        let t = build("5.0.1", 129, "same");
        let ver = v("5.0.1");
        let mut l = local(&ver, 130, "same");
        l.still_valid = false;
        assert_eq!(decide(l, &t).unwrap().exit_code(), exit::CURRENT);
    }

    /// Editing the pin downward is a deliberate act, so it is honoured rather
    /// than refused. A prune or delete can never produce this state: if the
    /// installed build still exists and the pin still covers it, it is itself a
    /// resolution candidate, so the server cannot offer anything older.
    #[test]
    fn repinning_downward_is_honoured() {
        let t = build("5.0.1", 4, "older-line");
        let ver = v("5.0.2");
        let mut l = local(&ver, 1, "current");
        l.matches_pin = false;
        let got = decide(l, &t).unwrap();
        assert_eq!(
            got,
            UpdateOutcome::Repinned {
                from: "5.0.2.1".into(),
                to: "5.0.1.4".into()
            }
        );
        assert_eq!(got.exit_code(), exit::UPDATED);
    }

    #[test]
    fn repinning_upward_is_also_honoured() {
        let t = build("6.0.0", 1, "new-line");
        let ver = v("5.0.2");
        let mut l = local(&ver, 1, "current");
        l.matches_pin = false;
        assert_eq!(decide(l, &t).unwrap().exit_code(), exit::UPDATED);
    }

    /// The remaining backward case is a genuine "should not happen", so it stops
    /// rather than downgrading silently.
    #[test]
    fn valid_pin_matching_local_refuses_to_move_backward() {
        let t = build("5.0.1", 129, "older");
        let err = decide(local(&v("5.0.1"), 130, "current"), &t).unwrap_err();
        assert_eq!(err.exit_code(), exit::REFUSED_BACKWARD);
    }

    fn upd() -> UpdateOutcome {
        UpdateOutcome::Updated {
            from: "5.0.1.1".into(),
            to: "5.0.1.2".into(),
        }
    }
    fn back() -> UpdateOutcome {
        UpdateOutcome::RolledBack {
            from: "5.0.1.2".into(),
            to: "5.0.1.1".into(),
        }
    }
    fn cur() -> UpdateOutcome {
        UpdateOutcome::AlreadyCurrent {
            id: "5.0.1.1".into(),
        }
    }

    #[test]
    fn aggregate_is_zero_only_when_everything_was_current() {
        assert_eq!(aggregate(&[]), 0);
        assert_eq!(aggregate(&[SyncItem::Ok(cur()), SyncItem::Ok(cur())]), 0);
    }

    #[test]
    fn aggregate_reports_a_change_so_the_deploy_script_restarts() {
        assert_eq!(
            aggregate(&[SyncItem::Ok(cur()), SyncItem::Ok(upd())]),
            exit::UPDATED
        );
    }

    #[test]
    fn a_rollback_outranks_an_update() {
        assert_eq!(
            aggregate(&[SyncItem::Ok(upd()), SyncItem::Ok(back())]),
            exit::ROLLED_BACK,
            "a rollback is the more alarming event and both mean restart"
        );
    }

    #[test]
    fn any_failure_outranks_every_success_and_the_worst_one_wins() {
        let items = [
            SyncItem::Ok(upd()),
            SyncItem::Failed(exit::NETWORK),
            SyncItem::Failed(exit::LOCAL),
        ];
        assert_eq!(
            aggregate(&items),
            exit::LOCAL,
            "the numerically largest failure is the most actionable"
        );
    }

    #[test]
    fn a_repin_counts_as_an_ordinary_change() {
        let items = [SyncItem::Ok(UpdateOutcome::Repinned {
            from: "5.0.1.1".into(),
            to: "6.0.0.1".into(),
        })];
        assert_eq!(aggregate(&items), exit::UPDATED);
    }
}
