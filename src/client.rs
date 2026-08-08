//! HTTP client and the local install logic.
//!
//! The update algorithm here is the reason the tool exists, so it is worth
//! stating plainly: move forward normally, refuse to move backward, and make
//! exactly one exception — when the build in use has been yanked or removed.
//! Without that exception, deleting a bad build would freeze precisely the
//! machines running it.

use crate::config::Sidecar;
use crate::model::{Build, Coords, Pin, Version};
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
    #[error("refusing to move backward: server has {server}, local is {local}. Newer builds were deleted; use --build to move deliberately.")]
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
        let mut req = self.http.request(method, format!("{}{}", self.endpoint, path));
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

    pub async fn push_file(
        &self,
        c: &Coords,
        v: &Version,
        file: &Path,
    ) -> Result<serde_json::Value> {
        let bytes = tokio::fs::read(file)
            .await
            .map_err(|e| ClientError::Local(format!("reading {}: {e}", file.display())))?;
        let path = format!(
            "/api/v1/artifacts/{}/{}/{}/{}",
            c.group, c.name, c.arch, v
        );
        let resp = self
            .send(self.request(reqwest::Method::POST, &path).body(bytes))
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
        let resp = self.send(self.request(reqwest::Method::POST, &path)).await?;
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
        std::fs::rename(&tmp, dest)
            .map_err(|e| cleanup(ClientError::Local(format!("replacing {}: {e}", dest.display()))))?;
        Ok(())
    }
}

/// Outcome of an update, mapped to the documented exit codes.
#[derive(Debug, PartialEq, Eq)]
pub enum UpdateOutcome {
    AlreadyCurrent { id: String },
    Updated { from: String, to: String },
    RolledBack { from: String, to: String },
}

impl UpdateOutcome {
    pub fn exit_code(&self) -> i32 {
        match self {
            UpdateOutcome::AlreadyCurrent { .. } => exit::CURRENT,
            UpdateOutcome::Updated { .. } => exit::UPDATED,
            UpdateOutcome::RolledBack { .. } => exit::ROLLED_BACK,
        }
    }
}

/// Decide what an update should do. Pure, so the interesting rules are testable
/// without a server.
///
/// `local_still_valid` answers "does the build we are running still exist and
/// remain unyanked?" — the single question that distinguishes a legitimate
/// rollback from a downgrade we must refuse.
pub fn decide(
    local_version: &Version,
    local_seq: u64,
    local_sha: &str,
    target: &Build,
    local_still_valid: bool,
) -> std::result::Result<UpdateOutcome, ClientError> {
    let local_id = format!("{local_version}.{local_seq}");
    let target_id = target.full_id();

    if target.sha256 == local_sha {
        return Ok(UpdateOutcome::AlreadyCurrent { id: local_id });
    }

    let forward = (
        target.version.major,
        target.version.minor,
        target.version.patch,
        target.seq,
    ) > (
        local_version.major,
        local_version.minor,
        local_version.patch,
        local_seq,
    );

    if forward {
        return Ok(UpdateOutcome::Updated {
            from: local_id,
            to: target_id,
        });
    }

    if local_still_valid {
        // Newer builds were deleted but ours is fine. Downgrading silently would
        // be worse than stopping.
        return Err(ClientError::RefusedBackward {
            server: target_id,
            local: local_id,
        });
    }

    // Ours was yanked or pruned: this is the case the whole design exists for.
    Ok(UpdateOutcome::RolledBack {
        from: local_id,
        to: target_id,
    })
}

/// Where the sidecar for a binary lives.
pub fn sidecar_path(binary: &Path) -> PathBuf {
    Sidecar::path_for(binary)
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

    #[test]
    fn identical_checksum_is_already_current() {
        let t = build("5.0.1", 130, "same");
        let got = decide(&v("5.0.1"), 130, "same", &t, true).unwrap();
        assert_eq!(got, UpdateOutcome::AlreadyCurrent { id: "5.0.1.130".into() });
        assert_eq!(got.exit_code(), exit::CURRENT);
    }

    #[test]
    fn newer_build_moves_forward() {
        let t = build("5.0.1", 131, "new");
        let got = decide(&v("5.0.1"), 130, "old", &t, true).unwrap();
        assert_eq!(got.exit_code(), exit::UPDATED);
    }

    #[test]
    fn newer_version_moves_forward() {
        let t = build("5.0.2", 1, "new");
        let got = decide(&v("5.0.1"), 999, "old", &t, true).unwrap();
        assert_eq!(got.exit_code(), exit::UPDATED);
    }

    /// The central rule: a yanked build must not strand the machines running it.
    #[test]
    fn yanked_local_build_rolls_backward() {
        let t = build("5.0.1", 129, "good");
        let got = decide(&v("5.0.1"), 130, "bad", &t, false).unwrap();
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
    fn healthy_local_build_refuses_to_move_backward() {
        let t = build("5.0.1", 129, "older");
        let err = decide(&v("5.0.1"), 130, "current", &t, true).unwrap_err();
        assert_eq!(err.exit_code(), exit::REFUSED_BACKWARD);
    }

    #[test]
    fn rollback_can_cross_versions() {
        let t = build("5.0.1", 200, "good");
        let got = decide(&v("5.1.0"), 1, "bad", &t, false).unwrap();
        assert_eq!(got.exit_code(), exit::ROLLED_BACK);
    }

    #[test]
    fn already_current_wins_even_when_local_is_yanked() {
        // If the bytes match there is nothing to do, whatever the flags say.
        let t = build("5.0.1", 129, "same");
        let got = decide(&v("5.0.1"), 130, "same", &t, false).unwrap();
        assert_eq!(got.exit_code(), exit::CURRENT);
    }
}
