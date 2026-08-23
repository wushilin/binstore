//! Storage layer: SlateDB for metadata, content-addressed objects for bytes.
//!
//! Blobs deliberately never enter the LSM tree. SlateDB rewrites values during
//! compaction and offers no partial-value reads, so a 30 MB binary would be
//! rewritten repeatedly and buffered whole in memory. Metadata goes in SlateDB,
//! where ordered key prefixes make pin resolution a cheap range scan; bytes go
//! in plain objects keyed by their SHA-256.

use crate::config::{RetentionConfig, StoreConfig};
use crate::keys;
use crate::model::{Build, Coords, Pin, Version};
use bytes::Bytes;
use futures::{Stream, StreamExt};
use md5::Md5;
use object_store::aws::AmazonS3Builder;
use object_store::path::Path as OsPath;
use object_store::{ClientOptions, ObjectStore, ObjectStoreExt, PutPayload, WriteMultipart};
use sha2::{Digest, Sha256};
use slatedb::{Db, DbBuilder, WriteBatch};
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("slatedb: {0}")]
    Db(#[from] slatedb::Error),
    #[error("object store: {0}")]
    Object(#[from] object_store::Error),
    #[error("reading upload body: {0}")]
    Body(String),
    #[error("corrupt metadata at {key}: {source}")]
    Corrupt {
        key: String,
        #[source]
        source: serde_json::Error,
    },
    #[error("build {0} not found")]
    NotFound(String),
    #[error("delete plan is stale; preview the selector again")]
    StalePlan,
    #[error("delete selection contains {0} protected build(s); retry with include_protected")]
    Protected(usize),
    #[error("object {sha256} is missing for build {build}")]
    MissingObject { sha256: String, build: String },
    #[error("configuring object store: {0}")]
    Config(String),
}

/// What a push did. `deduped` means the bytes were already present, so an
/// identical rebuild cost nothing.
#[derive(Debug, Clone, serde::Serialize)]
pub struct PushOutcome {
    pub build: Build,
    pub deduped: bool,
    /// Builds removed by retention as a result of this push.
    pub pruned: Vec<String>,
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct SweepReport {
    pub deleted: Vec<String>,
    /// Abandoned upload staging objects removed outside the grace window.
    pub deleted_staging: Vec<String>,
    /// Unreferenced but still inside the grace window, so left alone.
    pub skipped_young: usize,
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct FsckReport {
    /// Rows whose blob is absent — the store is damaged.
    pub missing_objects: Vec<String>,
    /// Objects no row references, at any age.
    pub orphan_objects: Vec<String>,
    pub rows: usize,
    pub objects: usize,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DeletePlan {
    pub selector: String,
    pub builds: Vec<Build>,
    pub protected: usize,
    pub token: String,
}

pub struct Store {
    db: Arc<Db>,
    os: Arc<dyn ObjectStore>,
    prefix: String,
    pub retention: RetentionConfig,
    /// Serializes the short metadata/promotion phase of mutations. Upload bodies
    /// are written to isolated staging objects before this lock is taken.
    mutation: tokio::sync::Mutex<()>,
}

/// Join a store prefix with a path segment, tolerating an empty prefix.
fn join(prefix: &str, rest: &str) -> String {
    if prefix.is_empty() {
        rest.to_string()
    } else {
        format!("{}/{}", prefix.trim_matches('/'), rest)
    }
}

impl Store {
    /// Build the shared `ObjectStore` for both SlateDB and blob writes — one set
    /// of credentials, one connection pool, one place TLS options are set.
    pub fn object_store(cfg: &StoreConfig) -> Result<Arc<dyn ObjectStore>, StoreError> {
        let mut client = ClientOptions::default();
        if cfg.tls_skip_verify {
            client = client.with_allow_invalid_certificates(true);
        }
        let s3 = AmazonS3Builder::new()
            .with_endpoint(&cfg.endpoint)
            .with_bucket_name(&cfg.bucket)
            .with_access_key_id(&cfg.access_key)
            .with_secret_access_key(&cfg.secret_key)
            .with_region(&cfg.region)
            .with_virtual_hosted_style_request(!cfg.path_style)
            .with_allow_http(cfg.endpoint.starts_with("http://"))
            .with_client_options(client)
            .build()
            .map_err(|e| StoreError::Config(e.to_string()))?;
        Ok(Arc::new(s3))
    }

    pub async fn open(
        os: Arc<dyn ObjectStore>,
        prefix: &str,
        retention: RetentionConfig,
    ) -> Result<Self, StoreError> {
        Self::open_with_poll_interval(os, prefix, retention, 60).await
    }

    pub async fn open_with_poll_interval(
        os: Arc<dyn ObjectStore>,
        prefix: &str,
        retention: RetentionConfig,
        poll_interval_secs: u64,
    ) -> Result<Self, StoreError> {
        let db_path = OsPath::from(join(prefix, "slatedb"));
        let interval = std::time::Duration::from_secs(poll_interval_secs.max(1));
        let mut settings = slatedb::Settings {
            manifest_poll_interval: interval,
            ..Default::default()
        };
        if let Some(compactor) = &mut settings.compactor_options {
            compactor.poll_interval = interval;
            if let Some(worker) = &mut compactor.worker {
                worker.compactions_poll_interval = interval;
            }
        }
        let db = DbBuilder::new(db_path, os.clone())
            .with_settings(settings)
            .build()
            .await?;
        Ok(Store {
            db: Arc::new(db),
            os,
            prefix: prefix.to_string(),
            retention,
            mutation: tokio::sync::Mutex::new(()),
        })
    }

    pub async fn close(&self) -> Result<(), StoreError> {
        self.db.flush().await?;
        Ok(())
    }

    fn object_path(&self, sha256: &str) -> OsPath {
        OsPath::from(join(&self.prefix, &format!("objects/{sha256}")))
    }

    /// Staging lives outside `objects/` so the sweep never has to reason about
    /// half-written uploads at all.
    fn staging_path(&self, id: &str) -> OsPath {
        OsPath::from(join(&self.prefix, &format!("staging/{id}")))
    }

    fn objects_prefix(&self) -> OsPath {
        OsPath::from(join(&self.prefix, "objects"))
    }

    fn staging_prefix(&self) -> OsPath {
        OsPath::from(join(&self.prefix, "staging"))
    }

    // ------------------------------------------------------------ reads

    async fn scan(&self, prefix: &str) -> Result<Vec<Build>, StoreError> {
        let mut iter = self.db.scan_prefix(prefix.as_bytes(), ..).await?;
        let mut out = Vec::new();
        while let Some(kv) = iter.next().await? {
            let key = String::from_utf8_lossy(&kv.key).to_string();
            let build: Build =
                serde_json::from_slice(&kv.value).map_err(|source| StoreError::Corrupt {
                    key: key.clone(),
                    source,
                })?;
            out.push(build);
        }
        // Newest first. Ordering is by version then seq, never by time.
        out.sort_by_key(|b| std::cmp::Reverse(b.order_key()));
        Ok(out)
    }

    /// Every build matching a pin, newest first. Includes yanked builds so the
    /// UI and `list` can show them; resolution filters them out.
    pub async fn list_builds(&self, c: &Coords, pin: &Pin) -> Result<Vec<Build>, StoreError> {
        self.scan(&keys::pin_prefix(c, pin)).await
    }

    pub async fn all_builds(&self) -> Result<Vec<Build>, StoreError> {
        self.scan(keys::ART_PREFIX).await
    }

    /// Distinct artifact lines, for browsing.
    pub async fn list_coords(&self) -> Result<Vec<(Coords, usize)>, StoreError> {
        let mut counts: BTreeMap<Coords, usize> = BTreeMap::new();
        for b in self.all_builds().await? {
            *counts.entry(b.coords()).or_default() += 1;
        }
        Ok(counts.into_iter().collect())
    }

    /// Resolve a pin to a single build. Yanked builds are never selected.
    pub async fn resolve(&self, c: &Coords, pin: &Pin) -> Result<Option<Build>, StoreError> {
        let builds = self.list_builds(c, pin).await?;
        Ok(crate::model::resolve(&builds, pin).cloned())
    }

    pub async fn get_build(
        &self,
        c: &Coords,
        v: &Version,
        seq: u64,
    ) -> Result<Option<Build>, StoreError> {
        let key = keys::build_key(c, v, seq);
        match self.db.get(key.as_bytes()).await? {
            None => Ok(None),
            Some(raw) => {
                let b = serde_json::from_slice(&raw)
                    .map_err(|source| StoreError::Corrupt { key, source })?;
                Ok(Some(b))
            }
        }
    }

    pub async fn ready(&self) -> Result<(), StoreError> {
        let _ = self.db.get(b"health/ready").await?;
        Ok(())
    }

    /// Stream a build's bytes.
    pub async fn open_blob(
        &self,
        b: &Build,
    ) -> Result<impl Stream<Item = object_store::Result<Bytes>> + use<>, StoreError> {
        Ok(self.open_blob_range(b, None).await?.1)
    }

    /// Stream all or part of a build's bytes.
    ///
    /// A byte range is passed straight through to the object store rather than
    /// being fetched whole and sliced, so an HTTP range request costs only the
    /// bytes asked for — which is the point of supporting it.
    ///
    /// Returns the range actually served, which the caller needs for
    /// `Content-Range`: the store may return less than requested.
    pub async fn open_blob_range(
        &self,
        b: &Build,
        range: Option<std::ops::Range<u64>>,
    ) -> Result<
        (
            std::ops::Range<u64>,
            impl Stream<Item = object_store::Result<Bytes>> + use<>,
        ),
        StoreError,
    > {
        let path = self.object_path(&b.sha256);
        let opts = object_store::GetOptions {
            range: range.map(object_store::GetRange::Bounded),
            ..Default::default()
        };
        let res = self.os.get_opts(&path, opts).await.map_err(|e| match e {
            object_store::Error::NotFound { .. } => StoreError::MissingObject {
                sha256: b.sha256.clone(),
                build: b.full_id(),
            },
            other => StoreError::Object(other),
        })?;
        let served = res.range.clone();
        Ok((served, res.into_stream()))
    }

    // ------------------------------------------------------------ push

    /// Store a new build.
    ///
    /// The body is streamed to a staging object while being hashed, because the
    /// content address is only known once the last byte has been seen. If the
    /// hash turns out to be already present the staged copy is simply dropped.
    pub async fn push<S, E>(
        &self,
        c: &Coords,
        version: Version,
        body: S,
        uploaded_by: &str,
    ) -> Result<PushOutcome, StoreError>
    where
        S: Stream<Item = Result<Bytes, E>>,
        E: std::fmt::Display,
    {
        let staging_id = random_hex();
        let staging = self.staging_path(&staging_id);
        let upload = self.os.put_multipart(&staging).await?;
        let mut writer = WriteMultipart::new(upload);

        let mut sha = Sha256::new();
        let mut md5 = Md5::new();
        let mut size: u64 = 0;

        futures::pin_mut!(body);
        while let Some(chunk) = body.next().await {
            let chunk = match chunk {
                Ok(chunk) => chunk,
                Err(e) => {
                    let message = e.to_string();
                    let _ = writer.abort().await;
                    return Err(StoreError::Body(message));
                }
            };
            sha.update(&chunk);
            md5.update(&chunk);
            size += chunk.len() as u64;
            writer.put(chunk);
        }
        writer.finish().await?;

        let sha256 = hex::encode(sha.finalize());
        let md5 = hex::encode(md5.finalize());
        let final_path = self.object_path(&sha256);

        // Only the promotion and metadata commit are serialized. This prevents
        // prune from seeing a final object without its row and makes sequence
        // allocation a real single-writer operation within this server.
        let _mutation = self.mutation.lock().await;

        // Dedup: identical rebuilds cost nothing.
        let deduped = match self.os.head(&final_path).await {
            Ok(_) => true,
            Err(object_store::Error::NotFound { .. }) => false,
            Err(e) => {
                let _ = self.os.delete(&staging).await;
                return Err(e.into());
            }
        };
        if !deduped && let Err(e) = self.os.copy(&staging, &final_path).await {
            let _ = self.os.delete(&staging).await;
            return Err(e.into());
        }
        // Staging is never part of a valid build. A cleanup failure must not
        // turn an otherwise valid push into a retry that creates another build;
        // sweep removes any old remnant later.
        if let Err(e) = self.os.delete(&staging).await {
            tracing::warn!(error = %e, path = %staging, "failed to remove upload staging object");
        }

        let seq_key = keys::seqmax_key(c, &version);
        let current = match self.db.get(seq_key.as_bytes()).await? {
            Some(raw) => String::from_utf8_lossy(&raw).parse::<u64>().unwrap_or(0),
            None => 0,
        };
        let seq = current + 1;

        let build = Build {
            group: c.group.clone(),
            name: c.name.clone(),
            arch: c.arch.clone(),
            version,
            seq,
            build_time_ms: crate::now_ms(),
            size,
            sha256,
            md5,
            protected: false,
            yanked: false,
            uploaded_by: uploaded_by.to_string(),
        };
        // The number is allocated only when its row can be linked. SlateDB
        // commits both writes atomically, so an ordinary failed upload cannot
        // leave a sequence hole or a counter without its build.
        let build_key = keys::build_key(c, &build.version, build.seq);
        let build_value = serde_json::to_vec(&build).expect("Build serializes");
        let mut batch = WriteBatch::new();
        batch.put(seq_key.as_bytes(), seq.to_string().as_bytes());
        batch.put(build_key.as_bytes(), &build_value);
        self.db.write(batch).await?;

        let pruned = self
            .prune_version_locked(c, &version, self.retention.keep_per_version, false)
            .await?
            .into_iter()
            .map(|b| b.full_id())
            .collect();

        Ok(PushOutcome {
            build,
            deduped,
            pruned,
        })
    }

    async fn put_build(&self, b: &Build) -> Result<(), StoreError> {
        let key = keys::build_key(&b.coords(), &b.version, b.seq);
        let value = serde_json::to_vec(b).expect("Build serializes");
        self.db.put(key.as_bytes(), &value).await?;
        Ok(())
    }

    // ------------------------------------------------------------ flags

    /// Yank or unyank. Yank is the verb for a bad build: deleting one cannot fix
    /// a fleet, because the machines running it would be frozen by the
    /// never-move-backward rule. A yanked build stays put and clients roll off it.
    pub async fn set_yanked(
        &self,
        c: &Coords,
        v: &Version,
        seq: u64,
        yanked: bool,
    ) -> Result<Build, StoreError> {
        let _mutation = self.mutation.lock().await;
        self.mutate_flag(c, v, seq, |b| b.yanked = yanked).await
    }

    /// Protected builds are exempt from retention and do not count against N.
    pub async fn set_protected(
        &self,
        c: &Coords,
        v: &Version,
        seq: u64,
        protected: bool,
    ) -> Result<Build, StoreError> {
        let _mutation = self.mutation.lock().await;
        self.mutate_flag(c, v, seq, |b| b.protected = protected)
            .await
    }

    async fn mutate_flag(
        &self,
        c: &Coords,
        v: &Version,
        seq: u64,
        f: impl FnOnce(&mut Build),
    ) -> Result<Build, StoreError> {
        let mut b = self
            .get_build(c, v, seq)
            .await?
            .ok_or_else(|| StoreError::NotFound(format!("{v}.{seq}")))?;
        f(&mut b);
        self.put_build(&b).await?;
        Ok(b)
    }

    // ------------------------------------------------------------ delete

    pub async fn delete_build(
        &self,
        c: &Coords,
        v: &Version,
        seq: u64,
    ) -> Result<Build, StoreError> {
        let _mutation = self.mutation.lock().await;
        let b = self
            .get_build(c, v, seq)
            .await?
            .ok_or_else(|| StoreError::NotFound(format!("{v}.{seq}")))?;
        self.db
            .delete(keys::build_key(c, v, seq).as_bytes())
            .await?;
        Ok(b)
    }

    pub async fn delete_version(&self, c: &Coords, v: &Version) -> Result<Vec<Build>, StoreError> {
        let _mutation = self.mutation.lock().await;
        let builds = self.scan(&keys::version_prefix(c, v)).await?;
        for b in &builds {
            self.db
                .delete(keys::build_key(c, v, b.seq).as_bytes())
                .await?;
        }
        // The seqmax key is deliberately left in place: it is what stops a later
        // push from reusing a sequence number that a client may still be pinned to.
        Ok(builds)
    }

    fn delete_plan_from_builds(selector: &Pin, builds: Vec<Build>) -> DeletePlan {
        let protected = builds.iter().filter(|b| b.protected).count();
        let mut hasher = Sha256::new();
        hasher.update(selector.to_string());
        for b in &builds {
            hasher.update(b.full_id());
            hasher.update([b.protected as u8, b.yanked as u8]);
            hasher.update(b.sha256.as_bytes());
        }
        DeletePlan {
            selector: selector.to_string(),
            builds,
            protected,
            token: hex::encode(hasher.finalize()),
        }
    }

    pub async fn plan_delete(&self, c: &Coords, selector: &Pin) -> Result<DeletePlan, StoreError> {
        let builds = self.list_builds(c, selector).await?;
        Ok(Self::delete_plan_from_builds(selector, builds))
    }

    pub async fn execute_delete(
        &self,
        c: &Coords,
        selector: &Pin,
        token: &str,
        include_protected: bool,
    ) -> Result<Vec<Build>, StoreError> {
        let _mutation = self.mutation.lock().await;
        let current = Self::delete_plan_from_builds(selector, self.list_builds(c, selector).await?);
        if current.token != token {
            return Err(StoreError::StalePlan);
        }
        if current.protected > 0 && !include_protected {
            return Err(StoreError::Protected(current.protected));
        }
        let mut batch = WriteBatch::new();
        for b in &current.builds {
            batch.delete(keys::build_key(c, &b.version, b.seq).as_bytes());
        }
        self.db.write(batch).await?;
        Ok(current.builds)
    }

    // ------------------------------------------------------------ retention

    /// Keep the newest `keep` non-protected builds of one version.
    pub async fn prune_version(
        &self,
        c: &Coords,
        v: &Version,
        keep: usize,
        dry_run: bool,
    ) -> Result<Vec<Build>, StoreError> {
        let _mutation = self.mutation.lock().await;
        self.prune_version_locked(c, v, keep, dry_run).await
    }

    async fn prune_version_locked(
        &self,
        c: &Coords,
        v: &Version,
        keep: usize,
        dry_run: bool,
    ) -> Result<Vec<Build>, StoreError> {
        let builds = self.scan(&keys::version_prefix(c, v)).await?; // newest first
        let doomed: Vec<Build> = builds
            .into_iter()
            .filter(|b| !b.protected)
            .skip(keep)
            .collect();
        if !dry_run {
            for b in &doomed {
                self.db
                    .delete(keys::build_key(c, v, b.seq).as_bytes())
                    .await?;
            }
        }
        Ok(doomed)
    }

    /// Apply retention across the whole store.
    pub async fn prune_all(&self, keep: usize, dry_run: bool) -> Result<Vec<Build>, StoreError> {
        let _mutation = self.mutation.lock().await;
        let mut groups: BTreeMap<(Coords, Version), ()> = BTreeMap::new();
        for b in self.all_builds().await? {
            groups.insert((b.coords(), b.version), ());
        }
        let mut doomed = Vec::new();
        for (c, v) in groups.into_keys() {
            doomed.extend(self.prune_version_locked(&c, &v, keep, dry_run).await?);
        }
        Ok(doomed)
    }

    /// Delete objects no metadata row references.
    ///
    /// Promotion and metadata commit share the mutation gate with this sweep,
    /// so it cannot race a live upload. The grace period protects crash remnants
    /// and abandoned staging data long enough for an operator to investigate.
    pub async fn sweep(&self, grace_secs: u64, dry_run: bool) -> Result<SweepReport, StoreError> {
        let _mutation = self.mutation.lock().await;
        let live: HashSet<String> = self
            .all_builds()
            .await?
            .into_iter()
            .map(|b| b.sha256)
            .collect();

        let cutoff = chrono::Utc::now() - chrono::Duration::seconds(grace_secs as i64);
        let mut report = SweepReport::default();
        let mut listing = self.os.list(Some(&self.objects_prefix()));
        while let Some(meta) = listing.next().await {
            let meta = meta?;
            let Some(sha) = meta.location.filename() else {
                continue;
            };
            if live.contains(sha) {
                continue;
            }
            if meta.last_modified > cutoff {
                report.skipped_young += 1;
                continue;
            }
            if !dry_run {
                self.os.delete(&meta.location).await?;
            }
            report.deleted.push(sha.to_string());
        }

        let mut staging = self.os.list(Some(&self.staging_prefix()));
        while let Some(meta) = staging.next().await {
            let meta = meta?;
            if meta.last_modified > cutoff {
                report.skipped_young += 1;
                continue;
            }
            if !dry_run {
                self.os.delete(&meta.location).await?;
            }
            report.deleted_staging.push(meta.location.to_string());
        }
        Ok(report)
    }

    /// Report inconsistencies without deleting anything.
    pub async fn fsck(&self) -> Result<FsckReport, StoreError> {
        let builds = self.all_builds().await?;
        let live: HashSet<String> = builds.iter().map(|b| b.sha256.clone()).collect();

        let mut present = HashSet::new();
        let mut listing = self.os.list(Some(&self.objects_prefix()));
        while let Some(meta) = listing.next().await {
            if let Some(f) = meta?.location.filename() {
                present.insert(f.to_string());
            }
        }

        let mut report = FsckReport {
            rows: builds.len(),
            objects: present.len(),
            ..Default::default()
        };
        for b in &builds {
            if !present.contains(&b.sha256) {
                report.missing_objects.push(format!(
                    "{}/{}/{} {} -> {}",
                    b.group,
                    b.name,
                    b.arch,
                    b.full_id(),
                    b.sha256
                ));
            }
        }
        report.orphan_objects = present.difference(&live).cloned().collect();
        report.orphan_objects.sort();
        Ok(report)
    }

    /// Write a blob directly. Used by tests to plant objects.
    pub async fn put_object_raw(&self, sha256: &str, bytes: Bytes) -> Result<(), StoreError> {
        self.os
            .put(&self.object_path(sha256), PutPayload::from(bytes))
            .await?;
        Ok(())
    }
}

fn random_hex() -> String {
    random_suffix()
}

/// Random hex suffix, used for staging object names and client temp files.
pub fn random_suffix() -> String {
    hex::encode(rand::random::<[u8; 16]>())
}
