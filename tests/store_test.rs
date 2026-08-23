//! Storage-layer integration tests over a local-filesystem object store.
//!
//! The tests named `regression_*` encode the four findings from the design
//! self-review. They are not incidental coverage — each one guards a decision
//! that was arrived at by working out how the store fails without it.

use binstore::config::RetentionConfig;
use binstore::model::{Build, Coords, Ident, Pin, Version};
use binstore::store::Store;
use bytes::Bytes;
use futures::StreamExt;
use object_store::local::LocalFileSystem;
use object_store::{ObjectStore, ObjectStoreExt};
use std::sync::Arc;

const PREFIX: &str = "localtest";

struct Fixture {
    store: Store,
    os: Arc<dyn ObjectStore>,
    _dir: tempfile::TempDir,
}

async fn fixture_with(retention: RetentionConfig) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let os: Arc<dyn ObjectStore> = Arc::new(LocalFileSystem::new_with_prefix(dir.path()).unwrap());
    let store = Store::open(os.clone(), PREFIX, retention).await.unwrap();
    Fixture {
        store,
        os,
        _dir: dir,
    }
}

async fn fixture() -> Fixture {
    fixture_with(RetentionConfig::default()).await
}

fn coords() -> Coords {
    Coords {
        group: Ident::new("tools").unwrap(),
        name: Ident::new("tlsproxy").unwrap(),
        arch: Ident::new("amd64").unwrap(),
    }
}

fn v(s: &str) -> Version {
    s.parse().unwrap()
}

fn pin(s: &str) -> Pin {
    s.parse().unwrap()
}

/// Push some bytes, returning the created build.
async fn push(store: &Store, version: &str, body: &'static [u8]) -> Build {
    let stream =
        futures::stream::once(async move { Ok::<_, std::io::Error>(Bytes::from_static(body)) });
    store
        .push(&coords(), v(version), stream, "admin")
        .await
        .unwrap()
        .build
}

#[tokio::test]
async fn push_assigns_increasing_sequences() {
    let f = fixture().await;
    assert_eq!(push(&f.store, "5.0.1", b"one").await.seq, 1);
    assert_eq!(push(&f.store, "5.0.1", b"two").await.seq, 2);
    assert_eq!(push(&f.store, "5.0.1", b"three").await.seq, 3);
    // Sequences are per (group, name, arch, version).
    assert_eq!(push(&f.store, "5.0.2", b"other").await.seq, 1);
}

#[tokio::test]
async fn concurrent_pushes_get_distinct_linked_sequences() {
    let f = fixture().await;
    let pushes = (0..12).map(|i| {
        let store = &f.store;
        async move {
            let body = Bytes::from(format!("concurrent-{i}"));
            let stream = futures::stream::once(async move { Ok::<_, std::io::Error>(body) });
            store
                .push(&coords(), v("5.0.1"), stream, "admin")
                .await
                .unwrap()
                .build
        }
    });
    let builds = futures::future::join_all(pushes).await;
    let mut seqs: Vec<_> = builds.iter().map(|b| b.seq).collect();
    seqs.sort_unstable();
    assert_eq!(seqs, (1..=12).collect::<Vec<_>>());

    let stored = f.store.list_builds(&coords(), &pin("5.0.1")).await.unwrap();
    assert_eq!(
        stored.len(),
        12,
        "no concurrent metadata row may be overwritten"
    );
}

#[tokio::test]
async fn push_records_size_and_checksums() {
    let f = fixture().await;
    let b = push(&f.store, "5.0.1", b"hello").await;
    assert_eq!(b.size, 5);
    // sha256("hello")
    assert_eq!(
        b.sha256,
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    );
    // md5("hello")
    assert_eq!(b.md5, "5d41402abc4b2a76b9719d911017c592");
}

#[tokio::test]
async fn identical_rebuild_dedups_the_blob() {
    let f = fixture().await;
    let stream1 =
        futures::stream::once(async { Ok::<_, std::io::Error>(Bytes::from_static(b"same")) });
    let first = f
        .store
        .push(&coords(), v("5.0.1"), stream1, "admin")
        .await
        .unwrap();
    assert!(!first.deduped, "first push writes the blob");

    let stream2 =
        futures::stream::once(async { Ok::<_, std::io::Error>(Bytes::from_static(b"same")) });
    let second = f
        .store
        .push(&coords(), v("5.0.1"), stream2, "admin")
        .await
        .unwrap();
    assert!(second.deduped, "identical bytes cost nothing");
    assert_eq!(first.build.sha256, second.build.sha256);
    assert_ne!(first.build.seq, second.build.seq, "still a distinct build");
}

#[tokio::test]
async fn download_returns_exact_bytes() {
    let f = fixture().await;
    let b = push(&f.store, "5.0.1", b"payload bytes").await;
    let mut stream = f.store.open_blob(&b).await.unwrap();
    let mut got = Vec::new();
    while let Some(chunk) = stream.next().await {
        got.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(got, b"payload bytes");
}

#[tokio::test]
async fn staging_is_cleaned_up_after_push() {
    let f = fixture().await;
    push(&f.store, "5.0.1", b"x").await;
    let staging = object_store::path::Path::from(format!("{PREFIX}/staging"));
    let left: Vec<_> = f.os.list(Some(&staging)).collect().await;
    assert!(left.is_empty(), "staging objects must not linger");
}

#[tokio::test]
async fn staging_is_cleaned_up_after_body_failure() {
    let f = fixture().await;
    let stream = futures::stream::iter([
        Ok::<_, std::io::Error>(Bytes::from(vec![b'x'; 6 * 1024 * 1024])),
        Err(std::io::Error::other("upload interrupted")),
    ]);
    let err = f
        .store
        .push(&coords(), v("5.0.1"), stream, "admin")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("upload interrupted"));

    let staging = object_store::path::Path::from(format!("{PREFIX}/staging"));
    let left: Vec<_> = f.os.list(Some(&staging)).collect().await;
    assert!(left.is_empty(), "failed multipart uploads must be aborted");
    assert!(
        f.store
            .list_builds(&coords(), &pin("5.0.1"))
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        push(&f.store, "5.0.1", b"first successful build").await.seq,
        1,
        "an aborted upload must not consume a sequence number"
    );
}

#[tokio::test]
async fn sweep_removes_abandoned_staging_objects() {
    let f = fixture().await;
    let abandoned = object_store::path::Path::from(format!("{PREFIX}/staging/abandoned"));
    f.os.put(&abandoned, Bytes::from_static(b"partial").into())
        .await
        .unwrap();

    let report = f.store.sweep(0, false).await.unwrap();
    assert_eq!(report.deleted_staging.len(), 1);
    assert!(f.os.head(&abandoned).await.is_err());
}

#[tokio::test]
async fn resolve_walks_pin_specificity() {
    let f = fixture().await;
    push(&f.store, "5.0.1", b"a").await;
    push(&f.store, "5.0.2", b"b").await;
    push(&f.store, "5.1.0", b"c").await;
    push(&f.store, "6.0.0", b"d").await;

    let store = &f.store;
    let r = |p: &str| {
        let p = pin(p);
        async move {
            store
                .resolve(&coords(), &p)
                .await
                .unwrap()
                .map(|b| b.full_id())
        }
    };
    assert_eq!(r("").await.unwrap(), "6.0.0.1");
    assert_eq!(r("5").await.unwrap(), "5.1.0.1");
    assert_eq!(r("5.0").await.unwrap(), "5.0.2.1");
    assert_eq!(r("5.0.1").await.unwrap(), "5.0.1.1");
    assert_eq!(r("9").await, None);
}

#[tokio::test]
async fn resolve_skips_yanked_builds() {
    let f = fixture().await;
    push(&f.store, "5.0.1", b"good").await;
    let bad = push(&f.store, "5.0.1", b"bad").await;
    f.store
        .set_yanked(&coords(), &v("5.0.1"), bad.seq, true)
        .await
        .unwrap();

    let got = f.store.resolve(&coords(), &pin("5.0.1")).await.unwrap();
    assert_eq!(got.unwrap().seq, 1, "must fall back past the yanked build");

    // An exact pin to the yanked build has no fallback and must resolve to nothing.
    let exact = f
        .store
        .resolve(&coords(), &pin(&format!("5.0.1.{}", bad.seq)))
        .await
        .unwrap();
    assert!(exact.is_none());

    // Unyanking restores it.
    f.store
        .set_yanked(&coords(), &v("5.0.1"), bad.seq, false)
        .await
        .unwrap();
    let got = f.store.resolve(&coords(), &pin("5.0.1")).await.unwrap();
    assert_eq!(got.unwrap().seq, bad.seq);
}

#[tokio::test]
async fn retention_keeps_newest_n_and_exempts_protected() {
    let f = fixture_with(RetentionConfig {
        keep_per_version: 3,
        sweep_grace_secs: 3600,
        prune_interval_secs: 3600,
    })
    .await;

    let first = push(&f.store, "5.0.1", b"1").await;
    f.store
        .set_protected(&coords(), &v("5.0.1"), first.seq, true)
        .await
        .unwrap();
    for body in [b"2".as_slice(), b"3", b"4", b"5", b"6"] {
        let stream = futures::stream::once({
            let body = Bytes::copy_from_slice(body);
            async move { Ok::<_, std::io::Error>(body) }
        });
        f.store
            .push(&coords(), v("5.0.1"), stream, "admin")
            .await
            .unwrap();
    }

    let builds = f.store.list_builds(&coords(), &pin("5.0.1")).await.unwrap();
    let seqs: Vec<u64> = builds.iter().map(|b| b.seq).collect();
    // Newest 3 non-protected (6,5,4) plus the protected build 1, which does not
    // count against N.
    assert_eq!(seqs, vec![6, 5, 4, 1], "got {seqs:?}");
}

#[tokio::test]
async fn fsck_reports_missing_and_orphan_objects() {
    let f = fixture().await;
    let b = push(&f.store, "5.0.1", b"real").await;

    // Plant an object nothing references.
    f.store
        .put_object_raw("deadbeef", Bytes::from_static(b"orphan"))
        .await
        .unwrap();

    let report = f.store.fsck().await.unwrap();
    assert_eq!(report.rows, 1);
    assert!(report.missing_objects.is_empty());
    assert_eq!(report.orphan_objects, vec!["deadbeef".to_string()]);

    // Remove the blob out from under a live row.
    let path = object_store::path::Path::from(format!("{PREFIX}/objects/{}", b.sha256));
    f.os.delete(&path).await.unwrap();
    let report = f.store.fsck().await.unwrap();
    assert_eq!(report.missing_objects.len(), 1);
}

// ---------------------------------------------------------------------------
// Regression tests for the design self-review findings.
// ---------------------------------------------------------------------------

/// Finding 4.2 — deleting every build of a version must not let a later push
/// reuse a sequence number, or a client pinned to `5.0.1.3` would silently find
/// a *different* binary under that identity.
#[tokio::test]
async fn regression_sequence_numbers_are_never_reused() {
    let f = fixture().await;
    push(&f.store, "5.0.1", b"a").await;
    push(&f.store, "5.0.1", b"b").await;
    let last = push(&f.store, "5.0.1", b"c").await;
    assert_eq!(last.seq, 3);

    let deleted = f
        .store
        .delete_version(&coords(), &v("5.0.1"))
        .await
        .unwrap();
    assert_eq!(deleted.len(), 3);
    assert!(
        f.store
            .list_builds(&coords(), &pin("5.0.1"))
            .await
            .unwrap()
            .is_empty()
    );

    let after = push(&f.store, "5.0.1", b"d").await;
    assert!(
        after.seq > last.seq,
        "sequence {} must exceed the deleted maximum {}",
        after.seq,
        last.seq
    );
}

/// Also finding 4.2, via the retention path rather than explicit delete.
#[tokio::test]
async fn regression_pruning_does_not_rewind_the_sequence() {
    let f = fixture_with(RetentionConfig {
        keep_per_version: 1,
        sweep_grace_secs: 3600,
        prune_interval_secs: 3600,
    })
    .await;
    let mut last = 0;
    for body in [b"1".as_slice(), b"2", b"3", b"4"] {
        let stream = futures::stream::once({
            let body = Bytes::copy_from_slice(body);
            async move { Ok::<_, std::io::Error>(body) }
        });
        let out = f
            .store
            .push(&coords(), v("5.0.1"), stream, "admin")
            .await
            .unwrap();
        assert!(out.build.seq > last);
        last = out.build.seq;
    }
    assert_eq!(last, 4);
    let kept = f.store.list_builds(&coords(), &pin("5.0.1")).await.unwrap();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].seq, 4);
}

/// Finding 4.3 — an upload writes its blob before committing its metadata row,
/// so a sweep must not delete a young unreferenced object. Without the grace
/// period a prune landing mid-upload leaves a row pointing at nothing.
#[tokio::test]
async fn regression_sweep_grace_period_protects_young_blobs() {
    let f = fixture().await;

    // Stand in for an upload that has written its blob but not yet its row.
    f.store
        .put_object_raw("freshblob", Bytes::from_static(b"in flight"))
        .await
        .unwrap();

    let report = f.store.sweep(3600, false).await.unwrap();
    assert_eq!(
        report.skipped_young, 1,
        "a blob younger than the grace period must survive"
    );
    assert!(report.deleted.is_empty());

    let path = object_store::path::Path::from(format!("{PREFIX}/objects/freshblob"));
    assert!(f.os.head(&path).await.is_ok(), "blob must still exist");

    // With no grace period the same object is collected.
    let report = f.store.sweep(0, false).await.unwrap();
    assert_eq!(report.deleted, vec!["freshblob".to_string()]);
    assert!(f.os.head(&path).await.is_err());
}

/// Finding 4.3 — a sweep must never collect a blob a live row references.
#[tokio::test]
async fn regression_sweep_never_deletes_a_referenced_blob() {
    let f = fixture().await;
    let b = push(&f.store, "5.0.1", b"keep me").await;
    let report = f.store.sweep(0, false).await.unwrap();
    assert!(report.deleted.is_empty());
    let mut stream = f.store.open_blob(&b).await.unwrap();
    assert!(stream.next().await.is_some(), "blob still readable");
}

/// Finding 4.3 again — dedup shares one blob between builds, so deleting one
/// build must not collect bytes the other still needs.
#[tokio::test]
async fn regression_shared_blob_survives_until_last_reference_goes() {
    let f = fixture().await;
    let first = push(&f.store, "5.0.1", b"shared").await;
    let second = push(&f.store, "5.0.2", b"shared").await;
    assert_eq!(first.sha256, second.sha256);

    f.store
        .delete_build(&coords(), &v("5.0.1"), first.seq)
        .await
        .unwrap();
    let report = f.store.sweep(0, false).await.unwrap();
    assert!(
        report.deleted.is_empty(),
        "5.0.2 still references those bytes"
    );

    f.store
        .delete_build(&coords(), &v("5.0.2"), second.seq)
        .await
        .unwrap();
    let report = f.store.sweep(0, false).await.unwrap();
    assert_eq!(report.deleted, vec![first.sha256]);
}

/// Finding 4.4 — builds are immutable. Re-pushing the same coordinates creates a
/// new build; it never rewrites an existing one.
#[tokio::test]
async fn regression_builds_are_immutable() {
    let f = fixture().await;
    let original = push(&f.store, "5.0.1", b"first").await;
    push(&f.store, "5.0.1", b"second").await;

    let reread = f
        .store
        .get_build(&coords(), &v("5.0.1"), original.seq)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reread.sha256, original.sha256, "bytes unchanged");
    assert_eq!(reread.size, original.size);
    assert_eq!(reread.build_time_ms, original.build_time_ms);
    assert_eq!(reread.version, original.version);

    // Only the two flags may change.
    f.store
        .set_yanked(&coords(), &v("5.0.1"), original.seq, true)
        .await
        .unwrap();
    let after = f
        .store
        .get_build(&coords(), &v("5.0.1"), original.seq)
        .await
        .unwrap()
        .unwrap();
    assert!(after.yanked);
    assert_eq!(after.sha256, original.sha256);
    assert_eq!(after.seq, original.seq);
}

#[tokio::test]
async fn selector_delete_requires_a_current_plan_and_is_atomic() {
    let f = fixture().await;
    push(&f.store, "5.0.1", b"one").await;
    push(&f.store, "5.1.0", b"two").await;
    let selector = pin("5");
    let stale = f.store.plan_delete(&coords(), &selector).await.unwrap();
    push(&f.store, "5.2.0", b"three").await;
    assert!(matches!(
        f.store
            .execute_delete(&coords(), &selector, &stale.token, false)
            .await,
        Err(binstore::store::StoreError::StalePlan)
    ));
    assert_eq!(
        f.store
            .list_builds(&coords(), &selector)
            .await
            .unwrap()
            .len(),
        3
    );

    let current = f.store.plan_delete(&coords(), &selector).await.unwrap();
    let deleted = f
        .store
        .execute_delete(&coords(), &selector, &current.token, false)
        .await
        .unwrap();
    assert_eq!(deleted.len(), 3);
    assert!(
        f.store
            .list_builds(&coords(), &selector)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn selector_delete_blocks_protected_builds_without_override() {
    let f = fixture().await;
    let b = push(&f.store, "5.0.1", b"protected").await;
    f.store
        .set_protected(&coords(), &b.version, b.seq, true)
        .await
        .unwrap();
    let selector = pin("5");
    let plan = f.store.plan_delete(&coords(), &selector).await.unwrap();
    assert_eq!(plan.protected, 1);
    assert!(matches!(
        f.store
            .execute_delete(&coords(), &selector, &plan.token, false)
            .await,
        Err(binstore::store::StoreError::Protected(1))
    ));
    let deleted = f
        .store
        .execute_delete(&coords(), &selector, &plan.token, true)
        .await
        .unwrap();
    assert_eq!(deleted.len(), 1);
}
