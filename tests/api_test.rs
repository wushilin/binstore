//! HTTP-level integration tests: a real axum server over a local-filesystem
//! object store, driven with a real HTTP client.
//!
//! These cover the parts that only exist at the boundary — auth, CSRF, status
//! codes, the `format=env` rendering the shell client depends on — which the
//! storage tests cannot reach.

use binstore::api::{self, AppState};
use binstore::auth::AuthContext;
use binstore::config::{AuthConfig, RetentionConfig};
use binstore::store::Store;
use object_store::ObjectStore;
use object_store::local::LocalFileSystem;
use std::sync::Arc;

const ADMIN_PASS: &str = "admin-test-pw";
const READ_TOKEN: &str = "read-token-xyz";

struct Server {
    base: String,
    http: reqwest::Client,
    _dir: tempfile::TempDir,
}

async fn server() -> Server {
    server_with_retention(RetentionConfig::default()).await
}

/// Like `server()`, but lets a test pick retention numbers small enough to
/// actually trigger — `RetentionConfig::default()` keeps 20 builds per
/// version, so a test pushing a handful of builds against it would exercise
/// nothing.
async fn server_with_retention(retention: RetentionConfig) -> Server {
    server_with_options(retention, true).await
}

async fn server_with_options(retention: RetentionConfig, default_public_download: bool) -> Server {
    let dir = tempfile::tempdir().unwrap();
    let os: Arc<dyn ObjectStore> = Arc::new(LocalFileSystem::new_with_prefix(dir.path()).unwrap());
    let store = Store::open(os, "localtest", retention).await.unwrap();

    let auth = AuthConfig {
        read_token: READ_TOKEN.into(),
        admin_user: "admin".into(),
        admin_password_hash: binstore::auth::hash_password(ADMIN_PASS).unwrap(),
        cookie_secure: false,
    };
    let state = AppState {
        store: Arc::new(store),
        auth: Arc::new(AuthContext::new(auth)),
        default_public_download,
    };
    let app = api::router(state.clone()).merge(binstore::ui::router(state));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    Server {
        base: format!("http://{addr}"),
        // No redirect following: several assertions are about the redirect itself.
        http: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .cookie_store(true)
            .build()
            .unwrap(),
        _dir: dir,
    }
}

impl Server {
    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base, path)
    }

    fn reader(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        self.http
            .request(method, self.url(path))
            .bearer_auth(READ_TOKEN)
    }

    fn admin(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        self.http
            .request(method, self.url(path))
            .basic_auth("admin", Some(ADMIN_PASS))
    }

    async fn push(&self, version: &str, body: &'static str) -> serde_json::Value {
        let resp = self
            .admin(
                reqwest::Method::POST,
                &format!("/api/v1/artifacts/tools/tlsproxy/amd64/{version}"),
            )
            .body(body)
            .send()
            .await
            .unwrap();
        assert!(
            resp.status().is_success(),
            "push failed: {:?}",
            resp.status()
        );
        resp.json().await.unwrap()
    }

    /// Push to arbitrary coordinates, unlike `push` which is pinned to
    /// tools/tlsproxy/amd64 for tests that don't care about grouping. Takes
    /// anything reqwest can turn into a body, so a borrowed `Vec<u8>` works as
    /// well as a `&'static str`.
    async fn push_at(
        &self,
        group: &str,
        name: &str,
        arch: &str,
        version: &str,
        body: impl Into<reqwest::Body>,
    ) -> serde_json::Value {
        let resp = self
            .admin(
                reqwest::Method::POST,
                &format!("/api/v1/artifacts/{group}/{name}/{arch}/{version}"),
            )
            .body(body)
            .send()
            .await
            .unwrap();
        assert!(
            resp.status().is_success(),
            "push failed: {:?}",
            resp.status()
        );
        resp.json().await.unwrap()
    }

    /// GET a UI page as the signed-in admin. The client's cookie jar keeps the
    /// session from `/ui/login`, so nothing else needs to pass a cookie by hand.
    async fn ui_get(&self, path: &str) -> String {
        let login = self
            .http
            .post(self.url("/ui/login"))
            .form(&[("username", "admin"), ("password", ADMIN_PASS)])
            .send()
            .await
            .unwrap();
        assert_eq!(login.status(), 303, "admin login should succeed");

        let resp = self.http.get(self.url(path)).send().await.unwrap();
        assert_eq!(resp.status(), 200, "GET {path}");
        resp.text().await.unwrap()
    }

    /// Yank a build via the real API route (confirmed against `set_yank` in
    /// `src/api.rs`: `POST .../{seq}/yank` with a `{"value": bool}` body).
    async fn yank(&self, group: &str, name: &str, arch: &str, version: &str, seq: u64) {
        let resp = self
            .admin(
                reqwest::Method::POST,
                &format!("/api/v1/artifacts/{group}/{name}/{arch}/{version}/{seq}/yank"),
            )
            .json(&serde_json::json!({"value": true}))
            .send()
            .await
            .unwrap();
        assert!(
            resp.status().is_success(),
            "yank failed: {:?}",
            resp.status()
        );
    }
}

#[tokio::test]
async fn unauthenticated_requests_are_rejected() {
    let s = server().await;
    let resp = s.http.get(s.url("/api/v1/artifacts")).send().await.unwrap();
    assert_eq!(resp.status(), 401);
    assert!(
        resp.headers().contains_key("www-authenticate"),
        "a 401 should tell the client how to authenticate"
    );
}

#[tokio::test]
async fn read_token_can_read_but_not_write() {
    let s = server().await;
    s.push("5.0.1", "bytes").await;

    let ok = s
        .reader(reqwest::Method::GET, "/api/v1/artifacts")
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 200);

    // Machines get exactly one capability: download.
    let denied = s
        .reader(
            reqwest::Method::POST,
            "/api/v1/artifacts/tools/tlsproxy/amd64/5.0.2",
        )
        .body("nope")
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), 403);
}

#[tokio::test]
async fn bad_admin_password_is_rejected() {
    let s = server().await;
    let resp = s
        .http
        .post(s.url("/api/v1/artifacts/tools/tlsproxy/amd64/5.0.1"))
        .basic_auth("admin", Some("wrong"))
        .body("x")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
}

#[tokio::test]
async fn version_validation_happens_at_upload() {
    let s = server().await;
    for bad in ["1.0.0-rc1", "5.0", "v1.2.3", "5.0.1.2"] {
        let resp = s
            .admin(
                reqwest::Method::POST,
                &format!("/api/v1/artifacts/tools/tlsproxy/amd64/{bad}"),
            )
            .body("x")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 400, "{bad} should be rejected at push time");
    }
}

#[tokio::test]
async fn invalid_identifiers_are_rejected() {
    let s = server().await;
    // %20 decodes to a space, which is not a legal identifier character.
    let resp = s
        .reader(
            reqwest::Method::GET,
            "/api/v1/artifacts/tools/bad%20name/amd64/builds",
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
}

#[tokio::test]
async fn resolve_renders_env_format_for_shell_clients() {
    let s = server().await;
    s.push("5.0.1", "hello").await;

    let body = s
        .reader(
            reqwest::Method::GET,
            "/api/v1/resolve/tools/tlsproxy/amd64?pin=5.0.1&format=env",
        )
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();

    // Must be sourceable: bare key=value, one per line.
    let mut seen = std::collections::BTreeMap::new();
    for line in body.lines() {
        let (k, v) = line.split_once('=').expect("every line is key=value");
        assert!(!k.contains(' '), "key {k:?} has a space");
        seen.insert(k.to_string(), v.to_string());
    }
    assert_eq!(seen.get("version").unwrap(), "5.0.1");
    assert_eq!(seen.get("build").unwrap(), "1");
    assert_eq!(
        seen.get("sha256").unwrap(),
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    );
}

#[tokio::test]
async fn unresolvable_pin_returns_404_with_a_readable_message() {
    let s = server().await;
    s.push("5.0.1", "x").await;
    let resp = s
        .reader(
            reqwest::Method::GET,
            "/api/v1/resolve/tools/tlsproxy/amd64?pin=9.9.9",
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);
    let body: serde_json::Value = resp.json().await.unwrap();
    let msg = body["error"].as_str().unwrap();
    // Regression: this used to leak Rust's Debug formatting as `Pin([9, 9, 9])`.
    assert!(msg.contains("9.9.9"), "message should show the pin: {msg}");
    assert!(
        !msg.contains("Pin("),
        "message leaks debug formatting: {msg}"
    );
}

#[tokio::test]
async fn download_carries_provenance_headers_and_exact_bytes() {
    let s = server().await;
    s.push("5.0.1", "payload").await;

    let resp = s
        .reader(
            reqwest::Method::GET,
            "/api/v1/download/tools/tlsproxy/amd64?pin=5.0.1",
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let headers = resp.headers().clone();
    assert_eq!(headers["x-binstore-version"], "5.0.1");
    assert_eq!(headers["x-binstore-build"], "1");
    assert_eq!(headers["content-length"], "7");
    let sha = headers["x-binstore-sha256"].to_str().unwrap().to_string();

    let body = resp.bytes().await.unwrap();
    assert_eq!(&body[..], b"payload");
    use sha2::{Digest, Sha256};
    assert_eq!(hex::encode(Sha256::digest(&body)), sha);
}

// ------------------------------------------------- arch-less selector routes

#[tokio::test]
async fn selector_route_narrows_by_pin_and_orders_numerically() {
    let s = server().await;
    s.push("5.0.9", "a").await;
    s.push("5.0.10", "b").await; // must outrank 5.0.9 despite sorting lower as text
    s.push("5.1.0", "c").await;
    s.push("6.0.0", "d").await;

    let srv = &s;
    let ids = |path: &'static str| async move {
        let builds: Vec<serde_json::Value> = srv
            .reader(reqwest::Method::GET, path)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        builds
            .iter()
            .map(|b| format!("{}.{}", b["version"].as_str().unwrap(), b["seq"]))
            .collect::<Vec<_>>()
    };

    assert_eq!(
        ids("/api/v1/artifacts/tools/tlsproxy/5").await,
        vec!["5.1.0.1", "5.0.10.1", "5.0.9.1"],
        "5.0.10 must sort above 5.0.9 — lexicographic order would invert these"
    );
    assert_eq!(
        ids("/api/v1/artifacts/tools/tlsproxy/5.0").await,
        vec!["5.0.10.1", "5.0.9.1"]
    );
    assert_eq!(
        ids("/api/v1/artifacts/tools/tlsproxy/5.0.9").await,
        vec!["5.0.9.1"]
    );
    assert_eq!(
        ids("/api/v1/artifacts/tools/tlsproxy/6").await,
        vec!["6.0.0.1"]
    );
}

#[tokio::test]
async fn selector_route_still_accepts_an_arch() {
    let s = server().await;
    s.push("5.0.1", "x").await;
    // A non-numeric third segment means arch, not pin.
    let builds: Vec<serde_json::Value> = s
        .reader(
            reqwest::Method::GET,
            "/api/v1/artifacts/tools/tlsproxy/amd64",
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(builds.len(), 1);
}

#[tokio::test]
async fn latest_serves_the_binary_named_after_the_artifact() {
    let s = server().await;
    s.push("5.0.1", "the-binary").await;

    let resp = s
        .reader(
            reqwest::Method::GET,
            "/api/v1/artifacts/tools/tlsproxy/5.0.1/latest",
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers()["content-disposition"],
        r#"attachment; filename="tlsproxy""#,
        "curl -OJ should land on the artifact name"
    );
    assert_eq!(resp.headers()["accept-ranges"], "bytes");
    assert_eq!(resp.text().await.unwrap(), "the-binary");

    // The arch-less, pin-less form takes the newest of anything.
    s.push("5.0.2", "newer").await;
    let any = s
        .reader(
            reqwest::Method::GET,
            "/api/v1/artifacts/tools/tlsproxy/latest",
        )
        .send()
        .await
        .unwrap();
    assert_eq!(any.headers()["x-binstore-version"], "5.0.2");
    assert_eq!(any.text().await.unwrap(), "newer");
}

#[tokio::test]
async fn public_latest_uses_md5_for_a_304_change_check() {
    let s = server().await;
    s.push("5.0.1", "public-binary").await;

    // Deliberately no bearer/basic auth: this endpoint is for minimal restart scripts.
    let first = s
        .http
        .get(s.url("/public/tools/tlsproxy/latest"))
        .send()
        .await
        .unwrap();
    assert_eq!(first.status(), 200);
    assert_eq!(
        first.headers()["content-disposition"],
        r#"attachment; filename="tlsproxy""#
    );
    let md5 = first.headers()["md5"].to_str().unwrap().to_string();
    assert_eq!(md5.len(), 32);
    assert_eq!(first.text().await.unwrap(), "public-binary");

    let unchanged = s
        .http
        .get(s.url("/public/tools/tlsproxy/latest"))
        .header("md5", &md5)
        .send()
        .await
        .unwrap();
    assert_eq!(unchanged.status(), 304);
    assert_eq!(unchanged.headers()["md5"], md5);
    assert!(unchanged.bytes().await.unwrap().is_empty());

    let changed = s
        .http
        .get(s.url("/public/tools/tlsproxy/latest"))
        .header("md5", "00000000000000000000000000000000")
        .send()
        .await
        .unwrap();
    assert_eq!(changed.status(), 200);
    assert_eq!(changed.text().await.unwrap(), "public-binary");

    s.push_at("tools", "tlsproxy", "arm64", "5.0.1", "arm-binary")
        .await;
    let ambiguous = s
        .http
        .get(s.url("/public/tools/tlsproxy/latest"))
        .send()
        .await
        .unwrap();
    assert_eq!(ambiguous.status(), 400);

    let arm = s
        .http
        .get(s.url("/public/tools/tlsproxy/latest"))
        .header("arch", "arm64")
        .send()
        .await
        .unwrap();
    assert_eq!(arm.status(), 200);
    assert_eq!(arm.text().await.unwrap(), "arm-binary");

    // Query parameters are visible in logs and links, so when both are given
    // they deliberately win over a stale/default header.
    let query_wins = s
        .http
        .get(s.url("/public/tools/tlsproxy/latest?arch=amd64"))
        .header("arch", "arm64")
        .send()
        .await
        .unwrap();
    assert_eq!(query_wins.text().await.unwrap(), "public-binary");
}

#[tokio::test]
async fn public_download_can_be_disabled_by_server_config() {
    let s = server_with_options(RetentionConfig::default(), false).await;
    s.push("5.0.1", "private").await;
    let resp = s
        .http
        .get(s.url("/public/tools/tlsproxy/latest"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);
}

#[tokio::test]
async fn latest_never_serves_a_yanked_build() {
    let s = server().await;
    s.push("5.0.1", "good").await;
    s.push("5.0.1", "bad").await;
    s.admin(
        reqwest::Method::POST,
        "/api/v1/artifacts/tools/tlsproxy/amd64/5.0.1/2/yank",
    )
    .json(&serde_json::json!({"value": true}))
    .send()
    .await
    .unwrap();

    let resp = s
        .reader(
            reqwest::Method::GET,
            "/api/v1/artifacts/tools/tlsproxy/5.0.1/latest",
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.headers()["x-binstore-build"], "1");
    assert_eq!(resp.text().await.unwrap(), "good");
}

/// Guessing an arch would eventually hand a machine the wrong binary, so an
/// ambiguous request fails with the available choices instead.
#[tokio::test]
async fn latest_refuses_to_guess_between_arches() {
    let s = server().await;
    s.push("5.0.1", "amd64-bytes").await;
    s.admin(
        reqwest::Method::POST,
        "/api/v1/artifacts/tools/tlsproxy/arm64/5.0.1",
    )
    .body("arm64-bytes")
    .send()
    .await
    .unwrap();

    let ambiguous = s
        .reader(
            reqwest::Method::GET,
            "/api/v1/artifacts/tools/tlsproxy/5.0.1/latest",
        )
        .send()
        .await
        .unwrap();
    assert_eq!(ambiguous.status(), 400);
    let msg = ambiguous.json::<serde_json::Value>().await.unwrap()["error"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(msg.contains("amd64") && msg.contains("arm64"), "{msg}");

    // Naming one resolves it.
    let chosen = s
        .reader(
            reqwest::Method::GET,
            "/api/v1/artifacts/tools/tlsproxy/5.0.1/latest?arch=arm64",
        )
        .send()
        .await
        .unwrap();
    assert_eq!(chosen.status(), 200);
    assert_eq!(chosen.text().await.unwrap(), "arm64-bytes");
}

#[tokio::test]
async fn download_honours_byte_ranges() {
    let s = server().await;
    // 26 bytes, so offsets are easy to reason about.
    s.push("5.0.1", "abcdefghijklmnopqrstuvwxyz").await;
    let url = "/api/v1/download/tools/tlsproxy/amd64?pin=5.0.1";

    let full = s.reader(reqwest::Method::GET, url).send().await.unwrap();
    assert_eq!(full.status(), 200);
    assert_eq!(
        full.headers()["accept-ranges"],
        "bytes",
        "range support must be advertised even on full responses"
    );

    // bytes=0-9 is ten bytes, inclusive at both ends.
    let head = s
        .reader(reqwest::Method::GET, url)
        .header("Range", "bytes=0-9")
        .send()
        .await
        .unwrap();
    assert_eq!(head.status(), 206);
    assert_eq!(head.headers()["content-range"], "bytes 0-9/26");
    assert_eq!(head.headers()["content-length"], "10");
    assert_eq!(head.text().await.unwrap(), "abcdefghij");

    // Middle slice.
    let mid = s
        .reader(reqwest::Method::GET, url)
        .header("Range", "bytes=10-14")
        .send()
        .await
        .unwrap();
    assert_eq!(mid.status(), 206);
    assert_eq!(mid.headers()["content-range"], "bytes 10-14/26");
    assert_eq!(mid.text().await.unwrap(), "klmno");

    // Open-ended: the `curl -C -` resume pattern.
    let tail = s
        .reader(reqwest::Method::GET, url)
        .header("Range", "bytes=20-")
        .send()
        .await
        .unwrap();
    assert_eq!(tail.status(), 206);
    assert_eq!(tail.headers()["content-range"], "bytes 20-25/26");
    assert_eq!(tail.text().await.unwrap(), "uvwxyz");

    // Suffix.
    let suffix = s
        .reader(reqwest::Method::GET, url)
        .header("Range", "bytes=-6")
        .send()
        .await
        .unwrap();
    assert_eq!(suffix.status(), 206);
    assert_eq!(suffix.headers()["content-range"], "bytes 20-25/26");
    assert_eq!(suffix.text().await.unwrap(), "uvwxyz");
}

#[tokio::test]
async fn unsatisfiable_range_returns_416_with_the_real_length() {
    let s = server().await;
    s.push("5.0.1", "abcdefghijklmnopqrstuvwxyz").await;

    let resp = s
        .reader(
            reqwest::Method::GET,
            "/api/v1/download/tools/tlsproxy/amd64?pin=5.0.1",
        )
        .header("Range", "bytes=100-200")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 416);
    // Tells the client the true size so it can retry sensibly.
    assert_eq!(resp.headers()["content-range"], "bytes */26");
}

#[tokio::test]
async fn ranges_reassemble_into_the_original_bytes() {
    let s = server().await;
    // Larger than one chunk, to exercise real streaming rather than a single buffer.
    let body: &'static str = Box::leak("0123456789abcdef".repeat(4096).into_boxed_str());
    s.push("5.0.1", body).await;
    let url = "/api/v1/download/tools/tlsproxy/amd64/5.0.1/1";
    let total = body.len() as u64;

    // Fetch in 7000-byte slices and stitch them back together.
    let mut assembled = Vec::new();
    let mut offset = 0u64;
    while offset < total {
        let end = (offset + 6999).min(total - 1);
        let part = s
            .reader(reqwest::Method::GET, url)
            .header("Range", format!("bytes={offset}-{end}"))
            .send()
            .await
            .unwrap();
        assert_eq!(part.status(), 206);
        assert_eq!(
            part.headers()["content-range"],
            format!("bytes {offset}-{end}/{total}")
        );
        assembled.extend_from_slice(&part.bytes().await.unwrap());
        offset = end + 1;
    }
    assert_eq!(assembled.len() as u64, total);
    assert_eq!(assembled, body.as_bytes(), "ranges must reassemble exactly");
}

#[tokio::test]
async fn malformed_and_multi_ranges_fall_back_to_the_whole_object() {
    let s = server().await;
    s.push("5.0.1", "abcdefghijklmnopqrstuvwxyz").await;
    let url = "/api/v1/download/tools/tlsproxy/amd64?pin=5.0.1";

    // RFC 9110 lets a server ignore a Range it will not honour.
    for header in ["bytes=0-9,20-25", "items=0-9", "nonsense", "bytes=9-0"] {
        let resp = s
            .reader(reqwest::Method::GET, url)
            .header("Range", header)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            200,
            "Range: {header} should serve the whole object"
        );
        assert_eq!(resp.text().await.unwrap().len(), 26);
    }
}

#[tokio::test]
async fn yanked_builds_disappear_from_resolution_but_remain_listed() {
    let s = server().await;
    s.push("5.0.1", "good").await;
    s.push("5.0.1", "bad").await;

    s.admin(
        reqwest::Method::POST,
        "/api/v1/artifacts/tools/tlsproxy/amd64/5.0.1/2/yank",
    )
    .json(&serde_json::json!({"value": true}))
    .send()
    .await
    .unwrap();

    let resolved: serde_json::Value = s
        .reader(
            reqwest::Method::GET,
            "/api/v1/resolve/tools/tlsproxy/amd64?pin=5.0.1",
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(resolved["seq"], 1, "resolution must skip the yanked build");

    // Still visible, so an operator can see and undo it.
    let listed: Vec<serde_json::Value> = s
        .reader(
            reqwest::Method::GET,
            "/api/v1/artifacts/tools/tlsproxy/amd64/builds?pin=5.0.1",
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(listed.len(), 2);

    // An exact pin to the yanked build has no fallback.
    let exact = s
        .reader(
            reqwest::Method::GET,
            "/api/v1/resolve/tools/tlsproxy/amd64?pin=5.0.1.2",
        )
        .send()
        .await
        .unwrap();
    assert_eq!(exact.status(), 404);
}

#[tokio::test]
async fn identical_push_reports_dedup() {
    let s = server().await;
    let first = s.push("5.0.1", "same bytes").await;
    let second = s.push("5.0.1", "same bytes").await;
    assert_eq!(first["deduped"], false);
    assert_eq!(second["deduped"], true);
    assert_ne!(first["build"]["seq"], second["build"]["seq"]);
}

#[tokio::test]
async fn client_script_is_served_and_requires_auth() {
    let s = server().await;
    let anon = s.http.get(s.url("/client.sh")).send().await.unwrap();
    assert_eq!(anon.status(), 401);

    let body = s
        .reader(reqwest::Method::GET, "/client.sh")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(body.starts_with("#!/bin/sh"));
    assert!(body.contains("binstore reference shell client"));
}

// ---------------------------------------------------------------- UI

#[tokio::test]
async fn ui_requires_a_session_and_enforces_csrf() {
    let s = server().await;
    s.push("5.0.1", "x").await;

    // Anonymous browsing bounces to the login page.
    let anon = s.http.get(s.url("/")).send().await.unwrap();
    assert_eq!(anon.status(), 303);
    assert_eq!(anon.headers()["location"], "/login");

    // Wrong password does not create a session.
    let bad = s
        .http
        .post(s.url("/ui/login"))
        .form(&[("username", "admin"), ("password", "nope")])
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), 401);

    let ok = s
        .http
        .post(s.url("/ui/login"))
        .form(&[("username", "admin"), ("password", ADMIN_PASS)])
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 303);

    let page = s
        .http
        .get(s.url("/"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(page.contains("tlsproxy"));
    let csrf = page
        .split(r#"name="csrf" value=""#)
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("index carries a csrf token")
        .to_string();
    assert!(!csrf.is_empty());

    // A mutating post with the wrong token is refused even with a valid session.
    let forged = s
        .http
        .post(s.url("/ui/yank"))
        .form(&[
            ("group", "tools"),
            ("name", "tlsproxy"),
            ("arch", "amd64"),
            ("version", "5.0.1"),
            ("seq", "1"),
            ("value", "true"),
            ("csrf", "forged"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(forged.status(), 403);

    // The same request with the real token succeeds.
    let honest = s
        .http
        .post(s.url("/ui/yank"))
        .form(&[
            ("group", "tools"),
            ("name", "tlsproxy"),
            ("arch", "amd64"),
            ("version", "5.0.1"),
            ("seq", "1"),
            ("value", "true"),
            ("csrf", csrf.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(honest.status(), 303);

    let resolved = s
        .reader(
            reqwest::Method::GET,
            "/api/v1/resolve/tools/tlsproxy/amd64?pin=5.0.1",
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resolved.status(), 404, "the only build is now yanked");
}

#[tokio::test]
async fn builds_page_leads_with_build_time_and_trails_with_seq() {
    let s = server().await;
    s.push("5.0.1", "x").await;
    s.http
        .post(s.url("/ui/login"))
        .form(&[("username", "admin"), ("password", ADMIN_PASS)])
        .send()
        .await
        .unwrap();

    let page = s
        .http
        .get(s.url("/a/tools/tlsproxy/amd64/5.0.1"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();

    // Note `<thead>` also starts with `<th`, so it has to be skipped explicitly.
    let headers: Vec<&str> = page
        .match_indices("<th")
        .filter(|(i, _)| !page[*i..].starts_with("<thead"))
        .filter_map(|(i, _)| {
            let rest = &page[i..];
            let start = rest.find('>')? + 1;
            let end = rest.find("</th>")?;
            Some(rest[start..end].trim())
        })
        .collect();
    assert!(!headers.is_empty(), "the builds table should have headers");
    assert_eq!(
        headers.first(),
        Some(&"Build time"),
        "build time is what operators reason about, so it leads"
    );
    assert_eq!(
        headers.last(),
        Some(&"Seq"),
        "the sequence is machine-facing and trails"
    );
    // Builds are immutable: there must be no edit affordance.
    assert!(!page.to_lowercase().contains(">edit<"));
}

#[tokio::test]
async fn index_lists_one_row_per_artifact_not_per_arch() {
    let s = server().await;
    s.push_at("tools", "tlsproxy", "amd64", "5.0.1", "a").await;
    s.push_at("tools", "tlsproxy", "arm64", "5.0.1", "b").await;
    let html = s.ui_get("/").await;

    let rows = html.matches("<tr").count() - 1; // minus the header row
    assert_eq!(rows, 1, "two arches of one artifact are one row, not two");
    assert!(
        html.contains("amd64") && html.contains("arm64"),
        "both arches are chips"
    );
}

#[tokio::test]
async fn index_filters_by_query() {
    let s = server().await;
    s.push_at("tools", "tlsproxy", "amd64", "5.0.1", "a").await;
    s.push_at("tools", "otherthing", "amd64", "1.0.0", "b")
        .await;

    let all = s.ui_get("/").await;
    assert!(all.contains("tlsproxy") && all.contains("otherthing"));

    let filtered = s.ui_get("/?q=tlsp").await;
    assert!(filtered.contains("tlsproxy"));
    assert!(
        !filtered.contains("otherthing"),
        "q must exclude non-matches"
    );
}

#[tokio::test]
async fn sizes_are_human_readable_not_raw_bytes() {
    let s = server().await;
    let big = vec![0u8; 1_500_000];
    s.push_at("tools", "tlsproxy", "amd64", "5.0.1", big).await;
    let html = s.ui_get("/a/tools/tlsproxy/amd64/5.0.1").await;
    assert!(
        html.contains("1.4 MB"),
        "expected a human size, got:\n{html}"
    );
    assert!(
        !html.contains("1500000"),
        "raw byte counts are not for reading"
    );
}

#[tokio::test]
async fn artifact_page_lists_every_version_not_just_the_newest() {
    let s = server().await;
    s.push("5.0.0", "a").await;
    s.push("5.0.1", "b").await;
    s.push("5.0.2", "c").await;

    let html = s.ui_get("/a/tools/tlsproxy").await;
    for v in ["5.0.0", "5.0.1", "5.0.2"] {
        assert!(
            html.contains(v),
            "older versions must be reachable; missing {v}"
        );
    }
}

#[tokio::test]
async fn the_serving_build_is_marked_and_a_yanked_one_never_is() {
    let s = server().await;
    s.push("5.0.1", "one").await; // seq 1
    s.push("5.0.1", "two").await; // seq 2
    s.yank("tools", "tlsproxy", "amd64", "5.0.1", 2).await;

    let html = s.ui_get("/a/tools/tlsproxy/amd64/5.0.1").await;

    // Split on the literal opening of a classed row rather than bare "<tr":
    // the page's own <style> block spells out `tr.is-live`/`tr.is-dead` as CSS
    // selectors, so a plain "<tr" split would count that text as a row too.
    let live_rows: Vec<&str> = html
        .split(r#"<tr class="#)
        .filter(|r| r.starts_with("\"is-live"))
        .collect();
    assert_eq!(live_rows.len(), 1, "exactly one build serves a pin");
    assert!(
        live_rows[0].contains("5.0.1.1"),
        "yanking build 2 must move serving to build 1, got:\n{}",
        live_rows[0]
    );

    let dead_rows: Vec<&str> = html
        .split(r#"<tr class="#)
        .filter(|r| r.starts_with("\"is-dead"))
        .collect();
    assert_eq!(dead_rows.len(), 1);
    assert!(dead_rows[0].contains("5.0.1.2"));
}

#[tokio::test]
async fn a_build_page_offers_a_copyable_install_command() {
    let s = server().await;
    s.push("5.0.1", "x").await;
    let html = s.ui_get("/a/tools/tlsproxy/amd64/5.0.1").await;
    assert!(
        html.contains("data-copy="),
        "copy buttons are the point of the page"
    );
    assert!(
        html.contains("binstore get"),
        "the command must be ready to paste"
    );
}

/// The index's serving cell for one arch: from that arch's chip to the end of
/// the `<div>` wrapping it.
///
/// Four independent `contains()` calls over the whole page cannot tell "amd64
/// serves 5.0.1.1" from "the page mentions amd64 somewhere and 5.0.1.1
/// somewhere else" — a page that paired every arch with the wrong build would
/// pass, and `"amd64"` is free anyway because the upload form hardcodes it.
fn index_serving_cell<'a>(html: &'a str, arch: &str) -> &'a str {
    let open = format!(r#"<div><span class="chip arch">{arch}</span>"#);
    let start = html
        .find(&open)
        .unwrap_or_else(|| panic!("no serving cell for {arch} in:\n{html}"));
    let rest = &html[start + open.len()..];
    &rest[..rest.find("</div>").expect("unterminated serving cell")]
}

#[tokio::test]
async fn index_serving_cell_pairs_each_arch_with_its_own_build() {
    // seq is only comparable within one (group, name, arch, version); sorting
    // builds across arches together and rendering `full_id()` with no arch
    // silently presents one arch's build as if it were the whole artifact's.
    let s = server().await;
    s.push_at("tools", "tlsproxy", "amd64", "5.0.1", "a").await;
    s.push_at("tools", "tlsproxy", "arm64", "5.0.2", "b").await;

    let html = s.ui_get("/").await;
    let amd = index_serving_cell(&html, "amd64");
    let arm = index_serving_cell(&html, "arm64");

    assert!(
        amd.contains("5.0.1.1"),
        "amd64's cell must name its own build: {amd}"
    );
    assert!(
        !amd.contains("5.0.2.1"),
        "amd64's cell must not carry arm64's build: {amd}"
    );
    assert!(
        arm.contains("5.0.2.1"),
        "arm64's cell must name its own build: {arm}"
    );
    assert!(
        !arm.contains("5.0.1.1"),
        "arm64's cell must not carry amd64's build: {arm}"
    );
}

/// Spec §6.2: the badge has to say, in words, which of the two claims it is
/// making. `serving 5.0.0` is "what a client pinned to 5.0.0 gets"; only
/// `serving *` is "what my machines pull". The page used to compute its live
/// row from its own version pin, so the newest 5.0.0 build was marked exactly
/// as the newest 5.0.1 build — an operator reading that yanks the wrong one.
#[tokio::test]
async fn a_superseded_versions_newest_build_never_claims_to_be_what_machines_pull() {
    let s = server().await;
    s.push("5.0.0", "old").await;
    s.push("5.0.1", "new").await;

    let old = s.ui_get("/a/tools/tlsproxy/amd64/5.0.0").await;
    let row = build_row(&old, "5.0.0.1");
    assert!(
        row.contains("serving 5.0.0"),
        "it is still what a client pinned to 5.0.0 receives: {row}"
    );
    assert!(
        !row.contains("serving *"),
        "5.0.1 exists, so nothing here is what an unpinned client receives: {row}"
    );
    assert!(
        !row.contains("is-live"),
        "the filled rail means 'what machines pull' everywhere else in this UI: {row}"
    );

    let new = s.ui_get("/a/tools/tlsproxy/amd64/5.0.1").await;
    let row = build_row(&new, "5.0.1.1");
    assert!(row.contains("serving 5.0.1"), "{row}");
    assert!(
        row.contains("serving *"),
        "this is the arch-wide winner: {row}"
    );
    assert!(
        row.contains(r#"aria-label="what an unpinned amd64 client receives""#),
        "a coloured dot says nothing to a screen reader: {row}"
    );
}

/// The same two badges, with the same meaning, on the artifact page.
#[tokio::test]
async fn the_artifact_page_distinguishes_the_two_serving_claims() {
    let s = server().await;
    s.push("5.0.0", "old").await;
    s.push("5.0.1", "new").await;

    let html = s.ui_get("/a/tools/tlsproxy").await;
    let rows: Vec<&str> = html.split("<tr").collect();
    let row_for = |v: &str| {
        rows.iter()
            .find(|r| r.contains(&format!("{v}.1")))
            .unwrap_or_else(|| panic!("no row for {v} in:\n{html}"))
            .to_string()
    };
    let old = row_for("5.0.0");
    assert!(old.contains("serving 5.0.0"), "{old}");
    assert!(!old.contains("serving *"), "5.0.1 supersedes it: {old}");
    let new = row_for("5.0.1");
    assert!(
        new.contains("serving 5.0.1") && new.contains("serving *"),
        "{new}"
    );
}

/// A yanked build is what an unpinned client stops receiving, so the badge has
/// to move with the yank rather than stay on the newest row.
#[tokio::test]
async fn yanking_the_arch_winner_moves_the_unpinned_badge_to_the_next_build() {
    let s = server().await;
    s.push("5.0.0", "old").await;
    s.push("5.0.1", "new").await;
    s.yank("tools", "tlsproxy", "amd64", "5.0.1", 1).await;

    let old = s.ui_get("/a/tools/tlsproxy/amd64/5.0.0").await;
    let row = build_row(&old, "5.0.0.1");
    assert!(
        row.contains("serving *"),
        "with 5.0.1 yanked, 5.0.0.1 is what an unpinned client receives: {row}"
    );

    let new = s.ui_get("/a/tools/tlsproxy/amd64/5.0.1").await;
    let row = build_row(&new, "5.0.1.1");
    assert!(
        !row.contains("serving"),
        "a yanked build serves nothing: {row}"
    );
}

/// One `<tr>` of a build table, found by the build id it carries.
fn build_row<'a>(html: &'a str, full_id: &str) -> &'a str {
    html.split("<tr")
        .find(|r| r.contains(&format!(r#"class="mono id">{full_id}<"#)))
        .unwrap_or_else(|| panic!("no row for build {full_id} in:\n{html}"))
}

#[tokio::test]
async fn the_prune_preview_destroys_nothing() {
    // `Store::push` calls `prune_version` with `dry_run = false` after every
    // push, so simply pushing more than `keep_per_version` builds of one
    // version never leaves anything extra for `prune_all` to find — the store
    // already deleted the excess in real time as each push landed. The only
    // way a build ends up genuinely "doomed but not yet gone" is to be
    // protected (exempt from that push-time prune) while later builds
    // accumulate past it, then unprotected afterwards with no further push to
    // trigger cleanup — exactly the situation a manual prune run exists for.
    let s = server_with_retention(RetentionConfig {
        keep_per_version: 2,
        sweep_grace_secs: 3600,
        prune_interval_secs: 3600,
    })
    .await;

    let first = s.push_at("tools", "tlsproxy", "amd64", "5.0.1", "1").await;
    let seq1 = first["build"]["seq"].as_u64().unwrap();
    let set_protected = |value: bool| {
        s.admin(
            reqwest::Method::POST,
            &format!("/api/v1/artifacts/tools/tlsproxy/amd64/5.0.1/{seq1}/protect"),
        )
        .json(&serde_json::json!({"value": value}))
        .send()
    };
    assert!(set_protected(true).await.unwrap().status().is_success());

    // Non-protected builds now accumulate past keep=2; the push-time prune
    // already deleted build 2 (the oldest excess) for real, leaving the
    // protected build 1, plus 3 and 4.
    s.push_at("tools", "tlsproxy", "amd64", "5.0.1", "2").await;
    s.push_at("tools", "tlsproxy", "amd64", "5.0.1", "3").await;
    s.push_at("tools", "tlsproxy", "amd64", "5.0.1", "4").await;

    // Build 1 loses its exemption with no push to re-trigger cleanup, so it is
    // now outside the keep-2 window but still sitting in the store.
    assert!(set_protected(false).await.unwrap().status().is_success());

    let html = s.ui_get("/prune").await;
    assert!(
        html.contains("5.0.1.1"),
        "the preview must name what would go:\n{html}"
    );

    // A GET must not have deleted anything: builds 1, 3 and 4 are all still listed.
    let after: Vec<serde_json::Value> = s
        .reader(
            reqwest::Method::GET,
            "/api/v1/artifacts/tools/tlsproxy/amd64/builds?pin=5.0.1",
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(after.len(), 3, "a preview is a GET and must delete nothing");

    assert!(
        html.contains(r#"action="/ui/prune""#),
        "the preview must offer the confirm that actually prunes"
    );
}

#[tokio::test]
async fn health_is_public_and_catalog_pages_are_bounded() {
    let s = server().await;
    for version in ["1.0.0", "2.0.0", "3.0.0"] {
        s.push(version, version).await;
    }
    let health: serde_json::Value = s
        .http
        .get(s.url("/healthz"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["status"], "ok");
    assert!(health["build"].as_str().is_some_and(|v| !v.is_empty()));
    assert!(
        s.http
            .get(s.url("/readyz"))
            .send()
            .await
            .unwrap()
            .status()
            .is_success()
    );

    let first: serde_json::Value = s
        .reader(
            reqwest::Method::GET,
            "/api/v1/catalog/groups/tools/artifacts/tlsproxy/versions?limit=2",
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(first["items"], serde_json::json!(["3.0.0", "2.0.0"]));
    assert_eq!(first["next_cursor"], "0000000000000002");
    let second: serde_json::Value = s
        .reader(
            reqwest::Method::GET,
            "/api/v1/catalog/groups/tools/artifacts/tlsproxy/versions?limit=2&cursor=0000000000000002",
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(second["items"], serde_json::json!(["1.0.0"]));
    assert!(second["next_cursor"].is_null());
}

#[tokio::test]
async fn selector_delete_api_previews_then_rejects_a_stale_token() {
    let s = server().await;
    s.push("5.0.0", "one").await;
    let plan: serde_json::Value = s
        .admin(
            reqwest::Method::POST,
            "/api/v1/delete/tools/tlsproxy/amd64/5/plan",
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    s.push("5.1.0", "two").await;
    let stale = s
        .admin(
            reqwest::Method::POST,
            "/api/v1/delete/tools/tlsproxy/amd64/5",
        )
        .json(&serde_json::json!({"token": plan["token"], "include_protected": false}))
        .send()
        .await
        .unwrap();
    assert_eq!(stale.status(), reqwest::StatusCode::CONFLICT);
}
