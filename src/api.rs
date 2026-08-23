//! HTTP API.
//!
//! Every route here is usable from plain `curl`, because that is how a fresh
//! machine bootstraps and how the shell client works. The web UI is built on
//! these same endpoints — it has no privileged routes of its own.

use crate::auth::{AdminAccess, AuthContext, Principal, ReadAccess, SESSION_COOKIE};
use crate::model::{Build, Coords, Ident, ParseError, Pin, Version};
use crate::store::{DeletePlan, Store, StoreError};
use axum::body::Body;
use axum::extract::{FromRef, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::Arc;

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<Store>,
    pub auth: Arc<AuthContext>,
    pub default_public_download: bool,
}

impl FromRef<AppState> for Arc<AuthContext> {
    fn from_ref(state: &AppState) -> Arc<AuthContext> {
        state.auth.clone()
    }
}

// ---------------------------------------------------------------- errors

pub struct ApiError(pub StatusCode, pub String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({ "error": self.1 }))).into_response()
    }
}

impl From<ParseError> for ApiError {
    fn from(e: ParseError) -> Self {
        ApiError(StatusCode::BAD_REQUEST, e.to_string())
    }
}

impl From<StoreError> for ApiError {
    fn from(e: StoreError) -> Self {
        let code = match &e {
            StoreError::NotFound(_) => StatusCode::NOT_FOUND,
            // A row pointing at absent bytes is server damage, not a client error.
            StoreError::MissingObject { .. } => StatusCode::INTERNAL_SERVER_ERROR,
            StoreError::Body(_) => StatusCode::BAD_REQUEST,
            StoreError::StalePlan => StatusCode::CONFLICT,
            StoreError::Protected(_) => StatusCode::CONFLICT,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        ApiError(code, e.to_string())
    }
}

type ApiResult<T> = Result<T, ApiError>;

fn coords(group: String, name: String, arch: String) -> ApiResult<Coords> {
    Ok(Coords {
        group: Ident::new(group)?,
        name: Ident::new(name)?,
        arch: Ident::new(arch)?,
    })
}

fn parse_pin(q: &BTreeMap<String, String>) -> ApiResult<Pin> {
    match q.get("pin") {
        None => Ok(Pin::any()),
        Some(s) => Ok(s.parse()?),
    }
}

fn flag(q: &BTreeMap<String, String>, key: &str) -> bool {
    matches!(q.get(key).map(String::as_str), Some("true" | "1" | "yes"))
}

// ---------------------------------------------------------------- responses

#[derive(Serialize)]
struct ArtifactSummary {
    group: String,
    name: String,
    arch: String,
    builds: usize,
    versions: Vec<String>,
    latest: Option<Build>,
}

#[derive(Serialize)]
struct Page<T> {
    items: Vec<T>,
    next_cursor: Option<String>,
}

fn page<T: Clone>(items: &[T], q: &BTreeMap<String, String>) -> ApiResult<Page<T>> {
    let limit = q
        .get("limit")
        .map(|s| s.parse::<usize>())
        .transpose()
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "limit must be an integer".into()))?
        .unwrap_or(50)
        .clamp(1, 500);
    let offset = match q.get("cursor") {
        None => 0,
        Some(cursor) => {
            let bytes = hex::decode(cursor)
                .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid cursor".into()))?;
            let raw: [u8; 8] = bytes
                .try_into()
                .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid cursor".into()))?;
            u64::from_be_bytes(raw) as usize
        }
    };
    if offset > items.len() {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid cursor".into()));
    }
    let end = (offset + limit).min(items.len());
    Ok(Page {
        items: items[offset..end].to_vec(),
        next_cursor: (end < items.len()).then(|| hex::encode((end as u64).to_be_bytes())),
    })
}

/// `key=value` rendering of a build — the sidecar format, so a shell client
/// never needs `jq`.
fn build_as_env(b: &Build) -> String {
    crate::config::render_kv(&[
        ("group", b.group.to_string()),
        ("name", b.name.to_string()),
        ("arch", b.arch.to_string()),
        ("version", b.version.to_string()),
        ("build", b.seq.to_string()),
        ("build_time", crate::fmt_time(b.build_time_ms)),
        ("build_time_ms", b.build_time_ms.to_string()),
        ("sha256", b.sha256.clone()),
        ("md5", b.md5.clone()),
        ("size", b.size.to_string()),
        ("protected", b.protected.to_string()),
        ("yanked", b.yanked.to_string()),
    ])
}

// ---------------------------------------------------------------- read

async fn list_artifacts(
    _: ReadAccess,
    State(st): State<AppState>,
) -> ApiResult<Json<Vec<ArtifactSummary>>> {
    let builds = st.store.all_builds().await?;
    let mut by_coords: BTreeMap<Coords, Vec<Build>> = BTreeMap::new();
    for b in builds {
        by_coords.entry(b.coords()).or_default().push(b);
    }
    let out = by_coords
        .into_iter()
        .map(|(c, mut bs)| {
            bs.sort_by_key(|b| std::cmp::Reverse(b.order_key()));
            let mut versions: Vec<String> = bs.iter().map(|b| b.version.to_string()).collect();
            versions.dedup();
            ArtifactSummary {
                group: c.group.to_string(),
                name: c.name.to_string(),
                arch: c.arch.to_string(),
                builds: bs.len(),
                versions,
                latest: bs.iter().find(|b| !b.yanked).cloned(),
            }
        })
        .collect();
    Ok(Json(out))
}

async fn catalog_groups(
    _: ReadAccess,
    State(st): State<AppState>,
    Query(q): Query<BTreeMap<String, String>>,
) -> ApiResult<Json<Page<String>>> {
    let mut groups: Vec<String> = st
        .store
        .all_builds()
        .await?
        .into_iter()
        .map(|b| b.group.to_string())
        .collect();
    groups.sort();
    groups.dedup();
    Ok(Json(page(&groups, &q)?))
}

async fn catalog_artifacts(
    _: ReadAccess,
    State(st): State<AppState>,
    Path(group): Path<String>,
    Query(q): Query<BTreeMap<String, String>>,
) -> ApiResult<Json<Page<serde_json::Value>>> {
    let group = Ident::new(group)?;
    let mut by_name: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for b in st
        .store
        .all_builds()
        .await?
        .into_iter()
        .filter(|b| b.group == group)
    {
        by_name
            .entry(b.name.to_string())
            .or_default()
            .push(b.arch.to_string());
    }
    let items: Vec<_> = by_name
        .into_iter()
        .map(|(name, mut arches)| {
            arches.sort();
            arches.dedup();
            serde_json::json!({"name": name, "arches": arches})
        })
        .collect();
    Ok(Json(page(&items, &q)?))
}

async fn catalog_versions(
    _: ReadAccess,
    State(st): State<AppState>,
    Path((group, name)): Path<(String, String)>,
    Query(q): Query<BTreeMap<String, String>>,
) -> ApiResult<Json<Page<String>>> {
    let group = Ident::new(group)?;
    let name = Ident::new(name)?;
    let arch = q.get("arch").map(|s| Ident::new(s.clone())).transpose()?;
    let mut versions: Vec<Version> = st
        .store
        .all_builds()
        .await?
        .into_iter()
        .filter(|b| {
            b.group == group && b.name == name && arch.as_ref().is_none_or(|a| &b.arch == a)
        })
        .map(|b| b.version)
        .collect();
    versions.sort_by(|a, b| b.cmp(a));
    versions.dedup();
    let items: Vec<String> = versions.into_iter().map(|v| v.to_string()).collect();
    Ok(Json(page(&items, &q)?))
}

async fn catalog_builds(
    _: ReadAccess,
    State(st): State<AppState>,
    Path((group, name, arch)): Path<(String, String, String)>,
    Query(q): Query<BTreeMap<String, String>>,
) -> ApiResult<Json<Page<Build>>> {
    let c = coords(group, name, arch)?;
    let pin = parse_pin(&q)?;
    let builds = st.store.list_builds(&c, &pin).await?;
    Ok(Json(page(&builds, &q)?))
}

async fn healthz() -> Json<serde_json::Value> {
    Json(
        serde_json::json!({"status": "ok", "version": env!("CARGO_PKG_VERSION"), "build": crate::BUILD_ID}),
    )
}

async fn readyz(State(st): State<AppState>) -> ApiResult<Json<serde_json::Value>> {
    st.store.ready().await?;
    Ok(Json(serde_json::json!({"status": "ready"})))
}

async fn artifact_detail(
    _: ReadAccess,
    State(st): State<AppState>,
    Path((group, name)): Path<(String, String)>,
) -> ApiResult<Json<Vec<ArtifactSummary>>> {
    let group = Ident::new(group)?;
    let name = Ident::new(name)?;
    let all = st.store.all_builds().await?;
    let mut by_coords: BTreeMap<Coords, Vec<Build>> = BTreeMap::new();
    for b in all
        .into_iter()
        .filter(|b| b.group == group && b.name == name)
    {
        by_coords.entry(b.coords()).or_default().push(b);
    }
    let out = by_coords
        .into_iter()
        .map(|(c, mut bs)| {
            bs.sort_by_key(|b| std::cmp::Reverse(b.order_key()));
            let mut versions: Vec<String> = bs.iter().map(|b| b.version.to_string()).collect();
            versions.dedup();
            ArtifactSummary {
                group: c.group.to_string(),
                name: c.name.to_string(),
                arch: c.arch.to_string(),
                builds: bs.len(),
                versions,
                latest: bs.iter().find(|b| !b.yanked).cloned(),
            }
        })
        .collect();
    Ok(Json(out))
}

async fn list_builds(
    _: ReadAccess,
    State(st): State<AppState>,
    Path((group, name, arch)): Path<(String, String, String)>,
    Query(q): Query<BTreeMap<String, String>>,
) -> ApiResult<Json<Vec<Build>>> {
    let c = coords(group, name, arch)?;
    let pin = parse_pin(&q)?;
    Ok(Json(st.store.list_builds(&c, &pin).await?))
}

async fn resolve(
    _: ReadAccess,
    State(st): State<AppState>,
    Path((group, name, arch)): Path<(String, String, String)>,
    Query(q): Query<BTreeMap<String, String>>,
) -> ApiResult<Response> {
    let c = coords(group, name, arch)?;
    let pin = parse_pin(&q)?;
    let build = st.store.resolve(&c, &pin).await?.ok_or_else(|| {
        // Never substitute a different build: a pin that quietly moves is worse
        // than a pin that breaks.
        let shown = if pin.is_empty() {
            "<any>".to_string()
        } else {
            pin.to_string()
        };
        ApiError(
            StatusCode::NOT_FOUND,
            format!("pin {shown} resolves to no build (it may have been yanked or pruned)"),
        )
    })?;

    if q.get("format").map(String::as_str) == Some("env") {
        return Ok((
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            build_as_env(&build),
        )
            .into_response());
    }
    Ok(Json(build).into_response())
}

/// Choose the arch for an arch-less request.
///
/// If the caller named one, use it. If the artifact only exists for a single
/// arch, that is unambiguous. Otherwise fail loudly with the choices rather than
/// picking one — a machine that silently starts getting arm64 binaries because
/// somebody pushed a new arch is a very unpleasant afternoon.
fn pick_arch(builds: &[Build], requested: Option<&String>) -> ApiResult<Ident> {
    if let Some(a) = requested {
        return Ok(Ident::new(a.clone())?);
    }
    let mut arches: Vec<&Ident> = builds.iter().map(|b| &b.arch).collect();
    arches.sort();
    arches.dedup();
    match arches.len() {
        0 => Err(ApiError(
            StatusCode::NOT_FOUND,
            "no builds for this artifact".into(),
        )),
        1 => Ok(arches[0].clone()),
        _ => Err(ApiError(
            StatusCode::BAD_REQUEST,
            format!(
                "several arches exist ({}); add ?arch=<arch>",
                arches
                    .iter()
                    .map(|a| a.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )),
    }
}

/// Every build of an artifact, newest first, optionally narrowed by arch.
async fn builds_of(
    st: &AppState,
    group: &Ident,
    name: &Ident,
    arch: Option<&Ident>,
) -> ApiResult<Vec<Build>> {
    let mut builds: Vec<Build> = st
        .store
        .all_builds()
        .await?
        .into_iter()
        .filter(|b| &b.group == group && &b.name == name)
        .filter(|b| arch.is_none_or(|a| &b.arch == a))
        .collect();
    // Numeric ordering, never lexicographic: "5.0.10" must outrank "5.0.9".
    builds.sort_by_key(|b| std::cmp::Reverse(b.order_key()));
    Ok(builds)
}

/// `GET /api/v1/artifacts/{group}/{name}/{arch_or_pin}`
///
/// The third segment is a pin when it is numeric and dotted (`2`, `2.0`,
/// `2.0.1`, `2.0.1.7`) and an arch otherwise (`amd64`). Versions are always
/// numeric and arch names never are, so the two cannot collide in practice.
async fn artifact_by_selector(
    _: ReadAccess,
    State(st): State<AppState>,
    Path((group, name, selector)): Path<(String, String, String)>,
    Query(q): Query<BTreeMap<String, String>>,
) -> ApiResult<Json<Vec<Build>>> {
    let group = Ident::new(group)?;
    let name = Ident::new(name)?;

    if let Ok(pin) = selector.parse::<Pin>()
        && !pin.is_empty()
    {
        let arch = q.get("arch").map(|a| Ident::new(a.clone())).transpose()?;
        let all = builds_of(&st, &group, &name, arch.as_ref()).await?;
        return Ok(Json(
            all.into_iter()
                .filter(|b| pin.matches(&b.version, b.seq))
                .collect(),
        ));
    }

    let arch = Ident::new(selector)?;
    Ok(Json(builds_of(&st, &group, &name, Some(&arch)).await?))
}

/// `GET /api/v1/artifacts/{group}/{name}/{pin}/latest` — the binary itself.
async fn latest_pinned(
    _: ReadAccess,
    State(st): State<AppState>,
    Path((group, name, selector)): Path<(String, String, String)>,
    Query(q): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let pin: Pin = selector.parse()?;
    latest_impl(st, group, name, pin, q, headers).await
}

/// `GET /api/v1/artifacts/{group}/{name}/latest` — newest build of any version.
async fn latest_any(
    _: ReadAccess,
    State(st): State<AppState>,
    Path((group, name)): Path<(String, String)>,
    Query(q): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    latest_impl(st, group, name, Pin::any(), q, headers).await
}

async fn latest_impl(
    st: AppState,
    group: String,
    name: String,
    pin: Pin,
    q: BTreeMap<String, String>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let build = latest_build(&st, group, name, &pin, q.get("arch")).await?;
    stream_build(&st, build, range_of(&headers).as_deref()).await
}

async fn latest_build(
    st: &AppState,
    group: String,
    name: String,
    pin: &Pin,
    requested_arch: Option<&String>,
) -> ApiResult<Build> {
    let group = Ident::new(group)?;
    let name = Ident::new(name)?;
    let candidates = builds_of(st, &group, &name, None).await?;
    let arch = pick_arch(&candidates, requested_arch)?;

    let c = Coords { group, name, arch };
    st.store.resolve(&c, pin).await?.ok_or_else(|| {
        let shown = if pin.is_empty() {
            "<any>".to_string()
        } else {
            pin.to_string()
        };
        ApiError(
            StatusCode::NOT_FOUND,
            format!("pin {shown} resolves to no build for {}", c.arch),
        )
    })
}

/// Public curl-friendly latest download. Sending the previously returned hex
/// `md5` header turns this into a cheap change check with a 304 response.
async fn public_latest(
    State(st): State<AppState>,
    Path((group, name)): Path<(String, String)>,
    Query(q): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    if !st.default_public_download {
        return Err(ApiError(StatusCode::NOT_FOUND, "not found".into()));
    }
    let header_arch = headers
        .get("arch")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let requested_arch = q.get("arch").or(header_arch.as_ref());
    let build = latest_build(&st, group, name, &Pin::any(), requested_arch).await?;
    let unchanged = headers
        .get("md5")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|md5| md5.eq_ignore_ascii_case(&build.md5));
    if unchanged {
        return Ok((StatusCode::NOT_MODIFIED, download_headers(&build)).into_response());
    }
    stream_build(&st, build, range_of(&headers).as_deref()).await
}

fn download_headers(b: &Build) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{}\"", b.name)) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    // Advertise range support on every download response, including full ones,
    // so clients know they may resume.
    h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    // Let a curl-only client verify and record provenance without a second call.
    for (name, value) in [
        ("md5", b.md5.clone()),
        ("x-binstore-sha256", b.sha256.clone()),
        ("x-binstore-md5", b.md5.clone()),
        ("x-binstore-version", b.version.to_string()),
        ("x-binstore-build", b.seq.to_string()),
        ("x-binstore-build-time-ms", b.build_time_ms.to_string()),
    ] {
        if let Ok(v) = HeaderValue::from_str(&value) {
            h.insert(name, v);
        }
    }
    h
}

/// Serve a build, honouring `Range` when present.
///
/// A blob is immutable and content-addressed, so a range request is always safe:
/// the bytes behind a given build can never change underneath a resuming client.
async fn stream_build(st: &AppState, b: Build, range_header: Option<&str>) -> ApiResult<Response> {
    let mut headers = download_headers(&b);

    match crate::range::evaluate(range_header, b.size) {
        crate::range::RangeRequest::Whole => {
            if let Ok(v) = HeaderValue::from_str(&b.size.to_string()) {
                headers.insert(header::CONTENT_LENGTH, v);
            }
            let stream = st.store.open_blob(&b).await?;
            Ok((headers, Body::from_stream(stream)).into_response())
        }

        crate::range::RangeRequest::Partial(want) => {
            let (served, stream) = st.store.open_blob_range(&b, Some(want)).await?;
            let len = served.end.saturating_sub(served.start);
            if let Ok(v) = HeaderValue::from_str(&len.to_string()) {
                headers.insert(header::CONTENT_LENGTH, v);
            }
            // Content-Range is inclusive at both ends, unlike the internal range.
            if let Ok(v) = HeaderValue::from_str(&format!(
                "bytes {}-{}/{}",
                served.start,
                served.end.saturating_sub(1),
                b.size
            )) {
                headers.insert(header::CONTENT_RANGE, v);
            }
            Ok((
                StatusCode::PARTIAL_CONTENT,
                headers,
                Body::from_stream(stream),
            )
                .into_response())
        }

        crate::range::RangeRequest::Unsatisfiable => {
            if let Ok(v) = HeaderValue::from_str(&format!("bytes */{}", b.size)) {
                headers.insert(header::CONTENT_RANGE, v);
            }
            headers.remove(header::CONTENT_TYPE);
            headers.remove(header::CONTENT_DISPOSITION);
            Ok((StatusCode::RANGE_NOT_SATISFIABLE, headers).into_response())
        }
    }
}

fn range_of(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
}

async fn download_by_pin(
    _: ReadAccess,
    State(st): State<AppState>,
    Path((group, name, arch)): Path<(String, String, String)>,
    Query(q): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let c = coords(group, name, arch)?;
    let pin = parse_pin(&q)?;
    let build = st
        .store
        .resolve(&c, &pin)
        .await?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "pin resolves to no build".into()))?;
    stream_build(&st, build, range_of(&headers).as_deref()).await
}

async fn download_exact(
    _: ReadAccess,
    State(st): State<AppState>,
    Path((group, name, arch, version, seq)): Path<(String, String, String, String, u64)>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let c = coords(group, name, arch)?;
    let v: Version = version.parse()?;
    let build = st
        .store
        .get_build(&c, &v, seq)
        .await?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, format!("build {v}.{seq} not found")))?;
    stream_build(&st, build, range_of(&headers).as_deref()).await
}

/// Read-token protected like every other read: a bootstrapping machine needs
/// that token anyway, so leaving this open would buy nothing.
async fn client_script(_: ReadAccess) -> Response {
    (
        [(header::CONTENT_TYPE, "text/x-shellscript; charset=utf-8")],
        include_str!("../assets/client.sh"),
    )
        .into_response()
}

// ---------------------------------------------------------------- write

async fn push_build(
    AdminAccess(who): AdminAccess,
    State(st): State<AppState>,
    Path((group, name, arch, version)): Path<(String, String, String, String)>,
    body: Body,
) -> ApiResult<Json<serde_json::Value>> {
    let c = coords(group, name, arch)?;
    let v: Version = version.parse()?;
    let outcome = st
        .store
        .push(&c, v, body.into_data_stream(), who.name())
        .await?;
    Ok(Json(serde_json::json!({
        "build": outcome.build,
        "deduped": outcome.deduped,
        "pruned": outcome.pruned,
    })))
}

async fn delete_one(
    _: AdminAccess,
    State(st): State<AppState>,
    Path((group, name, arch, version, seq)): Path<(String, String, String, String, u64)>,
) -> ApiResult<Json<Build>> {
    let c = coords(group, name, arch)?;
    let v: Version = version.parse()?;
    Ok(Json(st.store.delete_build(&c, &v, seq).await?))
}

async fn delete_all_of_version(
    _: AdminAccess,
    State(st): State<AppState>,
    Path((group, name, arch, version)): Path<(String, String, String, String)>,
) -> ApiResult<Json<Vec<Build>>> {
    let c = coords(group, name, arch)?;
    let v: Version = version.parse()?;
    Ok(Json(st.store.delete_version(&c, &v).await?))
}

async fn plan_delete(
    _: AdminAccess,
    State(st): State<AppState>,
    Path((group, name, arch, selector)): Path<(String, String, String, String)>,
) -> ApiResult<Json<DeletePlan>> {
    let c = coords(group, name, arch)?;
    let selector: Pin = selector.parse()?;
    if selector.is_empty() {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "delete selector cannot be empty".into(),
        ));
    }
    Ok(Json(st.store.plan_delete(&c, &selector).await?))
}

#[derive(serde::Deserialize)]
struct ExecuteDeleteBody {
    token: String,
    #[serde(default)]
    include_protected: bool,
}

async fn execute_delete(
    _: AdminAccess,
    State(st): State<AppState>,
    Path((group, name, arch, selector)): Path<(String, String, String, String)>,
    Json(body): Json<ExecuteDeleteBody>,
) -> ApiResult<Json<Vec<Build>>> {
    let c = coords(group, name, arch)?;
    let selector: Pin = selector.parse()?;
    if selector.is_empty() {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "delete selector cannot be empty".into(),
        ));
    }
    Ok(Json(
        st.store
            .execute_delete(&c, &selector, &body.token, body.include_protected)
            .await?,
    ))
}

#[derive(serde::Deserialize)]
struct FlagBody {
    #[serde(default)]
    value: Option<bool>,
}

async fn set_yank(
    _: AdminAccess,
    State(st): State<AppState>,
    Path((group, name, arch, version, seq)): Path<(String, String, String, String, u64)>,
    body: Option<Json<FlagBody>>,
) -> ApiResult<Json<Build>> {
    let c = coords(group, name, arch)?;
    let v: Version = version.parse()?;
    let value = body.and_then(|b| b.value).unwrap_or(true);
    Ok(Json(st.store.set_yanked(&c, &v, seq, value).await?))
}

async fn set_protect(
    _: AdminAccess,
    State(st): State<AppState>,
    Path((group, name, arch, version, seq)): Path<(String, String, String, String, u64)>,
    body: Option<Json<FlagBody>>,
) -> ApiResult<Json<Build>> {
    let c = coords(group, name, arch)?;
    let v: Version = version.parse()?;
    let value = body.and_then(|b| b.value).unwrap_or(true);
    Ok(Json(st.store.set_protected(&c, &v, seq, value).await?))
}

async fn prune(
    _: AdminAccess,
    State(st): State<AppState>,
    Query(q): Query<BTreeMap<String, String>>,
) -> ApiResult<Json<serde_json::Value>> {
    let keep = q
        .get("keep")
        .and_then(|s| s.parse().ok())
        .unwrap_or(st.store.retention.keep_per_version);
    let dry_run = flag(&q, "dry_run");
    let doomed = st.store.prune_all(keep, dry_run).await?;
    // Rows go first, then unreferenced bytes — and only outside the grace window.
    let sweep = st
        .store
        .sweep(st.store.retention.sweep_grace_secs, dry_run)
        .await?;
    Ok(Json(serde_json::json!({
        "dry_run": dry_run,
        "keep": keep,
        "removed_builds": doomed.iter().map(|b| format!("{}/{}/{} {}", b.group, b.name, b.arch, b.full_id())).collect::<Vec<_>>(),
        "swept_objects": sweep.deleted,
        "swept_staging": sweep.deleted_staging,
        "skipped_young": sweep.skipped_young,
    })))
}

async fn fsck(_: AdminAccess, State(st): State<AppState>) -> ApiResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(st.store.fsck().await?).unwrap()))
}

// ---------------------------------------------------------------- sessions

#[derive(serde::Deserialize)]
pub struct LoginBody {
    pub username: String,
    pub password: String,
}

async fn login(State(st): State<AppState>, Json(body): Json<LoginBody>) -> ApiResult<Response> {
    if body.username != st.auth.config.admin_user
        || !crate::auth::verify_password(&body.password, &st.auth.config.admin_password_hash)
    {
        return Err(ApiError(
            StatusCode::UNAUTHORIZED,
            "invalid credentials".into(),
        ));
    }
    let (token, csrf) = st.auth.sessions.create(&body.username);
    let cookie = st.auth.session_cookie(&token, 43200);
    let mut resp = Json(serde_json::json!({ "csrf": csrf })).into_response();
    resp.headers_mut()
        .insert(header::SET_COOKIE, HeaderValue::from_str(&cookie).unwrap());
    Ok(resp)
}

async fn logout(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(raw) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok())
        && let Some(token) = raw
            .split(';')
            .filter_map(|kv| kv.trim().split_once('='))
            .find(|(k, _)| *k == SESSION_COOKIE)
            .map(|(_, v)| v)
    {
        st.auth.sessions.remove(token);
    }
    let mut resp = Json(serde_json::json!({ "ok": true })).into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&st.auth.session_cookie("", 0)).unwrap(),
    );
    resp
}

/// Who am I — lets the UI and CLI check credentials without side effects.
async fn whoami(ReadAccess(p): ReadAccess) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "principal": match &p { Principal::Reader => "reader", Principal::Admin{..} => "admin" },
        "user": p.name(),
    }))
}

// ---------------------------------------------------------------- router

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/public/{group}/{name}/latest", get(public_latest))
        .route("/api/v1/whoami", get(whoami))
        .route("/api/v1/login", post(login))
        .route("/api/v1/logout", post(logout))
        .route("/api/v1/artifacts", get(list_artifacts))
        .route("/api/v1/catalog/groups", get(catalog_groups))
        .route(
            "/api/v1/catalog/groups/{group}/artifacts",
            get(catalog_artifacts),
        )
        .route(
            "/api/v1/catalog/groups/{group}/artifacts/{name}/versions",
            get(catalog_versions),
        )
        .route(
            "/api/v1/catalog/groups/{group}/artifacts/{name}/{arch}/builds",
            get(catalog_builds),
        )
        .route(
            "/api/v1/delete/{group}/{name}/{arch}/{selector}/plan",
            post(plan_delete),
        )
        .route(
            "/api/v1/delete/{group}/{name}/{arch}/{selector}",
            post(execute_delete),
        )
        .route("/api/v1/artifacts/{group}/{name}", get(artifact_detail))
        .route("/api/v1/artifacts/{group}/{name}/latest", get(latest_any))
        .route(
            "/api/v1/artifacts/{group}/{name}/{arch_or_pin}",
            get(artifact_by_selector),
        )
        .route(
            "/api/v1/artifacts/{group}/{name}/{arch_or_pin}/latest",
            get(latest_pinned),
        )
        .route(
            "/api/v1/artifacts/{group}/{name}/{arch_or_pin}/builds",
            get(list_builds),
        )
        .route("/api/v1/resolve/{group}/{name}/{arch_or_pin}", get(resolve))
        .route(
            "/api/v1/download/{group}/{name}/{arch_or_pin}",
            get(download_by_pin),
        )
        .route(
            "/api/v1/download/{group}/{name}/{arch_or_pin}/{version}/{seq}",
            get(download_exact),
        )
        .route(
            "/api/v1/artifacts/{group}/{name}/{arch_or_pin}/{version}",
            post(push_build).delete(delete_all_of_version),
        )
        .route(
            "/api/v1/artifacts/{group}/{name}/{arch_or_pin}/{version}/{seq}",
            delete(delete_one),
        )
        .route(
            "/api/v1/artifacts/{group}/{name}/{arch_or_pin}/{version}/{seq}/yank",
            post(set_yank),
        )
        .route(
            "/api/v1/artifacts/{group}/{name}/{arch_or_pin}/{version}/{seq}/protect",
            post(set_protect),
        )
        .route("/api/v1/prune", post(prune))
        .route("/api/v1/fsck", post(fsck))
        .route("/client.sh", get(client_script))
        .with_state(state)
}
