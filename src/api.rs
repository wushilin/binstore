//! HTTP API.
//!
//! Every route here is usable from plain `curl`, because that is how a fresh
//! machine bootstraps and how the shell client works. The web UI is built on
//! these same endpoints — it has no privileged routes of its own.

use crate::auth::{AdminAccess, AuthContext, Principal, ReadAccess, SESSION_COOKIE};
use crate::model::{Build, Coords, Ident, ParseError, Pin, Version};
use crate::store::{Store, StoreError};
use axum::body::Body;
use axum::extract::{FromRef, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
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
            bs.sort_by(|a, b| b.order_key().cmp(&a.order_key()));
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

async fn artifact_detail(
    _: ReadAccess,
    State(st): State<AppState>,
    Path((group, name)): Path<(String, String)>,
) -> ApiResult<Json<Vec<ArtifactSummary>>> {
    let group = Ident::new(group)?;
    let name = Ident::new(name)?;
    let all = st.store.all_builds().await?;
    let mut by_coords: BTreeMap<Coords, Vec<Build>> = BTreeMap::new();
    for b in all.into_iter().filter(|b| b.group == group && b.name == name) {
        by_coords.entry(b.coords()).or_default().push(b);
    }
    let out = by_coords
        .into_iter()
        .map(|(c, mut bs)| {
            bs.sort_by(|a, b| b.order_key().cmp(&a.order_key()));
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

fn download_headers(b: &Build) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{}\"", b.name)) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    if let Ok(v) = HeaderValue::from_str(&b.size.to_string()) {
        h.insert(header::CONTENT_LENGTH, v);
    }
    // Let a curl-only client verify and record provenance without a second call.
    for (name, value) in [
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

async fn stream_build(st: &AppState, b: Build) -> ApiResult<Response> {
    let headers = download_headers(&b);
    let stream = st.store.open_blob(&b).await?;
    Ok((headers, Body::from_stream(stream)).into_response())
}

async fn download_by_pin(
    _: ReadAccess,
    State(st): State<AppState>,
    Path((group, name, arch)): Path<(String, String, String)>,
    Query(q): Query<BTreeMap<String, String>>,
) -> ApiResult<Response> {
    let c = coords(group, name, arch)?;
    let pin = parse_pin(&q)?;
    let build = st
        .store
        .resolve(&c, &pin)
        .await?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "pin resolves to no build".into()))?;
    stream_build(&st, build).await
}

async fn download_exact(
    _: ReadAccess,
    State(st): State<AppState>,
    Path((group, name, arch, version, seq)): Path<(String, String, String, String, u64)>,
) -> ApiResult<Response> {
    let c = coords(group, name, arch)?;
    let v: Version = version.parse()?;
    let build = st
        .store
        .get_build(&c, &v, seq)
        .await?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, format!("build {v}.{seq} not found")))?;
    stream_build(&st, build).await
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

async fn login(
    State(st): State<AppState>,
    Json(body): Json<LoginBody>,
) -> ApiResult<Response> {
    if body.username != st.auth.config.admin_user
        || !crate::auth::verify_password(&body.password, &st.auth.config.admin_password_hash)
    {
        return Err(ApiError(
            StatusCode::UNAUTHORIZED,
            "invalid credentials".into(),
        ));
    }
    let (token, csrf) = st.auth.sessions.create(&body.username);
    let cookie = format!(
        "{SESSION_COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200"
    );
    let mut resp = Json(serde_json::json!({ "csrf": csrf })).into_response();
    resp.headers_mut()
        .insert(header::SET_COOKIE, HeaderValue::from_str(&cookie).unwrap());
    Ok(resp)
}

async fn logout(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(raw) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) {
        if let Some(token) = raw
            .split(';')
            .filter_map(|kv| kv.trim().split_once('='))
            .find(|(k, _)| *k == SESSION_COOKIE)
            .map(|(_, v)| v)
        {
            st.auth.sessions.remove(token);
        }
    }
    let mut resp = Json(serde_json::json!({ "ok": true })).into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_static(
            "binstore_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0",
        ),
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
        .route("/api/v1/whoami", get(whoami))
        .route("/api/v1/login", post(login))
        .route("/api/v1/logout", post(logout))
        .route("/api/v1/artifacts", get(list_artifacts))
        .route("/api/v1/artifacts/{group}/{name}", get(artifact_detail))
        .route(
            "/api/v1/artifacts/{group}/{name}/{arch}/builds",
            get(list_builds),
        )
        .route("/api/v1/resolve/{group}/{name}/{arch}", get(resolve))
        .route("/api/v1/download/{group}/{name}/{arch}", get(download_by_pin))
        .route(
            "/api/v1/download/{group}/{name}/{arch}/{version}/{seq}",
            get(download_exact),
        )
        .route(
            "/api/v1/artifacts/{group}/{name}/{arch}/{version}",
            post(push_build).delete(delete_all_of_version),
        )
        .route(
            "/api/v1/artifacts/{group}/{name}/{arch}/{version}/{seq}",
            delete(delete_one),
        )
        .route(
            "/api/v1/artifacts/{group}/{name}/{arch}/{version}/{seq}/yank",
            post(set_yank),
        )
        .route(
            "/api/v1/artifacts/{group}/{name}/{arch}/{version}/{seq}/protect",
            post(set_protect),
        )
        .route("/api/v1/prune", post(prune))
        .route("/api/v1/fsck", post(fsck))
        .route("/client.sh", get(client_script))
        .with_state(state)
}
