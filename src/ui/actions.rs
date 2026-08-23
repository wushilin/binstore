use super::error_page;
use crate::api::AppState;
use crate::auth::UiSession;
use crate::model::{Coords, Ident, Version};
use axum::Form;
use axum::extract::{Multipart, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use std::collections::BTreeMap;

#[derive(serde::Deserialize)]
pub(super) struct ActionForm {
    csrf: String,
    group: String,
    name: String,
    arch: String,
    version: String,
    seq: u64,
    #[serde(default)]
    value: bool,
}

fn action_coords(f: &ActionForm) -> Result<(Coords, Version), String> {
    Ok((
        Coords {
            group: Ident::new(&f.group).map_err(|e| e.to_string())?,
            name: Ident::new(&f.name).map_err(|e| e.to_string())?,
            arch: Ident::new(&f.arch).map_err(|e| e.to_string())?,
        },
        f.version
            .parse()
            .map_err(|e: crate::model::ParseError| e.to_string())?,
    ))
}

/// Every mutating UI handler starts here: the CSRF token lives in the form body,
/// so it can only be checked after parsing.
fn csrf_error(session: &UiSession, supplied: &str) -> Option<Response> {
    if session.csrf_ok(supplied) {
        None
    } else {
        Some((StatusCode::FORBIDDEN, "csrf token mismatch").into_response())
    }
}

pub(super) async fn ui_yank(
    session: UiSession,
    State(st): State<AppState>,
    Form(f): Form<ActionForm>,
) -> Response {
    if let Some(r) = csrf_error(&session, &f.csrf) {
        return r;
    }
    let (c, v) = match action_coords(&f) {
        Ok(x) => x,
        Err(e) => return error_page(&session.user, &e),
    };
    match st.store.set_yanked(&c, &v, f.seq, f.value).await {
        Ok(_) => {
            Redirect::to(&format!("/a/{}/{}/{}/{}", c.group, c.name, c.arch, v)).into_response()
        }
        Err(e) => error_page(&session.user, &e.to_string()),
    }
}

pub(super) async fn ui_protect(
    session: UiSession,
    State(st): State<AppState>,
    Form(f): Form<ActionForm>,
) -> Response {
    if let Some(r) = csrf_error(&session, &f.csrf) {
        return r;
    }
    let (c, v) = match action_coords(&f) {
        Ok(x) => x,
        Err(e) => return error_page(&session.user, &e),
    };
    match st.store.set_protected(&c, &v, f.seq, f.value).await {
        Ok(_) => {
            Redirect::to(&format!("/a/{}/{}/{}/{}", c.group, c.name, c.arch, v)).into_response()
        }
        Err(e) => error_page(&session.user, &e.to_string()),
    }
}

pub(super) async fn ui_delete(
    session: UiSession,
    State(st): State<AppState>,
    Form(f): Form<ActionForm>,
) -> Response {
    if let Some(r) = csrf_error(&session, &f.csrf) {
        return r;
    }
    let (c, v) = match action_coords(&f) {
        Ok(x) => x,
        Err(e) => return error_page(&session.user, &e),
    };
    match st.store.delete_build(&c, &v, f.seq).await {
        Ok(_) => {
            Redirect::to(&format!("/a/{}/{}/{}/{}", c.group, c.name, c.arch, v)).into_response()
        }
        Err(e) => error_page(&session.user, &e.to_string()),
    }
}

pub(super) async fn ui_upload(
    session: UiSession,
    State(st): State<AppState>,
    mut form: Multipart,
) -> Response {
    let mut fields: BTreeMap<String, String> = BTreeMap::new();

    // Fields arrive in document order and the file input is last, so by the time
    // the file appears the coordinates are known and the body can be streamed
    // straight through to object storage rather than buffered.
    loop {
        let field = match form.next_field().await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(e) => return error_page(&session.user, &format!("reading upload: {e}")),
        };
        let field_name = field.name().unwrap_or_default().to_string();

        if field_name != "file" {
            match field.text().await {
                Ok(t) => {
                    fields.insert(field_name, t);
                }
                Err(e) => return error_page(&session.user, &format!("reading upload: {e}")),
            }
            continue;
        }

        if let Some(r) = csrf_error(
            &session,
            fields.get("csrf").map(String::as_str).unwrap_or(""),
        ) {
            return r;
        }
        let get = |k: &str| fields.get(k).cloned().unwrap_or_default();
        let (Ok(g), Ok(n), Ok(a)) = (
            Ident::new(get("group")),
            Ident::new(get("name")),
            Ident::new(get("arch")),
        ) else {
            return error_page(
                &session.user,
                "group, name and arch must be valid identifiers",
            );
        };
        let v: Version = match get("version").parse() {
            Ok(v) => v,
            Err(e) => {
                return error_page(
                    &session.user,
                    &format!("{e} — versions are exactly three numeric components, e.g. 5.0.1"),
                );
            }
        };
        let c = Coords {
            group: g,
            name: n,
            arch: a,
        };
        return match st.store.push(&c, v, field, &session.user).await {
            Ok(out) => Redirect::to(&format!(
                "/a/{}/{}/{}/{}",
                c.group, c.name, c.arch, out.build.version
            ))
            .into_response(),
            Err(e) => error_page(&session.user, &e.to_string()),
        };
    }
    error_page(&session.user, "no file was uploaded")
}

#[derive(serde::Deserialize)]
pub(super) struct PruneForm {
    csrf: String,
}

pub(super) async fn ui_prune(
    session: UiSession,
    State(st): State<AppState>,
    Form(f): Form<PruneForm>,
) -> Response {
    if let Some(r) = csrf_error(&session, &f.csrf) {
        return r;
    }
    let keep = st.store.retention.keep_per_version;
    if let Err(e) = st.store.prune_all(keep, false).await {
        return error_page(&session.user, &e.to_string());
    }
    if let Err(e) = st
        .store
        .sweep(st.store.retention.sweep_grace_secs, false)
        .await
    {
        return error_page(&session.user, &e.to_string());
    }
    // Land back on the preview so the operator sees the result of what they
    // just did, rather than the unrelated artifact index.
    Redirect::to("/prune").into_response()
}
