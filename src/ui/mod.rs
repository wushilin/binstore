//! Server-rendered web UI.
//!
//! Built strictly on the same store the API uses, with no privileged routes of
//! its own. There is deliberately no edit form: a build is immutable, and the
//! only mutable fields are `yanked` and `protected`.

mod actions;
mod pages;
mod style;

use crate::api::AppState;
use crate::auth::{AuthContext, SESSION_COOKIE};
use axum::extract::State;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Form, Router};
use std::sync::Arc;

pub(crate) use style::{COPY_JS, STYLE};

/// Escape text for HTML interpolation.
pub(crate) fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Human-readable size. Raw byte counts are for machines.
pub(crate) fn fmt_size(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    let b = bytes as f64;
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let (val, unit) = if b < KB * KB {
        (b / KB, "KB")
    } else if b < KB * KB * KB {
        (b / (KB * KB), "MB")
    } else {
        (b / (KB * KB * KB), "GB")
    };
    format!("{val:.1} {unit}")
}

pub(crate) fn chip(class: &str, label: &str) -> String {
    format!(r#"<span class="chip {class}">{}</span>"#, esc(label))
}

/// The marker this UI exists for: which build a machine actually receives.
///
/// It carries text, a `title` and an `aria-label`, because a coloured rail and
/// a dot say nothing to a screen reader — or to an operator who has not read
/// the legend, which is exactly the operator about to yank something.
pub(crate) fn serving_badge(label: &str, explanation: &str) -> String {
    format!(
        r#"<span class="chip live" title="{e}" aria-label="{e}">{l}</span>"#,
        e = esc(explanation),
        l = esc(label)
    )
}

/// `serving {version}`: the winner within one version, i.e. what a client
/// pinned to that version receives. Says nothing about unpinned clients — the
/// newest build of 5.0.0 is still only the newest build of 5.0.0 once 5.0.1
/// exists.
pub(crate) fn serving_version_badge(version: &crate::model::Version) -> String {
    serving_badge(
        &format!("serving {version}"),
        &format!("what a client pinned to {version} receives"),
    )
}

/// `serving *`: the winner for the whole arch, i.e. what an unpinned client
/// receives. A row can carry both badges; this one is the stronger claim.
pub(crate) fn serving_any_badge(arch: &str) -> String {
    serving_badge(
        "serving *",
        &format!("what an unpinned {arch} client receives"),
    )
}

pub(crate) fn copy_button(value: &str) -> String {
    format!(
        r#"<button class="copy" data-copy="{}" title="Copy">copy</button>"#,
        esc(value)
    )
}

pub(crate) fn page(title: &str, user: &str, body: &str) -> Html<String> {
    Html(format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{t} — binstore</title><style>{style}</style></head><body>
<header><a class="mark" href="/">binstore</a><span class="sep">▸</span>
<span class="dim">{t}</span><span class="spacer"></span><a href="/prune">prune</a>
<span class="who">{u}</span>
<form class="inline" method="post" action="/ui/logout"><button>sign out</button></form>
</header><main>{body}</main><script>{js}</script></body></html>"#,
        t = esc(title),
        u = esc(user),
        style = STYLE,
        js = COPY_JS,
        body = body
    ))
}

// ---------------------------------------------------------------- login

async fn login_page() -> Html<String> {
    Html(format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sign in — binstore</title><style>{STYLE}</style></head><body>
<main style="max-width:360px;margin-top:12vh">
<h1>binstore</h1>{}</main></body></html>"#,
        login_form(None)
    ))
}

/// Shared by the plain login page and the post-failure re-render, so the two
/// never drift out of sync with each other.
fn login_form(error: Option<&str>) -> String {
    let msg = error
        .map(|m| format!(r#"<div class="msg">{}</div>"#, esc(m)))
        .unwrap_or_default();
    format!(
        r#"{msg}<div class="panel">
<div class="eyebrow">Sign in</div>
<form method="post" action="/ui/login">
<div class="row">
<div class="field"><label>User</label><input name="username" autofocus autocomplete="username"></div>
<div class="field"><label>Password</label><input name="password" type="password" autocomplete="current-password"></div>
</div>
<div class="actions"><button class="primary" type="submit">Sign in</button></div>
</form></div>"#
    )
}

#[derive(serde::Deserialize)]
struct LoginForm {
    username: String,
    password: String,
}

async fn do_login(State(st): State<AppState>, Form(f): Form<LoginForm>) -> Response {
    if f.username != st.auth.config.admin_user
        || !crate::auth::verify_password(&f.password, &st.auth.config.admin_password_hash)
    {
        return (
            StatusCode::UNAUTHORIZED,
            Html(format!(
                r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Sign in — binstore</title>
<style>{STYLE}</style></head><body><main style="max-width:360px;margin-top:12vh">
<h1>binstore</h1>{}</main></body></html>"#,
                login_form(Some("Invalid credentials."))
            )),
        )
            .into_response();
    }
    let (token, _csrf) = st.auth.sessions.create(&f.username);
    let cookie =
        format!("{SESSION_COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200");
    let mut resp = Redirect::to("/").into_response();
    resp.headers_mut()
        .insert(header::SET_COOKIE, HeaderValue::from_str(&cookie).unwrap());
    resp
}

async fn do_logout(State(st): State<AppState>, headers: axum::http::HeaderMap) -> Response {
    if let Some(raw) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) {
        if let Some(tok) = raw
            .split(';')
            .filter_map(|kv| kv.trim().split_once('='))
            .find(|(k, _)| *k == SESSION_COOKIE)
            .map(|(_, v)| v)
        {
            st.auth.sessions.remove(tok);
        }
    }
    let mut resp = Redirect::to("/login").into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_static("binstore_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"),
    );
    resp
}

pub(crate) fn error_page(user: &str, message: &str) -> Response {
    page(
        "Error",
        user,
        &format!(r#"<div class="msg">{}</div>"#, esc(message)),
    )
    .into_response()
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(pages::index))
        .route("/login", get(login_page))
        .route("/ui/login", post(do_login))
        .route("/ui/logout", post(do_logout))
        .route("/a/{group}/{name}", get(pages::artifact_page))
        .route("/a/{group}/{name}/{arch}/{version}", get(pages::builds_page))
        .route("/prune", get(pages::prune_page))
        .route("/ui/yank", post(actions::ui_yank))
        .route("/ui/protect", post(actions::ui_protect))
        .route("/ui/delete", post(actions::ui_delete))
        .route("/ui/upload", post(actions::ui_upload))
        .route("/ui/prune", post(actions::ui_prune))
        .with_state(state)
}

/// The UI shares the API's auth context.
pub type SharedAuth = Arc<AuthContext>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn esc_neutralizes_html() {
        assert_eq!(esc("<script>"), "&lt;script&gt;");
        assert_eq!(esc("a&b"), "a&amp;b");
        assert_eq!(esc("\"x\""), "&quot;x&quot;");
        assert_eq!(esc("it's"), "it&#39;s");
    }

    #[test]
    fn fmt_size_is_readable_at_every_scale() {
        assert_eq!(fmt_size(512), "512 B");
        assert_eq!(fmt_size(1024), "1.0 KB");
        assert_eq!(fmt_size(1_500_000), "1.4 MB");
        assert_eq!(fmt_size(3_221_225_472), "3.0 GB");
    }
}
