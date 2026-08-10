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

pub(crate) use style::STYLE;

/// Escape text for HTML interpolation.
pub(crate) fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

pub(crate) fn page(title: &str, user: &str, body: &str) -> Html<String> {
    Html(format!(
        r#"<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{t} — binstore</title><style>{style}</style></head><body>
<header><h1><a href="/" style="color:inherit;text-decoration:none">binstore</a></h1>
<span class="dim" style="font-size:.8rem">{t}</span>
<span style="margin-left:auto"></span>
<span class="dim" style="font-size:.8rem">{u}</span>
<form class="inline" method="post" action="/ui/logout"><button>sign out</button></form>
</header><main>{body}</main></body></html>"#,
        t = esc(title),
        u = esc(user),
        style = STYLE,
        body = body
    ))
}

// ---------------------------------------------------------------- login

async fn login_page() -> Html<String> {
    Html(format!(
        r#"<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sign in — binstore</title><style>{STYLE}</style></head><body>
<main style="max-width:360px;margin-top:12vh">
<h2 style="margin-top:0">binstore</h2>
<form method="post" action="/ui/login" class="card">
<label>User</label><input name="username" autofocus autocomplete="username">
<label>Password</label><input name="password" type="password" autocomplete="current-password">
<p><button style="padding:.4rem 1rem">Sign in</button></p>
</form></main></body></html>"#
    ))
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
                r#"<!doctype html><html><head><meta charset="utf-8"><title>Sign in — binstore</title>
<style>{STYLE}</style></head><body><main style="max-width:360px;margin-top:12vh">
<h2 style="margin-top:0">binstore</h2>
<div class="msg err">Invalid credentials.</div>
<form method="post" action="/ui/login" class="card">
<label>User</label><input name="username" autofocus>
<label>Password</label><input name="password" type="password">
<p><button style="padding:.4rem 1rem">Sign in</button></p></form></main></body></html>"#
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
        &format!(r#"<div class="msg err">{}</div>"#, esc(message)),
    )
    .into_response()
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(pages::index))
        .route("/login", get(login_page))
        .route("/ui/login", post(do_login))
        .route("/ui/logout", post(do_logout))
        .route("/a/{group}/{name}/{arch}/{version}", get(pages::builds_page))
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
}
