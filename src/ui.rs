//! Server-rendered web UI.
//!
//! Built strictly on the same store the API uses, with no privileged routes of
//! its own. There is deliberately no edit form: a build is immutable, and the
//! only mutable fields are `yanked` and `protected`.

use crate::api::AppState;
use crate::auth::{AuthContext, UiSession, SESSION_COOKIE};
use crate::model::{Build, Coords, Ident, Pin, Version};
use axum::extract::{Multipart, Path, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Form, Router};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Escape text for HTML interpolation.
fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

const STYLE: &str = r#"
:root{--bg:#fbfbfa;--fg:#1a1a19;--dim:#6b6b68;--line:#e3e3e0;--card:#fff;
--accent:#3a5a9b;--warn:#a8443a;--ok:#2f6b46;--mono:ui-monospace,SFMono-Regular,Menlo,monospace}
@media(prefers-color-scheme:dark){:root{--bg:#16161a;--fg:#e8e8e6;--dim:#9a9a96;
--line:#2c2c31;--card:#1e1e23;--accent:#8fb0e8;--warn:#e08c80;--ok:#7fc39c}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.55 system-ui,-apple-system,sans-serif}
header{border-bottom:1px solid var(--line);padding:.9rem 1.5rem;display:flex;
align-items:baseline;gap:1rem;background:var(--card)}
header h1{font-size:1rem;margin:0;letter-spacing:.02em}
header a{color:var(--accent);text-decoration:none;font-size:.85rem}
main{max-width:1100px;margin:0 auto;padding:1.5rem}
h2{font-size:1.05rem;margin:1.6rem 0 .6rem}
table{width:100%;border-collapse:collapse;font-size:.88rem}
th{text-align:left;font-weight:600;color:var(--dim);font-size:.72rem;
text-transform:uppercase;letter-spacing:.06em;padding:.5rem .6rem;border-bottom:1px solid var(--line)}
td{padding:.5rem .6rem;border-bottom:1px solid var(--line);vertical-align:middle}
tr:hover td{background:color-mix(in srgb,var(--accent) 6%,transparent)}
.mono{font-family:var(--mono);font-size:.85em}
.dim{color:var(--dim)}
.seq{text-align:right;color:var(--dim);font-family:var(--mono)}
.tag{display:inline-block;padding:.05rem .4rem;border-radius:3px;font-size:.72rem;
border:1px solid currentColor}
.yanked{color:var(--warn)}.kept{color:var(--ok)}
a{color:var(--accent)}
form.inline{display:inline}
button{font:inherit;font-size:.8rem;padding:.2rem .55rem;border:1px solid var(--line);
background:var(--card);color:var(--fg);border-radius:4px;cursor:pointer}
button:hover{border-color:var(--accent);color:var(--accent)}
button.danger:hover{border-color:var(--warn);color:var(--warn)}
.card{background:var(--card);border:1px solid var(--line);border-radius:6px;padding:1.1rem;margin:1rem 0}
label{display:block;font-size:.78rem;color:var(--dim);margin:.5rem 0 .15rem}
input{font:inherit;padding:.4rem .5rem;border:1px solid var(--line);border-radius:4px;
background:var(--bg);color:var(--fg);width:100%;max-width:340px}
.row{display:flex;gap:1rem;flex-wrap:wrap}
.msg{padding:.6rem .8rem;border-radius:4px;margin:.8rem 0;font-size:.88rem}
.msg.err{background:color-mix(in srgb,var(--warn) 15%,transparent);color:var(--warn)}
.empty{color:var(--dim);padding:2rem 0;text-align:center}
"#;

fn page(title: &str, user: &str, body: &str) -> Html<String> {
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

// ---------------------------------------------------------------- pages

async fn index(session: UiSession, State(st): State<AppState>) -> Response {
    let builds = match st.store.all_builds().await {
        Ok(b) => b,
        Err(e) => return error_page(&session.user, &e.to_string()),
    };
    let mut by_coords: BTreeMap<Coords, Vec<Build>> = BTreeMap::new();
    for b in builds {
        by_coords.entry(b.coords()).or_default().push(b);
    }

    let now = crate::now_ms();
    let mut rows = String::new();
    for (c, mut bs) in by_coords {
        bs.sort_by(|a, b| b.order_key().cmp(&a.order_key()));
        let latest = bs.iter().find(|b| !b.yanked);
        let mut versions: Vec<String> = bs.iter().map(|b| b.version.to_string()).collect();
        versions.dedup();
        rows.push_str(&format!(
            r#"<tr><td><a href="/a/{g}/{n}/{a}/{v}">{n}</a> <span class="dim">{g}</span></td>
<td class="mono">{a}</td><td class="mono">{latest_id}</td>
<td>{when}<span class="dim"> · {age}</span></td>
<td class="seq">{count}</td></tr>"#,
            g = esc(c.group.as_str()),
            n = esc(c.name.as_str()),
            a = esc(c.arch.as_str()),
            v = latest.map(|b| b.version.to_string()).unwrap_or_else(|| versions
                .first()
                .cloned()
                .unwrap_or_default()),
            latest_id = latest
                .map(|b| esc(&b.full_id()))
                .unwrap_or_else(|| "<span class=\"dim\">all yanked</span>".into()),
            when = latest
                .map(|b| crate::fmt_time(b.build_time_ms))
                .unwrap_or_default(),
            age = latest
                .map(|b| crate::fmt_age(b.build_time_ms, now))
                .unwrap_or_default(),
            count = bs.len(),
        ));
    }

    let table = if rows.is_empty() {
        r#"<div class="empty">No artifacts yet. Push one with <span class="mono">binstore push</span>.</div>"#.to_string()
    } else {
        format!(
            r#"<table><thead><tr><th>Artifact</th><th>Arch</th><th>Latest</th>
<th>Build time</th><th class="seq">Builds</th></tr></thead><tbody>{rows}</tbody></table>"#
        )
    };

    page(
        "Artifacts",
        &session.user,
        &format!("{table}{}", upload_form(&session.csrf)),
    )
    .into_response()
}

fn upload_form(csrf: &str) -> String {
    // The file input is last on purpose: multipart fields arrive in order, and
    // the handler needs the coordinates before it starts streaming bytes.
    format!(
        r#"<h2>Upload a build</h2>
<form class="card" method="post" action="/ui/upload" enctype="multipart/form-data">
<input type="hidden" name="csrf" value="{csrf}">
<div class="row">
<div><label>Group</label><input name="group" required placeholder="tools"></div>
<div><label>Name</label><input name="name" required placeholder="tlsproxy"></div>
<div><label>Arch</label><input name="arch" required value="amd64"></div>
<div><label>Version</label><input name="version" required placeholder="5.0.1"></div>
</div>
<label>File</label><input type="file" name="file" required>
<p><button style="padding:.4rem 1rem">Upload</button>
<span class="dim" style="font-size:.8rem">Pushing the same version again creates a new build.</span></p>
</form>"#,
        csrf = esc(csrf)
    )
}

async fn builds_page(
    session: UiSession,
    State(st): State<AppState>,
    Path((group, name, arch, version)): Path<(String, String, String, String)>,
) -> Response {
    let (Ok(g), Ok(n), Ok(a)) = (Ident::new(&group), Ident::new(&name), Ident::new(&arch)) else {
        return error_page(&session.user, "invalid identifier");
    };
    let c = Coords {
        group: g,
        name: n,
        arch: a,
    };
    let Ok(v) = version.parse::<Version>() else {
        return error_page(&session.user, "invalid version");
    };
    let pin: Pin = match version.parse::<Version>() {
        Ok(_) => version.parse().unwrap_or_default(),
        Err(_) => Pin::any(),
    };
    let builds = match st.store.list_builds(&c, &pin).await {
        Ok(b) => b,
        Err(e) => return error_page(&session.user, &e.to_string()),
    };

    let now = crate::now_ms();
    let mut rows = String::new();
    for b in &builds {
        let flags = match (b.yanked, b.protected) {
            (true, true) => r#"<span class="tag yanked">yanked</span> <span class="tag kept">kept</span>"#.to_string(),
            (true, false) => r#"<span class="tag yanked">yanked</span>"#.to_string(),
            (false, true) => r#"<span class="tag kept">kept</span>"#.to_string(),
            (false, false) => String::new(),
        };
        let action = |path: &str, value: bool, label: &str, danger: bool, confirm: Option<String>| {
            format!(
                r#"<form class="inline" method="post" action="/ui/{path}"{onsub}>
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="group" value="{g}"><input type="hidden" name="name" value="{n}">
<input type="hidden" name="arch" value="{a}"><input type="hidden" name="version" value="{v}">
<input type="hidden" name="seq" value="{s}"><input type="hidden" name="value" value="{val}">
<button class="{cls}">{label}</button></form> "#,
                path = path,
                onsub = confirm
                    .map(|m| format!(r#" onsubmit="return confirm('{}')""#, esc(&m).replace('\'', "\\'")))
                    .unwrap_or_default(),
                csrf = esc(&session.csrf),
                g = esc(c.group.as_str()),
                n = esc(c.name.as_str()),
                a = esc(c.arch.as_str()),
                v = esc(&v.to_string()),
                s = b.seq,
                val = value,
                cls = if danger { "danger" } else { "" },
                label = label
            )
        };
        let full = b.full_id();
        rows.push_str(&format!(
            r#"<tr><td>{when}</td><td class="dim">{age}</td><td class="mono">{size}</td>
<td class="mono dim" title="{sha}">{short}</td><td>{flags}</td>
<td>{yank}{protect}{del}</td><td class="seq">{seq}</td></tr>"#,
            when = crate::fmt_time(b.build_time_ms),
            age = crate::fmt_age(b.build_time_ms, now),
            size = b.size,
            sha = esc(&b.sha256),
            short = esc(&b.sha256.chars().take(12).collect::<String>()),
            flags = flags,
            yank = if b.yanked {
                action("yank", false, "unyank", false, None)
            } else {
                action("yank", true, "yank", false, Some(format!("Yank build {full}? Clients running it will roll back to the newest non-yanked build.")))
            },
            protect = if b.protected {
                action("protect", false, "unkeep", false, None)
            } else {
                action("protect", true, "keep", false, None)
            },
            del = action("delete", true, "delete", true, Some(format!("Permanently delete build {full}? Yank is usually what you want — deleting cannot roll clients back."))),
            seq = b.seq,
        ));
    }

    let table = if rows.is_empty() {
        r#"<div class="empty">No builds of this version.</div>"#.to_string()
    } else {
        format!(
            r#"<table><thead><tr><th>Build time</th><th>Age</th><th>Size</th><th>SHA-256</th>
<th>Flags</th><th>Actions</th><th class="seq">Seq</th></tr></thead><tbody>{rows}</tbody></table>"#
        )
    };

    let body = format!(
        r#"<p class="dim" style="font-size:.85rem"><a href="/">artifacts</a> / {g} / {n} / {a} / {v}</p>
<h2>{n} {v} <span class="dim" style="font-weight:400">{a}</span></h2>{table}
<p class="dim" style="font-size:.82rem">Builds are immutable — there is nothing to edit.
Re-pushing this version creates a new build.</p>"#,
        g = esc(c.group.as_str()),
        n = esc(c.name.as_str()),
        a = esc(c.arch.as_str()),
        v = esc(&v.to_string()),
        table = table
    );
    page(&format!("{} {}", c.name, v), &session.user, &body).into_response()
}

fn error_page(user: &str, message: &str) -> Response {
    page(
        "Error",
        user,
        &format!(r#"<div class="msg err">{}</div>"#, esc(message)),
    )
    .into_response()
}

// ---------------------------------------------------------------- actions

#[derive(serde::Deserialize)]
struct ActionForm {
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
        f.version.parse().map_err(|e: crate::model::ParseError| e.to_string())?,
    ))
}

/// Every mutating UI handler starts here: the CSRF token lives in the form body,
/// so it can only be checked after parsing.
fn check_csrf(session: &UiSession, supplied: &str) -> Result<(), Response> {
    if session.csrf_ok(supplied) {
        Ok(())
    } else {
        Err((StatusCode::FORBIDDEN, "csrf token mismatch").into_response())
    }
}

async fn ui_yank(
    session: UiSession,
    State(st): State<AppState>,
    Form(f): Form<ActionForm>,
) -> Response {
    if let Err(r) = check_csrf(&session, &f.csrf) {
        return r;
    }
    let (c, v) = match action_coords(&f) {
        Ok(x) => x,
        Err(e) => return error_page(&session.user, &e),
    };
    match st.store.set_yanked(&c, &v, f.seq, f.value).await {
        Ok(_) => Redirect::to(&format!("/a/{}/{}/{}/{}", c.group, c.name, c.arch, v)).into_response(),
        Err(e) => error_page(&session.user, &e.to_string()),
    }
}

async fn ui_protect(
    session: UiSession,
    State(st): State<AppState>,
    Form(f): Form<ActionForm>,
) -> Response {
    if let Err(r) = check_csrf(&session, &f.csrf) {
        return r;
    }
    let (c, v) = match action_coords(&f) {
        Ok(x) => x,
        Err(e) => return error_page(&session.user, &e),
    };
    match st.store.set_protected(&c, &v, f.seq, f.value).await {
        Ok(_) => Redirect::to(&format!("/a/{}/{}/{}/{}", c.group, c.name, c.arch, v)).into_response(),
        Err(e) => error_page(&session.user, &e.to_string()),
    }
}

async fn ui_delete(
    session: UiSession,
    State(st): State<AppState>,
    Form(f): Form<ActionForm>,
) -> Response {
    if let Err(r) = check_csrf(&session, &f.csrf) {
        return r;
    }
    let (c, v) = match action_coords(&f) {
        Ok(x) => x,
        Err(e) => return error_page(&session.user, &e),
    };
    match st.store.delete_build(&c, &v, f.seq).await {
        Ok(_) => Redirect::to(&format!("/a/{}/{}/{}/{}", c.group, c.name, c.arch, v)).into_response(),
        Err(e) => error_page(&session.user, &e.to_string()),
    }
}

async fn ui_upload(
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

        if let Err(r) = check_csrf(&session, fields.get("csrf").map(String::as_str).unwrap_or("")) {
            return r;
        }
        let get = |k: &str| fields.get(k).cloned().unwrap_or_default();
        let (Ok(g), Ok(n), Ok(a)) = (
            Ident::new(get("group")),
            Ident::new(get("name")),
            Ident::new(get("arch")),
        ) else {
            return error_page(&session.user, "group, name and arch must be valid identifiers");
        };
        let v: Version = match get("version").parse() {
            Ok(v) => v,
            Err(e) => {
                return error_page(
                    &session.user,
                    &format!("{e} — versions are exactly three numeric components, e.g. 5.0.1"),
                )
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
struct PruneForm {
    csrf: String,
}

async fn ui_prune(
    session: UiSession,
    State(st): State<AppState>,
    Form(f): Form<PruneForm>,
) -> Response {
    if let Err(r) = check_csrf(&session, &f.csrf) {
        return r;
    }
    let keep = st.store.retention.keep_per_version;
    if let Err(e) = st.store.prune_all(keep, false).await {
        return error_page(&session.user, &e.to_string());
    }
    if let Err(e) = st.store.sweep(st.store.retention.sweep_grace_secs, false).await {
        return error_page(&session.user, &e.to_string());
    }
    Redirect::to("/").into_response()
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/login", get(login_page))
        .route("/ui/login", post(do_login))
        .route("/ui/logout", post(do_logout))
        .route("/a/{group}/{name}/{arch}/{version}", get(builds_page))
        .route("/ui/yank", post(ui_yank))
        .route("/ui/protect", post(ui_protect))
        .route("/ui/delete", post(ui_delete))
        .route("/ui/upload", post(ui_upload))
        .route("/ui/prune", post(ui_prune))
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
