use super::{chip, error_page, esc, fmt_size, page};
use crate::api::AppState;
use crate::auth::UiSession;
use crate::model::{Build, Coords, Ident, Pin, Version};
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use std::collections::BTreeMap;

#[derive(serde::Deserialize, Default)]
pub(super) struct IndexQuery {
    #[serde(default)]
    pub q: String,
}

pub(super) async fn index(
    session: UiSession,
    State(st): State<AppState>,
    Query(query): Query<IndexQuery>,
) -> Response {
    let builds = match st.store.all_builds().await {
        Ok(b) => b,
        Err(e) => return error_page(&session.user, &e.to_string()),
    };

    // One row per artifact. The index previously emitted one per arch, which
    // showed a multi-arch artifact several times and hid the version list.
    let mut by_artifact: BTreeMap<(Ident, Ident), Vec<Build>> = BTreeMap::new();
    for b in builds {
        by_artifact
            .entry((b.group.clone(), b.name.clone()))
            .or_default()
            .push(b);
    }

    let needle = query.q.trim().to_lowercase();
    let now = crate::now_ms();
    let mut rows = String::new();
    for ((group, name), mut bs) in by_artifact {
        if !needle.is_empty() && !format!("{group}/{name}").to_lowercase().contains(&needle) {
            continue;
        }
        bs.sort_by(|a, b| b.order_key().cmp(&a.order_key()));
        let latest = bs.iter().find(|b| !b.yanked);

        let mut arches: Vec<String> = bs.iter().map(|b| b.arch.to_string()).collect();
        arches.sort();
        arches.dedup();
        let arch_chips: String = arches
            .iter()
            .map(|a| chip("arch", a))
            .collect::<Vec<_>>()
            .join(" ");

        let mut versions: Vec<String> = bs.iter().map(|b| b.version.to_string()).collect();
        versions.dedup();

        rows.push_str(&format!(
            r#"<tr><td><a class="mono" href="/a/{g}/{n}">{n}</a>
<div class="dim mono" style="font-size:.72rem">{g}</div></td>
<td>{arch_chips}</td><td class="mono">{live}</td>
<td class="mono">{when}<span class="dim"> · {age}</span></td>
<td class="num dim">{vcount}</td><td class="num dim">{bcount}</td></tr>"#,
            g = esc(group.as_str()),
            n = esc(name.as_str()),
            arch_chips = arch_chips,
            live = latest
                .map(|b| esc(&b.full_id()))
                .unwrap_or_else(|| chip("dead", "all yanked")),
            when = latest
                .map(|b| crate::fmt_time(b.build_time_ms))
                .unwrap_or_default(),
            age = latest
                .map(|b| crate::fmt_age(b.build_time_ms, now))
                .unwrap_or_default(),
            vcount = versions.len(),
            bcount = bs.len(),
        ));
    }

    let table = if rows.is_empty() && needle.is_empty() {
        r#"<div class="empty">Nothing published yet. Push a build with
<code>binstore publish</code>.</div>"#
            .to_string()
    } else if rows.is_empty() {
        format!(
            r#"<div class="empty">No artifact matches “{}”.</div>"#,
            esc(&query.q)
        )
    } else {
        format!(
            r#"<table><thead><tr><th>Artifact</th><th>Arch</th><th>Serving</th>
<th>Built</th><th class="num">Versions</th><th class="num">Builds</th></tr></thead>
<tbody>{rows}</tbody></table>"#
        )
    };

    let body = format!(
        r#"<h1>Artifacts</h1>
<div class="panel">
<form class="search" method="get" action="/">
<input name="q" value="{q}" placeholder="Filter by group or name" aria-label="Filter artifacts">
</form>
{table}
</div>
{upload}"#,
        q = esc(&query.q),
        table = table,
        upload = upload_form(&session.csrf)
    );

    page("Artifacts", &session.user, &body).into_response()
}

fn upload_form(csrf: &str) -> String {
    // The file input is last on purpose: multipart fields arrive in order, and
    // the handler needs the coordinates before it starts streaming bytes.
    format!(
        r#"<div class="panel">
<div class="eyebrow">Upload a build</div>
<form method="post" action="/ui/upload" enctype="multipart/form-data">
<input type="hidden" name="csrf" value="{csrf}">
<div class="row">
<div class="field"><label>Group</label><input name="group" required placeholder="tools"></div>
<div class="field"><label>Name</label><input name="name" required placeholder="tlsproxy"></div>
<div class="field"><label>Arch</label><input name="arch" required value="amd64"></div>
<div class="field"><label>Version</label><input name="version" required placeholder="5.0.1"></div>
<div class="field"><label>File</label><input type="file" name="file" required></div>
</div>
<div class="actions"><button class="primary" type="submit">Upload</button>
<span class="dim" style="font-size:.78rem">Pushing the same version again creates a new build.</span>
</div></form></div>"#,
        csrf = esc(csrf)
    )
}

pub(super) async fn builds_page(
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
            size = fmt_size(b.size),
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
