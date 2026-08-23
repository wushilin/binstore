use super::{
    chip, copy_button, error_page, esc, fmt_size, page, serving_any_badge, serving_version_badge,
};
use crate::api::AppState;
use crate::auth::UiSession;
use crate::model::{Build, Coords, Ident, Pin, Version};
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use std::collections::BTreeMap;

/// Preview retention before applying it.
///
/// The confirm posts to `/ui/prune`, which previously had a route but nothing
/// linking to it — and destroyed without showing what it would take.
pub(super) async fn prune_page(session: UiSession, State(st): State<AppState>) -> Response {
    let keep = st.store.retention.keep_per_version;
    let grace = st.store.retention.sweep_grace_secs;

    let doomed = match st.store.prune_all(keep, true).await {
        Ok(b) => b,
        Err(e) => return error_page(&session.user, &e.to_string()),
    };
    let sweep = match st.store.sweep(grace, true).await {
        Ok(r) => r,
        Err(e) => return error_page(&session.user, &e.to_string()),
    };

    let freed: u64 = doomed.iter().map(|b| b.size).sum();
    let now = crate::now_ms();

    let rows: String = doomed
        .iter()
        .map(|b| {
            format!(
                r#"<tr class="is-dead"><td class="rail"><span class="dot"></span></td>
<td class="mono id">{id}</td><td>{when}<span class="dim"> · {age}</span></td>
<td class="mono">{size}</td></tr>"#,
                id = esc(&b.full_id()),
                when = crate::fmt_time(b.build_time_ms),
                age = crate::fmt_age(b.build_time_ms, now),
                size = fmt_size(b.size),
            )
        })
        .collect();

    let table = if doomed.is_empty() {
        format!(
            r#"<div class="empty">Nothing to prune. Every version is within its
last {keep} builds.</div>"#
        )
    } else {
        format!(
            r#"<table><thead><tr><th class="rail"></th><th>Build</th><th>Built</th>
<th>Size</th></tr></thead><tbody>{rows}</tbody></table>"#
        )
    };

    let confirm = if doomed.is_empty() {
        String::new()
    } else {
        format!(
            r#"<form method="post" action="/ui/prune" class="actions"
onsubmit="return confirm('Delete {n} builds permanently? Yanking is what rolls clients back; this does not.')">
<input type="hidden" name="csrf" value="{csrf}">
<button class="danger" type="submit">Prune {n} builds</button>
<span class="dim" style="font-size:.78rem">Frees {freed}. Protected builds are exempt.</span>
</form>"#,
            n = doomed.len(),
            csrf = esc(&session.csrf),
            freed = fmt_size(freed),
        )
    };

    let body = format!(
        r#"<h1>Prune <span class="dim">keep {keep} per version</span></h1>
<div class="panel"><div class="eyebrow">Would delete<span class="spacer"></span>
<span>{n} builds · {freed}</span></div>{table}{confirm}</div>
<div class="panel"><div class="eyebrow">Would sweep</div>
<div class="row"><span class="dim">{orphans} unreferenced objects, none younger than
{grace}s — an upload writes its blob before committing its row.</span></div></div>"#,
        keep = keep,
        n = doomed.len(),
        freed = fmt_size(freed),
        table = table,
        confirm = confirm,
        orphans = sweep.deleted.len(),
        grace = grace,
    );

    page("Prune", &session.user, &body).into_response()
}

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
        bs.sort_by_key(|b| std::cmp::Reverse(b.order_key()));
        let latest = bs.iter().find(|b| !b.yanked);

        // `seq` is only comparable within one (group, name, arch, version) — see
        // `Store::next_seq`. Sorting builds from every arch together and reading
        // off `full_id()` (as this cell used to) silently presents one arch's
        // build as if it spoke for the whole artifact. Resolve each arch on its
        // own and, once there is more than one, say which is which.
        let mut by_arch: BTreeMap<Ident, Vec<Build>> = BTreeMap::new();
        for b in &bs {
            by_arch.entry(b.arch.clone()).or_default().push(b.clone());
        }
        let serving_cell = if by_arch.len() <= 1 {
            latest
                .map(|b| format!(r#"<span class="mono">{}</span>"#, esc(&b.full_id())))
                .unwrap_or_else(|| chip("dead", "all yanked"))
        } else {
            by_arch
                .iter()
                .map(|(arch, bs)| {
                    let live = crate::model::resolve(bs.iter(), &Pin::any());
                    format!(
                        r#"<div>{chip} <span class="mono">{v}</span></div>"#,
                        chip = chip("arch", arch.as_str()),
                        v = live
                            .map(|b| esc(&b.full_id()))
                            .unwrap_or_else(|| chip("dead", "yanked"))
                    )
                })
                .collect::<Vec<_>>()
                .join("")
        };

        let arch_chips: String = by_arch
            .keys()
            .map(|a| chip("arch", a.as_str()))
            .collect::<Vec<_>>()
            .join(" ");

        let mut versions: Vec<String> = bs.iter().map(|b| b.version.to_string()).collect();
        versions.dedup();

        rows.push_str(&format!(
            r#"<tr><td><a class="mono" href="/a/{g}/{n}">{n}</a>
<div class="dim mono" style="font-size:.72rem">{g}</div></td>
<td>{arch_chips}</td><td>{serving_cell}</td>
<td class="mono">{when}<span class="dim"> · {age}</span></td>
<td class="num dim">{vcount}</td><td class="num dim">{bcount}</td></tr>"#,
            g = esc(group.as_str()),
            n = esc(name.as_str()),
            arch_chips = arch_chips,
            serving_cell = serving_cell,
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
    // Every build of this arch, not just this version: "what my machines pull"
    // is an arch-wide question, and answering it from the page's own version
    // pin gave the newest 5.0.0 build the same marker it would get on the
    // 5.0.1 page — an operator reading it can yank the wrong build.
    let arch_builds = match st.store.list_builds(&c, &Pin::any()).await {
        Ok(b) => b,
        Err(e) => return error_page(&session.user, &e.to_string()),
    };
    let builds: Vec<Build> = arch_builds
        .iter()
        .filter(|b| b.version == v)
        .cloned()
        .collect();

    let now = crate::now_ms();
    // Both computed with `crate::model::resolve`, the function a real client
    // uses, so neither marker can claim something a pull would not do.
    let version_live = crate::model::resolve(builds.iter(), &pin).map(|b| b.seq);
    let arch_live = crate::model::resolve(arch_builds.iter(), &Pin::any()).map(|b| b.order_key());
    let mut rows = String::new();
    for b in &builds {
        let is_version_live = Some(b.seq) == version_live;
        let is_arch_live = Some(b.order_key()) == arch_live;
        // A yanked build can never be "live"; the rail says which state it's in
        // instead — "kept" is the only flag still worth a chip of its own.
        let flags = format!(
            "{}{}{}",
            if is_version_live {
                serving_version_badge(&v)
            } else {
                String::new()
            },
            if is_arch_live {
                serving_any_badge(c.arch.as_str())
            } else {
                String::new()
            },
            if b.protected {
                chip("kept", "kept")
            } else {
                String::new()
            },
        );
        // The filled rail means one thing across the whole UI: what an unpinned
        // client receives. Winning inside a superseded version is a weaker
        // claim, and it is the badge's job to say so in words.
        let class = if is_arch_live {
            "is-live"
        } else if b.yanked {
            "is-dead"
        } else {
            ""
        };
        let action =
            |path: &str, value: bool, label: &str, danger: bool, confirm: Option<String>| {
                format!(
                    r#"<form class="inline" method="post" action="/ui/{path}"{onsub}>
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="group" value="{g}"><input type="hidden" name="name" value="{n}">
<input type="hidden" name="arch" value="{a}"><input type="hidden" name="version" value="{v}">
<input type="hidden" name="seq" value="{s}"><input type="hidden" name="value" value="{val}">
<button class="{cls}">{label}</button></form> "#,
                    path = path,
                    onsub = confirm
                        .map(|m| format!(
                            r#" onsubmit="return confirm('{}')""#,
                            esc(&m).replace('\'', "\\'")
                        ))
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
        let download = format!(
            r#"<a class="btn" href="/api/v1/download/{}/{}/{}/{}/{}">download</a>"#,
            esc(c.group.as_str()),
            esc(c.name.as_str()),
            esc(c.arch.as_str()),
            esc(&v.to_string()),
            b.seq
        );
        rows.push_str(&format!(
            r#"<tr class="{class}"><td><span class="dot"></span> {when}<span class="dim"> · {age}</span></td>
<td class="mono id">{full}</td><td class="mono">{size}</td>
<td class="mono dim" title="{sha}">{short}{copy_sha}</td><td>{flags}</td>
<td>{yank}{protect}{del}{download}</td><td class="num dim">{seq}</td></tr>"#,
            class = class,
            when = crate::fmt_time(b.build_time_ms),
            age = crate::fmt_age(b.build_time_ms, now),
            full = esc(&full),
            size = fmt_size(b.size),
            sha = esc(&b.sha256),
            short = esc(&b.sha256.chars().take(12).collect::<String>()),
            copy_sha = copy_button(&b.sha256),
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
            download = download,
            seq = b.seq,
        ));
    }

    let table = if rows.is_empty() {
        r#"<div class="empty">No builds of this version.</div>"#.to_string()
    } else {
        format!(
            r#"<table><thead><tr><th>Build time</th><th>Build</th><th>Size</th><th>SHA-256</th>
<th>State</th><th>Actions</th><th>Seq</th></tr></thead><tbody>{rows}</tbody></table>"#
        )
    };

    // Pinning to this exact version (no seq) is the install command an operator
    // actually wants: it always follows whatever build is currently live here.
    let install_cmd = format!(
        "binstore get --group {} --name {} --arch {} --pin {} -o /usr/local/bin/{}",
        c.group,
        c.name,
        c.arch,
        v,
        c.name.as_str()
    );

    let body = format!(
        r#"<p class="dim" style="font-size:.85rem"><a href="/">artifacts</a> / <a href="/a/{g}/{n}">{n}</a> / {a} / {v}</p>
<h1>{n} {v} <span class="dim">{a}</span></h1>
<div class="panel">
<div class="eyebrow">Builds<span class="spacer"></span>
<span>serving {v} = what a client pinned to {v} gets · serving * = what an unpinned client gets</span></div>
{table}</div>
<div class="panel">
<div class="eyebrow">Install<span class="spacer"></span>{copy}</div>
<div class="row"><code class="mono">{cmd}</code></div>
</div>
<p class="dim" style="font-size:.82rem">Builds are immutable — there is nothing to edit.
Re-pushing this version creates a new build.</p>"#,
        g = esc(c.group.as_str()),
        n = esc(c.name.as_str()),
        a = esc(c.arch.as_str()),
        v = esc(&v.to_string()),
        table = table,
        copy = copy_button(&install_cmd),
        cmd = esc(&install_cmd),
    );
    page(&format!("{} {}", c.name, v), &session.user, &body).into_response()
}

/// The middle page: every version of one artifact, across every arch it has
/// been pushed for.
///
/// The "Serving" marker on each row is what makes this page worth having —
/// it is the one fact an operator wants before machines pull. It is computed
/// with `crate::model::resolve`, the same function a real client uses, so it
/// cannot show a different answer than what a pull would actually get.
pub(super) async fn artifact_page(
    session: UiSession,
    State(st): State<AppState>,
    Path((group, name)): Path<(String, String)>,
) -> Response {
    let (Ok(g), Ok(n)) = (Ident::new(&group), Ident::new(&name)) else {
        return error_page(&session.user, "invalid identifier");
    };

    let all = match st.store.all_builds().await {
        Ok(b) => b,
        Err(e) => return error_page(&session.user, &e.to_string()),
    };
    // O(store) rather than O(artifact), matching the index. Acceptable at the
    // scale this tool targets; revisit if a store ever holds many artifacts.
    let mine: Vec<Build> = all
        .into_iter()
        .filter(|b| b.group == g && b.name == n)
        .collect();

    if mine.is_empty() {
        return error_page(&session.user, "no such artifact");
    }

    // What each arch's own unpinned client actually receives right now. `seq`
    // is only comparable within one (group, name, arch, version) — see
    // `Store::next_seq` — so "serving" has to be resolved per arch. Sorting
    // every arch's builds together and picking one, as the index used to,
    // would present one arch's build as if it spoke for all of them.
    let mut by_arch: BTreeMap<Ident, Vec<Build>> = BTreeMap::new();
    for b in &mine {
        by_arch.entry(b.arch.clone()).or_default().push(b.clone());
    }
    let arch_live: BTreeMap<Ident, Option<Build>> = by_arch
        .iter()
        .map(|(a, bs)| {
            (
                a.clone(),
                crate::model::resolve(bs.iter(), &Pin::any()).cloned(),
            )
        })
        .collect();

    // Group by (arch, version) so each row is a version line a pin can select.
    let mut by_key: BTreeMap<(Ident, Version), Vec<Build>> = BTreeMap::new();
    for b in &mine {
        by_key
            .entry((b.arch.clone(), b.version))
            .or_default()
            .push(b.clone());
    }

    let now = crate::now_ms();
    let mut keys: Vec<_> = by_key.into_iter().collect();
    keys.sort_by(|a, b| {
        b.0.1
            .cmp(&a.0.1)
            .then_with(|| a.0.0.as_str().cmp(b.0.0.as_str()))
    });

    let mut rows = String::new();
    for ((arch, version), builds) in keys {
        // The build this exact (arch, version) resolves to — always within one
        // arch, so comparing seqs here is safe.
        let live = crate::model::resolve(builds.iter(), &Pin::any());
        let newest = builds.iter().max_by_key(|b| b.order_key());
        let is_live = match (live, arch_live.get(&arch).and_then(|o| o.as_ref())) {
            (Some(b), Some(al)) => b.version == al.version && b.seq == al.seq,
            _ => false,
        };
        let class = if is_live {
            "is-live"
        } else if live.is_none() {
            "is-dead"
        } else {
            ""
        };
        // The same two badges the per-version page carries, so an operator sees
        // one vocabulary across both: `serving {version}` is what a pinned
        // client gets, `serving *` is what an unpinned one gets.
        let badges = format!(
            "{}{}",
            live.map(|_| serving_version_badge(&version))
                .unwrap_or_default(),
            if is_live {
                serving_any_badge(arch.as_str())
            } else {
                String::new()
            },
        );
        rows.push_str(&format!(
            r#"<tr class="{class}"><td class="rail"><span class="dot"></span></td>
<td><a class="mono" href="/a/{g}/{n}/{a}/{v}">{v}</a></td>
<td>{arch_chip}</td>
<td class="mono id">{serving} {badges}</td>
<td class="mono">{when}<span class="dim"> · {age}</span></td>
<td class="num dim">{count}</td></tr>"#,
            class = class,
            g = esc(g.as_str()),
            n = esc(n.as_str()),
            a = esc(arch.as_str()),
            v = esc(&version.to_string()),
            arch_chip = chip("arch", arch.as_str()),
            badges = badges,
            serving = live
                .map(|b| esc(&b.full_id()))
                .unwrap_or_else(|| chip("dead", "all yanked")),
            when = newest
                .map(|b| crate::fmt_time(b.build_time_ms))
                .unwrap_or_default(),
            age = newest
                .map(|b| crate::fmt_age(b.build_time_ms, now))
                .unwrap_or_default(),
            count = builds.len(),
        ));
    }

    let body = format!(
        r#"<p class="dim" style="font-size:.85rem"><a href="/">artifacts</a> / {n}</p>
<h1>{n} <span class="dim">{g}</span></h1>
<div class="panel">
<div class="eyebrow">Versions<span class="spacer"></span>
<span>serving X = what a client pinned to X receives · serving * = what an unpinned client receives</span></div>
<table><thead><tr><th class="rail"></th><th>Version</th><th>Arch</th>
<th>Serving</th><th>Newest build</th><th class="num">Builds</th></tr></thead>
<tbody>{rows}</tbody></table>
</div>"#,
        g = esc(g.as_str()),
        n = esc(n.as_str()),
        rows = rows
    );

    page(n.as_str(), &session.user, &body).into_response()
}
