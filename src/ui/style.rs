//! The visual system.
//!
//! Direction: a ledger. A binary store is an append-only register of builds
//! where exactly one entry is live, so state lives at the reading-start edge of
//! each row — a rail — rather than in a column the eye has to hunt for.
//!
//! Monospace is the display face, because the headings are identifiers.
//! Semantic colour is spent on two states only, live and dead; "kept" is a
//! neutral outline so the eye tracks two hues, not three.

pub(crate) const STYLE: &str = r#"
:root{
  --bg:#f6f6fb; --panel:#fff; --ink:#16161f; --ink-2:#5a5a6e; --line:#e3e3ee;
  --accent:#4f46e5; --accent-soft:rgba(79,70,229,.10);
  --live:#0d8a63;  --live-soft:rgba(13,138,99,.12);
  --dead:#b4460f;  --dead-soft:rgba(180,70,15,.10);
  --mono:ui-monospace,SFMono-Regular,"SF Mono","Cascadia Mono",Menlo,Consolas,monospace;
  --ui:system-ui,-apple-system,"Segoe UI",sans-serif;
  --r:6px;
}
:root:not([data-theme="light"]){}
@media(prefers-color-scheme:dark){:root{
  --bg:#101018; --panel:#17171f; --ink:#e8e8f0; --ink-2:#9a9ab0; --line:#262633;
  --accent:#9d9bff; --accent-soft:rgba(157,155,255,.14);
  --live:#3ecf9a;  --live-soft:rgba(62,207,154,.14);
  --dead:#ff9b6a;  --dead-soft:rgba(255,155,106,.14);
}}
*{box-sizing:border-box}
html{color-scheme:light dark}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 var(--ui);
  font-variant-numeric:tabular-nums}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px;border-radius:3px}

/* ---- chrome: a status line, not a nav bar ---- */
header{display:flex;align-items:center;gap:.75rem;padding:.7rem 1.25rem;
  background:var(--panel);border-bottom:1px solid var(--line);
  font-family:var(--mono);font-size:.8rem}
header .mark{font-weight:700;letter-spacing:-.02em;color:var(--ink)}
header .sep{color:var(--ink-2)}
header .spacer{margin-left:auto}
header .who{color:var(--ink-2)}
main{max-width:1180px;margin:0 auto;padding:1.5rem 1.25rem 4rem}

/* ---- panels ---- */
.panel{background:var(--panel);border:1px solid var(--line);border-radius:var(--r);
  margin:0 0 1.5rem;overflow:hidden}
.eyebrow{font-family:var(--mono);font-size:.68rem;text-transform:uppercase;
  letter-spacing:.11em;color:var(--ink-2);padding:.7rem 1rem;
  border-bottom:1px solid var(--line);display:flex;align-items:center;gap:.6rem}
.eyebrow .spacer{margin-left:auto}
h1{font-family:var(--mono);font-size:1.15rem;font-weight:600;letter-spacing:-.01em;
  margin:0 0 1.1rem}
h1 .dim{color:var(--ink-2);font-weight:400}

/* ---- tables ---- */
table{width:100%;border-collapse:collapse;font-size:.82rem}
th{text-align:left;font-family:var(--mono);font-weight:500;font-size:.66rem;
  text-transform:uppercase;letter-spacing:.1em;color:var(--ink-2);
  padding:.55rem 1rem;border-bottom:1px solid var(--line);white-space:nowrap}
td{padding:.55rem 1rem;border-bottom:1px solid var(--line);vertical-align:middle}
tbody tr:last-child td{border-bottom:0}
tbody tr:hover td{background:var(--accent-soft)}
.mono{font-family:var(--mono)}
.dim{color:var(--ink-2)}
.num{text-align:right;font-family:var(--mono)}

/* ---- the signature: a rail carrying build state ---- */
.rail{width:2.2rem;padding-left:1rem;padding-right:0}
.dot{display:inline-block;width:9px;height:9px;border-radius:50%;
  border:1.5px solid var(--ink-2);background:transparent}
tr.is-live td{background:var(--live-soft)}
tr.is-live:hover td{background:var(--live-soft)}
tr.is-live .dot{background:var(--live);border-color:var(--live);
  box-shadow:0 0 0 3px var(--live-soft)}
tr.is-live td:first-child{box-shadow:inset 2px 0 0 var(--live)}
tr.is-dead td{color:var(--ink-2)}
tr.is-dead td:first-child{box-shadow:inset 2px 0 0 var(--dead)}
tr.is-dead .dot{border-color:var(--dead);position:relative}
tr.is-dead .dot::after{content:"";position:absolute;left:-3px;top:3px;width:13px;
  height:1.5px;background:var(--dead);transform:rotate(-45deg)}
tr.is-dead .id{text-decoration:line-through}

/* ---- chips ---- */
.chip{display:inline-block;font-family:var(--mono);font-size:.66rem;
  text-transform:uppercase;letter-spacing:.07em;padding:.1rem .4rem;
  border-radius:3px;border:1px solid transparent;white-space:nowrap}
.chip.live{background:var(--live-soft);color:var(--live)}
.chip.dead{background:var(--dead-soft);color:var(--dead)}
.chip.kept{border-color:var(--line);color:var(--ink-2)}
.chip.arch{border-color:var(--line);color:var(--ink-2);text-transform:none}

/* ---- controls ---- */
button,.btn{font:inherit;font-size:.75rem;font-family:var(--mono);
  padding:.25rem .6rem;border:1px solid var(--line);background:var(--panel);
  color:var(--ink);border-radius:4px;cursor:pointer}
button:hover{border-color:var(--accent);color:var(--accent)}
button.danger:hover{border-color:var(--dead);color:var(--dead)}
button.primary{background:var(--accent);border-color:var(--accent);color:#fff}
button.primary:hover{opacity:.9;color:#fff}
form.inline{display:inline}
label{display:block;font-family:var(--mono);font-size:.66rem;text-transform:uppercase;
  letter-spacing:.09em;color:var(--ink-2);margin:0 0 .25rem}
input{font:inherit;font-size:.85rem;padding:.4rem .55rem;border:1px solid var(--line);
  border-radius:4px;background:var(--bg);color:var(--ink);width:100%}
.field{flex:1 1 9rem;min-width:0}
.row{display:flex;gap:.9rem;flex-wrap:wrap;padding:1rem}
.actions{padding:0 1rem 1rem;display:flex;align-items:center;gap:.8rem;flex-wrap:wrap}

/* ---- misc ---- */
.msg{padding:.6rem .85rem;margin:0 0 1.25rem;border-radius:var(--r);font-size:.85rem;
  background:var(--dead-soft);color:var(--dead)}
.empty{padding:2.5rem 1rem;text-align:center;color:var(--ink-2);font-size:.85rem}
.empty code{font-family:var(--mono);color:var(--ink);background:var(--accent-soft);
  padding:.15rem .4rem;border-radius:3px}
.copy{border:0;background:transparent;color:var(--ink-2);padding:0 0 0 .35rem;
  cursor:pointer;font-size:.7rem}
.copy:hover{color:var(--accent)}
.search{padding:.5rem 1rem;border-bottom:1px solid var(--line)}
.search input{max-width:22rem}
@media(max-width:640px){
  main{padding:1rem .75rem 3rem}
  th,td{padding:.5rem .6rem}
  .panel{overflow-x:auto}
}
@media(prefers-reduced-motion:reduce){*{transition:none!important;animation:none!important}}
"#;

/// Clipboard copy. The only script on the page; without it the text is still
/// selectable, so nothing is lost.
pub(crate) const COPY_JS: &str = r#"
document.addEventListener('click',function(e){
  var b=e.target.closest('[data-copy]'); if(!b) return;
  navigator.clipboard.writeText(b.getAttribute('data-copy'));
  var t=b.textContent; b.textContent='copied'; setTimeout(function(){b.textContent=t},1200);
});
"#;
