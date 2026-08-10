pub(crate) const STYLE: &str = r#"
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
