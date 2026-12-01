#!/usr/bin/env python3
"""
Render the presenter runbook + README (and any extra notes) into one readable, self-contained page:
no external assets, light/dark aware, sticky contents, copy buttons on code, a quick-link bar into Kibana.

Configured by project.json "guide": {"out", "subtitle", "sources": [[id, path], ...], "quick_links": [[label, path], ...]}.
Quick-link paths are relative to the space (e.g. "/app/security/alerts"); absolute URLs are kept as-is.

  python3 md2html.py
"""
from __future__ import annotations

import html
import re
from pathlib import Path

import demolib as L

ROOT = L.ROOT
G = L.PROJECT.get("guide", {})
TITLE = L.PROJECT.get("title", ROOT.name)
SUBTITLE = G.get("subtitle", "")
SOURCES = [(sid, ROOT / path) for sid, path in G.get("sources", [["runbook", "docs/DEMO-RUNBOOK.md"], ["overview", "README.md"]])]
OUT = ROOT / G.get("out", f"docs/{ROOT.name}-demo-guide.html")
QUICK = [(name, path if path.startswith("http") else f"{L.BASE}{path}") for name, path in G.get("quick_links", [])]

slugs: dict[str, int] = {}


def slug(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", re.sub(r"<[^>]+>", "", text).lower()).strip("-") or "section"
    n = slugs.get(s, 0)
    slugs[s] = n + 1
    return s if n == 0 else f"{s}-{n}"


def inline(text: str) -> str:
    codes: list[str] = []

    def keep(m):
        codes.append(f"<code>{html.escape(m.group(1))}</code>")
        return f"\x00{len(codes) - 1}\x00"

    text = re.sub(r"`([^`]+)`", keep, text)
    text = html.escape(text, quote=False)
    text = re.sub(r"\[([^\]]+)\]\(([^)]+)\)",
                  lambda m: f'<a href="{fix_link(m.group(2))}" target="_blank" rel="noopener">{m.group(1)}</a>'
                  if m.group(2).startswith("http") else f'<a href="{fix_link(m.group(2))}">{m.group(1)}</a>', text)
    text = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", text)
    text = re.sub(r"(?<![\w*])\*([^*\n]+?)\*(?![\w*])", r"<em>\1</em>", text)
    text = re.sub(r"(?<![\w])_([^_\n]+?)_(?![\w])", r"<em>\1</em>", text)
    text = re.sub(r"(?<![\"'=>])(https://[^\s<)|]+)", r'<a href="\1" target="_blank" rel="noopener">\1</a>', text)
    text = re.sub(r"\x00(\d+)\x00", lambda m: codes[int(m.group(1))], text)
    for tag, cls in (("SAY:", "say"), ("DO:", "do")):
        text = text.replace(f"<em>{tag}</em>", f'<span class="tag {cls}">{tag[:-1]}</span>')
    return text


def fix_link(href: str) -> str:
    """Links between the rendered markdown files become in-page anchors."""
    for sid, path in SOURCES:
        if href.endswith(path.name):
            return f"#{sid}"
    return href


def split_row(line: str) -> list[str]:
    line = line.strip().replace("\\|", "\x01")
    if line.startswith("|"):
        line = line[1:]
    if line.endswith("|"):
        line = line[:-1]
    return [c.strip().replace("\x01", "|") for c in line.split("|")]


def convert(md: str, toc: list[tuple[int, str, str]]) -> str:
    lines = md.splitlines()
    out: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("```"):
            buf = []
            i += 1
            while i < len(lines) and not lines[i].startswith("```"):
                buf.append(lines[i])
                i += 1
            code = "\n".join(buf)
            out.append(f'<div class="code"><button class="copy" type="button">Copy</button>'
                       f"<pre><code>{html.escape(code)}</code></pre></div>")
            i += 1
            continue
        m = re.match(r"^(#{1,4})\s+(.*)$", line)
        if m:
            level = len(m.group(1))
            text = inline(m.group(2))
            plain = html.unescape(re.sub(r"<[^>]+>", "", text))
            sid = slug(plain)
            if level == 2:
                toc.append((level, sid, plain))
            out.append(f'<h{level} id="{sid}">{text}</h{level}>')
            i += 1
            continue
        if re.match(r"^\s*---+\s*$", line):
            out.append("<hr>")
            i += 1
            continue
        if line.lstrip().startswith("|") and i + 1 < len(lines) and re.match(r"^\s*\|?\s*:?-{3,}", lines[i + 1]):
            head = split_row(line)
            i += 2
            rows = []
            while i < len(lines) and lines[i].lstrip().startswith("|"):
                rows.append(split_row(lines[i]))
                i += 1
            t = ["<div class='table'><table><thead><tr>" + "".join(f"<th>{inline(c)}</th>" for c in head) + "</tr></thead><tbody>"]
            for r in rows:
                t.append("<tr>" + "".join(f"<td>{inline(c)}</td>" for c in r) + "</tr>")
            t.append("</tbody></table></div>")
            out.append("".join(t))
            continue
        if line.startswith(">"):
            buf = []
            while i < len(lines) and lines[i].startswith(">"):
                buf.append(lines[i].lstrip("> ").rstrip())
                i += 1
            out.append(f"<blockquote>{inline(' '.join(buf))}</blockquote>")
            continue
        if re.match(r"^\s*([*-]|\d+\.)\s+", line):
            ordered = bool(re.match(r"^\s*\d+\.\s+", line))
            items: list[str] = []
            while i < len(lines) and lines[i].strip():
                lm = re.match(r"^\s*([*-]|\d+\.)\s+(.*)$", lines[i])
                if lm:
                    items.append(lm.group(2))
                elif items:
                    items[-1] += " " + lines[i].strip()
                i += 1
            tag = "ol" if ordered else "ul"
            out.append(f"<{tag}>" + "".join(f"<li>{inline(it)}</li>" for it in items) + f"</{tag}>")
            continue
        if not line.strip():
            i += 1
            continue
        buf = [line.strip()]
        i += 1
        while i < len(lines) and lines[i].strip() and not re.match(r"^(#{1,4}\s|```|\s*\||>|\s*([*-]|\d+\.)\s)", lines[i]):
            buf.append(lines[i].strip())
            i += 1
        out.append(f"<p>{inline(' '.join(buf))}</p>")
    return "\n".join(out)


CSS = """
:root{--bg:#fbfcfd;--fg:#1d2330;--muted:#5a6475;--card:#ffffff;--line:#e3e8ef;--accent:#0b64dd;--code:#f2f5f9;
--say:#7a3fd1;--do:#0a7d4f;--hdr:#0b1628}
@media (prefers-color-scheme:dark){:root{--bg:#0f141b;--fg:#e4e9f1;--muted:#9aa6b8;--card:#161d27;--line:#26303d;
--accent:#61a2ff;--code:#1b2430;--say:#b48cff;--do:#4fd39b;--hdr:#0a0f15}}
*{box-sizing:border-box}body{margin:0;font:16px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
background:var(--bg);color:var(--fg)}
header{background:var(--hdr);color:#fff;padding:28px 24px 18px}header h1{margin:0 0 6px;font-size:26px}
header p{margin:0;color:#c8d3e6;max-width:980px}
.quick{display:flex;flex-wrap:wrap;gap:8px;margin-top:14px}.quick a{color:#fff;text-decoration:none;border:1px solid #3a4a66;
border-radius:999px;padding:4px 12px;font-size:14px;background:#14233b}.quick a:hover{background:#1e3558}
nav{position:sticky;top:0;z-index:5;background:var(--card);border-bottom:1px solid var(--line);padding:8px 24px;overflow-x:auto;white-space:nowrap}
nav a{color:var(--muted);text-decoration:none;font-size:14px;margin-right:16px}nav a:hover{color:var(--accent)}
main{max-width:1040px;margin:0 auto;padding:8px 24px 64px}
section.doc{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:8px 28px 20px;margin:24px 0}
h1,h2,h3{line-height:1.25}h2{margin-top:32px;padding-top:8px;border-top:1px solid var(--line)}h3{margin-top:24px}
a{color:var(--accent)}code{background:var(--code);padding:1px 5px;border-radius:5px;font-size:.88em;
font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
.code{position:relative}.code pre{background:var(--code);border:1px solid var(--line);border-radius:8px;padding:14px;overflow-x:auto}
.code pre code{background:none;padding:0;font-size:13px;line-height:1.45}
.copy{position:absolute;top:8px;right:8px;font-size:12px;border:1px solid var(--line);background:var(--card);color:var(--fg);
border-radius:6px;padding:2px 8px;cursor:pointer}
.table{overflow-x:auto}table{border-collapse:collapse;width:100%;margin:12px 0;font-size:14.5px}
th,td{border:1px solid var(--line);padding:8px 10px;vertical-align:top;text-align:left}th{background:var(--code)}
tr:nth-child(even) td{background:color-mix(in srgb,var(--code) 40%,transparent)}
blockquote{margin:12px 0;padding:10px 16px;border-left:4px solid var(--accent);background:var(--code);border-radius:6px}
.tag{display:inline-block;font-size:12px;font-weight:700;letter-spacing:.04em;color:#fff;border-radius:4px;padding:1px 7px;margin-right:4px}
.tag.say{background:var(--say)}.tag.do{background:var(--do)}
.muted{color:var(--muted)}footer{color:var(--muted);font-size:13px;text-align:center;margin:30px 0}
@media print{nav,.copy,.quick{display:none}section.doc{border:none}header{background:none;color:#000}header p{color:#333}}
"""

JS = """
document.querySelectorAll('.code').forEach(function(b){var btn=b.querySelector('.copy');btn.addEventListener('click',function(){
navigator.clipboard.writeText(b.querySelector('code').innerText).then(function(){btn.textContent='Copied';
setTimeout(function(){btn.textContent='Copy'},1200)})})});
"""


def main() -> None:
    toc: list[tuple[int, str, str]] = []
    sections = []
    for sid, path in SOURCES:
        body = convert(path.read_text(), toc)
        sections.append(f'<section class="doc" id="{sid}">{body}</section>')
    nav = "".join(f'<a href="#{s}">{html.escape(t)}</a>' for _, s, t in toc)
    quick = "".join(f'<a href="{html.escape(u)}" target="_blank" rel="noopener">{html.escape(n)}</a>' for n, u in QUICK)
    page = f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(TITLE)} — demo guide</title><style>{CSS}</style></head><body>
<header><h1>{html.escape(TITLE)} — demo guide</h1>
<p>{html.escape(SUBTITLE)}</p>
<div class="quick">{quick}</div></header>
<nav>{nav}</nav><main>{''.join(sections)}
<footer>Generated from {", ".join(str(p.relative_to(ROOT)) for _, p in SOURCES)} by scripts/md2html.py</footer></main>
<script>{JS}</script></body></html>"""
    OUT.write_text(page)
    print(f"wrote {OUT} ({len(page) // 1024} KB, {len(toc)} sections)")


if __name__ == "__main__":
    main()
