"""Generate docs/api.html directly from pkg.generated.mbti files."""

from __future__ import annotations

import html
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
OUT = ROOT / "docs" / "api.html"


def read_version() -> str:
    text = (ROOT / "moon.mod").read_text(encoding="utf-8")
    m = re.search(r'^version\s*=\s*"([^"]+)"', text, re.M)
    return m.group(1) if m else "0.0.0"


def collect_packages() -> list[dict]:
    pkgs = []
    for mbti in sorted(SRC.rglob("pkg.generated.mbti")):
        rel = mbti.parent.relative_to(SRC).as_posix()
        if rel.startswith("examples"):
            continue
        text = mbti.read_text(encoding="utf-8")
        m = re.search(r'^package "([^"]+)"', text, re.M)
        pkg_name = m.group(1) if m else f"moonbitstack/moonbt/{rel}"
        items = []
        section = "Values"
        for line in text.splitlines():
            s = line.strip()
            if s.startswith("// "):
                section = s[3:].strip()
                continue
            if s.startswith("pub ") or s.startswith("type "):
                items.append((section, s))
        pkgs.append({"rel": rel, "name": pkg_name, "items": items})
    pkgs.sort(key=lambda p: (p["rel"] != ".", p["rel"].count("/"), p["rel"]))
    return pkgs


def render(pkgs: list[dict]) -> str:
    version = read_version()
    total = sum(len(p["items"]) for p in pkgs)
    nav_links = "\n".join(
        f'        <a href="#pkg-{html.escape(p["rel"].replace("/", "-"))}">{html.escape(p["name"].split("/")[-1])}</a>'
        for p in pkgs
    )
    sections = []
    for p in pkgs:
        pid = html.escape(p["rel"].replace("/", "-"))
        rows = "\n".join(
            f'          <div class="api-row"><span class="api-kind">{html.escape(sec)}</span><code>{html.escape(sig)}</code></div>'
            for sec, sig in p["items"]
        )
        sections.append(
            f'        <section class="api-pkg" id="pkg-{pid}">\n'
            f'          <h2>{html.escape(p["name"])}</h2>\n'
            f'          <p class="muted">{len(p["items"])} exported entries</p>\n'
            f'{rows}\n'
            f'        </section>'
        )
    body = "\n".join(sections)
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>moonbt — API Catalogue</title>
  <meta name="description" content="Generated API reference for moonbt {version}: {len(pkgs)} packages and {total} exported entries, read straight from each package interface file.">
  <meta name="color-scheme" content="light dark">
  <link rel="icon" href="assets/logo.svg" type="image/svg+xml">
  <link rel="stylesheet" href="assets/site.css">
  <script>document.documentElement.dataset.theme = matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light"; document.documentElement.classList.add("js");</script>
</head>
<body>
<div class="mat-grid-bg" aria-hidden="true"></div>
<div class="vignette" aria-hidden="true"></div>
<div class="ruler-rail" aria-hidden="true"><div class="slider" id="slider"></div></div>

<header class="tabbar">
  <a class="tab-brand" href="index.html">
    <img class="brand-mark" src="assets/logo.svg" width="30" height="30" alt="">
    <span class="brand-text"><b>moonbt</b><i>Seed Archive</i></span>
  </a>
  <nav class="tabs" aria-label="Primary">
    <a class="tab" href="index.html">Overview</a>
    <a class="tab" href="guide.html">Guide</a>
    <a class="tab on" href="api.html" aria-current="page">API</a>
    <a class="tab" href="showcase.html">Workbench</a>
  </nav>
  <div class="mode-switch" role="group" aria-label="Colour theme">
    <button type="button" data-mode="light" aria-pressed="false">Day</button>
    <button type="button" data-mode="dark" aria-pressed="false">Night</button>
  </div>
  <a class="tab-gh" href="https://github.com/moonbitstack/moonbt" target="_blank" rel="noopener" aria-label="GitHub repository">
    <svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true"><path fill="currentColor" d="M8 0C3.58 0 0 3.58 0 8a8 8 0 0 0 5.47 7.59c.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82a7.5 7.5 0 0 1 4 0c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8Z"/></svg>
    <span>GitHub</span>
  </a>
</header>

<main>
  <section class="page-head wrap">
    <div class="zone-tag">
      <span class="k">Catalogue · No. 003</span>
      <h1>API <em>catalogue.</em></h1>
    </div>
    <p class="zone-note"><b>{len(pkgs)} packages · {total} entries</b> — Complete API catalogue across all {len(pkgs)} packages.</p>
  </section>

  <div class="wrap api-layout">
    <aside class="api-sidebar" aria-label="Packages">
      <div class="doc-index-card">
        <span class="k">Packages</span>
{nav_links}
        <div class="idx-foot">moonbt {version} · Apache-2.0<br>Every signature below is public API on all four targets.</div>
      </div>
    </aside>
    <div class="api-content">
{body}
    </div>
  </div>
</main>

<footer class="colophon" id="colophon">
  <div class="wrap col-inner">
    <span><b>moonbitstack/moonbt</b> {version} · Apache-2.0 · sans-IO</span>
    <span class="col-links">
      <a href="guide.html">Field guide</a> ·
      <a href="api.html">API</a> ·
      <a href="showcase.html">Workbench</a> ·
      <a href="https://github.com/moonbitstack/moonbt">Source</a> ·
      <a class="egg" href="clock.html" title="A small seed keeps time">Seed clock</a>
    </span>
    <span class="right"><i></i>Archive sealed 2026</span>
  </div>
</footer>

<script src="assets/site.js"></script>
</body>
</html>
"""


def main() -> int:
    pkgs = collect_packages()
    rendered = render(pkgs)
    if "--check" in sys.argv:
        if not OUT.exists():
            print("MISSING:", OUT)
            return 1
        cur = OUT.read_text(encoding="utf-8")
        if cur != rendered:
            print("STALE:", OUT, "(run python3 scripts/gen_api.py)")
            return 1
        print(f"API CHECK OK: {len(pkgs)} packages.")
        return 0
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(rendered, encoding="utf-8", newline="\n")
    print(f"Generated {OUT.relative_to(ROOT)} ({len(pkgs)} packages).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
