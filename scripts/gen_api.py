"""Generate docs/api.html directly from pkg.generated.mbti files."""

from __future__ import annotations

import html
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
OUT = ROOT / "docs" / "api.html"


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
    total = sum(len(p["items"]) for p in pkgs)
    nav_links = "\n".join(
        f'          <a href="#pkg-{html.escape(p["rel"].replace("/", "-"))}">{html.escape(p["name"].split("/")[-1])}</a>'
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
<html lang="en" data-theme="light" data-theme-mode="system" data-tz="auto">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>moonbt API Reference</title>
  <link rel="icon" href="assets/logo.svg" type="image/svg+xml">
  <link rel="stylesheet" href="assets/site.css">
</head>
<body>
  <header class="topbar">
    <a class="brand" href="index.html">
      <img src="assets/logo.svg" width="24" height="24" alt="">
      <span>moon<b>bt</b></span>
    </a>
    <nav class="nav">
      <a href="index.html" data-i18n="nav_home">Overview</a>
      <a href="guide.html" data-i18n="nav_guide">Guide</a>
      <a href="api.html" class="active" data-i18n="nav_api">API</a>
      <a href="showcase.html" data-i18n="nav_workbench">Workbench</a>
    </nav>
    <div class="controls">
      <button type="button" class="pill" id="lang-btn">ZH</button>
      <button type="button" class="pill" id="theme-btn">Theme</button>
      <select class="pill" id="tz-select" aria-label="Timezone">
        <option value="auto">Local TZ</option>
        <option value="UTC">UTC</option>
        <option value="Asia/Shanghai">UTC+8</option>
        <option value="Asia/Tokyo">UTC+9</option>
        <option value="America/New_York">New York</option>
      </select>
    </div>
  </header>
  <main class="container api-layout">
    <aside class="api-sidebar">
      <div class="api-meta">{len(pkgs)} packages · {total} entries</div>
{nav_links}
    </aside>
    <div class="api-content">
      <h1 data-i18n="api_title">API Reference</h1>
      <p class="lead" data-i18n="api_lead">Generated directly from each package interface file.</p>
{body}
    </div>
  </main>
  <footer class="footer">
    <span>moonbitstack/moonbt · v0.0.1 · Apache-2.0</span>
    <span id="clock-readout">--:--</span>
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
