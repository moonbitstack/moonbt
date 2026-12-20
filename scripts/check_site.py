"""Static checks for the 5-piece moonbt documentation site."""

from __future__ import annotations

import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
REQUIRED = [
    "index.html",
    "guide.html",
    "api.html",
    "showcase.html",
    "assets/logo.svg",
    "assets/site.css",
    "assets/site.js",
    "skills/moonbt/SKILL.md",
]


def main() -> int:
    errs: list[str] = []
    for rel in REQUIRED:
        if not (DOCS / rel).is_file():
            errs.append(f"missing {rel}")
    logo = (DOCS / "assets/logo.svg").read_text(encoding="utf-8")
    if "xmlns=" not in logo:
        errs.append("logo.svg missing xmlns")
    css = (DOCS / "assets/site.css").read_text(encoding="utf-8")
    if "@supports not selector(::-webkit-scrollbar)" not in css:
        errs.append("site.css missing @supports guard for scrollbar-width/color")
    if "no-contextual" not in css:
        errs.append("site.css missing font-variant-ligatures: no-contextual")
    if "user-select: none" not in css:
        errs.append("site.css missing user-select: none")
    js = (DOCS / "assets/site.js").read_text(encoding="utf-8")
    for token in ["sessionStorage", "dragstart", "scheduled", "Ctrl+A" if False else "ctrlKey"]:
        if token not in js:
            errs.append(f"site.js missing {token}")
    for html_name in ["index.html", "guide.html", "api.html", "showcase.html"]:
        h = (DOCS / html_name).read_text(encoding="utf-8")
        if '<html lang="en"' not in h:
            errs.append(f"{html_name} missing <html lang=\"en\"")
        if "TODO" in h or "CHANGE-ME" in h:
            errs.append(f"{html_name} contains placeholder text")
    if re.search(r"sk-[A-Za-z0-9]{16,}", "".join((DOCS / r).read_text(encoding="utf-8", errors="ignore") for r in REQUIRED)):
        errs.append("secret pattern detected in docs/")
    if errs:
        print("SITE CHECK FAILED:")
        for e in errs:
            print("  -", e)
        return 1
    print(f"SITE CHECK OK: {len(REQUIRED)} required files verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
