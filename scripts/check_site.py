"""Static checks for the moonbt Seed Archive documentation site.

The site is English-only, Day/Night only (resolved from the system on load),
self-hosted (no network fonts), and the Workbench keeps a stable DOM contract
that the cached black-box e2e flow relies on.
"""

from __future__ import annotations

import pathlib
import re
from html.parser import HTMLParser

ROOT = pathlib.Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
PAGES = ["index.html", "guide.html", "api.html", "showcase.html", "clock.html"]
SHARED_PAGES = ["index.html", "guide.html", "api.html", "showcase.html"]

VOID = {
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta",
    "param", "source", "track", "wbr",
}
CJK = re.compile(r"[\u2e80-\u9fff\uf900-\ufaff\uff00-\uffef]")
SECRET = re.compile(r"sk-[A-Za-z0-9]{16,}")
VERSION = re.search(r'^version\s*=\s*"([^"]+)"', (ROOT / "moon.mod").read_text(encoding="utf-8"), re.M).group(1)


class Node:
    def __init__(self, tag: str, attrs: dict[str, str]):
        self.tag = tag
        self.attrs = attrs
        self.children: list[Node] = []
        self.text = ""


class Tree(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.root = Node("#document", {})
        self.stack = [self.root]

    def handle_starttag(self, tag, attrs):
        node = Node(tag, {k: (v or "") for k, v in attrs})
        self.stack[-1].children.append(node)
        if tag not in VOID:
            self.stack.append(node)

    def handle_startendtag(self, tag, attrs):
        node = Node(tag, {k: (v or "") for k, v in attrs})
        self.stack[-1].children.append(node)

    def handle_endtag(self, tag):
        for i in range(len(self.stack) - 1, 0, -1):
            if self.stack[i].tag == tag:
                del self.stack[i:]
                return

    def handle_data(self, data):
        self.stack[-1].text += data


def parse(rel: str) -> Node:
    tree = Tree()
    tree.feed((DOCS / rel).read_text(encoding="utf-8"))
    return tree.root


def walk(node: Node):
    yield node
    for child in node.children:
        yield from walk(child)


def classes(node: Node) -> set[str]:
    return set(node.attrs.get("class", "").split())


def text_of(node: Node) -> str:
    parts = [node.text] + [text_of(c) for c in node.children]
    return re.sub(r"\s+", " ", " ".join(p for p in parts if p)).strip()


def kids(node: Node, tag: str) -> list[Node]:
    return [c for c in node.children if c.tag == tag]


def first(node: Node, tag: str) -> Node | None:
    return next((c for c in node.children if c.tag == tag), None)


def has_attrs(node: Node):
    return node.attrs


def main() -> int:
    errs: list[str] = []

    def need(cond: bool, msg: str):
        if not cond:
            errs.append(msg)

    required = [
        *PAGES,
        "assets/logo.svg",
        "assets/logo-stamp.svg",
        "assets/site.css",
        "assets/site.js",
        "assets/clock.css",
        "skills/moonbt/SKILL.md",
    ]
    for rel in required:
        need((DOCS / rel).is_file(), f"missing docs/{rel}")

    # ---- logos ------------------------------------------------------------
    # logo.svg is the site mark (Archive Cream); logo-stamp.svg is the paper
    # stamp reserved for the Seed Clock easter egg page.
    for name in ["logo.svg", "logo-stamp.svg"]:
        logo = (DOCS / "assets" / name).read_text(encoding="utf-8")
        need("xmlns=" in logo, f"{name} missing xmlns")
        need("viewBox=" in logo, f"{name} missing viewBox")
        logo_refs = logo.replace("http://www.w3.org/2000/svg", "")
        need("http://" not in logo_refs and "https://" not in logo_refs, f"{name} references remote assets")
        need(len(logo) < 20000, f"{name} unexpectedly large")
    need(
        (DOCS / "assets/logo-stamp.svg").read_text(encoding="utf-8") != (DOCS / "assets/logo.svg").read_text(encoding="utf-8"),
        "logo-stamp.svg must stay a distinct colourway from logo.svg",
    )

    # ---- stylesheets ------------------------------------------------------
    css = (DOCS / "assets/site.css").read_text(encoding="utf-8")
    for token in [
        "@supports not selector(::-webkit-scrollbar)",
        "no-contextual",
        "user-select: none",
        '[data-theme="light"]',
        "prefers-reduced-motion",
        "100vw",
    ]:
        need(token in css, f"site.css missing {token!r}")
    need("scheduled" not in css, "site.css still mentions scheduled theme")
    for wrong in ["data-theme-mode", "font-synthesis"]:
        need(wrong not in css, f"site.css contains legacy token {wrong!r}")
    # every local font referenced by the stylesheets must exist, and both
    # stylesheets must isolate scrollbar-width/color inside @supports and
    # disable contextual ligatures on interactive controls.
    def strip_supports(text: str) -> str:
        return re.sub(
            r"@supports\s+not\s+selector\(::-webkit-scrollbar\)\s*\{(?:[^{}]|\{[^{}]*\})*\}",
            "",
            text,
            flags=re.S,
        )

    for sheet in ["site.css", "clock.css"]:
        text = (DOCS / "assets" / sheet).read_text(encoding="utf-8")
        for font in re.findall(r"url\('([^']+)'\)", text):
            need((DOCS / "assets" / font).is_file(), f"{sheet} references missing asset {font}")
        need("fonts.googleapis" not in text and "fonts.gstatic" not in text, f"{sheet} still loads network fonts")
        need("@supports not selector(::-webkit-scrollbar)" in text, f"{sheet} missing @supports scrollbar isolation")
        stripped = strip_supports(text)
        need("scrollbar-width" not in stripped and "scrollbar-color" not in stripped, f"{sheet} leaks scrollbar-width/color outside @supports")
        need("no-contextual" in text, f"{sheet} missing font-variant-ligatures: no-contextual")
        need(
            re.search(r"html,\s*button,\s*input,\s*textarea,\s*select\s*\{[^}]*no-contextual", text) is not None,
            f"{sheet} must set no-contextual on html, button, input, textarea, select",
        )
    # no rounded single-side border arc-hooks on .field input
    field_input = re.search(r"\.field input\s*\{([^}]*)\}", css)
    if field_input:
        body_css = field_input.group(1)
        if re.search(r"border-(?:top|right|bottom|left)\s*:", body_css):
            need(
                re.search(r"border-radius\s*:\s*0\s*;", body_css) is not None,
                "site.css: .field input uses single-side border with non-zero border-radius (arc-hook)",
            )

    # ---- shared script ----------------------------------------------------
    js = (DOCS / "assets" / "site.js").read_text(encoding="utf-8")
    for token in [
        "prefers-color-scheme: dark",
        'setAttribute("data-theme"',
        "mode-switch",
        "dataset.mode",
        "dragstart",
    ]:
        need(token in js, f"site.js missing {token!r}")
    for banned in ["sessionStorage", "localStorage", "scheduled", "Intl.DateTimeFormat", "tz-"]:
        need(banned not in js, f"site.js must not contain {banned!r} (Day/Night two-state only)")

    # ---- per page checks --------------------------------------------------
    for page in PAGES:
        path = DOCS / page
        if not path.is_file():
            continue
        html = path.read_text(encoding="utf-8")
        need('<html lang="en">' in html, f"{page}: missing <html lang=\"en\">")
        need(not CJK.search(html), f"{page}: contains CJK characters (site is English-only)")
        need("TODO" not in html and "CHANGE-ME" not in html and "lorem ipsum" not in html.lower(), f"{page}: placeholder text found")
        for legacy in ["data-i18n", 'id="lang-btn"', 'id="tz-select"', "clock-readout", "data-theme-mode", "data-tz"]:
            need(legacy not in html, f"{page}: legacy multi-mode/i18n hook {legacy!r} remains")
        need("scheduled" not in html, f"{page}: mentions scheduled mode")
        need("prefers-color-scheme: dark" in html, f"{page}: does not resolve Day/Night from the system on load")
        need("dataset.theme" in html, f"{page}: no initial theme resolution script")
        need('<script src="assets/site.js"></script>' in html, f"{page}: missing assets/site.js")
        need(VERSION in html, f"{page}: does not mention module version {VERSION}")
        need("fonts.googleapis" not in html and "fonts.gstatic" not in html, f"{page}: external font links are not allowed")
        need(not re.search(r'<script[^>]+src="https?://', html), f"{page}: external scripts are not allowed")

        sheet = "assets/clock.css" if page == "clock.html" else "assets/site.css"
        need(f'href="{sheet}"' in html, f"{page}: missing {sheet}")
        icon = "assets/logo-stamp.svg" if page == "clock.html" else "assets/logo.svg"
        need(f'href="{icon}"' in html, f"{page}: missing favicon {icon}")
        if page == "clock.html":
            need(html.count("assets/logo-stamp.svg") >= 3, "clock.html: stamp logo should drive icon, header and footer")
            need('src="assets/logo.svg"' not in html, "clock.html: should not fall back to the site logo")

        root = parse(page)
        body = next((n for n in walk(root) if n.tag == "body"), None)
        need(body is not None, f"{page}: no body")
        if body is None:
            continue

        # Day/Night switch: exactly two states, no language or timezone controls
        switches = [n for n in walk(body) if "mode-switch" in classes(n)]
        need(len(switches) == 1, f"{page}: expected one .mode-switch")
        if switches:
            modes = [c.attrs.get("data-mode") for c in switches[0].children if c.tag == "button"]
            need(modes == ["light", "dark"], f"{page}: mode-switch buttons must be light, dark (got {modes})")
        need(not [n for n in walk(body) if n.tag == "select"], f"{page}: select controls (timezone/language) are not allowed")

        # anchors resolve locally
        ids = {n.attrs["id"] for n in walk(root) if "id" in n.attrs}
        for n in walk(root):
            if n.tag != "a":
                continue
            href = n.attrs.get("href", "")
            if href.startswith("#"):
                frag = href[1:]
                need(frag in ids, f"{page}: anchor #{frag} has no target")
            elif href and not re.match(r"^[a-z]+:", href):
                target, _, frag = href.partition("#")
                tpath = DOCS / target
                need(tpath.is_file(), f"{page}: link target {target} missing")
                if frag and tpath.is_file():
                    need(f'id="{frag}"' in tpath.read_text(encoding="utf-8"), f"{page}: link {href} target id missing")

        # tabs: every shared page has a direct header > nav with four tabs and a Workbench link
        if page in SHARED_PAGES:
            header = first(body, "header")
            need(header is not None, f"{page}: missing header")
            if header is not None:
                nav = first(header, "nav")
                need(nav is not None, f"{page}: header has no direct nav (e2e contract)")
                if nav is not None:
                    tab_texts = [text_of(a) for a in nav.children if a.tag == "a"]
                    need(tab_texts == ["Overview", "Guide", "API", "Workbench"], f"{page}: unexpected tab list {tab_texts}")
                    if page == "index.html":
                        need(any(a.tag == "a" and text_of(a) == "Workbench" for a in nav.children), "index.html: missing Workbench nav link for e2e")

        # page-specific contracts
        if page == "index.html":
            cells = [n for n in walk(body) if n.tag == "button" and "cell" in classes(n)]
            need(len(cells) == 5, f"index.html: expected 5 specimen cells, found {len(cells)}")
            cards = [n for n in walk(body) if "icard" in classes(n)]
            need(len(cards) == 5, f"index.html: expected 5 index cards, found {len(cards)}")
            demos = re.findall(r'href="showcase\.html#(demo-[a-z]+)"', html)
            need(sorted(demos) == ["demo-bencode", "demo-dht", "demo-meta", "demo-pex", "demo-wire"], f"index.html: card back links must cover all five instruments (got {demos})")
            need('href="clock.html"' in html, "index.html: Seed clock easter-egg link is missing")
            need('class="egg"' in html, "index.html: easter-egg link must stay low-key (.egg)")
            need("engine/moonbt.js" not in html, "index.html: the engine should only load on the workbench page")

        if page == "showcase.html":
            main = first(body, "main")
            need(main is not None, "showcase.html: missing main")
            if main is not None:
                divs = kids(main, "div")
                need(len(divs) >= 1, "showcase.html: main has no container div")
                if divs:
                    grid = divs[0]
                    need("bench-grid" in classes(grid), "showcase.html: main's first div must be the bench grid (e2e xpath)")
                    sections = kids(grid, "section")
                    need(len(sections) == 5, f"showcase.html: expected 5 instruments, found {len(sections)}")
                    if len(sections) == 5:
                        need(sections[2].attrs.get("id") == "demo-dht", "showcase.html: section[3] must be the DHT instrument (e2e xpath)")
                        dht_buttons = [text_of(b) for b in kids(sections[2], "button")]
                        need("Derive BEP-42 NodeId" in dht_buttons, f"showcase.html: section[3] needs a direct 'Derive BEP-42 NodeId' button (got {dht_buttons})")
                        wire_buttons = [text_of(b) for b in kids(sections[3], "button")]
                        need("Simulate Handshake & LEDBAT" in wire_buttons, f"showcase.html: section[4] needs a direct 'Simulate Handshake & LEDBAT' button (got {wire_buttons})")
                    for demo in ["demo-bencode", "demo-meta", "demo-dht", "demo-wire", "demo-pex"]:
                        need(demo in ids, f"showcase.html: missing #{demo}")
                need("engine/moonbt.js" in html, "showcase.html: does not import the browser engine")
                for export in ["demo_bencode", "demo_meta", "demo_meta_v2", "demo_dht_bep42", "demo_swarm_utp", "demo_wire_pex"]:
                    need(export in html, f"showcase.html: engine export {export} is not wired")
                need("engine-state" in ids, "showcase.html: missing engine status indicator")

        if page == "guide.html":
            need(len(re.findall(r'<pre data-lang="mbt">', html)) >= 6, "guide.html: expected at least 6 compilable MoonBit blocks")
            need(len(re.findall(r'<pre data-lang="sh">', html)) >= 2, "guide.html: expected shell blocks")

        if page == "api.html":
            pkgs = [n for n in walk(body) if n.tag == "section" and "api-pkg" in classes(n)]
            need(len(pkgs) >= 8, f"api.html: expected generated package sections, found {len(pkgs)}")
            need("scripts/gen_api.py" not in html, "api.html: internal gen_api.py instruction leaked into public copy")

        if page == "clock.html":
            need('class="clock-page"' in html, "clock.html: missing clock-page scope")
            need("dial-svg" in ids, "clock.html: missing dial svg")

    # ---- English-only for README and skill --------------------------------
    for rel in [ROOT / "README.md", DOCS / "skills" / "moonbt" / "SKILL.md"]:
        text = rel.read_text(encoding="utf-8")
        need(not CJK.search(text), f"{rel.name}: contains CJK characters")

    # ---- secrets ----------------------------------------------------------
    blob = "".join((DOCS / rel).read_text(encoding="utf-8", errors="ignore") for rel in required if (DOCS / rel).is_file())
    need(not SECRET.search(blob), "secret pattern detected in docs/")

    if errs:
        print("SITE CHECK FAILED:")
        for e in errs:
            print("  -", e)
        return 1
    print(f"SITE CHECK OK: {len(required)} required files, {len(PAGES)} pages verified for version {VERSION}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
