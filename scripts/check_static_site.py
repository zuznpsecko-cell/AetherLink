#!/usr/bin/env python3
"""Sanity checks for the G2 fallback site in `deploy/linux/fallback/`.

The Rust tests (`crates/aetherlink-server/tests/static_site_http.rs`) drive the
served site over TLS; this script checks the *content* invariants that do not
need a build, so a page edit cannot quietly break the decoy or its indexing:

* every internal link resolves to a file the static server would serve;
* the pages listed in `sitemap.xml` exist and are indexable;
* the 404 template exists and is not linked from anywhere;
* each page has exactly one `<title>` and one description, with no duplicates;
* nothing in the tree names the tunnel/proxy/VPN (G2, `No-Proxy-Surface`);
* assets referenced by the pages (stylesheet, icons, manifest, og image) exist.

Usage: `python3 scripts/check_static_site.py [root]`. Exit code 1 on failure.
"""

from __future__ import annotations

import html.parser
import json
import re
import sys
from pathlib import Path

ROOT = Path(sys.argv[1] if len(sys.argv) > 1 else "deploy/linux/fallback")
SITE_ORIGIN = "https://selmedia.ru"
BANNED = ("tunnel", "proxy", "vpn", "aetherlink")
NOT_FOUND_TEMPLATE = "four-oh-four.html"
# `/` is served from index.html; `/404` must stay absent (soft-404 smell).
SERVED_ALIASES = {"/": "index.html"}

failures: list[str] = []
notes: list[str] = []


def fail(message: str) -> None:
    failures.append(message)


class PageParser(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.assets: list[str] = []
        self.titles: list[str] = []
        self.descriptions: list[str] = []
        self.canonicals: list[str] = []
        self.h1: list[str] = []
        self._in_title = False
        self._in_h1 = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        if tag == "a" and attributes.get("href"):
            self.links.append(attributes["href"])  # type: ignore[arg-type]
        if tag == "link" and attributes.get("href"):
            rel = (attributes.get("rel") or "").lower()
            if "canonical" in rel:
                self.canonicals.append(attributes["href"])  # type: ignore[arg-type]
            elif rel in {"stylesheet", "icon", "apple-touch-icon", "manifest", "preload"}:
                self.assets.append(attributes["href"])  # type: ignore[arg-type]
        if tag in {"img", "script"}:
            src = attributes.get("src")
            if src:
                self.assets.append(src)
        if tag == "meta":
            name = (attributes.get("name") or "").lower()
            prop = (attributes.get("property") or "").lower()
            if name == "description":
                self.descriptions.append(attributes.get("content") or "")
            if name == "robots":
                self.robots = attributes.get("content") or ""
            if prop == "og:image":
                image = attributes.get("content") or ""
                if image.startswith("/"):
                    self.assets.append(image)
        if tag == "title":
            self._in_title = True
            self.titles.append("")
        if tag == "h1":
            self._in_h1 = True
            self.h1.append("")

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self._in_title = False
        if tag == "h1":
            self._in_h1 = False

    def handle_data(self, data: str) -> None:
        if self._in_title and self.titles:
            self.titles[-1] += data
        if self._in_h1 and self.h1:
            self.h1[-1] += data


def served_path(url_path: str) -> str | None:
    """Relative file a URL path would be served from, if it exists.

    The server strips the `.html` extension when a request has one, so
    `/services`, `/services.html` and `services.html` are the same page.
    """
    if url_path in SERVED_ALIASES:
        return SERVED_ALIASES[url_path]
    trimmed = url_path.rstrip("/")
    if not trimmed:
        return SERVED_ALIASES["/"]
    name = trimmed.lstrip("/")
    for candidate in (name, f"{name}.html"):
        path = ROOT / candidate
        if path.is_file():
            return candidate
    if (ROOT / name / "index.html").is_file():
        return f"{name}/index.html"
    return None


def main() -> int:
    if not ROOT.is_dir():
        print(f"no such site root: {ROOT}", file=sys.stderr)
        return 2
    if not (ROOT / "index.html").is_file():
        fail("index.html is required (the server fails to start without it)")

    pages = sorted(path for path in ROOT.glob("*.html"))
    if len(pages) < 6:
        fail(f"site is too thin: {len(pages)} pages")

    parsers: dict[str, PageParser] = {}
    for page in pages:
        text = page.read_text(encoding="utf-8")
        parser = PageParser()
        parser.feed(text)
        parsers[page.name] = parser

        lowered = text.lower()
        for banned in BANNED:
            if banned in lowered:
                fail(f"{page.name}: mentions '{banned}' (G2 forbids it)")

        if len(parser.titles) != 1:
            fail(f"{page.name}: {len(parser.titles)} <title> tags")
        elif not parser.titles[0].strip():
            fail(f"{page.name}: empty <title>")
        if page.name != NOT_FOUND_TEMPLATE:
            if len(parser.descriptions) != 1:
                fail(f"{page.name}: {len(parser.descriptions)} meta descriptions")
            elif len(parser.descriptions[0]) < 70:
                notes.append(f"{page.name}: short description ({len(parser.descriptions[0])} chars)")
            if len(parser.h1) != 1:
                fail(f"{page.name}: {len(parser.h1)} <h1> tags")
        if len(parser.canonicals) > 1:
            fail(f"{page.name}: {len(parser.canonicals)} canonical links")
        if parser.canonicals and not parser.canonicals[0].startswith(SITE_ORIGIN):
            fail(f"{page.name}: canonical outside {SITE_ORIGIN}")

    # Duplicate titles/descriptions across pages (search engines dislike both).
    titles = [parser.titles[0].strip() for name, parser in parsers.items() if parser.titles]
    duplicates = {title for title in titles if titles.count(title) > 1}
    if duplicates:
        fail(f"duplicate <title> across pages: {sorted(duplicates)}")
    descriptions = [d.strip() for p in parsers.values() for d in p.descriptions if d.strip()]
    duplicate_descriptions = {d for d in descriptions if descriptions.count(d) > 1}
    if duplicate_descriptions:
        fail("duplicate meta descriptions across pages")

    # Every internal link and asset must resolve to a real file.
    for name, parser in parsers.items():
        for url in parser.links + parser.assets:
            if not url or url.startswith(("mailto:", "tel:", "https://", "http://", "#", "data:")):
                continue
            url_path = url.split("#", 1)[0].split("?", 1)[0]
            if not url_path:
                continue
            if served_path(url_path) is None:
                fail(f"{name}: dead link/asset {url}")

    # The 404 template is a template, never a page.
    if not (ROOT / NOT_FOUND_TEMPLATE).is_file():
        fail(f"{NOT_FOUND_TEMPLATE} is missing: error pages fall back to the home template")
    else:
        for name, parser in parsers.items():
            if name == NOT_FOUND_TEMPLATE:
                continue
            for url in parser.links:
                if url.rstrip("/").endswith(NOT_FOUND_TEMPLATE.replace(".html", "")):
                    fail(f"{name}: links to the 404 template ({url})")
        if served_path("/404") is not None:
            fail("/404 would be served as a page (duplicate of every error response)")

    # sitemap.xml: well-formed XML and only indexable, existing pages.
    sitemap = ROOT / "sitemap.xml"
    if not sitemap.is_file():
        fail("sitemap.xml is missing")
    else:
        text = sitemap.read_text(encoding="utf-8")
        import xml.etree.ElementTree as ET

        try:
            tree = ET.fromstring(text)
        except ET.ParseError as error:
            fail(f"sitemap.xml is not valid XML: {error}")
            tree = None
        if tree is not None:
            namespace = "{http://www.sitemaps.org/schemas/sitemap/0.9}"
            locs = [node.text or "" for node in tree.iter(f"{namespace}loc")]
            if len(locs) < 5:
                fail(f"sitemap lists only {len(locs)} URLs")
            for loc in locs:
                if not loc.startswith(SITE_ORIGIN):
                    fail(f"sitemap: foreign URL {loc}")
                    continue
                path = loc[len(SITE_ORIGIN):] or "/"
                relative = served_path(path)
                if relative is None:
                    fail(f"sitemap: URL not served: {loc}")
                    continue
                if relative == NOT_FOUND_TEMPLATE:
                    fail(f"sitemap: 404 template listed: {loc}")
                parser = parsers.get(relative)
                if parser is not None and "noindex" in getattr(parser, "robots", ""):
                    fail(f"sitemap: noindex page listed: {loc}")
            if served_path("/404") is not None:
                notes.append("sitemap check: /404 exists as a page")

    # robots.txt must point at the sitemap and must not block the site.
    robots = ROOT / "robots.txt"
    if not robots.is_file():
        fail("robots.txt is missing")
    else:
        text = robots.read_text(encoding="utf-8")
        if "Sitemap:" not in text:
            fail("robots.txt does not reference the sitemap")
        if re.search(r"(?m)^Disallow:\s*/\s*$", text):
            fail("robots.txt blocks the whole site")

    # Manifest must be valid JSON and reference existing icons.
    manifest = ROOT / "site.webmanifest"
    if manifest.is_file():
        try:
            data = json.loads(manifest.read_text(encoding="utf-8"))
        except json.JSONDecodeError as error:
            fail(f"site.webmanifest is not valid JSON: {error}")
            data = {}
        for icon in data.get("icons", []):
            src = (icon.get("src") or "").split("?", 1)[0]
            if src.startswith("/") and served_path(src) is None:
                fail(f"manifest icon missing: {src}")
    else:
        notes.append("no site.webmanifest (optional)")

    for note in notes:
        print(f"note: {note}")
    for failure in failures:
        print(f"FAIL: {failure}")
    if failures:
        print(f"\n{len(failures)} problem(s) in {ROOT}")
        return 1
    print(f"ok: {len(pages)} pages, sitemap, robots, manifest and links in {ROOT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
