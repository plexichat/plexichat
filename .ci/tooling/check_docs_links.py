#!/usr/bin/env python3
"""Fail when a docs page links somewhere the docs router does not serve.

The pages are markdown in the repository, but the router serves flat routes
(`deployment/configuration/config-api.md` -> `/config-api`). When a link has no
served target the renderer deliberately keeps the words and drops the link, so
a broken cross-reference is invisible in the HTML: the page still renders, it
just stops being navigable. Two whole admin guides were published this way --
linked from docs/admin/index.md, served by nobody.

This walks every page, resolving links exactly as the renderer does (including
the page's own directory, which is what sibling links like `rbac.md` need),
and fails on any in-repository link that resolves to nothing.

The same walk also checks the filesystem target and the fragment, because a
served route is not enough: a page can move and leave `../api/users.md` behind,
a heading can be renamed and leave `#search-for-a-user` behind, and a source
citation can point past the end of the file. Concretely:

* a relative path must exist with the exact case -- the CI checkout is
  case-sensitive even when the author's desktop is not;
* `page.md#section` must name a heading of that page, slugged the way GitHub
  does (lowercase, punctuation dropped, spaces to hyphens, duplicates `-1`);
* `file.py#L42` (or `#L42-L50`) must be within that file.

Run from the repository root:  python .ci/tooling/check_docs_links.py
"""

from __future__ import annotations

import os
import re
import sys
import tempfile
from functools import lru_cache
from pathlib import Path, PurePosixPath
from urllib.parse import unquote

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "src"))

# The docs renderer transitively imports the rate-limit config, which refuses to
# load before the app config is set up.
import utils.config as app_config  # noqa: E402
import utils.version as app_version  # noqa: E402

_tmpdir = tempfile.mkdtemp()
app_config.setup(
    config_path=os.path.join(_tmpdir, "config.yaml"),
    default_config={"version": {"current": "r.1.0-1", "min_client": "a.1.0-1"}},
)
app_version.setup(current_version="1.0.0", min_supported_version="1.0.0a1")

from src.api.routes.docs.config import DocsConfig  # noqa: E402
from src.api.routes.docs.navigation import build_sidebar_html  # noqa: E402
from src.api.routes.docs.renderer import (  # noqa: E402
    LINK_RE,
    MISTUNE_AVAILABLE,
    _known_doc_routes,
    resolve_doc_link,
    served_route,
)

EXTERNAL_PREFIXES = ("http://", "https://", "mailto:", "tel:", "#")
EXTERNAL_SCHEMES = ("http://", "https://", "mailto:", "tel:", "ftp:", "data:")

_FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
_HEADING_RE = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
_HTML_ANCHOR_RE = re.compile(r"<a\s[^>]*(?:name|id)=\"([^\"]+)\"", re.IGNORECASE)
_REF_DEF_RE = re.compile(r"^\s{0,3}\[([^\]]+)\]:\s*(\S+)")
_LINE_FRAGMENT_RE = re.compile(r"L(\d+)(?:-L?(\d+))?")


def markdown_links(text: str):
    """Yield (line_number, label, url) for links outside code."""
    fence = None
    for number, line in enumerate(text.split("\n"), start=1):
        marker = _FENCE_RE.match(line)
        if marker:
            char = marker.group(1)[0]
            if fence is None:
                fence = char
            elif fence == char:
                fence = None
            continue
        if fence is not None:
            continue
        # Reference-style links keep their target in a definition line.
        definition = _REF_DEF_RE.match(line)
        if definition:
            yield number, definition.group(1), definition.group(2)
        if "](" not in line:
            continue
        for match in LINK_RE.finditer(line):
            # A link shown as an example inside an inline code span is prose,
            # not a link: an odd number of backticks before it opens a span.
            if line[: match.start()].count("`") % 2:
                continue
            yield number, match.group(1), match.group(2)


def github_slug(text: str, seen: dict[str, int]) -> str:
    """Heading text -> the anchor id GitHub generates for it."""
    text = re.sub(r"<[^>]+>", "", text)
    text = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = text.lower()
    text = re.sub(r"[^\w\- ]", "", text)
    text = text.replace(" ", "-")
    if text in seen:
        seen[text] += 1
        return f"{text}-{seen[text]}"
    seen[text] = 0
    return text


@lru_cache(maxsize=None)
def heading_anchors(path: Path) -> frozenset[str]:
    """Every anchor a GitHub-rendered page of this file exposes."""
    anchors: set[str] = set()
    seen: dict[str, int] = {}
    fence = None
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        marker = _FENCE_RE.match(line)
        if marker:
            char = marker.group(1)[0]
            if fence is None:
                fence = char
            elif fence == char:
                fence = None
            continue
        if fence is not None:
            continue
        heading = _HEADING_RE.match(line)
        if heading:
            anchors.add(github_slug(heading.group(2), seen))
        for explicit in _HTML_ANCHOR_RE.finditer(line):
            anchors.add(explicit.group(1))
    return frozenset(anchors)


def resolve_repo_path(base: Path, relative: str) -> tuple[Path | None, str]:
    """Resolve a relative link target case-sensitively.

    Returns ``(path, "")`` when every component exists exactly as written, and
    ``(None, detail)`` otherwise; ``detail`` names the component that failed so
    a case-only mistake is distinguishable from a moved file.
    """
    normalized = Path(os.path.normpath(os.path.join(base, relative)))
    try:
        normalized.relative_to(REPO_ROOT)
    except ValueError:
        return None, "escapes the repository"

    current = base
    for part in PurePosixPath(relative).parts:
        if part in ("", "."):
            continue
        if part == "..":
            current = current.parent
            continue
        try:
            entries = {entry.name: entry for entry in current.iterdir()}
        except OSError:
            return None, f"no directory {current}"
        if part not in entries:
            folded = {name.casefold(): name for name in entries}
            actual = folded.get(part.casefold())
            if actual:
                return None, f"case mismatch: {actual!r} exists, not {part!r}"
            return None, f"missing {part!r}"
        current = entries[part]
    return current, ""


def check_target(
    page: Path, number: int, label: str, url: str, failures: list[str]
) -> None:
    """Check one link's file target and fragment against the checkout."""
    where = f"{page.relative_to(REPO_ROOT)}:{number} [{label}]({url})"
    target, _, fragment = url.partition("#")
    target = target.split("?", 1)[0]
    if target.startswith(EXTERNAL_SCHEMES) or target.startswith("//"):
        return
    target = unquote(target.strip("<>"))
    fragment = unquote(fragment)
    # Root-relative links live in the served-route space; the router pass in
    # check_page owns those.
    if target.startswith("/"):
        return
    if not target:
        resolved = page
    else:
        resolved, detail = resolve_repo_path(page.parent, target)
        if resolved is None:
            failures.append(f"{where}: target does not resolve ({detail})")
            return
    if not fragment or resolved.is_dir():
        return
    if resolved.suffix == ".md":
        if fragment.startswith((":~:", "~:")):
            return  # text fragment ("scroll to this phrase"), not a heading
        if fragment not in heading_anchors(resolved):
            failures.append(
                f"{where}: no heading '#{fragment}' in "
                f"{resolved.relative_to(REPO_ROOT)}"
            )
        return
    line = _LINE_FRAGMENT_RE.fullmatch(fragment)
    if line:
        last = max(int(line.group(1)), int(line.group(2) or 0))
        total = len(resolved.read_text(encoding="utf-8", errors="replace").splitlines())
        if last > total:
            failures.append(
                f"{where}: line {last} is past the end of "
                f"{resolved.relative_to(REPO_ROOT)} ({total} lines)"
            )


def check_page(
    path: Path, routes: set[str], conf: DocsConfig, failures: list[str]
) -> int:
    text = path.read_text(encoding="utf-8")
    try:
        source_dir = path.parent.relative_to(REPO_ROOT / "docs").as_posix()
    except ValueError:
        source_dir = ""
    if source_dir == ".":
        source_dir = ""

    prefix = conf.path.rstrip("/")
    checked = 0
    for number, label, url in markdown_links(text):
        checked += 1
        check_target(path, number, label, url, failures)
        if url.startswith(EXTERNAL_PREFIXES):
            continue
        # A link that already names its served path (".../docs/api/x") is
        # resolved on the part after the docs prefix, exactly as the renderer
        # does before re-prefixing it.
        target = (
            url[len(prefix) + 1 :] if prefix and url.startswith(prefix + "/") else url
        )
        # A repository reference (``../../src/api/polls.py``, ``../README.md``,
        # a Dockerfile, ``.env.example``) is not a docs page: the docs router
        # serves markdown pages only, and the source path is linked by the
        # repository browser, where it does resolve. Only enforce links whose
        # target lives inside docs/; a docs page that points at a repository
        # file is a deliberate citation, not a broken cross-reference.
        target_path = target.split("#", 1)[0].split("?", 1)[0]
        if target_path and not target_path.startswith("/"):
            docs_root = (REPO_ROOT / "docs").resolve()
            candidate = (path.parent / target_path).resolve()
            try:
                candidate.relative_to(docs_root)
            except ValueError:
                continue
        resolved = resolve_doc_link(target, routes, source_dir)
        if resolved is None:
            failures.append(
                f"{path.relative_to(REPO_ROOT)}:{number} "
                f"[{label}]({url}) resolves to no served route"
            )
    return checked


def check_sidebar(routes: set[str], conf: DocsConfig, failures: list[str]) -> int:
    html = build_sidebar_html(conf, "/")
    prefix = conf.path.rstrip("/")
    checked = 0
    for href in sorted(set(re.findall(r'href="([^"]+)"', html))):
        if not (href == prefix or href.startswith(prefix + "/")):
            continue
        checked += 1
        path = href[len(prefix) :].split("#")[0].rstrip("/") or "/"
        # Templated routes serve a whole directory: /reference/{page} answers
        # for every docs/api/*.md page the sidebar links to.
        if not served_route(path, routes):
            failures.append(f"sidebar: {href} is not a served route")
    return checked


def main() -> int:
    if not MISTUNE_AVAILABLE:
        print("FAIL: mistune is not importable; every page would silently render")
        print("      through the fallback renderer. Fix the import, not this check.")
        return 1

    routes = _known_doc_routes()
    if not routes:
        print("FAIL: the docs router registered no routes.")
        return 1

    conf = DocsConfig()
    failures: list[str] = []
    pages = 0
    links = 0
    for path in sorted((REPO_ROOT / "docs").rglob("*.md")):
        pages += 1
        links += check_page(path, routes, conf, failures)
    links += check_sidebar(routes, conf, failures)

    print(f"docs link check: {pages} pages, {links} links, {len(routes)} routes")
    if failures:
        for failure in failures:
            print(f"  FAIL {failure}")
        print(f"{len(failures)} broken docs reference(s): a published link is dead.")
        return 1
    print(
        "  OK: every in-repository docs link resolves to a served route, "
        "an existing file and a real anchor."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
