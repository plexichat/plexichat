"""Admin dashboard sidebar version text must ellipsize, not hard-clip.

The signed-in instance version is written from the API's unbounded
``ver.version.string || ver.version`` value into
``#sidebar-version-text`` by 10-metrics.js. The enclosing
``.sidebar-version`` is a fixed-width block in the flex sidebar with
``white-space:nowrap; overflow:hidden`` and no ``text-overflow``. A version
string that carries build metadata (e.g. ``2.14.3-rc.7+build.20261126.g4f9a``)
therefore overflows its content box and is cut off mid-character at the
sidebar edge with no ellipsis indicator. Give the version text its own
overflow/ellipsis/nowrap guard so the overshoot is shown as an ellipsis.
Static stylesheet/HTML/JS text assertions only: no DOM, no rendering, no deep
diffs.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CSS = ROOT / "api" / "templates" / "admin" / "dashboard.css"
HTML = ROOT / "api" / "templates" / "admin" / "dashboard.html"
METRICS_JS = ROOT / "api" / "templates" / "admin" / "dashboard" / "10-metrics.js"


def _rule_body(css: str, selector: str) -> str:
    match = re.search(r"(?m)^" + re.escape(selector) + r"\s*\{([^}]*)\}", css)
    assert match, f"{selector} rule missing from admin dashboard.css"
    return match.group(1)


def test_sidebar_version_text_has_ellipsis_overflow_guard():
    body = _rule_body(CSS.read_text(encoding="utf-8"), ".sidebar-version-text")
    assert re.search(r"(?m)^\s*overflow:\s*hidden\s*;", body), (
        ".sidebar-version-text needs overflow:hidden to contain a long version string"
    )
    assert re.search(r"(?m)^\s*text-overflow:\s*ellipsis\s*;", body), (
        ".sidebar-version-text needs text-overflow:ellipsis so a clipped version shows an ellipsis"
    )
    assert re.search(r"(?m)^\s*white-space:\s*nowrap\s*;", body), (
        ".sidebar-version-text needs white-space:nowrap for the ellipsis to apply"
    )


def test_sidebar_version_is_the_hard_clipping_container():
    css = CSS.read_text(encoding="utf-8")
    box = _rule_body(css, ".sidebar-version")
    assert re.search(r"(?m)^\s*overflow:\s*hidden\s*;", box), (
        ".sidebar-version is the clipping container that motivates the ellipsis guard"
    )
    assert re.search(r"(?m)^\s*white-space:\s*nowrap\s*;", box), (
        ".sidebar-version keeps a single line, so overflow is a mid-character hard cut"
    )
    assert re.search(
        r"(?m)^\s*font-family:\s*monospace\s*;",
        _rule_body(css, ".sidebar-version-text"),
    ), "the version text must remain the monospace version display"


def test_sidebar_version_text_holds_unbounded_api_version():
    html = HTML.read_text(encoding="utf-8")
    js = METRICS_JS.read_text(encoding="utf-8")
    assert '<p class="sidebar-version-text" id="sidebar-version-text">' in html, (
        "expected the sidebar version text paragraph in the admin template"
    )
    assert (
        "getElementById('sidebar-version-text').textContent = `API ${ver.version.string || ver.version}`;"
        in js
    ), "the version text is set from an unbounded API version string"
