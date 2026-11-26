"""Admin dashboard table cells must break unbreakable API-provided text.

Audit-log ``details``, PlexiJoin instance URLs and object IDs are rendered
into ``<td>`` cells of auto-layout tables (``table { width: 100% }``) with no
whitespace break opportunity. With no ``overflow-wrap`` on ``td`` the cell's
min-content width is the whole unbroken string, so the table grows past the
card and the fixed-height ``.main-content`` (``overflow: hidden``) clips the
right-hand columns with no way to scroll -- most admin tables are not wrapped
in an ``overflow-x:auto`` container. Let ``td`` break such strings with
``overflow-wrap: anywhere`` so the table stays inside its container.

Scalar stylesheet/HTML/JS text assertions only: no DOM, no rendering, no deep
diffs.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CSS = ROOT / "api" / "templates" / "admin" / "dashboard.css"
HTML = ROOT / "api" / "templates" / "admin" / "dashboard.html"
ACCOUNT_JS = ROOT / "api" / "templates" / "admin" / "dashboard" / "23-account.js"


def _rule_body(css: str, selector: str) -> str:
    match = re.search(r"(?m)^" + re.escape(selector) + r"\s*\{([^}]*)\}", css)
    assert match, f"{selector} rule missing from admin dashboard.css"
    return match.group(1)


def test_td_breaks_unbreakable_api_text():
    body = _rule_body(CSS.read_text(encoding="utf-8"), "td")
    assert re.search(r"(?m)^\s*overflow-wrap:\s*anywhere\s*;", body), (
        "td needs overflow-wrap:anywhere so an unbreakable API string cannot "
        "widen the auto-layout table past its container"
    )


def test_main_content_is_the_hard_clipping_ancestor():
    body = _rule_body(CSS.read_text(encoding="utf-8"), ".main-content")
    assert re.search(r"(?m)^\s*overflow:\s*hidden\s*;", body), (
        ".main-content hard-clips table overshoot, which is why the table must "
        "wrap its content instead of relying on a scrollbar"
    )
    css = CSS.read_text(encoding="utf-8")
    assert re.search(r"(?m)^table\s*\{[^}]*width:\s*100%\s*;", css), (
        "tables are width:100% auto-layout, so cell min-content decides the real width"
    )


def test_audit_table_holds_unbounded_text_without_scroll_wrapper():
    html = HTML.read_text(encoding="utf-8")
    js = ACCOUNT_JS.read_text(encoding="utf-8")
    assert '<tbody id="audit-tbody"></tbody>' in html, (
        "expected the audit table body in the admin template"
    )
    assert "esc(l.details||'')" in js, (
        "the audit details cell is populated from an unbounded API details string"
    )
    assert '<th>Details</th>' in html, (
        "expected the unbounded Details column in the audit table"
    )
