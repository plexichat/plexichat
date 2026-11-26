"""Admin dashboard card titles must ellipsize long dynamic text.

``.card-header`` is a constrained flex row (space-between) holding a
``.card-title`` and non-shrinking action buttons. ``.card-title`` is itself a
flex item with the default ``min-width:auto`` and no overflow guard, so an
unbounded dynamic title -- an access-token name (``Token: <name>``), a
PlexiJoin instance URL, or a username -- refuses to shrink and spills out of
the card, pushing the action buttons off-screen. Let the title shrink with
``min-width:0`` and add an overflow/ellipsis/nowrap guard. Static stylesheet,
HTML and JS text assertions only: no DOM, no rendering, no deep diffs.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CSS = ROOT / "api" / "templates" / "admin" / "dashboard.css"
HTML = ROOT / "api" / "templates" / "admin" / "dashboard.html"
SEC_JS = ROOT / "api" / "templates" / "admin" / "dashboard" / "21-security.js"
ACCT_JS = ROOT / "api" / "templates" / "admin" / "dashboard" / "23-account.js"


def _rule_body(css: str, selector: str) -> str:
    match = re.search(r"(?m)^" + re.escape(selector) + r"\s*\{([^}]*)\}", css)
    assert match, f"{selector} rule missing from admin dashboard.css"
    return match.group(1)


def test_card_title_has_ellipsis_overflow_guard():
    body = _rule_body(CSS.read_text(encoding="utf-8"), ".card-title")
    assert re.search(r"(?m)^\s*min-width:\s*0\s*;", body), (
        ".card-title needs min-width:0 to shrink inside the card header"
    )
    assert re.search(r"(?m)^\s*overflow:\s*hidden\s*;", body), (
        ".card-title needs overflow:hidden to contain a long dynamic title"
    )
    assert re.search(r"(?m)^\s*text-overflow:\s*ellipsis\s*;", body), (
        ".card-title needs text-overflow:ellipsis so clipped text shows an ellipsis"
    )
    assert re.search(r"(?m)^\s*white-space:\s*nowrap\s*;", body), (
        ".card-title needs white-space:nowrap for the ellipsis to apply"
    )


def test_card_header_is_constrained_flex_row_with_title():
    css = CSS.read_text(encoding="utf-8")
    header = _rule_body(css, ".card-header")
    assert re.search(r"(?m)^\s*display:\s*flex\s*;", header), (
        ".card-header must be the constrained flex row that motivates the guard"
    )
    assert re.search(r"(?m)^\s*justify-content:\s*space-between\s*;", header), (
        ".card-header must place the title opposite non-shrinking action controls"
    )
    assert re.search(r"(?m)^\s*display:\s*flex\s*;", _rule_body(css, ".card-title")), (
        "the title must remain a flex row of optional icon + text"
    )


def test_card_title_holds_unbounded_dynamic_text():
    html = HTML.read_text(encoding="utf-8")
    sec = SEC_JS.read_text(encoding="utf-8")
    acct = ACCT_JS.read_text(encoding="utf-8")
    assert 'class="card-title" id="access-token-detail-title"' in html, (
        "expected a card-title element for the access-token detail panel"
    )
    assert "setText('access-token-detail-title'" in sec and "token.name||token.id" in sec, (
        "the token card title is set from an unbounded token name / id"
    )
    assert '<span class="card-title">${esc(c.name||c.instance_url)}</span>' in acct, (
        "PlexiJoin card titles are set from an unbounded instance URL"
    )
