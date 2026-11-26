"""Admin dashboard header avatar must ellipsize long usernames.

``.header`` is a fixed-height (64px) space-between flex row inside the
``overflow:hidden`` app layout. On viewports >=768px the avatar info column
shows the signed-in admin username, set from the unbounded ``sec.username``
value in 23-account.js. Both ``.header-avatar-info`` and
``.header-avatar-name`` are flex items with the default ``min-width:auto``
and no overflow guard, so a long unbreakable username refuses to shrink,
forces ``.header-right`` wider than the viewport, and is clipped by the
layout (pushing the header controls off-screen). Let the column and the name
shrink with ``min-width:0`` and give the name an overflow/ellipsis/nowrap
guard. Static stylesheet/HTML/JS text assertions only: no DOM, no rendering,
no deep diffs.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CSS = ROOT / "api" / "templates" / "admin" / "dashboard.css"
HTML = ROOT / "api" / "templates" / "admin" / "dashboard.html"
ACCT_JS = ROOT / "api" / "templates" / "admin" / "dashboard" / "23-account.js"


def _rule_body(css: str, selector: str) -> str:
    match = re.search(r"(?m)^" + re.escape(selector) + r"\s*\{([^}]*)\}", css)
    assert match, f"{selector} rule missing from admin dashboard.css"
    return match.group(1)


def test_header_avatar_name_has_ellipsis_overflow_guard():
    body = _rule_body(CSS.read_text(encoding="utf-8"), ".header-avatar-name")
    assert re.search(r"(?m)^\s*min-width:\s*0\s*;", body), (
        ".header-avatar-name needs min-width:0 to shrink inside the avatar column"
    )
    assert re.search(r"(?m)^\s*overflow:\s*hidden\s*;", body), (
        ".header-avatar-name needs overflow:hidden to contain a long username"
    )
    assert re.search(r"(?m)^\s*text-overflow:\s*ellipsis\s*;", body), (
        ".header-avatar-name needs text-overflow:ellipsis so clipped text shows an ellipsis"
    )
    assert re.search(r"(?m)^\s*white-space:\s*nowrap\s*;", body), (
        ".header-avatar-name needs white-space:nowrap for the ellipsis to apply"
    )


def test_header_avatar_info_can_shrink_inside_constrained_header():
    css = CSS.read_text(encoding="utf-8")
    info = _rule_body(css, ".header-avatar-info")
    assert re.search(r"(?m)^\s*min-width:\s*0\s*;", info), (
        ".header-avatar-info needs min-width:0 so its flex column can shrink"
    )
    assert re.search(r"(?m)^\s*flex-direction:\s*column\s*;", info), (
        ".header-avatar-info must remain the avatar name/role column"
    )
    header = _rule_body(css, ".header")
    assert re.search(r"(?m)^\s*display:\s*flex\s*;", header), (
        ".header must be the constrained flex row that motivates the guard"
    )
    assert re.search(r"(?m)^\s*justify-content:\s*space-between\s*;", header), (
        ".header must place the avatar opposite the page title / status badge"
    )
    assert re.search(r"(?m)^\s*height:\s*64px\s*;", header), (
        ".header is fixed-height, so an overflowing avatar is clipped"
    )


def test_header_avatar_name_holds_unbounded_username():
    html = HTML.read_text(encoding="utf-8")
    js = ACCT_JS.read_text(encoding="utf-8")
    assert '<span class="header-avatar-name" id="header-avatar-name">' in html, (
        "expected the header avatar name span in the admin template"
    )
    assert "setText('header-avatar-name', sec?.username || 'admin');" in js, (
        "the avatar name is set from an unbounded admin username"
    )
