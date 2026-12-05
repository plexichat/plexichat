"""Admin dashboard tile titles must ellipsize instead of wrapping/clipping.

``.tile-title`` lives inside a flex ``.tile-header``; the DB Connection Pool
tile adds a sibling connection-count span, so a narrow tile forces the title
to compete for space. Without an overflow guard the title wraps or is clipped
with no ellipsis. Static assertions over stylesheet/HTML text only: no DOM,
no rendering, no deep diffs.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CSS = ROOT / "api" / "templates" / "admin" / "dashboard.css"
HTML = ROOT / "api" / "templates" / "admin" / "dashboard.html"


def _rule_body(css: str) -> str:
    match = re.search(r"(?m)^\.tile-title\s*\{([^}]*)\}", css)
    assert match, ".tile-title rule missing from admin dashboard.css"
    return match.group(1)


def test_tile_title_has_ellipsis_overflow_guard():
    body = _rule_body(CSS.read_text(encoding="utf-8"))
    assert re.search(r"(?m)^\s*min-width:\s*0\s*;", body), (
        ".tile-title needs min-width:0 so it can shrink inside its flex header"
    )
    assert re.search(r"(?m)^\s*overflow:\s*hidden\s*;", body), (
        ".tile-title needs overflow:hidden to contain long titles"
    )
    assert re.search(r"(?m)^\s*text-overflow:\s*ellipsis\s*;", body), (
        ".tile-title needs text-overflow:ellipsis so clipped titles show an ellipsis"
    )
    assert re.search(r"(?m)^\s*white-space:\s*nowrap\s*;", body), (
        ".tile-title needs white-space:nowrap for the ellipsis to apply"
    )


def test_db_pool_tile_header_has_title_and_count_siblings():
    html = HTML.read_text(encoding="utf-8")
    assert re.search(
        r'<div class="tile-header"><span class="tile-title">DB Connection Pool</span>'
        r'<span id="db-conn-count"',
        html,
    ), "expected the two-child flex tile-header that motivates the ellipsis guard"
