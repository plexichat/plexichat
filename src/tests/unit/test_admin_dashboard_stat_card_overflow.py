"""Admin dashboard stat-card values must ellipsize, not overflow their tile.

``.stat-card-value`` renders numeric stats at 28px monospace inside a ~200px
grid tile. Without an overflow guard, a long formatted value expands past the
tile or is clipped with no ellipsis. This is a static assertion over the
stylesheet text: no DOM, no rendering, no deep diffs.
"""

import re
from pathlib import Path

CSS = (
    Path(__file__).resolve().parents[2]
    / "api"
    / "templates"
    / "admin"
    / "dashboard.css"
)


def _rule_body(css: str) -> str:
    match = re.search(r"(?m)^\.stat-card-value\s*\{([^}]*)\}", css)
    assert match, ".stat-card-value rule missing from admin dashboard.css"
    return match.group(1)


def test_stat_card_value_has_ellipsis_overflow_guard():
    body = _rule_body(CSS.read_text(encoding="utf-8"))
    assert re.search(r"(?m)^\s*min-width:\s*0\s*;", body), (
        ".stat-card-value needs min-width:0 so it can shrink inside its tile"
    )
    assert re.search(r"(?m)^\s*overflow:\s*hidden\s*;", body), (
        ".stat-card-value needs overflow:hidden to contain long stat values"
    )
    assert re.search(r"(?m)^\s*text-overflow:\s*ellipsis\s*;", body), (
        ".stat-card-value needs text-overflow:ellipsis so long values are truncated visibly"
    )
    assert re.search(r"(?m)^\s*white-space:\s*nowrap\s*;", body), (
        ".stat-card-value needs white-space:nowrap for the ellipsis to apply"
    )
