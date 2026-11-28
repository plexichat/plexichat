"""Admin dashboard resource-card values must ellipsize, not overflow.

A ``.resource-card`` is a fixed-width flex card: a 40px non-shrinking icon plus
an inner text div holding ``.resource-label`` and ``.resource-value``. That
inner div is a flex item with the default ``min-width:auto``, so a long dynamic
value (``dash-memory`` can read ``16384.0 GB``, ``dash-uptime`` ``365d 23h``)
refuses to shrink and spills out of the card. Let the inner div shrink with
``min-width:0`` and give ``.resource-value`` an overflow/ellipsis/nowrap guard
so long values ellipsize inside the card. Static stylesheet/HTML/JS text
assertions only: no DOM, no rendering, no deep diffs.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CSS = ROOT / "api" / "templates" / "admin" / "dashboard.css"
HTML = ROOT / "api" / "templates" / "admin" / "dashboard.html"
JS = ROOT / "api" / "templates" / "admin" / "dashboard" / "10-metrics.js"


def _rule_body(css: str, selector: str) -> str:
    match = re.search(r"(?m)^" + re.escape(selector) + r"\s*\{([^}]*)\}", css)
    assert match, f"{selector} rule missing from admin dashboard.css"
    return match.group(1)


def test_resource_value_has_ellipsis_overflow_guard():
    body = _rule_body(CSS.read_text(encoding="utf-8"), ".resource-value")
    assert re.search(r"(?m)^\s*min-width:\s*0\s*;", body), (
        ".resource-value needs min-width:0 to shrink inside the resource card"
    )
    assert re.search(r"(?m)^\s*overflow:\s*hidden\s*;", body), (
        ".resource-value needs overflow:hidden to contain long values"
    )
    assert re.search(r"(?m)^\s*text-overflow:\s*ellipsis\s*;", body), (
        ".resource-value needs text-overflow:ellipsis for clipped text to show an ellipsis"
    )
    assert re.search(r"(?m)^\s*white-space:\s*nowrap\s*;", body), (
        ".resource-value needs white-space:nowrap for the ellipsis to apply"
    )


def test_resource_card_value_container_can_shrink():
    css = CSS.read_text(encoding="utf-8")
    assert re.search(
        r"(?m)^\s*display:\s*flex\s*;", _rule_body(css, ".resource-card")
    ), "the resource card must stay a flex row of icon + value container"
    assert re.search(
        r"(?m)^\s*min-width:\s*0\s*;", _rule_body(css, ".resource-card > div")
    ), (
        "the inner flex item must allow min-width:0 so the value can shrink and ellipsize"
    )


def test_resource_value_holds_dynamic_long_text():
    html = HTML.read_text(encoding="utf-8")
    js = JS.read_text(encoding="utf-8")
    assert 'class="resource-value"' in html, (
        "expected resource-value elements in the dashboard"
    )
    for element_id in ("dash-memory", "dash-uptime"):
        assert f'id="{element_id}"' in html, (
            f"expected {element_id} resource value in HTML"
        )
        assert f"setText('{element_id}'" in js, (
            f"expected {element_id} to be populated dynamically"
        )
    assert "toFixed(1)" in js, "memory value can render a long '<n>.0 GB' string"
    assert "86400" in js, "uptime value can render a long '<n>d <n>h' string"
