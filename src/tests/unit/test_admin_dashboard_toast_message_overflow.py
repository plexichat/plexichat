"""Admin dashboard toast messages must ellipsize instead of clipping.

``.toast`` is a fixed-position pill with ``overflow:hidden``. Its message is a
``flex:1`` child with a default auto min-width. Long dynamic messages such as
the token-creation toast (``Token created. Copy it now: <token>``) carry an
unbreakable token string, so the message refuses to shrink and pushes the
dismiss button outside the pill where ``overflow:hidden`` clips it. Give the
message ``min-width:0`` plus an overflow/ellipsis/nowrap guard so the button
stays reachable and long messages ellipsize. Static stylesheet/JS text
assertions only: no DOM, no rendering, no deep diffs.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CSS = ROOT / "api" / "templates" / "admin" / "dashboard.css"
JS = ROOT / "api" / "templates" / "admin" / "dashboard" / "21-security.js"


def _rule_body(css: str, selector: str) -> str:
    match = re.search(r"(?m)^" + re.escape(selector) + r"\s*\{([^}]*)\}", css)
    assert match, f"{selector} rule missing from admin dashboard.css"
    return match.group(1)


def test_toast_message_has_ellipsis_overflow_guard():
    body = _rule_body(CSS.read_text(encoding="utf-8"), ".toast-message")
    assert re.search(r"(?m)^\s*min-width:\s*0\s*;", body), (
        ".toast-message needs min-width:0 to shrink inside the flex pill"
    )
    assert re.search(r"(?m)^\s*overflow:\s*hidden\s*;", body), (
        ".toast-message needs overflow:hidden to contain long messages"
    )
    assert re.search(r"(?m)^\s*text-overflow:\s*ellipsis\s*;", body), (
        ".toast-message needs text-overflow:ellipsis for clipped text to show an ellipsis"
    )
    assert re.search(r"(?m)^\s*white-space:\s*nowrap\s*;", body), (
        ".toast-message needs white-space:nowrap for the ellipsis to apply"
    )


def test_toast_pill_clips_and_message_stays_flex_child():
    css = CSS.read_text(encoding="utf-8")
    toast = _rule_body(css, ".toast")
    message = _rule_body(css, ".toast-message")
    assert re.search(r"(?m)^\s*overflow:\s*hidden\s*;", toast), (
        ".toast keeps overflow:hidden - it is what clips a pushed-out dismiss button"
    )
    assert re.search(r"(?m)^\s*flex:\s*1\s*;", message), (
        ".toast-message must remain the flex:1 message child of .toast"
    )
    assert re.search(r"(?m)^\s*pointer-events:\s*auto\s*;", _rule_body(css, ".toast-dismiss")), (
        "the dismiss button must remain the interactive sibling of the message"
    )


def test_token_creation_toast_carries_unbreakable_token():
    js = JS.read_text(encoding="utf-8")
    assert "Token created. Copy it now:" in js, (
        "expected the dynamic token-creation toast that motivates the guard"
    )
    assert "${created.token}" in js, (
        "expected the unbreakable token string inside the toast message"
    )
