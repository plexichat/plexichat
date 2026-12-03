"""Admin dashboard artifacts-capability banners must ellipsize long titles.

``.artifacts-banner-title`` is a flex child of ``.artifacts-banner-head`` and
sits next to a state badge. Capability keys such as ``voice_transcription``
are unbreakable monospace strings; without an overflow guard the title's
auto min-width refuses to shrink, so it wraps or pushes the badge out of the
banner. Static assertions over stylesheet/JS text only: no DOM, no rendering,
no deep diffs.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CSS = ROOT / "api" / "templates" / "admin" / "dashboard.css"
JS = ROOT / "api" / "templates" / "admin" / "dashboard" / "23-account.js"


def _rule_body(css: str, selector: str) -> str:
    match = re.search(r"(?m)^" + re.escape(selector) + r"\s*\{([^}]*)\}", css)
    assert match, f"{selector} rule missing from admin dashboard.css"
    return match.group(1)


def test_artifacts_banner_title_has_ellipsis_overflow_guard():
    body = _rule_body(CSS.read_text(encoding="utf-8"), ".artifacts-banner-title")
    assert re.search(r"(?m)^\s*min-width:\s*0\s*;", body), (
        ".artifacts-banner-title needs min-width:0 to shrink inside its flex header"
    )
    assert re.search(r"(?m)^\s*overflow:\s*hidden\s*;", body), (
        ".artifacts-banner-title needs overflow:hidden to contain long capability keys"
    )
    assert re.search(r"(?m)^\s*text-overflow:\s*ellipsis\s*;", body), (
        ".artifacts-banner-title needs text-overflow:ellipsis so clipped keys show an ellipsis"
    )
    assert re.search(r"(?m)^\s*white-space:\s*nowrap\s*;", body), (
        ".artifacts-banner-title needs white-space:nowrap for the ellipsis to apply"
    )


def test_artifacts_banner_state_badge_does_not_shrink():
    body = _rule_body(CSS.read_text(encoding="utf-8"), ".artifacts-banner-state")
    assert re.search(r"(?m)^\s*flex-shrink:\s*0\s*;", body), (
        ".artifacts-banner-state must keep its badge width so only the title ellipsizes"
    )


def test_artifacts_banner_head_is_flex_with_title_and_state_siblings():
    css = CSS.read_text(encoding="utf-8")
    js = JS.read_text(encoding="utf-8")
    head = _rule_body(css, ".artifacts-banner-head")
    assert re.search(r"(?m)^\s*display:\s*flex\s*;", head), (
        ".artifacts-banner-head must be the flex container that motivates the guard"
    )
    assert '<span class="artifacts-banner-title">${esc(f)}</span>' in js, (
        "expected the capability-key title rendered in the banner head"
    )
    assert (
        '<span class="artifacts-banner-state">${esc(artifactsStateLabel(info.state))}</span>'
        in js
    ), "expected the state badge rendered as the title's flex sibling"
    assert "'voice_transcription'" in js, (
        "expected the long unbreakable capability key in the rendered banner list"
    )
