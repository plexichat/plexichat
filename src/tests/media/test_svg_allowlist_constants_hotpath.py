"""SVG allow-lists are hoisted module constants, not rebuilt per upload.

``FileValidator._sanitize_svg`` runs for every SVG file upload. It used to
rebuild its element allow-list and URI allow-lists with ``frozenset(...)`` on
*every* call, even though they are pure invariants. Hoist them to module scope
so the per-upload path only performs membership checks.

The allow-lists are unchanged, so a disallowed element / unsafe URI is still
refused -- fail-closed behaviour is preserved.

Run with: pytest src/tests/media/test_svg_allowlist_constants_hotpath.py -q -n 0
"""

from __future__ import annotations

import builtins
from unittest.mock import patch

import pytest

from src.core.media.security import validation as v

pytestmark = pytest.mark.unit

# A minimal, safe SVG that passes the allow-list and walks at least one element.
_SAFE_SVG = (
    b'<svg xmlns="http://www.w3.org/2000/svg"><rect width="1" height="1"/></svg>'
)


def test_svg_allowlists_are_module_constants():
    """The invariant allow-lists live at module scope, not inside the hot fn."""
    assert isinstance(v._SVG_ALLOWED_ELEMENTS, frozenset)
    assert isinstance(v._SVG_URI_ATTRS, frozenset)
    assert isinstance(v._SVG_SAFE_URI_SCHEMES, frozenset)
    assert isinstance(v._SVG_SAFE_DATA_PREFIXES, tuple)
    # Sanity-check the vocabulary the guard relies on.
    assert "rect" in v._SVG_ALLOWED_ELEMENTS
    assert "script" not in v._SVG_ALLOWED_ELEMENTS
    assert "href" in v._SVG_URI_ATTRS


def test_sanitize_svg_does_not_rebuild_frozensets_per_upload():
    """A successful sanitize performs zero ``frozenset()`` constructions."""
    # Warm up the lazy ``defusedxml`` import so it cannot pollute the count.
    assert v.FileValidator._sanitize_svg(_SAFE_SVG)[0] is True

    real_frozenset = builtins.frozenset
    calls = []

    def counting_frozenset(iterable=(), /):
        calls.append(1)
        return real_frozenset(iterable)

    with patch("builtins.frozenset", counting_frozenset):
        ok, _reason = v.FileValidator._sanitize_svg(_SAFE_SVG)
    assert ok is True
    assert calls == []


def test_disallowed_element_still_fails_closed():
    """Hoisting the allow-list must not widen it: script elements are rejected."""
    payload = b'<svg xmlns="http://www.w3.org/2000/svg"><script/></svg>'
    ok, reason = v.FileValidator._sanitize_svg(payload)
    assert ok is False
    assert "disallowed_element" in reason


def test_unsafe_uri_still_fails_closed():
    """A javascript: URI on an allow-listed attribute is still refused."""
    payload = (
        b'<svg xmlns="http://www.w3.org/2000/svg" '
        b'xmlns:xlink="http://www.w3.org/1999/xlink">'
        b'<image xlink:href="javascript:alert(1)"/>'
        b"</svg>"
    )
    ok, reason = v.FileValidator._sanitize_svg(payload)
    assert ok is False
