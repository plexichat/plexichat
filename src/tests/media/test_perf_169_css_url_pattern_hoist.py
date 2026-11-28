"""PERF-169: the SVG CSS url() scanner is compiled once, not per <style> node.

``FileValidator._sanitize_svg`` walks every element of an uploaded SVG and
calls its nested ``_sanitize_css`` helper for each ``<style>`` element. That
helper used to call ``re.compile(...)`` with the same constant pattern and
``re.IGNORECASE`` flag on every pass, paying a compile/cache lookup per style
node on a per-upload path. The scanner is now a module-level compiled pattern;
match output and fail-closed behaviour are unchanged.

Run with: pytest src/tests/media/test_perf_169_css_url_pattern_hoist.py -q -n 0
"""

from __future__ import annotations

import importlib
import re
from unittest.mock import patch

import pytest

from src.core.media.security import validation as v

pytestmark = pytest.mark.unit

_CSS_URL_PATTERN = r'url\s*\(\s*[\'"]?([^\'"]*)[\'"]?\s*\)'

# Minimal SVG whose <style> node exercises the CSS url() scanner.
_CSS_SVG = (
    b'<svg xmlns="http://www.w3.org/2000/svg">'
    b"<style>rect { fill: url(#safe); }</style>"
    b'<rect width="1" height="1"/>'
    b"</svg>"
)


def test_css_url_pattern_is_immutable_module_constant():
    pattern = v._SVG_CSS_URL_PATTERN
    assert isinstance(pattern, re.Pattern)
    assert pattern.pattern == _CSS_URL_PATTERN
    assert pattern.flags & re.IGNORECASE


def test_css_url_pattern_compiled_once_at_import(monkeypatch):
    """Importing the module compiles the hoisted scanner exactly once."""
    real_compile = re.compile
    calls = []

    def counting_compile(pattern, flags=0, *args, **kwargs):
        calls.append((pattern, flags))
        return real_compile(pattern, flags, *args, **kwargs)

    monkeypatch.setattr(re, "compile", counting_compile)
    try:
        importlib.reload(v)
    finally:
        monkeypatch.undo()
    hoisted = [call for call in calls if call[0] == _CSS_URL_PATTERN]
    assert len(hoisted) == 1
    assert hoisted[0][1] & re.IGNORECASE


def test_sanitize_svg_never_recompiles_css_url_pattern():
    """Repeated SVG validations perform zero ``re.compile`` calls."""
    # Warm up the lazy ``defusedxml`` import so it cannot pollute the count.
    assert v.FileValidator._sanitize_svg(_CSS_SVG)[0] is True

    real_compile = re.compile
    calls = []

    def counting_compile(*args, **kwargs):
        calls.append(1)
        return real_compile(*args, **kwargs)

    with patch("re.compile", counting_compile):
        for _ in range(64):
            ok, _reason = v.FileValidator._sanitize_svg(_CSS_SVG)
            assert ok is True
    assert calls == []


def test_css_url_match_output_unchanged():
    """Hoisting preserves the exact captured url() value under IGNORECASE."""
    pattern = v._SVG_CSS_URL_PATTERN
    legacy = re.compile(_CSS_URL_PATTERN, re.IGNORECASE)

    cases = (
        ("rect { fill: URL( #safe ); }", ["#safe"]),
        ("a{background:url('x')}", ["x"]),
        (
            'a{background: url( "data:image/png;base64,AAAA" );}',
            ["data:image/png;base64,AAAA"],
        ),
        ("a{background:u r l(x)}", []),
    )
    for css, expected in cases:
        matched = [m.group(1).strip() for m in pattern.finditer(css)]
        assert matched == expected
        assert matched == [m.group(1).strip() for m in legacy.finditer(css)]


def test_css_url_sanitization_still_fails_closed():
    dangerous = (
        b'<svg xmlns="http://www.w3.org/2000/svg">'
        b"<style>a{fill:url(javascript:alert(1))}</style>"
        b"</svg>"
    )
    ok, reason = v.FileValidator._sanitize_svg(dangerous)
    assert ok is False
    assert "dangerous_css_url" in reason
    assert v.FileValidator._sanitize_svg(_CSS_SVG)[0] is True
