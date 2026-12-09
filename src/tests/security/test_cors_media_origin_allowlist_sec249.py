"""SEC-249 canary: media CORS helper echoes only configured exact origins.

The module is imported through a stub ``src.api`` package so this canary stays
independent of unrelated route-registration faults on the full app import path.
"""

from __future__ import annotations

import pathlib
import sys
import types

_REPO = pathlib.Path(__file__).resolve().parents[3]
_pkg = sys.modules.get("src.api")
_stubbed = False
if _pkg is None or not getattr(_pkg, "__path__", None):
    _pkg = types.ModuleType("src.api")
    _pkg.__path__ = [str(_REPO / "src" / "api")]
    sys.modules["src.api"] = _pkg
    _stubbed = True

from src.api import media_serving  # noqa: E402

# Pytest imports every collected module before any test runs, so a stub left
# here would shadow the real package for the rest of the worker and every later
# app build would fail to import its routes. The real module imported through
# the stub stays cached, so the app still loads the same object.
if _stubbed:
    sys.modules.pop("src.api", None)


def test_attacker_origin_never_gets_credentialed_cors():
    """Pre-fix: the legacy wildcard flag reflected the attacker Origin verbatim
    together with Access-Control-Allow-Credentials: true."""
    allowed = frozenset({"https://app.example"})
    headers = media_serving._cors_headers("https://attacker.example", allowed, True)
    assert "Access-Control-Allow-Origin" not in headers
    assert "Access-Control-Allow-Credentials" not in headers


def test_allowlisted_origin_is_echoed_exactly():
    allowed = frozenset({"https://app.example"})
    headers = media_serving._cors_headers("https://app.example", allowed, False)
    assert headers["Access-Control-Allow-Origin"] == "https://app.example"
    assert headers["Access-Control-Allow-Credentials"] == "true"


def test_no_wildcard_cors_header_without_origin():
    allowed = frozenset({"https://app.example"})
    assert media_serving._cors_headers(None, allowed, True) == {}
