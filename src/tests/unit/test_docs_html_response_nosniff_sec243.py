"""SEC-243 canary: docs HTML responses pin the exact content type and nosniff.

``ServingMixin._serve_page`` used to return a bare ``HTMLResponse`` on both the
cache-hit and cold-render paths, leaving MIME sniffing enabled. The sibling
help pages (``src/api/routes/help.py``) pin ``text/html`` plus nosniff. Drive
the real handler with a distinctive canary body and assert those headers.
"""

import asyncio
import importlib
import sys
import types
from pathlib import Path

from starlette.requests import Request

_ROOT = Path(__file__).resolve().parents[3]

# The installed FastAPI cannot register one unrelated route that uses a
# ``Request | None`` annotation, so importing the ``src.api`` package executes
# and fails at collection. Load the serving module with lightweight parent
# packages that point at the real source tree; the module under test and its
# docs helpers are the real files.
_STUBBED: list[str] = []
for _name, _path in (
    ("src", _ROOT / "src"),
    ("src.api", _ROOT / "src" / "api"),
    ("src.api.routes", _ROOT / "src" / "api" / "routes"),
    ("src.api.routes.docs", _ROOT / "src" / "api" / "routes" / "docs"),
    (
        "src.api.routes.docs.router",
        _ROOT / "src" / "api" / "routes" / "docs" / "router",
    ),
):
    if _name not in sys.modules:
        _mod = types.ModuleType(_name)
        _mod.__path__ = [str(_path)]
        sys.modules[_name] = _mod
        _STUBBED.append(_name)

serving = importlib.import_module("src.api.routes.docs.router.serving")

# Pytest imports every collected module before any test runs, so these stubs
# would shadow the real packages for the rest of the worker (``create_api_router``
# then fails to import its routes). Drop the parents only: the real serving
# module imported through them stays cached, as the handler under test.
for _name in reversed(_STUBBED):
    sys.modules.pop(_name, None)
_STUBBED.clear()
ServingMixin = serving.ServingMixin
_docs_html_response = serving._docs_html_response

_CANARY = "SEC243_CANARY_DOCS_HTML_9f3a2b7c"


def _request() -> Request:
    return Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/docs/api/sec243-canary",
            "headers": [(b"host", b"testserver")],
            "client": ("127.0.0.1", 12345),
            "scheme": "http",
            "server": ("testserver", 80),
            "query_string": b"",
        }
    )


def test_canary_response_pins_exact_content_type_and_nosniff():
    response = _docs_html_response(_CANARY)
    assert _CANARY in response.body.decode("utf-8")
    assert response.headers["content-type"] == "text/html; charset=utf-8"
    assert response.headers["x-content-type-options"] == "nosniff"
    # Non-vacuity: a bare HTMLResponse really lacks the header.
    from starlette.responses import HTMLResponse

    assert "x-content-type-options" not in HTMLResponse(_CANARY).headers


def test_serve_page_canary_body_carries_headers(tmp_path):
    docs_root = tmp_path / "docs"
    docs_root.mkdir()
    page = docs_root / "canary.md"
    page.write_text(f"# Canary\n\n{_CANARY}\n", encoding="utf-8")

    class _Harness(ServingMixin):
        DOCS_ROOT = docs_root
        _docs_cache = {}
        _html_cache = {}

        def _build_html_cache_key(self, source_key, title, current_path, conf):
            return "|".join((source_key, title, current_path, repr(conf)))

        def _get_cached_value(self, cache, key, ttl_seconds):
            return cache.get(key)

        def _set_cached_value(self, cache, key, value, max_entries):
            cache[key] = value

    handler = _Harness()
    cold = asyncio.run(handler._serve_page(_request(), page, "Canary"))
    assert _CANARY in cold.body.decode("utf-8")
    assert cold.headers["content-type"] == "text/html; charset=utf-8"
    assert cold.headers["x-content-type-options"] == "nosniff"

    warm = asyncio.run(handler._serve_page(_request(), page, "Canary"))
    assert _CANARY in warm.body.decode("utf-8")
    assert warm.headers["content-type"] == "text/html; charset=utf-8"
    assert warm.headers["x-content-type-options"] == "nosniff"
