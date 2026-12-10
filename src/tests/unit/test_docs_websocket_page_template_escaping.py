"""Docs HTML template sinks must escape reflected values.

``/docs/api/websocket/{page}`` used the raw path parameter as the page title
(and, through the shell header, as an ``<h1>``) while every sibling docs route
validated its page parameter first. ``str.title()`` preserves ``<``, ``>``,
``=`` and quotes, so a value such as ``<img src=x onerror=alert(1)>`` reached
the HTML template as markup whenever the markdown source resolved. The
template also interpolated the configured title into ``<title>`` unescaped.

Pin both layers: the route rejects anything that is not a real page name, and
the template builders escape every scalar they interpolate.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from fastapi import HTTPException

from src.api.routes.docs.config import DocsConfig
from src.api.routes.docs.navigation import build_sidebar_html, build_shell_header_html
from src.api.routes.docs.router import serving as serving_module
from src.api.routes.docs.router.composer import DocsRouter
from src.api.routes.docs.router.websocket_pages import WebSocketPagesMixin

PAYLOAD = '<img src=x onerror="alert(1)">'


class _WebSocketHarness(WebSocketPagesMixin):
    def __init__(self) -> None:
        self.calls: list[tuple[object, str, str]] = []

    def _doc_path(self, relative_path: str) -> Path:
        return Path("/docs") / relative_path

    async def _serve_page(self, request, file_path, title, current_path=""):
        self.calls.append((file_path, title, current_path))
        return "rendered"


def test_hostile_page_name_never_reaches_the_html_template():
    harness = _WebSocketHarness()
    with pytest.raises(HTTPException) as exc_info:
        asyncio.run(harness.docs_websocket_page(None, PAYLOAD))
    assert exc_info.value.status_code == 404
    assert harness.calls == []


def test_page_name_with_path_separator_is_rejected():
    harness = _WebSocketHarness()
    with pytest.raises(HTTPException) as exc_info:
        asyncio.run(harness.docs_websocket_page(None, "../security"))
    assert exc_info.value.status_code == 404
    assert harness.calls == []


def test_valid_page_name_still_renders():
    harness = _WebSocketHarness()
    assert asyncio.run(harness.docs_websocket_page(None, "events")) == "rendered"
    file_path, title, current_path = harness.calls[0]
    assert str(file_path).endswith("websocket/events.md")
    assert title == "Events"
    assert current_path == "/websocket/events"


def _docs_router(root: Path) -> DocsRouter:
    router = DocsRouter()
    router.DOCS_ROOT = root
    router._docs_cache = {}
    router._html_cache = {}
    return router


def test_serve_page_escapes_title_and_configured_title(tmp_path, monkeypatch):
    root = tmp_path / "docs"
    root.mkdir()
    page = root / "page.md"
    page.write_text("# Page\n\nBody.\n", encoding="utf-8")

    conf = DocsConfig(title=PAYLOAD, description=PAYLOAD, path='/docs/api" onx="y')
    monkeypatch.setattr(
        serving_module, "_runtime_docs_config", lambda request, config: conf
    )

    response = asyncio.run(_docs_router(root)._serve_page(None, page, PAYLOAD, "/page"))
    body = response.body.decode("utf-8")

    assert PAYLOAD not in body
    assert "&lt;img" in body
    assert 'onx="y' not in body
    assert "&quot;" in body


def test_navigation_builders_escape_config_values():
    conf = DocsConfig(title=PAYLOAD, description=PAYLOAD, path='/docs/api" onx="y')

    sidebar = build_sidebar_html(conf, "/")
    header = build_shell_header_html(conf, "portal", PAYLOAD, PAYLOAD)

    for rendered in (sidebar, header):
        assert PAYLOAD not in rendered
        assert "&lt;img" in rendered
        assert 'onx="y' not in rendered
