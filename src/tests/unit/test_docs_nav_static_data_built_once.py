"""Static docs navigation tables are built once, not on every request.

``build_sidebar_html`` used to construct the whole category/NavItem tree and
``build_related_links_html`` used to construct the related-link table on every
call, even though neither depends on the request or on ``DocsConfig``. Both
tables now live at module scope. These scalar checks pin that the builders
consume the hoisted tables and that the emitted HTML bytes did not change.
"""

import hashlib

from src.api.routes.docs import navigation
from src.api.routes.docs.config import DocsConfig
from src.api.routes.docs.navigation import (
    build_related_links_html,
    build_sidebar_html,
)


def test_static_nav_tables_are_module_level():
    assert isinstance(navigation._SIDEBAR_CATEGORIES, dict)
    assert isinstance(navigation._RELATED_LINKS, dict)
    assert len(navigation._SIDEBAR_CATEGORIES) == 7
    assert len(navigation._RELATED_LINKS) == 7


def test_sidebar_consumes_hoisted_table(monkeypatch):
    sentinel = {"Only": [navigation.NavItem("Only Page", "/only")]}
    monkeypatch.setattr(navigation, "_SIDEBAR_CATEGORIES", sentinel)
    html = build_sidebar_html(DocsConfig(), "/only")
    assert html.count('class="nav-category"') == 1
    assert html.count('class="nav-list"') == 1
    assert 'href="/docs/api/only"' in html


def test_related_links_consumes_hoisted_table(monkeypatch):
    sentinel = {"/here": [("There", "/there")]}
    monkeypatch.setattr(navigation, "_RELATED_LINKS", sentinel)
    assert (
        '<a href="/there" class="related-link">There</a>'
        in build_related_links_html("/here")
    )
    assert build_related_links_html("/elsewhere") == ""


def test_sidebar_html_bytes_unchanged_by_hoist():
    # Digests refreshed when the inline nav ``onclick`` handler was replaced by
    # the shared nonce'd event wiring (CSP: no inline script attributes).
    expected = {
        "/": "3bb3efad32a15e844ebca093fd4a7fdb2adaa21bdb4e611214abb1e899d85dbf",
        "/getting-started": "7c5b1fa73696a02d7bcde11d4a30f45cb09df395abf7e91501a82d09393860af",
        "/deployment": "5435b425ab4ee5c7f0def62e3ecbb8052d5661e69d43cc9fe768100ce36f6f4f",
    }
    for path, digest in expected.items():
        html = build_sidebar_html(DocsConfig(), path)
        assert hashlib.sha256(html.encode()).hexdigest() == digest


def test_related_links_html_bytes_unchanged_by_hoist():
    expected = {
        "/": "f0809a7bc82b37c269b8d000a8e89c06e833845a6f4f14544ec8e9754c6bfb5e",
        "/deployment": "14c50cb24307c3eb8b753942bd72e2b7b232d23f7e83186dfdb7d15f07c6d83d",
        "/admin": "7c8ebc9543fc735f13ffd33e6b58f55f43531ffe3546a7f7ba8e0090a7ec7ed0",
        "/nonexistent": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    }
    for path, digest in expected.items():
        html = build_related_links_html(path)
        assert hashlib.sha256(html.encode()).hexdigest() == digest
