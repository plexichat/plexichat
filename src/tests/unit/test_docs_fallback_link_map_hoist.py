"""Fallback docs link conversion reuses a hoisted, request-invariant map.

The fallback renderer used to rebuild a 27-entry link-target dict inside its
per-link callback -- one allocation per markdown link on every fallback page
render. The map is fixed and all uses are read-only lookups, so hoisting it to
module scope leaves rendered bytes unchanged.
"""

from src.api.routes.docs import renderer
from src.api.routes.docs.config import DocsConfig


def test_fallback_path_mappings_are_a_module_level_constant():
    mappings = renderer._FALLBACK_PATH_MAPPINGS
    assert isinstance(mappings, dict)
    assert len(mappings) == 27
    assert mappings["config-api"] == "/config-api"
    assert mappings["config-database"] == "/config-database"
    assert mappings["api/index"] == "/reference"
    assert mappings["websocket/index"] == "/websocket"
    assert mappings["getting-started"] == "/getting-started"


def test_fallback_link_conversion_output_is_unchanged():
    conf = DocsConfig()
    src = (
        "[config](config-api.md) "
        "[db](config-database.md) "
        "[api](api/index.md) "
        "[ws](websocket/index.md) "
        "[abs](/reference/system) "
        "[up](../getting-started.md) "
        "[ext](https://example.com/x) "
        "[unknown](not-a-route.md)\n"
    )
    out = renderer._convert_markdown_links(src, conf, "/reference")
    assert 'href="/docs/api/config-api"' in out
    assert 'href="/docs/api/config-database"' in out
    assert 'href="/docs/api/reference"' in out
    assert 'href="/docs/api/websocket"' in out
    assert 'href="/docs/api/reference/system"' in out
    assert 'href="https://example.com/x"' in out
    # Repeated renders are identical: the hoisted map is never mutated.
    assert renderer._convert_markdown_links(src, conf, "/reference") == out
