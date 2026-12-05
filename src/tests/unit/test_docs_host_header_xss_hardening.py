"""Docs runtime URLs must not reflect a hostile Host header into HTML.

The REST/gateway URLs shown on every docs page are interpolated into raw HTML
in two places (the footer runtime pills and the ``{{BASE_URL}}``/``{{WS_URL}}``
markdown placeholders, which mistune renders with ``escape=False``). They are
now pinned to the configured canonical origin in ``_runtime_docs_config`` and
escaped at both sinks, so neither markup injection nor a well-formed hostile
authority can reach the delivered page. These tests pin all three layers.
"""

from types import SimpleNamespace

from src.api.routes.docs.config import (
    DocsConfig,
    _runtime_docs_config,
    get_docs_config,
)
from src.api.routes.docs.navigation import build_runtime_pills_html
from src.api.routes.docs.renderer import _replace_dynamic_placeholders


HOSTILE_HOST = 'evil.example/"><img src=x onerror=alert(1)>'
INJECTION_MARKER = "<img src=x onerror=alert(1)>"


def _request(host: str, scheme: str = "https"):
    """Minimal stand-in for a Request; only headers/url are read."""
    return SimpleNamespace(
        headers=SimpleNamespace(get=lambda key, default=None: host),
        url=SimpleNamespace(scheme=scheme),
    )


def test_runtime_config_pins_canonical_origin_against_hostile_host():
    configured = get_docs_config()
    conf = _runtime_docs_config(_request(HOSTILE_HOST), configured)

    assert conf.base_url == configured.base_url
    assert conf.websocket_url == configured.websocket_url
    assert INJECTION_MARKER not in conf.base_url
    assert INJECTION_MARKER not in conf.websocket_url
    assert "<" not in conf.base_url and ">" not in conf.base_url
    assert "evil.example" not in conf.base_url
    assert "evil.example" not in conf.websocket_url


def test_runtime_config_ignores_benign_looking_hosts():
    configured = get_docs_config()
    conf = _runtime_docs_config(_request("docs.example.com:8443"), configured)

    assert conf.base_url == configured.base_url
    assert conf.websocket_url == configured.websocket_url
    assert "docs.example.com" not in conf.base_url
    assert "docs.example.com" not in conf.websocket_url


def test_runtime_config_ignores_nonstandard_scheme():
    configured = get_docs_config()
    conf = _runtime_docs_config(
        _request("docs.example.com", scheme="javascript"), configured
    )

    assert conf.base_url == configured.base_url
    assert conf.websocket_url == configured.websocket_url


def test_footer_pills_escape_hostile_config_values():
    conf = DocsConfig(base_url=HOSTILE_HOST, websocket_url=HOSTILE_HOST)

    html = build_runtime_pills_html(conf)

    assert INJECTION_MARKER not in html
    assert "&lt;img" in html
    assert "&quot;" in html


def test_markdown_placeholders_escape_hostile_config_values():
    conf = DocsConfig(base_url=HOSTILE_HOST, websocket_url=HOSTILE_HOST)

    rendered = _replace_dynamic_placeholders(
        "{{BASE_URL}} {{API_BASE_URL}} {{WEBSOCKET_URL}} {{WS_URL}}", conf
    )

    assert INJECTION_MARKER not in rendered
    assert "&lt;img" in rendered


def test_docs_page_does_not_reflect_hostile_host(test_client):
    """End-to-end: a hostile Host cannot inject markup into the Swagger page."""
    response = test_client.get("/docs", headers={"host": HOSTILE_HOST})

    assert response.status_code == 200
    assert INJECTION_MARKER not in response.text
