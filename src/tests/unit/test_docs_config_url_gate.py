"""SEC-Z23: configured docs URLs must pass the shared URL shape gate.

``docs.base_url`` and ``docs.websocket_url`` are operator config, but both are
interpolated into delivered documentation HTML. The configured values must be
checked by the shared ``require_http_url`` / ``require_ws_url`` gate before they
reach a response, just like other configured outbound URLs.
"""

import importlib.util
from pathlib import Path
from unittest.mock import patch

import pytest

# Load the module by path so the test does not import the whole ``src.api``
# package (whose import chain is unrelated to this config boundary).
_MODULE_PATH = (
    Path(__file__).resolve().parents[3]
    / "src"
    / "api"
    / "routes"
    / "docs"
    / "config.py"
)


def _module():
    spec = importlib.util.spec_from_file_location("sec_z23_docs_config", _MODULE_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


docs_config = _module()

pytestmark = [pytest.mark.security, pytest.mark.unit]

DEFAULT_BASE = "https://your-plexichat-host.example/api/v1"
DEFAULT_WS = "wss://your-plexichat-host.example/gateway"

BASE_PAYLOADS = [
    "https://user:pass@evil.example/api/v1",
    "http://169.254.169.254\\@public.example/api",
    "javascript:alert(1)",
    "https://evil.example/api\r\nX-Injected: 1",
    "data:text/html;base64,PHNjcmlwdD4=",
    "http://[::1/api",
]

WS_PAYLOADS = [
    "wss://user:pass@evil.example/gateway",
    "ws://169.254.169.254\\@public.example/gateway",
    "javascript:alert(1)",
    "wss://evil.example/gateway\nX-Injected: 1",
]


def _load(docs):
    with patch(
        "utils.config.get",
        side_effect=lambda key, default=None: docs if key == "docs" else default,
    ):
        return docs_config._load_docs_config()


@pytest.mark.parametrize("bad", BASE_PAYLOADS)
def test_configured_base_url_uses_shared_gate(bad):
    conf = _load({"base_url": bad})
    assert conf.base_url == DEFAULT_BASE
    assert bad not in conf.base_url


@pytest.mark.parametrize("bad", WS_PAYLOADS)
def test_configured_websocket_url_uses_shared_gate(bad):
    conf = _load({"websocket_url": bad})
    assert conf.websocket_url == DEFAULT_WS
    assert bad not in conf.websocket_url


def test_safe_configured_urls_are_preserved():
    conf = _load(
        {
            "base_url": "https://docs.example.com/api/v1",
            "websocket_url": "wss://docs.example.com/gateway",
        }
    )
    assert conf.base_url == "https://docs.example.com/api/v1"
    assert conf.websocket_url == "wss://docs.example.com/gateway"


def test_empty_config_keeps_canonical_defaults():
    conf = _load({})
    assert conf.base_url == DEFAULT_BASE
    assert conf.websocket_url == DEFAULT_WS


def test_shared_gate_is_invoked_on_configured_base_url():
    bad = "https://user:pass@evil.example/api/v1"
    with (
        patch(
            "utils.config.get",
            side_effect=lambda key, default=None: (
                {"base_url": bad} if key == "docs" else default
            ),
        ),
        patch.object(
            docs_config, "require_http_url", wraps=docs_config.require_http_url
        ) as spy,
    ):
        conf = docs_config._load_docs_config()
    spy.assert_called_once_with(bad, "Docs base URL")
    assert conf.base_url == DEFAULT_BASE
