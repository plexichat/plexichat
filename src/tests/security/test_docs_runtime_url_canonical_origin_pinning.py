"""Docs runtime URLs must be pinned to the configured canonical origin.

``_runtime_docs_config`` used to build the REST/gateway URLs shown on every
docs page from the request's ``Host`` header. The earlier hardening only
restricted the *characters* a host may contain, which stopped HTML injection
but still let a well-formed attacker-chosen authority (``attacker.example``)
be reflected into externally delivered URLs and into the docs HTML cache key.

These tests prove the runtime URLs are now pinned to the configured canonical
origin from ``DocsConfig`` and cannot be steered by Host or Origin headers.
"""

from types import SimpleNamespace

from src.api.routes.docs.config import DocsConfig, _runtime_docs_config

HOSTILE_HOST = "attacker.example"
PORTED_HOSTILE_HOST = "attacker.example:8443"

CANONICAL = DocsConfig(
    base_url="https://chat.example.test/api/v1",
    websocket_url="wss://chat.example.test/gateway",
)


def _request(host: str, scheme: str = "https") -> SimpleNamespace:
    """Minimal stand-in for Request; only headers/url are read by the subject."""
    return SimpleNamespace(
        headers=SimpleNamespace(get=lambda key, default=None: host),
        url=SimpleNamespace(scheme=scheme),
    )


def test_wellformed_hostile_host_cannot_steer_docs_urls() -> None:
    conf = _runtime_docs_config(_request(HOSTILE_HOST), CANONICAL)

    assert conf.base_url == CANONICAL.base_url
    assert conf.websocket_url == CANONICAL.websocket_url
    assert HOSTILE_HOST not in conf.base_url
    assert HOSTILE_HOST not in conf.websocket_url


def test_hostile_host_with_port_cannot_steer_docs_urls() -> None:
    conf = _runtime_docs_config(_request(PORTED_HOSTILE_HOST, scheme="http"), CANONICAL)

    assert conf.base_url == CANONICAL.base_url
    assert conf.websocket_url == CANONICAL.websocket_url
    assert "attacker.example" not in conf.base_url
    assert "attacker.example" not in conf.websocket_url


def test_configured_canonical_origin_is_used_verbatim() -> None:
    """Even a benign-but-different host must not replace the pinned origin."""
    conf = _runtime_docs_config(_request("docs.example.com:8443"), CANONICAL)

    assert conf.base_url == "https://chat.example.test/api/v1"
    assert conf.websocket_url == "wss://chat.example.test/gateway"
