"""Regression: static-client responses must never emit a weakened Content-Security-Policy.

``StaticClientMiddleware`` is installed OUTSIDE ``SecurityHeadersMiddleware``
and short-circuits the API's fail-closed response-policy stamper for every
handled path.  The API perimeter forces the canonical ``CSP_SPA`` onto every
SPA response, but the static-client middleware emits its own
``Content-Security-Policy`` from ``security_headers.content_security_policy``.
That config read is therefore the ONLY CSP boundary for the token-bearing auth
pages (``/app.html?invite=CODE``, ``/reset-password?token=...``).

Before the fix ``content_security_policy`` was coerced with a plain
``_coerce_str``, so an operator typo or an over-permissive value
(``default-src *``, ``script-src ... 'unsafe-inline' 'unsafe-eval'``,
``frame-ancestors *``) was stamped verbatim on every served document, reopening
XSS / framing on the client surface.  The read must fail closed: anything that
drops the restrictive baseline collapses to the canonical default.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from src.static_client.config import SecurityHeadersConfig

pytestmark = [pytest.mark.security, pytest.mark.unit]

DEFAULT = SecurityHeadersConfig().content_security_policy

WEAK_VALUES = (
    "default-src *; script-src *; frame-ancestors *",
    "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; frame-ancestors 'none'",
    "default-src 'self'; script-src 'self'; frame-ancestors *",
    "default-src 'self'; script-src https://evil.example; frame-ancestors 'none'",
    "default-src *",
    # A restrictive baseline without object-src/base-uri is not fail-closed:
    # object-src falls back to default-src and base-uri does not fall back at
    # all, so an injected <base> would retarget every relative URL.
    "default-src 'self'; script-src 'self'; frame-ancestors 'none'",
    "default-src 'self'; script-src 'self'; frame-ancestors 'none'; object-src 'none'",
    "default-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'self'",
    "default-src 'self'; script-src 'self'; frame-ancestors 'none'; object-src 'self'; base-uri 'self'",
    "default-src 'self'; script-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri *",
    "garbage",
    "",
    None,
    123,
)

STRONG_VALUES = (
    DEFAULT,
    "default-src 'none'; script-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'",
    "default-src 'self'; script-src 'self' 'nonce-abc123'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'",
    "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'self'; object-src 'none'; base-uri 'self'",
)


def _directives(csp: str) -> dict[str, tuple[str, ...]]:
    parsed: dict[str, tuple[str, ...]] = {}
    for chunk in csp.split(";"):
        tokens = chunk.strip().split()
        if tokens:
            parsed[tokens[0].lower()] = tuple(tokens[1:])
    return parsed


def test_default_csp_pins_object_src_and_base_uri():
    """The shipped SPA policy must spell out both non-inheriting directives."""
    directives = _directives(DEFAULT)
    assert directives["object-src"] == ("'none'",)
    assert directives["base-uri"] == ("'self'",)


def test_served_html_header_pins_object_src_and_base_uri(monkeypatch):
    """The header actually stamped on an SPA page carries both directives."""
    from src.static_client.router import StaticClientMiddleware, _ResolvedFile

    cfg = _load_config(monkeypatch, "default-src 'self'")
    middleware = object.__new__(StaticClientMiddleware)
    middleware._cfg = cfg
    resolved = _ResolvedFile(
        file_path=Path("app.html"), cache_control="no-store, max-age=0", is_html=True
    )
    headers = dict(StaticClientMiddleware._build_headers(middleware, resolved, 10, {}))
    directives = _directives(headers[b"content-security-policy"].decode("latin-1"))
    assert directives["object-src"] == ("'none'",)
    assert directives["base-uri"] == ("'self'",)


def _load_config(monkeypatch, value):
    from src.static_client import config as scfg

    monkeypatch.setattr(
        scfg._config,
        "get",
        lambda key, default=None: (
            {"security_headers": {"content_security_policy": value}}
            if key == "static_client"
            else (default if default is not None else {})
        ),
    )
    return scfg.get_static_client_config()


def test_weak_csp_is_downgraded_fail_closed(monkeypatch):
    """Any CSP that drops the restrictive baseline is replaced by the default."""
    for weak in WEAK_VALUES:
        cfg = _load_config(monkeypatch, weak)
        assert cfg.security_headers.content_security_policy == DEFAULT, weak


def test_strong_csp_is_preserved(monkeypatch):
    """Genuinely restrictive operator policies are still honoured."""
    for strong in STRONG_VALUES:
        cfg = _load_config(monkeypatch, strong)
        assert cfg.security_headers.content_security_policy == strong


def test_static_html_response_emits_restrictive_csp(monkeypatch):
    """The header actually stamped on an SPA page stays restrictive."""
    from src.static_client.router import StaticClientMiddleware, _ResolvedFile

    cfg = _load_config(monkeypatch, "default-src *; script-src *; frame-ancestors *")
    middleware = object.__new__(StaticClientMiddleware)
    middleware._cfg = cfg
    resolved = _ResolvedFile(
        file_path=Path("app.html"), cache_control="no-store, max-age=0", is_html=True
    )
    headers = dict(StaticClientMiddleware._build_headers(middleware, resolved, 10, {}))
    assert headers[b"content-security-policy"].decode("latin-1") == DEFAULT
