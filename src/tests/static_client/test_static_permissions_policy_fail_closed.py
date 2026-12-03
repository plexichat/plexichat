"""Regression: static-client responses must never emit a permissive Permissions-Policy.

``StaticClientMiddleware`` is installed OUTSIDE ``SecurityHeadersMiddleware``
and short-circuits the API's fail-closed response-policy stamper for every
handled path.  The API perimeter forces the canonical ``Permissions-Policy``
onto every SPA response, but the static-client middleware emits its own value
from ``security_headers.permissions_policy``.  That config read is therefore
the ONLY Permissions-Policy boundary for the token-bearing auth pages
(``/app.html?invite=CODE``, ``/reset-password?token=...``).

Before the fix ``permissions_policy`` was coerced with a plain ``_coerce_str``,
so an operator typo or an over-permissive value (``geolocation=*``,
``camera=*, microphone=*``) was stamped verbatim on every served document,
reopening browser capability abuse on the client surface.  The read must fail
closed: any directive granting a feature to ``*`` collapses to the canonical
restrictive default, while genuinely restrictive policies are preserved.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from src.static_client.config import SecurityHeadersConfig

pytestmark = [pytest.mark.security, pytest.mark.unit]

DEFAULT = SecurityHeadersConfig().permissions_policy

WEAK_VALUES = (
    "geolocation=*, camera=*",
    "geolocation=(*), camera=(*), microphone=(*)",
    "camera=(self, *), geolocation=()",
    "camera=(); camera=*",
    "geolocation=( * ), camera=()",
    "camera=*, payment=*, usb=*",
    "",
    "   ",
    None,
    123,
)

STRONG_VALUES = (
    DEFAULT,
    "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    "geolocation=(), camera=(self)",
    "camera=(https://trusted.example), geolocation=()",
)


def _load_config(monkeypatch, value):
    from src.static_client import config as scfg

    monkeypatch.setattr(
        scfg._config,
        "get",
        lambda key, default=None: (
            {"security_headers": {"permissions_policy": value}}
            if key == "static_client"
            else (default if default is not None else {})
        ),
    )
    return scfg.get_static_client_config()


def test_weak_permissions_policy_is_downgraded_fail_closed(monkeypatch):
    """Any feature granted to ``*`` is replaced by the canonical default."""
    for weak in WEAK_VALUES:
        cfg = _load_config(monkeypatch, weak)
        assert cfg.security_headers.permissions_policy == DEFAULT, weak


def test_strong_permissions_policy_is_preserved(monkeypatch):
    """Genuinely restrictive operator policies are still honoured."""
    for strong in STRONG_VALUES:
        cfg = _load_config(monkeypatch, strong)
        assert cfg.security_headers.permissions_policy == strong, strong


def test_static_html_response_emits_restrictive_permissions_policy(monkeypatch):
    """The header actually stamped on an SPA auth page stays restrictive."""
    from src.static_client.router import StaticClientMiddleware, _ResolvedFile

    cfg = _load_config(monkeypatch, "geolocation=*, camera=*")
    middleware = object.__new__(StaticClientMiddleware)
    middleware._cfg = cfg
    resolved = _ResolvedFile(
        file_path=Path("app.html"), cache_control="no-store, max-age=0", is_html=True
    )
    headers = dict(StaticClientMiddleware._build_headers(middleware, resolved, 10, {}))
    assert headers[b"permissions-policy"].decode("latin-1") == DEFAULT
