"""Regression: static-client responses must never emit a weak Referrer-Policy.

The SPA served by ``StaticClientMiddleware`` is where token-bearing URLs live:
the invite redirect turns ``/invite/CODE`` into
``/app.html?invite=CODE``, and password-reset deep links arrive as
``/reset-password?token=...``.  That page loads self-hosted assets *and*
third-party resources (fonts/images), so a permissive Referrer-Policy on the
document sends the full URL -- invite code / reset token included -- to those
cross-origin destinations via the ``Referer`` header.

``StaticClientMiddleware`` is installed OUTSIDE ``SecurityHeadersMiddleware``
and short-circuits it for every handled path, so the API perimeter's
fail-closed canonical-header stamper never touches an SPA response.  The only
place that can enforce the boundary for these pages is the static-client
config read.  Before the fix ``referrer_policy`` was coerced with a plain
``_coerce_str``, so an operator setting ``unsafe-url`` or the legacy
``no-referrer-when-downgrade`` silently downgraded the Referer boundary.
"""

from __future__ import annotations

from pathlib import Path

import pytest

pytestmark = [pytest.mark.security, pytest.mark.unit]

STRICT = "strict-origin-when-cross-origin"
WEAK_VALUES = (
    "unsafe-url",
    "no-referrer-when-downgrade",
    "origin-when-cross-origin",
    "no-referrer-when-downgrade, unsafe-url",
    "",
)
STRONG_VALUES = ("no-referrer", "origin", "same-origin", "strict-origin", STRICT)


def _load_config(monkeypatch, value):
    from src.static_client import config as scfg

    monkeypatch.setattr(
        scfg._config,
        "get",
        lambda key, default=None: (
            {"security_headers": {"referrer_policy": value}}
            if key == "static_client"
            else (default if default is not None else {})
        ),
    )
    return scfg.get_static_client_config()


def test_weak_referrer_policy_is_downgraded_fail_closed(monkeypatch):
    """Any Referrer-Policy that can disclose path/query is replaced."""
    for weak in WEAK_VALUES:
        cfg = _load_config(monkeypatch, weak)
        assert cfg.security_headers.referrer_policy == STRICT, weak


def test_strong_referrer_policy_is_preserved(monkeypatch):
    """A genuinely more restrictive operator choice is still honoured."""
    for strong in STRONG_VALUES:
        cfg = _load_config(monkeypatch, strong)
        assert cfg.security_headers.referrer_policy == strong


def test_static_html_response_emits_restrictive_referrer_policy(monkeypatch):
    """The header actually stamped on an SPA page stays restrictive."""
    from src.static_client.router import StaticClientMiddleware, _ResolvedFile

    cfg = _load_config(monkeypatch, "unsafe-url")
    middleware = object.__new__(StaticClientMiddleware)
    middleware._cfg = cfg
    resolved = _ResolvedFile(
        file_path=Path("app.html"), cache_control="no-store, max-age=0", is_html=True
    )
    headers = dict(
        StaticClientMiddleware._build_headers(middleware, resolved, 10, {})
    )
    assert headers[b"referrer-policy"].decode("latin-1") == STRICT
