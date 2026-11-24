"""Regression: static-client responses must never emit a weak X-Frame-Options.

``StaticClientMiddleware`` is installed OUTSIDE ``SecurityHeadersMiddleware``
and short-circuits it for every handled path, so the API perimeter's
fail-closed header stamper never touches an SPA response.  That middleware
serves the client's authentication pages (login / registration / password
reset), which are precisely the documents an attacker wants to frame: with
no effective ``X-Frame-Options`` a hostile page can embed the real login UI
in a transparent iframe and harvest credentials or perform login CSRF.

Before the fix ``x_frame_options`` was coerced with a plain ``_coerce_str``,
so an operator typo (``ALLOWALL``), a legacy ``ALLOW-FROM`` directive, an
empty string, or a comma-joined smuggled value reached the response header
verbatim.  The only boundary for these pages is the static-client config
read, so that read must collapse anything outside the two modern framing
directives to the canonical restrictive value.
"""

from __future__ import annotations

from pathlib import Path

import pytest

pytestmark = [pytest.mark.security, pytest.mark.unit]

SAFE = "SAMEORIGIN"
WEAK_VALUES = (
    "ALLOWALL",
    "ALLOW-FROM https://evil.example",
    "",
    "sameorigin, allowall",
    "SAMEORIGIN ALLOWALL",
    "  ",
)
STRONG_VALUES = (
    ("DENY", "DENY"),
    ("SAMEORIGIN", "SAMEORIGIN"),
    ("deny", "DENY"),
    (" sameorigin ", "SAMEORIGIN"),
)


def _load_config(monkeypatch, value):
    from src.static_client import config as scfg

    monkeypatch.setattr(
        scfg._config,
        "get",
        lambda key, default=None: (
            {"security_headers": {"x_frame_options": value}}
            if key == "static_client"
            else (default if default is not None else {})
        ),
    )
    return scfg.get_static_client_config()


def test_weak_frame_options_is_downgraded_fail_closed(monkeypatch):
    """Any directive other than DENY/SAMEORIGIN collapses to SAMEORIGIN."""
    for weak in WEAK_VALUES:
        cfg = _load_config(monkeypatch, weak)
        assert cfg.security_headers.x_frame_options == SAFE, weak


def test_strong_frame_options_is_preserved(monkeypatch):
    """Genuinely restrictive operator choices are still honoured."""
    for value, expected in STRONG_VALUES:
        cfg = _load_config(monkeypatch, value)
        assert cfg.security_headers.x_frame_options == expected, value


def test_static_html_response_emits_restrictive_frame_options(monkeypatch):
    """The header actually stamped on an SPA auth page stays restrictive."""
    from src.static_client.router import StaticClientMiddleware, _ResolvedFile

    cfg = _load_config(monkeypatch, "ALLOWALL")
    middleware = object.__new__(StaticClientMiddleware)
    middleware._cfg = cfg
    resolved = _ResolvedFile(
        file_path=Path("login.html"), cache_control="no-store, max-age=0", is_html=True
    )
    headers = dict(StaticClientMiddleware._build_headers(middleware, resolved, 10, {}))
    assert headers[b"x-frame-options"].decode("latin-1") == SAFE
