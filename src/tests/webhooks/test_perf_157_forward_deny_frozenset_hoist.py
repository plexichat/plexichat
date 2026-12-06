"""Per-delivery header denylist is a hoisted frozenset, not rebuilt per call.

``sanitize_forwarded_headers`` runs on every webhook delivery attempt. It used
to build ``set(_HOP_BY_HOP_HEADERS) | _SENSITIVE_HEADERS | _STRUCTURAL_HEADERS``
and ``add`` the (constant) idempotency header on *every* call, even though all
four inputs are immutable module-level values. The union is now computed once
at import time as a frozenset; a mutable copy is made lazily only when a
``Connection`` token actually needs adding.

The assertions below are identity/call-count and behavioural only -- no timing.
"""

from __future__ import annotations

import builtins
from unittest.mock import patch

import pytest

from src.core.webhooks import delivery

pytestmark = pytest.mark.unit


def test_forward_deny_is_module_level_frozenset():
    """The hoisted denylist is one immutable frozenset with the same contents."""
    deny = delivery._FORWARDED_HEADER_DENY
    assert isinstance(deny, frozenset)
    expected = (
        delivery._HOP_BY_HOP_HEADERS
        | delivery._SENSITIVE_HEADERS
        | delivery._STRUCTURAL_HEADERS
        | {delivery.IDEMPOTENCY_HEADER.lower()}
    )
    assert deny == expected
    # Sanity-check the vocabulary the guard relies on.
    assert "connection" in deny
    assert "host" in deny
    assert "x-secret" in deny
    assert delivery.IDEMPOTENCY_HEADER.lower() in deny
    assert "x-plexichat-signature" not in deny


def test_sanitize_rebuilds_no_set_without_connection_tokens():
    """Common case performs zero ``set()`` constructions per sanitize call."""
    headers = {
        "X-Plexichat-Signature": "sig",
        "X-Secret": "leak",
        "Host": "evil.example",
        "X-Custom": "ok",
    }
    base = delivery._FORWARDED_HEADER_DENY
    real_set = builtins.set
    calls = []

    def counting_set(*args, **kwargs):
        calls.append(1)
        return real_set(*args, **kwargs)

    # Keep logging out of the counted region so only the sanitize body is
    # measured; patch the logger first so its setup uses the real ``set``.
    with patch.object(delivery.logger, "warning", lambda *a, **k: None):
        with patch("builtins.set", counting_set):
            # ``mock`` itself builds a couple of sets while installing the
            # patch; discard those so only the sanitize body is counted.
            calls.clear()
            cleaned = delivery.sanitize_forwarded_headers(headers)
            observed = len(calls)

    assert observed == 0
    # Fail-closed semantics are unchanged: deny-listed headers are stripped.
    assert cleaned == {"X-Plexichat-Signature": "sig", "X-Custom": "ok"}
    # The shared frozenset was not mutated by the call.
    assert delivery._FORWARDED_HEADER_DENY is base
    assert "x-internal" not in base


def test_connection_tokens_lazy_copy_once_and_still_strip():
    """Connection tokens still strip headers; they cost one private copy."""
    headers = {
        "Connection": "X-Internal, X-Plexichat-Event-Id",
        "X-Internal": "smuggle",
        delivery.IDEMPOTENCY_HEADER: "spoofed",
        "X-Custom": "ok",
    }
    base = delivery._FORWARDED_HEADER_DENY
    real_set = builtins.set
    calls = []

    def counting_set(*args, **kwargs):
        calls.append(1)
        return real_set(*args, **kwargs)

    with patch.object(delivery.logger, "warning", lambda *a, **k: None):
        with patch("builtins.set", counting_set):
            # ``mock`` itself builds a couple of sets while installing the
            # patch; discard those so only the sanitize body is counted.
            calls.clear()
            cleaned = delivery.sanitize_forwarded_headers(headers)
            observed = len(calls)

    assert observed == 1  # exactly one lazy copy for the Connection arm
    assert cleaned == {"X-Custom": "ok"}
    # Per-call tokens never leak into the shared module-level frozenset.
    assert delivery._FORWARDED_HEADER_DENY is base
    assert "x-internal" not in base
