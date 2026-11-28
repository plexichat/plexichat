"""SEC-259 canary: the stable-peer HMAC key must never be a public literal.

``identity._stable_peer_id`` derives peer/room identifiers with HMAC-SHA256.
It used to fall back to the hard-coded ``plexichat-dev-fallback`` key when no
deployment secret was configured, so every misconfigured production instance
shared a guessable signing key. These tests pin the fail-closed behaviour and
prove the literal is gone.
"""

from __future__ import annotations

import hashlib
import hmac
from pathlib import Path

import pytest

from src.core.voice.signaling.sfu.mediasoup_ws import identity

_LEGACY_LITERAL = b"plexichat-dev-fallback"
_PURPOSE = b"plexichat.mediasoup_ws.sec259.canary"


def _legacy_id() -> str:
    return hmac.new(_LEGACY_LITERAL, _PURPOSE, hashlib.sha256).hexdigest()[:32]


class TestPublicFallbackCanary:
    def test_legacy_literal_absent_from_source(self) -> None:
        source = Path(identity.__file__).read_text(encoding="utf-8")
        assert _LEGACY_LITERAL.decode() not in source

    def test_missing_key_fails_closed(self, monkeypatch) -> None:
        monkeypatch.setattr(identity, "_load_stable_peer_secret", lambda: b"")
        monkeypatch.setattr(identity, "_EPHEMERAL_DEV_SECRET", b"")
        monkeypatch.delenv(identity._DEV_EPHEMERAL_SECRET_OPT_IN, raising=False)
        with pytest.raises(RuntimeError, match="stable-peer secret"):
            identity._stable_peer_id(_PURPOSE)

    def test_gated_dev_key_is_not_the_legacy_literal(self, monkeypatch) -> None:
        monkeypatch.setattr(identity, "_load_stable_peer_secret", lambda: b"")
        monkeypatch.setattr(identity, "_EPHEMERAL_DEV_SECRET", b"")
        monkeypatch.setenv(identity._DEV_EPHEMERAL_SECRET_OPT_IN, "1")
        derived = identity._stable_peer_id(_PURPOSE)
        assert derived != _legacy_id()
        assert identity._stable_peer_id(_PURPOSE) == derived

    def test_configured_key_is_used_verbatim(self, monkeypatch) -> None:
        key = b"a-real-deployment-secret"
        monkeypatch.setattr(identity, "_load_stable_peer_secret", lambda: key)
        expected = hmac.new(key, _PURPOSE, hashlib.sha256).hexdigest()[:32]
        assert identity._stable_peer_id(_PURPOSE) == expected
