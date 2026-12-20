"""Regression: a federation envelope stays single-use across shared-key siblings.

Inbound federation requests are authenticated by an HMAC over
``(body, timestamp, nonce)`` with a connection's shared key, and the nonce is
claimed in ``plexijoin_replay_nonces`` under the composite key
``(connection_id, nonce)``. Verification proves possession of the *key*, not of
a particular connection row, so every connection configured with the same
shared key can verify the same envelope. ``_authenticate`` used to fall through
to the next connection when the claim failed, which let one captured envelope
be accepted once per connection sharing that key -- a replay bypass of the
single-use nonce. A failed claim after a verified signature must be terminal.
"""

from __future__ import annotations

import time

import pytest

from src.api.routes import federation as mod
from src.core.artifacts.federation import _sign_payload

pytestmark = [pytest.mark.unit, pytest.mark.security]

_KEY = "k" * 32
_BODY = b'{"message_type": "ping"}'


class _ConnectionManager:
    """Connection listing plus a per-connection single-use nonce store."""

    def __init__(self, connections):
        self.connections = connections
        self.seen: set[tuple[int, str]] = set()
        self.nonce_claims: list[tuple[int, str, int]] = []

    def list_connections(self, status=None):  # noqa: ARG002 - route API shape
        return {"connections": [dict(conn) for conn in self.connections]}

    def consume_replay_nonce(self, connection_id, nonce, timestamp, max_skew=300):
        connection_id = int(connection_id)
        self.nonce_claims.append((connection_id, nonce, timestamp))
        if abs(int(time.time()) - timestamp) > max_skew:
            return False
        key = (connection_id, nonce)
        if key in self.seen:
            return False
        self.seen.add(key)
        return True


def _envelope(nonce: str = "n0nce", key: str = _KEY):
    timestamp = str(int(time.time()))
    return timestamp, nonce, _sign_payload(key, _BODY, timestamp, nonce)


def test_shared_secret_envelope_is_single_use():
    """A captured envelope must not be accepted by the sibling connection."""
    manager = _ConnectionManager(
        [
            {"id": 1, "shared_key": _KEY},
            {"id": 2, "shared_key": _KEY},
        ]
    )
    timestamp, nonce, signature = _envelope()

    assert mod._authenticate(manager, _BODY, signature, timestamp, nonce) == {
        "id": 1,
        "shared_key": _KEY,
    }

    # Replay: connection 1 already consumed the nonce. Before the fix the
    # failed claim fell through to connection 2 (same key) and returned it.
    assert mod._authenticate(manager, _BODY, signature, timestamp, nonce) is None
    assert [connection_id for connection_id, _, _ in manager.nonce_claims] == [1, 1], (
        "a failed claim must not try the sibling connection's namespace"
    )


def test_single_connection_envelope_is_single_use():
    """Baseline: the nonce is single-use even without a sibling connection."""
    manager = _ConnectionManager([{"id": 1, "shared_key": _KEY}])
    timestamp, nonce, signature = _envelope()

    assert mod._authenticate(manager, _BODY, signature, timestamp, nonce) is not None
    assert mod._authenticate(manager, _BODY, signature, timestamp, nonce) is None


def test_fresh_envelope_still_authenticates_after_a_replay():
    """The terminal rule rejects only the consumed envelope, not the connection."""
    manager = _ConnectionManager(
        [
            {"id": 1, "shared_key": _KEY},
            {"id": 2, "shared_key": _KEY},
        ]
    )
    timestamp, nonce, signature = _envelope(nonce="consumed")
    assert mod._authenticate(manager, _BODY, signature, timestamp, nonce) is not None
    assert mod._authenticate(manager, _BODY, signature, timestamp, nonce) is None

    fresh_ts, fresh_nonce, fresh_sig = _envelope(nonce="fresh")
    assert mod._authenticate(manager, _BODY, fresh_sig, fresh_ts, fresh_nonce) == {
        "id": 1,
        "shared_key": _KEY,
    }


def test_connection_with_a_different_key_is_still_tried():
    """Positive control: a non-matching connection must not short-circuit."""
    manager = _ConnectionManager(
        [
            {"id": 1, "shared_key": "a" * 32},
            {"id": 2, "shared_key": _KEY},
        ]
    )
    timestamp, nonce, signature = _envelope()

    assert mod._authenticate(manager, _BODY, signature, timestamp, nonce) == {
        "id": 2,
        "shared_key": _KEY,
    }
