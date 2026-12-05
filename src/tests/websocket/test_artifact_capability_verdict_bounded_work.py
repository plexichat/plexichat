"""Bounded work: re-authorizing many subscriptions resolves each capability once.

``ArtifactHandler.reauthorize_subscriptions`` re-checks every live artifact
subscription on every artifact opcode. ``_has_artifact_access`` gates each one
through ``capability_allows_artifact`` with an explicit artifacts config
snapshot; that path deliberately bypasses ``get_capability``'s process cache.
A connection holding many artifacts of the same type therefore re-ran the
full config/license evaluator once per artifact for the identical verdict.

The gate now reuses one request-local coalesced verdict per capability, so a
batch of same-type artifacts evaluates it exactly once.
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

import src.api.websocket.handlers.artifacts as ha
from src.api.websocket.artifacts import get_artifact_subscription_registry
from src.core.database.cache.request_local import (
    clear_request_cache,
    request_cache_scope,
)

pytestmark = [pytest.mark.unit]

_USER = 42
_CONNECTION = "conn-bounded-work"


def test_reauthorize_collapses_same_capability_verdict(monkeypatch):
    """N same-type artifacts must pay for one config-derived verdict."""
    registry = get_artifact_subscription_registry()
    n = 12
    calls: list[str] = []

    def _counting_capability(artifact_type, config=None):
        calls.append(str(getattr(artifact_type, "value", artifact_type)))
        return True

    def _artifact(db, artifact_id):
        return SimpleNamespace(
            id=artifact_id,
            artifact_type=SimpleNamespace(value="upload"),
            server_id=None,
            conversation_id=None,
            author_id=_USER,
        )

    monkeypatch.setattr(ha.api, "get_db", lambda: object())
    monkeypatch.setattr(ha, "get_artifact_gate_scope", _artifact)
    monkeypatch.setattr(ha, "capability_allows_artifact", _counting_capability)

    conn = MagicMock()
    conn.is_authenticated = True
    conn.user_id = _USER
    conn.connection_id = _CONNECTION

    try:
        registry.unsubscribe_all(_USER)
        for aid in range(9000, 9000 + n):
            assert registry.subscribe(_USER, aid, _CONNECTION)

        with request_cache_scope():
            clear_request_cache()
            revoked = ha.ArtifactHandler().reauthorize_subscriptions(conn)

        assert revoked == []
        assert len(calls) == 1, (
            f"expected one capability verdict for {n} same-type artifacts, "
            f"got {len(calls)}: {calls}"
        )
    finally:
        registry.unsubscribe_all(_USER)
