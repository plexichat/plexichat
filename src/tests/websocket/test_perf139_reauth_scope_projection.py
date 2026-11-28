"""PERF-139: live artifact re-authorization projects only the gate columns.

``ArtifactHandler.reauthorize_subscriptions`` runs on every artifact opcode and
re-checks every live subscription. It used to call ``get_artifact``, which
issues ``SELECT * FROM artifacts`` and parses the full ``payload`` /
``summary`` / ``retention_policy`` JSON for each subscription, even though the
gate reads only existence, scope ids, owner id and type. The narrow projection
must keep the same verdicts (including fail-closed unknown-type handling)
without loading those large columns.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

import src.api.websocket.handlers.artifacts as ha
from src.api.websocket.artifacts import get_artifact_subscription_registry
from src.core.artifacts.models import ArtifactType
from src.core.artifacts.repository import get_artifact_gate_scope
from src.core.database.cache.request_local import clear_request_cache, request_cache_scope

pytestmark = [pytest.mark.unit]

_USER = 139
_CONNECTION = "conn-perf139"


class _RecordingDB:
    """Minimal DB double recording every SQL string and parameter tuple."""

    def __init__(self, rows_by_id):
        self._rows = rows_by_id
        self.calls = []

    def fetch_one(self, sql, params):
        self.calls.append((sql, tuple(params)))
        return self._rows.get(int(params[0]))


def _row(author_id=_USER, raw_type="future", **extra):
    row = {
        "conversation_id": None,
        "server_id": None,
        "author_id": author_id,
        "artifact_type": raw_type,
        # Large columns that must never be selected by the gate read.
        "payload": "x" * 4096,
        "summary": "y" * 4096,
        "retention_policy": "z" * 4096,
    }
    row.update(extra)
    return row


def test_gate_scope_projects_only_gate_columns():
    db = _RecordingDB({7: _row(server_id=55, conversation_id=66)})
    scope = get_artifact_gate_scope(db, 7)

    assert len(db.calls) == 1
    sql, params = db.calls[0]
    assert params == (7,)
    assert "SELECT conversation_id, server_id, author_id, artifact_type" in sql
    assert "FROM artifacts WHERE id = ?" in sql
    assert "*" not in sql
    for large in ("payload", "summary", "retention_policy", "title", "rev"):
        assert large not in sql
    assert scope.server_id == 55
    assert scope.conversation_id == 66
    assert scope.author_id == _USER
    assert scope.artifact_type is ArtifactType.FUTURE


def test_gate_scope_unknown_type_fails_closed_to_future():
    db = _RecordingDB({8: _row(raw_type="not-a-real-artifact-type")})
    scope = get_artifact_gate_scope(db, 8)
    assert scope.artifact_type is ArtifactType.FUTURE
    assert len(db.calls) == 1


def test_gate_scope_missing_row_is_none():
    db = _RecordingDB({})
    assert get_artifact_gate_scope(db, 999) is None
    assert len(db.calls) == 1


def test_reauthorize_never_fetch_full_artifact_row(monkeypatch):
    """Every live subscription is re-checked with the narrow projection only."""
    registry = get_artifact_subscription_registry()
    ids = [9100, 9101, 9102]
    db = _RecordingDB({aid: _row() for aid in ids})
    full_calls = []

    def _full_artifact(*args, **kwargs):
        full_calls.append((args, kwargs))
        raise AssertionError("full get_artifact must not be used by re-authorization")

    monkeypatch.setattr(ha.api, "get_db", lambda: db)
    monkeypatch.setattr(ha, "get_artifact", _full_artifact)
    monkeypatch.setattr(ha, "artifact_type_capability", lambda _t: "whiteboard")
    monkeypatch.setattr(ha, "capability_allows_artifact", lambda _t, _c=None: True)

    conn = SimpleNamespace(
        is_authenticated=True, user_id=_USER, connection_id=_CONNECTION
    )
    try:
        registry.unsubscribe_all(_USER)
        for aid in ids:
            assert registry.subscribe(_USER, aid, _CONNECTION)
        with request_cache_scope():
            clear_request_cache()
            revoked = ha.ArtifactHandler().reauthorize_subscriptions(conn)

        assert revoked == []
        assert full_calls == []
        assert len(db.calls) == len(ids)
        assert all("*" not in sql and "payload" not in sql for sql, _ in db.calls)
    finally:
        registry.unsubscribe_all(_USER)


def test_reauthorize_prunes_foreign_owner_with_narrow_read(monkeypatch):
    """A subscription whose owner differs is still pruned fail-closed."""
    registry = get_artifact_subscription_registry()
    own, foreign = 9110, 9111
    db = _RecordingDB(
        {own: _row(author_id=_USER), foreign: _row(author_id=_USER + 1)}
    )
    monkeypatch.setattr(ha.api, "get_db", lambda: db)
    monkeypatch.setattr(ha, "get_artifact", lambda *a, **k: None)
    monkeypatch.setattr(ha, "artifact_type_capability", lambda _t: "whiteboard")
    monkeypatch.setattr(ha, "capability_allows_artifact", lambda _t, _c=None: True)

    conn = SimpleNamespace(
        is_authenticated=True, user_id=_USER, connection_id=_CONNECTION
    )
    try:
        registry.unsubscribe_all(_USER)
        assert registry.subscribe(_USER, own, _CONNECTION)
        assert registry.subscribe(_USER, foreign, _CONNECTION)
        with request_cache_scope():
            clear_request_cache()
            revoked = ha.ArtifactHandler().reauthorize_subscriptions(conn)

        assert revoked == [foreign]
        assert len(db.calls) == 2
        assert all("*" not in sql and "payload" not in sql for sql, _ in db.calls)
    finally:
        registry.unsubscribe_all(_USER)
