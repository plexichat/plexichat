"""PERF: revoke-all session id lists must be chunked before binding.

``POST /auth/sessions/revoke-all`` forwards every live session id for the
caller. A single account can mint sessions without limit (one per login), so
one request can hand the manager more ids than the backend bind-variable cap.
Every UPDATE and every follow-up ``SELECT ... id IN (...)`` must bind at most
``_SESSION_REVOKE_CHUNK_SIZE`` ids, while the union of the chunk results stays
identical to the old single-statement behaviour.
"""

import pytest

from src.core.auth.managers.session import lifecycle as lifecycle_mod
from src.core.auth.managers.session.lifecycle import LifecycleMixin

pytestmark = [pytest.mark.unit, pytest.mark.auth]

# Fall back to the historical (unbounded) binding budget so the assertions
# fail cleanly against the pre-fix code instead of erroring at import time.
CHUNK = getattr(lifecycle_mod, "_SESSION_REVOKE_CHUNK_SIZE", 500)
USER_ID = 100
N_SESSIONS = CHUNK * 2 + 37  # deliberately spans three chunks


class _Cursor:
    def __init__(self, rowcount):
        self.rowcount = rowcount


class _RecordingDB:
    """Records binds; applies revocation only to ids actually bound."""

    def __init__(self, live_ids):
        self.live = set(live_ids)
        self.revoked_now = set()
        self.execute_calls = []
        self.fetch_calls = []

    def execute(self, sql, params=()):
        params = tuple(params)
        self.execute_calls.append((sql, params))
        if "UPDATE auth_sessions" not in sql or "IN (" not in sql:
            return _Cursor(0)
        changed = 0
        for sid in params[1:]:
            if sid in self.live and sid not in self.revoked_now:
                self.revoked_now.add(sid)
                changed += 1
        return _Cursor(changed)

    def fetch_all(self, sql, params=()):
        params = tuple(params)
        self.fetch_calls.append((sql, params))
        if "auth_sessions" not in sql or "IN (" not in sql:
            return []
        return [{"id": sid} for sid in params[1:] if sid in self.revoked_now]


class _Mgr(LifecycleMixin):
    def __init__(self, db):
        self._db = db
        self.audits = []

    def _log_audit(self, *args, **kwargs):
        self.audits.append((args, kwargs))


def _update_binds(db):
    return [
        params
        for sql, params in db.execute_calls
        if "UPDATE auth_sessions" in sql and "IN (" in sql
    ]


def _fetch_binds(db):
    return [
        params
        for sql, params in db.fetch_calls
        if "auth_sessions" in sql and "IN (" in sql
    ]


def _patch(monkeypatch):
    monkeypatch.setattr(lifecycle_mod, "invalidate_pattern", lambda *a, **k: None)
    closed = []
    monkeypatch.setattr(
        lifecycle_mod,
        "close_session_gateway_connections",
        lambda user_id, sid, reason: closed.append(sid),
    )
    monkeypatch.setattr(
        "src.core.events.gateway_emit.emit_security_alert", lambda *a, **k: None
    )
    return closed


def test_revoke_chunk_constant_is_bounded():
    cap = getattr(lifecycle_mod, "_SESSION_REVOKE_CHUNK_SIZE", 0)
    assert 0 < cap <= 500


def test_revoke_all_in_clauses_are_bounded(monkeypatch):
    ids = list(range(1, N_SESSIONS + 1))
    db = _RecordingDB(ids)
    closed = _patch(monkeypatch)

    revoked = _Mgr(db).revoke_sessions_bulk(USER_ID, ids)

    updates = _update_binds(db)
    fetches = _fetch_binds(db)
    expected = (N_SESSIONS + CHUNK - 1) // CHUNK
    assert expected == 3
    assert len(updates) == expected, [len(p) for p in updates]
    assert len(fetches) == expected, [len(p) for p in fetches]
    assert all(len(p) <= CHUNK + 1 for p in updates), [len(p) for p in updates]
    assert all(len(p) <= CHUNK + 1 for p in fetches), [len(p) for p in fetches]
    assert {sid for p in updates for sid in p[1:]} == set(ids)
    assert {sid for p in fetches for sid in p[1:]} == set(ids)
    assert revoked == N_SESSIONS
    assert set(closed) == set(ids)


def test_revoke_all_hit_in_last_chunk_is_revoked(monkeypatch):
    ids = list(range(1, CHUNK * 3 + 1))
    last = ids[-1]
    db = _RecordingDB({last})
    closed = _patch(monkeypatch)

    revoked = _Mgr(db).revoke_sessions_bulk(USER_ID, ids)

    assert revoked == 1
    assert closed == [last]
    updates = _update_binds(db)
    fetches = _fetch_binds(db)
    assert len(updates) == 3
    assert len(fetches) == 3
    assert last in updates[-1]
    assert last in fetches[-1]


def test_revoke_all_duplicate_ids_do_not_inflate_binds(monkeypatch):
    ids = list(range(1, CHUNK + 1))
    db = _RecordingDB(ids)
    _patch(monkeypatch)

    revoked = _Mgr(db).revoke_sessions_bulk(USER_ID, ids + ids[:5])

    updates = _update_binds(db)
    assert len(updates) == 1
    assert len(updates[0]) <= CHUNK + 1
    assert revoked == len(ids)


def test_revoke_all_drops_verify_namespace_once(monkeypatch):
    """A bulk session update drops the verify namespace once, not per row.

    ``revoke_sessions_bulk`` rewrites N session rows in chunks. Each write
    retires cached verification verdicts, but the namespace flush is shared
    work: repeating it per row/chunk is a redundant SCAN+DEL over the whole
    keyspace with no extra revocation coverage. Count the drops across one
    multi-chunk revoke and keep it at exactly one.
    """
    drops = []
    monkeypatch.setattr(
        lifecycle_mod, "invalidate_pattern", lambda pattern: drops.append(pattern)
    )
    monkeypatch.setattr(
        lifecycle_mod, "close_session_gateway_connections", lambda *a, **k: None
    )
    monkeypatch.setattr(
        "src.core.events.gateway_emit.emit_security_alert", lambda *a, **k: None
    )

    ids = list(range(1, N_SESSIONS + 1))
    assert _Mgr(_RecordingDB(ids)).revoke_sessions_bulk(USER_ID, ids) == N_SESSIONS
    assert drops == ["token_verify:*"], (
        f"expected one verify-namespace drop per bulk revoke, got {len(drops)}"
    )


def test_revoke_all_noop_drops_nothing(monkeypatch):
    """No revoked row means nothing was invalidated -- and nothing re-cached."""
    drops = []
    monkeypatch.setattr(
        lifecycle_mod, "invalidate_pattern", lambda pattern: drops.append(pattern)
    )

    assert _Mgr(_RecordingDB([])).revoke_sessions_bulk(USER_ID, []) == 0
    assert drops == []
