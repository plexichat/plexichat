"""PERF: typing-user id lookups must chunk attacker-growable id lists.

``get_typing_users`` resolves the Valkey ``typing:channel:{id}`` set against
``pres_typing`` with a ``user_id IN (...)`` filter. That set grows with every
live typist, so one busy channel can easily exceed the DB bind-variable cap.
Every statement must stay at or below the 500-id budget, while a hit in any
chunk still appears in the result (identical union of rows).
"""

import time

import pytest

from src.core.presence.manager import typing as typing_mod
from src.core.presence.manager.typing import (
    _TYPING_ID_CHUNK_SIZE,
    TypingMixin,
)

pytestmark = [pytest.mark.unit, pytest.mark.presence]

CHANNEL = 42
STARTED = int(time.time() * 1000)
# Live lease: the ghost-prune pass legitimately drops expired rows, so a
# fixed 1970-era timestamp would exercise pruning instead of chunking. The
# lease must outlast the whole suite (module import precedes the run), not
# just this test, or a slow/parallel run prunes the rows mid-assertion.
EXPIRES = STARTED + 3_600_000
N_USERS = _TYPING_ID_CHUNK_SIZE * 2 + 37  # deliberately spans three chunks


class _RecordingDB:
    """Records binds; answers only for ids actually bound in a statement."""

    def __init__(self, live_ids):
        self.live = set(live_ids)
        self.calls = []

    def fetch_all(self, sql, params=()):
        params = tuple(params)
        self.calls.append((sql, params))
        if "pres_typing" not in sql or "IN (" not in sql:
            return []
        channel_id = params[0]
        return [
            {
                "user_id": uid,
                "channel_id": channel_id,
                "started_at": STARTED,
                "expires_at": EXPIRES,
            }
            for uid in params[1:]
            if uid in self.live
        ]


class _Valkey:
    def __init__(self, ids):
        # Deterministic order so chunk boundaries are predictable in the
        # assertion below (real Valkey returns an unordered set; the fix only
        # relies on it being an iterable of ids, not on any ordering).
        self.ids = [str(uid) for uid in ids]

    def smembers(self, key):
        assert key == f"typing:channel:{CHANNEL}"
        return list(self.ids)


class _Handler(TypingMixin):
    def __init__(self, db):
        self._db = db


def _in_calls(db):
    return [
        (sql, params)
        for sql, params in db.calls
        if "pres_typing" in sql and "IN (" in sql
    ]


def _ids():
    return list(range(1, N_USERS + 1))


def _patch(monkeypatch, ids, db):
    monkeypatch.setattr(typing_mod, "valkey_available", lambda: True)
    monkeypatch.setattr(typing_mod, "get_valkey_client", lambda: _Valkey(ids))


def test_typing_user_in_clauses_are_bounded(monkeypatch):
    ids = _ids()
    db = _RecordingDB(ids)
    _patch(monkeypatch, ids, db)

    indicators = _Handler(db).get_typing_users(CHANNEL)

    calls = _in_calls(db)
    expected = (N_USERS + _TYPING_ID_CHUNK_SIZE - 1) // _TYPING_ID_CHUNK_SIZE
    assert len(calls) == expected, [len(p) for _, p in calls]
    assert all(len(params) <= _TYPING_ID_CHUNK_SIZE + 1 for _, params in calls), [
        len(p) for _, p in calls
    ]
    assert {uid for _, params in calls for uid in params[1:]} == set(ids)
    assert len(indicators) == N_USERS
    assert {ind.user_id for ind in indicators} == set(ids)
    assert all(
        ind.started_at == STARTED and ind.expires_at == EXPIRES for ind in indicators
    )


def test_typing_user_hit_in_last_chunk_is_returned(monkeypatch):
    ids = list(range(1, _TYPING_ID_CHUNK_SIZE * 3 + 1))
    db = _RecordingDB({ids[-1]})  # only the final id has a live DB row
    _patch(monkeypatch, ids, db)

    indicators = _Handler(db).get_typing_users(CHANNEL)

    assert [ind.user_id for ind in indicators] == [ids[-1]]
    calls = _in_calls(db)
    assert len(calls) == 3
    assert ids[-1] in calls[-1][1]
