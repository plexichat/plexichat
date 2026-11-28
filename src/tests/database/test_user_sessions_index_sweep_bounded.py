"""PERF regression: the shared session-index revalidation sweep is O(bounded).

``_live_user_session_ids`` runs on every ``cache_session`` write and on every
``invalidate_user_sessions`` call. The ``user_sessions:<uid>`` SET is shared by
every worker; a sibling that wrote it before the index cap (or that writes it
directly) can leave far more members than the local write-time bound. Before
this fix the sweep read the whole SET into memory, probed every member with
EXISTS, and packed every stale id into one SREM -- O(all members) plus an
oversized broker command on every call.

Entirely in-process: a tiny stub records the three commands the sweep uses.
No real Valkey, no sleeps, no wall-clock waits.
"""

import pytest

from src.core.database.cache import session as session_cache

pytestmark = pytest.mark.unit


class _RecordingClient:
    """Serve SET reads from a set; record EXISTS probes and SREM payloads."""

    def __init__(self, members, live=()):
        self.members = set(members)
        self.live = set(live)
        self.exists_calls = []
        self.srem_calls = []

    def smembers(self, key):
        return set(self.members)

    def exists(self, key):
        self.exists_calls.append(key)
        return key[len("session:") :] in self.live

    def srem(self, key, *values):
        self.srem_calls.append(tuple(values))
        for value in values:
            self.members.discard(value)
        return len(values)


def _names(n):
    return [f"s-{i:04d}" for i in range(n)]


def test_inspection_capped_and_uninspected_members_preserved(monkeypatch):
    monkeypatch.setattr(session_cache, "_MAX_USER_SESSION_INDEX_INSPECT", 8)
    members = _names(50)
    client = _RecordingClient(members, live=set(members[::2]))

    result = session_cache._live_user_session_ids(client, 7)

    assert len(client.exists_calls) == 8, (
        "revalidation probed every member instead of a bounded prefix"
    )
    assert result[:4] == members[0:8:2]
    assert result[4:] == members[8:], (
        "members past the inspection cap must stay presumed-live"
    )
    assert sum(len(chunk) for chunk in client.srem_calls) == 4


def test_stale_ids_are_sremd_in_bounded_chunks(monkeypatch):
    monkeypatch.setattr(session_cache, "_MAX_USER_SESSION_INDEX_INSPECT", 250)
    monkeypatch.setattr(session_cache, "_USER_SESSION_INDEX_SREM_CHUNK", 100)
    client = _RecordingClient(_names(250), live=())

    result = session_cache._live_user_session_ids(client, 7)

    assert result == []
    assert [len(chunk) for chunk in client.srem_calls] == [100, 100, 50]
    assert all(len(chunk) <= 100 for chunk in client.srem_calls)
    assert len(client.exists_calls) == 250
