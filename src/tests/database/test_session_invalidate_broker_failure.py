"""Single-session invalidation is fail-closed on the shared teardown.

``invalidate_session`` used to ignore ``cache_delete``'s return value: on a
broker DELETE error the ``session:<sid>`` payload stayed live in Valkey, yet
the worker still SREM'd the ``user_sessions`` index member and returned True.
A sibling worker could then rehydrate a session the caller had already
revoked. The shared teardown now runs first, the registry member is dropped
only once the payload delete succeeded, and a broker failure reports no
invalidation. All stubs are in-process -- no real Valkey and no sleeps.
"""

import pytest

from src.core.database.cache import operations, session as session_cache
from src.core.database.cache.base import _mem_cache, mem_cache_get, mem_cache_set
from src.core.database.valkey_client import ValkeyOperationError

pytestmark = pytest.mark.unit

SID = "s-7001"
UID = 7001
PAYLOAD_KEY = f"session:{SID}"
INDEX_KEY = f"user_sessions:{UID}"


class _StubBroker:
    """In-process Valkey stand-in with independently fail-able teardown steps."""

    def __init__(self, payload_ok=True, srem_ok=True):
        self.payload_ok = payload_ok
        self.srem_ok = srem_ok
        self.store = {PAYLOAD_KEY: {"user_id": UID}, INDEX_KEY: {SID}}
        self.delete_calls = []
        self.srem_calls = []
        self.local_at_delete = []

    def delete(self, *keys):
        self.delete_calls.append(tuple(keys))
        # Local L1 must still be held when the authoritative DELETE runs.
        self.local_at_delete.append(mem_cache_get(PAYLOAD_KEY) is not None)
        if not self.payload_ok:
            raise ValkeyOperationError("broker unavailable")
        removed = 0
        for key in keys:
            if key in self.store:
                del self.store[key]
                removed += 1
        return removed

    def srem(self, key, *values):
        self.srem_calls.append((key, values))
        if not self.srem_ok:
            raise ValkeyOperationError("broker unavailable")
        members = self.store.get(key, set())
        for value in values:
            members.discard(value)
        return len(values)

    def get(self, key):
        return self.store.get(key)

    def get_json(self, key):
        return self.store.get(key)


@pytest.fixture(autouse=True)
def _wire(monkeypatch):
    broker = _StubBroker(payload_ok=False, srem_ok=True)
    monkeypatch.setattr(session_cache, "get_client", lambda: broker)
    monkeypatch.setattr(session_cache, "is_available", lambda: True)
    monkeypatch.setattr(operations, "get_client", lambda: broker)
    monkeypatch.setattr(operations, "is_available", lambda: True)
    _mem_cache.clear()
    mem_cache_set(PAYLOAD_KEY, {"user_id": UID}, 60)
    yield broker
    _mem_cache.clear()


def test_payload_delete_failure_keeps_index_and_local(_wire):
    broker = _wire

    assert session_cache.invalidate_session(SID, UID) is False

    # Authoritative delete was attempted while local L1 was still held.
    assert broker.delete_calls == [(PAYLOAD_KEY,)]
    assert broker.local_at_delete == [True]
    # Registry membership was NOT dropped: the payload is still live.
    assert broker.srem_calls == []
    assert PAYLOAD_KEY in broker.store
    assert SID in broker.store[INDEX_KEY]
    assert mem_cache_get(PAYLOAD_KEY) is not None


def test_successful_retry_drops_index_and_local(_wire):
    broker = _wire
    assert session_cache.invalidate_session(SID, UID) is False

    broker.payload_ok = True
    assert session_cache.invalidate_session(SID, UID) is True

    assert broker.delete_calls == [(PAYLOAD_KEY,), (PAYLOAD_KEY,)]
    assert broker.srem_calls == [(INDEX_KEY, (SID,))]
    assert PAYLOAD_KEY not in broker.store
    assert SID not in broker.store[INDEX_KEY]
    assert mem_cache_get(PAYLOAD_KEY) is None
    assert broker.local_at_delete == [True, True]


def test_index_broker_failure_reports_no_invalidation(_wire):
    broker = _wire
    broker.payload_ok = True
    broker.srem_ok = False

    assert session_cache.invalidate_session(SID, UID) is False

    assert broker.delete_calls == [(PAYLOAD_KEY,)]
    assert broker.srem_calls == [(INDEX_KEY, (SID,))]
    assert SID in broker.store[INDEX_KEY]


def test_no_user_id_skips_index_and_succeeds_on_payload_delete(_wire):
    broker = _wire
    broker.payload_ok = True

    assert session_cache.invalidate_session(SID) is True
    assert broker.delete_calls == [(PAYLOAD_KEY,)]
    assert broker.srem_calls == []
    assert PAYLOAD_KEY not in broker.store
    assert mem_cache_get(PAYLOAD_KEY) is None
