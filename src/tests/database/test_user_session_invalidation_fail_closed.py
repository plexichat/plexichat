"""REGRESSION: user-session cache invalidation is fail-closed on broker delete.

``invalidate_user_sessions`` used to drop local L1 copies and report a
positive removal count even when Valkey refused every DELETE/SREM, leaving the
``session:<sid>`` payloads and ``user_sessions`` index live for sibling
workers. These tests drive it with an in-process stub client and assert the
broker teardown runs first and a broker failure yields ``0`` with local state
intact. No real Valkey server, sleeps or network are involved.
"""

from __future__ import annotations

import pytest

import src.core.database.cache.session as session_cache
from src.core.database.cache import operations
from src.core.database.cache.base import _mem_cache, mem_cache_get, mem_cache_set

pytestmark = pytest.mark.unit


class _StubClient:
    """Minimal in-process Valkey stand-in recording teardown traffic."""

    def __init__(self, data, fail_delete=False):
        self.data = {k: set(v) if isinstance(v, set) else v for k, v in data.items()}
        self.fail_delete = fail_delete
        self.fail_on_call = None  # 1-based delete call index to fail, if set
        self.delete_calls = []
        self.srem_calls = []

    def smembers(self, key):
        return set(self.data.get(key, set()))

    def exists(self, key):
        return int(key in self.data)

    def srem(self, key, *values):
        self.srem_calls.append((key, values))
        members = self.data.get(key, set())
        for value in values:
            members.discard(value)
        return len(values)

    def delete(self, *keys):
        if self.fail_delete or (
            self.fail_on_call is not None
            and len(self.delete_calls) + 1 == self.fail_on_call
        ):
            raise session_cache.ValkeyOperationError("broker unavailable")
        self.delete_calls.append(tuple(keys))
        removed = 0
        for key in keys:
            if key in self.data:
                del self.data[key]
                removed += 1
        return removed


def _wire(monkeypatch, client, available=True):
    monkeypatch.setattr(session_cache, "get_client", lambda: client)
    monkeypatch.setattr(session_cache, "is_available", lambda: available)


def test_broker_delete_failure_reports_zero_and_keeps_local(monkeypatch):
    client = _StubClient(
        {"user_sessions:9101": {"s-9101"}, "session:s-9101": {"user_id": 9101}},
        fail_delete=True,
    )
    _wire(monkeypatch, client)
    mem_cache_set("session:s-9101", {"user_id": 9101, "v": "live"}, 60)

    assert session_cache.invalidate_user_sessions(9101) == 0

    # Nothing was actually removed from either tier.
    assert "session:s-9101" in client.data
    assert "user_sessions:9101" in client.data
    assert mem_cache_get("session:s-9101") is not None
    # Shared teardown was attempted before any local eviction decision.
    assert client.delete_calls == []


def test_successful_broker_teardown_drops_local_and_reports_count(monkeypatch):
    client = _StubClient(
        {"user_sessions:9102": {"s-9102"}, "session:s-9102": {"user_id": 9102}},
    )
    _wire(monkeypatch, client)
    mem_cache_set("session:s-9102", {"user_id": 9102, "v": "live"}, 60)

    # One session, one count: the L1 entry is the mirror cache_set writes
    # behind the shared payload, so counting both tiers would report a single
    # logout as two invalidated sessions.
    assert session_cache.invalidate_user_sessions(9102) == 1
    assert ("session:s-9102", "user_sessions:9102") in client.delete_calls
    assert "session:s-9102" not in client.data
    assert "user_sessions:9102" not in client.data
    assert mem_cache_get("session:s-9102") is None
    # No post-local-drop SREM: the whole index was deleted authoritatively.
    assert client.srem_calls == []


def test_partially_landed_teardown_drops_only_landed_local_state(monkeypatch):
    # Bounded chunks: the first DEL chunk lands, the second fails. The
    # landed sessions' shared payloads are gone for good, so their local
    # L1/provenance must be dropped even though the batch reports 0 --
    # otherwise a local-only L1 copy (no shared-backed mark to trigger the
    # definitive-miss eviction in cache_get) keeps serving a revoked
    # session. The failed chunk keeps L1 so a retry can finish, and the
    # successful retry must not leave stale provenance behind.
    monkeypatch.setattr(session_cache, "_USER_SESSION_DELETE_BATCH", 2)
    client = _StubClient(
        {
            "user_sessions:9201": {"s-9201-1", "s-9201-2", "s-9201-3"},
            "session:s-9201-1": {"user_id": 9201},
            "session:s-9201-2": {"user_id": 9201},
            "session:s-9201-3": {"user_id": 9201},
        }
    )
    client.fail_on_call = 2
    _wire(monkeypatch, client)
    _mem_cache.clear()
    for sid in ("s-9201-1", "s-9201-2", "s-9201-3"):
        mem_cache_set(f"session:{sid}", {"user_id": 9201, "v": "live"}, 60)
    # s-1 carries an earlier shared-backed mark; s-2 is local-only in L1.
    operations._mark_shared_backed("session:s-9201-1")
    operations._mark_shared_backed("session:s-9201-3")

    assert session_cache.invalidate_user_sessions(9201) == 0

    assert "session:s-9201-1" not in client.data
    assert "session:s-9201-2" not in client.data
    assert "session:s-9201-3" in client.data
    assert "user_sessions:9201" in client.data
    # Landed chunk: provenance and L1 dropped locally too.
    assert mem_cache_get("session:s-9201-1") is None
    assert not operations._is_shared_backed("session:s-9201-1")
    assert mem_cache_get("session:s-9201-2") is None
    # Failed chunk: shared copy and local ownership both retained.
    assert mem_cache_get("session:s-9201-3") is not None
    assert operations._is_shared_backed("session:s-9201-3")

    # A retry now completes the invalidation and clears provenance.
    client.fail_on_call = None
    assert session_cache.invalidate_user_sessions(9201) == 1
    assert client.data == {}
    assert mem_cache_get("session:s-9201-3") is None
    assert not operations._is_shared_backed("session:s-9201-3")


def test_successful_teardown_drops_landed_l1_by_key_not_payload_shape(monkeypatch):
    # The shared payloads for exactly these keys were deleted by the bulk
    # teardown, so their local copies must go by key. The post-teardown
    # memory sweep instead re-derives ownership from the payload
    # (dict + matching user_id): an L1 copy whose payload does not pass
    # that sniff (user_id stored in string form, or a non-dict legacy
    # value) survived a *successful* teardown with its provenance
    # already cleared -- a local-only copy of a revoked session, served
    # indefinitely through the legacy cache_get fall-through.
    client = _StubClient(
        {
            "user_sessions:9301": {"s-9301-1", "s-9301-2"},
            "session:s-9301-1": {"user_id": 9301},
            "session:s-9301-2": {"user_id": 9301},
        }
    )
    _wire(monkeypatch, client)
    _mem_cache.clear()
    mem_cache_set("session:s-9301-1", {"user_id": "9301", "v": "live"}, 60)
    mem_cache_set("session:s-9301-2", "live", 60)
    operations._mark_shared_backed("session:s-9301-1")
    operations._mark_shared_backed("session:s-9301-2")

    assert session_cache.invalidate_user_sessions(9301) == 2

    assert client.data == {}
    assert mem_cache_get("session:s-9301-1") is None
    assert mem_cache_get("session:s-9301-2") is None
    assert not operations._is_shared_backed("session:s-9301-1")
    assert not operations._is_shared_backed("session:s-9301-2")


def test_no_shared_tier_evicts_string_form_owner_and_clears_provenance(monkeypatch):
    # With no shared tier the memory sweep is the ONLY teardown: it
    # re-derives ownership from the payload, so its strict int equality
    # let a session whose stored ``user_id`` is in string form (the same
    # legacy shape the landed-key fix covers for indexed sessions)
    # survive a logout-everywhere locally -- still served through the
    # legacy cache_get fall-through -- and kept any stale shared-backed
    # mark. Canonical comparison must evict it (and only its owner's).
    client = _StubClient({})
    _wire(monkeypatch, client, available=False)
    _mem_cache.clear()
    mem_cache_set("session:s-9401-1", {"user_id": "9401", "v": "live"}, 60)
    mem_cache_set("session:s-9401-2", {"user_id": 9401, "v": "live"}, 60)
    mem_cache_set("session:s-9402-1", {"user_id": "9402", "v": "live"}, 60)
    operations._mark_shared_backed("session:s-9401-1")

    assert session_cache.invalidate_user_sessions(9401) == 2

    assert mem_cache_get("session:s-9401-1") is None
    assert mem_cache_get("session:s-9401-2") is None
    assert not operations._is_shared_backed("session:s-9401-1")
    # Another user's string-form entry is not swept.
    assert mem_cache_get("session:s-9402-1") is not None


def test_broker_sweep_evicts_local_only_string_form_owner(monkeypatch):
    # Broker-success path: landed keys are dropped by key, but a
    # local-only session never in the deleted index set (index add
    # failed after the local write, or its shared payload expired and
    # the index pruned it as stale) is left to the caller sweep alone.
    # A string-form owner there survived with its provenance mark, ready
    # to serve the revoked session from L1. The sweep must canonicalise.
    client = _StubClient(
        {
            "user_sessions:9501": {"s-9501-1"},
            "session:s-9501-1": {"user_id": 9501},
        }
    )
    _wire(monkeypatch, client)
    _mem_cache.clear()
    mem_cache_set("session:s-9501-1", {"user_id": 9501, "v": "live"}, 60)
    mem_cache_set("session:s-9501-2", {"user_id": "9501", "v": "live"}, 60)
    mem_cache_set("session:s-9502-1", {"user_id": "9502", "v": "live"}, 60)
    operations._mark_shared_backed("session:s-9501-2")

    # Only the indexed shared session counts; the local-only mirror is
    # evicted by the sweep without inflating the total.
    assert session_cache.invalidate_user_sessions(9501) == 1

    assert client.data == {}
    assert mem_cache_get("session:s-9501-1") is None
    assert mem_cache_get("session:s-9501-2") is None
    assert not operations._is_shared_backed("session:s-9501-2")
    assert mem_cache_get("session:s-9502-1") is not None


def test_no_shared_tier_still_evicts_local(monkeypatch):
    client = _StubClient({})
    _wire(monkeypatch, client, available=False)
    mem_cache_set("session:s-9103", {"user_id": 9103, "v": "live"}, 60)

    assert session_cache.invalidate_user_sessions(9103) == 1
    assert mem_cache_get("session:s-9103") is None
    assert client.delete_calls == []


def test_no_shared_tier_bool_float_owners_are_never_swept(monkeypatch):
    # The local sweep canonicalises both sides via ``_glob_safe_id``: a
    # bool target must not alias user 1 and a float target must not
    # truncate onto a real owner, and stored bool/float owners must
    # never match a genuine int target -- while the int/string twins
    # of the real owner still sweep.
    client = _StubClient({})
    _wire(monkeypatch, client, available=False)
    _mem_cache.clear()
    mem_cache_set("session:s-bool", {"user_id": True, "v": "live"}, 60)
    mem_cache_set("session:s-float", {"user_id": 9401.0, "v": "live"}, 60)
    mem_cache_set("session:s-plain", {"user_id": 9401, "v": "live"}, 60)
    mem_cache_set("session:s-twin", {"user_id": "9401", "v": "live"}, 60)

    assert session_cache.invalidate_user_sessions(True) == 0
    assert session_cache.invalidate_user_sessions(9401.9) == 0
    assert session_cache.invalidate_user_sessions(9401.0) == 0
    for key in (
        "session:s-bool",
        "session:s-float",
        "session:s-plain",
        "session:s-twin",
    ):
        assert mem_cache_get(key) is not None

    assert session_cache.invalidate_user_sessions(9401) == 2

    assert mem_cache_get("session:s-plain") is None
    assert mem_cache_get("session:s-twin") is None
    assert mem_cache_get("session:s-bool") is not None
    assert mem_cache_get("session:s-float") is not None
