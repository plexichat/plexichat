"""MULTI-NODE regression: the shared session-index membership write is atomic.

``cache_session`` used to mutate ``user_sessions:<uid>`` with a non-atomic
read-then-write: SMEMBERS + EXISTS per member, a Python-side cap decision, then
SADD and EXPIRE as separate commands. Two gateway workers caching sessions for
the same user both read the pre-add SET and both SADDed, so the hard cap was
exceeded by the number of racing workers. The write now runs one short Lua
script that prunes stale members, enforces the cap, adds the new member and
refreshes the TTL atomically.

Entirely in-process: a stub Valkey client models the script atomically and
records every command. No real Valkey, no sleeps, no wall-clock waits.
"""

from __future__ import annotations

import pytest

from src.core.database.cache import session as session_cache
from src.core.database.cache.base import _mem_cache

pytestmark = pytest.mark.unit


class _AtomicIndexClient:
    """Stub that applies the index script atomically and logs every command."""

    def __init__(self):
        self.members: set = set()
        self.live_payloads: set = set()
        self.ttl = None
        self.calls: list = []
        self.before_eval = None
        self.fail_eval = False

    @staticmethod
    def _text(value):
        return value.decode() if isinstance(value, (bytes, bytearray)) else str(value)

    def eval_lua(self, script, keys=None, args=None):
        self.calls.append("eval_lua")
        if self.fail_eval:
            raise session_cache.ValkeyOperationError("broker down")
        # Optional hook: run another worker's complete write mid-call. Because
        # the script is atomic, the outer call sees the sibling's finished
        # state rather than a stale pre-add snapshot.
        hook, self.before_eval = self.before_eval, None
        if hook is not None:
            hook()

        incoming = self._text(args[0])
        cap = int(args[1])
        inspect_cap = int(args[2])
        ttl = int(args[3])
        prefix = self._text(args[4])

        members = list(self.members)
        live = []
        for position, sid in enumerate(members):
            if position >= inspect_cap:
                live.append(sid)  # uninspected -> presumed live
            elif prefix + "session:" + sid in self.live_payloads:
                live.append(sid)
            else:
                self.members.discard(sid)  # expired/evicted payload

        self.members.add(incoming)
        surplus = len(self.members) - cap
        for sid in live:
            if surplus <= 0:
                break
            if sid != incoming and sid in self.members:
                self.members.discard(sid)
                surplus -= 1
        self.ttl = ttl
        return 1

    # Legacy surface: the atomic path must never issue these commands.
    def smembers(self, key):
        self.calls.append("smembers")
        return set(self.members)

    def sadd(self, key, *values):
        self.calls.append("sadd")
        if self.fail_eval:
            raise session_cache.ValkeyOperationError("broker down")
        self.members.update(values)
        return len(values)

    def srem(self, key, *values):
        self.calls.append("srem")
        for value in values:
            self.members.discard(value)
        return len(values)

    def exists(self, key):
        self.calls.append("exists")
        return int(key in self.live_payloads)

    def expire(self, key, ttl):
        self.calls.append("expire")
        self.ttl = int(ttl)
        return True


def _wire(monkeypatch, client):
    _mem_cache.clear()

    def _cache_set(key, value, ttl=None):
        client.live_payloads.add(key)
        return True

    monkeypatch.setattr(session_cache, "cache_set", _cache_set)
    monkeypatch.setattr(session_cache, "get_client", lambda: client)
    monkeypatch.setattr(session_cache, "is_available", lambda: True)


def test_index_write_is_one_atomic_script(monkeypatch):
    client = _AtomicIndexClient()
    _wire(monkeypatch, client)

    assert session_cache.cache_session("s-1", user_id=7, data={}) is True

    # One EVAL carries prune + cap + SADD + EXPIRE: no separate SMEMBERS/EXISTS
    # /SREM/SADD/EXPIRE read-then-write sequence remains.
    assert client.calls == ["eval_lua"]
    assert client.members == {"s-1"}
    assert client.ttl > 0


def test_interleaved_writers_cannot_overshoot_hard_cap(monkeypatch):
    client = _AtomicIndexClient()
    _wire(monkeypatch, client)
    monkeypatch.setattr(session_cache, "_MAX_USER_SESSION_INDEX_MEMBERS", 3)
    client.members = {"s-0", "s-1"}
    client.live_payloads.update({"session:s-0", "session:s-1"})

    def sibling_writer():
        assert session_cache.cache_session("s-B", user_id=7, data={}) is True

    client.before_eval = sibling_writer

    assert session_cache.cache_session("s-A", user_id=7, data={}) is True

    # Both registrations were accepted atomically and exactly one surplus
    # member was evicted: two stale pre-add snapshots would have let both
    # writers add past the cap, leaving four members here.
    assert client.calls.count("eval_lua") == 2
    assert "s-A" in client.members
    assert len(client.members) == 3
    assert client.members <= {"s-0", "s-1", "s-A", "s-B"}
    assert client.ttl > 0


def test_script_prunes_expired_members_and_keeps_cap(monkeypatch):
    client = _AtomicIndexClient()
    _wire(monkeypatch, client)
    monkeypatch.setattr(session_cache, "_MAX_USER_SESSION_INDEX_MEMBERS", 4)
    client.members = {"gone-1", "gone-2", "live-1"}
    client.live_payloads.add("session:live-1")

    assert session_cache.cache_session("fresh", user_id=3, data={}) is True

    assert client.members == {"live-1", "fresh"}
    assert len(client.members) <= 4
    assert client.ttl > 0


def test_broker_failure_is_fail_closed(monkeypatch):
    client = _AtomicIndexClient()
    _wire(monkeypatch, client)
    client.fail_eval = True  # script rejected AND legacy SADD fails

    assert session_cache.cache_session("s-fail", user_id=9, data={}) is False
    assert "s-fail" not in client.members
    # No trailing legacy writes after the failed script either.
    assert client.calls == ["eval_lua"]


def test_helper_tri_state_distinguishes_script_failure_from_no_surface():
    add = session_cache._add_user_session_index_member_atomic

    failing = _AtomicIndexClient()
    failing.fail_eval = True
    assert add(failing, 7, "s-1", 60) is None

    class _NoScriptClient(_AtomicIndexClient):
        eval_lua = None

    assert add(_NoScriptClient(), 7, "s-1", 60) is False

    ok = _AtomicIndexClient()
    assert add(ok, 7, "s-1", 60) is True
    assert ok.calls == ["eval_lua"]


def test_failed_script_leaves_index_untouched_even_if_legacy_would_succeed(
    monkeypatch,
):
    """Regression: a failed atomic add must not fall back to the trailing
    non-atomic prune/cap/SADD/EXPIRE on the same shared key.

    The legacy fallback decides surplus from an SMEMBERS snapshot taken
    after the failure: a sibling's fresh member landing in that gap could
    be SREM'd as surplus (and stale members pruned on stale evidence). The
    pre-existing broker-failure test could not catch this because its fake
    also failed SADD. Here only EVAL fails; every legacy command would
    succeed -- and none may run.
    """
    client = _AtomicIndexClient()
    _wire(monkeypatch, client)
    monkeypatch.setattr(session_cache, "_MAX_USER_SESSION_INDEX_MEMBERS", 2)
    client.members = {"s-0", "s-1"}
    client.live_payloads.update({"session:s-0", "session:s-1"})
    client.fail_eval = True  # only the script fails

    def _working_sadd(key, *values):
        client.calls.append("sadd")
        client.members.update(values)
        return len(values)

    client.sadd = _working_sadd  # legacy surface would succeed if called

    assert session_cache.cache_session("s-fail", user_id=9, data={}) is False

    assert client.calls == ["eval_lua"]
    assert client.members == {"s-0", "s-1"}
    assert client.ttl is None


def test_no_script_surface_keeps_legacy_fallback(monkeypatch):
    class _NoScriptClient(_AtomicIndexClient):
        eval_lua = None

    client = _NoScriptClient()
    _wire(monkeypatch, client)
    client.members = {"s-0"}
    client.live_payloads.add("session:s-0")

    assert session_cache.cache_session("s-new", user_id=7, data={}) is True

    assert "eval_lua" not in client.calls
    assert "sadd" in client.calls
    assert client.members == {"s-0", "s-new"}
    assert client.ttl > 0
