"""Regression: the shared ``user_sessions:<uid>`` invalidation SET must stay
bounded when session payloads vanish via TTL/eviction or a worker dies.

Entirely in-process: a minimal fake of the GLIDE sync surface backs a real
ValkeyClient wrapper. No real Valkey, no sleeps, no wall-clock waiting.
"""

import pytest

from src.core.database.cache import operations, session
from src.core.database.cache.base import _mem_cache
from src.core.database.valkey_client import ValkeyClient


class _FakeGlide:
    """Minimal GLIDE-sync surface used by ValkeyClient in this test."""

    def __init__(self):
        self.data = {}
        self.expiry = {}

    @staticmethod
    def _k(key):
        return key.decode() if isinstance(key, bytes) else str(key)

    @staticmethod
    def _b(value):
        return value if isinstance(value, bytes) else str(value).encode()

    def set(
        self, key, value, conditional_set=None, expiry=None, return_old_value=False
    ):
        import glide_sync

        k = self._k(key)
        if (
            conditional_set is glide_sync.ConditionalChange.ONLY_IF_DOES_NOT_EXIST
            and k in self.data
        ):
            return None
        if (
            conditional_set is glide_sync.ConditionalChange.ONLY_IF_EXISTS
            and k not in self.data
        ):
            return None
        self.data[k] = self._b(value)
        if expiry is not None:
            secs = float(expiry.value)
            if expiry.expiry_type == glide_sync.ExpiryType.MILLSEC:
                secs /= 1000.0
            self.expiry[k] = secs
        return b"OK"

    def get(self, key, buffer=None):
        return self.data.get(self._k(key))

    def delete(self, keys):
        count = 0
        for raw in keys:
            k = self._k(raw)
            if k in self.data:
                del self.data[k]
                self.expiry.pop(k, None)
                count += 1
        return count

    def exists(self, keys):
        return sum(self._k(raw) in self.data for raw in keys)

    def sadd(self, key, members):
        target = self.data.setdefault(self._k(key), set())
        before = len(target)
        target.update(self._b(m) for m in members)
        return len(target) - before

    def srem(self, key, members):
        target = self.data.get(self._k(key))
        if target is None:
            return 0
        before = len(target)
        for raw in members:
            target.discard(self._b(raw))
        return before - len(target)

    def smembers(self, key):
        return set(self.data.get(self._k(key), ()))

    def expire(self, key, seconds, option=None):
        k = self._k(key)
        if k in self.data:
            self.expiry[k] = float(seconds)
            return True
        return False

    def ttl(self, key):
        k = self._k(key)
        if k not in self.data:
            return -2
        if k not in self.expiry:
            return -1
        return int(self.expiry[k])

    def invoke_script(self, script, keys=None, args=None):
        # Emulate the user-session-index Lua script atomically (the only
        # EVAL this fixture's paths issue): prune stale, SADD, cap, EXPIRE.
        # Without this the real wrapper's eval_lua fails on a missing
        # invoke_script and the write silently degraded to the legacy
        # fallback -- a failure mode production code must no longer take
        # after a script failure, so the fake must model a working script.
        def _t(value):
            return (
                value.decode() if isinstance(value, (bytes, bytearray)) else str(value)
            )

        index = self._k((keys or [])[0])
        incoming, cap, inspect_cap, ttl, prefix = (_t(a) for a in args)
        cap = int(cap)
        inspect_cap = int(inspect_cap)
        members = {_t(m) for m in self.data.get(index, ())}
        live = []
        for position, sid in enumerate(sorted(members)):
            if position < inspect_cap and prefix + "session:" + sid not in self.data:
                members.discard(sid)  # stale: payload expired/evicted
            else:
                live.append(sid)
        members.add(incoming)
        surplus = len(members) - cap
        for sid in live:
            if surplus <= 0:
                break
            if sid != incoming and sid in members:
                members.discard(sid)
                surplus -= 1
        self.data[index] = {self._b(m) for m in members}
        self.expiry[index] = float(ttl)
        return 1


@pytest.fixture
def wired_client(monkeypatch):
    _mem_cache.clear()
    client = ValkeyClient()
    client._client = _FakeGlide()
    client._connected = True
    client.enabled = True
    client.key_prefix = "test:"
    for module in (session, operations):
        monkeypatch.setattr(module, "get_client", lambda c=client: c)
        monkeypatch.setattr(module, "is_available", lambda: True)
    yield client, client._client
    _mem_cache.clear()


def test_expired_payload_members_are_pruned_on_next_write(wired_client):
    client, _fake = wired_client
    for i in range(5):
        assert session.cache_session(f"sess-{i}", user_id=7, data={}) is True
    index = "user_sessions:7"
    assert len(client.smembers(index)) == 5

    # Simulate TTL expiry / eviction / a crashed worker: remove the payloads
    # directly, leaving their shared-index members behind.
    assert client.delete(*[f"session:sess-{i}" for i in range(5)]) == 5
    assert len(client.smembers(index)) == 5

    session.cache_session("sess-live", user_id=7, data={})
    members = client.smembers(index)
    assert "sess-live" in members
    assert len(members) == 1


def test_index_membership_is_hard_capped(wired_client, monkeypatch):
    client, _fake = wired_client
    monkeypatch.setattr(session, "_MAX_USER_SESSION_INDEX_MEMBERS", 4)
    for i in range(25):
        session.cache_session(f"cap-{i}", user_id=9, data={})
    members = client.smembers("user_sessions:9")
    assert len(members) <= 4
    assert "cap-24" in members


def test_index_carries_safety_ttl(wired_client):
    client, _fake = wired_client
    session.cache_session("ttl-1", user_id=11, data={})
    assert client.ttl("user_sessions:11") > 0


def test_invalidate_counts_only_live_members(wired_client):
    client, _fake = wired_client
    session.cache_session("live", user_id=13, data={})
    session.cache_session("gone", user_id=13, data={})
    client.delete("session:gone")

    assert session.invalidate_user_sessions(13) == 1
