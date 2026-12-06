"""OFFLINE must drop the derived presence cache key, not just the focus key.

``presence:{user_id}`` caches the derived status text, custom status and
activity snapshot and is re-written with a fresh TTL by every status,
activity and heartbeat write. If it is left warm across an OFFLINE
transition, a delayed sibling frame can re-write it with a fresh TTL and
keep that derived state alive for a user who is no longer present. The
OFFLINE transition now deletes it in the same Valkey write that removes the
member from the online set.

Assertions are scalar/attribute-based; no real Valkey and no sleeps.
"""

import pytest

import src.core.presence.manager.status as status_module
from src.core.presence.manager.status import StatusMixin


pytestmark = pytest.mark.unit


class FakeValkey:
    """In-process Valkey double recording set membership and TTL writes."""

    def __init__(self):
        self.sets = {}
        self.strings = {}
        self.expiries = {}
        self.deletes = []

    def sadd(self, key, value):
        self.sets.setdefault(key, set()).add(str(value))

    def srem(self, key, value):
        self.sets.setdefault(key, set()).discard(str(value))

    def expire(self, key, ttl):
        self.expiries[key] = ttl

    def set_json(self, key, value, ttl=None):
        self.strings[key] = value
        self.expiries[key] = ttl

    def get_json(self, key):
        return self.strings.get(key)

    def hset(self, key, field, value):
        self.strings.setdefault(key, {})[field] = str(value)

    def hgetall(self, key):
        value = self.strings.get(key, {})
        return dict(value) if isinstance(value, dict) else {}

    def delete(self, key):
        self.deletes.append(key)
        self.strings.pop(key, None)
        self.sets.pop(key, None)
        self.expiries.pop(key, None)


class _Harness(StatusMixin):
    def __init__(self, client):
        self._client = client
        self._presence_timeout_ms = 300000

    def _get_timestamp(self):
        return 0

    def _validate_user(self, uid):
        return None


def _install(monkeypatch, fake):
    monkeypatch.setattr(status_module, "valkey_available", lambda: True)
    monkeypatch.setattr(status_module, "get_valkey_client", lambda: fake)
    return _Harness(fake)


def test_offline_transition_deletes_derived_presence_cache_key(monkeypatch):
    fake = FakeValkey()
    pm = _install(monkeypatch, fake)
    uid = 77
    key = f"presence:{uid}"
    fake.set_json(
        key,
        {
            "status": "online",
            "custom_status": {"text": "in a meeting", "emoji": None},
            "activity": {"name": "game"},
        },
        ttl=300,
    )
    fake.sadd("presence:online_users", str(uid))
    assert fake.get_json(key)["status"] == "online"

    pm._update_valkey_presence(uid, "offline")

    assert key in fake.deletes
    assert fake.get_json(key) is None
    assert str(uid) not in fake.sets.get("presence:online_users", set())


def test_online_transition_keeps_derived_presence_cache_key(monkeypatch):
    fake = FakeValkey()
    pm = _install(monkeypatch, fake)
    uid = 78
    key = f"presence:{uid}"
    fake.set_json(key, {"status": "online"}, ttl=300)

    pm._update_valkey_presence(uid, "online")

    assert key not in fake.deletes
    assert fake.get_json(key)["status"] == "online"
    assert fake.expiries["presence:online_users"] > 0
