"""Focus keys must be torn down on OFFLINE so a lagging worker cannot revive them.

``presence:focus:{user_id}`` carries a TTL that is refreshed by every focus
SET and is otherwise only released by an explicit ``channel_id=None``. In a
multi-worker deployment a stale/lagging focus frame on a sibling worker can
re-SET + EXPIRE that key after the user has already gone OFFLINE, recreating
hour-long notification-suppression state for a user who is no longer present.
The OFFLINE transition now deletes the focus key in the same Valkey write that
removes the member from the online set.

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
        self.hashes = {}
        self.expiries = {}
        self.deletes = []

    def sadd(self, key, value):
        self.sets.setdefault(key, set()).add(str(value))

    def srem(self, key, value):
        self.sets.setdefault(key, set()).discard(str(value))

    def expire(self, key, ttl):
        self.expiries[key] = ttl

    def hset(self, key, field, value):
        self.hashes.setdefault(key, {})[field] = str(value)

    def hgetall(self, key):
        return dict(self.hashes.get(key, {}))

    def delete(self, key):
        self.deletes.append(key)
        self.hashes.pop(key, None)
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


def test_offline_transition_deletes_focus_key(monkeypatch):
    fake = FakeValkey()
    pm = _install(monkeypatch, fake)
    uid = 42
    focus_key = f"presence:focus:{uid}"

    # A live focus entry whose TTL is refreshed by every focus SET.
    fake.hset(focus_key, "channel_id", "7")
    fake.hset(focus_key, "server_id", "3")
    fake.expire(focus_key, 3600)
    fake.sadd("presence:online_users", str(uid))
    assert fake.hgetall(focus_key)["channel_id"] == "7"

    pm._update_valkey_presence(uid, "offline")

    assert focus_key in fake.deletes
    assert fake.hgetall(focus_key) == {}
    assert str(uid) not in fake.sets.get("presence:online_users", set())


def test_online_transition_keeps_focus_key(monkeypatch):
    fake = FakeValkey()
    pm = _install(monkeypatch, fake)
    uid = 43
    focus_key = f"presence:focus:{uid}"
    fake.hset(focus_key, "channel_id", "9")
    fake.expire(focus_key, 3600)

    pm._update_valkey_presence(uid, "online")

    assert focus_key not in fake.deletes
    assert fake.hgetall(focus_key)["channel_id"] == "9"
    assert fake.expiries["presence:online_users"] > 0
