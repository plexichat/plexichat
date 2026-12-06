"""The guild hint is normalized once per channel-audience resolution.

``resolve_channel_event_recipients`` derives the canonical guild scope from the
caller's hint twice: once to select the RBAC epoch and once to key the recipient
cache. That repeated the strict ``_coerce_scope_id`` check (bool and
non-coercible values become ``None``) on a per-event hot path. These tests pin
that the check now runs once, that both consumers see the same canonical value,
and that the strict fail-closed semantics are unchanged.
"""

import sys
import types

import pytest

import src.core.events.gateway_emit as ge

CHANNEL = 333
GUILD_HINT = 777
CHANNEL_SERVER = 222
ACTOR = 1
EXPECTED = [2, 3, 4]


class _Servers:
    def __init__(self):
        self.channel_calls = 0
        self.member_calls = 0
        self.perm_calls = 0

    def get_channel(self, channel_id, user_id):
        self.channel_calls += 1
        return type("_Channel", (), {"server_id": CHANNEL_SERVER})()

    def get_member_user_ids(self, server_id):
        self.member_calls += 1
        return [ACTOR, 2, 3, 4, 5]

    def has_permission(self, uid, sid, permission, cid):
        self.perm_calls += 1
        return uid in {2, 3, 4}


class _Messaging:
    def get_manager(self):
        return self

    def get_participant_ids(self, channel_id):
        return [ACTOR, 2, 3]


class _RecordingCache:
    """Delegate to the real cache while recording the key parts used."""

    def __init__(self, inner):
        self.inner = inner
        self.keys = []

    def get(self, parts):
        self.keys.append(parts)
        return self.inner.get(parts)

    def put(self, parts, value):
        self.inner.put(parts, value)


@pytest.fixture(autouse=True)
def _stub_api(monkeypatch):
    """Isolate the resolver from the (slow, route-heavy) src.api package."""
    api_stub = types.ModuleType("src.api")
    # ``import src.api as api`` binds the parent package attribute first, so
    # replacing ``sys.modules`` alone is not enough once any other test module
    # in the process has imported the real API; the stub must own both.
    monkeypatch.setitem(sys.modules, "src.api", api_stub)
    monkeypatch.setattr(sys.modules["src"], "api", api_stub, raising=False)
    return api_stub


def _wire(monkeypatch, *, servers, messaging=None):
    from src.core import threads

    monkeypatch.setattr(threads, "is_setup", lambda: False)
    api_stub = sys.modules["src.api"]
    monkeypatch.setattr(api_stub, "get_servers", lambda: servers, raising=False)
    monkeypatch.setattr(api_stub, "get_messaging", lambda: messaging, raising=False)
    monkeypatch.setattr(api_stub, "get_relationships", lambda: None, raising=False)
    ge.clear_channel_recipient_cache()


def _count_coercions(monkeypatch):
    original = ge._coerce_scope_id
    calls = []

    def counting(value):
        calls.append(value)
        return original(value)

    monkeypatch.setattr(ge, "_coerce_scope_id", counting)
    return calls


def test_guild_hint_is_coerced_once_and_reused(monkeypatch):
    servers = _Servers()
    _wire(monkeypatch, servers=servers)
    calls = _count_coercions(monkeypatch)
    cache = _RecordingCache(ge._channel_recipient_cache)
    monkeypatch.setattr(ge, "_channel_recipient_cache", cache)

    got = ge.resolve_channel_event_recipients(
        CHANNEL, guild_id=GUILD_HINT, actor_id=ACTOR
    )

    assert got == EXPECTED
    # The hint is coerced for the RBAC scope, not again for the cache key.
    assert calls.count(GUILD_HINT) == 1
    assert cache.keys[0][1] == GUILD_HINT
    # Non-vacuous: the key's guild part is the canonicalized integer value.
    assert type(cache.keys[0][1]) is int


def test_bool_guild_hint_keeps_strict_fail_closed_value(monkeypatch):
    _wire(monkeypatch, servers=None, messaging=_Messaging())
    calls = _count_coercions(monkeypatch)
    cache = _RecordingCache(ge._channel_recipient_cache)
    monkeypatch.setattr(ge, "_channel_recipient_cache", cache)

    got = ge.resolve_channel_event_recipients(CHANNEL, guild_id=True, actor_id=ACTOR)

    assert got == [2, 3]
    assert sum(type(v) is bool for v in calls) == 1
    # bool is never a scope; the key carries the same None the strict guard
    # returned when the check ran twice.
    assert cache.keys[0][1] is None
