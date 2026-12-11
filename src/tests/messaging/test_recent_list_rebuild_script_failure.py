"""Regression: a failed atomic recent-list rebuild must not fall back to
the trailing non-atomic DELETE + RPUSH.

``get_messages`` rebuilds ``msg:recent:{conversation}`` with one atomic Lua
script (DEL + RPUSH* + EXPIRE). The helper used to return ``False`` both
when the client had no script surface AND when the script itself failed,
so a script failure fell through to the legacy path: an unconditional
``DELETE`` followed by ``RPUSH`` of this worker's page. A sibling worker's
atomic rebuild landing in that gap would be deleted (and then replaced by
a stale, possibly partial page) -- the same trailing-delete race the
NodeIdLease release fix closed for Snowflake leases. The legacy fallback
is only sound when there is no script surface at all; a failed script
must leave the existing (sibling-owned) list untouched.

These tests drive the real ``get_messages`` caller with fake Valkey
clients, plus the helper's tri-state contract directly.
"""

from src.core.messaging.services.message import retrieval
from src.core.messaging.services.message.retrieval import RetrievalMixin


class _ScriptFailingClient:
    """Script surface exists, but EVAL always fails (e.g. broker hiccup)."""

    def __init__(self) -> None:
        self.delete_calls = []
        self.rpush_calls = []
        self.expire_calls = []
        self.eval_calls = 0

    def lrange(self, key, start, end):
        return []

    def llen(self, key):
        return 0

    def eval_lua(self, script, keys=None, args=None):
        self.eval_calls += 1
        raise RuntimeError("script transport failed")

    def delete(self, key):
        self.delete_calls.append(key)

    def rpush(self, key, *values):
        self.rpush_calls.append((key, values))

    def expire(self, key, ttl):
        self.expire_calls.append((key, ttl))


class _NoScriptClient:
    """Lightweight client with no eval_lua surface at all."""

    def __init__(self) -> None:
        self.delete_calls = []
        self.rpush_calls = []
        self.expire_calls = []

    def lrange(self, key, start, end):
        return []

    def llen(self, key):
        return 0

    def delete(self, key):
        self.delete_calls.append(key)

    def rpush(self, key, *values):
        self.rpush_calls.append((key, values))

    def expire(self, key, ttl):
        self.expire_calls.append((key, ttl))


def test_helper_tri_state_distinguishes_script_failure_from_no_surface():
    rebuild = RetrievalMixin._rebuild_recent_list_atomic

    failing = _ScriptFailingClient()
    assert rebuild(failing, "msg:recent:1", ["10", "11"]) is None
    assert failing.eval_calls == 1

    assert rebuild(_NoScriptClient(), "msg:recent:1", ["10", "11"]) is False

    class _OkClient:
        def __init__(self):
            self.scripts = []

        def eval_lua(self, script, keys=None, args=None):
            self.scripts.append(script)
            return 1

    ok = _OkClient()
    assert rebuild(ok, "msg:recent:1", ["10", "11"]) is True
    assert ok.scripts == [retrieval._REBUILD_RECENT_LIST_SCRIPT]


def _install_client(monkeypatch, client):
    monkeypatch.setattr("src.core.database.valkey_available", lambda: True)
    monkeypatch.setattr("src.core.database.get_valkey_client", lambda: client)
    # Payload write-back is orthogonal here; keep it off the fake client.
    monkeypatch.setattr(retrieval, "cache_set_many", lambda items, ttl=None: True)
    monkeypatch.setattr(retrieval, "mem_cache_set", lambda *a, **k: True)


def test_failed_script_leaves_recent_list_untouched(
    messaging_manager, two_users, monkeypatch
):
    user1, user2 = two_users
    dm = messaging_manager.create_dm(user1.id, user2.id)
    sent = [messaging_manager.send_message(user1.id, dm.id, f"m{i}") for i in range(3)]

    client = _ScriptFailingClient()
    _install_client(monkeypatch, client)

    messages = messaging_manager.get_messages(user1.id, dm.id, 50)

    assert {m.id for m in messages} == {m.id for m in sent}
    assert client.eval_calls == 1
    # No trailing non-atomic delete/rebuild after the failed script: a
    # sibling's fresh list must survive this worker's failed rebuild.
    assert client.delete_calls == []
    assert client.rpush_calls == []
    assert client.expire_calls == []


def test_no_script_surface_keeps_legacy_fallback(
    messaging_manager, two_users, monkeypatch
):
    user1, user2 = two_users
    dm = messaging_manager.create_dm(user1.id, user2.id)
    sent = [messaging_manager.send_message(user1.id, dm.id, f"m{i}") for i in range(3)]

    client = _NoScriptClient()
    _install_client(monkeypatch, client)

    messages = messaging_manager.get_messages(user1.id, dm.id, 50)

    assert {m.id for m in messages} == {m.id for m in sent}
    assert client.delete_calls == [f"msg:recent:{dm.id}"]
    assert client.rpush_calls == [
        (f"msg:recent:{dm.id}", tuple(str(m.id) for m in messages))
    ]
    assert client.expire_calls == [(f"msg:recent:{dm.id}", 3600)]
