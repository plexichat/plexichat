"""PERF: typing-start's independent reads run once, together, fields unchanged.

``handle_typing_start`` used to await the channel-audience read and, on a cold
username cache, the sender's ``auth.get_user`` read serially. Both are keyed
only by ids already authorized at the gateway boundary (the authenticated
connection's user id and the parsed channel id), fill disjoint fields (viewer
list/server scope vs display name), and neither consults the other's result,
so ``asyncio.gather`` resolves them together. A thread barrier proves the
overlap deterministically (no elapsed time is measured); call counts prove
each read runs once; assertions pin the event payload, the anonymous-name
fallback on lookup failure and the empty-audience authz gate.
"""

from __future__ import annotations

import asyncio
import threading
from types import SimpleNamespace
from unittest.mock import Mock

import src.api as api
import src.api.websocket as ws
import src.api.websocket.handlers.presence as hp
from src.api.websocket.connection import Connection, ConnectionState

USER = 42
CHANNEL = 777
SERVER = 555
VIEWERS = [43, 99, 123]


class _Auth:
    def __init__(self, barrier, calls, fail=False):
        self.barrier = barrier
        self.calls = calls
        self.fail = fail

    def get_user(self, user_id):
        self.calls["user"] += 1
        self.barrier.wait()  # both reads must be in flight together
        assert int(user_id) == USER  # keyed by the already-authorized sender
        if self.fail:
            raise RuntimeError("user store unavailable")
        return SimpleNamespace(username=f"user-{user_id}")


def _wire(monkeypatch, *, recipients=VIEWERS, fail_user=False):
    barrier = threading.Barrier(2, timeout=5)
    calls = {"audience": 0, "user": 0}

    def _audience(user_id, channel_id):
        calls["audience"] += 1
        barrier.wait()
        assert int(user_id) == USER
        assert int(channel_id) == CHANNEL
        return list(recipients), SERVER

    monkeypatch.setattr(hp, "_get_channel_recipients", _audience)
    monkeypatch.setattr(api, "get_auth", lambda: _Auth(barrier, calls, fail=fail_user))
    monkeypatch.setattr(api, "get_servers", lambda: None)
    monkeypatch.setattr(api, "get_messaging", lambda: None)

    dispatched = []

    class Dispatcher:
        async def dispatch_event(self, event, user_ids):
            dispatched.append(
                (
                    event.event_type.value,
                    dict(event.data),
                    event.server_id,
                    list(user_ids),
                )
            )
            return len(user_ids)

    monkeypatch.setattr(ws, "is_setup", lambda: True)
    monkeypatch.setattr(ws, "get_dispatcher", lambda: Dispatcher())

    hp._typing_audience_cache.clear()
    hp._typing_dm_participants_cache.clear()
    hp._typing_username_cache.clear()

    typing_calls = []

    class Presence:
        def start_typing(self, user_id, channel_id):
            typing_calls.append((user_id, channel_id))

    handler = hp.PresenceHandler(presence_module=Presence())
    conn = Connection(websocket=Mock(), connection_id=f"c-{USER}")
    conn.user_id = USER
    conn.state = ConnectionState.READY
    return handler, conn, calls, dispatched, typing_calls


def test_typing_reads_run_once_in_parallel_with_unchanged_fields(monkeypatch):
    handler, conn, calls, dispatched, typing_calls = _wire(monkeypatch)

    result = asyncio.run(
        handler.handle_typing_start(conn, {"channel_id": str(CHANNEL)})
    )

    assert result == (None, None, None)
    assert calls == {"audience": 1, "user": 1}
    assert typing_calls == [(USER, CHANNEL)]
    assert len(dispatched) == 1
    kind, data, server_id, audience = dispatched[0]
    assert kind == "TYPING_START"
    assert data == {
        "channel_id": str(CHANNEL),
        "user_id": str(USER),
        "username": f"user-{USER}",
    }
    assert server_id == SERVER
    assert audience == VIEWERS


def test_username_failure_fails_closed_with_both_reads_once(monkeypatch):
    handler, conn, calls, dispatched, typing_calls = _wire(monkeypatch, fail_user=True)

    asyncio.run(handler.handle_typing_start(conn, {"channel_id": str(CHANNEL)}))

    assert calls == {"audience": 1, "user": 1}
    assert typing_calls == [(USER, CHANNEL)]
    assert len(dispatched) == 1
    kind, data, _, audience = dispatched[0]
    assert kind == "TYPING_START"
    assert data["username"] == "Someone"  # anonymous fallback, no identity leak
    assert data["channel_id"] == str(CHANNEL)
    assert data["user_id"] == str(USER)
    assert audience == VIEWERS


def test_empty_audience_still_suppresses_typing(monkeypatch):
    handler, conn, calls, dispatched, typing_calls = _wire(monkeypatch, recipients=[])

    result = asyncio.run(
        handler.handle_typing_start(conn, {"channel_id": str(CHANNEL)})
    )

    assert result == (None, None, None)
    assert calls == {"audience": 1, "user": 1}
    assert typing_calls == []  # channel view gate unchanged
    assert dispatched == []  # no event for an inaccessible channel
