"""Typing indicators must reach viewers connected to sibling workers.

Both production typing paths (the gateway TYPING_START/TYPING_STOP opcode and
the REST ``POST /channels/{id}/typing`` route) called
``GatewayDispatcher.dispatch_event()`` directly. That reaches only sockets
attached to the current process and bypasses ``EventManager.dispatch()``,
the single point that publishes events to the cross-worker Valkey channel.
A viewer connected to another node therefore never saw the typing indicator.

All assertions are scalar/attribute based (call counts, event ids, audience
ids), so the test cannot flake on scheduling or timing.
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

import src.core.database as database_module

from src.tests._conftest.waiting import wait_until_async

pytestmark = pytest.mark.unit


def _wire_events(monkeypatch, client):
    """Fresh DB-free EventManager with a fake cross-worker publisher."""
    from src.core import events as events_pkg
    from src.core.events.dedupe import cross_worker_dedupe

    prev_manager = events_pkg._manager
    prev_setup = events_pkg._setup_complete
    events_pkg.setup()
    manager = events_pkg._manager

    received = []

    def _record(event, recipients):
        received.append((event.event_type.value, list(recipients)))

    manager.subscribe(_record, critical=True)
    monkeypatch.setattr(database_module, "valkey_available", lambda: True)
    monkeypatch.setattr(database_module, "get_valkey_client", lambda: client)
    manager.set_worker_id("node-A")
    cross_worker_dedupe.clear()
    return events_pkg, prev_manager, prev_setup, received


def _assert_cross_worker_publish(client, event_type, audience, scope):
    assert client.publish.call_count == 1
    channel, payload = client.publish.call_args[0]
    assert channel == "events:cross_worker"
    envelope = json.loads(payload)
    assert envelope["t"] == event_type
    assert envelope["u"] == audience
    assert envelope["sw"] == "node-A"
    assert envelope["scope"] == list(scope)


def test_ws_typing_is_published_to_sibling_workers(monkeypatch):
    from src.api.websocket import handlers as ws_handlers  # noqa: F401
    from src.api.websocket.handlers.presence import PresenceHandler
    import src.api.websocket as ws_pkg

    audience = [2001, 2002]
    client = MagicMock()
    events_pkg, prev_manager, prev_setup, received = _wire_events(monkeypatch, client)

    # The websocket package's local-only dispatcher must NOT be used: that is
    # precisely the bug being regressed.
    local_dispatcher = MagicMock()
    monkeypatch.setattr(ws_pkg, "is_setup", lambda: True)
    monkeypatch.setattr(ws_pkg, "get_dispatcher", lambda: local_dispatcher)

    try:
        asyncio.run(
            PresenceHandler()._dispatch_typing_event(
                1001,
                500,
                "ann",
                True,
                recipients=list(audience),
                server_id=100,
            )
        )

        # Exactly one local delivery, via the manager's critical subscriber.
        assert received == [("TYPING_START", audience)]
        # Exactly one cross-worker publication, tagged with this node and
        # carrying the same audience and authoritative scope.
        _assert_cross_worker_publish(client, "TYPING_START", audience, (100, 500))
        assert local_dispatcher.dispatch_event.call_count == 0
    finally:
        events_pkg._manager = prev_manager
        events_pkg._setup_complete = prev_setup


def test_rest_typing_is_published_to_sibling_workers(monkeypatch):
    import src.api as api_module
    from src.api.routes.messages.typing import trigger_typing
    from src.api.websocket.handlers import presence as hp
    import src.api.websocket as ws_pkg

    audience = [2001, 2002]
    client = MagicMock()
    events_pkg, prev_manager, prev_setup, received = _wire_events(monkeypatch, client)

    class _Presence:
        def start_typing(self, user_id, channel_id):
            pass

        def stop_typing(self, user_id, channel_id):
            pass

    servers = SimpleNamespace(
        get_channel=lambda cid, uid: SimpleNamespace(
            server_id=100, channel_type=SimpleNamespace(value="text")
        ),
        channel_exists=lambda cid: True,
    )
    monkeypatch.setattr(api_module, "get_presence", lambda: _Presence())
    monkeypatch.setattr(api_module, "get_servers", lambda: servers)
    monkeypatch.setattr(api_module, "get_messaging", lambda: None)
    monkeypatch.setattr(
        hp, "_get_channel_recipients", lambda uid, cid: (list(audience), 100)
    )

    local_dispatcher = MagicMock()
    monkeypatch.setattr(ws_pkg, "is_setup", lambda: True)
    monkeypatch.setattr(ws_pkg, "get_dispatcher", lambda: local_dispatcher)
    token = SimpleNamespace(user_id=1001, username="ann")

    async def _run():
        result = await trigger_typing("500", token)
        # The route dispatches through a fire-and-forget task; wait for the
        # observable effect instead of guessing how many loop turns it needs.
        await wait_until_async(
            lambda: received and client.publish.call_count == 1, timeout=2.0
        )
        return result

    try:
        result = asyncio.run(_run())
        assert result.success is True
        assert received == [("TYPING_START", audience)]
        _assert_cross_worker_publish(client, "TYPING_START", audience, (100, 500))
        assert local_dispatcher.dispatch_event.call_count == 0
    finally:
        events_pkg._manager = prev_manager
        events_pkg._setup_complete = prev_setup
