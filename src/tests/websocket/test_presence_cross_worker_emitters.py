"""Presence updates from REST/connect/disconnect must reach sibling workers.

Regression for the cross-node gap where three ``PRESENCE_UPDATE`` emitters
called ``GatewayDispatcher.dispatch_event`` directly: the REST presence
route, the IDENTIFY online dispatch, and the disconnect offline dispatch.
That path only reaches sockets attached to the current process; it bypasses
``EventManager.dispatch()``, the single point that publishes events to the
cross-worker Valkey channel. A friend connected to another node therefore
never saw the transition (and kept seeing a disconnected user as online).
The WebSocket ``PRESENCE_UPDATE`` handler was already migrated; these are
its remaining sibling emitters.

All assertions are scalar/attribute based (call counts and audience ids), so
the tests cannot flake on scheduling or timing.
"""

from __future__ import annotations

import asyncio
import json
from contextlib import contextmanager
from unittest.mock import MagicMock

import pytest

import src.api as api
import src.core.database as database_module
from src.api.routes import presence as presence_route

pytestmark = pytest.mark.unit

SUBJECT = 1001
AUDIENCE = [2001, 2002]


@contextmanager
def _cross_worker_setup(monkeypatch):
    """Fresh event manager publishing to a fake Valkey client.

    Restores the previous manager/setup state afterwards so the tests cannot
    leak cross-worker wiring into neighbouring suites.
    """
    import src.api.websocket as ws_pkg
    from src.core import events as events_pkg
    from src.core.events.dedupe import cross_worker_dedupe

    prev_manager = events_pkg._manager
    prev_setup = events_pkg._setup_complete
    events_pkg.setup()
    manager = events_pkg._manager
    try:
        # Critical subscriber == synchronous local delivery; no timing race.
        received = []

        def _record(event, recipients):
            received.append((event, list(recipients)))

        manager.subscribe(_record, critical=True)

        client = MagicMock()
        monkeypatch.setattr(database_module, "valkey_available", lambda: True)
        monkeypatch.setattr(database_module, "get_valkey_client", lambda: client)
        manager.set_worker_id("node-A")
        cross_worker_dedupe.clear()

        local_dispatcher = MagicMock()
        monkeypatch.setattr(ws_pkg, "is_setup", lambda: True)
        monkeypatch.setattr(ws_pkg, "get_dispatcher", lambda: local_dispatcher)

        yield received, client, local_dispatcher
    finally:
        events_pkg._manager = prev_manager
        events_pkg._setup_complete = prev_setup
        cross_worker_dedupe.clear()


def _assert_published_cross_worker(received, client, local_dispatcher):
    """One local delivery via the manager + one cross-worker publication."""
    from src.core.events.types import EventType

    assert len(received) == 1
    event, recipients = received[0]
    assert event.event_type == EventType.PRESENCE_UPDATE
    assert set(recipients) == set(AUDIENCE)
    assert len(recipients) == len(AUDIENCE)

    assert client.publish.call_count == 1
    channel, payload = client.publish.call_args[0]
    assert channel == "events:cross_worker"
    envelope = json.loads(payload)
    assert envelope["t"] == EventType.PRESENCE_UPDATE.value
    assert set(envelope["u"]) == set(AUDIENCE)
    assert envelope["sw"] == "node-A"

    # The local-only direct dispatch path was not taken.
    assert local_dispatcher.dispatch_event.call_count == 0


def _identity_audience(_user_id, targets):
    return list(targets)


def test_rest_presence_update_is_published_to_sibling_workers(monkeypatch):
    monkeypatch.setattr(
        presence_route, "_presence_recipients_live_authorized", _identity_audience
    )
    with _cross_worker_setup(monkeypatch) as (received, client, local_dispatcher):
        asyncio.run(
            presence_route._dispatch_presence_event(
                SUBJECT,
                presence_route._build_presence_event_data(
                    SUBJECT, "idle", None, None
                ),
                list(AUDIENCE),
            )
        )
        _assert_published_cross_worker(received, client, local_dispatcher)


def test_identify_online_presence_is_published_to_sibling_workers(monkeypatch):
    from src.api.websocket.handlers.connection import ConnectionHandler

    monkeypatch.setattr(
        presence_route, "_get_presence_targets", lambda uid: list(AUDIENCE)
    )
    monkeypatch.setattr(
        presence_route, "_presence_recipients_live_authorized", _identity_audience
    )
    with _cross_worker_setup(monkeypatch) as (received, client, local_dispatcher):
        handler = ConnectionHandler(session_manager=MagicMock())
        asyncio.run(
            handler._dispatch_presence_to_friends(SUBJECT, "online", None, None)
        )
        _assert_published_cross_worker(received, client, local_dispatcher)


def test_disconnect_offline_presence_is_published_to_sibling_workers(monkeypatch):
    from src.api.websocket.gateway import _dispatch_offline_presence

    class _Relationships:
        def get_friend_ids(self, _user_id):
            return list(AUDIENCE)

        def get_all_blocked_ids(self, _user_id):
            return []

    class _Servers:
        def get_all_shared_member_ids(self, _user_id):
            return []

    monkeypatch.setattr(api, "get_relationships", lambda: _Relationships())
    monkeypatch.setattr(api, "get_servers", lambda: _Servers())
    monkeypatch.setattr(
        presence_route, "_presence_recipients_live_authorized", _identity_audience
    )

    # Passed-in dispatcher must stay unused on the cross-worker path.
    dispatcher = MagicMock()
    presence = MagicMock()
    presence.clear_all_typing.return_value = []
    sessions = MagicMock()
    sessions.get_user_connection_count.return_value = 0

    with _cross_worker_setup(monkeypatch) as (received, client, _local):
        asyncio.run(
            _dispatch_offline_presence(
                SUBJECT, presence, dispatcher, session_manager=sessions
            )
        )
        _assert_published_cross_worker(received, client, dispatcher)
