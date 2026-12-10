"""Gateway presence updates must reach users on sibling workers.

Regression for the cross-node gap where the WebSocket PRESENCE_UPDATE handler
called ``GatewayDispatcher.dispatch_event`` directly. That path only reaches
sockets attached to the current process; it bypasses EventManager.dispatch(),
the single point that publishes events to the cross-worker Valkey channel.
A friend connected to another node therefore never saw the presence change.

All assertions are scalar/attribute based (call counts and audience ids), so
the test cannot flake on scheduling or timing.
"""

from __future__ import annotations

import asyncio
import json
from unittest.mock import MagicMock

import pytest

import src.core.database as database_module

pytestmark = pytest.mark.unit


def test_ws_presence_update_is_published_to_sibling_workers(monkeypatch):
    from src.api.routes import presence as presence_route
    from src.api.websocket import handlers as ws_handlers  # noqa: F401
    from src.api.websocket.handlers.presence import PresenceHandler
    from src.core import events as events_pkg
    from src.core.events.dedupe import cross_worker_dedupe
    from src.core.events.types import EventType
    import src.api.websocket as ws_pkg

    audience = [2001, 2002]
    monkeypatch.setattr(
        presence_route, "_get_presence_targets", lambda uid: list(audience)
    )
    monkeypatch.setattr(
        presence_route,
        "_build_presence_event_data",
        # The handler passes the custom-status expiry as a fifth positional
        # argument; a narrower stub raised TypeError inside the handler's
        # except-branch and made this test pass vacuously on zero deliveries.
        lambda uid, status, custom, emoji, expires=None: {
            "user_id": str(uid),
            "status": status,
        },
    )
    # This test covers the cross-worker publication, not the live re-auth of a
    # snapshot audience (covered by the presence delivery suites).
    monkeypatch.setattr(
        presence_route,
        "_presence_recipients_live_authorized",
        lambda uid, targets: list(targets),
    )

    # Fresh, DB-free event manager: explicit user_ids bypass router lookups.
    prev_manager = events_pkg._manager
    prev_setup = events_pkg._setup_complete
    events_pkg.setup()
    manager = events_pkg._manager
    try:
        # Critical subscriber == synchronous local delivery; no timing race.
        received = []

        def _record(event, recipients):
            received.append((event.event_type.value, list(recipients)))

        manager.subscribe(_record, critical=True)

        client = MagicMock()
        monkeypatch.setattr(database_module, "valkey_available", lambda: True)
        monkeypatch.setattr(database_module, "get_valkey_client", lambda: client)
        manager.set_worker_id("node-A")
        cross_worker_dedupe.clear()

        # The websocket package's dispatcher must NOT be used: the local-only
        # direct-dispatch path is precisely the bug being regressed.
        local_dispatcher = MagicMock()
        monkeypatch.setattr(ws_pkg, "is_setup", lambda: True)
        monkeypatch.setattr(ws_pkg, "get_dispatcher", lambda: local_dispatcher)

        asyncio.run(PresenceHandler()._dispatch_presence_to_friends(1001, "online"))

        # Exactly one local delivery, carrying the full resolved audience.
        assert len(received) == 1
        event_type, recipients = received[0]
        assert event_type == EventType.PRESENCE_UPDATE.value
        assert recipients == audience

        # Exactly one cross-worker publication, tagged with this node and
        # carrying the same audience so sibling workers can fan out locally.
        assert client.publish.call_count == 1
        channel, payload = client.publish.call_args[0]
        assert channel == "events:cross_worker"
        envelope = json.loads(payload)
        assert envelope["t"] == EventType.PRESENCE_UPDATE.value
        assert envelope["u"] == audience
        assert envelope["sw"] == "node-A"

        # The local-only direct dispatch path was not taken.
        assert local_dispatcher.dispatch_event.call_count == 0
    finally:
        events_pkg._manager = prev_manager
        events_pkg._setup_complete = prev_setup
