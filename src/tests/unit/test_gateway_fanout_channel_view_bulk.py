"""PERF: server-channel fan-out resolves channels.view once, in bulk.

``dispatch_event`` re-checks every recipient at the live gate with a
pairwise ``get_channel(channel_id, user_id)`` verdict (channel-row read +
membership + permission snapshot per socket). For a server-channel
fan-out the servers manager's set-based ``get_channel_view_user_ids``
resolver answers the identical verdicts for the whole audience in a
fixed number of bounded queries. The fan-out now resolves that bulk set
once -- guarded by the conclusive channel-existence verdict and ONE
live ``get_channel`` probe (which proves the channel row is live and
belongs to the scope server, the two facts a bare bulk resolution
cannot vouch for) -- and hands it to the gate. Any doubt (bulk raises,
returns a non-collection / non-int id, probe falsy or wrong-server)
discards the bulk verdict and the gate keeps its per-socket pairwise
call with exactly the previous semantics.
"""

from types import SimpleNamespace
from typing import cast
from unittest.mock import AsyncMock

import pytest

from src.api.websocket.connection import Connection, ConnectionState
from src.api.websocket.dispatcher import (
    GatewayDispatcher,
    clear_live_dispatch_channel_exists_cache,
)
from src.api.websocket.intents import ALL_INTENTS
from src.api.websocket.session import SessionManager
from src.core.events.models import Event
from src.core.events.types import EventType

ALLOWED = {1000, 1001, 1003, 1004}
ALL_RECIPIENTS = [1000, 1001, 1002, 1003, 1004, 1005]


class _SessionManager:
    def __init__(self, connections):
        self._connections = connections

    def get_connections_for_users(self, user_ids):
        return list(self._connections)

    def record_event(self, session_id, event, **kwargs):
        pass


def _connections():
    connections = []
    for i, uid in enumerate(ALL_RECIPIENTS):
        conn = Connection(
            websocket=AsyncMock(), connection_id=f"bulk-view-{i}", intents=ALL_INTENTS
        )
        conn.state = ConnectionState.READY
        conn.user_id = uid
        conn.is_selftest = True
        connections.append(conn)
    return connections


def _wire(monkeypatch, servers, relationships):
    import src.api as api

    counts = {"servers": 0, "messaging": 0, "relationships": 0}

    class _Messaging:
        def is_participant(self, channel_id, user_id):
            return True

    def _counted(name, value):
        def _getter():
            counts[name] += 1
            return value

        return _getter

    monkeypatch.setattr(api, "get_servers", _counted("servers", servers))
    monkeypatch.setattr(api, "get_messaging", _counted("messaging", _Messaging()))
    monkeypatch.setattr(
        api, "get_relationships", _counted("relationships", relationships)
    )
    return counts


def _relationships(checker_calls):
    class _Relationships:
        def get_all_blocked_ids_bulk(self, user_ids):
            return {uid: [] for uid in user_ids}

        def is_blocked_by_either(self, recipient_id, actor_id):
            checker_calls.append((recipient_id, actor_id))
            return False

    return _Relationships()


def _event():
    return Event(
        event_type=EventType.MESSAGE_CREATE,
        data={"author_id": 555, "content": "hello"},
        server_id=700,
        channel_id=99,
    )


@pytest.mark.asyncio
async def test_server_channel_fanout_resolves_channel_view_in_bulk_once(monkeypatch):
    clear_live_dispatch_channel_exists_cache()
    bulk_calls = []
    get_channel_calls = []
    exists_calls = []
    checker_calls = []

    class _Servers:
        def channel_exists(self, channel_id):
            exists_calls.append(channel_id)
            return True

        def get_channel_view_user_ids(self, user_ids, server_id, channel_id):
            bulk_calls.append((list(user_ids), server_id, channel_id))
            return set(ALLOWED)

        def get_channel(self, channel_id, user_id):
            get_channel_calls.append((channel_id, user_id))
            if user_id in ALLOWED:
                return SimpleNamespace(id=channel_id, server_id=700)
            return None

    counts = _wire(monkeypatch, _Servers(), _relationships(checker_calls))
    dispatcher = GatewayDispatcher(
        cast(SessionManager, _SessionManager(_connections()))
    )

    sent = await dispatcher.dispatch_event(_event(), list(ALL_RECIPIENTS))

    # Only bulk-allowed viewers receive the frame; 1002/1005 lost view.
    assert sent == len(ALLOWED)
    # One bulk resolution for the whole fan-out, one existence probe.
    assert bulk_calls == [(ALL_RECIPIENTS, 700, 99)]
    assert exists_calls == [99]
    assert checker_calls == []
    assert counts == {"servers": 1, "messaging": 1, "relationships": 1}
    # The only pairwise get_channel left is the single live-channel probe
    # for the smallest bulk-allowed recipient (1000).
    assert get_channel_calls == [(99, 1000)]


@pytest.mark.asyncio
async def test_fanout_falls_back_to_pairwise_when_probe_fails(monkeypatch):
    """A falsy live probe (e.g. soft-deleted channel) discards the bulk set.

    The bulk resolver does not consult the channel row's deleted flag, so
    a bulk answer that grants viewers of a dead channel must never reach
    the gate: the fan-out keeps the per-socket get_channel path, which
    denies every recipient of the deleted channel exactly as before.
    """
    clear_live_dispatch_channel_exists_cache()
    bulk_calls = []
    get_channel_calls = []
    checker_calls = []

    class _Servers:
        def channel_exists(self, channel_id):
            return True

        def get_channel_view_user_ids(self, user_ids, server_id, channel_id):
            bulk_calls.append((list(user_ids), server_id, channel_id))
            return set(ALL_RECIPIENTS)

        def get_channel(self, channel_id, user_id):
            get_channel_calls.append((channel_id, user_id))
            return None

    _wire(monkeypatch, _Servers(), _relationships(checker_calls))
    dispatcher = GatewayDispatcher(
        cast(SessionManager, _SessionManager(_connections()))
    )

    sent = await dispatcher.dispatch_event(_event(), list(ALL_RECIPIENTS))

    assert sent == 0
    # Bulk was consulted once, then discarded after the falsy probe; the
    # per-socket pairwise verdicts ran for the probe recipient plus every
    # other socket (one extra probe call, same deny outcome for all).
    assert bulk_calls == [(ALL_RECIPIENTS, 700, 99)]
    assert get_channel_calls[0] == (99, 1000)
    assert sorted(set(get_channel_calls)) == [(99, uid) for uid in ALL_RECIPIENTS]
