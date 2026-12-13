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


def _event_without_server_id():
    # A producer that omitted ``Event.server_id``: the fan-out scope is
    # ``(None, 99)`` and the gate reaches its server-channel verdict via
    # the membership-agnostic existence probe (the ``is_server_channel``
    # arm), which previously paid one pairwise ``get_channel`` per socket.
    return Event(
        event_type=EventType.MESSAGE_CREATE,
        data={"author_id": 555, "content": "hello"},
        server_id=None,
        channel_id=99,
    )


@pytest.mark.asyncio
async def test_no_server_id_fanout_resolves_channel_view_in_bulk_once(monkeypatch):
    clear_live_dispatch_channel_exists_cache()
    bulk_calls = []
    get_channel_calls = []
    exists_calls = []
    reverse_calls = []
    checker_calls = []

    class _Servers:
        def channel_exists(self, channel_id):
            exists_calls.append(channel_id)
            return True

        def get_channel_by_conversation(self, channel_id):
            reverse_calls.append(channel_id)
            return {"id": 99, "server_id": 700}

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

    sent = await dispatcher.dispatch_event(
        _event_without_server_id(), list(ALL_RECIPIENTS)
    )

    assert sent == len(ALLOWED)
    # One exact-id reverse lookup discovers the scope server, one bulk
    # resolution answers the whole audience, one existence probe.
    assert reverse_calls == [99]
    assert bulk_calls == [(ALL_RECIPIENTS, 700, 99)]
    assert exists_calls == [99]
    assert checker_calls == []
    assert counts == {"servers": 1, "messaging": 1, "relationships": 1}
    # The only pairwise get_channel left is the single live-channel probe.
    assert get_channel_calls == [(99, 1000)]


@pytest.mark.asyncio
async def test_no_server_id_fanout_falls_back_when_reverse_row_is_other_channel(
    monkeypatch,
):
    """A reverse row for a DIFFERENT channel discards the bulk verdict.

    The reverse resolver orders a conversation-linked channel first, so a
    scope id that is both a channel id and another channel's conversation
    link resolves to that other channel. Trusting its server id would
    bulk-resolve the wrong server's viewers, so the fan-out keeps the
    per-socket pairwise path with exactly the previous semantics.
    """
    clear_live_dispatch_channel_exists_cache()
    bulk_calls = []
    get_channel_calls = []
    reverse_calls = []
    checker_calls = []

    class _Servers:
        def channel_exists(self, channel_id):
            return True

        def get_channel_by_conversation(self, channel_id):
            reverse_calls.append(channel_id)
            return {"id": 12345, "server_id": 700}

        def get_channel_view_user_ids(self, user_ids, server_id, channel_id):
            bulk_calls.append((list(user_ids), server_id, channel_id))
            return set(ALLOWED)

        def get_channel(self, channel_id, user_id):
            get_channel_calls.append((channel_id, user_id))
            if user_id in ALLOWED:
                return SimpleNamespace(id=channel_id, server_id=700)
            return None

    _wire(monkeypatch, _Servers(), _relationships(checker_calls))
    dispatcher = GatewayDispatcher(
        cast(SessionManager, _SessionManager(_connections()))
    )

    sent = await dispatcher.dispatch_event(
        _event_without_server_id(), list(ALL_RECIPIENTS)
    )

    assert sent == len(ALLOWED)
    assert reverse_calls == [99]
    assert bulk_calls == []
    assert get_channel_calls == [(99, uid) for uid in ALL_RECIPIENTS]


# --- Channel-less guild arm: bulk membership replaces pairwise get_server ---
#
# A channel-less guild frame (GUILD_UPDATE, INVITE_CREATE, ...) scopes to
# ``(server_id, None)``: the live gate used to re-check every recipient with
# a pairwise ``get_server(server_id, user_id)`` (membership probe plus a
# server-row read with its counts per socket). The fan-out now resolves
# membership for the whole audience in one fresh-rows bulk read, guarded by
# ONE live ``get_server`` probe, exactly like the channels.view verdict
# above. Any doubt discards the verdict and the gate keeps pairwise calls.


def _event_channel_less(event_type=EventType.GUILD_UPDATE, data=None):
    return Event(
        event_type=event_type,
        data=data if data is not None else {"author_id": 555, "content": "x"},
        server_id=700,
        channel_id=None,
    )


@pytest.mark.asyncio
async def test_channel_less_fanout_resolves_membership_in_bulk_once(monkeypatch):
    clear_live_dispatch_channel_exists_cache()
    bulk_calls = []
    get_server_calls = []
    checker_calls = []

    class _Servers:
        def get_server_member_user_ids(self, user_ids, server_id):
            bulk_calls.append((list(user_ids), server_id))
            return set(ALLOWED)

        def get_server(self, server_id, user_id):
            get_server_calls.append((server_id, user_id))
            if user_id in ALLOWED:
                return SimpleNamespace(id=server_id)
            return None

    counts = _wire(monkeypatch, _Servers(), _relationships(checker_calls))
    dispatcher = GatewayDispatcher(
        cast(SessionManager, _SessionManager(_connections()))
    )

    sent = await dispatcher.dispatch_event(
        _event_channel_less(), list(ALL_RECIPIENTS)
    )

    # Only bulk members receive the frame; 1002/1005 left the guild.
    assert sent == len(ALLOWED)
    assert bulk_calls == [(ALL_RECIPIENTS, 700)]
    assert checker_calls == []
    assert counts == {"servers": 1, "messaging": 1, "relationships": 1}
    # Measured: pairwise get_server drops 6 -> 1 (the live probe for the
    # smallest bulk-allowed recipient, 1000).
    assert get_server_calls == [(700, 1000)]


@pytest.mark.asyncio
async def test_channel_less_fanout_falls_back_to_pairwise_when_probe_fails(
    monkeypatch,
):
    """A falsy live probe (deleted guild) discards the bulk membership set.

    Member rows alone cannot vouch for a live ``deleted = 0`` server row,
    so a bulk answer granting members of a dead guild must never reach the
    gate: the fan-out keeps the per-socket pairwise path, which denies
    every recipient exactly as before.
    """
    clear_live_dispatch_channel_exists_cache()
    bulk_calls = []
    get_server_calls = []
    checker_calls = []

    class _Servers:
        def get_server_member_user_ids(self, user_ids, server_id):
            bulk_calls.append((list(user_ids), server_id))
            return set(ALL_RECIPIENTS)

        def get_server(self, server_id, user_id):
            get_server_calls.append((server_id, user_id))
            return None

    _wire(monkeypatch, _Servers(), _relationships(checker_calls))
    dispatcher = GatewayDispatcher(
        cast(SessionManager, _SessionManager(_connections()))
    )

    sent = await dispatcher.dispatch_event(
        _event_channel_less(), list(ALL_RECIPIENTS)
    )

    assert sent == 0
    assert bulk_calls == [(ALL_RECIPIENTS, 700)]
    assert get_server_calls[0] == (700, 1000)
    assert sorted(set(get_server_calls)) == [(700, uid) for uid in ALL_RECIPIENTS]


@pytest.mark.asyncio
async def test_channel_less_invite_fanout_still_checks_permission_per_member(
    monkeypatch,
):
    """Bulk membership is only the first half of the invite arm.

    An INVITE_CREATE frame carries a live bearer code, so a bulk member
    whose invites grant was revoked after the audience snapshot must still
    be withheld by the per-recipient ``has_permission`` re-check.
    """
    clear_live_dispatch_channel_exists_cache()
    bulk_calls = []
    get_server_calls = []
    perm_calls = []
    checker_calls = []

    class _Servers:
        def get_server_member_user_ids(self, user_ids, server_id):
            bulk_calls.append((list(user_ids), server_id))
            return set(ALLOWED)

        def get_server(self, server_id, user_id):
            get_server_calls.append((server_id, user_id))
            if user_id in ALLOWED:
                return SimpleNamespace(id=server_id)
            return None

        def has_permission(self, user_id, server_id, permission, channel_id=None):
            perm_calls.append((user_id, permission, channel_id))
            return permission == "invites.manage" and user_id == 1001

    _wire(monkeypatch, _Servers(), _relationships(checker_calls))
    dispatcher = GatewayDispatcher(
        cast(SessionManager, _SessionManager(_connections()))
    )

    sent = await dispatcher.dispatch_event(
        _event_channel_less(
            EventType.INVITE_CREATE,
            data={
                "author_id": 555,
                "invite": {"code": "abc", "channel_id": 99},
            },
        ),
        list(ALL_RECIPIENTS),
    )

    # Only 1001 is both a bulk member and still holds invites.manage.
    assert sent == 1
    assert bulk_calls == [(ALL_RECIPIENTS, 700)]
    assert get_server_calls == [(700, 1000)]
    # Invite permission ran per bulk-allowed member, never for non-members.
    assert {uid for uid, _perm, _chan in perm_calls} == ALLOWED
    assert (1001, "invites.manage", None) in perm_calls
    assert (1000, "invites.create", 99) in perm_calls


# --- Manager bulk resolver: fresh IN rows, deleted-server and type parity ---


class _MemberDB:
    """Fake DB for MemberOpsMixin.get_server_member_user_ids."""

    def __init__(self, server_exists=True, member_ids=(), crafted_rows=None):
        self.server_exists = server_exists
        self.member_ids = set(member_ids)
        self.crafted_rows = crafted_rows
        self.fetch_one_calls = []
        self.fetch_all_calls = []

    def fetch_one(self, query, params=None):
        self.fetch_one_calls.append((query, params))
        if "srv_servers" in query:
            return {"1": 1} if self.server_exists else None
        return None

    def fetch_all(self, query, params=None):
        self.fetch_all_calls.append((query, params))
        if self.crafted_rows is not None:
            return list(self.crafted_rows)
        return [
            {"user_id": uid}
            for uid in (params or ())[1:]
            if uid in self.member_ids
        ]


def _member_mgr(db):
    from src.core.servers.manager.member_ops import MemberOpsMixin

    class _Mgr(MemberOpsMixin):
        def __init__(self, db):
            self._db = db

    return _Mgr(db)


def test_bulk_member_ids_returns_only_genuine_member_rows():
    db = _MemberDB(
        crafted_rows=[
            {"user_id": 1000},
            {"user_id": 1003},
            {"user_id": "1004"},  # malformed stored id: never a grant
            {"user_id": True},
            {"user_id": 5.9},
        ]
    )
    result = _member_mgr(db).get_server_member_user_ids(
        [1000, 1002, 1003, 1004, True, "1004"], 700
    )
    assert result == {1000, 1003}


def test_bulk_member_ids_deleted_server_yields_empty_without_member_query():
    db = _MemberDB(server_exists=False, member_ids={1000})
    assert _member_mgr(db).get_server_member_user_ids([1000], 700) == set()
    assert db.fetch_all_calls == []


def test_bulk_member_ids_no_genuine_int_candidates_skips_queries():
    db = _MemberDB(member_ids={1000})
    assert _member_mgr(db).get_server_member_user_ids([True, "1000", None], 700) == set()
    assert db.fetch_one_calls == []
    assert db.fetch_all_calls == []


def test_bulk_member_ids_chunks_beyond_one_statement():
    candidates = list(range(2000, 2601))  # 601 ids -> two bounded chunks
    members = {2000, 2500, 2600}
    db = _MemberDB(member_ids=members)
    assert _member_mgr(db).get_server_member_user_ids(candidates, 700) == members
    assert len(db.fetch_all_calls) == 2
    assert all(len(params) <= 501 for _q, params in db.fetch_all_calls)


# --- broadcast_to_server: the remaining channel-less guild fan-out arm ---
#
# ``broadcast_to_server`` scopes its gate to ``(server_id, None)`` but did
# not pass the bulk membership verdict, so it alone kept paying one
# pairwise ``get_server`` per socket after ``dispatch_event`` and
# ``dispatch_raw_to_users`` gained theirs. It now resolves the same
# fresh-rows bulk set once, trusted only after one live probe; any doubt
# keeps the pairwise path with exactly the previous semantics.


@pytest.mark.asyncio
async def test_broadcast_to_server_resolves_membership_in_bulk_once(monkeypatch):
    clear_live_dispatch_channel_exists_cache()
    bulk_calls = []
    get_server_calls = []
    checker_calls = []

    class _Servers:
        def get_server_member_user_ids(self, user_ids, server_id):
            bulk_calls.append((list(user_ids), server_id))
            return set(ALLOWED)

        def get_server(self, server_id, user_id):
            get_server_calls.append((server_id, user_id))
            if user_id in ALLOWED:
                return SimpleNamespace(id=server_id)
            return None

    counts = _wire(monkeypatch, _Servers(), _relationships(checker_calls))
    dispatcher = GatewayDispatcher(
        cast(SessionManager, _SessionManager(_connections()))
    )
    # Audience resolution is not what this measures; hand back the stale
    # snapshot (all six) the live re-check must narrow to current members.
    monkeypatch.setattr(
        dispatcher, "_resolve_server_member_ids", lambda sid: set(ALL_RECIPIENTS)
    )

    sent = await dispatcher.broadcast_to_server(700, _event_channel_less())

    # Only bulk members receive the frame; 1002/1005 left the guild.
    assert sent == len(ALLOWED)
    assert bulk_calls == [(ALL_RECIPIENTS, 700)]
    assert checker_calls == []
    assert counts == {"servers": 1, "messaging": 1, "relationships": 1}
    # Measured: pairwise get_server drops 6 -> 1 (the live probe, 1000).
    assert get_server_calls == [(700, 1000)]


@pytest.mark.asyncio
async def test_broadcast_to_server_falls_back_to_pairwise_when_probe_fails(
    monkeypatch,
):
    """A falsy live probe discards the bulk set on this arm too."""
    clear_live_dispatch_channel_exists_cache()
    bulk_calls = []
    get_server_calls = []
    checker_calls = []

    class _Servers:
        def get_server_member_user_ids(self, user_ids, server_id):
            bulk_calls.append((list(user_ids), server_id))
            return set(ALL_RECIPIENTS)

        def get_server(self, server_id, user_id):
            get_server_calls.append((server_id, user_id))
            return None

    _wire(monkeypatch, _Servers(), _relationships(checker_calls))
    dispatcher = GatewayDispatcher(
        cast(SessionManager, _SessionManager(_connections()))
    )
    monkeypatch.setattr(
        dispatcher, "_resolve_server_member_ids", lambda sid: set(ALL_RECIPIENTS)
    )

    sent = await dispatcher.broadcast_to_server(700, _event_channel_less())

    assert sent == 0
    assert bulk_calls == [(ALL_RECIPIENTS, 700)]
    assert get_server_calls[0] == (700, 1000)
    assert sorted(set(get_server_calls)) == [(700, uid) for uid in ALL_RECIPIENTS]
