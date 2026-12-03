"""A DM event carrying a channel_id with a stale server id must not widen its
audience to every member of the claimed server.

``EventRouter.get_recipients`` prefers ``server_id`` over ``channel_id``. An
event that names a DM conversation but also carries a stale/incorrect server
id (e.g. a producer copied ``guild_id`` from a deleted/converted channel, or
a replayed envelope carried a stale scope) therefore bypasses DM-participant
resolution entirely and hands every member of the claimed server the private
conversation's audience. The server widening is now gated on the channel
actually being a server channel.
"""

import pytest

from src.core.events.models import Event
from src.core.events.router import EventRouter, clear_dm_participant_cache
from src.core.events.types import EventType

DM_CID = 99
STALE_GID = 7
PARTICIPANTS = [1, 2]
SERVER_MEMBERS = [1, 2, 3, 99]


class _Servers:
    def channel_exists(self, channel_id):
        return channel_id != DM_CID

    def get_member_user_ids(self, server_id):
        return list(SERVER_MEMBERS)


class _Messaging:
    def get_participant_ids(self, channel_id):
        return list(PARTICIPANTS)


@pytest.fixture(autouse=True)
def _clear_dm_cache():
    clear_dm_participant_cache()
    yield
    clear_dm_participant_cache()


def _router(servers=None):
    return EventRouter(
        servers_module=servers or _Servers(), messaging_module=_Messaging()
    )


def test_stale_server_id_dm_event_is_scoped_to_participants():
    """Non-participants in the claimed server must not receive the DM audience."""
    event = Event(
        event_type=EventType.MESSAGE_CREATE,
        data={"channel_id": str(DM_CID), "content": "dm-secret"},
        server_id=STALE_GID,
        channel_id=DM_CID,
    )
    got = _router().get_recipients(event)
    assert sorted(got) == sorted(PARTICIPANTS), got


def test_real_server_channel_still_uses_server_members():
    """Non-vacuity: a genuine server channel keeps the existing widening."""
    server_cid = 8
    event = Event(
        event_type=EventType.MESSAGE_CREATE,
        data={"channel_id": str(server_cid)},
        server_id=STALE_GID,
        channel_id=server_cid,
    )
    got = _router().get_recipients(event)
    assert sorted(got) == sorted(SERVER_MEMBERS), got


def test_scope_without_channel_id_keeps_server_widening():
    """No channel id -> nothing to disambiguate; server scope is unchanged."""
    event = Event(
        event_type=EventType.MESSAGE_CREATE,
        data={"server_id": str(STALE_GID)},
        server_id=STALE_GID,
    )
    got = _router().get_recipients(event)
    assert sorted(got) == sorted(SERVER_MEMBERS), got


def test_probe_unavailable_keeps_existing_fallback():
    """An unavailable authoritative probe preserves the prior policy."""

    class _NoProbe(_Servers):
        channel_exists = None

    event = Event(
        event_type=EventType.MESSAGE_CREATE,
        data={"channel_id": str(DM_CID)},
        server_id=STALE_GID,
        channel_id=DM_CID,
    )
    got = _router(servers=_NoProbe()).get_recipients(event)
    assert sorted(got) == sorted(SERVER_MEMBERS), got


def test_unknown_channel_keeps_server_widening():
    """No DM participants -> not proven to be a DM; keep the fallback policy."""

    class _NoParticipants(_Messaging):
        def get_participant_ids(self, channel_id):
            return []

    router = EventRouter(servers_module=_Servers(), messaging_module=_NoParticipants())
    event = Event(
        event_type=EventType.MESSAGE_CREATE,
        data={"channel_id": str(DM_CID)},
        server_id=STALE_GID,
        channel_id=DM_CID,
    )
    got = router.get_recipients(event)
    assert sorted(got) == sorted(SERVER_MEMBERS), got
