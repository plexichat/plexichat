"""Channel-scoped search must read each srv_channels row only once.

``_get_accessible_conversations(channel_id=...)`` used to load the
``srv_channels`` row for its ``conversation_id`` and then call
``_can_access_channel(user_id, channel_id)``, which re-read the SAME row just
to obtain ``server_id`` for the ``messages.read`` gate. Every channel-scoped
message search (``GET /search/messages?channel_id=...``) therefore paid two
identical point reads where one sufficed. The gate now reuses the loaded row
through ``_can_access_channel_row``, mirroring the thread-visibility fix.
"""

import pytest

from src.core.search.manager.access import AccessControlMixin

pytestmark = [pytest.mark.unit, pytest.mark.search]

_CHANNEL_ID = 42
_SERVER_ID = 5
_CONVERSATION_ID = 77
_VIEWER_ID = 11


class _ChannelSpyDB:
    """Counts point reads of ``srv_channels``."""

    def __init__(self):
        self.channel_reads = []

    def fetch_one(self, sql, params=()):
        if "FROM srv_channels" in sql:
            self.channel_reads.append((sql, tuple(params)))
            return {"conversation_id": _CONVERSATION_ID, "server_id": _SERVER_ID}
        return None

    def fetch_all(self, sql, params=()):
        return []

    def execute(self, sql, params=()):
        return None


class _FakeServers:
    def __init__(self, allow=True):
        self.calls = []
        self.allow = allow

    def has_permission(self, user_id, server_id, permission, channel_id=None):
        self.calls.append((user_id, server_id, permission, channel_id))
        return self.allow


class _ChannelGateManager(AccessControlMixin):
    def __init__(self, db, servers):
        self._db = db
        self._servers = servers


def _manager(allow=True):
    db = _ChannelSpyDB()
    servers = _FakeServers(allow=allow)
    return _ChannelGateManager(db, servers), db, servers


def test_channel_scoped_search_reads_srv_channels_once():
    mgr, db, servers = _manager(allow=True)

    convs = mgr._get_accessible_conversations(_VIEWER_ID, channel_id=_CHANNEL_ID)

    assert convs == [_CONVERSATION_ID]
    # Pre-fix: two `... FROM srv_channels WHERE id = ?` reads (one for the
    # conversation alias, a second inside _can_access_channel for server_id).
    assert len(db.channel_reads) == 1, (
        "channel-scoped search re-read the srv_channels row: "
        f"{len(db.channel_reads)} point reads"
    )
    # Gate semantics preserved: one messages.read check with the row's server.
    assert servers.calls == [(_VIEWER_ID, _SERVER_ID, "messages.read", _CHANNEL_ID)]


def test_channel_scoped_search_denied_still_reads_once():
    mgr, db, servers = _manager(allow=False)

    assert mgr._get_accessible_conversations(_VIEWER_ID, channel_id=_CHANNEL_ID) == []
    assert len(db.channel_reads) == 1
    assert servers.calls == [(_VIEWER_ID, _SERVER_ID, "messages.read", _CHANNEL_ID)]


def test_can_access_channel_standalone_parity():
    """The public gate helper still reads exactly once and checks the grant."""
    mgr, db, servers = _manager(allow=True)

    assert mgr._can_access_channel(_VIEWER_ID, _CHANNEL_ID) is True
    assert len(db.channel_reads) == 1
    assert servers.calls == [(_VIEWER_ID, _SERVER_ID, "messages.read", _CHANNEL_ID)]
