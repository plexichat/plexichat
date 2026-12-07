"""Set-based conversation resolution must read each srv_channels row once.

``_get_accessible_conversations`` loads the caller's candidate channels from
``srv_channels`` (joined with their memberships, or filtered by ``server_id``)
and ``_can_access_channels_bulk`` then re-read the SAME rows by id just to
obtain ``server_id`` for the ``messages.read`` gate. The channel-scoped path
was already fixed to reuse the row in hand; these tests pin the same invariant
for the general and server-scoped paths: one ``srv_channels`` read, the
per-channel gate still resolved (batch API or canonical fallback), and the
same conversation ids returned.
"""

import pytest

from src.core.search.manager.access import AccessControlMixin

pytestmark = [pytest.mark.unit, pytest.mark.search]

_VIEWER_ID = 11
_SERVER_A = 5
_SERVER_B = 6
# (channel_id, conversation_id, server_id)
_CHANNELS = [(42, 77, _SERVER_A), (43, 78, _SERVER_A), (44, 79, _SERVER_B)]


class _SrvChannelsSpyDB:
    """Counts every read of ``srv_channels`` and mirrors the real projections."""

    def __init__(self, channels):
        self.channels = list(channels)
        self.srv_channels_reads = 0

    def fetch_all(self, sql, params=()):
        if "FROM srv_channels c" in sql and "JOIN srv_members" in sql:
            self.srv_channels_reads += 1
            # The real projection only carries server_id once the query asks
            # for it: a fix that forgets to select it fails here, not silently.
            include_server = "c.server_id" in sql
            return [
                {
                    "channel_id": cid,
                    "conversation_id": conv,
                    **({"server_id": sid} if include_server else {}),
                }
                for cid, conv, sid in self.channels
            ]
        if "FROM srv_channels" in sql and "WHERE server_id = ?" in sql:
            self.srv_channels_reads += 1
            return [
                {"channel_id": cid, "conversation_id": conv}
                for cid, conv, sid in self.channels
                if sid == params[0]
            ]
        if "FROM srv_channels" in sql:
            self.srv_channels_reads += 1
            requested = {p for p in params if isinstance(p, int)}
            return [
                {"id": cid, "server_id": sid}
                for cid, _conv, sid in self.channels
                if not requested or cid in requested
            ]
        if "FROM msg_participants" in sql:
            return []
        if "FROM msg_conversations" in sql:
            return []
        return []

    def fetch_one(self, sql, params=()):
        return None


class _BatchRoleHandler:
    def __init__(self, allow=True):
        self.allow = allow
        self.calls = []

    def get_permissions_batch(self, user_id, server_id, channel_ids):
        self.calls.append((user_id, server_id, tuple(sorted(channel_ids))))
        if not self.allow:
            return {cid: {} for cid in channel_ids}
        return {cid: {"messages.read": True} for cid in channel_ids}


class _FakeServers:
    def __init__(self, allow=True, with_batch=True):
        self.role_handler = _BatchRoleHandler(allow=allow)
        if not with_batch:
            self.role_handler.get_permissions_batch = None
        self.per_channel_calls = []

    def has_permission(self, user_id, server_id, permission, channel_id=None):
        self.per_channel_calls.append((user_id, server_id, permission, channel_id))
        return True


class _AccessManager(AccessControlMixin):
    def __init__(self, db, servers):
        self._db = db
        self._servers = servers


def test_general_scope_reads_srv_channels_once():
    db = _SrvChannelsSpyDB(_CHANNELS)
    servers = _FakeServers()
    mgr = _AccessManager(db, servers)

    convs = mgr._get_accessible_conversations(_VIEWER_ID)

    assert sorted(convs) == [77, 78, 79]
    # Pre-fix: the candidate read plus the bulk id re-read = 2.
    assert db.srv_channels_reads == 1
    # Permissions still resolved per server through the batch API.
    assert servers.role_handler.calls == [
        (_VIEWER_ID, _SERVER_A, (42, 43)),
        (_VIEWER_ID, _SERVER_B, (44,)),
    ]


def test_server_scope_reads_srv_channels_once():
    db = _SrvChannelsSpyDB(_CHANNELS)
    servers = _FakeServers()
    mgr = _AccessManager(db, servers)

    convs = mgr._get_accessible_conversations(_VIEWER_ID, server_id=_SERVER_A)

    assert sorted(convs) == [77, 78]
    assert db.srv_channels_reads == 1
    assert servers.role_handler.calls == [(_VIEWER_ID, _SERVER_A, (42, 43))]


def test_general_scope_denied_channel_is_excluded():
    """Reusing the row must not bypass the messages.read gate."""
    db = _SrvChannelsSpyDB(_CHANNELS)
    servers = _FakeServers(allow=False)
    mgr = _AccessManager(db, servers)

    assert mgr._get_accessible_conversations(_VIEWER_ID) == []
    assert db.srv_channels_reads == 1


def test_general_scope_without_batch_api_still_reads_once():
    """The pre-resolved server map also serves the per-channel fallback."""
    db = _SrvChannelsSpyDB(_CHANNELS)
    servers = _FakeServers(with_batch=False)
    mgr = _AccessManager(db, servers)

    convs = mgr._get_accessible_conversations(_VIEWER_ID)

    assert sorted(convs) == [77, 78, 79]
    assert db.srv_channels_reads == 1
    assert {c[3] for c in servers.per_channel_calls} == {42, 43, 44}
