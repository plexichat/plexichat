"""``get_user_threads`` resolves ``channels.view`` once per channel, not per thread.

The public-thread visibility verdict depends only on
``(user, server, channel)`` -- thread identity never enters it -- yet
``_filter_user_threads`` re-resolved it through the servers module for every
listed public thread. On a page where a user joined many threads in the same
channel that repeated the identical permission resolution (shared-epoch
reads + cache entry) per row. The verdict is now memoized per distinct
``(server_id, channel_id)`` for the single listing call; decisions for every
row are unchanged.
"""

from unittest.mock import Mock

import pytest

from src.core.threads.manager import ThreadManager
from src.core.threads.models import AutoArchiveDuration, ThreadState, ThreadType

pytestmark = pytest.mark.unit

_FUTURE = 9_999_999_999_999
_VIEWER_ID = 42


def _row(thread_id, thread_type, channel_id=1, server_id=5):
    return {
        "id": thread_id,
        "channel_id": channel_id,
        "server_id": server_id,
        "owner_id": 7,
        "name": "thread",
        "name_encrypted": None,
        "thread_type": thread_type,
        "state": ThreadState.ACTIVE.value,
        "parent_message_id": None,
        "auto_archive_duration": AutoArchiveDuration.SEVEN_DAYS.value,
        "message_count": 0,
        "member_count": 1,
        "created_at": _FUTURE,
        "archived_at": None,
        "last_message_at": _FUTURE,
        "conversation_id": None,
        "locked": 0,
    }


class _FakeDB:
    def __init__(self, rows, live_server_ids=()):
        self.rows = rows
        self.live_server_ids = live_server_ids

    def fetch_one(self, sql, params=()):
        return None

    def fetch_all(self, sql, params=()):
        if "srv_members" in sql:
            return [{"server_id": sid} for sid in self.live_server_ids]
        return list(self.rows)

    def execute(self, sql, params=()):
        pass


def _manager(rows, granted, live_server_ids=()):
    """granted: set of (server_id, channel_id) pairs with channels.view."""
    mgr = ThreadManager(_FakeDB(rows, live_server_ids))
    servers = Mock()

    def _has_permission(user_id, server_id, permission, channel_id=None):
        assert permission == "channels.view"
        return (server_id, channel_id) in granted

    servers.has_permission = Mock(side_effect=_has_permission)
    mgr._servers = servers
    return mgr, servers


def test_many_public_threads_in_one_channel_resolve_permission_once():
    rows = [_row(10_000 + i, ThreadType.PUBLIC.value) for i in range(50)]
    mgr, servers = _manager(rows, granted={(5, 1)})

    result = mgr.get_user_threads(_VIEWER_ID)

    assert len(result) == 50
    assert servers.has_permission.call_count == 1
    assert servers.has_permission.call_args.args == (
        _VIEWER_ID,
        5,
        "channels.view",
        1,
    )


def test_permission_resolution_is_independent_of_row_count_per_channel():
    def _calls(count):
        rows = [_row(20_000 + i, ThreadType.PUBLIC.value) for i in range(count)]
        mgr, servers = _manager(rows, granted={(5, 1)})
        assert len(mgr.get_user_threads(_VIEWER_ID)) == count
        return servers.has_permission.call_count

    assert _calls(2) == 1
    assert _calls(50) == 1


def test_distinct_channels_get_distinct_verdicts_and_one_resolution_each():
    rows = (
        [
            _row(30_000 + i, ThreadType.PUBLIC.value, channel_id=1, server_id=5)
            for i in range(3)
        ]
        + [
            _row(31_000 + i, ThreadType.PUBLIC.value, channel_id=2, server_id=5)
            for i in range(3)
        ]
        + [
            _row(32_000 + i, ThreadType.PUBLIC.value, channel_id=1, server_id=9)
            for i in range(3)
        ]
    )
    # Channel 2 on server 5 is denied; the other two (server, channel) pairs pass.
    mgr, servers = _manager(rows, granted={(5, 1), (9, 1)})

    result = mgr.get_user_threads(_VIEWER_ID)

    assert {t.id for t in result} == {
        *(30_000 + i for i in range(3)),
        *(32_000 + i for i in range(3)),
    }
    assert servers.has_permission.call_count == 3
    resolved = {call.args for call in servers.has_permission.call_args_list}
    assert resolved == {
        (_VIEWER_ID, 5, "channels.view", 1),
        (_VIEWER_ID, 5, "channels.view", 2),
        (_VIEWER_ID, 9, "channels.view", 1),
    }


def test_denied_channel_hides_every_thread_in_it_with_one_resolution():
    rows = [_row(40_000 + i, ThreadType.PUBLIC.value) for i in range(10)]
    mgr, servers = _manager(rows, granted=set())

    assert mgr.get_user_threads(_VIEWER_ID) == []
    assert servers.has_permission.call_count == 1


def test_private_threads_never_trigger_channel_view_resolution():
    rows = [
        _row(50_001, ThreadType.PRIVATE.value, channel_id=1, server_id=5),
        _row(50_002, ThreadType.PRIVATE.value, channel_id=1, server_id=99),
        _row(50_003, ThreadType.PUBLIC.value, channel_id=1, server_id=5),
    ]
    # Server 5 is a live roster hit; 99 is not, so the stale private row hides.
    mgr, servers = _manager(rows, granted={(5, 1)}, live_server_ids=(5,))

    result = mgr.get_user_threads(_VIEWER_ID)

    assert [t.id for t in result] == [50_001, 50_003]
    # Only the single public thread resolves channels.view, exactly once.
    assert servers.has_permission.call_count == 1
