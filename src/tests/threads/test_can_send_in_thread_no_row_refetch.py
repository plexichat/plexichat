"""can_send_in_thread must reuse the thread row it already loaded.

The non-locked message-send path used to load the ``thread_threads`` row and
then call ``can_view_thread(user_id, thread_id)``, which loaded the *same* row
again via ``_get_thread_internal`` (and decrypted the name a second time) only
to make a visibility decision from fields already in hand. Every unlocked
thread message send therefore paid two identical point reads where one was
enough. The decision now uses ``_can_view_thread_row`` with the row in hand,
mirroring the earlier detail/listing fix: same authorization, half the reads.
"""

from unittest.mock import Mock

import pytest

from src.core.threads.manager import ThreadManager
from src.core.threads.models import AutoArchiveDuration, ThreadState, ThreadType

pytestmark = pytest.mark.unit

_VIEWER_ID = 42
_FUTURE = 9_999_999_999_999


def _row(thread_id, thread_type=ThreadType.PUBLIC.value, state=ThreadState.ACTIVE):
    return {
        "id": thread_id,
        "channel_id": 1,
        "server_id": 5,
        "owner_id": 7,
        "name": "thread",
        "name_encrypted": None,
        "thread_type": thread_type,
        "state": state.value,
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


class _CountingDB:
    """DB double that counts point reads of ``thread_threads``."""

    def __init__(self, rows):
        self.rows = rows
        self.thread_reads = []

    def fetch_one(self, sql, params=()):
        if "FROM thread_threads" in sql and "id = ?" in sql:
            self.thread_reads.append((sql, params))
            for row in self.rows:
                if row["id"] == params[0]:
                    return dict(row)
            return None
        return None

    def fetch_all(self, sql, params=()):
        return []

    def execute(self, sql, params=()):
        pass


def _manager(rows, grant=True, member=True):
    db = _CountingDB(rows)
    mgr = ThreadManager(db)
    servers = Mock()
    servers.has_permission = Mock(return_value=grant)
    mgr._servers = servers
    mgr._is_member = Mock(return_value=member)
    mgr._is_server_member = Mock(return_value=member)
    return mgr, db, servers


def test_can_send_reads_thread_row_once_public():
    mgr, db, servers = _manager([_row(100)])

    assert mgr.can_send_in_thread(_VIEWER_ID, 100) is True
    # Before: two `SELECT * FROM thread_threads WHERE id = ?` reads (the
    # second from can_view_thread). After: the loaded row is reused.
    assert len(db.thread_reads) == 1, (
        "can_send_in_thread re-read the thread row for visibility: "
        f"{len(db.thread_reads)} point reads"
    )
    assert servers.has_permission.call_count == 2
    assert servers.has_permission.call_args_list[0].args == (
        _VIEWER_ID,
        5,
        "channels.view",
        1,
    )
    assert servers.has_permission.call_args_list[1].args == (
        _VIEWER_ID,
        5,
        "messages.send",
        1,
    )


def test_can_send_reads_thread_row_once_private_member():
    mgr, db, servers = _manager(
        [_row(200, thread_type=ThreadType.PRIVATE.value)], member=True
    )

    assert mgr.can_send_in_thread(_VIEWER_ID, 200) is True
    assert len(db.thread_reads) == 1
    assert servers.has_permission.call_args.args == (
        _VIEWER_ID,
        5,
        "messages.send",
        1,
    )


def test_can_send_still_denies_unauthorized_without_refetch():
    denied, db, _ = _manager([_row(300)], grant=False)
    assert denied.can_send_in_thread(_VIEWER_ID, 300) is False
    assert len(db.thread_reads) == 1

    private_nonmember, db2, _ = _manager(
        [_row(400, thread_type=ThreadType.PRIVATE.value)], member=False
    )
    assert private_nonmember.can_send_in_thread(_VIEWER_ID, 400) is False
    assert len(db2.thread_reads) == 1
