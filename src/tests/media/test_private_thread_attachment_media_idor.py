"""SECURITY: private-thread attachments must respect thread membership.

A thread is backed by a parent server channel, and its messaging conversation
carries that parent channel id in ``msg_conversations.metadata``. For a
*private* thread, however, the authoritative audience is the thread's own
member set (``thread_members``) plus live server membership -- the threads
module deliberately hides a private thread from non-members even when they can
view the parent channel.

``MediaManager.check_file_access`` step 2 grants a file to anyone who
participates in a conversation where the uploader attached it. For server
conversations ``is_participant`` is true for every member of the server, and
the channel-view gate below it resolves the *parent* channel from the thread
conversation metadata. A server member who is not a member of the private
thread can therefore download its attachments straight from
``/api/v1/media/attachments/{filename}`` -- the same class of IDOR already
fixed for private channels, but the thread boundary was never consulted.

Run with: pytest src/tests/media/test_private_thread_attachment_media_idor.py -q -n 0
"""

from types import SimpleNamespace

import pytest

from src.core.media.manager import MediaManager

pytestmark = [pytest.mark.unit, pytest.mark.security]

SERVER_ID = 8001
PARENT_CHANNEL_ID = 7001
THREAD_ID = 7100
CONV_ID = 7002
UPLOADER_ID = 99
THREAD_MEMBER_ID = 42
OUTSIDER_ID = 43
FILENAME = "private_thread_secret.png"


class _FakeDB:
    """Minimal DB stand-in returning the rows ``check_file_access`` selects."""

    def __init__(self, thread_members, thread_type="private"):
        self.thread_members = {int(uid) for uid in thread_members}
        self.thread_type = thread_type
        self.thread_member_queries = []

    def fetch_one(self, sql, params=()):
        if "FROM media_files" in sql:
            return {"id": 1, "uploaded_by": UPLOADER_ID, "checksum": None}
        if "FROM thread_threads" in sql:
            return {
                "id": THREAD_ID,
                "server_id": SERVER_ID,
                "thread_type": self.thread_type,
            }
        if "FROM thread_members" in sql:
            self.thread_member_queries.append(tuple(params))
            return {"1": 1} if int(params[1]) in self.thread_members else None
        if "FROM auth_users" in sql or "FROM srv_servers" in sql:
            return {"count": 0}
        return None

    def fetch_all(self, sql, params=()):
        if "FROM msg_messages" in sql:
            # The uploader attached the file to a message in the thread conv.
            return [{"conversation_id": CONV_ID}]
        return []


class _Messaging:
    """Stand-in whose participant gate is satisfied (server membership)."""

    def is_participant(self, conversation_id, user_id):
        return True

    def get_conversation(self, conversation_id, user_id):
        # Thread conversations point at the PARENT channel.
        return SimpleNamespace(
            metadata={"server_id": SERVER_ID, "channel_id": PARENT_CHANNEL_ID}
        )

    def conversation_exists(self, conversation_id):
        return True

    def get_participant_ids(self, conversation_id):
        return []


class _Servers:
    """Fake servers module: the parent channel IS viewable."""

    def __init__(self):
        self.get_channel_calls = []

    def get_channel(self, channel_id, user_id):
        self.get_channel_calls.append((channel_id, user_id))
        return object()


def _manager(db):
    manager = MediaManager.__new__(MediaManager)
    manager._db = db
    manager._messaging = _Messaging()
    manager._config = {}
    return manager


def _wire(monkeypatch):
    import src.api as api

    servers = _Servers()
    monkeypatch.setattr(api, "get_servers", lambda: servers)
    return servers


def test_private_thread_outsider_denied(monkeypatch):
    """Parent-channel view alone must not unlock a private thread's file."""
    db = _FakeDB(thread_members={THREAD_MEMBER_ID})
    _wire(monkeypatch)

    assert _manager(db).check_file_access(FILENAME, OUTSIDER_ID) is False


def test_private_thread_member_allowed(monkeypatch):
    """Legitimate access preserved: an actual thread member may read it."""
    db = _FakeDB(thread_members={THREAD_MEMBER_ID})
    _wire(monkeypatch)

    assert _manager(db).check_file_access(FILENAME, THREAD_MEMBER_ID) is True


def test_public_thread_still_governed_by_channel_view(monkeypatch):
    """Public threads keep the parent-channel rule (no thread membership)."""
    db = _FakeDB(thread_members=set(), thread_type="public")
    _wire(monkeypatch)

    assert _manager(db).check_file_access(FILENAME, OUTSIDER_ID) is True
