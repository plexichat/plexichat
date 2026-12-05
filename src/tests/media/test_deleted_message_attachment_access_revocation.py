"""SECURITY: deleting a message must revoke its attachment's media grant.

``MediaManager.check_file_access`` derives a per-file grant from the
``msg_messages JOIN msg_attachments`` rows that reference the file. A message
soft-delete sets ``msg_messages.deleted = 1`` but deliberately leaves the
attachment row's own ``deleted`` flag at 0. When the access query does not also
require ``m.deleted = 0``, the deleted message's reference keeps granting the
file to every still-participating user -- so a former viewer can keep
downloading the attachment (including via a still-valid, uid-bound signed URL,
whose serving route re-checks ``check_file_access`` on every request).

Run with: pytest -n 0 src/tests/media/test_deleted_message_attachment_access_revocation.py -q
"""

import pytest

from src.core.media.manager import MediaManager

pytestmark = [pytest.mark.unit, pytest.mark.security]

FILENAME = "revoked_attachment.png"
UPLOADER_ID = 99
VIEWER_ID = 42
CONV_ID = 7002


class _FakeDB:
    """Minimal DB stand-in for the ``check_file_access`` queries.

    The ``msg_messages`` adapter applies the ``m.deleted`` predicate only when
    the query actually asks for live messages, just as a real DB would.
    """

    def __init__(self, message_deleted=True, checksum="deadbeef"):
        self.message_deleted = message_deleted
        self.checksum = checksum
        self.queries = []

    def fetch_one(self, sql, params=()):
        if "FROM media_files" in sql:
            return {
                "id": 1,
                "uploaded_by": UPLOADER_ID,
                "checksum": self.checksum,
            }
        return None

    def fetch_all(self, sql, params=()):
        self.queries.append(sql)
        if "FROM msg_messages" in sql:
            if self.message_deleted and "m.deleted = 0" in sql:
                return []
            return [{"conversation_id": CONV_ID}]
        return []


class _Messaging:
    def is_participant(self, conversation_id, user_id):
        return True

    def get_conversation(self, conversation_id, user_id):
        # A genuine DM: no channel metadata, so participation suffices.
        return type("Conversation", (), {"metadata": {}})()


def _manager(db):
    manager = MediaManager.__new__(MediaManager)
    manager._db = db
    manager._messaging = _Messaging()
    manager._config = {}
    return manager


def test_deleted_message_attachment_no_longer_grants_access():
    """A soft-deleted message must not keep the file grant alive."""
    manager = _manager(_FakeDB(message_deleted=True))

    assert manager.check_file_access(FILENAME, VIEWER_ID) is False


def test_live_message_attachment_still_grants_access():
    """Legitimate access through a live message is preserved."""
    manager = _manager(_FakeDB(message_deleted=False))

    assert manager.check_file_access(FILENAME, VIEWER_ID) is True


def test_attachment_grant_queries_filter_deleted_messages():
    """Both reference-matching queries must require a live message."""
    db = _FakeDB(message_deleted=False)
    assert _manager(db).check_file_access(FILENAME, VIEWER_ID) is True
    checksum_queries = [q for q in db.queries if "FROM msg_messages" in q]
    assert checksum_queries
    assert all("m.deleted = 0" in q for q in checksum_queries)

    # Without a checksum the filename/url fallback query is used instead.
    db2 = _FakeDB(message_deleted=False, checksum=None)
    assert _manager(db2).check_file_access(FILENAME, VIEWER_ID) is True
    filename_queries = [q for q in db2.queries if "FROM msg_messages" in q]
    assert len(filename_queries) == 1
    assert "m.deleted = 0" in filename_queries[0]
