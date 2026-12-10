"""PERF: edit history reuses the row ``edit_message`` already validated.

``edit_message`` fetches the message row and authorizes it (existence,
deletion, authorship, participation, live channel view) before writing the
edit. ``record_edit`` then re-read the same row and re-probed participation,
two synchronous round trips for verdicts the caller had just established.
The caller now hands its validated row over; the standalone path (no row)
keeps its self-validation. Call-count assertions only (no timing).
"""

import pytest

from src.core.messaging.exceptions import (
    ConversationAccessDeniedError,
    MessageNotFoundError,
)
from src.core.messaging.services.edit_history import EditHistoryService

pytestmark = [pytest.mark.unit, pytest.mark.messaging]


def _count_queries(db):
    """Run the block and return the SQL statements executed, in order."""
    statements = []
    original = db.execute

    def counting(query, params=None, *args, **kwargs):
        statements.append(" ".join((query or "").split()))
        return original(query, params, *args, **kwargs)

    db.execute = counting
    return statements, lambda: setattr(db, "execute", original)


def test_edit_does_not_reload_or_recheck_the_row_it_validated(dm_with_message, db):
    user1, _user2, _dm, msg, _polls, messaging = dm_with_message
    svc = messaging._message_svc

    statements, restore = _count_queries(db)
    try:
        edited = svc.edit_message(user1.id, msg.id, "edited for history perf")
    finally:
        restore()

    assert edited.id == msg.id
    assert edited.content == "edited for history perf"

    row_reads = [
        s for s in statements if s.startswith("SELECT * FROM msg_messages WHERE id = ?")
    ]
    participation_probes = [
        s
        for s in statements
        if s.startswith(
            "SELECT deleted, conversation_type FROM msg_conversations WHERE id = ?"
        )
    ]
    # One read by edit_message itself; record_edit reuses that row. One
    # participation probe by edit_message; history recording reuses it too.
    assert len(row_reads) == 1, row_reads
    assert len(participation_probes) == 1, participation_probes
    # The history row itself is still recorded.
    assert any("INSERT INTO msg_edit_history" in s for s in statements)


def test_record_edit_standalone_still_validates(dm_with_message):
    user1, user2, _dm, msg, _polls, messaging = dm_with_message
    svc = EditHistoryService(
        messaging._message_svc._db,
        messaging._message_svc._participant_svc,
        encryption_enabled=False,
    )

    # A non-author cannot record history without the caller's validated row.
    with pytest.raises(ConversationAccessDeniedError):
        svc.record_edit(user2.id, msg.id, "prior content")

    # A missing message fails closed.
    with pytest.raises(MessageNotFoundError):
        svc.record_edit(user1.id, msg.id + 1, "prior content")

    # The author can still record it directly.
    assert svc.record_edit(user1.id, msg.id, "prior content") is True
