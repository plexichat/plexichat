"""Regression: scheduled-message owner gate must reject a malformed author row.

``ScheduledMessageService.get_scheduled_message`` and
``cancel_scheduled_message`` derived ownership from ``msg_scheduled.author_id``
with a loose ``==``/``!=`` against the actor's integer id. A malformed-but-
coercible value in that authoritative column (``100.0`` for actor 100, ``True``
for actor 1) compares equal to a stranger's id, so that stranger could read or
cancel another user's scheduled message. Only a genuine integer row id may
attest to ownership; ``type()`` (not ``isinstance``) also rejects ``bool``.

Run with: pytest src/tests/messaging/test_scheduled_author_owner_type_confusion.py -q
"""

import pytest

from src.core.messaging.services.scheduled import ScheduledMessageService

SCHEDULED_ID = 7
VICTIM_ID = 100


class _DB:
    """DB stub that returns a controllable ``msg_scheduled`` owner row."""

    def __init__(self, author_id, status="pending"):
        self.author_id = author_id
        self.status = status
        self.writes = []

    def fetch_one(self, query, params=()):
        if "COUNT(*)" in query:
            return (0,)
        if "author_id, status" in query:
            return {"author_id": self.author_id, "status": self.status}
        return {
            "id": SCHEDULED_ID,
            "conversation_id": 11,
            "author_id": self.author_id,
            "content": "victim scheduled secret",
            "scheduled_at": 1,
            "status": self.status,
            "message_id": None,
            "created_at": 0,
            "updated_at": 0,
            "attachments": None,
            "attempts": 0,
            "next_retry_at": None,
        }

    def execute(self, query, params=()):
        self.writes.append((query, params))

        class _Cursor:
            rowcount = 1

        return _Cursor()


# (malformed stored author value, stranger whose id loosely equals it)
_MALFORMED = [
    (100.0, 100),  # 100.0 == 100
    (1.0, 1),      # 1.0 == 1
    (True, 1),     # True == 1 (bool is an int subclass)
]


@pytest.mark.parametrize("author_id, actor_id", _MALFORMED)
def test_malformed_author_row_denies_cancel(author_id, actor_id):
    db = _DB(author_id)
    service = ScheduledMessageService(db)
    with pytest.raises(PermissionError):
        service.cancel_scheduled_message(SCHEDULED_ID, actor_id)
    assert db.writes == [], "a non-owner cancel was committed"


@pytest.mark.parametrize("author_id, actor_id", _MALFORMED)
def test_malformed_author_row_denies_read(author_id, actor_id):
    db = _DB(author_id)
    service = ScheduledMessageService(db)
    assert service.get_scheduled_message(SCHEDULED_ID, actor_id) is None


def test_genuine_int_owner_can_still_cancel():
    db = _DB(VICTIM_ID)
    service = ScheduledMessageService(db)
    assert service.cancel_scheduled_message(SCHEDULED_ID, VICTIM_ID) is True
    assert any("UPDATE msg_scheduled" in q for q, _ in db.writes)


def test_genuine_int_owner_can_still_read():
    db = _DB(VICTIM_ID)
    service = ScheduledMessageService(db)
    data = service.get_scheduled_message(SCHEDULED_ID, VICTIM_ID)
    assert data is not None
    assert data["author_id"] == VICTIM_ID


def test_well_formed_other_owner_still_denied():
    db = _DB(VICTIM_ID)
    service = ScheduledMessageService(db)
    with pytest.raises(PermissionError):
        service.cancel_scheduled_message(SCHEDULED_ID, VICTIM_ID + 1)
