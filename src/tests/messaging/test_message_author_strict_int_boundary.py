"""Regression: message delete authorship must not come from a coerced id.

``delete_message`` and ``delete_messages_bulk`` derive ``is_author`` from
``msg_row["author_id"] == user_id`` against the authoritative ``msg_messages``
row. A malformed-but-coercible value in that column (a float id such as
``7.0``, or ``True``) compares equal to a non-author's integer id with loose
``==``, so an ordinary participant is promoted to author and can delete --
even hard-delete -- another user's message. The authorship gate must require
a genuine integer from the row before it proves authorship.

Run with: pytest -n 0 src/tests/messaging/test_message_author_strict_int_boundary.py
"""

from types import SimpleNamespace

import pytest

from src.core.messaging.exceptions import MessageAccessDeniedError
from src.core.messaging.services.message import edit_delete as ed


class _Repo:
    def __init__(self, row):
        self.row = row
        self.calls = []

    def get_by_id(self, message_id):
        return self.row

    def soft_delete(self, message_id, now):
        self.calls.append(("soft", message_id))

    def hard_delete(self, message_id):
        self.calls.append(("hard", message_id))


def _service(row, *, participant=True, role=None):
    svc = object.__new__(ed.EditDeleteMixin)
    repo = _Repo(row)
    svc._repo = repo
    svc._participant_svc = SimpleNamespace(
        is_participant=lambda conv, uid: participant,
        get_participant=lambda conv, uid: (
            SimpleNamespace(role=role) if role is not None else None
        ),
    )
    svc._ratchet_manager = None
    svc._get_timestamp = lambda: 1000
    svc._cleanup_thread_links = lambda message_id: None
    return svc, repo


@pytest.fixture(autouse=True)
def _isolate(monkeypatch):
    """Keep the test on the authorship decision alone."""
    monkeypatch.setattr(ed, "_can_view_conversation_messages", lambda uid, cid: True)
    monkeypatch.setattr(ed, "_is_server_message_moderator", lambda uid, cid: False)
    monkeypatch.setattr(ed, "cache_delete", lambda key: None)
    monkeypatch.setattr(ed, "get_client", lambda: None)
    monkeypatch.setattr(ed, "search_remove_from_index", lambda mid: None)
    monkeypatch.setattr(ed, "_invalidate_unread_after_delete", lambda: None)


@pytest.mark.parametrize(
    "author_id, attacker_id",
    [
        (7.0, 7),  # REAL-affinity column returns a float-coded author id
        (True, 1),  # bool is an int subclass and coerces to 1
        (1.0, 1),
    ],
)
def test_malformed_author_row_does_not_grant_delete(author_id, attacker_id):
    """A coerced author id must not let a non-author delete a message."""
    row = {
        "id": 99,
        "conversation_id": 5,
        "author_id": author_id,
        "content": "someone else's message",
    }
    svc, repo = _service(row)
    # Pre-fix: `7.0 == 7` / `True == 1` is True -> is_author -> delete succeeds.
    with pytest.raises(MessageAccessDeniedError):
        svc.delete_message(attacker_id, 99)
    assert repo.calls == []


@pytest.mark.parametrize(
    "author_id, attacker_id",
    [
        (7.0, 7),
        (True, 1),
    ],
)
def test_malformed_author_row_does_not_grant_bulk_delete(author_id, attacker_id):
    """The bulk-delete path must apply the same strict authorship gate."""
    row = {
        "id": 99,
        "conversation_id": 5,
        "author_id": author_id,
        "content": "someone else's message",
    }
    svc, repo = _service(row)
    result = svc.delete_messages_bulk(attacker_id, [99])
    assert result["success_count"] == 0
    assert result["deleted_ids"] == []
    assert repo.calls == []


def test_genuine_non_author_int_row_still_denied():
    """Control: a real, different integer author id still denies deletion."""
    row = {"id": 99, "conversation_id": 5, "author_id": 8, "content": "x"}
    svc, repo = _service(row)
    with pytest.raises(MessageAccessDeniedError):
        svc.delete_message(7, 99)
    assert repo.calls == []


def test_genuine_author_int_row_still_allowed():
    """Control: a genuine integer author id keeps full delete access."""
    row = {"id": 99, "conversation_id": 5, "author_id": 7, "content": "x"}
    svc, repo = _service(row)
    assert svc.delete_message(7, 99) is True
    assert repo.calls == [("soft", 99)]
