"""SECURITY: a poll's backing message must still be live to be read or voted on.

Deleting a message soft-deletes ``msg_messages.deleted`` but deliberately keeps
the per-member participation rows, server grants, poll rows and vote rows
alive. ``messaging.get_message()`` returns such a row (it has no ``deleted``
filter), so a poll auth gate that only checks participation + channel view
keeps serving a deleted message's poll and keeps accepting votes on it.
Reactions already deny this via ``_get_message``'s ``deleted = 0`` predicate;
polls must apply the same liveness check in their shared gate.

Run with::

    pytest src/tests/polls/test_poll_deleted_message_interaction.py -q -n 0
"""

import pytest

from src.core.polls.exceptions import PollNotFoundError
from src.core.polls.manager.base import PollManagerBase
from src.core.polls.manager.reading import (
    ReadingMixin,
    _can_view_poll_message,
    _can_view_poll_message_obj,
)
from src.core.polls.manager.voting import VotingMixin
from src.core.polls.models import PollResultsVisibility
from src.core.polls.read_cache import PollReadCache

pytestmark = [pytest.mark.unit, pytest.mark.security]

POLL = 7400
MSG = 7401
VOTER = 42
OPT = 9100

POLL_ROW = {
    "id": POLL,
    "message_id": MSG,
    "question": "deleted-message-poll",
    "question_encrypted": None,
    "created_by": VOTER,
    "created_at": 100,
    "ends_at": None,
    "ended_at": None,
    "allow_multiple_choice": False,
    "results_visibility": PollResultsVisibility.ALWAYS.value,
}


class _Msg:
    """A message model; ``conversation_id = None`` keeps this a DM (no channel gate)."""

    def __init__(self, deleted):
        self.conversation_id = None
        self.deleted = deleted


class _Messaging:
    def __init__(self, deleted):
        self.deleted = deleted

    def get_message(self, user_id, message_id):
        return _Msg(self.deleted)


class _DB:
    def fetch_one(self, sql, params=()):
        if "SELECT message_id FROM poll_polls" in sql:
            return {"message_id": MSG}
        if "FROM poll_polls" in sql:
            return dict(POLL_ROW)
        if "SUM(CASE WHEN user_id = ?" in sql:
            return {"count": 0, "mine": 0}
        return None

    def fetch_all(self, sql, params=()):
        if "FROM poll_options" in sql:
            return []
        return []


class _Mgr:
    get_poll = ReadingMixin.get_poll
    can_access_poll = ReadingMixin.can_access_poll
    _row_to_poll = ReadingMixin._row_to_poll
    _voter_stats = ReadingMixin._voter_stats
    _has_voted = ReadingMixin._has_voted
    _voter_count = ReadingMixin._voter_count
    _can_view_results = ReadingMixin._can_view_results
    _poll_read_key = PollManagerBase._poll_read_key
    _invalidate_poll_read_cache = PollManagerBase._invalidate_poll_read_cache
    vote = VotingMixin.vote

    def __init__(self, deleted):
        self._db = _DB()
        self._messaging = _Messaging(deleted)
        self._poll_read_cache = PollReadCache()
        self._encrypt_polls = False
        self._config = {"min_options": 2, "max_options": 10}

    def _require_messaging(self):
        return self._messaging

    def _get_timestamp(self):
        return 1000

    def _generate_id(self):
        return 1

    def _emit_poll_update(self, poll, actor_id, action):
        pass

    def _end_poll(self, poll_id):
        pass


def test_live_message_passes_gate_control():
    """Non-vacuity: with only the deleted flag changed the live message passes."""
    assert _can_view_poll_message(_Messaging(False), MSG, VOTER) is True


def test_deleted_message_denies_poll_view_gate():
    assert _can_view_poll_message(_Messaging(True), MSG, VOTER) is False
    # The batched path shares the object-level gate and carries either shape.
    assert _can_view_poll_message_obj(None, _Msg(True), VOTER) is False
    assert (
        _can_view_poll_message_obj(None, {"deleted": 1, "conversation_id": None}, VOTER)
        is False
    )


def test_deleted_message_poll_is_inaccessible_and_unvotable():
    mgr = _Mgr(deleted=True)
    assert mgr.can_access_poll(POLL, VOTER) is False
    assert mgr.get_poll(POLL, VOTER) is None
    with pytest.raises(PollNotFoundError):
        mgr.vote(VOTER, POLL, [OPT])
