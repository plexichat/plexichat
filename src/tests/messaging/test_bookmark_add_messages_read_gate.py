"""SECURITY: creating a bookmark must re-verify the message channel view grant.

Bookmark *reads* are gated on the backing channel's ``messages.read``
(:meth:`BookmarkService._conversation_read_allowed`), but the write path
``add_bookmark`` only checked conversation participation. For a server channel
participation is granted to every member of the parent server regardless of
channel view, so a member denied view by a channel override could still create
a bookmark on a private-channel message -- mutating interaction state they have
no grant for, and getting a success-vs-404 existence oracle.

The gate must be checked against the message's REAL conversation id (not the
caller-supplied channel-id alias), must run before the INSERT, and a denial or
an unresolvable gate must fail closed. A genuine DM/group still bookmarks.

The gate's own resolution semantics (unwired servers, aliases, permission
failures) are covered by the neighbouring read-gate tests; this test targets
the mutation path wiring it in.

Run with::

    pytest -n 0 -q src/tests/messaging/test_bookmark_add_messages_read_gate.py
"""

from types import SimpleNamespace

import pytest

from src.core.messaging.services.bookmarks import BookmarkService

pytestmark = [pytest.mark.unit, pytest.mark.security]

USER = 42
MSG = 5000
CHANNEL = 6000
CONVERSATION = 7000


class _DB:
    """Minimal DB stub: one message row, no pre-existing bookmarks."""

    def __init__(self, conversation_id):
        self.conversation_id = conversation_id
        self.inserts = []

    def fetch_one(self, query, params=None):
        if "FROM msg_messages" in query:
            return {"conversation_id": self.conversation_id}
        if "FROM srv_channels" in query:
            # The claimed id may front the conversation; only that exact pair
            # proves the alias belongs to the message's home channel.
            if (
                params
                and int(params[0]) == CHANNEL
                and int(params[1]) == self.conversation_id
            ):
                return {"1": 1}
            return None
        if "FROM user_bookmarks" in query:
            if "COUNT(*)" in query:
                return {"count": len(self.inserts)}
            return None  # no duplicate row
        return None

    def execute(self, query, params=None):
        if query.strip().upper().startswith("INSERT INTO USER_BOOKMARKS"):
            self.inserts.append(params)
            return SimpleNamespace(rowcount=1)
        return SimpleNamespace(rowcount=1)


class _ParticipantSvc:
    """Models ParticipantService: server membership alone grants participation."""

    def is_participant(self, conversation_id, user_id):
        return True


class _Messaging:
    def __init__(self):
        self._participant_svc = _ParticipantSvc()


@pytest.fixture(autouse=True)
def _view_gate(monkeypatch):
    """Controlled stand-in for the real channel view gate.

    Returns a mutable holder: ``holder["allowed"]`` decides the verdict and
    ``holder["calls"]`` records ``(user_id, conversation_id)`` pairs so the
    test can prove the authoritative message conversation was re-checked.
    """
    holder = {"allowed": True, "calls": []}

    def _gate(self, user_id, conversation_id):
        holder["calls"].append((user_id, conversation_id))
        return holder["allowed"]

    monkeypatch.setattr(BookmarkService, "_conversation_read_allowed", _gate)
    return holder


def _service(conversation_id=CONVERSATION):
    db = _DB(conversation_id)
    return BookmarkService(db, _Messaging()), db


class TestBookmarkAddMessagesReadGate:
    def test_channel_bookmark_denied_without_view(self, _view_gate):
        """Hostile mutation: participant but no view grant on the home channel."""
        _view_gate["allowed"] = False

        svc, db = _service()
        # Pre-fix this inserted a bookmark: participation was the only gate.
        with pytest.raises(PermissionError):
            svc.add_bookmark(USER, MSG, CHANNEL)
        assert db.inserts == [], "denied gate must stop the INSERT"
        assert (USER, CONVERSATION) in _view_gate["calls"], (
            "must re-check the message's REAL conversation, not the URL alias"
        )

    def test_conversation_alias_bookmark_denied_without_view(self, _view_gate):
        _view_gate["allowed"] = False

        svc, db = _service()
        with pytest.raises(PermissionError):
            svc.add_bookmark(USER, MSG, CONVERSATION)
        assert db.inserts == []
        assert (USER, CONVERSATION) in _view_gate["calls"]

    def test_channel_bookmark_allowed_with_view(self, _view_gate):
        """Positive control: a viewer can still bookmark the channel message."""
        _view_gate["allowed"] = True

        svc, db = _service()
        svc.add_bookmark(USER, MSG, CHANNEL)
        assert len(db.inserts) == 1
        assert (USER, CONVERSATION) in _view_gate["calls"]

    def test_dm_bookmark_still_checked_and_allowed(self, _view_gate):
        _view_gate["allowed"] = True

        svc, db = _service()
        svc.add_bookmark(USER, MSG, CONVERSATION)
        assert len(db.inserts) == 1
        assert (USER, CONVERSATION) in _view_gate["calls"]
