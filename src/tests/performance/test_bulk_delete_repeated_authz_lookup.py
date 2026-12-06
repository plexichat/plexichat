"""PERF: bulk delete must not repeat identical per-conversation auth lookups.

A bulk delete is scoped to one channel, so every target message asks the same
participation / ownership question about the same (conversation, caller)
pair. The backing-channel view gate was already memoized per conversation, but
the sibling authorization lookups were issued once per message: a 100-message
batch paid 100 identical participant queries. Assert the work is bounded by
distinct conversations rather than by message count.

Run with: pytest -n 0 src/tests/performance/test_bulk_delete_repeated_authz_lookup.py -q
"""

import pytest

import src.api.routes.messages.messages_crud.retrieve as retrieve_mod
from src.core.messaging.models import ParticipantRole
from src.core.messaging.services.message import edit_delete as edit_delete_mod
from src.core.messaging.services.message.edit_delete import EditDeleteMixin

pytestmark = [pytest.mark.unit, pytest.mark.performance, pytest.mark.messaging]

CONV_ID = 9202
CHANNEL_ID = 9201
VIEWER_ID = 42
AUTHOR_ID = 99
N = 8


class _Row(dict):
    """get_by_id row with attribute-free dict access used by the service."""


class _Repo:
    def __init__(self, author_id):
        self.rows = {
            i: _Row(id=i, conversation_id=CONV_ID, author_id=author_id, deleted=False)
            for i in range(1, N + 1)
        }
        self.soft_deleted = []

    def get_by_id(self, message_id):
        return self.rows.get(message_id)

    def soft_delete(self, message_id, now):
        self.soft_deleted.append(message_id)

    def hard_delete(self, message_id):
        raise AssertionError("hard_delete must not be used here")


class _Participant:
    def __init__(self, role):
        self.role = role


class _Participants:
    def __init__(self, role=ParticipantRole.OWNER):
        self.role = role
        self.is_participant_calls = []
        self.get_participant_calls = []

    def is_participant(self, conversation_id, user_id):
        self.is_participant_calls.append((conversation_id, user_id))
        return True

    def get_participant(self, conversation_id, user_id):
        self.get_participant_calls.append((conversation_id, user_id))
        return _Participant(self.role)


class _Servers:
    def get_channel_conversation_id(self, channel_id):
        return CONV_ID if channel_id == CHANNEL_ID else None

    def get_channel_by_conversation(self, conversation_id):
        if conversation_id == CONV_ID:
            return {"id": CHANNEL_ID, "server_id": 1}
        return None

    def get_channel(self, channel_id, user_id):
        return object() if channel_id == CHANNEL_ID else None

    def has_permission(self, user_id, server_id, permission, channel_id=None):
        return False


def _service(monkeypatch, repo, participants):
    svc = EditDeleteMixin(db=None)
    svc._repo = repo
    svc._participant_svc = participants
    monkeypatch.setattr(edit_delete_mod, "_get_servers_module", lambda: _Servers())
    monkeypatch.setattr(edit_delete_mod, "get_client", lambda: None)
    monkeypatch.setattr(
        edit_delete_mod, "search_remove_from_index", lambda *a, **k: None
    )
    monkeypatch.setattr(edit_delete_mod, "cache_delete", lambda *a, **k: None)
    monkeypatch.setattr(
        edit_delete_mod, "_invalidate_unread_after_delete", lambda: None
    )
    monkeypatch.setattr(svc, "_cleanup_thread_links", lambda *a, **k: None)
    monkeypatch.setattr(retrieve_mod, "_require_channel_view", lambda *a, **k: None)
    return svc


def test_bulk_delete_ownership_lookup_once_per_conversation(monkeypatch):
    repo = _Repo(author_id=AUTHOR_ID)
    participants = _Participants()
    svc = _service(monkeypatch, repo, participants)

    result = svc.delete_messages_bulk(
        VIEWER_ID, list(range(1, N + 1)), conversation_id=CONV_ID
    )

    assert result["success_count"] == N
    assert result["deleted_ids"] == list(range(1, N + 1))
    assert participants.get_participant_calls == [(CONV_ID, VIEWER_ID)]


def test_bulk_delete_author_participation_lookup_once_per_conversation(monkeypatch):
    repo = _Repo(author_id=VIEWER_ID)
    participants = _Participants()
    svc = _service(monkeypatch, repo, participants)

    result = svc.delete_messages_bulk(
        VIEWER_ID, list(range(1, N + 1)), conversation_id=CONV_ID
    )

    assert result["success_count"] == N
    assert participants.is_participant_calls == [(CONV_ID, VIEWER_ID)]
