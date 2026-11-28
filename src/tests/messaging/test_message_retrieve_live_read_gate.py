"""SECURITY: core message retrieval must recheck a live messages.read grant.

``RetrievalMixin.get_message`` returned a message on participation alone.
For a server channel, ``is_participant`` grants every member of the parent
server participation regardless of the per-channel ``messages.read``
permission. Both the cached ``msg:obj:{id}`` path and the DB path skipped the
live read grant, so a service-layer caller (which bypasses the route gate)
could fetch a private-channel message by client-supplied message id, and a
warm cache entry survived revocation of messages.read.

Run with: pytest src/tests/messaging/test_message_retrieve_live_read_gate.py -q -n 0
"""

import pytest

from src.core.database.cache import serialization
from src.core.messaging.exceptions import ConversationAccessDeniedError
from src.core.messaging.models import Message
from src.core.messaging.services.message import retrieval as retrieval_mod
from src.core.messaging.services.message.retrieval import RetrievalMixin

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.messaging]

USER = 42
CONV = 8302
CHANNEL = 8301
SERVER = 8303
MSG = 8304


class _Participants:
    def __init__(self, participant=True):
        self.participant = participant

    def is_participant(self, conversation_id, user_id):
        return self.participant


class _Repo:
    def __init__(self, row):
        self.row = row
        self.get_calls = []

    def get_by_id(self, message_id):
        self.get_calls.append(message_id)
        return self.row if message_id == MSG else None

    @staticmethod
    def row_to_model(row, pin_info=None):
        return Message(
            id=row["id"],
            conversation_id=row["conversation_id"],
            author_id=row["author_id"],
            content=row["content"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )


class _Pins:
    def get_by_message(self, message_id):
        return None


class _Attachments:
    def get_by_message(self, message_id):
        return []

    @staticmethod
    def row_to_model(row):
        return row


class _Servers:
    def __init__(self, *, allowed=True, backing=True, raises=False):
        self.allowed = allowed
        self.backing = backing
        self.raises = raises
        self.calls = []

    def get_channel_by_conversation(self, conversation_id):
        if self.backing and conversation_id == CONV:
            return {"id": CHANNEL, "server_id": SERVER}
        return None

    def has_permission(self, user_id, server_id, permission, channel_id=None):
        self.calls.append((user_id, server_id, permission, channel_id))
        if self.raises:
            raise RuntimeError("permission store unavailable")
        return self.allowed


class _NoPermission(_Servers):
    has_permission = None


def _service(monkeypatch, servers, *, participant=True, cached=False):
    row = {
        "id": MSG,
        "conversation_id": CONV,
        "author_id": 99,
        "content": "private-channel-secret",
        "created_at": 1,
        "updated_at": 1,
    }
    svc = object.__new__(RetrievalMixin)
    svc._repo = _Repo(row)
    svc._participant_svc = _Participants(participant)
    svc._pin_repo = _Pins()
    svc._attachment_repo = _Attachments()
    if cached:
        payload = serialization.ensure_serializable(
            Message(
                id=MSG,
                conversation_id=CONV,
                author_id=99,
                content="private-channel-secret",
                created_at=1,
                updated_at=1,
            )
        )
        monkeypatch.setattr(retrieval_mod, "cache_get", lambda key: payload)
    else:
        monkeypatch.setattr(retrieval_mod, "cache_get", lambda key: None)
    monkeypatch.setattr(retrieval_mod, "cache_set", lambda *a, **k: None)
    monkeypatch.setattr(retrieval_mod, "_get_servers_module", lambda: servers)
    return svc, svc._repo, servers


def test_cached_read_denied_when_messages_read_revoked(monkeypatch):
    svc, repo, servers = _service(monkeypatch, _Servers(allowed=False), cached=True)
    with pytest.raises(ConversationAccessDeniedError):
        svc.get_message(USER, MSG)
    # Served from cache; the DB must never be consulted on the denial.
    assert repo.get_calls == []
    assert servers.calls == [(USER, SERVER, "messages.read", CHANNEL)]


def test_db_read_denied_when_messages_read_revoked(monkeypatch):
    svc, repo, servers = _service(monkeypatch, _Servers(allowed=False))
    with pytest.raises(ConversationAccessDeniedError):
        svc.get_message(USER, MSG)
    assert servers.calls == [(USER, SERVER, "messages.read", CHANNEL)]


def test_read_allowed_when_messages_read_granted(monkeypatch):
    svc, repo, servers = _service(monkeypatch, _Servers(allowed=True), cached=True)
    msg = svc.get_message(USER, MSG)
    assert msg is not None and msg.id == MSG
    assert servers.calls == [(USER, SERVER, "messages.read", CHANNEL)]


def test_dm_without_backing_channel_not_gated(monkeypatch):
    svc, repo, servers = _service(monkeypatch, _Servers(allowed=False, backing=False))
    msg = svc.get_message(USER, MSG)
    assert msg is not None and msg.conversation_id == CONV
    assert servers.calls == []


def test_unproven_permission_fails_closed(monkeypatch):
    svc, repo, servers = _service(monkeypatch, _Servers(raises=True))
    with pytest.raises(ConversationAccessDeniedError):
        svc.get_message(USER, MSG)


def test_missing_permission_capability_fails_closed(monkeypatch):
    svc, repo, servers = _service(monkeypatch, _NoPermission(allowed=False))
    with pytest.raises(ConversationAccessDeniedError):
        svc.get_message(USER, MSG)


def test_revoked_participant_cannot_use_cache(monkeypatch):
    svc, repo, servers = _service(
        monkeypatch, _Servers(allowed=True), participant=False, cached=True
    )
    assert svc.get_message(USER, MSG) is None
