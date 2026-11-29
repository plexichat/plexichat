"""SECURITY: bulk message-id retrieval must recheck a live messages.read grant.

``RetrievalMixin.get_message`` and ``search_messages`` enforce the
authoritative backing-channel ``messages.read`` grant, but the bulk
``get_messages_by_ids`` entry point authorised on participation alone. For a
server channel, ``is_participant`` grants every member of the parent server
participation regardless of the per-channel read permission, so a member
denied reads on a private channel could still receive its content through
this path (e.g. poll-result enrichment). The gate is checked once per
conversation and an unproven verdict drops the rows.

Run with: pytest -n 0 -q src/tests/messaging/test_message_bulk_retrieve_live_read_gate.py
"""

import pytest

from src.core.messaging.models import Message
from src.core.messaging.services.message import retrieval as retrieval_mod
from src.core.messaging.services.message.retrieval import RetrievalMixin

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.messaging]

USER = 42
CONV = 8302
CHANNEL = 8301
SERVER = 8303
MSG = 8304
MSG2 = 8305


class _Participants:
    def __init__(self, participant=True):
        self.participant = participant

    def is_participant(self, conversation_id, user_id):
        return self.participant


class _Repo:
    def __init__(self, rows):
        self.rows = rows

    def get_batch_by_ids(self, message_ids):
        wanted = set(message_ids)
        return [row for row in self.rows if row["id"] in wanted]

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
    def get_batch_by_messages(self, message_ids):
        return {}


class _Attachments:
    def get_batch_by_messages(self, message_ids):
        return {}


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


def _row(message_id, content):
    return {
        "id": message_id,
        "conversation_id": CONV,
        "author_id": 99,
        "content": content,
        "created_at": 1,
        "updated_at": 1,
    }


def _service(monkeypatch, servers, *, participant=True, two_messages=False):
    rows = [_row(MSG, "private-channel-secret")]
    if two_messages:
        rows.append(_row(MSG2, "second-private-secret"))
    svc = object.__new__(RetrievalMixin)
    svc._repo = _Repo(rows)
    svc._participant_svc = _Participants(participant)
    svc._pin_repo = _Pins()
    svc._attachment_repo = _Attachments()
    monkeypatch.setattr(retrieval_mod, "_get_servers_module", lambda: servers)
    # Avoid cross-test leakage of the backing-channel scope cache.
    monkeypatch.setattr(
        retrieval_mod, "coalesced_cache_get", lambda key, loader: loader()
    )
    monkeypatch.setattr(retrieval_mod, "cache_set", lambda *a, **k: None)
    return svc, servers


def test_bulk_read_denied_when_messages_read_revoked(monkeypatch):
    svc, servers = _service(monkeypatch, _Servers(allowed=False))
    assert svc.get_messages_by_ids(USER, [MSG]) == {}
    assert servers.calls == [(USER, SERVER, "messages.read", CHANNEL)]


def test_bulk_read_allowed_when_messages_read_granted(monkeypatch):
    svc, servers = _service(monkeypatch, _Servers(allowed=True))
    result = svc.get_messages_by_ids(USER, [MSG])
    assert set(result) == {MSG}
    assert result[MSG].content == "private-channel-secret"
    assert servers.calls == [(USER, SERVER, "messages.read", CHANNEL)]


def test_bulk_dm_without_backing_channel_not_gated(monkeypatch):
    svc, servers = _service(monkeypatch, _Servers(allowed=False, backing=False))
    assert set(svc.get_messages_by_ids(USER, [MSG])) == {MSG}
    assert servers.calls == []


def test_bulk_unproven_lookup_fails_closed(monkeypatch):
    svc, _servers = _service(monkeypatch, _Servers(raises=True))
    assert svc.get_messages_by_ids(USER, [MSG]) == {}


def test_bulk_missing_permission_capability_fails_closed(monkeypatch):
    svc, _servers = _service(monkeypatch, _NoPermission(allowed=False))
    assert svc.get_messages_by_ids(USER, [MSG]) == {}


def test_bulk_revoked_participant_dropped(monkeypatch):
    svc, servers = _service(monkeypatch, _Servers(allowed=True), participant=False)
    assert svc.get_messages_by_ids(USER, [MSG]) == {}
    assert servers.calls == []


def test_bulk_read_gate_deduplicated_per_conversation(monkeypatch):
    svc, servers = _service(monkeypatch, _Servers(allowed=True), two_messages=True)
    result = svc.get_messages_by_ids(USER, [MSG, MSG2])
    assert set(result) == {MSG, MSG2}
    assert servers.calls == [(USER, SERVER, "messages.read", CHANNEL)]
