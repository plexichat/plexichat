"""Message-delete tombstone metadata is derived once per delete request.

``DeleteMixin.delete_message`` parsed the stored message metadata JSON in its
build stage to find ``poll_id`` for poll cleanup, then ``_message_to_response``
parsed the same stored JSON again while projecting the tombstone response. The
build stage now caches the single parsed dict back on the message so both
stages share one derivation. Serialized response bytes are unchanged.
"""

import json

import pytest

import src.api as api
import src.api.routes.messages.messages_crud.broadcast as broadcast
import src.api.routes.messages.messages_crud.delete as route
from src.core.auth.models import AccountType, TokenInfo

pytestmark = [pytest.mark.unit, pytest.mark.asyncio]

CHANNEL_ID = 8101
CONV_ID = 8102
MESSAGE_ID = 8103
VIEWER_ID = 42
AUTHOR_ID = 99
RAW_METADATA = json.dumps({"poll_id": 555, "note": "delete-me"})


def _viewer():
    return TokenInfo(
        valid=True,
        token_type="user",
        account_id=VIEWER_ID,
        user_id=VIEWER_ID,
        session_id=None,
        permissions={},
        rate_limit_tier="standard",
        expires_at=None,
        username="deleter",
        account_type=AccountType.USER,
    )


class _Message:
    def __init__(self):
        self.id = MESSAGE_ID
        self.conversation_id = CONV_ID
        self.author_id = AUTHOR_ID
        self.content = "delete me"
        self.created_at = 1
        self.attachments = []
        self.embeds = []
        self.metadata = RAW_METADATA


class _Messaging:
    def get_message(self, user_id, message_id):
        return _Message()

    def delete_message(self, user_id, message_id, hard_delete=False):
        return True


class _Servers:
    def get_channel_conversation_id(self, channel_id):
        return CONV_ID

    def channel_exists(self, channel_id):
        return False

    def get_channel(self, channel_id, user_id):
        return None


def _wire(monkeypatch):
    monkeypatch.setattr(api, "get_messaging", lambda: _Messaging())
    monkeypatch.setattr(api, "get_servers", lambda: _Servers())
    monkeypatch.setattr(api, "get_auth", lambda: None)
    monkeypatch.setattr(api, "get_media", lambda: None)
    monkeypatch.setattr(api, "get_db", lambda: None)
    monkeypatch.setattr(api, "get_polls", lambda: None)
    monkeypatch.setattr(api, "get_reactions", lambda: None)
    monkeypatch.setattr(api, "get_embeds", lambda: None)

    async def _noop(*args, **kwargs):
        return None

    monkeypatch.setattr(
        broadcast.BroadcastMixin, "_broadcast_message_update", _noop, raising=False
    )
    monkeypatch.setattr(
        broadcast.BroadcastMixin, "_broadcast_message_delete", _noop, raising=False
    )


def _count_raw_loads(monkeypatch):
    calls = []
    real_loads = json.loads

    def counting_loads(s, *a, **k):
        if s == RAW_METADATA:
            calls.append(s)
        return real_loads(s, *a, **k)

    # Both the route and the serializer reference the same ``json`` module
    # object, so one patch counts derivations in both build and projection.
    monkeypatch.setattr(json, "loads", counting_loads)
    return calls


@pytest.mark.asyncio
async def test_delete_metadata_parsed_once_across_build_and_projection(monkeypatch):
    _wire(monkeypatch)
    calls = _count_raw_loads(monkeypatch)

    response = await route.DeleteMixin().delete_message(
        str(CHANNEL_ID), str(MESSAGE_ID), current_user=_viewer()
    )

    assert response.success is True
    # Pre-fix this was two derivations: the build scan in delete_message and
    # _message_to_response's projection of the same stored JSON blob.
    assert len(calls) == 1
