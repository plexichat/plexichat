"""PERF: pins-page enrichment reads run once, together, unchanged.

The pins page used to await three independent enrichment reads serially:
attachment file-id hydration, author-profile bulk lookup and viewer-scoped
poll results. All three are keyed only by the already-authorized pinned rows
(and the verified viewer id for the poll map) and write disjoint fields, so
they are combined under ``asyncio.gather``. This pins that they overlap, that
each runs exactly once, and that the values handed to the serializer -- including
the viewer id that scopes poll authz -- are unchanged.

Assertions are scalar/attribute based; no wall-clock timing is measured.
"""

import threading
from types import SimpleNamespace

import pytest

from src.api.middleware.authentication import TokenInfo
from src.api.routes.messages import messages_list as route
from src.api.schemas.common import SnowflakeID
from src.core.auth.models import AccountType

VIEWER_ID = 4242
CHANNEL_ID = 9000
MSG_IDS = (1001, 1002, 1003)


def _viewer():
    return TokenInfo(
        valid=True,
        token_type="user",
        account_id=SnowflakeID(str(VIEWER_ID)),
        user_id=SnowflakeID(str(VIEWER_ID)),
        session_id=None,
        permissions={},
        rate_limit_tier="standard",
        expires_at=None,
        username="viewer",
        account_type=AccountType.USER,
    )


def _messages():
    return [
        SimpleNamespace(id=mid, author_id=99, metadata=None, attachments=())
        for mid in MSG_IDS
    ]


@pytest.mark.asyncio
async def test_pin_enrichment_reads_run_once_in_parallel_unchanged(monkeypatch):
    messages = _messages()
    # All three reads must be in flight at the same time; a serial await chain
    # would park one helper at the barrier (deterministic, not a timing test).
    barrier = threading.Barrier(3, timeout=10)
    calls = {"attachments": 0, "authors": 0, "polls": 0}
    serialized = []

    class _Messaging:
        def get_pinned_messages(self, user_id, conversation_id, limit=200):
            assert int(user_id) == VIEWER_ID
            assert int(conversation_id) == CHANNEL_ID
            return messages

    class _Servers:
        def get_channel(self, channel_id, user_id):
            assert int(channel_id) == CHANNEL_ID
            assert int(user_id) == VIEWER_ID
            return None  # DM conversation: no server-channel resolution

    class _Auth:
        def get_user_profiles_bulk(self, ids):
            calls["authors"] += 1
            barrier.wait()
            assert tuple(sorted(int(i) for i in ids)) == (99,)
            return {99: {"username": "author", "avatar_url": "avatar", "badges": ["b"]}}

    def _attachment_read(rows, media_mod=None):
        calls["attachments"] += 1
        barrier.wait()
        for row in rows:
            row.attachment_file_ids = ["resolved"]  # disjoint field
        return None

    def _poll_read(rows, viewer_user_id, polls_mod=None):
        calls["polls"] += 1
        barrier.wait()
        assert int(viewer_user_id) == VIEWER_ID  # viewer-scoped authz unchanged
        return {MSG_IDS[0]: {"votes": 3}}

    def _suppression_read(ids, embeds_mod=None):
        return {MSG_IDS[0]}

    def _serialize(message, author_username=None, author_avatar_url=None, **kwargs):
        serialized.append(
            {
                "id": message.id,
                "author_username": author_username,
                "author_avatar_url": author_avatar_url,
                **kwargs,
            }
        )
        return {"id": message.id}

    monkeypatch.setattr(route.api, "get_db", lambda: None)
    monkeypatch.setattr(route.api, "get_messaging", lambda: _Messaging())
    monkeypatch.setattr(route.api, "get_servers", lambda: _Servers())
    monkeypatch.setattr(route.api, "get_auth", lambda: _Auth())
    monkeypatch.setattr(route.api, "get_media", lambda: object())
    monkeypatch.setattr(route.api, "get_embeds", lambda: object())
    monkeypatch.setattr(route.api, "get_polls", lambda: object())
    monkeypatch.setattr(route, "batch_attachment_file_ids", _attachment_read)
    monkeypatch.setattr(route, "batch_embed_suppressed_ids", _suppression_read)
    monkeypatch.setattr(route, "batch_poll_results", _poll_read)
    monkeypatch.setattr(route, "_message_to_response", _serialize)

    result = await route.get_pinned_messages.__wrapped__(
        channel_id=str(CHANNEL_ID), limit=25, current_user=_viewer()
    )

    assert [item["id"] for item in result] == list(MSG_IDS)
    assert calls == {"attachments": 1, "authors": 1, "polls": 1}
    assert len(serialized) == len(MSG_IDS)
    assert serialized[0]["author_username"] == "author"
    assert serialized[0]["author_avatar_url"] == "avatar"
    assert serialized[0]["author_badges"] == ["b"]
    assert serialized[0]["suppress_embeds"] is True
    assert serialized[0]["poll_results_data"] == {MSG_IDS[0]: {"votes": 3}}
    assert int(serialized[0]["viewer_user_id"]) == VIEWER_ID
    assert serialized[1]["suppress_embeds"] is False
    assert messages[0].attachment_file_ids == ["resolved"]
