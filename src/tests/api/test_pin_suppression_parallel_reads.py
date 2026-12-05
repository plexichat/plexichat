"""PERF-119: pins-page suppression read overlaps the other enrichment reads.

The pins page already resolves attachment, author and poll enrichment under
``asyncio.gather`` but left the embed-suppression read serialized immediately
after that gather. That read is keyed only by the already-authorized pin rows
and fills the disjoint ``suppress_embeds`` field, so it is folded into the
gather. A barrier proves overlap deterministically; call counts and values pin
that every read still runs once, that the viewer scope is unchanged and that
the per-field fallback survives. No elapsed-time assertions are used.
"""

import threading
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from src.api.middleware.authentication import TokenInfo
from src.api.routes.messages import helpers as message_helpers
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


class _FakeEmbeds:
    def __init__(self, fail_batch=False):
        self._db = self
        self._fail_batch = fail_batch

    def fetch_all(self, sql, params=()):
        if self._fail_batch:
            raise RuntimeError("batch query unavailable")
        return [{"message_id": MSG_IDS[0], "total": 1, "suppressed_count": 1}]

    def are_embeds_suppressed(self, mid):
        return int(mid) == MSG_IDS[0]


async def _run(monkeypatch, *, fail_batch=False, fail_suppression=False):
    barrier = threading.Barrier(4, timeout=10)
    calls = {"authors": 0, "attachments": 0, "polls": 0, "suppression": 0}
    recorded = []
    messages = _messages()
    real_suppression = message_helpers.batch_embed_suppressed_ids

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

    def _attachments(rows, media_mod=None):
        calls["attachments"] += 1
        barrier.wait()
        for row in rows:
            row.attachment_file_ids = ["resolved"]  # disjoint field

    def _polls(rows, viewer_user_id, polls_mod=None):
        calls["polls"] += 1
        barrier.wait()
        assert int(viewer_user_id) == VIEWER_ID  # viewer-scoped authz unchanged
        return {MSG_IDS[0]: {"votes": 3}}

    def _suppression(ids, embeds_mod=None):
        calls["suppression"] += 1
        barrier.wait()
        assert tuple(int(i) for i in ids) == MSG_IDS
        if fail_suppression:
            raise RuntimeError("embeds store unavailable")
        return real_suppression(ids, embeds_mod=embeds_mod)

    def _serialize(message, *args, **kwargs):
        viewer = kwargs.get("viewer_user_id")
        recorded.append(
            {
                "id": int(message.id),
                "author_username": args[0] if args else kwargs.get("author_username"),
                "author_avatar_url": args[1]
                if len(args) > 1
                else kwargs.get("author_avatar_url"),
                "author_badges": kwargs.get("author_badges"),
                "attachment_file_ids": getattr(message, "attachment_file_ids", None),
                "viewer_user_id": int(viewer) if viewer is not None else None,
                "suppress_embeds": kwargs.get("suppress_embeds"),
                "poll_results_data": kwargs.get("poll_results_data"),
            }
        )
        return {"id": message.id}

    monkeypatch.setattr(route.api, "get_db", lambda: None)
    monkeypatch.setattr(route.api, "get_messaging", lambda: _Messaging())
    monkeypatch.setattr(route.api, "get_servers", lambda: _Servers())
    monkeypatch.setattr(route.api, "get_auth", lambda: _Auth())
    monkeypatch.setattr(route.api, "get_media", lambda: object())
    monkeypatch.setattr(route.api, "get_embeds", lambda: _FakeEmbeds(fail_batch))
    monkeypatch.setattr(route.api, "get_polls", lambda: object())
    monkeypatch.setattr(route, "batch_attachment_file_ids", _attachments)
    monkeypatch.setattr(route, "batch_poll_results", _polls)
    monkeypatch.setattr(route, "batch_embed_suppressed_ids", _suppression)
    monkeypatch.setattr(route, "_message_to_response", _serialize)

    result = await route.get_pinned_messages.__wrapped__(
        channel_id=str(CHANNEL_ID), limit=25, current_user=_viewer()
    )
    return result, calls, recorded


@pytest.mark.asyncio
async def test_suppression_read_overlaps_gather_once_with_unchanged_values(monkeypatch):
    result, calls, recorded = await _run(monkeypatch)

    assert [item["id"] for item in result] == list(MSG_IDS)
    assert calls == {"authors": 1, "attachments": 1, "polls": 1, "suppression": 1}
    assert [r["author_username"] for r in recorded] == ["author"] * 3
    assert [r["author_avatar_url"] for r in recorded] == ["avatar"] * 3
    assert [r["author_badges"] for r in recorded] == [["b"]] * 3
    assert [r["attachment_file_ids"] for r in recorded] == [["resolved"]] * 3
    assert [r["viewer_user_id"] for r in recorded] == [VIEWER_ID] * 3
    assert [r["suppress_embeds"] for r in recorded] == [True, False, False]
    assert recorded[0]["poll_results_data"] == {MSG_IDS[0]: {"votes": 3}}


@pytest.mark.asyncio
async def test_suppression_fallback_preserves_other_fields(monkeypatch):
    result, calls, recorded = await _run(monkeypatch, fail_batch=True)

    assert calls == {"authors": 1, "attachments": 1, "polls": 1, "suppression": 1}
    assert [r["suppress_embeds"] for r in recorded] == [True, False, False]
    assert [r["author_username"] for r in recorded] == ["author"] * 3
    assert [r["viewer_user_id"] for r in recorded] == [VIEWER_ID] * 3
    assert recorded[0]["poll_results_data"] == {MSG_IDS[0]: {"votes": 3}}


@pytest.mark.asyncio
async def test_suppression_failure_still_runs_other_reads_once(monkeypatch):
    with pytest.raises(HTTPException) as exc:
        await _run(monkeypatch, fail_suppression=True)

    assert exc.value.status_code == 500
