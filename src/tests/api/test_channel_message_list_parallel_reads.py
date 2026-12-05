"""PERF: channel message-list enrichment reads run once, together, unchanged.

``get_channel_messages`` used to await three independent page enrichments
serially: author-profile bulk lookup, attachment file-id hydration, and the
viewer-scoped poll-result map. Each is keyed only by the message rows the
already-authorized channel lookup returned (plus the verified viewer id for
the poll map) and fills a disjoint field, so they are combined under
``asyncio.gather``. A barrier proves the overlap deterministically (no elapsed
time is measured); call counts prove each read runs exactly once; assertions
pin the serialized fields, the per-field fallback and the poll authz viewer.
"""

import threading
from types import SimpleNamespace

import pytest

from src.api.middleware.authentication import TokenInfo
from src.api.routes.messages import messages_list as route
from src.api.schemas.common import SnowflakeID
from src.core.auth.models import AccountType

VIEWER_ID = 5150
CHANNEL_ID = 8800
MSG_IDS = (2001, 2002, 2003)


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
        SimpleNamespace(
            id=mid,
            author_id=777,
            content="hello",
            created_at=1_700_000_000_000,
            attachments=(),
            embeds=(),
            metadata=None,
            channel_id=CHANNEL_ID,
        )
        for mid in MSG_IDS
    ]


async def _run(monkeypatch, *, fail_authors=False, parties=3):
    barrier = threading.Barrier(parties, timeout=10)
    calls = {"authors": 0, "attachments": 0, "polls": 0}
    serialized = []
    messages = _messages()

    class _Servers:
        def get_channel_messages(self, **kwargs):
            assert int(kwargs["channel_id"]) == CHANNEL_ID
            assert int(kwargs["user_id"]) == VIEWER_ID
            return messages

    class _Auth:
        def get_user_profiles_bulk(self, ids):
            calls["authors"] += 1
            barrier.wait()
            assert tuple(int(i) for i in ids) == (777,)
            if fail_authors:
                raise RuntimeError("profile store unavailable")
            return {
                777: {"username": "author", "avatar_url": "avatar", "badges": ["b"]}
            }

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

    def _suppressed(ids, embeds_mod=None):
        return set()

    def _serialize(msg, author_username=None, author_avatar_url=None, **kwargs):
        serialized.append(
            {
                "id": msg.id,
                "author_username": author_username,
                "author_avatar_url": author_avatar_url,
                "author_badges": kwargs.get("author_badges"),
                "attachment_file_ids": getattr(msg, "attachment_file_ids", None),
                "poll_results_data": kwargs.get("poll_results_data"),
                "viewer_user_id": kwargs.get("viewer_user_id"),
            }
        )
        return {"id": msg.id}

    class _RenderCache:
        def get(self, key):
            return None

        def put(self, key, value):
            return None

    monkeypatch.setattr(route.api, "get_servers", lambda: _Servers())
    monkeypatch.setattr(route.api, "get_messaging", lambda: None)
    monkeypatch.setattr(route.api, "get_auth", lambda: _Auth())
    monkeypatch.setattr(route.api, "get_reactions", lambda: None)
    monkeypatch.setattr(route.api, "get_media", lambda: object())
    monkeypatch.setattr(route.api, "get_embeds", lambda: object())
    monkeypatch.setattr(route.api, "get_polls", lambda: object())
    monkeypatch.setattr(route, "get_render_cache", lambda: _RenderCache())
    monkeypatch.setattr(route, "batch_attachment_file_ids", _attachments)
    monkeypatch.setattr(route, "batch_poll_results", _polls)
    monkeypatch.setattr(route, "batch_embed_suppressed_ids", _suppressed)
    monkeypatch.setattr(route, "_message_to_response", _serialize)

    result = await route.get_channel_messages.__wrapped__(
        channel_id=str(CHANNEL_ID),
        limit=25,
        before=None,
        after=None,
        current_user=_viewer(),
    )
    return result, serialized, calls


@pytest.mark.asyncio
async def test_enrichment_reads_run_once_in_parallel_with_unchanged_fields(monkeypatch):
    _, serialized, calls = await _run(monkeypatch)

    # All three reached the barrier: none waited for another to finish.
    assert calls == {"authors": 1, "attachments": 1, "polls": 1}
    assert [s["id"] for s in serialized] == list(MSG_IDS)
    assert [s["author_username"] for s in serialized] == ["author"] * 3
    assert [s["author_avatar_url"] for s in serialized] == ["avatar"] * 3
    assert [s["author_badges"] for s in serialized] == [["b"]] * 3
    assert [s["attachment_file_ids"] for s in serialized] == [["resolved"]] * 3
    assert serialized[0]["poll_results_data"] == {MSG_IDS[0]: {"votes": 3}}
    assert [int(s["viewer_user_id"]) for s in serialized] == [VIEWER_ID] * 3


@pytest.mark.asyncio
async def test_author_failure_degrades_only_author_field(monkeypatch):
    _, serialized, calls = await _run(monkeypatch, fail_authors=True)

    assert calls == {"authors": 1, "attachments": 1, "polls": 1}
    assert [s["author_username"] for s in serialized] == [None] * 3
    assert [s["author_avatar_url"] for s in serialized] == [None] * 3
    assert [s["author_badges"] for s in serialized] == [None] * 3
    assert [s["attachment_file_ids"] for s in serialized] == [["resolved"]] * 3
    assert serialized[0]["poll_results_data"] == {MSG_IDS[0]: {"votes": 3}}
    assert [int(s["viewer_user_id"]) for s in serialized] == [VIEWER_ID] * 3
