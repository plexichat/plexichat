"""PERF: message-search author enrichment overlaps the other page reads.

``_search_messages_cached`` used to await the bulk author-profile lookup
serially before three independent enrichments that were already gathered
(attachment file ids, embed suppression ids and viewer-scoped poll results).
The author read is keyed only by the author ids of the already-authorized
search hits, fills disjoint fields, and has no authz dependency on the other
reads, so it belongs in the same ``asyncio.gather``. A thread barrier proves
all four reads are in flight together deterministically (no timing is
measured), call counts prove each runs exactly once, and the assertions pin
the serialized fields plus the per-field fail-closed fallback.
"""

import threading
from types import SimpleNamespace

import pytest

from src.api.middleware.authentication import TokenInfo
from src.api.routes.messages import search as route
from src.api.schemas.common import SnowflakeID
from src.core.auth.models import AccountType

pytestmark = [pytest.mark.unit, pytest.mark.search]

VIEWER_ID = 5151
CONVERSATION_ID = 9100
MSG_IDS = (3001, 3002)
AUTHOR_ID = 777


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
        SimpleNamespace(id=mid, author_id=AUTHOR_ID, metadata=None, attachments=())
        for mid in MSG_IDS
    ]


async def _run(monkeypatch, *, fail_authors=False, parties=4):
    barrier = threading.Barrier(parties, timeout=10)
    calls = {"authors": 0, "attachments": 0, "suppression": 0, "polls": 0}
    serialized = []
    messages = _messages()

    class _Messaging:
        def search_messages(self, **kwargs):
            assert int(kwargs["user_id"]) == VIEWER_ID
            assert kwargs["conversation_id"] == CONVERSATION_ID
            return messages

    class _Auth:
        def get_user_profiles_bulk(self, ids):
            calls["authors"] += 1
            barrier.wait()
            assert tuple(int(i) for i in ids) == (AUTHOR_ID,)
            if fail_authors:
                raise RuntimeError("profile store unavailable")
            return {
                AUTHOR_ID: {"username": "author", "avatar_url": "/a", "badges": ["b"]}
            }

    def _attachment_read(rows, media_mod=None):
        calls["attachments"] += 1
        barrier.wait()
        for row in rows:
            row.attachment_file_ids = ["resolved"]  # disjoint field
        return None

    def _suppression_read(ids, embeds_mod=None):
        calls["suppression"] += 1
        barrier.wait()
        assert tuple(int(mid) for mid in ids) == MSG_IDS
        return {MSG_IDS[0]}

    def _poll_read(rows, viewer_user_id, polls_mod=None):
        calls["polls"] += 1
        barrier.wait()
        assert int(viewer_user_id) == VIEWER_ID  # viewer-scoped authz unchanged
        return {MSG_IDS[0]: {"votes": 3}}

    def _serialize(message, **kwargs):
        serialized.append(
            dict(
                kwargs,
                attachment_file_ids=getattr(message, "attachment_file_ids", None),
            )
        )
        return {"id": message.id}

    monkeypatch.setattr(route.api, "get_db", lambda: None)
    monkeypatch.setattr(route.api, "get_messaging", lambda: _Messaging())
    monkeypatch.setattr(route.api, "get_auth", lambda: _Auth())
    monkeypatch.setattr(route.api, "get_media", lambda: object())
    monkeypatch.setattr(route.api, "get_embeds", lambda: object())
    monkeypatch.setattr(route.api, "get_polls", lambda: object())
    monkeypatch.setattr(route, "batch_attachment_file_ids", _attachment_read)
    monkeypatch.setattr(route, "batch_embed_suppressed_ids", _suppression_read)
    monkeypatch.setattr(route, "batch_poll_results", _poll_read)
    monkeypatch.setattr(route, "_message_to_response", _serialize)

    result = await route._search_messages_cached.__wrapped__(
        conv_id=CONVERSATION_ID,
        content="needle",
        limit=25,
        current_user=_viewer(),
        generation=1,
    )
    return result, calls, serialized


@pytest.mark.asyncio
async def test_author_read_overlaps_other_reads_once_with_unchanged_fields(monkeypatch):
    result, calls, serialized = await _run(monkeypatch)

    # All four reads reached the barrier: none waited for another to finish.
    assert [item["id"] for item in result] == list(MSG_IDS)
    assert calls == {
        "authors": 1,
        "attachments": 1,
        "suppression": 1,
        "polls": 1,
    }
    assert [s["author_username"] for s in serialized] == ["author", "author"]
    assert [s["author_avatar_url"] for s in serialized] == ["/a", "/a"]
    assert [s["author_badges"] for s in serialized] == [["b"], ["b"]]
    assert [s["attachment_file_ids"] for s in serialized] == [
        ["resolved"],
        ["resolved"],
    ]
    assert serialized[0]["suppress_embeds"] is True
    assert serialized[1]["suppress_embeds"] is False
    assert serialized[0]["poll_results_data"] == {MSG_IDS[0]: {"votes": 3}}
    assert int(serialized[0]["viewer_user_id"]) == VIEWER_ID


@pytest.mark.asyncio
async def test_author_failure_fails_closed_with_all_reads_once(monkeypatch):
    result, calls, serialized = await _run(monkeypatch, fail_authors=True)

    assert [item["id"] for item in result] == list(MSG_IDS)
    assert calls == {
        "authors": 1,
        "attachments": 1,
        "suppression": 1,
        "polls": 1,
    }
    assert [s["author_username"] for s in serialized] == [None, None]
    assert [s["author_avatar_url"] for s in serialized] == [None, None]
    assert [s["author_badges"] for s in serialized] == [None, None]
    assert [s["attachment_file_ids"] for s in serialized] == [
        ["resolved"],
        ["resolved"],
    ]
    assert serialized[0]["suppress_embeds"] is True
    assert serialized[0]["poll_results_data"] == {MSG_IDS[0]: {"votes": 3}}
