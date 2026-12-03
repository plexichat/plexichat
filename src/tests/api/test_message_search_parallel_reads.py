"""PERF: message-search enrichment reads run once, together, unchanged.

``_search_messages_cached`` used to await three independent enrichment reads
serially: attachment file-id hydration, embed-suppression ids, and viewer-
scoped poll results. All three are keyed only by the message rows the already-
authorized search returned and write disjoint fields, so they are combined
under ``asyncio.gather``. This pins that they overlap, that each runs exactly
once, and that the values handed to the serializer -- including the viewer id
that scopes poll authz -- are unchanged.

Assertions are scalar/attribute based; no wall-clock timing is measured.
"""

import threading
from types import SimpleNamespace

import pytest

from src.api.middleware.authentication import TokenInfo
from src.api.routes.messages import search as route
from src.api.schemas.common import SnowflakeID
from src.core.auth.models import AccountType

pytestmark = [pytest.mark.unit, pytest.mark.search]

VIEWER_ID = 4242
CONVERSATION_ID = 9000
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
async def test_search_enrichment_reads_run_once_in_parallel_unchanged(monkeypatch):
    messages = _messages()
    # All three reads must be in flight at the same time; a serial await chain
    # would deadlock one helper at the barrier (deterministic, not a timing
    # measurement).
    barrier = threading.Barrier(3, timeout=10)
    calls = {"attachments": 0, "suppression": 0, "polls": 0}
    serialized = []

    class _Messaging:
        def search_messages(self, **kwargs):
            assert int(kwargs["user_id"]) == VIEWER_ID
            assert kwargs["conversation_id"] == CONVERSATION_ID
            return messages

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
        serialized.append(kwargs)
        return {"id": message.id}

    monkeypatch.setattr(route.api, "get_db", lambda: None)
    monkeypatch.setattr(route.api, "get_messaging", lambda: _Messaging())
    monkeypatch.setattr(route.api, "get_auth", lambda: None)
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

    assert [item["id"] for item in result] == list(MSG_IDS)
    assert calls == {"attachments": 1, "suppression": 1, "polls": 1}
    assert len(serialized) == len(MSG_IDS)
    assert serialized[0]["suppress_embeds"] is True
    assert serialized[0]["poll_results_data"] == {MSG_IDS[0]: {"votes": 3}}
    assert int(serialized[0]["viewer_user_id"]) == VIEWER_ID
    assert serialized[1]["suppress_embeds"] is False
