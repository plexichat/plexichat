"""Global message-search enrichment reads overlap once, unchanged, fail-closed.

The two batched enrichment reads behind ``GET /search/messages`` -- embed
suppression ids and viewer-scoped poll results -- are keyed only by the
already-authorized search hit set, populate disjoint values and retain their
own per-field fallbacks. ``asyncio.gather`` overlaps them; these tests pin the
overlap with a barrier (no elapsed-time assertions), check that each runs once
with unchanged fields, and confirm the viewer scope/fail-closed behavior.
"""

import threading
from types import SimpleNamespace

import pytest

from src.api.routes import search as route
from src.api.routes.messages import helpers as message_helpers
from src.api.schemas.messages import MessageResponse

pytestmark = [pytest.mark.unit, pytest.mark.search]

VIEWER_ID = 4242
MSG_IDS = (1001, 1002, 1003)
POLL_ID = 77


def _viewer():
    return SimpleNamespace(user_id=VIEWER_ID)


def _page():
    return SimpleNamespace(
        results=[
            SimpleNamespace(
                id=mid,
                author_id=7,
                conversation_id=9,
                content="needle",
                created_at=1000 + i,
                has_embeds=True,
                metadata='{"poll_id": 77}' if i == 0 else "{}",
            )
            for i, mid in enumerate(MSG_IDS)
        ],
        next_cursor="next",
    )


class _FakeSearch:
    def __init__(self, page):
        self._page = page
        self.calls = []

    def search_messages_page(self, **kwargs):
        self.calls.append(kwargs)
        return self._page


class _FakeEmbeds:
    def __init__(self, barrier, calls, fail_batch=False):
        self._db = self
        self._barrier = barrier
        self._calls = calls
        self._fail_batch = fail_batch

    def fetch_all(self, sql, params=()):
        self._calls.append(("suppression", tuple(int(p) for p in params)))
        self._barrier.wait()
        if self._fail_batch:
            raise RuntimeError("batch query unavailable")
        return [{"message_id": MSG_IDS[0], "total": 1, "suppressed_count": 1}]

    def are_embeds_suppressed(self, mid):
        self._calls.append(("fallback", int(mid)))
        return int(mid) == MSG_IDS[0]


class _FakePolls:
    def __init__(self, barrier, calls, fail_bulk=False):
        self._barrier = barrier
        self._calls = calls
        self._fail_bulk = fail_bulk

    def get_results_bulk(self, poll_ids, viewer_user_id):
        self._calls.append(
            ("polls", tuple(int(p) for p in poll_ids), int(viewer_user_id))
        )
        self._barrier.wait()
        if self._fail_bulk:
            raise RuntimeError("poll bulk unavailable")
        return {POLL_ID: {"votes": 3}}


def _serializer(recorder):
    def _fake(message, **kwargs):
        viewer = kwargs.get("viewer_user_id")
        recorder.append(
            {
                "id": int(message.id),
                "viewer_user_id": int(viewer) if viewer is not None else None,
                "suppress_embeds": kwargs.get("suppress_embeds"),
                "poll_results_data": kwargs.get("poll_results_data"),
            }
        )
        return MessageResponse(
            id=str(message.id),
            channel_id=str(message.conversation_id),
            author_id=str(message.author_id),
            content=message.content,
            created_at=message.created_at,
        )

    return _fake


async def _run(monkeypatch, fail_batch=False, fail_bulk=False):
    barrier = threading.Barrier(2, timeout=5)
    calls = []
    recorded = []
    fake_search = _FakeSearch(_page())
    monkeypatch.setattr(route.api, "get_search", lambda: fake_search)
    monkeypatch.setattr(
        route.api, "get_embeds", lambda: _FakeEmbeds(barrier, calls, fail_batch)
    )
    monkeypatch.setattr(
        route.api, "get_polls", lambda: _FakePolls(barrier, calls, fail_bulk)
    )
    monkeypatch.setattr(message_helpers, "_message_to_response", _serializer(recorded))
    response = await route.search_messages(
        query="needle",
        conversation_id=None,
        server_id=None,
        channel_id=None,
        author_id=None,
        limit=25,
        cursor=None,
        current_user=_viewer(),
    )
    return response, calls, recorded, fake_search.calls


@pytest.mark.asyncio
async def test_enrichment_reads_overlap_once_with_unchanged_fields(monkeypatch):
    response, calls, recorded, search_calls = await _run(monkeypatch)

    assert int(search_calls[0]["user_id"]) == VIEWER_ID
    assert ("suppression", MSG_IDS) in calls
    assert ("polls", (POLL_ID,), VIEWER_ID) in calls
    assert len([c for c in calls if c[0] == "suppression"]) == 1
    assert len([c for c in calls if c[0] == "polls"]) == 1
    assert [r["id"] for r in recorded] == list(MSG_IDS)
    assert [r["viewer_user_id"] for r in recorded] == [VIEWER_ID] * 3
    assert recorded[0]["suppress_embeds"] is True
    assert recorded[1]["suppress_embeds"] is False
    assert recorded[2]["suppress_embeds"] is False
    assert recorded[0]["poll_results_data"] == {POLL_ID: {"votes": 3}}
    assert response.next_cursor == "next"


@pytest.mark.asyncio
async def test_per_field_fallbacks_keep_other_field_and_authz(monkeypatch):
    response, calls, recorded, _ = await _run(
        monkeypatch, fail_batch=True, fail_bulk=True
    )

    assert recorded[0]["suppress_embeds"] is True
    assert recorded[1]["suppress_embeds"] is False
    assert recorded[0]["poll_results_data"] == {}
    assert [r["viewer_user_id"] for r in recorded] == [VIEWER_ID] * 3
    assert len(response.results) == 3
