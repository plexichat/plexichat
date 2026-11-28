"""PERF-51: channel message search must ride the conversation generation.

``_search_messages_cached`` memoized the final search response for 60s under a
credential-only key. The message-list sibling folds
``render_generation.get(conversation_id)`` into its key, and every message
write bumps that generation, so a warm list page goes stale immediately.
Search carried no generation at all: an edit/delete left warm hits serving
the old content for the whole 60s TTL.

These tests pin both halves of the fix with call counts and values: the route
hands the *current* generation to the cached helper, and a generation bump
forces the real decorated helper to recompute instead of replaying a hit.
"""

import asyncio
from types import SimpleNamespace

import pytest

from src.api.middleware.authentication import TokenInfo
from src.api.routes.messages import search as search_routes
from src.api.schemas.common import SnowflakeID
from src.core.auth.models import AccountType
from src.core.database import invalidate_pattern
from src.core.messaging import render_generation

pytestmark = [pytest.mark.unit, pytest.mark.search]

CONV = 77


def _token(user_id):
    return TokenInfo(
        valid=True,
        token_type="user",
        account_id=SnowflakeID(str(user_id)),
        user_id=SnowflakeID(str(user_id)),
        session_id=None,
        permissions={},
        rate_limit_tier="standard",
        expires_at=None,
        username="tester",
        account_type=AccountType.USER,
    )


@pytest.fixture(autouse=True)
def _isolate():
    invalidate_pattern("search_messages_api:*")
    render_generation.clear()
    yield
    invalidate_pattern("search_messages_api:*")
    render_generation.clear()


def _wire_cold_path(monkeypatch):
    fake = SimpleNamespace(calls=0)

    def search_messages(*, user_id, conversation_id, query, limit):
        fake.calls += 1
        return [SimpleNamespace(id=1, author_id=0, content=f"v{fake.calls}")]

    fake.search_messages = search_messages
    monkeypatch.setattr(search_routes.api, "get_messaging", lambda: fake)
    monkeypatch.setattr(search_routes.api, "get_auth", lambda: None)
    monkeypatch.setattr(search_routes.api, "get_media", lambda: None)
    monkeypatch.setattr(search_routes.api, "get_embeds", lambda: None)
    monkeypatch.setattr(search_routes.api, "get_polls", lambda: None)
    monkeypatch.setattr(search_routes.api, "get_db", lambda: None)
    monkeypatch.setattr(
        search_routes, "batch_attachment_file_ids", lambda msgs, **kw: msgs
    )
    monkeypatch.setattr(
        search_routes, "batch_embed_suppressed_ids", lambda ids, **kw: set()
    )
    monkeypatch.setattr(search_routes, "batch_poll_results", lambda msgs, uid, **kw: {})
    monkeypatch.setattr(
        search_routes, "_message_to_response", lambda msg, **kw: msg.content
    )
    return fake


def test_generation_bump_forces_search_recompute(monkeypatch):
    fake = _wire_cold_path(monkeypatch)
    token = _token(100)
    g0 = render_generation.get(CONV)
    kwargs = dict(
        conv_id=CONV, content="needle", limit=10, current_user=token, generation=g0
    )

    first = asyncio.run(search_routes._search_messages_cached(**kwargs))
    warm = asyncio.run(search_routes._search_messages_cached(**kwargs))
    assert first == ["v1"] and warm == ["v1"]
    assert fake.calls == 1, "identical searches should collapse to one backend call"

    # A message edit/delete bumps the conversation generation. The cached
    # helper's key must move with it or the old body survives the 60s TTL.
    render_generation.bump(CONV)
    g1 = render_generation.get(CONV)
    assert g1 != g0

    fresh = asyncio.run(
        search_routes._search_messages_cached(**dict(kwargs, generation=g1))
    )
    assert fresh == ["v2"], "stale search body replayed after a generation bump"
    assert fake.calls == 2


def test_route_passes_current_generation_to_cached_helper(monkeypatch):
    seen = {}

    async def _cached_helper(**kwargs):
        seen.clear()
        seen.update(kwargs)
        return ["hit"]

    monkeypatch.setattr(search_routes, "_search_messages_cached", _cached_helper)
    monkeypatch.setattr(search_routes.api, "get_servers", lambda: None)
    monkeypatch.setattr(
        search_routes.api,
        "get_messaging",
        lambda: SimpleNamespace(is_participant=lambda conv, uid: True),
    )
    token = _token(100)

    g0 = render_generation.get(CONV)
    asyncio.run(
        search_routes.search_messages(
            channel_id=str(CONV), content="needle", limit=10, current_user=token
        )
    )
    assert seen["generation"] == g0

    render_generation.bump(CONV)
    g1 = render_generation.get(CONV)
    asyncio.run(
        search_routes.search_messages(
            channel_id=str(CONV), content="needle", limit=10, current_user=token
        )
    )
    assert seen["generation"] == g1
    assert g1 != g0
