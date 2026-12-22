"""Query-count regression: the unread page's viewer gate resolves per server.

``GET /users/@me/unread`` proves every row's backing channel is readable by
the viewer. The membership-agnostic channel binding is already batched, but
the viewer-specific half used to re-run the whole server/member permission
context for every channel: one ``srv_channels`` point read plus one role- and
one member-override lookup per row, so a page with hundreds of unread
channels issued hundreds of statements.

The handler now keeps the authoritative channel row the batch already read
and resolves the page's permission maps once per server with the same batch
resolver the channel listing uses. The per-row gate still decides every row
(and still fails closed), so the response content and ordering are unchanged;
only the repeated SQL is gone.

This test measures issued SQL from a cold cache with a small and a large
channel count and asserts the count stays *constant*: a wall-clock assert
would miss a regression on a small local DB, but the query count grows
deterministically with an unbatched per-channel call.
"""

import uuid
from types import SimpleNamespace

import pytest

import src.api as api
from src.api.routes.messages import read_receipts
from src.core.database.cache.base import mem_cache_clear_pattern
from src.core.servers.channel_access_cache import get_channel_access_cache
from src.core.servers.manager.member_role_rows_cache import (
    invalidate_member_role_rows_cache,
)

pytestmark = [pytest.mark.performance]


class _Messaging:
    """Unread aggregates seeded from msg_participants, without the DB."""

    def __init__(self, counts):
        self.counts = counts

    def get_unread_count(self, user_id):
        return dict(self.counts)


def _cold(db):
    """Drop every cache tier the gate reads, then start counting."""
    mem_cache_clear_pattern("*")
    invalidate_member_role_rows_cache()
    get_channel_access_cache().clear()
    with db._query_cache_lock:
        db._query_cache.clear()
    db.reset_request_metrics()


def _register(auth_manager, prefix):
    tag = uuid.uuid4().hex[:10]
    return auth_manager.register(
        username=f"{prefix}_{tag}",
        email=f"{prefix}_{tag}@example.test",
        password="UnreadCount123!",
    )


def _seed(auth_manager, server_manager):
    owner = _register(auth_manager, "uq_owner")
    member = _register(auth_manager, "uq_member")
    server = server_manager.create_server(owner.id, f"uq-{uuid.uuid4().hex[:8]}")
    server_manager.add_member(server.id, member.id)
    return owner, member, server


def _conversation_counts(db, server_id):
    rows = db.fetch_all(
        "SELECT conversation_id FROM srv_channels WHERE server_id = ? AND deleted = 0",
        (server_id,),
    )
    return {
        int(row["conversation_id"]): 1
        for row in rows
        if row["conversation_id"] is not None
    }


def _unread_query_count(db, server_manager, member, counts, monkeypatch):
    monkeypatch.setattr(api, "get_servers", lambda: server_manager)
    monkeypatch.setattr(api, "get_messaging", lambda: _Messaging(counts))
    _cold(db)
    response = read_receipts.get_all_unread_counts.__wrapped__(
        current_user=SimpleNamespace(token_type="user", user_id=member.id)
    )
    # The gate dropped nothing: every seeded conversation is readable.
    assert set(response.unread_counts) == {str(cid) for cid in counts}
    return db.get_request_metrics()["query_count"]


def test_unread_viewer_gate_query_count_does_not_scale_with_channels(
    db, server_manager, auth_manager, monkeypatch
):
    owner, member, server = _seed(auth_manager, server_manager)

    server_manager.create_channel(owner.id, server.id, "uq-one")
    counts = _conversation_counts(db, server.id)
    small_count = len(counts)
    small = _unread_query_count(db, server_manager, member, counts, monkeypatch)

    for i in range(9):
        server_manager.create_channel(owner.id, server.id, f"uq-more-{i}")
    counts = _conversation_counts(db, server.id)
    large = _unread_query_count(db, server_manager, member, counts, monkeypatch)

    assert large <= small + 2, (
        "the unread viewer gate introduced an unbatched per-channel DB call: "
        f"{small_count} channels -> {small} queries, "
        f"{len(counts)} channels -> {large} queries"
    )
