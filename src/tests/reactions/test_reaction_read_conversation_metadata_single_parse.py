"""Reaction reads derive conversation metadata once per request.

GET .../reactions runs the live authz gate (can_access_message ->
_is_participant) and then builds the response (get_reactions ->
_is_participant). Both decoded the same stored ``msg_conversations.metadata``
JSON. The parse is now memoized in the per-request cache; the live tombstone,
participant and server-member probes still run, so the authorization decision
and the serialized response are unchanged.
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import pytest

import src.api as api
from src.api.routes import reactions as route
from src.core.database.cache.request_local import request_cache_scope
from src.core.reactions.manager.permissions import ReactionPermissionsMixin
from src.core.reactions.manager.reactions import ReactionOpsMixin

pytestmark = [pytest.mark.unit, pytest.mark.api]

CONV_ID = 4100
MSG_ID = 4101
CHANNEL_ID = 4102
SERVER_ID = 4103
VIEWER_ID = 42
RAW_METADATA = json.dumps({"server_id": SERVER_ID, "channel_id": CHANNEL_ID})


def _viewer():
    return SimpleNamespace(user_id=VIEWER_ID, token_type="user", username="viewer")


class _DB:
    """Viewer is a server member but not a direct participant: the metadata
    fallback in ``_is_participant`` is the branch that derives the JSON. The
    tombstone probe sees an undeleted conversation/channel."""

    def fetch_one(self, sql, params=()):
        s = sql.lower()
        if "from msg_messages" in s:
            return {"id": MSG_ID, "conversation_id": CONV_ID, "author_id": 999}
        if "select deleted from msg_conversations" in s:
            return {"deleted": 0}
        if "from srv_channels" in s:
            return None
        if "from msg_participants" in s:
            return None
        if "select metadata from msg_conversations" in s:
            return {"metadata": RAW_METADATA}
        if "from srv_members" in s:
            return {"1": 1}
        return None

    def fetch_all(self, sql, params=()):
        return []


class _Reactions(ReactionPermissionsMixin, ReactionOpsMixin):
    def __init__(self):
        self._db = _DB()
        self._servers = None
        self._relationships = None
        self._config = {}

    def _get_message(self, message_id):
        return self._db.fetch_one(
            "SELECT * FROM msg_messages WHERE id = ?", (message_id,)
        )

    def _blocked_users_clause(self, alias, user_id):
        return "", []


def _manager():
    return _Reactions()


def _count_loads(monkeypatch):
    calls = []
    real = json.loads

    def counting(value, *a, **k):
        if value == RAW_METADATA:
            calls.append(value)
        return real(value, *a, **k)

    monkeypatch.setattr(json, "loads", counting)
    return calls


def test_reaction_read_parses_conversation_metadata_once(monkeypatch):
    """Validation gate + response build share one derivation of the blob."""
    reactions = _manager()
    calls = _count_loads(monkeypatch)
    with request_cache_scope():
        assert reactions.can_access_message(VIEWER_ID, MSG_ID) is True
        assert len(calls) == 1
        result = reactions.get_reactions(VIEWER_ID, MSG_ID)
    assert result.total_count == 0
    # Pre-fix this was 2: gate parse + build parse of the identical blob.
    assert len(calls) == 1


def test_each_request_pays_one_derivation(monkeypatch):
    """A fresh request scope re-derives once; nothing leaks across requests."""
    reactions = _manager()
    calls = _count_loads(monkeypatch)
    for _ in range(2):
        with request_cache_scope():
            reactions.can_access_message(VIEWER_ID, MSG_ID)
            reactions.get_reactions(VIEWER_ID, MSG_ID)
    assert len(calls) == 2


def test_route_get_reactions_parses_once_across_gate_and_response(monkeypatch):
    """API response path: live gate + serialized body, one derivation."""
    reactions = _manager()
    calls = _count_loads(monkeypatch)
    monkeypatch.setattr(api, "get_reactions", lambda: reactions)

    async def _load(*, message_id, current_user):
        result = reactions.get_reactions(current_user.user_id, message_id)
        return [
            {
                "emoji": r.emoji,
                "count": r.count,
                "me": r.me,
                "url": r.url,
                "is_custom": r.is_custom,
                "custom_emoji_id": r.custom_emoji_id,
            }
            for r in result.reactions
        ]

    monkeypatch.setattr(route, "_load_reactions", _load)
    with request_cache_scope():
        out = asyncio.run(
            route.get_reactions(str(CHANNEL_ID), str(MSG_ID), current_user=_viewer())
        )
    assert out == []
    assert len(calls) == 1
