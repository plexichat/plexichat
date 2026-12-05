"""PERF-88: message-search live-gate lookups are coalesced per request.

The search route's conversation-id alias fallback resolves ``get_channel``,
``channel_exists`` and the reverse lookup. The cached body then runs the
authoritative core gate, which used to repeat the reverse lookup for the same
conversation id. Both now share the request-local memo, so the alias path pays
one reverse lookup -- and a denial is still a denial on every request.
"""

import pytest
from fastapi import HTTPException
from types import SimpleNamespace

import src.api.routes.messages.search as search_route
from src.core.messaging.services.message import retrieval
from src.core.messaging.exceptions import ConversationAccessDeniedError
from src.core.database.cache.request_local import (
    clear_request_cache,
    request_cache_scope,
)

pytestmark = [pytest.mark.unit]

USER = 501
ALIAS = 90210  # a server channel's linked conversation id (URL alias)
REAL_CHANNEL = 777


class _Channel:
    def __init__(self):
        self.id = REAL_CHANNEL
        self.server_id = 88
        self.conversation_id = ALIAS


class _Servers:
    def __init__(self, *, grant=True, allow=True):
        self.grant = grant
        self.allow = allow
        self.get_channel_calls = []
        self.exists_calls = []
        self.reverse_calls = []
        self.channel = _Channel()

    def get_channel(self, channel_id, user_id):
        self.get_channel_calls.append((int(channel_id), int(user_id)))
        # A conversation-id alias is not a channel id.
        return self.channel if int(channel_id) == REAL_CHANNEL and self.grant else None

    def channel_exists(self, channel_id):
        self.exists_calls.append(int(channel_id))
        return not self.grant  # a denied, known channel id

    def get_channel_by_conversation(self, conversation_id):
        self.reverse_calls.append(int(conversation_id))
        return {"id": REAL_CHANNEL, "server_id": 88}

    def has_permission(self, uid, sid, permission, channel_id=None):
        return self.allow


class _Messaging:
    def __init__(self, servers):
        self.servers = servers

    def is_participant(self, conv_id, user_id):
        return True

    def search_messages(self, **kwargs):
        # Emulate the cached body's authoritative core gate: it re-resolves
        # the backing channel from the same conversation id.
        retrieval._resolve_authoritative_server_scope(kwargs["conversation_id"])
        return []


async def _cached_body_emulating_core_gate(**kwargs):
    """Data-only stand-in for the @cached body's authoritative core gate."""
    retrieval._resolve_authoritative_server_scope(int(kwargs["conv_id"]))
    return []


@pytest.mark.asyncio
async def test_alias_fallback_and_cached_body_share_one_reverse_lookup(monkeypatch):
    servers = _Servers()
    monkeypatch.setattr(search_route.api, "get_servers", lambda: servers)
    monkeypatch.setattr(search_route.api, "get_messaging", lambda: _Messaging(servers))
    monkeypatch.setattr(
        search_route, "_search_messages_cached", _cached_body_emulating_core_gate
    )
    monkeypatch.setattr(retrieval, "_get_servers_module", lambda: servers)

    with request_cache_scope():
        clear_request_cache()
        await search_route.search_messages(
            channel_id=str(ALIAS),
            content="needle",
            limit=5,
            current_user=SimpleNamespace(user_id=USER),
        )

    # Scalar call counts: the route gate and the cached body's core gate
    # used to each pay a reverse lookup for ALIAS (2); now they share one.
    assert len(servers.reverse_calls) == 1
    assert servers.reverse_calls[0] == ALIAS
    # Full-identity keys kept the two distinct get_channel calls distinct.
    assert len(servers.get_channel_calls) == 2
    assert {cid for cid, _ in servers.get_channel_calls} == {ALIAS, REAL_CHANNEL}
    # The alias path short-circuits the existence probe: is_server_channel is
    # already proven by the resolved alias, so no extra probe is paid.
    assert servers.exists_calls == []


@pytest.mark.asyncio
async def test_denial_is_still_denied_and_does_not_leak_across_requests(monkeypatch):
    denied = _Servers(grant=False, allow=True)
    monkeypatch.setattr(search_route.api, "get_servers", lambda: denied)
    monkeypatch.setattr(search_route.api, "get_messaging", lambda: None)

    with request_cache_scope():
        clear_request_cache()
        with pytest.raises(HTTPException) as exc:
            await search_route.search_messages(
                channel_id=str(REAL_CHANNEL),
                content="needle",
                limit=5,
                current_user=SimpleNamespace(user_id=USER),
            )
    assert exc.value.status_code == 404
    # The alias fallback re-gated on the real backing channel, which still
    # had no live view grant, so the denial stands.
    assert denied.reverse_calls == [REAL_CHANNEL]

    # A fresh request must re-evaluate the live gate, not borrow a memoised
    # denial (or grant) from the previous scope.
    allowed = _Servers(grant=True, allow=True)
    monkeypatch.setattr(search_route.api, "get_servers", lambda: allowed)
    monkeypatch.setattr(search_route.api, "get_messaging", lambda: _Messaging(allowed))
    monkeypatch.setattr(
        search_route, "_search_messages_cached", _cached_body_emulating_core_gate
    )
    monkeypatch.setattr(retrieval, "_get_servers_module", lambda: allowed)
    with request_cache_scope():
        clear_request_cache()
        rows = await search_route.search_messages(
            channel_id=str(ALIAS),
            content="needle",
            limit=5,
            current_user=SimpleNamespace(user_id=USER),
        )
    assert rows == []


def test_core_gate_fails_closed_when_reverse_lookup_raises(monkeypatch):
    class _Broken(_Servers):
        def get_channel_by_conversation(self, conversation_id):
            self.reverse_calls.append(int(conversation_id))
            raise RuntimeError("store down")

    servers = _Broken()
    monkeypatch.setattr(retrieval, "_get_servers_module", lambda: servers)
    with request_cache_scope():
        clear_request_cache()
        with pytest.raises(ConversationAccessDeniedError):
            retrieval._require_live_channel_read_access(USER, ALIAS)
    # The failed lookup is not memoised as a grant; a retry re-attempts it.
    with request_cache_scope():
        clear_request_cache()
        with pytest.raises(ConversationAccessDeniedError):
            retrieval._require_live_channel_read_access(USER, ALIAS)
    assert len(servers.reverse_calls) == 2
