"""Per-request coalescing of the reaction conversation-id resolution.

``_require_channel_view`` resolves ``get_conversation_id_from_message(mid)`` in
the live view gate, and ``_dispatch_reaction_event`` re-resolves that *same*
message identity after the write to build the event audience. Both now share a
request-local memo keyed by the full (user, message) identity, so the second
lookup is served from a per-request dict.

These tests pin the call-count reduction, identity/scope isolation, that a
``None`` verdict is memoised, that authoritative exceptions still propagate,
and that a view denial still denies on every request (the gate itself is never
cached).
"""

import sys
import types

import pytest
from fastapi import HTTPException

import src.api as api
import src.api.websocket as ws_module
from src.api.routes import reactions as routes
from src.core.database.cache.request_local import request_cache_scope
from src.core.events import gateway_emit

pytestmark = pytest.mark.unit

MESSAGE = 99
CONV = 555
USER = 1
OTHER_USER = 2
OTHER_MESSAGE = 100
SERVER = 7
CHANNEL = 42


@pytest.fixture(autouse=True)
def _no_asgi_context(monkeypatch):
    """Force the explicit scope so tests are independent of ASGI state."""
    monkeypatch.setitem(
        sys.modules,
        "src.api.middleware.request_context",
        types.SimpleNamespace(current_context=lambda: None),
    )


class _Reactions:
    """Counting stand-in for the reactions module."""

    def __init__(self, conv=CONV, error=None):
        self.conv = conv
        self.error = error
        self.calls = []

    def get_conversation_id_from_message(self, message_id):
        self.calls.append((int(message_id),))
        if self.error is not None:
            raise self.error
        return self.conv

    def get_participant_ids(self, conversation_id):
        return [USER, 2]


class _Servers:
    """Counting stand-in for the servers module (live view gate)."""

    def __init__(self, *, can_view=True):
        self.can_view = can_view
        self.permission_calls = []

    def get_channel_by_conversation(self, conversation_id):
        return {"id": CHANNEL, "server_id": SERVER}

    def has_permission(self, user_id, server_id, permission, channel_id=None):
        self.permission_calls.append(
            (int(user_id), int(server_id), permission, int(channel_id))
        )
        if permission == "messages.read":
            return self.can_view
        return True


class _Relationships:
    def get_all_blocked_ids(self, user_id):
        return []


class _Recorder:
    def __init__(self):
        self.dispatched = []

    async def dispatch_event(self, event, user_ids):
        self.dispatched.append((event, list(user_ids)))


# --- measured reduction: gate + post-write event == one resolution ----------


def test_gate_and_body_share_one_resolution(monkeypatch):
    reactions = _Reactions()
    servers = _Servers(can_view=True)
    monkeypatch.setattr(routes.api, "get_servers", lambda: servers)

    with request_cache_scope():
        routes._require_channel_view(reactions, USER, MESSAGE, "react to")
        resolved = routes._resolve_reaction_conversation_id(reactions, USER, MESSAGE)

    assert resolved == CONV
    assert reactions.calls == [(MESSAGE,)]
    # The live permission gate still ran for this request.
    assert len(servers.permission_calls) == 1


@pytest.mark.asyncio
async def test_post_write_event_reuses_the_gate_resolution(monkeypatch):
    """The real event fan-out uses the same memo as the pre-write gate."""
    reactions = _Reactions()
    recorder = _Recorder()
    monkeypatch.setattr(routes.api, "get_reactions", lambda: reactions)
    monkeypatch.setattr(api, "get_relationships", lambda: _Relationships())
    monkeypatch.setattr(ws_module, "is_setup", lambda: True)
    monkeypatch.setattr(ws_module, "get_dispatcher", lambda: recorder)

    # The event helper delegates its audience to the shared resolver. Stub only
    # that boundary: this test measures the conversation-id memo, not the
    # channel-view / block audience walk (pinned in its own suite).
    resolver_calls = []

    def _resolve(channel_id, *, actor_id=None, **kwargs):
        resolver_calls.append((channel_id, actor_id))
        return [OTHER_USER]  # the resolver excludes the actor itself

    monkeypatch.setattr(gateway_emit, "resolve_channel_event_recipients", _resolve)

    with request_cache_scope():
        # Gate side of the request.
        routes._resolve_reaction_conversation_id(reactions, USER, MESSAGE)
        # Post-write event side of the same request.
        await routes._dispatch_reaction_event("add", USER, MESSAGE, CHANNEL, "👍")

    assert reactions.calls == [(MESSAGE,)]
    assert resolver_calls == [(CHANNEL, USER)]
    assert len(recorder.dispatched) == 1
    assert recorder.dispatched[0][1] == [OTHER_USER]


def test_before_and_after_call_counts():
    """A request used to pay 2 lookups; now it pays 1."""
    reactions = _Reactions()
    before = 0
    for _ in range(2):
        reactions.get_conversation_id_from_message(MESSAGE)
        before += 1

    reactions.calls.clear()
    with request_cache_scope():
        routes._resolve_reaction_conversation_id(reactions, USER, MESSAGE)
        routes._resolve_reaction_conversation_id(reactions, USER, MESSAGE)
    after = len(reactions.calls)

    assert before == 2
    assert after == 1


# --- identity + scope isolation: no cross-request / cross-viewer leak --------


def test_no_cross_request_state():
    reactions = _Reactions()

    with request_cache_scope():
        routes._resolve_reaction_conversation_id(reactions, USER, MESSAGE)
    with request_cache_scope():
        routes._resolve_reaction_conversation_id(reactions, USER, MESSAGE)

    assert reactions.calls == [(MESSAGE,), (MESSAGE,)]


def test_key_is_partitioned_by_user_and_message():
    a = routes._reaction_conversation_cache_key(USER, MESSAGE)
    assert a != routes._reaction_conversation_cache_key(OTHER_USER, MESSAGE)
    assert a != routes._reaction_conversation_cache_key(USER, OTHER_MESSAGE)

    reactions = _Reactions()
    with request_cache_scope():
        routes._resolve_reaction_conversation_id(reactions, USER, MESSAGE)
        routes._resolve_reaction_conversation_id(reactions, OTHER_USER, MESSAGE)
        routes._resolve_reaction_conversation_id(reactions, USER, OTHER_MESSAGE)
        routes._resolve_reaction_conversation_id(reactions, USER, MESSAGE)

    assert reactions.calls == [
        (MESSAGE,),
        (MESSAGE,),
        (OTHER_MESSAGE,),
    ]


# --- fail-closed: misses, exceptions and denials behave like the live call ---


def test_miss_is_memoised_not_recomputed():
    reactions = _Reactions(conv=None)
    with request_cache_scope():
        assert (
            routes._resolve_reaction_conversation_id(reactions, USER, MESSAGE) is None
        )
        assert (
            routes._resolve_reaction_conversation_id(reactions, USER, MESSAGE) is None
        )
    assert reactions.calls == [(MESSAGE,)]


def test_authoritative_exception_propagates():
    boom = RuntimeError("message lookup unavailable")
    reactions = _Reactions(error=boom)
    with request_cache_scope():
        with pytest.raises(RuntimeError) as exc:
            routes._resolve_reaction_conversation_id(reactions, USER, MESSAGE)
        assert exc.value is boom
        # A failed lookup is not memoised as a grant or a deny.
        with pytest.raises(RuntimeError):
            routes._resolve_reaction_conversation_id(reactions, USER, MESSAGE)
    assert reactions.calls == [(MESSAGE,), (MESSAGE,)]


def test_denial_still_denies_on_every_request(monkeypatch):
    """Caching the identity never caches the live view verdict."""
    reactions = _Reactions()
    denied = _Servers(can_view=False)
    allowed = _Servers(can_view=True)

    # A warm identity memo in the first request does not bypass the gate.
    monkeypatch.setattr(routes.api, "get_servers", lambda: denied)
    with request_cache_scope():
        routes._resolve_reaction_conversation_id(reactions, USER, MESSAGE)
        with pytest.raises(HTTPException) as exc:
            routes._require_channel_view(reactions, USER, MESSAGE, "react to")
        assert exc.value.status_code == 403

    # The next request re-runs the live gate and is still denied.
    with request_cache_scope():
        with pytest.raises(HTTPException) as exc:
            routes._require_channel_view(reactions, USER, MESSAGE, "react to")
        assert exc.value.status_code == 403

    assert len(denied.permission_calls) == 2
    assert reactions.calls == [(MESSAGE,), (MESSAGE,)]

    # A fresh request with a live grant succeeds.
    monkeypatch.setattr(routes.api, "get_servers", lambda: allowed)
    with request_cache_scope():
        routes._require_channel_view(reactions, USER, MESSAGE, "react to")
    assert len(allowed.permission_calls) == 1
