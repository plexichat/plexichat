"""Reaction gateway events must not reach a user in a block relationship.

Every other ephemeral event fanned out with an explicit audience (typing,
read receipts, DM message events) applies the two-way block filter because the
dispatcher's ``dispatch_event`` takes a pre-resolved ``user_ids`` list and
bypasses the EventRouter's DM block gate. The reaction dispatch helper now
builds its audience with the shared, fail-closed
``resolve_channel_event_recipients`` resolver, which applies that same two-way
gate to server channels, private threads and DMs alike.

These tests pin the boundary end-to-end: the actor is excluded, participants in
a block relationship with the actor are dropped even though they can view the
channel, and an unresolved block set yields no recipient list at all.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

import src.api as api_module
import src.api.websocket as ws_module
from src.api.routes import reactions as reactions_routes
from src.core import threads
from src.core.events import gateway_emit
from src.core.events.types import EventType

pytestmark = pytest.mark.unit

ACTOR = 1
BLOCKER = 2  # blocked the actor
BLOCKED = 4  # blocked by the actor
NEUTRAL = 3

CONVERSATION_ID = 55
MESSAGE_ID = 99
CHANNEL_ID = 42
SERVER_ID = 777


class _Relationships:
    """Two-way block sets keyed by user.

    No bulk helper on purpose: the per-id compatibility path of the shared
    resolver (and its fail-closed behaviour) is exercised here.
    """

    def __init__(self, blocks):
        self._blocks = blocks
        self.calls = []

    def get_all_blocked_ids(self, user_id):
        self.calls.append(int(user_id))
        return list(self._blocks.get(int(user_id), ()))


class _Servers:
    """A server channel where every participant has ``channels.view``.

    Only the block gate may narrow this audience: a blocked pair must be
    dropped even though both users can view the channel.
    """

    def get_channel(self, channel_id, user_id):
        return SimpleNamespace(server_id=SERVER_ID)

    def get_member_user_ids(self, server_id):
        return [ACTOR, BLOCKER, NEUTRAL, BLOCKED]

    def has_permission(self, user_id, server_id, permission, channel_id=None):
        return (
            permission == "channels.view"
            and user_id in (ACTOR, BLOCKER, NEUTRAL, BLOCKED)
            and (channel_id is None or channel_id == CHANNEL_ID)
        )


class _Reactions:
    def get_conversation_id_from_message(self, message_id):
        return CONVERSATION_ID


class _Recorder:
    def __init__(self):
        self.dispatched = []

    async def dispatch_event(self, event, user_ids):
        self.dispatched.append((event, list(user_ids)))


@pytest.fixture
def env(monkeypatch):
    recorder = _Recorder()
    # ACTOR <-> BLOCKER and ACTOR <-> BLOCKED are two-way block pairs.
    relationships = _Relationships(
        {
            ACTOR: [BLOCKER, BLOCKED],
            BLOCKER: [ACTOR],
            BLOCKED: [ACTOR],
            NEUTRAL: [],
        }
    )
    # The reaction helper delegates audience resolution (including the block
    # gate) to the shared resolver. Wire its sources so the real gate runs.
    monkeypatch.setattr(threads, "is_setup", lambda: False)
    monkeypatch.setattr(api_module, "get_servers", lambda: _Servers())
    monkeypatch.setattr(api_module, "get_messaging", lambda: None)
    monkeypatch.setattr(api_module, "get_relationships", lambda: relationships)
    monkeypatch.setattr(reactions_routes.api, "get_reactions", lambda: _Reactions())
    monkeypatch.setattr(ws_module, "is_setup", lambda: True)
    monkeypatch.setattr(ws_module, "get_dispatcher", lambda: recorder)
    gateway_emit.clear_channel_recipient_cache()
    return recorder, relationships


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "kind,event_type",
    [
        ("add", "MESSAGE_REACTION_ADD"),
        ("remove", "MESSAGE_REACTION_REMOVE"),
        ("remove_emoji", "MESSAGE_REACTION_REMOVE_EMOJI"),
    ],
)
async def test_reaction_event_drops_actor_and_blocked_participants(
    env, kind, event_type
):
    recorder, relationships = env

    await reactions_routes._dispatch_reaction_event(
        kind, ACTOR, MESSAGE_ID, CHANNEL_ID, "👍"
    )

    assert len(recorder.dispatched) == 1
    event, recipients = recorder.dispatched[0]
    assert event.event_type.value == event_type
    assert recipients == [NEUTRAL]
    assert relationships.calls, "two-way block gate was never consulted"


@pytest.mark.asyncio
async def test_reaction_event_fails_closed_when_block_set_unavailable(env, monkeypatch):
    recorder, _ = env

    def explode(_user_id):
        raise RuntimeError("relationships store unavailable")

    monkeypatch.setattr(
        api_module,
        "get_relationships",
        lambda: type("Broken", (), {"get_all_blocked_ids": staticmethod(explode)})(),
    )
    gateway_emit.clear_channel_recipient_cache()

    await reactions_routes._dispatch_reaction_event(
        "add", ACTOR, MESSAGE_ID, CHANNEL_ID, "👍"
    )

    assert recorder.dispatched == [], (
        "unresolved block sets must not widen the audience"
    )
