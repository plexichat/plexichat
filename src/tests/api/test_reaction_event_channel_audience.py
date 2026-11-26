"""Regression: reaction event fan-outs are channel-view scoped.

``_dispatch_reaction_event`` used to build MESSAGE_REACTION_ADD / REMOVE /
REMOVE_EMOJI audiences from the raw ``msg_participants.user_id`` projection
(``reactions.get_participant_ids(conversation_id)``). Server channels seed
participation for every member, so a member denied ``channels.view`` (or a
private-thread non-member) still received the actor's reaction event for a
restricted channel. The audience must come from the shared, fail-closed
``resolve_channel_event_recipients`` resolver instead.
"""

import ast
import asyncio
from pathlib import Path
from types import SimpleNamespace

import pytest

import src.api as api
from src.api.routes import reactions as reactions_routes
from src.core import threads
from src.core.events import gateway_emit
from src.core.events.types import EventType

pytestmark = [pytest.mark.unit, pytest.mark.security]

_ROUTE = Path(__file__).resolve().parents[2] / "api" / "routes" / "reactions.py"

CHANNEL = 555
SERVER = 777
ACTOR = 1
VIEWER = 2
HIDDEN = 3
MESSAGE = 9001
CONVERSATION = 444


class _Servers:
    def get_channel(self, cid, uid):
        return SimpleNamespace(server_id=SERVER)

    def get_member_user_ids(self, sid):
        return [ACTOR, VIEWER, HIDDEN]

    def has_permission(self, uid, sid, permission, cid=None):
        return (
            uid in (ACTOR, VIEWER)
            and permission == "channels.view"
            and (cid is None or cid == CHANNEL)
        )


class _Relationships:
    def get_all_blocked_ids_bulk(self, ids):
        return {int(uid): [] for uid in ids}


class _Reactions:
    def get_conversation_id_from_message(self, mid):
        return CONVERSATION

    def get_participant_ids(self, cid):
        # Raw projection: HIDDEN participates but cannot view the channel.
        return [ACTOR, VIEWER, HIDDEN]


class _Dispatcher:
    def __init__(self):
        self.events = []

    async def dispatch_event(self, event, user_ids, **kwargs):
        self.events.append((event, list(user_ids)))
        return 1


@pytest.fixture
def wired(monkeypatch):
    disp = _Dispatcher()
    monkeypatch.setattr(threads, "is_setup", lambda: False)
    monkeypatch.setattr(api, "get_servers", lambda: _Servers())
    monkeypatch.setattr(api, "get_messaging", lambda: None)
    monkeypatch.setattr(api, "get_relationships", lambda: _Relationships())
    monkeypatch.setattr(reactions_routes.api, "get_reactions", lambda: _Reactions())

    import src.api.websocket as ws

    monkeypatch.setattr(ws, "is_setup", lambda: True)
    monkeypatch.setattr(ws, "get_dispatcher", lambda: disp)
    gateway_emit.clear_channel_recipient_cache()
    return disp


def _emit(kind="add"):
    asyncio.run(
        reactions_routes._dispatch_reaction_event(
            kind, ACTOR, MESSAGE, CHANNEL, ":smile:"
        )
    )


def test_reaction_event_excludes_member_without_channel_view(wired):
    _emit("add")
    assert len(wired.events) == 1
    event, audience = wired.events[0]
    assert event.event_type is EventType.MESSAGE_REACTION_ADD
    assert set(audience) == {VIEWER}
    assert HIDDEN not in audience
    assert ACTOR not in audience


def test_reaction_event_fails_closed_without_permission_api(wired, monkeypatch):
    # A server channel with no permission source cannot prove who may view it.
    monkeypatch.setattr(
        api,
        "get_servers",
        lambda: SimpleNamespace(
            get_channel=lambda cid, uid: SimpleNamespace(server_id=SERVER),
            get_member_user_ids=lambda sid: [ACTOR, VIEWER, HIDDEN],
        ),
    )
    gateway_emit.clear_channel_recipient_cache()
    _emit("remove")
    assert wired.events == []


def test_dispatch_helper_uses_shared_resolver_not_raw_participants():
    tree = ast.parse(_ROUTE.read_text(encoding="utf-8"))
    fn = next(
        n
        for n in tree.body
        if isinstance(n, ast.AsyncFunctionDef)
        and n.name == "_dispatch_reaction_event"
    )
    called = []
    for node in ast.walk(fn):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                called.append(node.func.id)
            elif isinstance(node.func, ast.Attribute):
                called.append(node.func.attr)
    assert "resolve_channel_event_recipients" in called
    assert "get_participant_ids" not in called
