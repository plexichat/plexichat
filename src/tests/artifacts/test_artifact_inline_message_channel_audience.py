"""Regression: the inline artifact MESSAGE_CREATE is channel-view scoped.

``_emit_artifact_message`` emits a MESSAGE_CREATE whose ``content`` carries the
artifact title. It used to hand ``events.dispatch`` either the raw
``msg_participants.user_id`` projection (server channels seed participation for
every member, so a member denied ``channels.view`` still received the private
title) or ``None`` for an event-only artifact with no conversation id -- which
made the EventRouter widen the server-scoped event to every member. Recipients
must instead come from the shared, fail-closed
``resolve_channel_event_recipients`` resolver.
"""

from __future__ import annotations

import sys
import types
from types import SimpleNamespace

import pytest

import src
from src.api.routes import artifacts_helpers
from src.core import events as events_mod

pytestmark = [pytest.mark.unit, pytest.mark.security]

CHANNEL_ID = 7777
SERVER_ID = 8888
CONV_ID = 6666
VIEWER_IDS = [11, 12]
HIDDEN_ID = 99
AUTHOR_ID = 11
TITLE = "private-channel-artifact-title"


class _Recorder:
    def __init__(self):
        self.dispatched = []

    def dispatch(self, event, **kwargs):
        self.dispatched.append((event, kwargs))
        return 1


class _Messaging:
    def send_message(self, **kwargs):
        return SimpleNamespace(id=999)

    def get_participant_ids(self, conversation_id):
        # Server channels seed participation for every member -- NOT an audience.
        return VIEWER_IDS + [HIDDEN_ID]


def _artifact(conversation_id=None):
    return SimpleNamespace(
        id=910001,
        conversation_id=conversation_id,
        channel_id=CHANNEL_ID,
        server_id=SERVER_ID,
        author_id=AUTHOR_ID,
        title=TITLE,
    )


@pytest.fixture
def wired(monkeypatch):
    """Wire a server whose hidden member lacks channels.view on the channel."""
    recorder = _Recorder()

    def _has_permission(user_id, server_id, permission, channel_id=None):
        return (
            user_id in VIEWER_IDS
            and server_id == SERVER_ID
            and permission == "channels.view"
            and (channel_id is None or channel_id == CHANNEL_ID)
        )

    servers = SimpleNamespace(
        get_channel_by_conversation=lambda cid: None,  # genuine DM when used
        get_channel=lambda cid, uid: SimpleNamespace(server_id=SERVER_ID),
        # The raw roster still contains HIDDEN_ID: it is NOT an audience.
        get_member_user_ids=lambda sid: list(VIEWER_IDS) + [HIDDEN_ID],
        has_permission=_has_permission,
    )
    fake_api = types.ModuleType("src.api")
    fake_api.get_servers = lambda: servers
    fake_api.get_messaging = lambda: _Messaging()
    fake_api.get_relationships = lambda: None
    fake_ws = types.ModuleType("src.api.websocket")
    fake_ws.is_setup = lambda: True
    fake_ws.get_dispatcher = lambda: recorder
    monkeypatch.setitem(sys.modules, "src.api", fake_api)
    monkeypatch.setitem(sys.modules, "src.api.websocket", fake_ws)
    monkeypatch.setattr(src, "api", fake_api, raising=False)
    monkeypatch.setattr(artifacts_helpers, "api", fake_api, raising=False)
    monkeypatch.setattr(events_mod, "is_setup", lambda: True)
    monkeypatch.setattr(events_mod, "dispatch", recorder.dispatch)
    return recorder


def test_event_only_artifact_message_excludes_hidden_member(wired):
    """No conversation id: never route the private title by server scope."""
    artifacts_helpers._emit_artifact_message(
        _artifact(conversation_id=None), {"username": "a"}
    )

    assert len(wired.dispatched) == 1
    event, kwargs = wired.dispatched[0]
    assert TITLE in str(event.data.get("content"))
    assert set(kwargs["user_ids"]) == set(VIEWER_IDS)
    assert HIDDEN_ID not in kwargs["user_ids"]
    assert kwargs["server_id"] == SERVER_ID  # scope marker retained for intents


def test_artifact_message_intersects_raw_participants_with_viewers(wired):
    """A participant denied channels.view must not receive the private title."""
    artifacts_helpers._emit_artifact_message(
        _artifact(conversation_id=CONV_ID), {"username": "a"}
    )

    assert len(wired.dispatched) == 1
    event, kwargs = wired.dispatched[0]
    assert TITLE in str(event.data.get("content"))
    assert set(kwargs["user_ids"]) == set(VIEWER_IDS)
    assert HIDDEN_ID not in kwargs["user_ids"]


def test_artifact_message_fails_closed_without_permission_api(wired):
    fake_api = sys.modules["src.api"]
    fake_api.get_servers = lambda: SimpleNamespace(
        get_channel=lambda cid, uid: SimpleNamespace(server_id=SERVER_ID),
        get_member_user_ids=lambda sid: list(VIEWER_IDS) + [HIDDEN_ID],
        # No has_permission -> the resolver must not widen to the roster.
    )
    artifacts_helpers._emit_artifact_message(
        _artifact(conversation_id=None), {"username": "a"}
    )

    assert len(wired.dispatched) == 1
    assert wired.dispatched[0][1]["user_ids"] == []
