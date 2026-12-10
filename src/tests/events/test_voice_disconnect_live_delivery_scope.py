"""VOICE_STATE_UPDATE disconnect frames must carry authoritative channel scope.

``handle_voice_disconnect`` fans the "user left voice" frame out to the
channel's CURRENT viewers (``channels.view`` via ``_get_typing_recipient_ids``),
but it used to build the Event with ``event_channel_id=None``. The dispatcher's
LIVE choke point derives ``(server_id, None)`` from such a frame and therefore
re-checks only guild membership -- a viewer who lost ``channels.view`` while
remaining in the guild still received the private voice-channel frame on an
open socket. Carrying the authoritative channel id on the Event makes the same
choke point re-check channel access instead.
"""

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

import src.api as api_module
import src.api.websocket as ws_module
import src.core.voice as voice_module
from src.api.websocket.dispatcher import GatewayDispatcher, _event_replay_scope
from src.api.websocket.handlers.voice import VoiceHandler

pytestmark = pytest.mark.unit

CID = 100
SID = 7
VIEWER = 2
ACTOR = 1


def _connection(user_id=ACTOR):
    return SimpleNamespace(is_authenticated=True, user_id=user_id)


class _Recorder:
    def __init__(self):
        self.dispatched = []

    async def dispatch_event(self, event, user_ids):
        self.dispatched.append((event, list(user_ids)))


async def _dispatch_disconnect(monkeypatch):
    # Real ``leave_channel`` returns a bool; the departed membership is
    # only available from a ``get_voice_state`` snapshot taken before the
    # leave. Mocking the old (never-real) state-shaped return hid the
    # bug where the handler read ``channel_id`` off a bool and the leave
    # frame never dispatched.
    monkeypatch.setattr(voice_module, "leave_channel", lambda uid: True)
    monkeypatch.setattr(
        voice_module,
        "get_voice_state",
        lambda uid: SimpleNamespace(
            channel_id=CID, joined_at=111, self_mute=False, self_deaf=False
        ),
    )
    monkeypatch.setattr(voice_module.signaling, "disconnect_voice_async", AsyncMock())
    monkeypatch.setattr(ws_module, "is_setup", lambda: True)
    recorder = _Recorder()
    monkeypatch.setattr(ws_module, "get_dispatcher", lambda: recorder)

    handler = VoiceHandler(servers_module=None)
    handler._resolve_voice_server_id = AsyncMock(return_value=SID)
    handler._get_typing_recipient_ids = lambda *a, **k: [VIEWER]

    await handler.handle_voice_disconnect(_connection(), {"channel_id": CID})
    for _ in range(5):
        await asyncio.sleep(0)
    return recorder


@pytest.mark.asyncio
async def test_voice_disconnect_carries_channel_scope_for_live_gate(monkeypatch):
    recorder = await _dispatch_disconnect(monkeypatch)

    assert len(recorder.dispatched) == 1
    event, recipients = recorder.dispatched[0]
    assert event.event_type.value == "VOICE_STATE_UPDATE"
    assert set(recipients) == {VIEWER}
    # Without the authoritative channel id this is (SID, None): the live gate
    # then re-checks guild membership only, not channels.view.
    assert _event_replay_scope(event) == (SID, CID)


@pytest.mark.asyncio
async def test_live_gate_withholds_viewer_who_lost_channel_view(monkeypatch):
    recorder = await _dispatch_disconnect(monkeypatch)
    event, _recipients = recorder.dispatched[0]
    scope = _event_replay_scope(event)
    assert scope == (SID, CID)  # non-vacuity: this is a channel-scoped frame

    class _RevokedServers:
        def channel_exists(self, cid):
            return True

        def get_channel(self, cid, user_id):
            return None  # channels.view revoked

        def get_server(self, sid, user_id):
            return True  # still a guild member

    monkeypatch.setattr(api_module, "get_servers", lambda: _RevokedServers())
    monkeypatch.setattr(api_module, "get_messaging", lambda: None)

    assert GatewayDispatcher._live_dispatch_authorized(VIEWER, scope) is False
