"""CHANNEL_CREATE delivery-boundary re-authorization regression.

The route resolves ``channels.view`` viewers at emit time and hands the frame
to the gateway as an explicit snapshot audience. The frame must carry the
authoritative channel id so the dispatcher's LIVE gate re-checks current
channel access (not merely guild membership) at the actual socket send.
Without it, a viewer who lost channels.view between resolution and delivery
still receives the private channel's name/topic/nsfw metadata.
"""

import asyncio
from types import SimpleNamespace

import pytest

import src.api as api_module
import src.api.websocket as ws_module
from src.api.routes.servers import channels as servers_channels
from src.api.schemas.servers import ChannelCreateRequest
from src.api.websocket.dispatcher import GatewayDispatcher, _event_replay_scope
from src.core.auth.models import AccountType, TokenInfo
from src.core.events import gateway_emit

pytestmark = pytest.mark.unit


def _token(uid=1):
    return TokenInfo(
        valid=True,
        token_type="user",
        account_id=uid,
        user_id=uid,
        session_id=None,
        permissions={},
        rate_limit_tier="default",
        expires_at=None,
        username=f"user{uid}",
        account_type=AccountType.USER,
    )


def _channel():
    return SimpleNamespace(
        id=100,
        server_id=7,
        name="private-notes",
        topic="secret roadmap",
        channel_type="text",
        position=0,
        category_id=None,
        nsfw=False,
        slowmode_seconds=0,
        read_receipts_enabled=True,
        created_at=1_700_000_000_000,
    )


class _Recorder:
    def __init__(self):
        self.dispatched = []

    async def dispatch_event(self, event, user_ids):
        self.dispatched.append((event, list(user_ids)))


async def _drain():
    for _ in range(5):
        await asyncio.sleep(0)
    pending = [
        t
        for t in asyncio.all_tasks()
        if t is not asyncio.current_task() and not t.done()
    ]
    if pending:
        await asyncio.gather(*pending, return_exceptions=True)


@pytest.mark.asyncio
async def test_channel_create_carries_channel_scope_for_live_delivery_gate(monkeypatch):
    channel = _channel()
    servers = SimpleNamespace(
        get_channel=lambda cid, uid: channel,
        channel_exists=lambda cid: True,
        create_channel=lambda **kwargs: channel,
    )
    recorder = _Recorder()
    monkeypatch.setattr(api_module, "get_servers", lambda: servers)
    monkeypatch.setattr(api_module, "get_db", lambda: None)
    monkeypatch.setattr(ws_module, "is_setup", lambda: True)
    monkeypatch.setattr(ws_module, "get_dispatcher", lambda: recorder)
    monkeypatch.setattr(
        servers_channels, "invalidate_server_channels", lambda sid: None
    )
    monkeypatch.setattr(
        servers_channels, "_invalidate_channel_listing_cache", lambda: None
    )
    monkeypatch.setattr(
        gateway_emit,
        "resolve_channel_event_recipients",
        lambda cid, **kwargs: [2],
    )

    await servers_channels.create_server_channel(
        "7",
        ChannelCreateRequest(name="private-notes", topic="secret roadmap"),
        current_user=_token(),
    )
    await _drain()

    assert len(recorder.dispatched) == 1
    event, recipients = recorder.dispatched[0]
    assert event.event_type.value == "CHANNEL_CREATE"
    assert set(recipients) == {2}
    # Authoritative channel scope on the frame is what lets the delivery-time
    # live gate re-check channels.view instead of only guild membership.
    assert _event_replay_scope(event) == (7, 100)


@pytest.mark.asyncio
async def test_live_gate_withholds_frame_after_channel_view_revocation(monkeypatch):
    # Non-vacuity: with the authoritative channel scope, a viewer who lost
    # channels.view is withheld at the delivery choke point.
    event = SimpleNamespace(
        server_id=7, channel_id=100, data={"id": "100", "server_id": "7"}
    )
    scope = _event_replay_scope(event)
    assert scope == (7, 100)

    class _RevokedServers:
        def channel_exists(self, cid):
            return True

        def get_channel(self, cid, user_id):
            return None  # live channels.view revoked

    monkeypatch.setattr(api_module, "get_servers", lambda: _RevokedServers())
    monkeypatch.setattr(api_module, "get_messaging", lambda: None)

    assert GatewayDispatcher._live_dispatch_authorized(2, scope) is False
