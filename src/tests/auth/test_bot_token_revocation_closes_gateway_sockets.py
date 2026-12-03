"""Bot credential revocation must close the bot's live gateway socket.

A bot token authenticates a WebSocket only at IDENTIFY/RESUME and the gateway
binds a bot token to the bot's own account id (``TokenInfo.account_id`` stored
as ``auth_bots.id``). Rotating/disabling/deleting the bot invalidates the
``token_verify`` verdict, so a NEW identify/resume fails, but an already-open
socket stays authenticated and usable until the server closes it. This pins
that every credential-revoking bot mutation closes those sockets server-side
(non-resumable), without touching a bystander's socket.
"""

import asyncio
import uuid
from types import SimpleNamespace

import pytest

from src.api.websocket.dispatcher import GatewayCloseCode, GatewayDispatcher

pytestmark = [pytest.mark.security, pytest.mark.unit]


class _RecordingWS:
    def __init__(self):
        self.closed = []

    async def close(self, code=None, reason=None):
        self.closed.append((code, reason))
        return True


def _fake_conn(user_id, name):
    conn = SimpleNamespace(
        user_id=int(user_id),
        auth_session_id=None,  # bot tokens carry no auth session id
        connection_id=name,
        websocket=_RecordingWS(),
        disconnecting=False,
        disconnected=False,
    )

    async def _flush():
        return None

    conn.flush_outbound = _flush
    conn.set_disconnecting = lambda: setattr(conn, "disconnecting", True)
    conn.set_disconnected = lambda: setattr(conn, "disconnected", True)
    return conn


class _FakeSessionManager:
    def __init__(self, by_user):
        self._by_user = by_user

    def get_user_connections(self, user_id):
        return list(self._by_user.get(int(user_id), []))

    def get_all_connections(self):
        return [c for conns in self._by_user.values() for c in conns]


def _install_dispatcher(monkeypatch, by_user):
    dispatcher = GatewayDispatcher(_FakeSessionManager(by_user))
    import src.api.websocket as ws

    monkeypatch.setattr(ws, "is_setup", lambda: True)
    monkeypatch.setattr(ws, "get_dispatcher", lambda: dispatcher)
    return dispatcher


def _drive_sync(fn):
    async def _main():
        result = fn()
        await asyncio.sleep(0.01)
        return result

    return asyncio.run(_main())


def _make_bot(auth_manager, user):
    return auth_manager.create_bot(
        owner_id=user.id,
        username=f"za29_{uuid.uuid4().hex[:10]}",
        display_name="ZA29 revocation bot",
    )


@pytest.mark.parametrize("op", ["regenerate", "disable", "delete"])
def test_bot_credential_revocation_closes_live_gateway_socket(
    op, monkeypatch, auth_manager, test_user
):
    bot = _make_bot(auth_manager, test_user)
    bot_conn = _fake_conn(bot.id, "bot-socket")
    bystander_conn = _fake_conn(int(test_user.id) + 1000000, "bystander-socket")
    _install_dispatcher(
        monkeypatch,
        {
            bot_conn.user_id: [bot_conn],
            bystander_conn.user_id: [bystander_conn],
        },
    )

    def _revoke():
        if op == "regenerate":
            return auth_manager.regenerate_bot_token(test_user.id, bot.id)
        if op == "disable":
            return auth_manager.disable_bot(test_user.id, bot.id)
        return auth_manager.delete_bot(test_user.id, bot.id)

    _drive_sync(_revoke)

    assert bot_conn.websocket.closed, (
        "bot credential revoked but its gateway socket stayed authenticated"
    )
    code, _reason = bot_conn.websocket.closed[0]
    assert code == int(GatewayCloseCode.AUTHENTICATION_FAILED)
    assert bot_conn.disconnecting and bot_conn.disconnected
    assert len(bot_conn.websocket.closed) == 1, "close must be non-vacuous"
    assert not bystander_conn.websocket.closed, "bystander socket must stay open"
