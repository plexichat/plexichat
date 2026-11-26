"""Email change must close gateway sockets bound to the revoked sessions.

The address change revokes every auth session as a credential transition, but
revoked rows alone leave an already-authenticated WebSocket server-side: the
gateway authenticates only at IDENTIFY/RESUME and a SECURITY_ALERT frame is a
client-side hint. Password change closes those sockets; email change must too.
"""

import asyncio
import uuid
from unittest.mock import patch

import pytest

from src.api.websocket.dispatcher import GatewayCloseCode, GatewayDispatcher
from src.utils import encryption

pytestmark = [pytest.mark.security, pytest.mark.unit]


class _RecordingWS:
    def __init__(self):
        self.closed = []

    async def close(self, code=None, reason=None):
        self.closed.append((code, reason))
        return True


class _FakeConnection:
    def __init__(self, user_id):
        self.user_id = int(user_id)
        self.connection_id = f"conn-{self.user_id}"
        self.websocket = _RecordingWS()
        self.disconnecting = False
        self.disconnected = False

    async def flush_outbound(self):
        return None

    def set_disconnecting(self):
        self.disconnecting = True

    def set_disconnected(self):
        self.disconnected = True


class _FakeSessionManager:
    def __init__(self, by_user):
        self._by_user = by_user

    def get_user_connections(self, user_id):
        return list(self._by_user.get(int(user_id), []))


def _install_dispatcher(monkeypatch, conn):
    dispatcher = GatewayDispatcher(_FakeSessionManager({conn.user_id: [conn]}))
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


def _register(auth_manager, label):
    name = f"{label}_{uuid.uuid4().hex[:8]}"
    email = f"{name}@test.local"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(name, email, "TestPass123!")
    return user


def test_email_change_closes_live_gateway_socket(monkeypatch, db, auth_manager):
    user = _register(auth_manager, "email_sock")
    uid = int(user.id)
    conn = _FakeConnection(uid)
    _install_dispatcher(monkeypatch, conn)

    _drive_sync(
        lambda: auth_manager.update_user(
            uid, email=f"moved_{uuid.uuid4().hex[:8]}@test.local"
        )
    )

    assert conn.websocket.closed, (
        "email change revoked sessions but left a live socket authenticated"
    )
    assert conn.disconnecting and conn.disconnected, (
        "revoked socket must be marked so it cannot be resumed"
    )
    code, _reason = conn.websocket.closed[0]
    assert code == int(GatewayCloseCode.AUTHENTICATION_FAILED)
    assert len(conn.websocket.closed) == 1


def test_username_only_change_keeps_live_gateway_socket(
    monkeypatch, db, auth_manager
):
    # Control: a non-credential profile edit must not drop the user's socket.
    user = _register(auth_manager, "user_sock")
    uid = int(user.id)
    conn = _FakeConnection(uid)
    _install_dispatcher(monkeypatch, conn)

    _drive_sync(
        lambda: auth_manager.update_user(uid, username=f"renamed_{user.username}")
    )

    assert not conn.websocket.closed
