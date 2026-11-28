"""Passkey revocation must close the user's live gateway sockets.

Removing a passkey (a lost/stolen security key) revokes every auth session and
drops the warm ``token_verify:*`` verdict, so a NEW identify/resume fails. But
the gateway authenticates a WebSocket only at IDENTIFY/RESUME: an
already-authenticated socket stays usable until the server actually closes it.
That leaves the removed credential's derived connection live, defeating the
remediation exactly as a password change or bot-token revocation would.

This pins that ``revoke_passkey`` both closes worker-local sockets with a
non-resumable code and publishes a ``session_revoked`` security alert so every
sibling worker closes its own copy. A bystander's socket must stay open.
"""

import asyncio
import uuid
from types import SimpleNamespace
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


def _fake_conn(user_id, auth_session_id, name):
    conn = SimpleNamespace(
        user_id=int(user_id),
        auth_session_id=auth_session_id,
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


def _setup_passkey(db, auth_manager, monkeypatch, label):
    from src.core.auth._lazy import _get_auth_manager
    from src.core.auth.passkeys import PasskeyManager

    mgr = _get_auth_manager().get_instance()
    username = f"{label}_{uuid.uuid4().hex[:8]}"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(
            username, f"{username}@example.com", "TestPass123!"
        )
    session = auth_manager.create_session_for_user(user.id).session
    assert session is not None

    # Real WebAuthn backend so the credential-state writes are genuine on the
    # same handle the mixin uses for the session revokes.
    real = PasskeyManager(db, crypto=mgr.crypto)
    real._ensure_tables()
    monkeypatch.setattr(mgr, "passkeys", real)

    pid = int(uuid.uuid4().int % 1_000_000_000_000) + 1_000_000
    now = real._get_timestamp()
    db.execute(
        "INSERT INTO auth_passkeys (id, user_id, credential_id, credential_public_key, "
        "sign_count, created_at, revoked) VALUES (?, ?, ?, ?, 0, ?, 0)",
        (pid, user.id, f"cred_{uuid.uuid4().hex}", b"fake-public-key", now),
    )
    db.execute("UPDATE auth_users SET passkey_enabled = 1 WHERE id = ?", (user.id,))
    return user.id, pid, session.id


def test_passkey_revoke_closes_live_gateway_socket(db, auth_manager, monkeypatch):
    uid, pid, sid = _setup_passkey(db, auth_manager, monkeypatch, "za52_pk")

    user_conn = _fake_conn(uid, sid, "passkey-socket")
    bystander_conn = _fake_conn(int(uid) + 1_000_000, None, "bystander-socket")
    _install_dispatcher(
        monkeypatch,
        {
            user_conn.user_id: [user_conn],
            bystander_conn.user_id: [bystander_conn],
        },
    )

    alerts = []

    def _fake_emit(user_id, action, detail=None):
        alerts.append((user_id, action, detail))

    monkeypatch.setattr("src.core.events.gateway_emit.emit_security_alert", _fake_emit)

    # Non-vacuity: sockets are open and the session is live before removal.
    assert not user_conn.websocket.closed
    assert (
        int(
            db.fetch_one("SELECT revoked FROM auth_sessions WHERE id = ?", (sid,))[
                "revoked"
            ]
        )
        == 0
    )

    assert _drive_sync(lambda: auth_manager.revoke_passkey(uid, pid)) is True

    # The derived connection must be dropped server-side, not just hinted.
    assert user_conn.websocket.closed, (
        "passkey revoked but its live gateway socket stayed authenticated"
    )
    code, _reason = user_conn.websocket.closed[0]
    assert code == int(GatewayCloseCode.AUTHENTICATION_FAILED)
    assert user_conn.disconnecting and user_conn.disconnected
    assert len(user_conn.websocket.closed) == 1, "close must be non-vacuous"
    assert not bystander_conn.websocket.closed, "bystander socket must stay open"

    # Cross-worker revocation must be published with the exact revoked session.
    assert any(a[0] == int(uid) and a[1] == "session_revoked" for a in alerts), (
        "passkey revoke must publish a cross-worker session_revoked alert"
    )
    rev = [a for a in alerts if a[1] == "session_revoked"][0]
    assert rev[2] and rev[2].get("revoke") is True
    assert int(sid) in [int(x) for x in rev[2].get("session_ids", [])]
