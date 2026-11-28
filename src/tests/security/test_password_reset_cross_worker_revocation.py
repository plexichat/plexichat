"""Password reset must publish a cross-worker session revocation.

``reset_password`` revokes every auth session and closes this worker's gateway
sockets, but that close is worker-local. Gateway auth happens only at
IDENTIFY/RESUME, so a socket on a sibling worker stays authenticated and
usable after the credential was reset unless a cross-worker
``session_revoked`` alert makes that worker close its own sockets
server-side. An alert carrying the exact revoked session ids also makes a
replay harmless to any session established after the reset.
"""

import time
import uuid

import pytest

from src.core.auth.tokens import create_email_token

pytestmark = [pytest.mark.security, pytest.mark.unit]


def _make_reset_token(db, user_id):
    token_id = int(uuid.uuid4().hex[:15], 16) or 1
    full_token, token_hash = create_email_token(token_id)
    now = int(time.time() * 1000)
    db.execute(
        "INSERT INTO auth_email_tokens "
        "(id, user_id, token_hash, token_type, created_at, expires_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (token_id, user_id, token_hash, "reset_password", now, now + 3600 * 1000),
    )
    return full_token


def _make_live_session(db, user_id):
    sid = int(uuid.uuid4().hex[:15], 16) or (user_id + 900_000)
    now = int(time.time() * 1000)
    db.execute(
        "INSERT INTO auth_sessions "
        "(id, user_id, token_hash, created_at, expires_at, last_activity, revoked) "
        "VALUES (?, ?, ?, ?, ?, ?, 0)",
        (sid, user_id, "reset-cross-worker-probe", now, now + 3_600_000, now),
    )
    return sid


def test_password_reset_publishes_cross_worker_revocation(
    db, auth_manager, monkeypatch
):
    alerts = []

    def _capture(user_id, action, detail=None):
        alerts.append((user_id, action, detail or {}))

    monkeypatch.setattr("src.core.events.gateway_emit.emit_security_alert", _capture)
    monkeypatch.setattr(
        "src.core.auth.managers.password.close_user_gateway_connections",
        lambda *a, **k: None,
    )

    user = auth_manager.register(
        username="reset_cross_worker_probe",
        email="reset_cross_worker_probe@example.com",
        password="TestPass123!",
    )
    sid = _make_live_session(db, user.id)
    reset_token = _make_reset_token(db, user.id)

    assert auth_manager.reset_password(reset_token, "NewSecure456!") is True

    revs = [a for a in alerts if a[1] == "session_revoked"]
    assert revs, (
        "password reset published no cross-worker session_revoked alert; "
        "sibling-worker gateway sockets stay authenticated after the reset"
    )
    uid, _action, detail = revs[0]
    assert uid == user.id
    assert detail["revoke"] is True
    assert sid in detail["session_ids"], (
        "the alert must target the exact revoked session id so a replay cannot "
        "close a newer session"
    )
