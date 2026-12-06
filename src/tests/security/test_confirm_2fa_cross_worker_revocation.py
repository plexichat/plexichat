"""2FA enable must publish a cross-worker session revocation.

``confirm_2fa`` revokes every pre-2FA session and closes this worker's gateway
sockets, but that close is worker-local and its ``two_factor_enabled`` alert is
classified as informational by the cross-worker dispatcher. A socket on a
sibling worker therefore stays authenticated and usable after the credential
transition unless a cross-worker ``session_revoked`` alert makes that worker
close its own sockets server-side. Binding the alert to the revoked session
ids also makes a replay harmless to a session established after the change.
"""

import time
import uuid

import pyotp
import pytest

pytestmark = [pytest.mark.security, pytest.mark.unit]


def _make_live_session(db, user_id):
    sid = int(uuid.uuid4().hex[:15], 16) or (user_id + 900_000)
    now = int(time.time() * 1000)
    db.execute(
        "INSERT INTO auth_sessions "
        "(id, user_id, token_hash, created_at, expires_at, last_activity, revoked) "
        "VALUES (?, ?, ?, ?, ?, ?, 0)",
        (sid, user_id, "2fa-enable-cross-worker-probe", now, now + 3_600_000, now),
    )
    return sid


def test_confirm_2fa_publishes_cross_worker_revocation(db, auth_manager, monkeypatch):
    alerts = []

    def _capture(user_id, action, detail=None):
        alerts.append((user_id, action, detail or {}))

    monkeypatch.setattr("src.core.events.gateway_emit.emit_security_alert", _capture)
    monkeypatch.setattr(
        "src.core.auth.managers.twofactor.close_user_gateway_connections",
        lambda *a, **k: None,
    )

    user = auth_manager.register(
        username="confirm_2fa_cross_worker_probe",
        email="confirm_2fa_cross_worker_probe@example.com",
        password="TestPass123!",
    )
    sid = _make_live_session(db, user.id)
    setup = auth_manager.setup_2fa(user.id)

    assert auth_manager.confirm_2fa(user.id, pyotp.TOTP(setup.secret).now()) is True

    revs = [a for a in alerts if a[1] == "session_revoked"]
    assert revs, (
        "2FA enable published no cross-worker session_revoked alert; "
        "sibling-worker gateway sockets stay authenticated after the "
        "credential transition"
    )
    uid, _action, detail = revs[0]
    assert uid == user.id
    assert detail["revoke"] is True
    assert sid in detail["session_ids"], (
        "the alert must target the exact revoked session id so a replay "
        "cannot close a newer session"
    )
