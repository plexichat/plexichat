"""2FA disable must publish a cross-worker session revocation bound to revoked ids.

``disable_2fa`` revokes every session except the current one and closes this
worker's sockets, but that close is worker-local. Its ``two_factor_disabled``
alert carries no ``session_ids``: the cross-worker dispatcher either closes
*every* sibling-worker socket (killing the preserved current session) or, if
reclassified as informational, none at all. Mirror the 2FA-enable path and
publish a ``session_revoked`` alert bound to the exact revoked session ids so
sibling workers close only those sockets server-side.
"""

import time
import uuid

import pyotp
import pytest

pytestmark = [pytest.mark.security, pytest.mark.unit]


def _make_live_session(db, user_id, tag):
    sid = int(uuid.uuid4().hex[:15], 16) or (user_id + 900_000)
    now = int(time.time() * 1000)
    db.execute(
        "INSERT INTO auth_sessions "
        "(id, user_id, token_hash, created_at, expires_at, last_activity, revoked) "
        "VALUES (?, ?, ?, ?, ?, ?, 0)",
        (sid, user_id, tag, now, now + 3_600_000, now),
    )
    return sid


def test_disable_2fa_publishes_cross_worker_revocation(db, auth_manager, monkeypatch):
    alerts = []

    def _capture(user_id, action, detail=None):
        alerts.append((user_id, action, detail or {}))

    monkeypatch.setattr("src.core.events.gateway_emit.emit_security_alert", _capture)
    monkeypatch.setattr(
        "src.core.auth.managers.twofactor.close_user_gateway_connections",
        lambda *a, **k: None,
    )
    monkeypatch.setattr(
        "src.core.auth.managers.twofactor.close_session_gateway_connections",
        lambda *a, **k: None,
    )
    monkeypatch.setattr("src.utils.encryption.verify_password", lambda *a, **k: True)

    user = auth_manager.register(
        username="disable_2fa_cross_worker_probe",
        email="disable_2fa_cross_worker_probe@example.com",
        password="TestPass123!",
    )
    setup = auth_manager.setup_2fa(user.id)
    totp = pyotp.TOTP(setup.secret)
    assert auth_manager.confirm_2fa(user.id, totp.now()) is True

    # The enable transition emits its own revocation; isolate the disable one.
    alerts.clear()

    sid = _make_live_session(db, user.id, "2fa-disable-cross-worker-revoked")
    current_sid = _make_live_session(db, user.id, "2fa-disable-cross-worker-current")

    assert (
        auth_manager.disable_2fa(
            user.id, "TestPass123!", totp.now(), except_session_id=current_sid
        )
        is True
    )

    revs = [a for a in alerts if a[1] == "session_revoked"]
    assert revs, (
        "2FA disable published no cross-worker session_revoked alert; "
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
    assert current_sid not in detail["session_ids"], (
        "the preserved current session must not be revoked"
    )
