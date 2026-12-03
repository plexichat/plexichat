"""2FA enable must commit the state write and credential revokes atomically.

SQLite runs with ``isolation_level=None``: each ``execute()`` commits on its
own. ``confirm_2fa`` used to revoke every pre-2FA session and clear remembered
devices as standalone autocommit writes, then flip ``totp_enabled`` in another
autocommit write. A failure or crash between them left a half-transition:
sessions/devices were already retired while 2FA was still off, or 2FA was on
while a stolen pre-2FA bearer session still had full access. These tests inject
a failure on the state write and require the session/device revokes to roll
back with it.
"""

import uuid
from typing import Any
from unittest.mock import patch

import pyotp
import pytest

from src.utils import encryption

pytestmark = [pytest.mark.security, pytest.mark.unit]

STATE_WRITE = "UPDATE auth_users SET totp_enabled = 1 WHERE id = ?"


class _InjectedFailure(RuntimeError):
    """Stands in for a mid-sequence DB error on the state write."""


def _norm(sql: Any) -> str:
    return " ".join(str(sql).split())


def _setup(auth: Any, db: Any, label: str):
    tag = uuid.uuid4().hex[:8]
    fingerprint = f"{label}_{tag}"
    username = f"{label}_{tag}"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth.register(
            username=username,
            email=f"{username}@example.com",
            password="TestPass123!",
        )
    with patch.object(encryption, "verify_password", return_value=True):
        auth.login(username, "TestPass123!", device_info={"fingerprint": fingerprint})
    # A remembered device is a persistent 2FA-skip bypass that must not survive
    # the transition, and a live pre-2FA session is the bearer credential that
    # must be retired with it.
    assert auth.trust_device(user.id, fingerprint) is True
    row = db.fetch_one(
        "SELECT id FROM auth_sessions WHERE user_id = ? AND revoked = 0",
        (user.id,),
    )
    assert row is not None, "fixture did not create a live session"
    setup = auth.setup_2fa(user.id)
    return user, fingerprint, int(row["id"]), pyotp.TOTP(setup.secret)


def test_state_write_failure_rolls_back_session_and_device_revokes(
    db, auth_manager, monkeypatch
):
    user, fingerprint, sid, totp = _setup(auth_manager, db, "enable_fail")
    real_execute = db.execute
    state: dict = {"armed": True, "fired": []}

    def execute(sql, params=(), **kwargs):
        if state["armed"] and STATE_WRITE in _norm(sql):
            state["fired"].append(_norm(sql))
            raise _InjectedFailure("injected failure on totp_enabled write")
        return real_execute(sql, params, **kwargs)

    monkeypatch.setattr(db, "execute", execute)
    try:
        with pytest.raises(_InjectedFailure):
            auth_manager.confirm_2fa(user.id, totp.now())
    finally:
        state["armed"] = False
    assert state["fired"], "injection point was never reached"

    # Nothing committed: 2FA is still off, the pre-2FA bearer session is still
    # live and the remembered device still skips the challenge. The old
    # autocommit code left both revoked while the state write never landed.
    assert auth_manager.get_2fa_status(user.id).enabled is False
    row = db.fetch_one("SELECT revoked FROM auth_sessions WHERE id = ?", (sid,))
    assert row and int(row["revoked"]) == 0, "session revoke survived the rollback"
    assert auth_manager.is_trusted_device(user.id, fingerprint) is True, (
        "device invalidation survived the rollback"
    )


def test_control_successful_enable_commits_state_write_and_revokes(db, auth_manager):
    user, fingerprint, sid, totp = _setup(auth_manager, db, "enable_ok")

    assert auth_manager.confirm_2fa(user.id, totp.now()) is True

    assert auth_manager.get_2fa_status(user.id).enabled is True
    row = db.fetch_one("SELECT revoked FROM auth_sessions WHERE id = ?", (sid,))
    assert row and int(row["revoked"]) == 1, "session was not revoked on enable"
    assert auth_manager.is_trusted_device(user.id, fingerprint) is False
