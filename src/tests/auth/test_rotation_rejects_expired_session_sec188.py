"""Regression: session-id rotation must not mint from an expired session.

``rotate_session_id`` revokes the supplied row and hands back a brand-new
session (new id, new secret, fresh ``created_at``/``expires_at``). It used to
check only ``revoked``, so an idle-expired or absolute-ceiling session that had
not yet been reaped could be rotated into a fresh, valid credential -- resetting
the lifetime clock and laundering a dead bearer. ``refresh_session`` and both
session verifiers already fail closed on those rows; this rotation path must
carry the same gates.
"""

import time
from unittest.mock import patch

import pytest
import utils.config as config

from src.core.auth.exceptions import TokenExpiredError
from src.core.database import invalidate_pattern

_HOUR_MS = 3600 * 1000
_CAP_HOURS = 720


@pytest.fixture
def capped_auth(db):
    old = config.get("authentication", {})
    new = dict(old)
    new["sessions"] = dict(old.get("sessions", {}))
    new["sessions"]["absolute_timeout_hours"] = _CAP_HOURS
    config.set("authentication", new)
    from src.core.auth.manager import AuthManager

    try:
        yield AuthManager(db)
    finally:
        config.set("authentication", old)


def _register_and_login(auth, name):
    from src.utils import encryption

    with patch.object(encryption, "verify_password", return_value=True):
        user = auth.register(
            username=name, email=f"{name}@example.com", password="TestPass123!"
        )
        return user, auth.login(name, "TestPass123!")


def _sessions(db, user_id):
    return db.fetch_all(
        "SELECT id, revoked, created_at, expires_at FROM auth_sessions WHERE user_id = ?",
        (user_id,),
    )


def test_rotate_rejects_idle_expired_session(db, auth_manager):
    user, login = _register_and_login(auth_manager, "sec188_idle_expired")
    sid = login.session.id
    db.execute(
        "UPDATE auth_sessions SET expires_at = ? WHERE id = ?",
        (int(time.time() * 1000) - _HOUR_MS, sid),
    )

    with pytest.raises(TokenExpiredError):
        auth_manager.rotate_session_id(user.id, sid)

    # No fresh credential minted and no state changed on the rejected write.
    rows = _sessions(db, user.id)
    assert len(rows) == 1
    assert rows[0]["id"] == sid
    assert not rows[0]["revoked"]


def test_rotate_rejects_session_past_absolute_cap(db, capped_auth):
    user, login = _register_and_login(capped_auth, "sec188_absolute_cap")
    sid = login.session.id
    now = int(time.time() * 1000)
    # Keep the idle window fresh; only the absolute age crosses the ceiling.
    db.execute(
        "UPDATE auth_sessions SET created_at = ?, expires_at = ?, last_activity = ? "
        "WHERE id = ?",
        (now - (_CAP_HOURS + 8) * _HOUR_MS, now + 24 * _HOUR_MS, now, sid),
    )

    with pytest.raises(TokenExpiredError):
        capped_auth.rotate_session_id(user.id, sid)

    rows = _sessions(db, user.id)
    assert len(rows) == 1
    assert rows[0]["id"] == sid


def test_rotate_live_session_still_works(db, auth_manager):
    """Non-vacuity: an unexpired session still rotates normally."""
    user, login = _register_and_login(auth_manager, "sec188_live_rotation")
    rotated = auth_manager.rotate_session_id(user.id, login.session.id)

    assert rotated.id != login.session.id
    invalidate_pattern("token_verify:*")
    assert auth_manager.verify_token(rotated.token).valid is True
