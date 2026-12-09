"""Session-id rotation must not mint fresh credentials for a dead owner.

``rotate_session_id`` revokes the supplied row and mints a brand-new session
(new id, new secret, fresh expiry / absolute clock). ``refresh_session``
already re-reads the owner's live account state in the same SELECT and fails
closed for a locked or being-deleted owner (SEC-226), because a failed-login
lockout sets ``account_locked = 1`` WITHOUT revoking ``auth_sessions`` -- the
session row alone cannot express the suspension. The rotation path had no
such gate: an unrevoked session belonging to a locked / deletion-scheduled
account could be rotated into a fresh credential, and rotation is reachable
from privilege-transition routes whose guard only rejects the exact
``frozen`` state. Mirror the refresh gate here.
"""

from unittest.mock import patch

import pytest

from src.core.auth.exceptions import TokenInvalidError

pytestmark = [pytest.mark.unit, pytest.mark.auth]


def _register_and_login(auth, name):
    from src.utils import encryption

    with patch.object(encryption, "verify_password", return_value=True):
        user = auth.register(
            username=name, email=f"{name}@example.com", password="TestPass123!"
        )
        return user, auth.login(name, "TestPass123!")


def _sessions(db, user_id):
    return db.fetch_all(
        "SELECT id, revoked FROM auth_sessions WHERE user_id = ?", (user_id,)
    )


def test_rotate_rejects_session_of_locked_owner(db, auth_manager):
    user, login = _register_and_login(auth_manager, "rotate_locked_owner")
    sid = login.session.id
    # Failed-login lockout / admin status-toggle semantics: the account is
    # suspended but the session row is deliberately left unrevoked.
    db.execute(
        "UPDATE auth_users SET account_locked = 1 WHERE id = ?", (user.id,)
    )

    with pytest.raises(TokenInvalidError):
        auth_manager.rotate_session_id(user.id, sid)

    # No fresh credential minted and the rejected write changed nothing.
    rows = _sessions(db, user.id)
    assert len(rows) == 1
    assert rows[0]["id"] == sid
    assert not rows[0]["revoked"]


def test_rotate_rejects_session_of_deletion_scheduled_owner(db, auth_manager):
    user, login = _register_and_login(auth_manager, "rotate_deleting_owner")
    sid = login.session.id
    db.execute(
        "UPDATE auth_users SET deletion_status = 'frozen' WHERE id = ?",
        (user.id,),
    )

    with pytest.raises(TokenInvalidError):
        auth_manager.rotate_session_id(user.id, sid)

    rows = _sessions(db, user.id)
    assert len(rows) == 1
    assert rows[0]["id"] == sid
    assert not rows[0]["revoked"]


def test_rotate_rejects_session_of_unknown_deletion_state_owner(db, auth_manager):
    user, login = _register_and_login(auth_manager, "rotate_unknown_state_owner")
    sid = login.session.id
    db.execute(
        "UPDATE auth_users SET deletion_status = 'scheduled' WHERE id = ?",
        (user.id,),
    )

    with pytest.raises(TokenInvalidError):
        auth_manager.rotate_session_id(user.id, sid)

    rows = _sessions(db, user.id)
    assert len(rows) == 1
    assert rows[0]["id"] == sid
