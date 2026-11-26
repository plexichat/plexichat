"""N25: self-service username changes require a current-password step-up.

PATCH /users/@me already challenges the current password for password changes
and for email changes (SEC-5r2). A username is likewise a privileged account
credential: it is the login identifier and the public identity. The handler
nevertheless forwarded it to ``auth.update_user`` on the strength of a bearer
token alone, so a stolen session (no password) could permanently rename the
victim. These tests pin the gate without re-auditing email/2FA/OTP/OAuth.
"""

from unittest.mock import MagicMock, patch

import pytest
from fastapi import HTTPException

from src.api.middleware.authentication import TokenInfo
from src.api.routes.users.composer import UsersRouter
from src.api.schemas.common import SnowflakeID
from src.api.schemas.users import UserUpdateRequest
from src.core.auth.models import AccountType


def _token(uid=100):
    return TokenInfo(
        valid=True,
        token_type="user",
        account_id=SnowflakeID(str(uid)),
        user_id=SnowflakeID(str(uid)),
        session_id=SnowflakeID("1"),
        permissions={},
        rate_limit_tier="standard",
        expires_at=None,
        username="tester",
        account_type=AccountType.USER,
    )


class _FakeUser:
    id = 100
    username = "renamed"
    email = "alice@example.test"
    avatar_url = None
    created_at = 1
    email_verified = True
    totp_enabled = False
    age_verified = False
    deletion_status = "active"
    deletion_at = None


def _auth(verified=True):
    auth = MagicMock()
    auth.verify_user_password.return_value = verified
    auth.update_user.return_value = _FakeUser()
    auth.get_user.return_value = _FakeUser()
    return auth


def test_username_change_without_current_password_is_rejected():
    tok = _token()
    auth = _auth()
    with patch("src.api.routes.users.profile.api.get_auth", return_value=auth):
        with pytest.raises(HTTPException) as exc:
            UsersRouter().update_current_user(
                body=UserUpdateRequest(username="renamed"), current_user=tok
            )
    assert exc.value.status_code == 400
    auth.verify_user_password.assert_not_called()
    auth.update_user.assert_not_called()


def test_username_change_with_wrong_current_password_is_rejected():
    tok = _token()
    auth = _auth(verified=False)
    with patch("src.api.routes.users.profile.api.get_auth", return_value=auth):
        with pytest.raises(HTTPException) as exc:
            UsersRouter().update_current_user(
                body=UserUpdateRequest(
                    username="renamed", current_password="wrong"
                ),
                current_user=tok,
            )
    assert exc.value.status_code == 403
    auth.verify_user_password.assert_called_once_with(tok.user_id, "wrong")
    auth.update_user.assert_not_called()


def test_username_change_with_valid_current_password_succeeds():
    tok = _token()
    auth = _auth(verified=True)
    with patch("src.api.routes.users.profile.api.get_auth", return_value=auth):
        resp = UsersRouter().update_current_user(
            body=UserUpdateRequest(username="renamed", current_password="pw"),
            current_user=tok,
        )
    auth.verify_user_password.assert_called_once_with(tok.user_id, "pw")
    auth.update_user.assert_called_once_with(
        tok.user_id, username="renamed", email=None
    )
    assert resp.username == "renamed"


def test_password_change_in_same_request_satisfies_username_stepup():
    """A successful password change already proves possession of the secret."""
    tok = _token()
    auth = _auth(verified=True)
    with patch("src.api.routes.users.profile.api.get_auth", return_value=auth):
        UsersRouter().update_current_user(
            body=UserUpdateRequest(
                username="renamed",
                password="NewPass123!",
                current_password="pw",
            ),
            current_user=tok,
        )
    auth.change_password.assert_called_once_with(tok.user_id, "pw", "NewPass123!")
    auth.verify_user_password.assert_not_called()
    auth.update_user.assert_called_once_with(
        tok.user_id, username="renamed", email=None
    )


def test_non_sensitive_profile_update_needs_no_stepup():
    tok = _token()
    auth = _auth(verified=True)
    with (
        patch("src.api.routes.users.profile.api.get_auth", return_value=auth),
        patch("src.api.routes.users.profile.api.get_db", return_value=MagicMock()),
        patch("src.core.profiles.manager.ProfileManager"),
    ):
        UsersRouter().update_current_user(
            body=UserUpdateRequest(bio="hello"), current_user=tok
        )
    auth.verify_user_password.assert_not_called()
    auth.update_user.assert_not_called()
