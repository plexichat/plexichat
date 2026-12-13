"""Application client-secret regeneration (minting a fresh bearer secret) needs step-up.

``POST /applications/{id}/regenerate-secret`` generates a new client
secret, returns it to the caller, and invalidates the old one (revoking
every OAuth grant minted on it) -- the same secret-minting rotation the
admin access-token create/rotate routes and webhook token regeneration
gate with a fresh-password step-up, and the same current-password
challenge the self-service username/email/password changes require. It
previously ran on session auth alone, so a stolen user session could
rotate an application's client secret, exfiltrate the replacement
secret, and kill every legitimate integration holding the old one
without knowing the account password.

These tests drive the real route with only the auth/application
primitives stubbed and assert a missing, absent, wrong, or unverifiable
confirmation is denied (uniform 401) before
``applications.regenerate_client_secret`` runs, while a valid one
succeeds and the submitted password never reaches the error.
"""

import asyncio
from unittest.mock import MagicMock, patch

import pytest
from fastapi import HTTPException

import src.api as api
from src.api.routes import applications as app_routes
from src.api.schemas.common import SnowflakeID
from src.core.auth.models import AccountType, TokenInfo

pytestmark = [pytest.mark.unit, pytest.mark.security]

USER_ID = 100
APP_ID = "42"
SECRET = "correct horse battery staple"
NEW_CLIENT_SECRET = "fresh-client-secret"


def _token(*, token_type="user", account_id=None):
    return TokenInfo(
        valid=True,
        token_type=token_type,
        account_id=SnowflakeID(str(account_id if account_id is not None else USER_ID)),
        user_id=SnowflakeID(str(USER_ID)),
        session_id=SnowflakeID("1"),
        permissions={},
        rate_limit_tier="bot" if token_type == "bot" else "standard",
        expires_at=None,
        username="tester",
        account_type=AccountType.BOT if token_type == "bot" else AccountType.USER,
    )


def _fake_applications():
    applications = MagicMock()
    applications.regenerate_client_secret.return_value = NEW_CLIENT_SECRET
    return applications


def _auth(verified=True, raises=None):
    auth = MagicMock()
    if raises is not None:
        auth.verify_user_password.side_effect = raises
    else:
        auth.verify_user_password.return_value = verified
    return auth


def _call(*, body, auth, applications=None, application_id=APP_ID, user=None):
    if applications is None:
        applications = _fake_applications()
    with (
        patch.object(api, "get_auth", return_value=auth),
        patch.object(
            app_routes.applications,
            "regenerate_client_secret",
            applications.regenerate_client_secret,
        ),
    ):
        result = app_routes.regenerate_secret(
            application_id,
            current_user=user or _token(),
            body=body,
        )
        return asyncio.run(result), applications


def _expect_denied(exc):
    assert exc.status_code == 401
    assert exc.detail["error"]["message"] == "Step-up authentication required"
    assert SECRET not in str(exc.detail)


class TestApplicationRegenerateSecretStepUp:
    def test_absent_body_refuses_without_rotating(self):
        # Older clients post no body at all; they must get the uniform 401
        # step-up error, not a 422 and never a successful rotation.
        auth = _auth()
        applications = _fake_applications()
        with pytest.raises(HTTPException) as exc:
            _call(body=None, auth=auth, applications=applications)
        _expect_denied(exc.value)
        auth.verify_user_password.assert_not_called()
        applications.regenerate_client_secret.assert_not_called()

    def test_missing_confirmation_refuses_without_rotating(self):
        auth = _auth()
        applications = _fake_applications()
        with pytest.raises(HTTPException) as exc:
            _call(
                body=app_routes.RegenerateSecretRequest(confirm_password=None),
                auth=auth,
                applications=applications,
            )
        _expect_denied(exc.value)
        auth.verify_user_password.assert_not_called()
        applications.regenerate_client_secret.assert_not_called()

    def test_wrong_confirmation_refuses_without_rotating(self):
        auth = _auth(verified=False)
        applications = _fake_applications()
        with pytest.raises(HTTPException) as exc:
            _call(
                body=app_routes.RegenerateSecretRequest(confirm_password=SECRET),
                auth=auth,
                applications=applications,
            )
        _expect_denied(exc.value)
        auth.verify_user_password.assert_called_once_with(
            SnowflakeID(str(USER_ID)), SECRET
        )
        applications.regenerate_client_secret.assert_not_called()

    def test_unavailable_auth_module_fails_closed(self):
        applications = _fake_applications()
        with pytest.raises(HTTPException) as exc:
            _call(
                body=app_routes.RegenerateSecretRequest(confirm_password=SECRET),
                auth=None,
                applications=applications,
            )
        _expect_denied(exc.value)
        applications.regenerate_client_secret.assert_not_called()

    def test_verify_error_refuses_without_rotating(self):
        auth = _auth(raises=RuntimeError("boom"))
        applications = _fake_applications()
        with pytest.raises(HTTPException) as exc:
            _call(
                body=app_routes.RegenerateSecretRequest(confirm_password=SECRET),
                auth=auth,
                applications=applications,
            )
        _expect_denied(exc.value)
        assert "boom" not in str(exc.value.detail)
        applications.regenerate_client_secret.assert_not_called()

    def test_valid_confirmation_rotates_without_leaking_secret(self):
        auth = _auth(verified=True)
        result, applications = _call(
            body=app_routes.RegenerateSecretRequest(confirm_password=SECRET),
            auth=auth,
        )
        auth.verify_user_password.assert_called_once_with(
            SnowflakeID(str(USER_ID)), SECRET
        )
        applications.regenerate_client_secret.assert_called_once_with(
            application_id=42, user_id=SnowflakeID(str(USER_ID))
        )
        assert result == {"secret": NEW_CLIENT_SECRET}
        assert SECRET not in str(result)

    def test_invalid_id_refused_before_step_up(self):
        # The 400 ID contract precedes the step-up (and no password work
        # runs for a malformed id).
        auth = _auth()
        applications = _fake_applications()
        with pytest.raises(HTTPException) as exc:
            _call(
                body=app_routes.RegenerateSecretRequest(confirm_password=SECRET),
                auth=auth,
                applications=applications,
                application_id="1_2",
            )
        assert exc.value.status_code == 400
        auth.verify_user_password.assert_not_called()
        applications.regenerate_client_secret.assert_not_called()

    def test_bot_token_rejected_before_step_up(self):
        auth = _auth()
        applications = _fake_applications()
        with pytest.raises(HTTPException) as exc:
            _call(
                body=app_routes.RegenerateSecretRequest(confirm_password=SECRET),
                auth=auth,
                applications=applications,
                user=_token(token_type="bot", account_id=500),
            )
        assert exc.value.status_code == 403
        auth.verify_user_password.assert_not_called()
        applications.regenerate_client_secret.assert_not_called()
