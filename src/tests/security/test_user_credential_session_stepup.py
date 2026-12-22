"""User credential / session / device mutations require a fresh password.

``POST /auth/passkeys/register`` adds a durable sign-in credential,
``DELETE /auth/sessions/{id}`` and ``POST /auth/sessions/revoke-all`` destroy
the account's other sessions, and ``DELETE /auth/devices/{id}`` (plus device
trust) revokes or 2FA-bypasses devices. All of them ran on a valid session
alone, so a stolen session could persist itself with a new passkey, lock the
owner out, or plant a trusted device that skips the second factor.

These tests drive the real routes and the real ``require_user_reauth`` helper
(only ``verify_user_password`` on the auth manager is stubbed) and assert a
missing, wrong or failing confirmation is denied with ONE uniform 401 before
the service call, while a valid one proceeds and is bound to the token actor.
"""

import asyncio
from unittest.mock import MagicMock, patch

import pytest
from fastapi import HTTPException

import src.api as api
from src.api.middleware.authentication import TokenInfo
from src.api.routes.auth import devices, passkeys, sessions
from src.api.schemas.auth import (
    PasskeyRegisterRequest,
    RevokeAllSessionsRequest,
    SensitiveActionConfirm,
)
from src.api.schemas.common import SnowflakeID
from src.core.auth.models import AccountType

pytestmark = [pytest.mark.unit, pytest.mark.security]

UID = 100
SESSION_ID = 900101
DEVICE_ID = 7001
SECRET = "correct horse battery staple"
UNIFORM_ERROR = "Step-up authentication required"

_SCOPE = {
    "type": "http",
    "method": "POST",
    "path": "/api/v1/auth",
    "headers": [],
    "client": ("127.0.0.1", 12345),
    "scheme": "http",
    "server": ("testserver", 80),
    "query_string": b"",
}


def _token():
    return TokenInfo(
        valid=True,
        token_type="user",
        account_id=SnowflakeID(str(UID)),
        user_id=SnowflakeID(str(UID)),
        session_id=SnowflakeID(str(SESSION_ID)),
        permissions={},
        rate_limit_tier="standard",
        expires_at=None,
        username="tester",
        account_type=AccountType.USER,
    )


def _auth(verified=True, raises=None):
    auth = MagicMock()
    if raises is not None:
        auth.verify_user_password.side_effect = raises
    else:
        auth.verify_user_password.return_value = verified
    return auth


def _expect_denied(exc):
    assert exc is not None and exc.status_code == 401
    assert exc.detail["error"]["message"] == UNIFORM_ERROR
    assert SECRET not in str(exc.detail)


def _run(coro_factory):
    try:
        return coro_factory(), None
    except HTTPException as exc:
        return None, exc


class TestPasskeyEnrollmentStepUp:
    def _call(self, auth, confirm=None):
        body = PasskeyRegisterRequest(
            challenge_id="chal-1", credential={}, confirm_password=confirm
        )
        with patch.object(api, "get_auth", return_value=auth):
            return _run(
                lambda: asyncio.run(passkeys.passkey_register(body, _SCOPE, _token()))
            )

    def test_missing_confirmation_refuses_before_registration(self):
        auth = _auth()
        _resp, exc = self._call(auth)
        _expect_denied(exc)
        auth.verify_user_password.assert_not_called()
        auth.verify_passkey_registration.assert_not_called()

    def test_wrong_confirmation_refuses_before_registration(self):
        auth = _auth(verified=False)
        _resp, exc = self._call(auth, confirm=SECRET)
        _expect_denied(exc)
        auth.verify_user_password.assert_called_once_with(UID, SECRET)
        auth.verify_passkey_registration.assert_not_called()

    def test_store_error_fails_closed(self):
        auth = _auth(raises=RuntimeError("store unavailable"))
        _resp, exc = self._call(auth, confirm=SECRET)
        _expect_denied(exc)
        auth.verify_passkey_registration.assert_not_called()

    def test_valid_confirmation_completes_registration(self):
        auth = _auth(verified=True)
        auth.verify_passkey_registration.return_value = {
            "id": 1,
            "credential_id": "cred",
            "device_name": "key",
            "device_type": "cross-platform",
            "created_at": 0,
            "backed_up": False,
        }
        resp, exc = self._call(auth, confirm=SECRET)
        assert exc is None and resp.credential_id == "cred"
        auth.verify_user_password.assert_called_once_with(UID, SECRET)
        auth.verify_passkey_registration.assert_called_once()


class TestSessionRevocationStepUp:
    def _revoke_one(self, auth, confirm=None):
        body = SensitiveActionConfirm(confirm_password=confirm)
        with patch.object(api, "get_auth", return_value=auth):
            return _run(
                lambda: asyncio.run(
                    sessions.revoke_session(SESSION_ID, _token(), None, body)
                )
            )

    def _revoke_all(self, auth, confirm=None):
        body = RevokeAllSessionsRequest(except_current=True, confirm_password=confirm)
        with (
            patch.object(api, "get_auth", return_value=auth),
            patch.object(sessions, "close_user_gateway_connections"),
        ):
            return _run(
                lambda: asyncio.run(
                    sessions.revoke_all_sessions(body, MagicMock(), _token())
                )
            )

    def test_revoke_one_missing_confirmation_refuses(self):
        auth = _auth()
        _resp, exc = self._revoke_one(auth)
        _expect_denied(exc)
        auth.revoke_session.assert_not_called()

    def test_revoke_one_wrong_confirmation_refuses(self):
        auth = _auth(verified=False)
        _resp, exc = self._revoke_one(auth, confirm=SECRET)
        _expect_denied(exc)
        auth.verify_user_password.assert_called_once_with(UID, SECRET)
        auth.revoke_session.assert_not_called()

    def test_revoke_one_valid_confirmation_revokes(self):
        auth = _auth(verified=True)
        resp, exc = self._revoke_one(auth, confirm=SECRET)
        assert exc is None and resp.success is True
        auth.revoke_session.assert_called_once()

    def test_revoke_all_missing_confirmation_refuses_before_listing(self):
        auth = _auth()
        _resp, exc = self._revoke_all(auth)
        _expect_denied(exc)
        auth.get_sessions.assert_not_called()
        auth.revoke_sessions_bulk.assert_not_called()

    def test_revoke_all_wrong_confirmation_refuses(self):
        auth = _auth(verified=False)
        _resp, exc = self._revoke_all(auth, confirm=SECRET)
        _expect_denied(exc)
        auth.get_sessions.assert_not_called()

    def test_revoke_all_valid_confirmation_revokes(self):
        auth = _auth(verified=True)
        auth.get_sessions.return_value = []
        auth.revoke_sessions_bulk.return_value = 0
        resp, exc = self._revoke_all(auth, confirm=SECRET)
        assert exc is None and resp.success is True
        auth.revoke_sessions_bulk.assert_called_once()


class TestDeviceRevocationStepUp:
    def _call(self, auth, confirm=None):
        body = SensitiveActionConfirm(confirm_password=confirm)
        with patch.object(api, "get_auth", return_value=auth):
            return _run(
                lambda: asyncio.run(devices.revoke_device(DEVICE_ID, _token(), body))
            )

    def test_missing_confirmation_refuses_before_device_lookup(self):
        auth = _auth()
        _resp, exc = self._call(auth)
        _expect_denied(exc)
        auth.revoke_device.assert_not_called()

    def test_wrong_confirmation_refuses(self):
        auth = _auth(verified=False)
        _resp, exc = self._call(auth, confirm=SECRET)
        _expect_denied(exc)
        auth.verify_user_password.assert_called_once_with(UID, SECRET)
        auth.revoke_device.assert_not_called()

    def test_valid_confirmation_revokes(self):
        auth = _auth(verified=True)
        auth.revoke_device.return_value = True
        resp, exc = self._call(auth, confirm=SECRET)
        assert exc is None and resp.success is True
        auth.revoke_device.assert_called_once()


class TestDeviceTrustStepUp:
    def _call(self, auth, confirm=None):
        body = devices.TrustDeviceRequest(
            fingerprint="fp-12345678", confirm_password=confirm
        )
        with (
            patch.object(api, "get_auth", return_value=auth),
            patch.object(devices, "log_admin_mutation"),
        ):
            return _run(
                lambda: asyncio.run(
                    devices.trust_device(body, _token(), request=MagicMock())
                )
            )

    def test_missing_confirmation_refuses_before_trusting(self):
        auth = _auth()
        _resp, exc = self._call(auth)
        _expect_denied(exc)
        auth.trust_device.assert_not_called()

    def test_wrong_confirmation_refuses(self):
        auth = _auth(verified=False)
        _resp, exc = self._call(auth, confirm=SECRET)
        _expect_denied(exc)
        auth.trust_device.assert_not_called()

    def test_valid_confirmation_trusts_the_device(self):
        auth = _auth(verified=True)
        auth.trust_device.return_value = True
        resp, exc = self._call(auth, confirm=SECRET)
        assert exc is None and resp.success is True
        auth.trust_device.assert_called_once()
