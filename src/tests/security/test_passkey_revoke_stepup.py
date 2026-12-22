"""Passkey removal requires a fresh password.

``DELETE /auth/passkeys/{passkey_id}`` destroys a durable sign-in factor.
Registration and the session/device mutations already require a step-up, but
removal ran on a valid session alone, so a stolen session could strip the
owner's passkeys (an MFA downgrade and a lock-out that later lets an attacker
re-enrol their own credential).

These tests drive the real route and the real ``require_user_reauth`` helper
(only ``verify_user_password`` on the auth manager is stubbed) and assert a
missing, empty, wrong or failing confirmation is denied with ONE uniform 401
before the passkey id is resolved or the store is touched, while a valid one
proceeds and is bound to the token actor.
"""

import asyncio
from unittest.mock import MagicMock, patch

import pytest
from fastapi import HTTPException

import src.api as api
from src.api.middleware.authentication import TokenInfo
from src.api.routes.auth import passkeys
from src.api.schemas.auth import SensitiveActionConfirm
from src.api.schemas.common import SnowflakeID
from src.core.auth.models import AccountType

pytestmark = [pytest.mark.unit, pytest.mark.security]

UID = 100
SESSION_ID = 900101
PASSKEY_ID = 7001
SECRET = "correct horse battery staple"
UNIFORM_ERROR = "Step-up authentication required"

_SCOPE = {
    "type": "http",
    "method": "DELETE",
    "path": "/api/v1/auth/passkeys",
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


class TestPasskeyRemovalStepUp:
    def _call(self, auth, confirm=None, *, send_body=True):
        body = SensitiveActionConfirm(confirm_password=confirm) if send_body else None
        with patch.object(api, "get_auth", return_value=auth):
            return _run(
                lambda: asyncio.run(
                    passkeys.revoke_passkey(PASSKEY_ID, _SCOPE, _token(), body)
                )
            )

    def test_missing_body_refuses_before_lookup(self):
        auth = _auth()
        _resp, exc = self._call(auth, send_body=False)
        _expect_denied(exc)
        auth.verify_user_password.assert_not_called()
        auth.revoke_passkey.assert_not_called()

    def test_missing_confirmation_refuses_before_lookup(self):
        auth = _auth()
        _resp, exc = self._call(auth)
        _expect_denied(exc)
        auth.verify_user_password.assert_not_called()
        auth.revoke_passkey.assert_not_called()

    def test_empty_confirmation_refuses(self):
        auth = _auth()
        _resp, exc = self._call(auth, confirm="")
        _expect_denied(exc)
        auth.verify_user_password.assert_not_called()
        auth.revoke_passkey.assert_not_called()

    def test_wrong_confirmation_refuses_before_lookup(self):
        auth = _auth(verified=False)
        _resp, exc = self._call(auth, confirm=SECRET)
        _expect_denied(exc)
        # Bound to the token actor, never to the passkey id.
        auth.verify_user_password.assert_called_once_with(UID, SECRET)
        auth.revoke_passkey.assert_not_called()

    def test_store_error_fails_closed(self):
        auth = _auth(raises=RuntimeError("store unavailable"))
        _resp, exc = self._call(auth, confirm=SECRET)
        _expect_denied(exc)
        auth.revoke_passkey.assert_not_called()

    def test_valid_confirmation_revokes(self):
        auth = _auth(verified=True)
        auth.revoke_passkey.return_value = True
        resp, exc = self._call(auth, confirm=SECRET)
        assert exc is None and resp.success is True
        auth.verify_user_password.assert_called_once_with(UID, SECRET)
        auth.revoke_passkey.assert_called_once()
        kwargs = auth.revoke_passkey.call_args.kwargs
        assert int(kwargs["user_id"]) == UID
        assert kwargs["passkey_id"] == PASSKEY_ID
        assert kwargs["ip_address"] == "127.0.0.1"

    def test_not_found_after_valid_gate_is_404(self):
        auth = _auth(verified=True)
        auth.revoke_passkey.return_value = False
        _resp, exc = self._call(auth, confirm=SECRET)
        assert exc is not None and exc.status_code == 404
        assert exc.detail["error"]["message"] == "Passkey not found"

    def test_secret_never_reaches_the_store(self):
        auth = _auth(verified=True)
        auth.revoke_passkey.return_value = True
        self._call(auth, confirm=SECRET)
        assert SECRET not in str(auth.revoke_passkey.call_args)
