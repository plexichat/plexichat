"""POST /auth/2fa must not reveal whether the challenge's account exists.

The public 2FA-completion route used to map ``UserNotFoundError`` to the
distinct 401 body ``Invalid challenge`` while invalid/expired challenges and
locked/unverified accounts all answered ``Invalid or expired challenge``.
A caller holding a challenge token could therefore learn that the account no
longer exists. Every unusable-challenge state must share one wire body.

Non-vacuous: each case proves the stubbed core was actually reached, and a
genuine successful completion is exercised alongside the refusals so the
uniform message cannot be "fixed" by disabling the operation.
"""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from fastapi import HTTPException
from fastapi.responses import Response

from src.core.auth.exceptions import (
    AccountLockedError,
    TokenInvalidError,
    UserNotFoundError,
)
from src.core.auth.models import AuthResult, AuthStatus

pytestmark = pytest.mark.unit


class _Request(dict):
    """Minimal ASGI-ish request for get_client_ip / cookie helpers."""

    headers = {"user-agent": "sec-n41"}


def _body():
    from src.api.schemas.auth import TwoFactorRequest

    return TwoFactorRequest(challenge_token="2fa.1.abcdefgh", code="123456")


async def _refusal(exc):
    from src.api.routes.auth.two_factor import complete_2fa

    stub = MagicMock()
    stub.complete_2fa.side_effect = exc
    with patch("src.api.routes.auth.two_factor.api.get_auth", return_value=stub):
        with pytest.raises(HTTPException) as caught:
            await complete_2fa(
                _Request(client=("1.2.3.4", 1234)), Response(), _body()
            )
    assert stub.complete_2fa.call_count == 1  # non-vacuous: core was reached
    err = caught.value
    return (err.status_code, str(err.detail))


@pytest.mark.asyncio
async def test_unknown_account_matches_invalid_challenge():
    unknown = await _refusal(UserNotFoundError("User not found"))
    invalid = await _refusal(TokenInvalidError("Invalid challenge"))
    assert unknown == invalid
    assert unknown == (
        401,
        str(
            {
                "error": {
                    "code": 401,
                    "message": "Invalid or expired challenge",
                }
            }
        ),
    )


@pytest.mark.asyncio
async def test_unknown_account_matches_locked_account_state():
    unknown = await _refusal(UserNotFoundError("User not found"))
    locked = await _refusal(AccountLockedError("Account locked"))
    assert unknown == locked
    assert "user" not in unknown[1].lower()


@pytest.mark.asyncio
async def test_real_2fa_completion_still_succeeds():
    from src.api.routes.auth.two_factor import complete_2fa

    user = SimpleNamespace(
        id=123,
        username="victim",
        created_at=0,
        account_locked=False,
        deletion_status="active",
        email_verified=True,
        totp_enabled=True,
    )
    session = SimpleNamespace(id=456)
    stub = MagicMock()
    stub.complete_2fa.return_value = AuthResult(
        status=AuthStatus.SUCCESS,
        token="123.secretvalue",
        user=user,
        session=session,
    )
    stub.get_user.return_value = user
    with patch("src.api.routes.auth.two_factor.api.get_auth", return_value=stub):
        result = await complete_2fa(
            _Request(client=("1.2.3.4", 1234)), Response(), _body()
        )
    assert result.status == AuthStatus.SUCCESS.value
    assert result.user.username == "victim"
