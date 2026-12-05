"""Regression: the websocket gateway's alternate credential-verification path
must enforce the same live owner-state gate as the composed HTTP path.

``get_current_user`` (HTTP) denies a locked / being-deleted account after
``verify_token`` succeeds. ``ConnectionHandler._verify_token`` (IDENTIFY /
RESUME) called that same verifier but returned the principal unconditionally,
so a session token minted before a failed-login lockout (which sets
``account_locked=1`` without revoking sessions) kept authenticating a
suspended account on the gateway. These tests pin the gate on that path while
proving an active owner and bot tokens still identify.
"""

import asyncio
import inspect
from types import SimpleNamespace

import pytest

from src.api.websocket.handlers.connection import ConnectionHandler
from src.core.auth.models import AccountType, TokenInfo

pytestmark = [pytest.mark.security, pytest.mark.unit]

USER_ID = 4242
BOT_ID = 9001


def _token(
    *,
    account_locked=False,
    deletion_status="active",
    token_type="user",
    account_id=None,
):
    return TokenInfo(
        valid=True,
        token_type=token_type,
        account_id=account_id if account_id is not None else USER_ID,
        user_id=USER_ID,
        session_id=None,
        permissions={},
        rate_limit_tier="standard",
        expires_at=None,
        username="tester",
        account_type=AccountType.BOT if token_type == "bot" else AccountType.USER,
        account_locked=account_locked,
        deletion_status=deletion_status,
    )


class _Auth:
    def __init__(self, info):
        self.info = info

    def verify_token(self, *args, **kwargs):
        return self.info


def _principal(info, bind=None):
    handler = ConnectionHandler(None, auth_module=_Auth(info))
    return asyncio.run(handler._verify_token("tok", bind_connection=bind))


def test_gateway_denies_locked_owner():
    assert _principal(_token(account_locked=True)) is None


@pytest.mark.parametrize("status", ["frozen", "purged", "quarantined"])
def test_gateway_denies_being_deleted_owner(status):
    assert _principal(_token(deletion_status=status)) is None


def test_gateway_allows_active_owner():
    bind = SimpleNamespace(auth_session_id=None)
    assert _principal(_token(), bind) == USER_ID
    assert bind.auth_session_id is None


def test_gateway_keeps_bot_principal_rebind():
    assert _principal(_token(token_type="bot", account_id=BOT_ID)) == BOT_ID


def test_owner_state_gate_lives_in_gateway_verify_path():
    src = inspect.getsource(ConnectionHandler._verify_token)
    idx = src.find("self._auth.verify_token")
    assert idx >= 0
    assert "account_locked" in src[idx:], "gate must run after verification"
    assert "deletion_status" in src[idx:], "gate must run after verification"
