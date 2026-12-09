"""Server leave must not be driven by a bot token.

A bot token's ``TokenInfo.user_id`` is its *human owner* (the bot's own id is
in ``account_id``). ``leave_server`` passes ``current_user.user_id`` straight
into ``servers.leave_server``, which deletes that id's membership row (roles
plus ``srv_members``). Without an explicit ``require_user_token`` gate, a
narrow-scope bot credential therefore removes the owner's membership from any
server the owner belongs to -- unlike kick/ban/role/channel mutations in the
same router package, this was the one mutation with no identity gate.

These tests verify the gate refuses the bot token before any backend lookup,
while a normal user token still leaves successfully.
Run with::

    pytest src/tests/security/test_server_leave_bot_token_guard.py -q -n 0
"""

import asyncio
import inspect
from unittest.mock import Mock

import pytest
from fastapi import HTTPException

import src.api as api
from src.api.routes.servers import misc as misc_routes
from src.api.schemas.common import SnowflakeID
from src.core.auth.models import AccountType, TokenInfo

pytestmark = [pytest.mark.unit, pytest.mark.security]


def _token(user_id, *, token_type="user", account_id=None):
    return TokenInfo(
        valid=True,
        token_type=token_type,
        account_id=SnowflakeID(str(account_id if account_id is not None else user_id)),
        user_id=SnowflakeID(str(user_id)),
        session_id=None,
        permissions={},
        rate_limit_tier="bot" if token_type == "bot" else "standard",
        expires_at=None,
        username="tester",
        account_type=AccountType.BOT if token_type == "bot" else AccountType.USER,
    )


def _call_leave(token):
    return asyncio.run(misc_routes.leave_server("42", current_user=token))


# Bot 500 is owned by user 100. Without the guard the handler resolves the
# owner's identity (user 100) and deletes the owner's membership.
_BOT = _token(100, token_type="bot", account_id=500)
_USER = _token(100, token_type="user")


@pytest.fixture
def no_backend_lookup(monkeypatch):
    """Fail loudly if the handler reaches a server lookup."""

    def _unexpected(*args, **kwargs):
        raise AssertionError("bot token reached a backend lookup instead of the gate")

    monkeypatch.setattr(api, "get_servers", _unexpected)
    return _unexpected


def test_bot_token_refused_before_backend_lookup(no_backend_lookup):
    with pytest.raises(HTTPException) as exc:
        _call_leave(_BOT)
    assert exc.value.status_code == 403
    assert exc.value.detail["error"]["code"] == 403


def test_bot_token_does_not_wield_owner_identity(monkeypatch):
    servers = Mock()
    monkeypatch.setattr(api, "get_servers", lambda: servers)

    with pytest.raises(HTTPException) as exc:
        _call_leave(_BOT)
    assert exc.value.status_code == 403
    servers.leave_server.assert_not_called()


def test_user_token_still_leaves(monkeypatch):
    """Control: a user token passes the gate and leaves as itself."""
    servers = Mock()
    servers.leave_server.return_value = None
    monkeypatch.setattr(api, "get_servers", lambda: servers)
    monkeypatch.setattr(misc_routes, "invalidate_user_servers", lambda uid: None)
    monkeypatch.setattr(
        misc_routes, "_invalidate_member_access_caches", lambda: None
    )

    result = _call_leave(_USER)

    assert result.success is True
    servers.leave_server.assert_called_once()
    args = servers.leave_server.call_args.args
    assert int(args[0]) == 100
    assert int(args[1]) == 42


def test_handler_source_calls_require_user_token():
    """Static guard so the gate cannot silently stop covering leave."""
    body = inspect.getsource(misc_routes.leave_server)
    assert "require_user_token(current_user)" in body
