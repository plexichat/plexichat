"""Bot tokens must not act as the server owner on server CRUD routes.

A bot token's ``TokenInfo.user_id`` is its *human owner* (the bot account lives
in ``account_id``).  The four owner-scoped mutations in
``src/api/routes/servers/server_crud.py`` key every write off
``current_user.user_id``: ``owner_id=`` on create, ``update_server(user_id, ...)``,
``transfer_ownership(user_id, ...)`` and ``delete_server(user_id, ...)``.  Without
``require_user_token`` at the boundary a narrowly-scoped bot token can create,
rename, transfer away and delete its owner's servers -- overriding the owner's
decisions with the owner's own identity.  The sibling ``get_servers`` route is
already gated; these mutations must be too.
"""

import asyncio
import inspect

import pytest
from fastapi import HTTPException

import src.api as api
import src.api.routes.servers.server_crud as routes
from src.api.schemas.common import SnowflakeID
from src.core.auth.models import AccountType, TokenInfo

pytestmark = [pytest.mark.unit, pytest.mark.security]


def _token(user_id, *, token_type="user", account_id=None):
    is_bot = token_type == "bot"
    return TokenInfo(
        valid=True,
        token_type=token_type,
        account_id=SnowflakeID(str(account_id if account_id is not None else user_id)),
        user_id=SnowflakeID(str(user_id)),
        session_id=None if is_bot else 1,
        permissions={},
        rate_limit_tier="bot" if is_bot else "standard",
        expires_at=None,
        username="owner_bot" if is_bot else "owner",
        account_type=AccountType.BOT if is_bot else AccountType.USER,
    )


# Bot 500 is owned by human 100; token_type user_id == 100 (the owner).
_BOT = _token(100, token_type="bot", account_id=500)
_OWNER = _token(100)


def _call(method, **kwargs):
    result = method(**kwargs)
    if inspect.isawaitable(result):
        return asyncio.run(result)
    return result


_HANDLERS = [
    ("create_server", {"body": None}),
    ("update_server", {"server_id": "42", "body": None}),
    ("transfer_ownership", {"server_id": "42", "body": None}),
    ("delete_server", {"server_id": "42"}),
]


@pytest.fixture
def no_server_lookup(monkeypatch):
    """Any server-core access before the guard is an immediate test failure."""

    def _unexpected():
        raise AssertionError("bot token reached the servers module before the guard")

    monkeypatch.setattr(api, "get_servers", _unexpected)


@pytest.mark.parametrize("handler,kwargs", _HANDLERS)
def test_bot_token_rejected_before_server_lookup(handler, kwargs, no_server_lookup):
    with pytest.raises(HTTPException) as exc:
        _call(getattr(routes, handler), current_user=_BOT, **kwargs)
    assert exc.value.status_code == 403
    assert exc.value.detail["error"]["code"] == 403


def test_user_token_is_not_rejected_by_the_guard():
    from src.api.routes.users.helpers import require_user_token

    assert require_user_token(_OWNER) is None
