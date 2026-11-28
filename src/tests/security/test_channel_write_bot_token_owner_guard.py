"""Bot tokens must not create/update/delete channels as their human owner.

A bot token's ``TokenInfo.user_id`` is its OWNER (the bot's own account id lives
in ``account_id``). The channel write routes pass ``current_user.user_id``
straight into ``servers_mod.create_channel`` / ``update_channel`` /
``delete_channel``, which resolve that id's server permissions. Without a
``require_user_token`` guard at the route boundary a leaked bot token can
create, rename or delete the owner's channels.

Run with::

    pytest src/tests/security/test_channel_write_bot_token_owner_guard.py -q -n 0
"""

import inspect

import pytest
from fastapi import HTTPException

import src.api as api
from src.api.routes.channels.crud import ChannelCRUDMixin
from src.api.routes.servers import channels as server_channels
from src.api.schemas.common import SnowflakeID
from src.api.schemas.servers import ChannelCreateRequest, ChannelUpdateRequest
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


# Bot 500 is owned by user 100. Without the guard, ``current_user.user_id`` is
# 100 on both tokens, so the bot reaches the owner-authorised channel write.
_BOT = _token(100, token_type="bot", account_id=500)
_OWNER = _token(100)


class _ReachedBackend(BaseException):
    """Sentinel proving a post-gate owner-scoped channel lookup was reached."""


def _call(method, **kwargs):
    result = method(**kwargs)
    if inspect.isawaitable(result):
        import asyncio

        return asyncio.run(result)
    return result


@pytest.fixture
def backend_guarded(monkeypatch):
    """Fail loudly if a handler reaches the channel backend after the gate."""

    def _unexpected(*args, **kwargs):
        raise _ReachedBackend()

    monkeypatch.setattr(api, "get_servers", _unexpected)
    monkeypatch.setattr(api, "get_db", lambda: None)
    return _unexpected


def _creator():
    return server_channels.create_server_channel


def _updater():
    return ChannelCRUDMixin()._update_channel


def _deleter():
    return ChannelCRUDMixin()._delete_channel


_WRITES = [
    (_creator, {"server_id": "10", "body": ChannelCreateRequest(name="x")}),
    (_updater, {"channel_id": "10", "body": ChannelUpdateRequest(name="y")}),
    (_deleter, {"channel_id": "10"}),
]


@pytest.mark.parametrize("factory,kwargs", _WRITES, ids=["create", "update", "delete"])
def test_bot_token_rejected_before_owner_channel_write(
    factory, kwargs, backend_guarded
):
    with pytest.raises(HTTPException) as exc:
        _call(factory(), current_user=_BOT, **kwargs)
    assert exc.value.status_code == 403
    assert exc.value.detail["error"]["code"] == 403


@pytest.mark.parametrize("factory,kwargs", _WRITES, ids=["create", "update", "delete"])
def test_user_token_passes_the_gate(factory, kwargs, backend_guarded):
    """Control: a human session reaches the backend (403 is bot-specific)."""
    with pytest.raises(_ReachedBackend):
        _call(factory(), current_user=_OWNER, **kwargs)
