"""Bot credentials must not send messages as their owner via REST.

A bot token's ``user_id`` is its human owner (the bot account lives in
``account_id``). ``SendMixin.send_channel_message`` forwards that id into the
messaging layer as the message author, and into automod / DM-spam checks.
Without a ``require_user_token`` guard a bot token can post, reply and attach
polls as the owner. Owner-scoped message edit/delete already reject bot
credentials; the send handler must reject them too, before any backend access.
"""

import asyncio
import inspect

import pytest
from fastapi import HTTPException

import src.api as api
from src.api.middleware.authentication import TokenInfo
from src.api.routes.messages.messages_crud.send import SendMixin
from src.api.schemas.common import SnowflakeID
from src.api.schemas.messages import MessageCreateRequest
from src.core.auth.models import AccountType

pytestmark = [pytest.mark.security, pytest.mark.unit]

OWNER_ID = 100
BOT_ID = 500
CHANNEL_ID = "1"


def _token(user_id, *, token_type="user"):
    return TokenInfo(
        valid=True,
        token_type=token_type,
        account_id=SnowflakeID(str(BOT_ID if token_type == "bot" else user_id)),
        user_id=SnowflakeID(str(user_id)),
        session_id=None,
        permissions={},
        rate_limit_tier="standard",
        expires_at=None,
        username="tester",
        account_type=AccountType.BOT if token_type == "bot" else AccountType.USER,
    )


def _call(method, **kwargs):
    result = method(**kwargs)
    if inspect.isawaitable(result):
        return asyncio.run(result)
    return result


def _body():
    return MessageCreateRequest(content="hello")


class _Reached(Exception):
    """Sentinel proving a user token passed the guard and reached the core."""


@pytest.fixture
def blocked_backends(monkeypatch):
    def boom(*args, **kwargs):
        raise _Reached("send backend must not be reached with a bot credential")

    monkeypatch.setattr(api, "get_servers", boom)
    monkeypatch.setattr(api, "get_messaging", boom)
    monkeypatch.setattr(api, "get_auth", boom)


def test_bot_token_cannot_send_as_owner(blocked_backends):
    handler = SendMixin().send_channel_message
    with pytest.raises(HTTPException) as exc:
        _call(
            handler,
            channel_id=CHANNEL_ID,
            body=_body(),
            current_user=_token(OWNER_ID, token_type="bot"),
        )
    assert exc.value.status_code == 403
    assert "user token" in exc.value.detail["error"]["message"]


def test_owner_user_token_still_reaches_send(blocked_backends):
    handler = SendMixin().send_channel_message
    with pytest.raises(_Reached) as exc:
        _call(
            handler,
            channel_id=CHANNEL_ID,
            body=_body(),
            current_user=_token(OWNER_ID),
        )
    assert "send backend" in str(exc.value)
