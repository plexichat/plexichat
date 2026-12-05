"""Bot credentials must not pin/unpin messages as their human owner via REST.

A bot token's ``user_id`` is its human owner (the bot account lives in
``account_id``). ``pin_message`` / ``unpin_message`` forward that id into
``messaging.pin_message`` / ``unpin_message`` as the acting user, so a
delegated credential would change the owner's channel pins. Message
send/edit/delete already reject bot credentials; the pin/unpin handlers
must reject them too, before any backend access.
"""

import asyncio
import inspect

import pytest
from fastapi import HTTPException

import src.api as api
from src.api.middleware.authentication import TokenInfo
from src.api.routes.messages.pins import pin_message, unpin_message
from src.api.schemas.common import SnowflakeID
from src.core.auth.models import AccountType

pytestmark = [pytest.mark.security, pytest.mark.unit]

OWNER_ID = 100
BOT_ID = 500
CHANNEL_ID = "1"
MESSAGE_ID = "2"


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


class _Reached(Exception):
    """Sentinel proving a user token passed the guard and reached the core."""


@pytest.fixture
def blocked_messaging(monkeypatch):
    def boom(*args, **kwargs):
        raise _Reached("messaging backend must not be reached with a bot credential")

    monkeypatch.setattr(api, "get_messaging", boom)


@pytest.mark.parametrize("handler", [pin_message, unpin_message])
def test_bot_token_cannot_pin_as_owner(blocked_messaging, handler):
    with pytest.raises(HTTPException) as exc:
        _call(
            handler,
            channel_id=CHANNEL_ID,
            message_id=MESSAGE_ID,
            current_user=_token(OWNER_ID, token_type="bot"),
        )
    assert exc.value.status_code == 403
    assert "user token" in exc.value.detail["error"]["message"]


@pytest.mark.parametrize("handler", [pin_message, unpin_message])
def test_owner_user_token_still_reaches_pin(blocked_messaging, handler):
    with pytest.raises(_Reached) as exc:
        _call(
            handler,
            channel_id=CHANNEL_ID,
            message_id=MESSAGE_ID,
            current_user=_token(OWNER_ID),
        )
    assert "messaging backend" in str(exc.value)
