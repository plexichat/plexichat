"""Bot credentials must not post thread replies as their owner via REST.

A bot token's ``user_id`` is its human owner (the bot account lives in
``account_id``). ``send_thread_message`` forwards that id into
``threads_mod.send_message`` as the reply author. Without a
``require_user_token`` guard a bot token can reply in threads as the owner.
Owner-scoped message send/edit/delete already reject bot credentials; the
thread reply handler must reject them too, before any backend access.
"""

import asyncio
import inspect

import pytest
from fastapi import HTTPException

import src.api as api
from src.api.middleware.authentication import TokenInfo
from src.api.routes.threads import ThreadMessageRequest, send_thread_message
from src.api.schemas.common import SnowflakeID
from src.core.auth.models import AccountType

pytestmark = [pytest.mark.security, pytest.mark.unit]

OWNER_ID = 100
BOT_ID = 500
THREAD_ID = "1"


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
    return ThreadMessageRequest(content="reply")


class _Reached(Exception):
    """Sentinel proving a user token passed the guard and reached the core."""


@pytest.fixture
def blocked_threads(monkeypatch):
    def boom(*args, **kwargs):
        raise _Reached("thread backend must not be reached with a bot credential")

    monkeypatch.setattr(api, "get_threads", boom)


def test_bot_token_cannot_reply_to_thread_as_owner(blocked_threads):
    with pytest.raises(HTTPException) as exc:
        _call(
            send_thread_message,
            thread_id=THREAD_ID,
            body=_body(),
            current_user=_token(OWNER_ID, token_type="bot"),
        )
    assert exc.value.status_code == 403
    assert "user token" in exc.value.detail["error"]["message"]


def test_owner_user_token_still_reaches_thread_reply(blocked_threads):
    with pytest.raises(_Reached) as exc:
        _call(
            send_thread_message,
            thread_id=THREAD_ID,
            body=_body(),
            current_user=_token(OWNER_ID),
        )
    assert "thread backend" in str(exc.value)
