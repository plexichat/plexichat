"""Poll lifecycle decisions require a human user token.

A bot token's ``user_id`` is its human owner (``TokenInfo.user_id``:
"Always the human user (for bots, the owner)"). The ``close_poll`` and
``delete_poll`` route handlers forward that id straight into the
creator-only checks in ``src.core.polls.manager.lifecycle`` (which assert
``int(poll.created_by) == int(user_id)``). A bot owned by the poll creator
can therefore end or delete a poll the creator wanted left running.
Owner-scoped poll lifecycle routes must reject delegated credentials at the
route boundary, before any backend access.
"""

import asyncio

import pytest
from fastapi import HTTPException

import src.api as api
from src.api.middleware.authentication import TokenInfo
from src.api.routes import polls as polls_route
from src.api.routes.polls import close_poll, delete_poll
from src.api.schemas.common import SnowflakeID
from src.core.auth.models import AccountType

pytestmark = [pytest.mark.unit, pytest.mark.security]

OWNER_ID = 100
BOT_ID = 500
POLL_ID = "700"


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


class _NoBackend:
    """Any backend access with a bot credential is a security failure."""

    def __getattr__(self, name):
        raise AssertionError("poll backend must not be reached with a bot credential")


class _Reached(HTTPException):
    """Sentinel proving an owner token passed the guard and reached the core."""


class _RecordingBackend:
    def __init__(self):
        self.calls = []

    def close_poll(self, user_id, poll_id):
        self.calls.append(("close_poll", int(user_id), poll_id))
        raise _Reached(status_code=418, detail="reached close_poll")

    def delete_poll(self, user_id, poll_id):
        self.calls.append(("delete_poll", int(user_id), poll_id))
        raise _Reached(status_code=418, detail="reached delete_poll")


@pytest.mark.parametrize("handler", [close_poll, delete_poll])
def test_bot_token_cannot_take_owner_poll_lifecycle_decision(monkeypatch, handler):
    monkeypatch.setattr(polls_route.api, "get_polls", lambda: _NoBackend())
    bot = _token(OWNER_ID, token_type="bot")
    with pytest.raises(HTTPException) as exc:
        asyncio.run(handler(POLL_ID, bot))
    assert exc.value.status_code == 403
    assert "user token" in exc.value.detail["error"]["message"]


@pytest.mark.parametrize("handler", [close_poll, delete_poll])
def test_owner_user_token_still_reaches_poll_lifecycle(monkeypatch, handler):
    backend = _RecordingBackend()
    monkeypatch.setattr(polls_route.api, "get_polls", lambda: backend)
    with pytest.raises(_Reached) as exc:
        asyncio.run(handler(POLL_ID, _token(OWNER_ID)))
    assert exc.value.status_code == 418
    assert backend.calls and backend.calls[0][1] == OWNER_ID
