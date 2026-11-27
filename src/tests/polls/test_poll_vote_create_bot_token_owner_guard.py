"""Poll creation/vote decisions require a human user token.

A bot token's ``user_id`` is its human owner (``TokenInfo.user_id``:
"Always the human user (for bots, the owner)"). The ``create_poll``,
``vote_on_poll`` and ``change_vote_on_poll`` handlers forward that id into
the owner-scoped poll core (``PollManager.create_poll`` / ``vote`` /
``change_vote``), which keys creator and voter identity on it. A bot owned
by the account can therefore create polls as that account and cast or
replace that account's vote, overriding the account's choices. These
owner-scoped poll decisions must reject delegated credentials at the route
boundary, before any backend access.
"""

import asyncio

import pytest
from fastapi import HTTPException

import src.api as api
from src.api.middleware.authentication import TokenInfo
from src.api.routes import polls as polls_route
from src.api.routes.polls import (
    change_vote_on_poll,
    create_poll,
    vote_on_poll,
)
from src.api.schemas.common import SnowflakeID
from src.api.schemas.polls import PollCreateRequest, PollVoteRequest
from src.core.auth.models import AccountType

pytestmark = [pytest.mark.unit, pytest.mark.security]

OWNER_ID = 100
BOT_ID = 500
MESSAGE_ID = "600"
POLL_ID = "700"
OPTION_ID = "710"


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


def _create_body():
    return PollCreateRequest(
        message_id=SnowflakeID(MESSAGE_ID),
        question="Which option?",
        options=["Alpha", "Beta"],
    )


def _vote_body():
    return PollVoteRequest(option_ids=[SnowflakeID(OPTION_ID)])


def _call(handler, token):
    if handler is create_poll:
        return handler(_create_body(), token)
    return handler(POLL_ID, _vote_body(), token)


class _NoBackend:
    """Any backend access with a bot credential is a security failure."""

    def __getattr__(self, name):
        raise AssertionError("poll backend must not be reached with a bot credential")


class _Reached(HTTPException):
    """Sentinel proving an owner token passed the guard and reached the core."""


class _RecordingBackend:
    def __init__(self):
        self.calls = []

    def create_poll(self, *, user_id, message_id, question, options, **kwargs):
        self.calls.append(("create_poll", int(user_id), int(message_id)))
        raise _Reached(status_code=418, detail="reached create_poll")

    def vote(self, *, user_id, poll_id, option_ids):
        self.calls.append(("vote", int(user_id), int(poll_id)))
        raise _Reached(status_code=418, detail="reached vote")

    def change_vote(self, *, user_id, poll_id, option_ids):
        self.calls.append(("change_vote", int(user_id), int(poll_id)))
        raise _Reached(status_code=418, detail="reached change_vote")


@pytest.mark.parametrize("handler", [create_poll, vote_on_poll, change_vote_on_poll])
def test_bot_token_cannot_take_owner_poll_decision(monkeypatch, handler):
    monkeypatch.setattr(polls_route.api, "get_polls", lambda: _NoBackend())
    monkeypatch.setattr(polls_route.api, "get_messaging", lambda: None)
    bot = _token(OWNER_ID, token_type="bot")
    with pytest.raises(HTTPException) as exc:
        asyncio.run(_call(handler, bot))
    assert exc.value.status_code == 403
    assert "user token" in exc.value.detail["error"]["message"]


@pytest.mark.parametrize("handler", [create_poll, vote_on_poll, change_vote_on_poll])
def test_owner_user_token_still_reaches_poll_decision(monkeypatch, handler):
    backend = _RecordingBackend()
    monkeypatch.setattr(polls_route.api, "get_polls", lambda: backend)
    monkeypatch.setattr(polls_route.api, "get_messaging", lambda: None)
    with pytest.raises(_Reached) as exc:
        asyncio.run(_call(handler, _token(OWNER_ID)))
    assert exc.value.status_code == 418
    assert backend.calls and backend.calls[0][1] == OWNER_ID
