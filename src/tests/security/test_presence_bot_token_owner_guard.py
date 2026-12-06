"""Regression: a bot credential must not overwrite its owner's presence.

A bot token's ``user_id`` is the id of its owner. ``PUT /users/@me/presence``
acts on ``current_user.user_id``, so without a user-token guard a bot can
change the human owner's status and custom status.
"""

import asyncio
import inspect
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

import src.api as api
import src.api.routes.presence as presence_routes
from src.api.middleware.authentication import TokenInfo
from src.api.routes.presence import update_presence
from src.api.schemas.common import SnowflakeID
from src.core.auth.models import AccountType


OWNER_ID = 100
BOT_ID = 500


def _token(user_id, *, token_type="user", account_id=None):
    return TokenInfo(
        valid=True,
        token_type=token_type,
        account_id=SnowflakeID(str(account_id if account_id is not None else user_id)),
        user_id=SnowflakeID(str(user_id)),
        session_id=None,
        permissions={},
        rate_limit_tier="standard",
        expires_at=None,
        username="tester",
        account_type=AccountType.BOT if token_type == "bot" else AccountType.USER,
    )


class _FakePresence:
    def __init__(self):
        self.calls = []

    def set_status(self, user_id, status):
        self.calls.append(("set_status", int(user_id)))

    def set_custom_status(self, user_id, text, emoji):
        self.calls.append(("set_custom_status", int(user_id)))

    def clear_custom_status(self, user_id):
        self.calls.append(("clear_custom_status", int(user_id)))

    def get_presence(self, user_id):
        return SimpleNamespace(
            status=SimpleNamespace(value="online"),
            custom_status=None,
            custom_emoji=None,
            custom_status_expiry=None,
        )


def _call(method, **kwargs):
    result = method(**kwargs)
    return asyncio.run(result) if inspect.isawaitable(result) else result


def _install(monkeypatch):
    fake = _FakePresence()
    monkeypatch.setattr(api, "get_presence", lambda: fake)
    monkeypatch.setattr(presence_routes, "_get_presence_targets", lambda uid: [])
    monkeypatch.setattr(
        presence_routes, "_invalidate_presence_read_cache", lambda: None
    )
    return fake


def _body():
    return SimpleNamespace(
        status="online",
        custom_status=None,
        custom_emoji=None,
        custom_status_expiry=None,
    )


def test_bot_token_cannot_overwrite_owner_presence(monkeypatch):
    fake = _install(monkeypatch)
    bot = _token(OWNER_ID, token_type="bot", account_id=BOT_ID)

    with pytest.raises(HTTPException) as exc:
        _call(update_presence, body=_body(), current_user=bot)

    assert exc.value.status_code == 403
    assert fake.calls == [], "presence backend was mutated with a bot credential"


def test_owner_token_still_sets_presence(monkeypatch):
    fake = _install(monkeypatch)
    resp = _call(update_presence, body=_body(), current_user=_token(OWNER_ID))
    assert resp.status == "online"
    assert any(c[0] == "set_status" and c[1] == OWNER_ID for c in fake.calls)
