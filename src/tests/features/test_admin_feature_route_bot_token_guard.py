"""Bot credentials must never reach the admin-only feature routes.

``get_admin_access`` gates the four ``/admin/*`` feature routes (user
feature read/write, tier catalogue, badge catalogue).  A bot token carries
its *owner's* ``user_id`` and its permission map is a delegation of the
owner's authority, so accepting one here let a bot exercise its owner's
instance-admin authority -- including the ``users.tier`` write -- exactly
like the /Join and report-moderation surfaces that already bind
human-account actions to ``require_user_token``.
"""

import asyncio
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from src.api.routes.features import tier_features as tf
from src.core.auth.models import AccountType, TokenInfo

pytestmark = pytest.mark.unit

OWNER_ID = 100
BOT_ID = 500


def _token(user_id=OWNER_ID, *, token_type="user", permissions=None, account_id=None):
    return TokenInfo(
        valid=True,
        token_type=token_type,
        account_id=account_id if account_id is not None else user_id,
        user_id=user_id,
        session_id=None,
        permissions=permissions or {},
        rate_limit_tier="standard",
        expires_at=None,
        username="tester",
        account_type=AccountType.BOT if token_type == "bot" else AccountType.USER,
    )


def _request(user):
    return SimpleNamespace(
        scope={"state": {"user": user}},
        client=SimpleNamespace(host="127.0.0.1"),
        headers={},
    )


@pytest.fixture(autouse=True)
def _loopback_host(monkeypatch):
    monkeypatch.setattr(tf, "check_host_restriction", lambda *a, **k: None)


def test_bot_token_with_admin_permissions_is_denied():
    """A bot carrying ``admin.*`` must not borrow its owner's admin authority."""
    bot = _token(token_type="bot", permissions={"admin.*": True}, account_id=BOT_ID)

    with pytest.raises(HTTPException) as exc:
        asyncio.run(tf.get_admin_access(_request(bot)))

    assert exc.value.status_code == 403
    assert exc.value.detail["error"]["code"] == 403


def test_bot_token_is_denied_before_the_admin_session_fallback(monkeypatch):
    """Denial is explicit: a bot never slides into the admin-session branch."""
    fallback_calls = []
    monkeypatch.setattr(
        tf, "get_admin_from_token", lambda request: fallback_calls.append(request) or 1
    )
    bot = _token(token_type="bot", permissions={"admin.*": True}, account_id=BOT_ID)

    with pytest.raises(HTTPException):
        asyncio.run(tf.get_admin_access(_request(bot)))

    assert fallback_calls == []


def test_human_admin_token_is_still_accepted():
    """The fix must not lock a legitimate admin user token out of the branch."""
    admin = _token(permissions={"administrator": True})

    assert asyncio.run(tf.get_admin_access(_request(admin))) is admin
