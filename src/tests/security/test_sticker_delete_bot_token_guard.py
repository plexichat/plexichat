"""Sticker deletion must not let a bot token act as its human owner.

A bot token's ``TokenInfo.user_id`` is its owner (the bot's own id lives in
``account_id``).  ``delete_sticker`` in ``routes/stickers.py`` feeds that id to
``stickers.remove_sticker``/``get_pack``, which authorize the pack by creator
or ``server.manage`` for that id.  Without an identity gate at the boundary a
leaked bot token can delete its owner's stickers under the owner's identity.

The sibling ``create_sticker`` and ``send_sticker_usage`` handlers already call
``require_user_token``; deletion is the outlier.  The runtime tests below are
non-vacuous: before the guard is added the bot token reaches the stickers module
and these tests fail.  The control test proves a legitimate user token still
passes the guard.

Run with::

    pytest src/tests/security/test_sticker_delete_bot_token_guard.py -q -n 0
"""

import asyncio
import inspect

import pytest
from fastapi import HTTPException

import src.api as api
from src.api.middleware.authentication import TokenInfo
from src.api.routes import stickers as sticker_routes
from src.api.schemas.common import SnowflakeID
from src.core.auth.models import AccountType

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


def _call(handler, **kwargs):
    result = handler(**kwargs)
    if inspect.isawaitable(result):
        return asyncio.run(result)
    return result


# Bot 500 is owned by human 100.  Pre-fix, delete_sticker resolves the owner's
# identity and calls the stickers module with user_id == 100.
_BOT = _token(100, token_type="bot", account_id=500)
_USER = _token(100)


class _ReachedStickers(BaseException):
    """Sentinel raised the moment the stickers module is touched.

    Derives from BaseException so the handler's broad ``except Exception``
    cannot turn a proven reach into a generic 500 and mask the failure.
    """


@pytest.fixture
def stickers_calls(monkeypatch):
    """Record every stickers-module access, then stop the handler there."""
    calls = []

    def _record():
        calls.append(True)
        raise _ReachedStickers()

    monkeypatch.setattr(api, "get_stickers", _record)
    return calls


def test_bot_token_refused_before_sticker_delete(stickers_calls):
    with pytest.raises(HTTPException) as exc:
        _call(sticker_routes.delete_sticker, sticker_id="1", current_user=_BOT)
    assert exc.value.status_code == 403
    assert exc.value.detail["error"]["code"] == 403
    # The owner's sticker module was never reached with the bot credential.
    assert stickers_calls == []


def test_user_token_still_reaches_sticker_delete(stickers_calls):
    """Control: a human session still passes the identity gate."""
    with pytest.raises(_ReachedStickers):
        _call(sticker_routes.delete_sticker, sticker_id="1", current_user=_USER)
    assert stickers_calls == [True]


def test_handler_source_calls_require_user_token():
    """Static guard so a future edit cannot silently drop the runtime check."""
    assert "require_user_token(current_user)" in inspect.getsource(
        sticker_routes.delete_sticker
    )
