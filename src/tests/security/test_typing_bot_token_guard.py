"""Typing-indicator mutation must not be driven by a bot token.

A bot token's ``TokenInfo.user_id`` is its *human owner* (the bot's own id is
in ``account_id``). ``trigger_typing`` passes ``current_user.user_id`` into
the channel/DM audience lookups and ``presence.start_typing``, and broadcasts
a ``TYPING_START`` event attributed to that id (with the token username).
Without a ``require_user_token`` gate, a narrow-scope bot credential can
forge the owner's typing indicator in any channel/DM the owner can access --
a human presence signal its own configured scope never granted, mirroring
the read-receipt mutation sweep in ``routes/messages/read_receipts.py``.

The runtime test is non-vacuous: before the guard was added a bot token
reached the backend lookup (the sentinel) and this test failed; the control
test proves a real user token still reaches the backend. Run with::

    pytest src/tests/security/test_typing_bot_token_guard.py -q -n 0
"""

import asyncio
import inspect

import pytest
from fastapi import HTTPException

from src.api.middleware.authentication import TokenInfo
from src.api.routes.messages import typing as typing_routes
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
        permissions={"messages.send": True},
        rate_limit_tier="bot" if token_type == "bot" else "standard",
        expires_at=None,
        username="tester",
        account_type=AccountType.BOT if token_type == "bot" else AccountType.USER,
    )


# Bot 500 is owned by user 100. Without the guard the handler resolves the
# owner's identity (user 100) and forges the owner's typing indicator.
_BOT = _token(100, token_type="bot", account_id=500)
_USER = _token(100, token_type="user")


class _ReachedBackend(BaseException):
    """Sentinel raised by a patched backend to stop the handler right there.

    Derives from ``BaseException`` so a handler's broad ``except Exception``
    cannot turn a proven backend lookup into a generic 500.
    """


@pytest.fixture
def backend_sentinel(monkeypatch):
    def _unexpected(*args, **kwargs):
        raise _ReachedBackend()

    monkeypatch.setattr(typing_routes.api, "get_presence", _unexpected)
    monkeypatch.setattr(typing_routes.api, "get_servers", _unexpected)
    monkeypatch.setattr(typing_routes.api, "get_messaging", _unexpected)
    return _unexpected


def _call(current_user):
    result = typing_routes.trigger_typing(channel_id="123", current_user=current_user)
    if inspect.isawaitable(result):
        return asyncio.run(result)
    return result


def test_bot_token_refused_before_backend(backend_sentinel):
    with pytest.raises(HTTPException) as exc:
        _call(_BOT)
    assert exc.value.status_code == 403
    assert exc.value.detail["error"]["code"] == 403


def test_user_token_passes_the_identity_gate(backend_sentinel):
    """Control: a human session is not rejected by the identity gate."""
    with pytest.raises(_ReachedBackend):
        _call(_USER)


def test_handler_source_calls_require_user_token():
    """Static guard so a future edit cannot silently drop the runtime check."""
    assert "require_user_token(current_user)" in inspect.getsource(
        typing_routes.trigger_typing
    )
