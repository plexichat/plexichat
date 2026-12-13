"""Read-receipt mutations must not be driven by a bot token.

A bot token's ``TokenInfo.user_id`` is its *human owner* (the bot's own id is
in ``account_id``). The mutating handlers in ``routes/messages/read_receipts.py``
pass ``current_user.user_id`` into the owner-scoped writes
(``mark_read`` / ``mark_read_bulk`` / ``mark_unread`` /
``mark_all_server_read``) and notification clears, and broadcast a
``MESSAGE_ACK`` attributed to that id. Without a ``require_user_token`` gate, a
narrow-scope bot credential can silently mark the owner's messages read (or
unread), clear the owner's notifications, and forge the owner's read receipts
-- owner-account state its own configured scope never granted.

The sibling ``GET /users/@me/unread`` handler already rejects bot credentials
for exactly this reason; the four POST handlers below were the remaining
unguarded mutators in the module (flagged by the sec-thread-bot audit). The
owner-scoped single-channel reads (``get_unread_count`` / ``get_last_read``)
return the same owner read state the guarded sibling protects, so they carry
the same gate.

The runtime tests are non-vacuous: before the guards were added a bot token
reached the backend lookup (the sentinel) and these tests failed; the control
tests prove a real user token still reaches the backend. Run with::

    pytest src/tests/security/test_read_receipt_bot_token_guard.py -q -n 0
"""

import asyncio
import inspect

import pytest
from fastapi import HTTPException

from src.api.middleware.authentication import TokenInfo
from src.api.routes.messages import read_receipts as rr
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


# Bot 500 is owned by user 100. Without the guard the handlers resolve the
# owner's identity (user 100) and mutate the owner's read state.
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

    monkeypatch.setattr(rr.api, "get_messaging", _unexpected)
    monkeypatch.setattr(rr.api, "get_servers", _unexpected)
    monkeypatch.setattr(rr.api, "get_notifications", _unexpected)
    return _unexpected


def _call(handler, current_user):
    if handler is rr.acknowledge_messages:
        kwargs = {"channel_id": "123", "message_id": None, "current_user": current_user}
    elif handler is rr.acknowledge_messages_bulk:
        kwargs = {"body": {"123": None}, "current_user": current_user}
    elif handler is rr.mark_unread:
        kwargs = {"channel_id": "123", "body": None, "current_user": current_user}
    elif handler is rr.mark_all_server_read:
        kwargs = {"server_id": "42", "current_user": current_user}
    elif handler is rr.get_unread_count or handler is rr.get_last_read:
        kwargs = {"channel_id": "123", "current_user": current_user}
    else:  # pragma: no cover
        raise AssertionError(handler)
    result = handler(**kwargs)
    if inspect.isawaitable(result):
        return asyncio.run(result)
    return result


_HANDLERS = [
    rr.acknowledge_messages,
    rr.acknowledge_messages_bulk,
    rr.mark_unread,
    rr.mark_all_server_read,
]

# Owner-scoped reads returning the same read state as the guarded
# GET /users/@me/unread sibling.
_READ_HANDLERS = [
    rr.get_unread_count,
    rr.get_last_read,
]


@pytest.mark.parametrize("handler", _HANDLERS, ids=lambda h: h.__name__)
def test_bot_token_refused_before_backend(handler, backend_sentinel):
    with pytest.raises(HTTPException) as exc:
        _call(handler, _BOT)
    assert exc.value.status_code == 403
    assert exc.value.detail["error"]["code"] == 403


@pytest.mark.parametrize("handler", _HANDLERS, ids=lambda h: h.__name__)
def test_user_token_passes_the_identity_gate(handler, backend_sentinel):
    """Control: a human session is not rejected by the identity gate."""
    with pytest.raises(_ReachedBackend):
        _call(handler, _USER)


@pytest.mark.parametrize("handler", _HANDLERS, ids=lambda h: h.__name__)
def test_handler_source_calls_require_user_token(handler):
    """Static guard so a future edit cannot silently drop the runtime check."""
    assert "require_user_token(current_user)" in inspect.getsource(handler)


@pytest.mark.parametrize("handler", _READ_HANDLERS, ids=lambda h: h.__name__)
def test_bot_token_refused_before_backend_read(handler, backend_sentinel):
    with pytest.raises(HTTPException) as exc:
        _call(handler, _BOT)
    assert exc.value.status_code == 403
    assert exc.value.detail["error"]["code"] == 403


@pytest.mark.parametrize("handler", _READ_HANDLERS, ids=lambda h: h.__name__)
def test_user_token_passes_the_identity_gate_read(handler, backend_sentinel):
    """Control: a human session is not rejected by the identity gate."""
    with pytest.raises(_ReachedBackend):
        _call(handler, _USER)


@pytest.mark.parametrize("handler", _READ_HANDLERS, ids=lambda h: h.__name__)
def test_read_handler_source_calls_require_user_token(handler):
    """Static guard so a future edit cannot silently drop the runtime check."""
    assert "require_user_token(current_user)" in inspect.getsource(handler)
