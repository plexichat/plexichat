"""Thread join/leave must not be driven by a bot token.

A bot token's ``TokenInfo.user_id`` is its *human owner* (the bot's own id is
in ``account_id``). ``join_thread`` and ``leave_thread`` pass
``current_user.user_id`` straight into the threads backend, so without an
explicit ``require_user_token`` gate a narrow-scope bot credential would
join its owner to a thread, or -- mirroring the leave-server bug -- remove
the owner's membership from any thread. The sibling @me-list and
send-reply handlers in the same module already refuse bot tokens; the
membership pair must do the same, before any backend lookup.

These tests verify the gate refuses the bot token for both handlers while
a normal user token still reaches the backend as itself.
Run with::

    pytest src/tests/security/test_thread_membership_bot_token_guard.py -q -n 0
"""

import asyncio
import inspect
from unittest.mock import Mock

import pytest
from fastapi import HTTPException

from src.api.middleware.authentication import TokenInfo
from src.api.routes import threads as threads_routes
from src.api.schemas.common import SnowflakeID
from src.core.auth.models import AccountType

pytestmark = [pytest.mark.unit, pytest.mark.security]

THREAD_ID = "42"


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


def _call(handler, token):
    result = handler(THREAD_ID, current_user=token)
    if inspect.isawaitable(result):
        return asyncio.run(result)
    return result


# Bot 500 is owned by user 100; without the guard the handlers resolve
# membership for user 100.
_BOT = _token(100, token_type="bot", account_id=500)
_USER = _token(100)

_HANDLERS = [
    ("join_thread", threads_routes.join_thread),
    ("leave_thread", threads_routes.leave_thread),
]


@pytest.fixture
def no_backend_lookup(monkeypatch):
    """Fail loudly if a handler reaches a thread backend lookup."""

    def _unexpected(*args, **kwargs):
        raise AssertionError("bot token reached a backend lookup instead of the gate")

    monkeypatch.setattr(threads_routes, "_get_threads", _unexpected)
    return _unexpected


@pytest.mark.parametrize("name,handler", _HANDLERS, ids=[n for n, _ in _HANDLERS])
def test_bot_token_refused_before_backend_lookup(name, handler, no_backend_lookup):
    with pytest.raises(HTTPException) as exc:
        _call(handler, _BOT)
    assert exc.value.status_code == 403
    assert exc.value.detail["error"]["code"] == 403
    assert "user token" in exc.value.detail["error"]["message"].lower()


@pytest.mark.parametrize("name,handler", _HANDLERS, ids=[n for n, _ in _HANDLERS])
def test_bot_token_does_not_wield_owner_identity(name, handler, monkeypatch):
    threads_mod = Mock()
    monkeypatch.setattr(threads_routes, "_get_threads", lambda: threads_mod)

    with pytest.raises(HTTPException) as exc:
        _call(handler, _BOT)
    assert exc.value.status_code == 403
    getattr(threads_mod, name).assert_not_called()


def _mock_threads(monkeypatch):
    threads_mod = Mock()
    member = Mock()
    member.thread_id = 42
    member.user_id = 100
    threads_mod.join_thread.return_value = member
    threads_mod.leave_thread.return_value = None
    monkeypatch.setattr(threads_routes, "_get_threads", lambda: threads_mod)
    return threads_mod


def test_user_token_still_joins_as_itself(monkeypatch):
    threads_mod = _mock_threads(monkeypatch)

    result = _call(threads_routes.join_thread, _USER)

    assert result["success"] is True
    threads_mod.join_thread.assert_called_once()
    args = threads_mod.join_thread.call_args.args
    assert int(args[0]) == 100
    assert int(args[1]) == 42


def test_user_token_still_leaves_as_itself(monkeypatch):
    threads_mod = _mock_threads(monkeypatch)

    result = _call(threads_routes.leave_thread, _USER)

    assert result == {"success": True}
    threads_mod.leave_thread.assert_called_once()
    args = threads_mod.leave_thread.call_args.args
    assert int(args[0]) == 100
    assert int(args[1]) == 42


@pytest.mark.parametrize("name,handler", _HANDLERS, ids=[n for n, _ in _HANDLERS])
def test_handler_source_calls_require_user_token(name, handler):
    """Static guard so the gate cannot silently stop covering membership."""
    body = inspect.getsource(handler)
    assert "require_user_token(current_user)" in body
