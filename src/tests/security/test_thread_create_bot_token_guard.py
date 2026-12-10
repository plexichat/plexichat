"""Thread creation routes must not be driven by a bot token.

``create_channel_thread`` passes ``current_user.user_id`` straight into
the threads backend on both branches (``create_thread`` and
``create_thread_from_message``). The backend authorizes creation from
that id (``channels.view`` + ``messages.send`` on the parent channel,
plus ``threads.create_public`` / ``threads.create_private``) and records
that id as the new thread's ``owner_id`` and its sole initial member.
A bot token's ``TokenInfo.user_id`` is its *human owner* (the bot's own
id is in ``account_id``), so without an explicit ``require_user_token``
gate a narrow-scope bot credential could spawn public or private
threads under its owner's authority and ownership. The sibling
join/leave, member add/remove, state-management (update/delete/
archive/unarchive/lock/unlock), ``@me``-list and send-reply handlers in
the same module already refuse bot tokens; thread creation -- the last
unguarded mutating thread route -- must do the same, before any
backend lookup.

These tests verify the gate refuses the bot token on both creation
branches while a normal user token still reaches the backend as itself.
Run with::

    pytest src/tests/security/test_thread_create_bot_token_guard.py -q -n 0
"""

import asyncio
import inspect
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from src.api.middleware.authentication import TokenInfo
from src.api.routes import threads as threads_routes
from src.api.schemas.common import SnowflakeID
from src.api.schemas.threads import ThreadCreateRequest
from src.core.auth.models import AccountType

pytestmark = [pytest.mark.unit, pytest.mark.security]

CHANNEL_ID = "8"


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


def _run(coro):
    return asyncio.run(coro)


# Bot 500 is owned by user 100; without the guard the handler creates
# threads as (and owned by) user 100.
_BOT = _token(100, token_type="bot", account_id=500)
_USER = _token(100)

_CASES = [
    (
        "create_thread",
        "create_thread",
        lambda tok: threads_routes.create_channel_thread(
            CHANNEL_ID, ThreadCreateRequest(name="New thread"), current_user=tok
        ),
    ),
    (
        "create_thread_from_message",
        "create_thread_from_message",
        lambda tok: threads_routes.create_channel_thread(
            CHANNEL_ID,
            ThreadCreateRequest(name="Reply thread", parent_message_id="7"),
            current_user=tok,
        ),
    ),
]


@pytest.fixture
def no_backend_lookup(monkeypatch):
    """Fail loudly if a handler reaches a thread backend lookup."""

    def _unexpected(*args, **kwargs):
        raise AssertionError("bot token reached a backend lookup instead of the gate")

    monkeypatch.setattr(threads_routes, "_get_threads", _unexpected)
    return _unexpected


@pytest.mark.parametrize(
    "name,backend,invoke", _CASES, ids=[c[0] for c in _CASES]
)
def test_bot_token_refused_before_backend_lookup(
    name, backend, invoke, no_backend_lookup
):
    with pytest.raises(HTTPException) as exc:
        _run(invoke(_BOT))
    assert exc.value.status_code == 403
    assert exc.value.detail["error"]["code"] == 403
    assert "user token" in exc.value.detail["error"]["message"].lower()


def _thread():
    return SimpleNamespace(
        id=5,
        channel_id=8,
        server_id=9,
        owner_id=100,
        name="t",
        thread_type="public",
        state="open",
        parent_message_id=None,
        auto_archive_duration=1440,
        message_count=0,
        member_count=1,
        created_at=1,
        archived_at=None,
        last_message_at=None,
        locked=False,
    )


class _Stub:
    """Minimal threads backend recording create calls."""

    ThreadType = staticmethod(lambda value: value)
    AutoArchiveDuration = staticmethod(lambda minutes: minutes)

    def __init__(self):
        self.calls = []

    def create_thread(self, *args, **kwargs):
        self.calls.append(("create_thread", args, kwargs))
        return _thread()

    def create_thread_from_message(self, *args, **kwargs):
        self.calls.append(("create_thread_from_message", args, kwargs))
        return _thread()


@pytest.fixture
def stubbed(monkeypatch):
    stub = _Stub()
    monkeypatch.setattr(threads_routes, "_get_threads", lambda: stub)
    monkeypatch.setattr(threads_routes, "emit_thread_create", lambda *a, **kw: None)
    return stub


@pytest.mark.parametrize(
    "name,backend,invoke", _CASES, ids=[c[0] for c in _CASES]
)
def test_bot_token_does_not_wield_owner_identity(name, backend, invoke, stubbed):
    with pytest.raises(HTTPException) as exc:
        _run(invoke(_BOT))
    assert exc.value.status_code == 403
    assert stubbed.calls == []


@pytest.mark.parametrize(
    "name,backend,invoke", _CASES, ids=[c[0] for c in _CASES]
)
def test_user_token_still_creates_as_itself(name, backend, invoke, stubbed):
    result = _run(invoke(_USER))
    assert len(stubbed.calls) == 1
    called_name, args, kwargs = stubbed.calls[0]
    assert called_name == backend
    # The acting user is the first positional arg on both branches.
    assert int(args[0]) == 100
    if name == "create_thread_from_message":
        assert int(args[1]) == 7
        assert int(kwargs["expected_channel_id"]) == 8
    else:
        assert int(args[1]) == 8
    assert int(result.id) == 5
    assert int(result.owner_id) == 100


def test_handler_source_calls_require_user_token():
    """Static guard so the gate cannot silently stop covering creation."""
    body = inspect.getsource(threads_routes.create_channel_thread)
    assert "require_user_token(current_user)" in body
