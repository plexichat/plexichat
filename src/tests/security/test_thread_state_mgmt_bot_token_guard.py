"""Thread state-management routes must not be driven by a bot token.

``update_thread``, ``delete_thread``, ``archive_thread_ep``,
``unarchive_thread_ep``, ``lock_thread_ep`` and ``unlock_thread_ep`` pass
``current_user.user_id`` straight into the threads backend, which authorizes
every one of them with ``can_manage_thread`` from that id (thread owner,
server owner, or a ``threads.manage`` role grant). A bot token's
``TokenInfo.user_id`` is its *human owner* (the bot's own id is in
``account_id``), so without an explicit ``require_user_token`` gate a
narrow-scope bot credential could rename, delete, archive, unarchive, lock
or unlock threads under its owner's manage authority. The sibling
join/leave, member add/remove, ``@me``-list and send-reply handlers in the
same module already refuse bot tokens; the state-management six must do the
same, before any backend lookup.

These tests verify the gate refuses the bot token for all six handlers
while a normal user token still reaches the backend as itself.
Run with::

    pytest src/tests/security/test_thread_state_mgmt_bot_token_guard.py -q -n 0
"""

import asyncio
import inspect
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from fastapi import HTTPException

from src.api.middleware.authentication import TokenInfo
from src.api.routes import threads as threads_routes
from src.api.schemas.common import SnowflakeID
from src.api.schemas.threads import ThreadUpdateRequest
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


# Bot 500 is owned by user 100; without the guard the handlers resolve
# can_manage_thread for user 100.
_BOT = _token(100, token_type="bot", account_id=500)
_USER = _token(100)


def _run(coro):
    return asyncio.run(coro)


_CASES = [
    (
        "update_thread",
        "update_thread",
        threads_routes.update_thread,
        lambda tok: threads_routes.update_thread(
            THREAD_ID, ThreadUpdateRequest(name="New"), current_user=tok
        ),
    ),
    (
        "delete_thread",
        "delete_thread",
        threads_routes.delete_thread,
        lambda tok: threads_routes.delete_thread(THREAD_ID, current_user=tok),
    ),
    (
        "archive_thread",
        "archive_thread",
        threads_routes.archive_thread_ep,
        lambda tok: threads_routes.archive_thread_ep(THREAD_ID, current_user=tok),
    ),
    (
        "unarchive_thread",
        "unarchive_thread",
        threads_routes.unarchive_thread_ep,
        lambda tok: threads_routes.unarchive_thread_ep(THREAD_ID, current_user=tok),
    ),
    (
        "lock_thread",
        "lock_thread",
        threads_routes.lock_thread_ep,
        lambda tok: threads_routes.lock_thread_ep(THREAD_ID, current_user=tok),
    ),
    (
        "unlock_thread",
        "unlock_thread",
        threads_routes.unlock_thread_ep,
        lambda tok: threads_routes.unlock_thread_ep(THREAD_ID, current_user=tok),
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
    "name,backend,handler,invoke", _CASES, ids=[c[0] for c in _CASES]
)
def test_bot_token_refused_before_backend_lookup(
    name, backend, handler, invoke, no_backend_lookup
):
    with pytest.raises(HTTPException) as exc:
        _run(invoke(_BOT))
    assert exc.value.status_code == 403
    assert exc.value.detail["error"]["code"] == 403
    assert "user token" in exc.value.detail["error"]["message"].lower()


@pytest.mark.parametrize(
    "name,backend,handler,invoke", _CASES, ids=[c[0] for c in _CASES]
)
def test_bot_token_does_not_wield_owner_identity(
    name, backend, handler, invoke, monkeypatch
):
    threads_mod = Mock()
    monkeypatch.setattr(threads_routes, "_get_threads", lambda: threads_mod)

    with pytest.raises(HTTPException) as exc:
        _run(invoke(_BOT))
    assert exc.value.status_code == 403
    getattr(threads_mod, backend).assert_not_called()


@pytest.mark.parametrize(
    "name,handler", [(c[0], c[2]) for c in _CASES], ids=[c[0] for c in _CASES]
)
def test_handler_source_calls_require_user_token(name, handler):
    """Static guard so the gate cannot silently stop covering state management."""
    body = inspect.getsource(handler)
    assert "require_user_token(current_user)" in body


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
        auto_archive_duration=60,
        message_count=0,
        member_count=0,
        created_at=1,
        archived_at=None,
        last_message_at=None,
        locked=False,
    )


class _Stub:
    def __init__(self):
        self.calls = []

    def _rec(self, name, *args):
        self.calls.append((name, args))
        return _thread()

    def update_thread(self, user_id, thread_id, name, duration):
        self.calls.append(("update_thread", (user_id, thread_id, name, duration)))
        return _thread()

    def delete_thread(self, user_id, thread_id):
        self.calls.append(("delete_thread", (user_id, thread_id)))
        return True

    def archive_thread(self, user_id, thread_id):
        return self._rec("archive_thread", user_id, thread_id)

    def unarchive_thread(self, user_id, thread_id):
        return self._rec("unarchive_thread", user_id, thread_id)

    def lock_thread(self, user_id, thread_id):
        return self._rec("lock_thread", user_id, thread_id)

    def unlock_thread(self, user_id, thread_id):
        return self._rec("unlock_thread", user_id, thread_id)


@pytest.fixture
def stubbed(monkeypatch):
    stub = _Stub()
    monkeypatch.setattr(threads_routes, "_get_threads", lambda: stub)
    for name in ("emit_thread_create", "emit_thread_update", "emit_thread_delete"):
        monkeypatch.setattr(threads_routes, name, lambda *a, **kw: None)
    return stub


@pytest.mark.parametrize(
    "name,backend,handler,invoke", _CASES, ids=[c[0] for c in _CASES]
)
def test_user_token_still_acts_as_itself(name, backend, handler, invoke, stubbed):
    result = _run(invoke(_USER))
    assert len(stubbed.calls) == 1
    called_name, args = stubbed.calls[0]
    assert called_name == backend
    assert int(args[0]) == 100
    assert int(args[1]) == 42
    if name == "update_thread":
        assert args[2] == "New"
        assert int(result.id) == 5
    elif name == "delete_thread":
        assert result.success is True
    else:
        assert int(result.id) == 5
