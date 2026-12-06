"""Regression: GET /users/@me/threads must not load an unbounded list.

``thread_threads`` grows by one row per created thread. The /@me listing used
to SELECT every thread the caller had joined with no LIMIT, then decrypt and
serialize all of them on each request. The manager now caps page size and
walk depth when the route supplies limit/offset, while the internal
no-limit path is preserved for core callers.
"""

import asyncio
import inspect
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from src.api.routes import threads as routes
from src.core.security.hardening import HardeningViolation
from src.core.threads.manager import ThreadManager
from src.core.threads.manager.listing import (
    MAX_USER_THREAD_OFFSET,
    MAX_USER_THREAD_PAGE,
)
from src.core.threads.models import AutoArchiveDuration, ThreadState, ThreadType

CHANNEL = 1
SERVER = 5
OWNER = 7
VIEWER = 42
_FUTURE = 9_999_999_999_999


def _thread_row(thread_id):
    return {
        "id": thread_id,
        "channel_id": CHANNEL,
        "server_id": SERVER,
        "owner_id": OWNER,
        "name": "thread",
        "name_encrypted": None,
        "thread_type": ThreadType.PUBLIC.value,
        "state": ThreadState.ACTIVE.value,
        "parent_message_id": None,
        "auto_archive_duration": AutoArchiveDuration.SEVEN_DAYS.value,
        "message_count": 0,
        "member_count": 1,
        "created_at": _FUTURE,
        "archived_at": None,
        "last_message_at": _FUTURE,
        "conversation_id": None,
        "locked": 0,
        "membership_user_id": None,
    }


class _CountingDB:
    def __init__(self):
        self.calls = []

    def fetch_one(self, sql, params=()):
        return None

    def fetch_all(self, sql, params=()):
        self.calls.append((" ".join(sql.split()), params))
        if "srv_members" in sql:
            return []
        return [_thread_row(101)]

    def execute(self, sql, params=()):
        pass


def _mgr(db):
    mgr = ThreadManager(db)
    servers = Mock()
    servers.has_permission = Mock(return_value=True)
    mgr._servers = servers
    return mgr


def _call(method, **kwargs):
    result = method(**kwargs)
    return asyncio.run(result) if inspect.isawaitable(result) else result


def test_user_thread_page_query_is_hard_capped():
    db = _CountingDB()
    mgr = _mgr(db)
    result = mgr.get_user_threads(VIEWER, limit=25, offset=7)
    assert [t.id for t in result] == [101]
    query, params = db.calls[0]
    assert "LIMIT ? OFFSET ?" in query
    assert "thread_members" in query
    assert params == (VIEWER, ThreadState.ACTIVE.value, 25, 7)


def test_include_archived_branch_is_also_capped():
    db = _CountingDB()
    mgr = _mgr(db)
    mgr.get_user_threads(VIEWER, include_archived=True, limit=10, offset=2)
    query, params = db.calls[0]
    assert "LIMIT ? OFFSET ?" in query
    assert "t.state" not in query
    assert params == (VIEWER, 10, 2)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"limit": 0},
        {"limit": -1},
        {"limit": MAX_USER_THREAD_PAGE + 1},
        {"offset": -1},
        {"offset": MAX_USER_THREAD_OFFSET + 1},
    ],
)
def test_oversized_or_negative_bounds_are_rejected(kwargs):
    db = _CountingDB()
    mgr = _mgr(db)
    with pytest.raises(HardeningViolation):
        mgr.get_user_threads(VIEWER, **kwargs)
    assert db.calls == []


def test_no_limit_path_stays_unbounded_for_internal_callers():
    db = _CountingDB()
    mgr = _mgr(db)
    result = mgr.get_user_threads(VIEWER)
    assert [t.id for t in result] == [101]
    query, params = db.calls[0]
    assert "LIMIT" not in query.upper()
    assert params == (VIEWER, ThreadState.ACTIVE.value)


def test_route_forwards_bounded_params():
    class _Threads:
        def __init__(self):
            self.calls = []

        def get_user_threads(self, actor, limit=None, offset=0):
            self.calls.append((actor, limit, offset))
            return []

    threads_mod = _Threads()
    with patch("src.api.routes.threads._get_threads", return_value=threads_mod):
        result = _call(
            routes.list_my_threads,
            limit=25,
            offset=5,
            current_user=SimpleNamespace(user_id=VIEWER),
        )
    assert result == []
    assert threads_mod.calls == [(VIEWER, 25, 5)]


def test_route_query_params_have_hard_cap():
    params = inspect.signature(routes.list_my_threads).parameters
    limit_meta = params["limit"].default.metadata
    offset_meta = params["offset"].default.metadata
    assert any(getattr(m, "le", None) == 200 for m in limit_meta)
    assert any(getattr(m, "ge", None) == 1 for m in limit_meta)
    assert any(getattr(m, "le", None) == 1_000_000 for m in offset_meta)
    assert any(getattr(m, "ge", None) == 0 for m in offset_meta)


def test_facade_forwards_pagination(monkeypatch):
    import src.core.threads as threads

    captured = {}

    class _Stub:
        def get_user_threads(self, user_id, include_archived, **kwargs):
            captured.update(kwargs)
            return []

    monkeypatch.setattr(threads, "_get_manager", lambda: _Stub())
    threads.get_user_threads(1, limit=7, offset=3)
    assert captured == {"limit": 7, "offset": 3}
