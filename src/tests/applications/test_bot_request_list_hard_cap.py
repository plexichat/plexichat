"""Regression: GET /bots/servers/{id}/requests must not load an unbounded list.

The listing used to run a SELECT over every ``app_bot_requests`` row for the
server with no LIMIT, then serialize all of them on each request. The manager
now caps page size and walk depth when the route supplies limit/offset, while
the internal no-limit path is preserved.
"""

import asyncio
import inspect
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.api.routes import bots as routes
from src.core.applications.manager.bot_management import (
    MAX_BOT_REQUEST_OFFSET,
    MAX_BOT_REQUEST_PAGE,
    BotManagementMixin,
)
from src.core.security.hardening import HardeningViolation

SERVER = 5
VIEWER = 42
_FUTURE = 9_999_999_999_999


def _request_row(request_id):
    return {
        "id": request_id,
        "server_id": SERVER,
        "application_id": 100,
        "requester_id": VIEWER,
        "reason": "please",
        "status": "pending",
        "reviewed_by": None,
        "review_reason": None,
        "created_at": _FUTURE,
        "updated_at": _FUTURE,
    }


class _CountingDB:
    def __init__(self):
        self.calls = []

    def fetch_all(self, sql, params=()):
        self.calls.append((" ".join(sql.split()), params))
        return [_request_row(101)]


def _call(method, **kwargs):
    result = method(**kwargs)
    return asyncio.run(result) if inspect.isawaitable(result) else result


def test_request_page_query_is_hard_capped():
    db = _CountingDB()
    result = BotManagementMixin.get_bot_requests(
        SimpleNamespace(_db=db),
        server_id=SERVER,
        limit=MAX_BOT_REQUEST_PAGE,
        offset=7,
    )
    assert [r.id for r in result] == [101]
    query, params = db.calls[0]
    assert "LIMIT ? OFFSET ?" in query
    assert params == (SERVER, MAX_BOT_REQUEST_PAGE, 7)


def test_oversized_limit_and_offset_are_rejected():
    db = _CountingDB()
    mgr = SimpleNamespace(_db=db)
    with pytest.raises(HardeningViolation):
        BotManagementMixin.get_bot_requests(
            mgr, server_id=SERVER, limit=MAX_BOT_REQUEST_PAGE + 1
        )
    with pytest.raises(HardeningViolation):
        BotManagementMixin.get_bot_requests(
            mgr, server_id=SERVER, offset=MAX_BOT_REQUEST_OFFSET + 1
        )
    assert db.calls == []


def test_no_limit_path_stays_unbounded_for_internal_callers():
    db = _CountingDB()
    result = BotManagementMixin.get_bot_requests(
        SimpleNamespace(_db=db), server_id=SERVER
    )
    assert [r.id for r in result] == [101]
    query, params = db.calls[0]
    assert "LIMIT" not in query.upper()
    assert params == (SERVER,)


def test_route_forwards_bounded_params():
    class _Applications:
        def __init__(self):
            self.calls = []

        def get_bot_requests(self, **kwargs):
            self.calls.append(kwargs)
            return []

    apps = _Applications()
    with (
        patch("src.api.routes.bots._require_server_manage"),
        patch("src.api.routes.bots.require_user_token"),
        patch("src.api.routes.bots.applications", apps),
    ):
        result = _call(
            routes.list_bot_requests,
            server_id=str(SERVER),
            status_filter=None,
            limit=25,
            offset=5,
            current_user=SimpleNamespace(user_id=VIEWER),
        )
    assert result == []
    assert apps.calls == [
        {"server_id": SERVER, "status": None, "limit": 25, "offset": 5}
    ]


def test_route_query_params_have_hard_cap():
    params = inspect.signature(routes.list_bot_requests).parameters
    limit_meta = params["limit"].default.metadata
    offset_meta = params["offset"].default.metadata
    assert any(getattr(m, "le", None) == 200 for m in limit_meta)
    assert any(getattr(m, "ge", None) == 1 for m in limit_meta)
    assert any(getattr(m, "le", None) == 1_000_000 for m in offset_meta)
    assert any(getattr(m, "ge", None) == 0 for m in offset_meta)
