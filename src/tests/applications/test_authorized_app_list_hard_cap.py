"""Regression: GET /bots/authorized-apps must not load an unbounded list.

The listing used to run a SELECT over every ``app_oauth_tokens`` row for the
user with no LIMIT, then build and serialize all active grants on each request.
The manager now caps page size and walk depth when the route supplies
limit/offset, while the internal no-limit path is preserved.
"""

import asyncio
import inspect
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.api.routes import bots as routes
from src.core.applications.manager.bot_management import (
    MAX_AUTHORIZED_APP_OFFSET,
    MAX_AUTHORIZED_APP_PAGE,
    BotManagementMixin,
)
from src.core.security.hardening import HardeningViolation

VIEWER = 42
NOW = 1000
_FUTURE = 9_999_999_999_999


def _grant_row(token_id):
    return {
        "id": token_id,
        "application_id": 100,
        "scopes": '["identify"]',
        "created_at": _FUTURE,
        "expires_at": _FUTURE,
        "revoked": 0,
        "last_used_at": _FUTURE,
        "app_name": "app",
        "app_icon": None,
    }


class _CountingDB:
    def __init__(self):
        self.calls = []

    def fetch_all(self, sql, params=()):
        self.calls.append((" ".join(sql.split()), params))
        return [_grant_row(101)]


def _mgr(db):
    return SimpleNamespace(_db=db, _get_timestamp=lambda: NOW)


def _call(method, **kwargs):
    result = method(**kwargs)
    return asyncio.run(result) if inspect.isawaitable(result) else result


def test_authorized_app_page_query_is_hard_capped():
    db = _CountingDB()
    result = BotManagementMixin.get_user_authorized_apps(
        _mgr(db),
        VIEWER,
        limit=MAX_AUTHORIZED_APP_PAGE,
        offset=7,
    )
    assert [a.id for a in result] == [101]
    query, params = db.calls[0]
    assert "LIMIT ? OFFSET ?" in query
    assert params == (VIEWER, NOW, MAX_AUTHORIZED_APP_PAGE, 7)


def test_oversized_limit_and_offset_are_rejected():
    db = _CountingDB()
    mgr = _mgr(db)
    with pytest.raises(HardeningViolation):
        BotManagementMixin.get_user_authorized_apps(
            mgr, VIEWER, limit=MAX_AUTHORIZED_APP_PAGE + 1
        )
    with pytest.raises(HardeningViolation):
        BotManagementMixin.get_user_authorized_apps(
            mgr, VIEWER, offset=MAX_AUTHORIZED_APP_OFFSET + 1
        )
    assert db.calls == []


def test_no_limit_path_stays_unbounded_for_internal_callers():
    db = _CountingDB()
    result = BotManagementMixin.get_user_authorized_apps(_mgr(db), VIEWER)
    assert [a.id for a in result] == [101]
    query, params = db.calls[0]
    assert "LIMIT" not in query.upper()
    assert params == (VIEWER, NOW)


def test_route_forwards_bounded_params():
    class _Applications:
        def __init__(self):
            self.calls = []

        def get_user_authorized_apps(self, user_id, **kwargs):
            self.calls.append((user_id, kwargs))
            return []

    apps = _Applications()
    with (
        patch("src.api.routes.bots.require_user_token"),
        patch("src.api.routes.bots.applications", apps),
    ):
        result = _call(
            routes.list_authorized_apps,
            limit=25,
            offset=5,
            current_user=SimpleNamespace(user_id=VIEWER),
        )
    assert result == []
    assert apps.calls == [(VIEWER, {"limit": 25, "offset": 5})]


def test_route_query_params_have_hard_cap():
    params = inspect.signature(routes.list_authorized_apps).parameters
    limit_meta = params["limit"].default.metadata
    offset_meta = params["offset"].default.metadata
    assert any(getattr(m, "le", None) == 200 for m in limit_meta)
    assert any(getattr(m, "ge", None) == 1 for m in limit_meta)
    assert any(getattr(m, "le", None) == 1_000_000 for m in offset_meta)
    assert any(getattr(m, "ge", None) == 0 for m in offset_meta)
