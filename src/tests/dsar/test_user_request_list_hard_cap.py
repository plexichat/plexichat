"""Regression: GET /users/@me/data-export must not load an unbounded list.

``dsar_requests`` grows by one row per export request. The /@me
listing used to SELECT every request the caller had ever made with no
LIMIT and build a response object for each one. The wrapper/manager
now cap page size and walk depth when the route supplies limit/offset,
while the internal no-limit path is preserved.
"""

import asyncio
import inspect
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from src.api.routes.users import dsar as routes
from src.core.dsar.manager import (
    DSARManager,
    MAX_USER_OFFSET,
    MAX_USER_PAGE_SIZE,
)
from src.core.security.hardening import HardeningViolation

VIEWER = 4242


class _CountingDB:
    def __init__(self):
        self.calls = []

    def fetch_all(self, sql, params=()):
        self.calls.append((" ".join(sql.split()), tuple(params)))
        return [{"id": 1, "user_id": VIEWER, "status": "pending"}]


def _call(method, **kwargs):
    result = method(**kwargs)
    return asyncio.run(result) if inspect.isawaitable(result) else result


def _user():
    return SimpleNamespace(user_id=VIEWER)


def test_user_request_page_query_is_hard_capped():
    db = _CountingDB()
    mgr = DSARManager(db)
    rows = mgr.get_user_requests(VIEWER, limit=25, offset=7)
    assert len(rows) == 1
    query, params = db.calls[0]
    assert "LIMIT ? OFFSET ?" in query
    assert "dsar_requests" in query
    assert params == (VIEWER, 25, 7)


def test_over_cap_limit_is_clamped_to_page_max():
    db = _CountingDB()
    mgr = DSARManager(db)
    mgr.get_user_requests(VIEWER, limit=10**9, offset=10**9)
    _query, params = db.calls[0]
    assert params == (VIEWER, MAX_USER_PAGE_SIZE, MAX_USER_OFFSET)


def test_internal_no_limit_path_is_preserved():
    db = _CountingDB()
    mgr = DSARManager(db)
    mgr.get_user_requests(VIEWER)  # internal caller, no limit
    query, params = db.calls[0]
    assert "LIMIT" not in query
    assert params == (VIEWER,)


@pytest.mark.parametrize("bad", [-1, 0, True, "1_2", 10**30])
def test_bounded_int_rejects_bad_limits(bad):
    mgr = DSARManager(_CountingDB())
    with pytest.raises(HardeningViolation):
        mgr.get_user_requests(VIEWER, limit=bad)


def test_route_declares_bounded_pagination_and_forwards_it():
    sig = inspect.signature(routes.DataExportMixin.get_data_export_requests)
    assert "limit" in sig.parameters and "offset" in sig.parameters
    assert sig.parameters["limit"].default.ge == 1
    assert sig.parameters["limit"].default.le == MAX_USER_PAGE_SIZE
    assert sig.parameters["offset"].default.ge == 0
    assert sig.parameters["offset"].default.le == MAX_USER_OFFSET

    fake = Mock(return_value=[])
    with patch.object(routes, "get_user_requests", fake):
        _call(
            routes.DataExportMixin().get_data_export_requests,
            limit=25,
            offset=7,
            current_user=_user(),
        )
    fake.assert_called_once_with(VIEWER, limit=25, offset=7)
