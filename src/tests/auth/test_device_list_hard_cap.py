"""Regression: GET /devices must not load an unbounded device list.

The listing used to issue ``SELECT * FROM auth_devices WHERE user_id = ?``
with no LIMIT and decrypt every row, so an account with many devices could
turn a single request into an unbounded read. The manager now caps both the
page size and the walk depth, and the route exposes bounded limit/offset.
"""

import asyncio
import inspect
from unittest.mock import patch

import pytest

from src.api.middleware.authentication import TokenInfo
from src.api.schemas.common import SnowflakeID
from src.api.routes.auth import devices as routes
from src.core.auth.managers.device import (
    MAX_DEVICES_OFFSET,
    MAX_DEVICES_PAGE,
    DeviceMixin,
)
from src.core.auth.models import AccountType
from src.core.security.hardening import HardeningViolation


def _user():
    return TokenInfo(
        valid=True,
        token_type="user",
        account_id=SnowflakeID("100"),
        user_id=SnowflakeID("100"),
        session_id=None,
        permissions={},
        rate_limit_tier="standard",
        expires_at=None,
        username="tester",
        account_type=AccountType.USER,
    )


def _call(method, **kwargs):
    result = method(**kwargs)
    return asyncio.run(result) if inspect.isawaitable(result) else result


class _CountingDB:
    def __init__(self):
        self.calls = []

    def fetch_all(self, query, params=None):
        self.calls.append((query, params))
        return []


class _Mgr(DeviceMixin):
    def __init__(self, db):
        self._db = db


def test_device_page_query_is_hard_capped():
    db = _CountingDB()
    mgr = _Mgr(db)
    assert mgr.get_devices(100, limit=MAX_DEVICES_PAGE, offset=7) == []
    query, params = db.calls[-1]
    assert "LIMIT ? OFFSET ?" in query
    assert params == (100, MAX_DEVICES_PAGE, 7)


def test_oversized_limit_and_offset_are_rejected():
    db = _CountingDB()
    mgr = _Mgr(db)
    with pytest.raises(HardeningViolation):
        mgr.get_devices(100, limit=MAX_DEVICES_PAGE + 1)
    with pytest.raises(HardeningViolation):
        mgr.get_devices(100, offset=MAX_DEVICES_OFFSET + 1)
    assert db.calls == []


def test_default_page_size_is_the_cap():
    db = _CountingDB()
    mgr = _Mgr(db)
    mgr.get_devices(100)
    _, params = db.calls[-1]
    assert params == (100, MAX_DEVICES_PAGE, 0)


def test_route_forwards_bounded_params():
    class _Auth:
        def __init__(self):
            self.calls = []

        def get_devices(self, user_id, limit=None, offset=0):
            self.calls.append((user_id, limit, offset))
            return []

    auth = _Auth()
    with patch("src.api.get_auth", return_value=auth):
        result = _call(routes.list_devices, current_user=_user(), limit=25, offset=5)
    assert result == []
    assert [call[1:] for call in auth.calls] == [(25, 5)]
