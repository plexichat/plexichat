"""Regression: GET /sessions must not load an unbounded session list.

The listing used to issue ``SELECT * FROM auth_sessions WHERE user_id = ? AND
revoked = 0`` with no LIMIT and decrypt every row's IP/UA. The manager now caps
the page size and walk depth when the listing route supplies limit/offset,
while the internal no-limit path (revoke-all) is preserved.
"""

import asyncio
import inspect
from unittest.mock import patch

import pytest

from src.api.middleware.authentication import TokenInfo
from src.api.schemas.common import SnowflakeID
from src.api.routes.auth import sessions as routes
from src.core.auth.managers.session.lifecycle import (
    MAX_SESSIONS_OFFSET,
    MAX_SESSIONS_PAGE,
    LifecycleMixin,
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


class _Mgr(LifecycleMixin):
    def __init__(self, db):
        self._db = db


def test_session_page_query_is_hard_capped():
    db = _CountingDB()
    mgr = _Mgr(db)
    assert mgr.get_sessions(100, limit=MAX_SESSIONS_PAGE, offset=7) == []
    query, params = db.calls[-1]
    assert "LIMIT ? OFFSET ?" in query
    assert params == (100, MAX_SESSIONS_PAGE, 7)


def test_oversized_limit_and_offset_are_rejected():
    db = _CountingDB()
    mgr = _Mgr(db)
    with pytest.raises(HardeningViolation):
        mgr.get_sessions(100, limit=MAX_SESSIONS_PAGE + 1)
    with pytest.raises(HardeningViolation):
        mgr.get_sessions(100, offset=MAX_SESSIONS_OFFSET + 1)
    assert db.calls == []


def test_no_limit_path_stays_unbounded_for_revoke_all():
    db = _CountingDB()
    mgr = _Mgr(db)
    mgr.get_sessions(100)
    query, params = db.calls[-1]
    assert "LIMIT" not in query.upper()
    assert params == (100,)


def test_route_forwards_bounded_params():
    class _Auth:
        def __init__(self):
            self.calls = []

        def get_sessions(self, user_id, limit=None, offset=0):
            self.calls.append((user_id, limit, offset))
            return []

    auth = _Auth()
    with patch("src.api.get_auth", return_value=auth):
        result = _call(
            routes.get_sessions_list, current_user=_user(), limit=25, offset=5
        )
    assert result == []
    assert [call[1:] for call in auth.calls] == [(25, 5)]


def test_route_query_params_have_hard_cap():
    params = inspect.signature(routes.get_sessions_list).parameters
    limit_meta = params["limit"].default.metadata
    offset_meta = params["offset"].default.metadata
    assert any(getattr(m, "le", None) == 200 for m in limit_meta)
    assert any(getattr(m, "le", None) == 1_000_000 for m in offset_meta)
    assert any(getattr(m, "ge", None) == 0 for m in offset_meta)
