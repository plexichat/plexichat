"""Regression: GET /{server_id}/bans must not load an unbounded ban list.

The listing used to run ``SELECT * FROM srv_bans WHERE server_id = ?`` with no
LIMIT and serialize every ban (plus one bulk user lookup over all banned ids).
The handler now caps page size and walk depth when the route supplies
limit/offset, while the internal no-limit path is preserved.
"""

import asyncio
import inspect
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.api.routes.servers import bans as routes
from src.core.security.hardening import HardeningViolation
from src.core.servers.handlers.members.bans import (
    MAX_SERVER_BANS_OFFSET,
    MAX_SERVER_BANS_PAGE,
    MemberBanMixin,
)

SERVER = 4242
BANNED = 99
BAN_ROW = {
    "id": 1,
    "server_id": SERVER,
    "user_id": BANNED,
    "banned_by": 100,
    "reason": "spam",
    "reason_encrypted": None,
    "created_at": 12345,
}


def _call(method, **kwargs):
    result = method(**kwargs)
    return asyncio.run(result) if inspect.isawaitable(result) else result


class _CountingDB:
    def __init__(self):
        self.calls = []

    def fetch_all(self, query, params=None):
        self.calls.append((" ".join(query.split()), params))
        return [dict(BAN_ROW)]


class _Mgr(MemberBanMixin):
    def __init__(self, db):
        self.db = db
        self.manager = SimpleNamespace(has_permission=lambda *a, **k: True)


def _bans(mgr, **kwargs):
    with patch(
        "src.core.servers.handlers.members.bans._row_to_ban", side_effect=lambda r: r
    ):
        return mgr.get_bans(100, SERVER, **kwargs)


def test_ban_page_query_is_hard_capped():
    db = _CountingDB()
    mgr = _Mgr(db)
    assert _bans(mgr, limit=MAX_SERVER_BANS_PAGE, offset=7) == [BAN_ROW]
    query, params = db.calls[-1]
    assert "LIMIT ? OFFSET ?" in query
    assert params == (SERVER, MAX_SERVER_BANS_PAGE, 7)


def test_oversized_limit_and_offset_are_rejected():
    db = _CountingDB()
    mgr = _Mgr(db)
    with pytest.raises(HardeningViolation):
        _bans(mgr, limit=MAX_SERVER_BANS_PAGE + 1)
    with pytest.raises(HardeningViolation):
        _bans(mgr, offset=MAX_SERVER_BANS_OFFSET + 1)
    assert db.calls == []


def test_no_limit_path_stays_unbounded_for_internal_callers():
    db = _CountingDB()
    mgr = _Mgr(db)
    assert _bans(mgr) == [BAN_ROW]
    query, params = db.calls[-1]
    assert "LIMIT" not in query.upper()
    assert params == (SERVER,)


def test_route_forwards_bounded_params():
    class _Servers:
        def __init__(self):
            self.calls = []

        def get_bans(self, actor, sid, limit=None, offset=0):
            self.calls.append((actor, sid, limit, offset))
            return [
                SimpleNamespace(
                    user_id=BANNED, reason="spam", banned_by=100, created_at=1
                )
            ]

    servers = _Servers()
    with (
        patch("src.api.get_servers", return_value=servers),
        patch("src.api.get_auth", return_value=None),
    ):
        result = _call(
            routes.get_server_bans,
            server_id=str(SERVER),
            current_user=SimpleNamespace(user_id=100),
            limit=25,
            offset=5,
        )
    assert len(result) == 1
    assert servers.calls == [(100, SERVER, 25, 5)]


def test_route_query_params_have_hard_cap():
    params = inspect.signature(routes.get_server_bans).parameters
    limit_meta = params["limit"].default.metadata
    offset_meta = params["offset"].default.metadata
    assert any(getattr(m, "le", None) == 200 for m in limit_meta)
    assert any(getattr(m, "ge", None) == 1 for m in limit_meta)
    assert any(getattr(m, "le", None) == 1_000_000 for m in offset_meta)
    assert any(getattr(m, "ge", None) == 0 for m in offset_meta)
