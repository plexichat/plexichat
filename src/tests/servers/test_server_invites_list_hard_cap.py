"""Regression: GET /{server_id}/invites must not load an unbounded list.

The listing used to run ``SELECT * FROM srv_invites WHERE server_id = ? AND
revoked = 0 ORDER BY created_at DESC`` with no LIMIT, then enrich every row
with a bulk inviter lookup. Expired-but-unrevoked invite rows are never reaped
and the creation quota counts only live (unexpired) invites, so the table is
attacker-growable. The handler now caps page size and walk depth when the
route supplies limit/offset; the internal no-limit path is preserved.
"""

import asyncio
import inspect
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.api.routes.servers import channels as routes
from src.core.security.hardening import HardeningViolation
from src.core.servers.manager.invite_ops import (
    MAX_SERVER_INVITES_OFFSET,
    MAX_SERVER_INVITES_PAGE,
    InviteOpsMixin,
)

SERVER = 4242
INVITER = 99
INVITE_ROW = {
    "id": 1,
    "code": "abc123",
    "server_id": SERVER,
    "channel_id": 10,
    "inviter_id": INVITER,
    "max_age": 86400,
    "max_uses": 0,
    "uses": 0,
    "temporary": 0,
    "created_at": 12345,
    "expires_at": None,
}


def _call(method, **kwargs):
    result = method(**kwargs)
    return asyncio.run(result) if inspect.isawaitable(result) else result


class _CountingDB:
    def __init__(self):
        self.calls = []

    def fetch_all(self, query, params=None):
        self.calls.append((" ".join(query.split()), params))
        return [dict(INVITE_ROW)]


class _Mgr(InviteOpsMixin):
    def __init__(self, db):
        self._db = db

    def get_server(self, server_id, user_id=None):
        return {"id": server_id}

    def require_permission(self, user_id, server_id, permission):
        return True


def _invites(mgr, **kwargs):
    with patch(
        "src.core.servers.manager.invite_ops._row_to_invite",
        side_effect=lambda r: r,
    ):
        return mgr.get_invites(100, SERVER, **kwargs)


def test_invite_page_query_is_hard_capped():
    db = _CountingDB()
    mgr = _Mgr(db)
    assert _invites(mgr, limit=MAX_SERVER_INVITES_PAGE, offset=7) == [INVITE_ROW]
    query, params = db.calls[-1]
    assert "LIMIT ? OFFSET ?" in query
    assert params == (SERVER, MAX_SERVER_INVITES_PAGE, 7)


def test_oversized_limit_and_offset_are_rejected():
    db = _CountingDB()
    mgr = _Mgr(db)
    with pytest.raises(HardeningViolation):
        _invites(mgr, limit=MAX_SERVER_INVITES_PAGE + 1)
    with pytest.raises(HardeningViolation):
        _invites(mgr, offset=MAX_SERVER_INVITES_OFFSET + 1)
    assert db.calls == []


def test_no_limit_path_stays_unbounded_for_internal_callers():
    db = _CountingDB()
    mgr = _Mgr(db)
    assert _invites(mgr) == [INVITE_ROW]
    query, params = db.calls[-1]
    assert "LIMIT" not in query.upper()
    assert params == (SERVER,)


def test_route_forwards_bounded_params():
    class _Servers:
        def __init__(self):
            self.calls = []

        def get_invites(self, actor, sid, limit=None, offset=0):
            self.calls.append((actor, sid, limit, offset))
            return [
                SimpleNamespace(
                    code="abc123",
                    server_id=SERVER,
                    channel_id=10,
                    inviter_id=INVITER,
                    uses=0,
                    max_uses=0,
                    max_age=86400,
                    temporary=False,
                    created_at=1,
                    expires_at=None,
                )
            ]

    servers = _Servers()
    with (
        patch("src.api.get_servers", return_value=servers),
        patch("src.api.get_auth", return_value=None),
    ):
        result = _call(
            routes.get_server_invites,
            server_id=str(SERVER),
            current_user=SimpleNamespace(user_id=100),
            limit=25,
            offset=5,
        )
    assert len(result) == 1
    assert servers.calls == [(100, SERVER, 25, 5)]


def test_route_query_params_have_hard_cap():
    params = inspect.signature(routes.get_server_invites).parameters
    limit_meta = params["limit"].default.metadata
    offset_meta = params["offset"].default.metadata
    assert any(getattr(m, "le", None) == 200 for m in limit_meta)
    assert any(getattr(m, "ge", None) == 1 for m in limit_meta)
    assert any(getattr(m, "le", None) == 1_000_000 for m in offset_meta)
    assert any(getattr(m, "ge", None) == 0 for m in offset_meta)
