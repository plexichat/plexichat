"""Bounded work: a PlexiSum workbook page resolves viewer authority once/server.

``list_workbooks`` projects ``my_permissions`` for every row through
``_viewer_permissions``. For a server-scoped, view-only page the projection
asks the servers module the SAME two questions for every row from one server:
``get_member(server, viewer)`` (via ``_is_member``) and
``has_permission(viewer, server, "server.manage")``. Both inputs are fixed for
the request, yet a page of N workbooks from one server used to pay N member
lookups and N permission walks. Both now coalesce in the request-local cache,
keyed by the full (viewer, server) identity, so a page pays one lookup and one
verdict per server while different viewers/servers never share an answer.

The memo lives only in the ASGI request cache (bounded LRU), so a revocation
is observed on the next request and no row can borrow another viewer's or
server's verdict.
"""

from __future__ import annotations

from src.core.database.cache.request_local import (
    clear_request_cache,
    request_cache_scope,
)
from src.core.suite.sum.manager_base import SumManagerBase

_USER = 4242
_OWNER = 4243
_SERVER = 24200
_OTHER_SERVER = 24201


class _CountingServers:
    """Authority that records every backing lookup and live check it is asked."""

    def __init__(self, *, member=True, manage=False):
        self._member = member
        self._manage = manage
        self.member_calls = []
        self.manage_calls = []

    def get_member(self, server_id, user_id):
        self.member_calls.append((int(server_id), int(user_id)))
        return {"id": int(user_id)} if self._member else None

    def has_permission(self, user_id, server_id, permission, channel_id=None):
        self.manage_calls.append((int(user_id), int(server_id), permission, channel_id))
        return bool(self._manage) if permission == "server.manage" else False


def _manager(servers):
    mgr = SumManagerBase.__new__(SumManagerBase)
    mgr._servers = servers
    mgr._db = None
    return mgr


def _workbook(wb_id, server_id):
    return {
        "id": wb_id,
        "owner_id": _OWNER,
        "scope": "server",
        "server_id": server_id,
    }


def _project_page(mgr, rows, grants):
    """Mirror ``list_workbooks`` projecting one row per page entry."""
    results = []
    with request_cache_scope():
        clear_request_cache()
        for row in rows:
            results.append(
                mgr._viewer_permissions(
                    _USER, row["id"], workbook=row, grants=grants
                )
            )
    return results


def test_one_server_page_pays_one_member_lookup_and_one_manage_verdict():
    """N view-only rows from one server collapse to one lookup + one verdict."""
    servers = _CountingServers(member=True, manage=False)
    mgr = _manager(servers)
    rows = [_workbook(i, _SERVER) for i in range(1, 65)]

    results = _project_page(mgr, rows, frozenset({"view"}))

    assert len(results) == 64
    assert all(r["can_view"] is True and r["can_edit"] is False for r in results)
    assert len(servers.member_calls) == 1, servers.member_calls
    assert len(servers.manage_calls) == 1, servers.manage_calls


def test_distinct_servers_still_recheck_each():
    """Coalescing is keyed by server: different servers still re-check."""
    servers = _CountingServers(member=True, manage=False)
    mgr = _manager(servers)
    rows = [_workbook(i, _SERVER) for i in range(1, 9)] + [
        _workbook(i, _OTHER_SERVER) for i in range(9, 17)
    ]

    _project_page(mgr, rows, frozenset({"view"}))

    assert len(servers.member_calls) == 2, servers.member_calls
    assert len(servers.manage_calls) == 2, servers.manage_calls
    assert {c[0] for c in servers.member_calls} == {_SERVER, _OTHER_SERVER}, (
        servers.member_calls
    )


def test_fresh_scope_observes_a_new_verdict():
    """A fresh request scope re-runs the authority (revocation visible)."""
    servers = _CountingServers(member=True, manage=False)
    mgr = _manager(servers)
    rows = [_workbook(i, _SERVER) for i in range(1, 9)]

    first = _project_page(mgr, rows, frozenset({"view"}))
    assert all(r["can_edit"] is False for r in first)
    servers._manage = True
    second = _project_page(mgr, rows, frozenset({"view"}))
    assert all(r["can_edit"] is True for r in second)

    assert len(servers.member_calls) == 2, servers.member_calls
    assert len(servers.manage_calls) == 2, servers.manage_calls


def test_non_member_page_fails_closed_and_is_reused():
    """A denied membership stays fail closed and is not re-fetched per row."""
    servers = _CountingServers(member=False, manage=False)
    mgr = _manager(servers)
    rows = [_workbook(i, _SERVER) for i in range(1, 33)]

    results = _project_page(mgr, rows, frozenset())

    assert all(r["can_view"] is True and r["reason"] == "not_authorized" for r in results)
    assert len(servers.member_calls) == 1, servers.member_calls
    assert servers.manage_calls == [], servers.manage_calls


def test_owner_rows_never_consult_the_authority():
    """Owner rows keep the existing no-authority fast path."""
    servers = _CountingServers(member=True, manage=False)
    mgr = _manager(servers)
    rows = [
        {"id": i, "owner_id": _USER, "scope": "server", "server_id": _SERVER}
        for i in range(1, 17)
    ]

    _project_page(mgr, rows, frozenset())

    assert servers.member_calls == [], servers.member_calls
    assert servers.manage_calls == [], servers.manage_calls
