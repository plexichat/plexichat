"""Bounded work: a single PlexiSum item gate reads one member row once.

``_workbook`` (via ``_authorize``) and ``_viewer_permissions`` are both run by
single-item gates such as ``get_workbook``, ``set_pinned``, ``set_template``
and the grant/lifecycle gates. For the same (viewer, server) pair they ask the
servers module the identical question twice: ``get_member(server, viewer)``.
``_viewer_permissions`` already coalesces its copy in the request-local store;
``_authorize`` used to issue a fresh lookup, so one non-batch request paid two
reads of the same member row. Both now share one request-local verdict.

Keys are the full (viewer, server) identity: a different server still
rechecks, and a fresh request scope observes a new verdict.
"""

from __future__ import annotations

from src.core.database.cache.request_local import (
    clear_request_cache,
    request_cache_scope,
)
from src.core.suite.sum.manager_base import SumManagerBase

_VIEWER = 515151
_OWNER = 515152
_SERVER = 24299
_OTHER_SERVER = 24300


class _CountingServers:
    """Authority that records every backing lookup it is asked."""

    def __init__(self, *, member=True, manage=True):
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


class _EmptyDb:
    """Grant/range reads return no rows; no writes happen in these gates."""

    def fetch_all(self, *args, **kwargs):
        return []


def _manager(servers):
    mgr = SumManagerBase.__new__(SumManagerBase)
    mgr._servers = servers
    mgr._db = _EmptyDb()
    return mgr


def _workbook(wb_id, server_id):
    return {
        "id": wb_id,
        "owner_id": _OWNER,
        "scope": "server",
        "server_id": server_id,
    }


def _single_item_gate(mgr, rows):
    """Mirror the helper pair a single-item gate runs, in one request scope."""
    results = []
    with request_cache_scope():
        clear_request_cache()
        for row in rows:
            mgr._authorize(row, _VIEWER)
            results.append(
                mgr._viewer_permissions(_VIEWER, int(row["id"]), workbook=row)
            )
    return results


def test_single_item_gate_reuses_one_member_lookup():
    """The authorize gate and the viewer projection read the row only once."""
    servers = _CountingServers()
    mgr = _manager(servers)

    results = _single_item_gate(mgr, [_workbook(7001, _SERVER)])

    assert len(results) == 1
    assert results[0]["can_edit"] is True
    assert servers.member_calls == [(_SERVER, _VIEWER)], servers.member_calls


def test_distinct_server_still_rechecks():
    """Coalescing is keyed by server: different servers pay their own read."""
    servers = _CountingServers()
    mgr = _manager(servers)

    _single_item_gate(
        mgr,
        [_workbook(7001, _SERVER), _workbook(7002, _OTHER_SERVER)],
    )

    assert servers.member_calls == [
        (_SERVER, _VIEWER),
        (_OTHER_SERVER, _VIEWER),
    ], servers.member_calls


def test_fresh_scope_observes_new_verdict():
    """Nothing survives the request boundary: a later scope rechecks."""
    servers = _CountingServers(member=True, manage=False)
    mgr = _manager(servers)
    row = _workbook(7003, _SERVER)

    first = _single_item_gate(mgr, [row])
    second = _single_item_gate(mgr, [row])

    assert first[0]["can_edit"] is False
    assert second[0]["can_edit"] is False
    assert servers.member_calls == [(_SERVER, _VIEWER)] * 2, servers.member_calls
