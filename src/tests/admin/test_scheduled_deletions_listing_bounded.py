"""Regression: the admin scheduled-deletions listing must be paginated.

``GET /admin/users/scheduled-deletions`` used to issue
``SELECT id, username, deletion_at FROM auth_users WHERE deletion_status =
'frozen' ORDER BY deletion_at ASC`` with no ``LIMIT``/``OFFSET``, loading every
frozen account into memory in a single unbounded query. This pins the bounded,
paginated query and its hard cap.
"""

import asyncio
import inspect

from src.api.routes.admin.users import search as search_routes


class _Host(search_routes.SearchMixin):
    def __init__(self, db):
        self._db = db

    def _get_db(self):
        return self._db


class _RecordingDB:
    def __init__(self, rows):
        self._rows = rows
        self.calls = []

    def fetch_all(self, query, params=()):
        self.calls.append((" ".join(query.split()), tuple(params)))
        return self._rows


def _patch_guards(monkeypatch):
    monkeypatch.setattr(search_routes, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(search_routes, "require_admin_permission", lambda r, p: 1)


def test_scheduled_deletions_query_is_bounded(monkeypatch):
    _patch_guards(monkeypatch)
    db = _RecordingDB([])
    result = asyncio.run(
        _Host(db).admin_list_scheduled_deletions(object(), limit=25, offset=50)
    )

    assert result.deletions == []
    assert len(db.calls) == 1
    sql, params = db.calls[0]
    assert "LIMIT" in sql.upper()
    assert "OFFSET" in sql.upper()
    assert "deletion_status = 'frozen'" in sql
    assert params == (25, 50)


def test_scheduled_deletions_limit_has_hard_cap():
    params = inspect.signature(
        search_routes.SearchMixin.admin_list_scheduled_deletions
    ).parameters
    limit_default = params["limit"].default
    offset_default = params["offset"].default
    assert hasattr(limit_default, "metadata")
    caps = [getattr(m, "le", None) for m in limit_default.metadata]
    assert any(c is not None and c <= 1000 for c in caps)
    assert hasattr(offset_default, "metadata")
    assert any(getattr(m, "ge", None) == 0 for m in offset_default.metadata)
