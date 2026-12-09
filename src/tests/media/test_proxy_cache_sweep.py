"""Regression: expired media-proxy cache entries must be reaped periodically.

``ExternalProxy.cleanup_expired`` removes stale ``media_proxy_cache`` rows and
their stored blobs, but nothing ever called it. Every distinct proxied URL
therefore left a permanent row/blob behind despite carrying a TTL, so the table
and cache storage grew without bound. The fix exposes the cleanup through the
media module and wires it into the existing periodic media-maintenance sweep.
"""

import asyncio
from types import SimpleNamespace

from src.api import media_maintenance
from src.core import media as media_module


def test_cleanup_delegates_to_live_proxy(monkeypatch):
    """The module helper reaches the proxy, and is inert when proxy is off."""
    proxy = SimpleNamespace(cleanup_expired=lambda: 7)
    monkeypatch.setattr(
        media_module,
        "_get_manager",
        lambda: SimpleNamespace(_proxy=proxy),
    )
    assert media_module.cleanup_expired_proxy_cache() == 7

    monkeypatch.setattr(
        media_module,
        "_get_manager",
        lambda: SimpleNamespace(_proxy=None),
    )
    assert media_module.cleanup_expired_proxy_cache() == 0


def test_periodic_sweep_calls_proxy_cache_cleanup(monkeypatch):
    """The periodic sweep reaps the proxy cache, not just upload sessions."""
    import src.api as api_module
    import src.core.antispam as antispam_module

    calls = []

    fake_media = SimpleNamespace(
        cleanup_expired_upload_sessions=lambda: 0,
        cleanup_expired_proxy_cache=lambda: calls.append("proxy") or 3,
    )
    monkeypatch.setattr(api_module, "get_media", lambda: fake_media)
    # Keep the sweep focused: no DM-spam detector work in this test.
    monkeypatch.setattr(antispam_module, "get_dm_spam_detector", lambda: None)

    loop = asyncio.new_event_loop()
    try:
        loop.run_until_complete(media_maintenance._sweep_once(loop))
    finally:
        loop.close()

    assert calls == ["proxy"]


class _SharedProxyDB:
    """Stub shared ``media_proxy_cache`` table honouring the sweep's SQL shape.

    ``before_delete`` lets a test splice a sibling worker's write between
    this sweep's expired-row SELECT and its DELETE -- the exact interleave
    a joining/refreshing sibling produces in a multi-worker deployment.
    """

    def __init__(self, rows):
        self.rows = {row["id"]: dict(row) for row in rows}
        self.before_delete = None
        self.delete_sql = []

    def fetch_all(self, sql, params=()):
        assert "expires_at <" in sql
        (now,) = params
        return [
            dict(row) for row in self.rows.values() if row["expires_at"] < now
        ]

    def fetch_one(self, sql, params=()):
        path, now = params
        for row in self.rows.values():
            if row["storage_path"] == path and row["expires_at"] >= now:
                return dict(row)
        return None

    def execute(self, sql, params=()):
        self.delete_sql.append(sql)
        if self.before_delete is not None:
            hook, self.before_delete = self.before_delete, None
            hook(self)
        row_id, now = params
        row = self.rows.get(row_id)
        if row is None or not row["expires_at"] < now:
            return SimpleNamespace(rowcount=0)
        del self.rows[row_id]
        return SimpleNamespace(rowcount=1)


class _RecordingStorage:
    def __init__(self):
        self.deleted = []

    def delete(self, path):
        self.deleted.append(path)


def _bare_proxy(db, storage):
    from src.core.media.security.proxy import ExternalProxy

    proxy = object.__new__(ExternalProxy)
    proxy._db = db
    proxy._storage = storage
    return proxy


def test_cleanup_removes_expired_row_and_blob_once():
    db = _SharedProxyDB(
        [{"id": 1, "storage_path": "proxy_cache/ab/abc.png", "expires_at": 1}]
    )
    storage = _RecordingStorage()
    proxy = _bare_proxy(db, storage)

    assert proxy.cleanup_expired() == 1
    assert db.rows == {}
    assert storage.deleted == ["proxy_cache/ab/abc.png"]
    # The delete re-states the expiry predicate (sibling-refresh guard).
    assert "expires_at <" in db.delete_sql[0]

    # A second worker sweeping afterwards wins nothing and re-deletes nothing.
    assert proxy.cleanup_expired() == 0
    assert storage.deleted == ["proxy_cache/ab/abc.png"]


def test_cleanup_leaves_row_refreshed_by_sibling_between_select_and_delete():
    """A sibling re-fetch UPDATEs the same row id to a future expiry.

    ``_cache_content`` refreshes an existing row in place (same id, same
    deterministic storage path). The sweep's snapshot predates that
    refresh, so its guarded DELETE must affect zero rows and its blob
    unlink must never run -- the refreshed entry is live sibling state.
    """
    db = _SharedProxyDB(
        [{"id": 1, "storage_path": "proxy_cache/ab/abc.png", "expires_at": 1}]
    )

    def sibling_refresh(table):
        table.rows[1]["expires_at"] = 9_999_999_999_999

    db.before_delete = sibling_refresh
    storage = _RecordingStorage()
    proxy = _bare_proxy(db, storage)

    assert proxy.cleanup_expired() == 0
    assert db.rows[1]["expires_at"] == 9_999_999_999_999
    assert storage.deleted == []


def test_cleanup_keeps_blob_referenced_by_live_row_at_same_path():
    """Deleting a stale row must not unlink a blob a live row still uses."""
    db = _SharedProxyDB(
        [
            {"id": 1, "storage_path": "proxy_cache/ab/abc.png", "expires_at": 1},
            {
                "id": 2,
                "storage_path": "proxy_cache/ab/abc.png",
                "expires_at": 9_999_999_999_999,
            },
        ]
    )
    storage = _RecordingStorage()
    proxy = _bare_proxy(db, storage)

    assert proxy.cleanup_expired() == 1
    assert set(db.rows) == {2}
    assert storage.deleted == []
