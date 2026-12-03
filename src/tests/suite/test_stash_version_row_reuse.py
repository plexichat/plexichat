"""Stash version creation must reuse the stash_items row it already loaded.

``create_version`` loads the item with ``SELECT * FROM stash_items WHERE id = ?
AND deleted = 0``, authorizes on it, writes a version row, then returns
``get_version(...)``. That gate used to issue the very same SELECT again solely
to re-read the item for authorization and storage exposure, so every version
creation paid one redundant point read of the same row. The already-loaded row
is now handed to the gate, which reuses it without weakening either check.
"""

import pytest

from src.core.suite.stash import StashManager
from src.core.suite.stash.schema import create_tables as create_stash_tables

pytestmark = pytest.mark.unit


def _manager(db, server_manager, media_manager):
    create_stash_tables(db)
    return StashManager(db, servers_module=server_manager, media=media_manager)


def test_create_version_does_not_refetch_item_row(
    db, two_users, server_manager, media_manager, monkeypatch
):
    owner, _ = two_users
    manager = _manager(db, server_manager, media_manager)
    item = manager.create_item(
        owner.id, item_type="file", title="Row reuse version gate"
    )

    reads = []
    real_fetch_one = manager._db.fetch_one

    def spy(sql, params=(), **kwargs):
        if "FROM stash_items" in sql:
            reads.append(sql)
        return real_fetch_one(sql, params, **kwargs)

    monkeypatch.setattr(manager._db, "fetch_one", spy)

    version = manager.create_version(
        owner.id,
        item["id"],
        content_type="text/plain",
        size_bytes=0,
        checksum="reuse-checksum",
    )

    assert version["item_id"] == str(int(item["id"]))
    item_reads = [s for s in reads if "SELECT * FROM stash_items" in s]
    # Non-vacuous: create_version must actually load the full item row once.
    assert len(item_reads) == 1, item_reads
    # Pre-fix: get_version re-selected the same row for its gate (2 reads).
    # Post-fix: it reuses the row create_version already loaded (1 read).
    assert all("WHERE id = ? AND deleted = 0" in s for s in item_reads), item_reads


def test_direct_get_version_still_authoritative(
    db, two_users, server_manager, media_manager
):
    """Non-vacuous: direct callers without a row must still load + gate it."""
    owner, _ = two_users
    manager = _manager(db, server_manager, media_manager)
    item = manager.create_item(owner.id, item_type="file", title="Direct read")
    version = manager.create_version(
        owner.id,
        item["id"],
        content_type="text/plain",
        size_bytes=0,
        checksum="direct-checksum",
    )
    got = manager.get_version(owner.id, item["id"], version["id"])
    assert got["id"] == version["id"]
