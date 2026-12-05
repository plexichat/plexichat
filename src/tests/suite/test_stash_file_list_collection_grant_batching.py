"""Regression: the PlexiStash file list must not fan out per collection grant.

``_build_item_visibility_clause`` calls ``_collection_granted_item_ids`` for
every ``list_items`` page.  That helper used to walk each granted collection's
descendant tree with a separate ``SELECT ... FROM stash_collections`` per node,
so a viewer with many collection grants turned one listing request into N (or
N*depth) round trips.  The fix resolves all granted roots in one bounded BFS,
keeping the result identical and the grant lookups scoped to the requesting
viewer.  This test pins the flat query count and the security invariants the
batching must not weaken.
"""

import pytest

from src.core.suite.stash import StashManager
from src.core.suite.stash.schema import create_tables as create_stash_tables


SMALL_GRANTS = 2
LARGE_GRANTS = 24


def _manager(db, server_manager, media_manager):
    create_stash_tables(db)
    return StashManager(db, servers_module=server_manager, media=media_manager)


def _seed_grants(manager, owner, viewer, count):
    """Grant ``count`` standalone collections to ``viewer``."""
    for index in range(count):
        collection = manager.create_collection(owner.id, f"col-{viewer.id}-{index}")
        manager.grant_collection(
            owner.id, int(collection["id"]), viewer.id, ["view_metadata"]
        )


def _collection_reads(db, monkeypatch):
    """Count every read of the collection tree, not the grant table."""
    reads = []
    for name in ("fetch_one", "fetch_all"):
        real = getattr(db, name)

        def counting(sql, params=(), _real=real, _name=name):
            if "stash_collections" in sql and "stash_collection_grants" not in sql:
                reads.append((_name, sql))
            return _real(sql, params)

        monkeypatch.setattr(db, name, counting)
    return reads


def test_file_list_collection_tree_queries_are_flat(
    db, three_users, server_manager, media_manager, monkeypatch
):
    owner, viewer_small, viewer_large = three_users
    manager = _manager(db, server_manager, media_manager)
    _seed_grants(manager, owner, viewer_small, SMALL_GRANTS)
    _seed_grants(manager, owner, viewer_large, LARGE_GRANTS)

    reads = _collection_reads(db, monkeypatch)
    manager.list_items(viewer_small.id)
    small = len(reads)
    reads.clear()
    manager.list_items(viewer_large.id)
    large = len(reads)

    # Pre-fix: one stash_collections read per granted root, so `large` grows
    # with LARGE_GRANTS.  Post-fix: a single bounded bulk read regardless of
    # how many collections the viewer holds grants on.
    assert large <= small + 1, (
        f"collection-tree query count grew with the grant set: "
        f"{small} (grants={SMALL_GRANTS}) -> {large} (grants={LARGE_GRANTS})"
    )


def test_other_subject_collection_grant_not_leaked(
    db, three_users, server_manager, media_manager
):
    owner, viewer, stranger = three_users
    manager = _manager(db, server_manager, media_manager)
    collection = manager.create_collection(owner.id, "private")
    item = manager.create_item(
        owner.id, item_type="note", title="secret", collection_id=int(collection["id"])
    )
    # Only ``viewer`` gets a grant; ``stranger`` must not see the item even
    # though the batched tree walk spans all granted roots.
    manager.grant_collection(
        owner.id, int(collection["id"]), viewer.id, ["view_metadata"]
    )

    visible_ids = {row["id"] for row in manager.list_items(stranger.id)[0]}
    assert item["id"] not in visible_ids
    assert {row["id"] for row in manager.list_items(viewer.id)[0]} == {item["id"]}


def test_collection_tree_read_error_fails_closed(
    db, two_users, server_manager, media_manager, monkeypatch
):
    owner, viewer = two_users
    manager = _manager(db, server_manager, media_manager)
    collection = manager.create_collection(owner.id, "root")
    manager.grant_collection(
        owner.id, int(collection["id"]), viewer.id, ["view_metadata"]
    )

    for name in ("fetch_one", "fetch_all"):
        real = getattr(db, name)

        def exploding(sql, params=(), _real=real):
            if "stash_collections" in sql and "stash_collection_grants" not in sql:
                raise RuntimeError("collection backend down")
            return _real(sql, params)

        monkeypatch.setattr(db, name, exploding)

    with pytest.raises(RuntimeError, match="collection backend down"):
        manager.list_items(viewer.id)


def test_malformed_grant_collection_id_fails_closed(
    db, two_users, server_manager, media_manager, monkeypatch
):
    owner, viewer = two_users
    manager = _manager(db, server_manager, media_manager)
    collection = manager.create_collection(owner.id, "root")
    manager.grant_collection(
        owner.id, int(collection["id"]), viewer.id, ["view_metadata"]
    )

    # Simulate a corrupt/back-end row: a non-integer collection id must be
    # rejected, never laundered into an id that silently widens visibility.
    real_fetch_all = db.fetch_all

    def corrupted_fetch_all(sql, params=()):
        rows = real_fetch_all(sql, params)
        if "stash_collection_grants" in sql and "collection_id" in sql:
            return [{"collection_id": "not-an-int"}]
        return rows

    monkeypatch.setattr(db, "fetch_all", corrupted_fetch_all)

    from src.core.suite.stash._shared import StashValidationError

    with pytest.raises(StashValidationError):
        manager.list_items(viewer.id)
