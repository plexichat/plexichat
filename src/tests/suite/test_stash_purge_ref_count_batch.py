"""Regression: Stash purge resolves per-media reference counts in bulk.

``ItemMaintenanceMixin.purge_deleted_items`` walked every soft-deleted item and,
for each media object it referenced, issued two ``COUNT(*)`` statements::

    SELECT COUNT(*) AS count FROM stash_items
      WHERE deleted = 0 AND media_object_id = ? AND id <> ?
    SELECT COUNT(*) AS count FROM stash_versions v
      JOIN stash_items i ON i.id = v.item_id
      WHERE i.deleted = 0 AND v.media_object_id = ? AND v.item_id <> ?

A retention pass over a large backlog (many items, each with several media
refs) paid 2N identical shape scans -- a classic N+1 on the same two tables.
The purge now resolves every distinct strict-int media reference id with one
shared bounded ``IN`` pass per table, keyed by the id actually counted, and
reuses the verdict per (item, media) pair. A missing key (malformed id) or an
empty map on any backend anomaly falls back to the exact per-item COUNT, which
keeps the fail-closed "do not permanently delete a still-referenced object"
verdict.
"""

import pytest

from src.core.suite.stash.stash_manager_items.maintenance import (
    ItemMaintenanceMixin,
)


ITEMS = [1000 + i for i in range(5)]
MEDIA = {item_id: str(9000 + item_id) for item_id in ITEMS}


class _CountingDB:
    """Fake DB that separates per-item from batched reference-count reads."""

    def __init__(self, item_ids, media_by_item, *, fail_bulk=False, version_count=0):
        self._item_ids = list(item_ids)
        self._media_by_item = dict(media_by_item)
        self._version_count = version_count
        self.fail_bulk = fail_bulk
        self.per_item_item_refs = []
        self.per_item_version_refs = []
        self.bulk_item_ref_queries = []
        self.bulk_version_ref_queries = []
        self.executes = []

    def fetch_all(self, sql, params=()):
        s = " ".join(sql.split())
        if "FROM stash_items WHERE (deleted = 1" in s:
            return [{"id": i, "updated_at": 1000} for i in self._item_ids]
        if "FROM stash_versions WHERE item_id" in s:
            return []
        if "COUNT(" in s and "GROUP BY" in s and "media_object_id" in s:
            is_version = "stash_versions" in s
            bucket = (
                self.bulk_version_ref_queries
                if is_version
                else self.bulk_item_ref_queries
            )
            bucket.append(tuple(params))
            if self.fail_bulk:
                raise RuntimeError("stub DB has no set-based reference count")
            # params = (*media_ids,) -- return a positive item ref for every id
            # so the purge deliberately keeps each object (fail-closed path).
            n = self._version_count if is_version else 1
            return [
                {"media_object_id": mid, "n": n if not is_version else 1}
                for mid in params
                if n > 0
            ]
        return []

    def fetch_one(self, sql, params=()):
        s = " ".join(sql.split())
        if "SELECT owner_id, media_object_id, deleted, updated_at" in s:
            return {
                "owner_id": 10,
                "media_object_id": self._media_by_item.get(params[0]),
                "deleted": 1,
                "updated_at": 1000,
            }
        if "COUNT(" in s and "FROM stash_items" in s:
            self.per_item_item_refs.append(tuple(params))
            return {"count": 1}
        if "COUNT(" in s and "FROM stash_versions" in s:
            self.per_item_version_refs.append(tuple(params))
            return {"count": 0}
        return None

    def execute(self, sql, params=()):
        self.executes.append((" ".join(sql.split()), tuple(params)))

        class _Cur:
            # The guarded claim/final-delete statements count their win from
            # ``rowcount``; report one affected row like a real backend.
            rowcount = 1

            def close(self_inner):
                pass

        return _Cur()


class _Harness(ItemMaintenanceMixin):
    def __init__(self, db, media=None):
        self._db = db
        self._media = media if media is not None else object()

    def _resolve_media_object(self, media_object_id, owner_id):
        raise AssertionError("should not be reached while a ref keeps media alive")


def _run(db):
    return _Harness(db).purge_deleted_items(30)


@pytest.mark.unit
def test_media_reference_counts_resolved_in_one_bounded_pass():
    """Five items with five distinct media refs must not cost ten per-item counts."""
    db = _CountingDB(ITEMS, MEDIA)
    purged = _run(db)

    assert purged == len(ITEMS)
    # Before the fix this is 5 (one COUNT per item's media ref, per table).
    assert db.per_item_item_refs == []
    assert db.per_item_version_refs == []
    # After the fix: exactly one bounded IN query per reference table.
    assert len(db.bulk_item_ref_queries) == 1
    assert len(db.bulk_version_ref_queries) == 1
    assert set(db.bulk_item_ref_queries[0]) == set(MEDIA.values())


@pytest.mark.unit
def test_many_media_refs_are_chunked():
    """A large backlog stays under the bind cap and keeps bounded chunks."""
    from src.core.suite.stash.stash_manager_items import maintenance as mod

    ids = list(range(20000, 21200))  # 1200 ids -> 500 + 500 + 200
    db = _CountingDB([], {})
    counts = mod.batch_media_reference_counts(db, ids)
    assert len(db.bulk_item_ref_queries) == 3
    assert len(db.bulk_version_ref_queries) == 3
    assert len(counts) == len(ids)
    for call in db.bulk_item_ref_queries:
        assert len(call) <= mod._REF_COUNT_CHUNK


@pytest.mark.unit
def test_malformed_media_ids_are_skipped_and_deduped():
    """Only strict-int ids are batched; junk is dropped rather than laundered."""
    from src.core.suite.stash.stash_manager_items import maintenance as mod

    db = _CountingDB([], {})
    counts = mod.batch_media_reference_counts(
        db, [1, 2, "2", "not-an-int", True, None, 3.5]
    )
    assert set(counts) == {"1", "2"}
    for call in db.bulk_item_ref_queries:
        assert set(call) == {"1", "2"}


@pytest.mark.unit
def test_bulk_failure_falls_back_to_exact_per_item_counts():
    """An unsupported backend keeps the exact, fail-closed per-item verdict."""
    db = _CountingDB(ITEMS, MEDIA, fail_bulk=True)
    purged = _run(db)

    assert purged == len(ITEMS)
    # Fallback reissues the exact per-item COUNTs, so behaviour is unchanged.
    assert len(db.per_item_item_refs) == len(ITEMS)
    assert len(db.per_item_version_refs) == len(ITEMS)
