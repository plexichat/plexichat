"""PERF-125: stash item restore reuses the item row it already authorized.

Focused scalar call-count / denial assertions only; no timing measurements.
"""

import sqlite3

import pytest

from src.core.suite.stash._shared import StashPermissionError
from src.core.suite.stash.stash_manager_items.creation import ItemCreationMixin
from src.core.suite.stash.stash_manager_items.mutations import ItemMutationMixin

pytestmark = pytest.mark.unit

DDL = """
CREATE TABLE stash_items (
    id BIGINT PRIMARY KEY,
    owner_id BIGINT NOT NULL,
    item_type TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT,
    scope TEXT NOT NULL,
    server_id BIGINT,
    collection_id BIGINT,
    media_object_id TEXT,
    current_version_id BIGINT,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    tags_json TEXT NOT NULL DEFAULT '[]',
    pinned INTEGER NOT NULL DEFAULT 0,
    deleted INTEGER NOT NULL DEFAULT 0,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL
);
"""

ITEM_ID = 100
OWNER = 7
OTHER = 8


class _Cursor:
    def __init__(self, cur):
        self._cur = cur
        self.rowcount = cur.rowcount


class _DB:
    """Real in-memory SQLite that counts full item-row SELECTs."""

    def __init__(self, *, deleted=1):
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(DDL)
        self.conn.execute(
            "INSERT INTO stash_items "
            "(id, owner_id, item_type, title, scope, deleted, created_at, updated_at) "
            "VALUES (?, ?, 'file', 'perf', 'personal', ?, 1000, 2000)",
            (ITEM_ID, OWNER, deleted),
        )
        self.conn.commit()
        self.item_reads = []

    def fetch_one(self, sql, params=()):
        if "SELECT * FROM stash_items" in sql:
            self.item_reads.append(sql)
        cur = self.conn.execute(sql, tuple(params or ()))
        row = cur.fetchone()
        return dict(row) if row is not None else None

    def execute(self, sql, params=()):
        cur = self.conn.execute(sql, tuple(params or ()))
        self.conn.commit()
        return _Cursor(cur)


class _Harness(ItemMutationMixin, ItemCreationMixin):
    """Mutation+creation mixins with a minimal real gate and stubbed side effects."""

    def __init__(self, db):
        self._db = db
        self.authorize_calls = []
        self._servers = None

    def _authorize(
        self, item, user_id, permission, *, mutation=False, request_cache=None
    ):
        self.authorize_calls.append((item["id"], user_id, permission, mutation))
        owner = type(item["owner_id"]) is int and item["owner_id"] == int(user_id)
        if owner:
            return
        if item.get("scope") == "server" and permission == "view_metadata":
            return
        raise StashPermissionError("not authorized")

    def _is_member(self, user_id, server_id, **kwargs):
        return False

    def _can_administer_server(self, user_id, server_id, **kwargs):
        return False

    def _generate_id(self):
        return 900

    def _audit(self, *args, **kwargs):
        return None

    def _can_expose_storage(self, row, user_id):
        return type(row["owner_id"]) is int and row["owner_id"] == int(user_id)

    def _item_grants(self, item_id):
        return []

    def _row_to_item(self, row, include_storage=False):
        return {
            "id": str(row["id"]),
            "owner_id": str(row["owner_id"]),
            "title": row["title"],
            "scope": row["scope"],
            "deleted": int(row.get("deleted") or 0),
            "updated_at": int(row["updated_at"]),
        }


def _make(*, deleted=1):
    db = _DB(deleted=deleted)
    return db, _Harness(db)


def _restore(h, user_id=OWNER):
    return h.restore_item(user_id, ITEM_ID)


def test_restore_reuses_verified_item_row_and_gate():
    db, h = _make()
    out = _restore(h)
    # Non-vacuous: restore must read the full row exactly once and run its
    # owner gate exactly once (no _authorize call). Pre-fix, get_item re-read
    # the same row and re-ran the live gate -> 2 reads / 1 extra gate.
    assert len(db.item_reads) == 1, db.item_reads
    assert all("WHERE id = ? AND deleted = 1" in s for s in db.item_reads)
    assert h.authorize_calls == [], h.authorize_calls
    # Fields changed by the write are refreshed in the hydrated response.
    written_at = db.conn.execute(
        "SELECT updated_at FROM stash_items WHERE id = ?", (ITEM_ID,)
    ).fetchone()[0]
    assert out["id"] == str(ITEM_ID)
    assert out["deleted"] == 0
    assert out["updated_at"] == written_at


def test_prefetched_result_matches_fresh_live_gated_read():
    db, h = _make()
    restored = _restore(h)
    # A fresh direct call (no prefetch) must still load + gate the row itself.
    fresh = h.get_item(OWNER, ITEM_ID)
    assert len(db.item_reads) == 2, db.item_reads  # restore + direct read
    assert len(h.authorize_calls) == 1, h.authorize_calls
    assert h.authorize_calls[0][2] == "view_metadata"
    for key in ("id", "title", "deleted", "updated_at"):
        assert restored[key] == fresh[key], key


@pytest.mark.parametrize("bad_id", ["05", True, 5.9, ITEM_ID + 1])
def test_malformed_prefetch_falls_back_to_live_gate(bad_id):
    db, h = _make()
    restored = _restore(h)
    db.item_reads.clear()
    h.authorize_calls.clear()
    out = h.get_item(OWNER, ITEM_ID, item={"id": bad_id, "title": "spoofed"})
    # A malformed/int-laundered/mismatched id must be discarded: the live-gated
    # path re-reads the row and re-runs view_metadata authorization.
    assert len(db.item_reads) == 1, db.item_reads
    assert len(h.authorize_calls) == 1, h.authorize_calls
    assert h.authorize_calls[0][2] == "view_metadata"
    assert out["id"] == restored["id"]
    assert out["deleted"] == 0


def test_discarded_prefetch_cannot_widen_access():
    db, h = _make()
    _restore(h)
    h.authorize_calls.clear()
    with pytest.raises(StashPermissionError):
        h.get_item(OTHER, ITEM_ID, item={"id": "05", "owner_id": OTHER})
    # Denial happens in the live-gated fallback, not in the prefetch branch.
    assert len(h.authorize_calls) == 1, h.authorize_calls


def test_genuine_matching_prefetch_is_accepted():
    db, h = _make()
    restored = _restore(h)
    trusted = dict(
        db.fetch_one(
            "SELECT * FROM stash_items WHERE id = ? AND deleted = 0", (ITEM_ID,)
        )
    )
    db.item_reads.clear()
    h.authorize_calls.clear()
    out = h.get_item(OWNER, ITEM_ID, item=trusted)
    # A genuine integer id from an authoritative row is accepted on a
    # keyword-only prefetch; no second SELECT or gate is required.
    assert db.item_reads == []
    assert h.authorize_calls == []
    assert out["id"] == restored["id"]
    assert out["updated_at"] == restored["updated_at"]
