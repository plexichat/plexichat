"""PERF-120: stash version creation reuses the item row it already authorized.

Focused call-count / denial assertions only; no timing measurements.
"""

import sqlite3

import pytest

from src.core.suite.stash._shared import StashPermissionError
from src.core.suite.stash.stash_manager_items.versions import ItemVersionMixin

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
CREATE TABLE stash_versions (
    id BIGINT PRIMARY KEY,
    item_id BIGINT NOT NULL,
    created_by BIGINT NOT NULL,
    media_object_id TEXT,
    content_type TEXT,
    size_bytes INTEGER,
    checksum TEXT,
    created_at BIGINT NOT NULL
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

    def __init__(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(DDL)
        self.conn.execute(
            "INSERT INTO stash_items "
            "(id, owner_id, item_type, title, scope, deleted, created_at, updated_at) "
            "VALUES (?, ?, 'file', 'perf', 'personal', 0, 1000, 2000)",
            (ITEM_ID, OWNER),
        )
        self.conn.commit()
        self.item_reads = []

    def fetch_one(self, sql, params=()):
        if "FROM stash_items" in sql and "SELECT * FROM stash_items" in sql:
            self.item_reads.append(sql)
        cur = self.conn.execute(sql, tuple(params or ()))
        row = cur.fetchone()
        return dict(row) if row is not None else None

    def execute(self, sql, params=()):
        cur = self.conn.execute(sql, tuple(params or ()))
        self.conn.commit()
        return _Cursor(cur)


class _Harness(ItemVersionMixin):
    """ItemVersionMixin with a minimal real gate and stubs for side effects."""

    def __init__(self, db):
        self._db = db
        self.authorize_calls = []

    def _authorize(self, item, user_id, permission, *, mutation=False):
        self.authorize_calls.append((item["id"], user_id, permission, mutation))
        owner = type(item["owner_id"]) is int and item["owner_id"] == int(user_id)
        if owner:
            return
        # Server-scope metadata is member-visible; personal is owner-only.
        if item["scope"] == "server" and permission == "view_metadata":
            return
        raise StashPermissionError("not authorized")

    def _generate_id(self):
        return 900

    def _resolve_media_object(self, media_object_id, user_id):
        return None

    def _audit(self, *args, **kwargs):
        return None

    def _index_item_text(self, *args, **kwargs):
        return None

    def _can_expose_storage(self, row, user_id):
        return type(row["owner_id"]) is int and row["owner_id"] == int(user_id)


def _make():
    db = _DB()
    return db, _Harness(db)


def _create(h, user_id=OWNER):
    return h.create_version(
        user_id,
        ITEM_ID,
        content_type="text/plain",
        size_bytes=0,
        checksum="perf-checksum",
    )


def test_create_version_reuses_verified_item_row_and_gate():
    db, h = _make()
    out = _create(h)
    # Non-vacuous: the mutation itself must read the full row exactly once and
    # authorize exactly once. Pre-fix, get_version re-read the same row and
    # re-ran the gate -> 2 reads / 2 authorizations.
    assert len(db.item_reads) == 1, db.item_reads
    assert all("WHERE id = ? AND deleted = 0" in s for s in db.item_reads)
    assert len(h.authorize_calls) == 1, h.authorize_calls
    assert h.authorize_calls[0][2] == "manage_versions"
    assert out["item_id"] == str(ITEM_ID)
    assert out["checksum"] == "perf-checksum"


def test_prefetched_result_matches_fresh_live_gated_read():
    db, h = _make()
    created = _create(h)
    # Fresh direct call (no prefetch) must still load + gate the row itself.
    fresh = h.get_version(OWNER, ITEM_ID, created["id"])
    assert len(db.item_reads) == 2, db.item_reads  # one from create, one direct
    assert len(h.authorize_calls) == 2, h.authorize_calls
    assert h.authorize_calls[-1][2] == "view_metadata"
    for key in (
        "id",
        "item_id",
        "created_by",
        "content_type",
        "size_bytes",
        "checksum",
    ):
        assert created[key] == fresh[key], key


@pytest.mark.parametrize("bad_id", ["05", True, 5.9, "100"])
def test_malformed_prefetch_falls_back_to_live_gate(bad_id):
    db, h = _make()
    version = _create(h)
    db.item_reads.clear()
    h.authorize_calls.clear()
    out = h.get_version(
        OWNER, ITEM_ID, version["id"], item={"id": bad_id, "title": "spoofed"}
    )
    # A malformed/int-laundered id must be discarded: the live-gated path
    # re-reads the row and re-runs view_metadata authorization.
    assert len(db.item_reads) == 1, db.item_reads
    assert len(h.authorize_calls) == 1, h.authorize_calls
    assert h.authorize_calls[0][2] == "view_metadata"
    assert out["id"] == version["id"]
    assert out["checksum"] == "perf-checksum"


def test_mismatched_genuine_id_falls_back_to_live_gate():
    db, h = _make()
    version = _create(h)
    db.item_reads.clear()
    h.authorize_calls.clear()
    out = h.get_version(OWNER, ITEM_ID, version["id"], item={"id": ITEM_ID + 1})
    assert len(db.item_reads) == 1
    assert len(h.authorize_calls) == 1
    assert out["id"] == version["id"]


def test_discarded_prefetch_cannot_widen_access():
    db, h = _make()
    version = _create(h)
    h.authorize_calls.clear()
    with pytest.raises(StashPermissionError):
        h.get_version(
            OTHER, ITEM_ID, version["id"], item={"id": "05", "owner_id": OTHER}
        )
    # Denial happens in the live-gated fallback, not in the prefetch branch.
    assert len(h.authorize_calls) == 1, h.authorize_calls


def test_genuine_matching_prefetch_is_accepted():
    db, h = _make()
    version = _create(h)
    db.item_reads.clear()
    h.authorize_calls.clear()
    # A genuine integer id from an authoritative row is accepted on a
    # keyword-only prefetch; no second SELECT or gate is required.
    trusted = dict(
        db.fetch_one(
            "SELECT * FROM stash_items WHERE id = ? AND deleted = 0", (ITEM_ID,)
        )
    )
    db.item_reads.clear()
    out = h.get_version(OWNER, ITEM_ID, version["id"], item=trusted)
    assert db.item_reads == []
    assert h.authorize_calls == []
    assert out["id"] == version["id"]
