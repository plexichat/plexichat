"""SEC-168: stash version creation must not apply a stale authority snapshot.

``ItemVersionMixin.create_version`` authorized a single ``SELECT`` of the
item row and then wrote the item's ``current_version_id`` with an
unconditional ``UPDATE ... WHERE id = ?``. A concurrent soft-delete,
ownership change, or any other mutation between the read and that write let a
stale caller point a deleted/reassigned item at their version. The fix
recomputes the ownership/status predicate inside the UPDATE's WHERE and fails
closed on a zero or untrustworthy rowcount (also avoiding an orphan version
row).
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


class _FakeCursor:
    def __init__(self, rowcount):
        self.rowcount = rowcount


_NO_OVERRIDE = object()


class RacingDB:
    """Real in-memory SQLite that injects a concurrent write after the read."""

    def __init__(self, *, race_sql=None, race_params=(), force_rowcount=_NO_OVERRIDE):
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(DDL)
        self.conn.execute(
            "INSERT INTO stash_items "
            "(id, owner_id, item_type, title, scope, deleted, created_at, updated_at) "
            "VALUES (100, 7, 'file', 't', 'personal', 0, 1000, 2000)"
        )
        self.conn.commit()
        self.race_sql = race_sql
        self.race_params = race_params
        self.force_rowcount = force_rowcount
        self.raced = False
        self.update_sqls = []

    def fetch_one(self, query, params=None):
        cur = self.conn.execute(query, params or ())
        row = cur.fetchone()
        if row is None:
            return None
        result = dict(row)
        # The authoritative row has been read; another worker changes state
        # before this caller's UPDATE lands.
        if not self.raced and self.race_sql and "FROM stash_items" in query:
            self.raced = True
            self.conn.execute(self.race_sql, self.race_params)
            self.conn.commit()
        return result

    def execute(self, query, params=None):
        if "UPDATE stash_items" in query:
            self.update_sqls.append(query)
        cur = self.conn.execute(query, params or ())
        self.conn.commit()
        if self.force_rowcount is not _NO_OVERRIDE:
            return _FakeCursor(self.force_rowcount)
        return cur


class Service(ItemVersionMixin):
    def __init__(self, db):
        self._db = db
        self._next_id = [1000]

    def _authorize(self, *args, **kwargs):
        return None

    def _generate_id(self):
        self._next_id[0] += 1
        return self._next_id[0]

    def _resolve_media_object(self, media_object_id, user_id):
        return None

    def _index_item_text(self, *args, **kwargs):
        return None

    def _audit(self, *args, **kwargs):
        return None

    def get_version(self, user_id, item_id, version_id, item=None):
        # PERF-120: tolerate the optional row prefetch from create_version.
        return {"id": str(version_id)}


def _item(db):
    row = db.conn.execute("SELECT * FROM stash_items WHERE id = 100").fetchone()
    return dict(row)


def _version_count(db):
    return db.conn.execute("SELECT COUNT(*) FROM stash_versions").fetchone()[0]


def test_version_create_succeeds_when_state_is_unchanged():
    db = RacingDB()
    result = Service(db).create_version(7, 100, content_type="text/plain")
    assert result["id"] == "1001"
    row = _item(db)
    assert row["current_version_id"] == 1001
    assert row["deleted"] == 0
    assert _version_count(db) == 1
    # The write must recompute the predicate in SQL, not just trust the read.
    cas = db.update_sqls[0]
    assert "deleted = 0" in cas
    assert "owner_id = ?" in cas
    assert "updated_at = ?" in cas


def test_concurrent_soft_delete_denies_stale_caller():
    db = RacingDB(
        race_sql="UPDATE stash_items SET deleted = 1, updated_at = updated_at + 1 "
        "WHERE id = 100"
    )
    with pytest.raises(StashPermissionError):
        Service(db).create_version(7, 100)
    row = _item(db)
    assert row["deleted"] == 1
    assert row["current_version_id"] is None
    assert _version_count(db) == 0  # no orphan version row


def test_concurrent_owner_reassignment_denies_stale_caller():
    db = RacingDB(
        race_sql="UPDATE stash_items SET owner_id = 8, updated_at = updated_at + 1 "
        "WHERE id = 100"
    )
    with pytest.raises(StashPermissionError):
        Service(db).create_version(7, 100)
    row = _item(db)
    assert row["owner_id"] == 8
    assert row["current_version_id"] is None
    assert _version_count(db) == 0


@pytest.mark.parametrize("bad_rowcount", [0, None, True])
def test_untrustworthy_rowcount_fails_closed(bad_rowcount):
    db = RacingDB(force_rowcount=bad_rowcount)
    with pytest.raises(StashPermissionError):
        Service(db).create_version(7, 100)
    # Denial happens before the INSERT, so no orphan version is ever created.
    assert _version_count(db) == 0
