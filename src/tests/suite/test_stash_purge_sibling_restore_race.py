"""Sibling-refresh races in the Stash retention purge.

``purge_deleted_items`` used to SELECT soft-deleted items past retention,
then unconditionally and permanently delete their media blobs, child rows,
and the item row. Every worker runs this sweep against the same shared
table, and a sibling can RESTORE an item (``deleted = 0``,
``updated_at = now``) after the sweep's snapshot but before the media
delete -- the old code then permanently deleted a live, just-restored
item's blob and row.

The purge now claims each due row first with a conditional
``deleted = 1 -> 2`` UPDATE (stale ``deleted = 2`` claims past their lease
are reclaimable), and ``restore_item``'s UPDATE likewise requires
``deleted = 1``: claim-vs-restore is a single-winner CAS, media is touched
only for rows this sweep claimed, and the final row DELETE restates claim
ownership. These tests splice the sibling writes between the sweep's
phases against a real in-memory SQLite shared table.
"""

import sqlite3
import time
from types import SimpleNamespace

import pytest

from src.core.suite.stash._shared import StashNotFoundError, StashPermissionError
from src.core.suite.stash.stash_manager_items.maintenance import (
    _PURGE_CLAIM_LEASE_MS,
    ItemMaintenanceMixin,
)
from src.core.suite.stash.stash_manager_items.mutations import ItemMutationMixin

pytestmark = pytest.mark.unit

DDL = """
CREATE TABLE stash_items (
    id BIGINT PRIMARY KEY,
    owner_id BIGINT NOT NULL,
    title TEXT NOT NULL DEFAULT 'stash',
    scope TEXT NOT NULL DEFAULT 'personal',
    server_id BIGINT,
    media_object_id TEXT,
    deleted INTEGER NOT NULL DEFAULT 0,
    created_at BIGINT NOT NULL DEFAULT 0,
    updated_at BIGINT NOT NULL DEFAULT 0
);
CREATE TABLE stash_versions (
    id BIGINT PRIMARY KEY,
    item_id BIGINT NOT NULL,
    media_object_id TEXT
);
CREATE TABLE stash_download_tickets (
    id BIGINT PRIMARY KEY,
    item_id BIGINT NOT NULL,
    expires_at BIGINT,
    redeemed_at BIGINT
);
CREATE TABLE stash_grants (
    id BIGINT PRIMARY KEY,
    item_id BIGINT NOT NULL
);
"""

ITEM_ID = 100
OWNER = 7
OLD_TS = 1000
MEDIA_ID = "9000"


class _Cursor:
    def __init__(self, cur):
        self._cur = cur
        self.rowcount = cur.rowcount


class _SharedDB:
    """Real in-memory SQLite standing in for the shared multi-worker table.

    ``before_execute`` lets a test splice a sibling worker's write between
    this sweep's phases -- e.g. a restore landing after the due SELECT but
    before the purge claim UPDATE.
    """

    def __init__(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(DDL)
        self.before_execute = None

    def fetch_all(self, sql, params=()):
        cur = self.conn.execute(sql, tuple(params or ()))
        return [dict(row) for row in cur.fetchall()]

    def fetch_one(self, sql, params=()):
        cur = self.conn.execute(sql, tuple(params or ()))
        row = cur.fetchone()
        return dict(row) if row is not None else None

    def execute(self, sql, params=()):
        if self.before_execute is not None:
            hook = self.before_execute
            self.before_execute = None
            hook(sql, tuple(params or ()))
        cur = self.conn.execute(sql, tuple(params or ()))
        self.conn.commit()
        return _Cursor(cur)

    # -- direct sibling writes (bypass the harness, like another worker) --
    def sibling_restore(self, item_id=ITEM_ID):
        self.conn.execute(
            "UPDATE stash_items SET deleted = 0, updated_at = ? WHERE id = ?",
            (int(time.time() * 1000), item_id),
        )
        self.conn.commit()

    def seed_item(self, *, deleted=1, updated_at=OLD_TS, media_object_id=MEDIA_ID):
        self.conn.execute(
            "INSERT INTO stash_items "
            "(id, owner_id, scope, media_object_id, deleted, updated_at) "
            "VALUES (?, ?, 'personal', ?, ?, ?)",
            (ITEM_ID, OWNER, media_object_id, deleted, updated_at),
        )
        self.conn.execute(
            "INSERT INTO stash_versions (id, item_id, media_object_id) "
            "VALUES (1, ?, ?)",
            (ITEM_ID, media_object_id),
        )
        self.conn.execute(
            "INSERT INTO stash_download_tickets (id, item_id) VALUES (1, ?)",
            (ITEM_ID,),
        )
        self.conn.execute(
            "INSERT INTO stash_grants (id, item_id) VALUES (1, ?)", (ITEM_ID,)
        )
        self.conn.commit()

    def item_row(self, item_id=ITEM_ID):
        cur = self.conn.execute(
            "SELECT deleted, updated_at FROM stash_items WHERE id = ?", (item_id,)
        )
        row = cur.fetchone()
        return dict(row) if row is not None else None

    def child_count(self):
        total = 0
        for table in ("stash_versions", "stash_download_tickets", "stash_grants"):
            total += self.conn.execute(
                f"SELECT COUNT(*) FROM {table} WHERE item_id = ?", (ITEM_ID,)
            ).fetchone()[0]
        return total


class _RecordingMedia:
    def __init__(self):
        self.deleted = []
        self.can_delete = True
        self.on_lookup = None

    def get_file_for_permanent_delete(self, file_id):
        if self.on_lookup is not None:
            hook, self.on_lookup = self.on_lookup, None
            hook()
        return SimpleNamespace(id=int(file_id))

    def can_delete_file_permanently(self, file_id):
        return self.can_delete

    def delete_file_permanently(self, owner_id, file_id):
        self.deleted.append((owner_id, file_id))


class _Harness(ItemMaintenanceMixin, ItemMutationMixin):
    def __init__(self, db, media):
        self._db = db
        self._media = media

    def _resolve_media_object(self, media_object_id, owner_id):
        return SimpleNamespace(id=int(media_object_id))

    def _authorize(self, item, user_id, permission, *, mutation=False, **kwargs):
        if type(item["owner_id"]) is not int or item["owner_id"] != int(user_id):
            raise StashPermissionError("not authorized")

    def _is_member(self, user_id, server_id, **kwargs):
        return False

    def _can_administer_server(self, user_id, server_id, **kwargs):
        return False

    def _audit(self, *args, **kwargs):
        return None

    def get_item(self, user_id, item_id, item=None):
        return {"id": str(item_id), "deleted": int(item["deleted"])}


def _setup():
    db = _SharedDB()
    media = _RecordingMedia()
    return db, media, _Harness(db, media)


@pytest.mark.unit
def test_purge_deletes_expired_item_media_and_children_once():
    db, media, harness = _setup()
    db.seed_item()

    assert harness.purge_deleted_items(30) == 1
    assert db.item_row() is None
    assert db.child_count() == 0
    assert media.deleted == [(OWNER, 9000)]

    # A sibling sweep afterwards wins nothing and re-deletes nothing.
    assert harness.purge_deleted_items(30) == 0
    assert media.deleted == [(OWNER, 9000)]


@pytest.mark.unit
def test_sibling_restore_between_select_and_claim_keeps_item_and_blob():
    """A restore landing after the due SELECT must win the row outright.

    Pre-fix the sweep proceeded from its stale snapshot: it permanently
    deleted the restored item's media blob and row. The claim UPDATE now
    requires ``deleted = 1 AND updated_at <= cutoff``, both falsified by
    the sibling restore, so the sweep touches nothing.
    """
    db, media, harness = _setup()
    db.seed_item()

    def sibling_restore_before_claim(sql, params):
        if sql.startswith("UPDATE stash_items SET deleted = 2"):
            db.sibling_restore()

    db.before_execute = sibling_restore_before_claim

    assert harness.purge_deleted_items(30) == 0
    row = db.item_row()
    assert row is not None
    assert row["deleted"] == 0
    assert media.deleted == []
    assert db.child_count() == 3


@pytest.mark.unit
def test_restore_loses_to_inflight_purge_claim():
    """A restore racing an in-flight purge claim fails closed (NotFound).

    The claim flips the row to ``deleted = 2`` before any media work; the
    restore's guarded UPDATE requires ``deleted = 1``, so the sibling
    restore spliced into the purge's media lookup loses instead of
    resurrecting a row whose blob is being permanently deleted.
    """
    db, media, harness = _setup()
    db.seed_item()
    outcome = {}

    def sibling_restore_attempt():
        try:
            harness.restore_item(OWNER, ITEM_ID)
            outcome["result"] = "restored"
        except StashNotFoundError:
            outcome["result"] = "not-found"

    media.on_lookup = sibling_restore_attempt

    assert harness.purge_deleted_items(30) == 1
    assert outcome["result"] == "not-found"
    assert db.item_row() is None
    assert media.deleted == [(OWNER, 9000)]


@pytest.mark.unit
def test_restore_update_guard_loses_when_purge_claims_after_select():
    """Restore re-checks ``deleted = 1`` in its UPDATE, not only its SELECT.

    The purge claim lands after the restore's SELECT/authorise but before
    its UPDATE: the guarded UPDATE affects zero rows and the restore fails
    closed instead of flipping a claimed row back to ``deleted = 0``
    underneath the in-flight permanent media deletion.
    """
    db, media, harness = _setup()
    db.seed_item()

    def claim_before_restore_update(sql, params):
        if sql.startswith("UPDATE stash_items SET deleted = 0"):
            db.conn.execute(
                "UPDATE stash_items SET deleted = 2, updated_at = ? "
                "WHERE id = ? AND deleted = 1",
                (int(time.time() * 1000), ITEM_ID),
            )
            db.conn.commit()

    db.before_execute = claim_before_restore_update

    with pytest.raises(StashNotFoundError):
        harness.restore_item(OWNER, ITEM_ID)
    assert db.item_row()["deleted"] == 2
    assert media.deleted == []


@pytest.mark.unit
def test_failed_media_cleanup_releases_claim_for_retry():
    """A deferred media delete releases the claim back to ``deleted = 1``."""
    db, media, harness = _setup()
    db.seed_item()
    media.can_delete = False

    assert harness.purge_deleted_items(30) == 0
    row = db.item_row()
    assert row is not None
    assert row["deleted"] == 1
    assert row["updated_at"] == OLD_TS
    assert media.deleted == []

    media.can_delete = True
    assert harness.purge_deleted_items(30) == 1
    assert db.item_row() is None
    assert media.deleted == [(OWNER, 9000)]


@pytest.mark.unit
def test_stale_claim_is_reclaimed_but_fresh_claim_is_not():
    """A crashed worker's stale claim is reclaimable; a live one is not."""
    db, media, harness = _setup()
    now = int(time.time() * 1000)
    db.seed_item(deleted=2, updated_at=now)

    # Fresh claim: another worker is (presumably) mid-purge; touch nothing.
    assert harness.purge_deleted_items(30) == 0
    assert db.item_row()["deleted"] == 2
    assert media.deleted == []

    # Same row aged past the claim lease: reclaim and purge it.
    db.conn.execute(
        "UPDATE stash_items SET updated_at = ? WHERE id = ?",
        (now - _PURGE_CLAIM_LEASE_MS - 1, ITEM_ID),
    )
    db.conn.commit()
    assert harness.purge_deleted_items(30) == 1
    assert db.item_row() is None
    assert media.deleted == [(OWNER, 9000)]
