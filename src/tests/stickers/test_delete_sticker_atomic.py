"""Sticker deletion must be atomic across the pack/item and its child rows.

``StickerManager.delete_pack`` and ``StickerManager.delete_sticker`` used to
write their related rows as separate autocommit statements (SQLite runs with
``isolation_level=None``). A failure on a later write left a half-applied
delete: the first DELETE had already committed while the caller received an
error. In ``delete_pack`` the sticker rows (and their cascaded message-usage
rows) were gone but the pack row stayed live; in ``delete_sticker`` the sticker
was gone while the parent pack's metadata was never stamped. All writes for
one logical delete must share a single transaction.
"""

import sqlite3
from types import SimpleNamespace

import pytest

from src.core.stickers.manager import StickerManager

pytestmark = pytest.mark.unit

SCHEMA = """
CREATE TABLE sticker_packs (
    id INTEGER PRIMARY KEY,
    pack_id INTEGER,
    pack_type TEXT,
    server_id INTEGER,
    created_by INTEGER,
    updated_at INTEGER
);
CREATE TABLE sticker_stickers (
    id INTEGER PRIMARY KEY,
    pack_id INTEGER NOT NULL,
    url TEXT
);
CREATE TABLE sticker_usage (
    id INTEGER PRIMARY KEY,
    sticker_id INTEGER NOT NULL,
    message_id INTEGER
);
"""


class _DB:
    """SQLite double with real transaction control (production parity)."""

    def __init__(self, fail_on_pack_delete=False, fail_on_pack_update=False):
        self.conn = sqlite3.connect(":memory:", isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.fail_on_pack_delete = fail_on_pack_delete
        self.fail_on_pack_update = fail_on_pack_update

    def execute(self, sql, params=(), **kwargs):
        sql = " ".join(sql.split())
        if self.fail_on_pack_delete and sql.startswith("DELETE FROM sticker_packs"):
            raise sqlite3.OperationalError("simulated pack DELETE failure")
        if self.fail_on_pack_update and sql.startswith("UPDATE sticker_packs"):
            raise sqlite3.OperationalError("simulated pack UPDATE failure")
        return self.conn.execute(sql, tuple(params))

    def fetch_all(self, sql, params=()):
        return [
            dict(r)
            for r in self.conn.execute(" ".join(sql.split()), tuple(params)).fetchall()
        ]

    def fetch_one(self, sql, params=()):
        r = self.conn.execute(" ".join(sql.split()), tuple(params)).fetchone()
        return dict(r) if r is not None else None

    def begin_transaction(self):
        self.conn.execute("BEGIN")

    def commit(self):
        self.conn.commit()

    def rollback(self):
        self.conn.rollback()

    def count(self, table, where):
        return self.conn.execute(
            "SELECT COUNT(*) FROM %s WHERE %s" % (table, where)
        ).fetchone()[0]


def _seed(db):
    db.execute(
        "INSERT INTO sticker_packs (id, pack_type, server_id, created_by, updated_at) "
        "VALUES (1, 'personal', NULL, 7, 100)",
        (),
    )
    for sid in (10, 11):
        db.execute(
            "INSERT INTO sticker_stickers (id, pack_id, url) VALUES (?, 1, ?)",
            (sid, "https://example.test/%d.png" % sid),
        )


def _mgr(db, *, pack=None, sticker=None):
    cache = SimpleNamespace(
        invalidate_pack=lambda pid: None,
        invalidate_sticker=lambda sid: None,
    )
    return SimpleNamespace(
        _db=db,
        get_pack=lambda pid, uid: pack,
        get_sticker=lambda sid: sticker,
        _check_server_permission=lambda uid, sid: True,
        _user_owns_pack=lambda uid, p: True,
        _sticker_pack_id_cache=lambda: cache,
        _purge_sticker_media=lambda uid, url: None,
        _get_timestamp=lambda: 999,
    )


def test_delete_pack_rolls_back_sticker_rows_on_pack_delete_failure():
    db = _DB(fail_on_pack_delete=True)
    _seed(db)
    mgr = _mgr(db, pack=SimpleNamespace(id=1, pack_type="personal", server_id=None))
    with pytest.raises(sqlite3.OperationalError):
        StickerManager.delete_pack(mgr, 7, 1)
    # The sticker rows (and their cascaded message usages) must not have been
    # left committed on their own when the pack DELETE failed.
    assert db.count("sticker_stickers", "pack_id = 1") == 2, (
        "sticker rows committed despite failed pack deletion"
    )
    assert db.count("sticker_packs", "id = 1") == 1


def test_delete_pack_success_removes_pack_and_stickers():
    db = _DB()
    _seed(db)
    mgr = _mgr(db, pack=SimpleNamespace(id=1, pack_type="personal", server_id=None))
    assert StickerManager.delete_pack(mgr, 7, 1) is True
    assert db.count("sticker_stickers", "pack_id = 1") == 0
    assert db.count("sticker_packs", "id = 1") == 0


def test_delete_sticker_rolls_back_row_on_pack_update_failure():
    db = _DB(fail_on_pack_update=True)
    _seed(db)
    pack = SimpleNamespace(id=1, pack_type="personal", server_id=None)
    sticker = SimpleNamespace(id=10, pack_id=1, url="https://example.test/10.png")
    mgr = _mgr(db, pack=pack, sticker=sticker)
    with pytest.raises(sqlite3.OperationalError):
        StickerManager.delete_sticker(mgr, 7, 10)
    assert db.count("sticker_stickers", "id = 10") == 1, (
        "sticker row committed despite failed parent-pack timestamp write"
    )


def test_delete_sticker_success_removes_row_and_stamps_pack():
    db = _DB()
    _seed(db)
    pack = SimpleNamespace(id=1, pack_type="personal", server_id=None)
    sticker = SimpleNamespace(id=10, pack_id=1, url="https://example.test/10.png")
    mgr = _mgr(db, pack=pack, sticker=sticker)
    assert StickerManager.delete_sticker(mgr, 7, 10) is True
    assert db.count("sticker_stickers", "id = 10") == 0
    assert (
        db.fetch_one("SELECT updated_at FROM sticker_packs WHERE id = 1")["updated_at"]
        == 999
    )
