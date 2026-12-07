"""
Tests for migration 032: ``pres_custom_status.emoji``.

Covers the additive ALTER (idempotent on fresh installations that already
carry the column from the module schema), preservation of existing custom
status rows, and the ``down`` rollback.
"""

import importlib.util
from pathlib import Path


def _load_migration():
    path = Path("src/core/migrations/migrations/032_custom_status_emoji.py")
    spec = importlib.util.spec_from_file_location(
        "migration_032_custom_status_emoji", path
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _columns(db):
    return {
        row["name"] for row in db.fetch_all("PRAGMA table_info(pres_custom_status)")
    }


def _insert_status(db, user_id, text, emoji=None):
    if emoji is None:
        db.execute(
            "INSERT INTO pres_custom_status (user_id, text, expires_at, created_at) "
            "VALUES (?, ?, NULL, 1)",
            (user_id, text),
        )
    else:
        db.execute(
            "INSERT INTO pres_custom_status (user_id, text, emoji, expires_at, created_at) "
            "VALUES (?, ?, ?, NULL, 1)",
            (user_id, text, emoji),
        )


def test_032_up_adds_column_and_keeps_existing_statuses(db):
    migration = _load_migration()
    # Simulate a pre-032 database: the module schema has the column but an
    # install created before it existed does not.
    db.execute("ALTER TABLE pres_custom_status DROP COLUMN emoji")
    _insert_status(db, 424201, "Working")

    migration.up(db)

    assert "emoji" in _columns(db)
    row = db.fetch_one(
        "SELECT text, emoji FROM pres_custom_status WHERE user_id = ?", (424201,)
    )
    assert row["text"] == "Working"
    assert row["emoji"] is None


def test_032_up_is_idempotent_on_fresh_schema(db):
    migration = _load_migration()
    # The test template DB already has the column from the module schema; the
    # guarded ALTER must be a no-op and a second run must also be safe.
    migration.up(db)
    migration.up(db)
    assert "emoji" in _columns(db)


def test_032_up_keeps_the_column_usable_for_emoji_statuses(db):
    migration = _load_migration()
    db.execute("ALTER TABLE pres_custom_status DROP COLUMN emoji")

    migration.up(db)
    _insert_status(db, 424202, "Coding", "💻")

    row = db.fetch_one(
        "SELECT text, emoji FROM pres_custom_status WHERE user_id = ?", (424202,)
    )
    assert row["text"] == "Coding"
    assert row["emoji"] == "💻"


def test_032_down_drops_column_and_up_restores_it(db):
    migration = _load_migration()

    migration.down(db)
    assert "emoji" not in _columns(db)

    migration.up(db)
    assert "emoji" in _columns(db)
