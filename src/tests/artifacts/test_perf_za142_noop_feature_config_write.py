"""PERF-ZA142: an identical server feature-config save is a no-op.

``set_feature_setting`` used to run an unconditional UPDATE (bumping
``updated_at``) on every admin re-save even when the stored value was
identical. The admin feature-settings endpoint calls it once per key, so a
panel that re-submits the same config on each load/retry rewrote every row on
every request. These tests bound that repeated-identical persist work with
scalar assertions: SQL statement counts and stored values.
"""

from unittest.mock import patch

from src.core.artifacts import repository

_TABLE = "server_artifact_feature_settings"


def _count_writes(db):
    """Count write statements against the feature-settings table."""
    real_execute = db.execute
    statements = []

    def counting(sql, params=()):
        normalized = " ".join(str(sql).split())
        if _TABLE in normalized:
            verb = normalized.split(" ", 1)[0].upper()
            if verb in ("UPDATE", "INSERT", "DELETE"):
                statements.append((verb, tuple(params)))
        return real_execute(sql, params)

    return patch.object(db, "execute", side_effect=counting), statements


def test_identical_resave_skips_write(db):
    repository.set_feature_setting(db, 700, "whiteboard", "max_users", "10")

    patcher, statements = _count_writes(db)
    with patcher:
        repository.set_feature_setting(db, 700, "whiteboard", "max_users", "10")

    assert statements == [], "identical re-save must not rewrite the row"
    assert repository.get_feature_settings(db, 700, "whiteboard") == {"max_users": "10"}


def test_identical_bulk_resave_skips_all_writes(db):
    repository.set_feature_settings_bulk(
        db, 701, "whiteboard", {"theme": "dark", "max_users": "10"}
    )

    patcher, statements = _count_writes(db)
    with patcher:
        result = repository.set_feature_settings_bulk(
            db, 701, "whiteboard", {"theme": "dark", "max_users": "10"}
        )

    assert statements == [], "identical bulk re-save must not rewrite any row"
    assert result == {"max_users": "10", "theme": "dark"}


def test_changed_setting_still_writes_once(db):
    """Non-vacuity: a real change still persists exactly once."""
    repository.set_feature_setting(db, 702, "whiteboard", "max_users", "10")

    patcher, statements = _count_writes(db)
    with patcher:
        repository.set_feature_setting(db, 702, "whiteboard", "max_users", "25")

    assert [verb for verb, _ in statements] == ["UPDATE"]
    assert repository.get_feature_settings(db, 702, "whiteboard") == {"max_users": "25"}


def test_new_setting_still_inserts(db):
    """Non-vacuity: a brand-new key still takes the INSERT path."""
    patcher, statements = _count_writes(db)
    with patcher:
        repository.set_feature_setting(db, 703, "whiteboard", "theme", "dark")

    verbs = [verb for verb, _ in statements]
    assert "INSERT" in verbs
    assert repository.get_feature_settings(db, 703, "whiteboard") == {"theme": "dark"}
