"""Bulk feature-setting writes are batched instead of one statement per key.

``set_feature_settings_bulk`` used to call ``set_feature_setting`` for every
key, issuing an UPDATE (plus an INSERT on a miss) per override. A panel saving
N overrides therefore paid O(N) writes. The batch now issues one
``execute_many`` upsert for all non-null values and one scoped DELETE for the
cleared keys. These tests pin statement counts and stored values; the route
still owns validation and the single request-level audit event.
"""

from src.core.artifacts import repository


class _CountingDB:
    """Delegate to the real DB while recording write statement shapes."""

    def __init__(self, inner):
        self._inner = inner
        self.executes = []
        self.batch_writes = []

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def execute(self, sql, params=()):
        normalized = " ".join(str(sql).split())
        verb = normalized.split(" ", 1)[0].upper()
        self.executes.append((verb, normalized, tuple(params)))
        return self._inner.execute(sql, params)

    def execute_many(self, sql, params_list):
        normalized = " ".join(str(sql).split())
        self.batch_writes.append((normalized, [tuple(p) for p in params_list]))
        return self._inner.execute_many(sql, params_list)


def test_bulk_write_is_one_upsert_plus_one_delete(db):
    server_id, feature = 7701, "whiteboard"
    repository.set_feature_settings_bulk(db, server_id, feature, {"theme": "dark"})

    counted = _CountingDB(db)
    result = repository.set_feature_settings_bulk(
        counted,
        server_id,
        feature,
        {"theme": "light", "max_users": "10", "legacy": None},
    )

    assert result == {"max_users": "10", "theme": "light"}
    assert len(counted.batch_writes) == 1
    sql, rows = counted.batch_writes[0]
    assert sql.startswith("INSERT INTO server_artifact_feature_settings")
    assert "ON CONFLICT (server_id, feature, setting_key) DO UPDATE" in sql
    assert len(rows) == 2
    assert all(len(row) == 6 and row[0] == server_id and row[1] == feature for row in rows)
    assert {row[2] for row in rows} == {"theme", "max_users"}

    deletes = [s for verb, s, _ in counted.executes if verb == "DELETE"]
    assert len(deletes) == 1
    assert "setting_key IN (?)" in deletes[0]
    assert "server_id = ? AND feature = ?" in deletes[0]
    # No per-key UPDATE/INSERT statements survive in the batch path.
    assert not [v for v, _, _ in counted.executes if v in ("UPDATE", "INSERT")]


def test_bulk_write_preserves_existing_identity_and_values(db):
    server_id, feature = 7702, "whiteboard"
    repository.set_feature_settings_bulk(
        db, server_id, feature, {"theme": "dark", "unused": "x"}
    )
    select = (
        "SELECT setting_key, id, created_at FROM server_artifact_feature_settings "
        "WHERE server_id = ? AND feature = ?"
    )
    before = {r["setting_key"]: r for r in db.fetch_all(select, (server_id, feature))}

    result = repository.set_feature_settings_bulk(
        db, server_id, feature, {"theme": "light", "unused": None}
    )

    assert result == {"theme": "light"}
    after = {r["setting_key"]: r for r in db.fetch_all(select, (server_id, feature))}
    assert after["theme"]["id"] == before["theme"]["id"]
    assert after["theme"]["created_at"] == before["theme"]["created_at"]
    assert "unused" not in after


def test_bulk_write_stays_scoped_to_server_and_feature(db):
    repository.set_feature_settings_bulk(db, 7799, "whiteboard", {"theme": "other"})
    repository.set_feature_settings_bulk(db, 7703, "whiteboard", {"theme": "own"})
    result = repository.set_feature_settings_bulk(
        db, 7703, "whiteboard", {"theme": "new"}
    )

    assert result == {"theme": "new"}
    assert repository.get_feature_settings(db, 7799, "whiteboard") == {
        "theme": "other"
    }
    assert repository.get_feature_settings(db, 7703, "whiteboard") == {
        "theme": "new"
    }


def test_bulk_write_with_no_non_null_values_issues_no_upsert(db):
    repository.set_feature_settings_bulk(db, 7704, "whiteboard", {"a": "1"})
    counted = _CountingDB(db)
    result = repository.set_feature_settings_bulk(
        counted, 7704, "whiteboard", {"a": None}
    )

    assert result == {}
    assert counted.batch_writes == []
    assert len([v for v, _, _ in counted.executes if v == "DELETE"]) == 1
