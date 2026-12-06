"""PERF-6r6: retention backfill batches per-server override lookups.

``_apply_retention_windows`` used to call ``resolve_retention_days`` for every
artifact whose retention policy had no explicit ``days``. With per-server
overrides enabled that issued one ``server_artifact_settings`` SELECT per
distinct server (an N+1 on a cleanup cycle). The backfill now primes all
overrides in bounded ``IN (?, ...)`` chunks and the per-item resolver is a dict
hit. Scalar/attribute assertions only; no DOM, no network.
"""

from __future__ import annotations

import time

from src.core.artifacts import retention

_CONFIG = {
    "allow_per_server_override": True,
    "default_retention_days": 3,
}


def _seed(db, count):
    now = int(time.time() * 1000)
    server_ids = [700_000 + i for i in range(count)]
    for i, sid in enumerate(server_ids):
        db.execute(
            "INSERT INTO server_artifact_settings "
            "(server_id, retention_days, created_at, updated_at) "
            "VALUES (?, ?, ?, ?)",
            (sid, 10 + i, now, now),
        )
        db.execute(
            "INSERT INTO artifacts "
            "(id, author_id, artifact_type, title, status, created_at, updated_at, "
            " server_id, retention_policy, expires_at) "
            "VALUES (?, 1, 'upload', 't', 'completed', ?, ?, ?, '{}', NULL)",
            (600_000 + i, now, now, sid),
        )
    return server_ids


class _CountingDb:
    """Pass-through wrapper counting server_artifact_settings reads."""

    def __init__(self, db):
        self._db = db
        self.queries = []

    def fetch_all(self, sql, params=None):
        if "server_artifact_settings" in sql:
            self.queries.append(("all", sql, tuple(params or ())))
        return self._db.fetch_all(sql, params)

    def fetch_one(self, sql, params=None):
        if "server_artifact_settings" in sql:
            self.queries.append(("one", sql, tuple(params or ())))
        return self._db.fetch_one(sql, params)

    def execute(self, sql, params=None):
        return self._db.execute(sql, params)

    def execute_many(self, sql, params):
        return self._db.execute_many(sql, params)


def test_apply_retention_windows_batches_server_overrides(db):
    count = 12
    server_ids = _seed(db, count)
    counted = _CountingDb(db)

    updated = retention._apply_retention_windows(counted, _CONFIG)

    assert updated == count
    # One bulk read with an IN clause, not twelve per-server SELECTs.
    assert len(counted.queries) == 1
    kind, sql, params = counted.queries[0]
    assert kind == "all"
    assert " IN (" in sql
    assert set(params) == set(server_ids)
    # The per-server override values were actually applied.
    for i, sid in enumerate(server_ids):
        row = db.fetch_one(
            "SELECT expires_at, created_at FROM artifacts WHERE server_id = ?",
            (sid,),
        )
        assert row["expires_at"] == row["created_at"] + (10 + i) * 86_400_000


class _ExtraRowDb(_CountingDb):
    """Inject one unrequested row to prove the bulk loader filters it out."""

    def fetch_all(self, sql, params=None):
        rows = list(super().fetch_all(sql, params))
        if "server_artifact_settings" in sql:
            rows.append({"server_id": 888888, "retention_days": 999})
        return rows


def test_load_retention_overrides_chunks_and_drops_unrequested(db):
    from src.core.artifacts.retention import (
        _MISSING,
        _NO_RETENTION_OVERRIDE,
        _load_retention_overrides,
    )

    ids = list(range(1, 504))  # 503 ids -> chunks of 500 and 3
    for sid in ids:
        db.execute(
            "INSERT INTO server_artifact_settings "
            "(server_id, retention_days, created_at, updated_at) "
            "VALUES (?, ?, 0, 0)",
            (sid, sid + 1),
        )
    counted = _ExtraRowDb(db)
    overrides = _load_retention_overrides(ids, _CONFIG, counted)

    assert len(counted.queries) == 2
    assert counted.queries[0][1].count("?") == 500
    assert counted.queries[1][1].count("?") == 3
    assert all(" IN (" in q[1] for q in counted.queries)
    assert overrides[1] == 2
    assert overrides[500] == 501
    assert overrides[503] == 504
    assert overrides.get(888888, _MISSING) is _MISSING  # unrequested row dropped

    # A covered server with no override row is explicitly marked, so the
    # resolver falls through to the global default without a per-item read.
    empty = _load_retention_overrides([999_999], _CONFIG, counted)
    assert empty[999_999] is _NO_RETENTION_OVERRIDE
