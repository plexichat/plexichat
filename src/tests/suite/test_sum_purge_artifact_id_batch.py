"""Regression: PlexiSum bulk purge resolves workbook artifact ids in bulk.

``SumManagerAdmin._purge_workbook_rows`` used to issue
``SELECT artifact_id FROM sum_workbooks WHERE id = ?`` once per workbook while
purging a user's workbooks (and their linked artifacts) -- an N+1 on the same
table. The lookup now runs as bounded ``IN`` chunks inside the same transaction,
so the number of reads is bounded by ``ceil(N / chunk)`` instead of N.
"""

import contextlib

import pytest

from src.core.suite.sum.manager_admin import (
    SumManagerAdmin,
    _PURGE_ARTIFACT_LOOKUP_CHUNK,
)


class _Cursor:
    rowcount = 1

    def close(self):
        pass


class _CountingDB:
    def __init__(self, workbook_ids, artifact_by_id):
        self._workbook_ids = list(workbook_ids)
        self._artifact_by_id = dict(artifact_by_id)
        self.transaction_depth = 0
        self.in_transaction = False
        self.committed = False
        self.per_item_artifact_queries = []
        self.bulk_artifact_queries = []
        self.executes = []

    def fetch_all(self, sql, params=()):
        s = " ".join(sql.split())
        if "FROM sum_revision_blobs WHERE workbook_id" in s:
            return []
        if "FROM sum_snapshots WHERE workbook_id" in s:
            return []
        if "FROM sum_workbooks WHERE id IN" in s:
            self.bulk_artifact_queries.append(tuple(params))
            return [
                {"id": wid, "artifact_id": self._artifact_by_id.get(wid)}
                for wid in params
            ]
        return []

    def fetch_one(self, sql, params=()):
        s = " ".join(sql.split())
        if "SELECT artifact_id FROM sum_workbooks WHERE id" in s:
            self.per_item_artifact_queries.append(tuple(params))
            return {"artifact_id": self._artifact_by_id.get(params[0])}
        return None

    def execute(self, sql, params=()):
        self.executes.append((" ".join(sql.split()), tuple(params)))
        return _Cursor()

    def begin_transaction(self):
        self.in_transaction = True

    def commit(self):
        self.in_transaction = False
        self.committed = True

    def rollback(self):
        self.in_transaction = False


class _Harness(SumManagerAdmin):
    def __init__(self, db):
        self._db = db
        self._blob = None

    @staticmethod
    def _session_lock(workbook_id):
        return contextlib.nullcontext()

    def _drop_session(self, workbook_id):
        return None


def _rows(db, *, with_artifact_id=True):
    rows = []
    for wid in db._workbook_ids:
        row = {"id": wid, "blob_path": None}
        if with_artifact_id:
            row["artifact_id"] = db._artifact_by_id.get(wid)
        rows.append(row)
    return rows


def _deleted_artifact_ids(db):
    return {
        int(params[0])
        for sql, params in db.executes
        if sql == "DELETE FROM artifacts WHERE id = ?"
    }


@pytest.mark.unit
def test_bulk_purge_does_not_probe_artifact_id_per_workbook():
    ids = [1000 + i for i in range(6)]
    artifacts = {wid: 9000 + wid for wid in ids}
    db = _CountingDB(ids, artifacts)
    _Harness(db)._purge_workbook_rows(_rows(db), purge_artifacts=True)

    # Before the fix: one SELECT artifact_id ... WHERE id = ? per workbook.
    assert db.per_item_artifact_queries == []
    assert len(db.bulk_artifact_queries) == 1
    assert set(db.bulk_artifact_queries[0]) == set(ids)
    assert _deleted_artifact_ids(db) == set(artifacts.values())
    assert db.committed is True


@pytest.mark.unit
def test_artifact_id_lookups_are_bounded_in_chunks():
    ids = list(range(20000, 21200))  # 1200 -> 500 + 500 + 200
    artifacts = {wid: 900000 + wid for wid in ids}
    db = _CountingDB(ids, artifacts)
    _Harness(db)._purge_workbook_rows(_rows(db), purge_artifacts=True)

    assert db.per_item_artifact_queries == []
    assert len(db.bulk_artifact_queries) == 3
    for call in db.bulk_artifact_queries:
        assert 1 <= len(call) <= _PURGE_ARTIFACT_LOOKUP_CHUNK
    assert {wid for call in db.bulk_artifact_queries for wid in call} == set(ids)
    assert _deleted_artifact_ids(db) == set(artifacts.values())


@pytest.mark.unit
def test_lookup_uses_db_state_not_stale_passed_row():
    """The bulk read stays authoritative even when rows omit artifact_id."""
    ids = [5000, 5001]
    artifacts = {5000: 7000, 5001: 7001}
    db = _CountingDB(ids, artifacts)
    _Harness(db)._purge_workbook_rows(
        _rows(db, with_artifact_id=False), purge_artifacts=True
    )

    assert db.per_item_artifact_queries == []
    assert len(db.bulk_artifact_queries) == 1
    assert _deleted_artifact_ids(db) == set(artifacts.values())
