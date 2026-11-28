"""Reindex stale purge must batch deletes, not issue one write per row.

``reindex_all`` used to call ``remove_from_index`` for every stale id: one
backend DELETE plus one ``search_message_index`` DELETE (and a result-cache
clear) each. This pins the chunked path added on top of the batched-upsert
work: one batched backend removal, one bounded execute_many per bookkeeping
chunk, and a single cache invalidation.
"""

import pytest

from src.core.search.indexer.postgres import PostgresIndexer
from src.core.search.manager.message_indexing import MessageIndexingMixin

pytestmark = [pytest.mark.unit, pytest.mark.search]


class _RecordingDB:
    def __init__(self, fail_many=False):
        self.executes = []
        self.execute_manies = []
        self.fail_many = fail_many

    def execute(self, query, params=None, auto_commit=True):
        self.executes.append((query, params))

    def execute_many(self, query, params_list, auto_commit=True):
        self.execute_manies.append((query, list(params_list)))
        if self.fail_many:
            raise RuntimeError("simulated batch failure")


class _SpyIndexer:
    def __init__(self, supports_batch=True):
        self.batch_calls = []
        self.single_calls = []
        if not supports_batch:
            self.remove_messages_batch = None

    def remove_message(self, mid):
        self.single_calls.append(mid)
        return True

    def remove_messages_batch(self, ids):
        self.batch_calls.append(list(ids))


class _Mgr(MessageIndexingMixin):
    def __init__(self, db, indexer, batch_size=100):
        self._db = db
        self._indexer = indexer
        self._config = {"batch_size": batch_size}
        self.invalidations = 0

    def _invalidate_message_result_caches(self):
        self.invalidations += 1


def _stale(ids):
    return [{"message_id": i} for i in ids]


def test_stale_purge_is_chunked_not_per_row():
    db, idx = _RecordingDB(), _SpyIndexer()
    mgr = _Mgr(db, idx, batch_size=2)

    assert mgr._purge_stale_index_rows(_stale([1, 2, 3, 4, 5])) == 5
    assert idx.batch_calls == [[1, 2, 3, 4, 5]]
    assert idx.single_calls == []
    deletes = [
        c
        for c in db.execute_manies
        if c[0].startswith("DELETE FROM search_message_index")
    ]
    assert len(deletes) == 3
    assert [len(c[1]) for c in deletes] == [2, 2, 1]
    assert [[p[0] for p in c[1]] for c in deletes] == [[1, 2], [3, 4], [5]]
    assert db.executes == []
    assert mgr.invalidations == 1


def test_stale_purge_empty_is_noop():
    db, idx = _RecordingDB(), _SpyIndexer()
    mgr = _Mgr(db, idx)
    assert mgr._purge_stale_index_rows([]) == 0
    assert idx.batch_calls == [] and idx.single_calls == []
    assert db.execute_manies == [] and mgr.invalidations == 0


def test_stale_purge_falls_back_for_indexers_without_batch_api():
    db, idx = _RecordingDB(), _SpyIndexer(supports_batch=False)
    mgr = _Mgr(db, idx, batch_size=10)
    assert mgr._purge_stale_index_rows(_stale([7, 8])) == 2
    assert idx.single_calls == [7, 8]
    assert idx.batch_calls == []
    assert len(db.execute_manies) == 1


def test_postgres_batch_removal_is_chunked():
    db = _RecordingDB()
    indexer = PostgresIndexer(db)
    indexer._initialized = True
    indexer.config.batch_size = 2

    indexer.remove_messages_batch([1, 2, 3, 4, 5])

    assert db.executes == []
    assert len(db.execute_manies) == 3
    assert all(
        c[0].startswith("DELETE FROM search_messages") for c in db.execute_manies
    )
    assert [[p[0] for p in c[1]] for c in db.execute_manies] == [[1, 2], [3, 4], [5]]


def test_postgres_batch_removal_empty_is_noop():
    db = _RecordingDB()
    indexer = PostgresIndexer(db)
    indexer._initialized = True
    indexer.remove_messages_batch([])
    assert db.executes == [] and db.execute_manies == []


def test_postgres_batch_removal_falls_back_on_error():
    db = _RecordingDB(fail_many=True)
    indexer = PostgresIndexer(db)
    indexer._initialized = True
    indexer.config.batch_size = 2
    indexer.remove_messages_batch([1, 2, 3])
    assert len(db.execute_manies) == 2  # attempted chunks, then abandoned
    assert [p[0] for _q, p in db.executes] == [1, 2, 3]
