"""Thumbnail fan-out inserts must batch into one ``execute_many``.

Each size used to autocommit its own INSERT (one commit plus one
query-cache clear per row in the DB layer). The rows of one fan-out share
a file, a timestamp and a request, so they now insert as a single batch;
a batch failure falls back to per-row inserts to keep partial success.
"""

from concurrent.futures import ThreadPoolExecutor

import pytest

from src.core.media.manager import MediaManager

SIZES = [64, 128, 256, 512]


class _StubStorage:
    def store(self, data, path, content_type):
        pass

    def get_url(self, path):
        return f"/media/{path}"


class _StubProcessor:
    def create_thumbnails(self, image_data, sizes):
        return {size: (b"thumb", 8, 8) for size in sizes}


class _BatchDB:
    """Records batched and single inserts separately."""

    def __init__(self, fail_batch=False):
        self.batches = []
        self.inserts = []
        self.fail_batch = fail_batch

    def execute_many(self, query, params_list, auto_commit=True):
        if self.fail_batch:
            raise RuntimeError("batch boom")
        self.batches.append((query, list(params_list)))

    def execute(self, query, params=(), auto_commit=True):
        self.inserts.append((query, params))

        class _Cursor:
            rowcount = 1

            def close(self):
                pass

        return _Cursor()


def _make_manager(db):
    manager = MediaManager.__new__(MediaManager)
    manager._db = db
    manager._storage = _StubStorage()
    manager._config = {}
    manager._image_processor = _StubProcessor()
    ids = iter(range(1, 100))
    manager._generate_id = lambda: next(ids)
    manager._get_timestamp = lambda: 1700000000000
    return manager


@pytest.mark.media
def test_background_thumbnails_single_batch_insert():
    db = _BatchDB()
    manager = _make_manager(db)

    manager._do_generate_thumbnails(4242, b"img", SIZES, _StubProcessor())

    assert db.inserts == [], "fan-out must not autocommit per-row inserts"
    assert len(db.batches) == 1, "fan-out must insert as one batch"
    _query, rows = db.batches[0]
    assert [row[2] for row in rows] == SIZES
    assert all(row[1] == 4242 for row in rows)
    assert all(row[5] == f"thumbnails/4242/{row[2]}.jpg" for row in rows)
    assert len({row[6] for row in rows}) == 1, "rows share one timestamp"


@pytest.mark.media
def test_background_thumbnails_batch_failure_falls_back_per_row():
    db = _BatchDB(fail_batch=True)
    manager = _make_manager(db)

    manager._do_generate_thumbnails(4242, b"img", SIZES, _StubProcessor())

    assert len(db.inserts) == len(SIZES), (
        "a failed batch must retry per row so one bad row cannot lose the fan-out"
    )
    assert [params[2] for _query, params in db.inserts] == SIZES


@pytest.mark.media
def test_sync_thumbnails_single_batch_insert_and_urls():
    db = _BatchDB()
    manager = _make_manager(db)
    manager._executor = ThreadPoolExecutor(max_workers=4)
    try:
        thumbnails = manager._generate_thumbnails(4242, b"img")
    finally:
        manager._executor.shutdown(wait=True)

    assert db.inserts == [], "sync fan-out must not autocommit per-row inserts"
    assert len(db.batches) == 1
    assert set(thumbnails) == set(SIZES)
    assert thumbnails[64] == "/media/thumbnails/4242/64.jpg"
