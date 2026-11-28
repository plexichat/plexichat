"""Bounded IN-clause fan-out for the media filename batch lookup.

``get_files_by_filenames`` used to build one ``WHERE filename IN (?, ?, ...)``
statement for the whole caller-supplied list. A message page with thousands of
attachments could therefore exceed the backend bind-variable ceiling and the
whole lookup failed. The lookup now issues bounded chunks, and any chunk failure
falls back to the per-file read path for the entire input so no attachment is
dropped.

Run with: pytest src/tests/media/test_media_filename_batch_chunk_bounds.py -q
"""

import pytest

_CHUNK = 500


class _CountingFileDB:
    def __init__(self, rows_by_filename, fail_on_chunk=None):
        self._rows = rows_by_filename
        self._fail_on_chunk = fail_on_chunk
        self.bulk_calls = []  # (placeholder_count, params tuple)
        self.single_calls = []  # filename

    def fetch_all(self, query, params=()):
        n = query.count("?")
        self.bulk_calls.append((n, tuple(params)))
        if (
            self._fail_on_chunk is not None
            and len(self.bulk_calls) == self._fail_on_chunk
        ):
            raise RuntimeError("simulated backend parameter limit")
        return [self._rows[name] for name in params if name in self._rows]

    def fetch_one(self, query, params=()):
        name = params[0] if params else None
        self.single_calls.append(name)
        return self._rows.get(name)


def _row(i, name):
    return (
        i,
        name,
        name,
        "image/png",
        1,
        "image",
        "local",
        "p/" + name,
        "sum" + str(i),
        7,
        1000,
        "{}",
        "clean",
        None,
        0,
        None,
    )


class _StubStorage:
    def get_url(self, path):
        return "/media/" + path

    def delete(self, path):
        return True


def _make_manager(db):
    from src.core.media.manager import MediaManager

    m = MediaManager.__new__(MediaManager)
    m._db = db
    m._messaging = None
    m._config = {"storage_backend": "local"}
    m._storage = _StubStorage()
    m._db_storage = None
    return m


@pytest.mark.media
def test_filename_batch_is_chunked_and_complete():
    names = ["f%d.png" % i for i in range(1201)]
    rows = {name: _row(i, name) for i, name in enumerate(names)}
    db = _CountingFileDB(rows)
    result = _make_manager(db).get_files_by_filenames(names)

    assert len(db.bulk_calls) == 3
    assert [n for n, _ in db.bulk_calls] == [_CHUNK, _CHUNK, 201]
    assert all(n <= _CHUNK for n, _ in db.bulk_calls)
    assert len(result) == 1201
    assert not db.single_calls
    assert result["f1200.png"].id == 1200


@pytest.mark.media
def test_filename_batch_falls_back_to_all_single_reads_on_chunk_failure():
    names = ["g%d.png" % i for i in range(1100)]
    rows = {name: _row(i, name) for i, name in enumerate(names)}
    db = _CountingFileDB(rows, fail_on_chunk=2)
    result = _make_manager(db).get_files_by_filenames(names)

    # 1100 ids -> three chunks; chunk 2 failed, so every id is retried singly.
    assert len(db.bulk_calls) == 2
    assert len(db.single_calls) == 1100
    assert set(db.single_calls) == set(names)
    assert len(result) == 1100
    assert result["g1099.png"].id == 1099
