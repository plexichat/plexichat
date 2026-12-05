"""Per-request timestamp must be read once when fanning out thumbnail rows."""

import pytest

from src.core.media.manager import MediaManager


class _StubStorage:
    def store(self, data, path, content_type):
        pass


class _RecordingDB:
    def __init__(self):
        self.inserts = []

    def execute(self, query, params=(), auto_commit=True):
        self.inserts.append((query, params))

        class _Cursor:
            rowcount = 1

            def close(self):
                pass

        return _Cursor()


class _StubProcessor:
    def create_thumbnails(self, image_data, sizes):
        return {size: (b"thumb", 8, 8) for size in sizes}


def _make_manager(db):
    manager = MediaManager.__new__(MediaManager)
    manager._db = db
    manager._storage = _StubStorage()
    return manager


@pytest.mark.media
def test_thumbnail_fanout_reads_clock_once():
    """Creating N thumbnail rows must not call the clock once per row.

    ``created_at`` on every thumbnail produced by a single image upload may
    legitimately share one request timestamp.  The old background fan-out
    re-read the clock for each generated row, so the number of reads scaled
    with the size count for no semantic gain.
    """
    db = _RecordingDB()
    manager = _make_manager(db)
    ids = iter(range(1, 100))
    manager._generate_id = lambda: next(ids)

    original = MediaManager._get_timestamp
    clock_reads = []

    def counting_get_timestamp(self):
        clock_reads.append(1)
        return original(self)

    sizes = [64, 128, 256, 512]
    with pytest.MonkeyPatch.context() as monkeypatch:
        monkeypatch.setattr(
            manager, "_get_timestamp", counting_get_timestamp.__get__(manager)
        )
        manager._do_generate_thumbnails(4242, b"img", sizes, _StubProcessor())

    assert len(db.inserts) == len(sizes)
    assert len(clock_reads) == 1, (
        "thumbnail fan-out must read the clock once per request, "
        f"got {len(clock_reads)} reads for {len(db.inserts)} rows"
    )
