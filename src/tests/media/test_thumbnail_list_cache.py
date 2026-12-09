"""``get_thumbnails`` must serve repeats from a bounded in-process cache.

The listing used to run a SELECT plus one ``get_url`` per row on every
call. A file's thumbnail set only grows via this process's insert paths,
which now invalidate the entry; a short TTL bounds peer-node staleness.
"""

import pytest

from src.core.media.manager import MediaManager
from src.core.media.models import MediaType

SIZES = [64, 128, 256, 512]


class _StubStorage:
    def __init__(self):
        self.url_calls = 0

    def get_url(self, path):
        self.url_calls += 1
        return f"/media/{path}"


class _StubDB:
    """Mutable thumbnail rows keyed by file_id, counting reads."""

    def __init__(self):
        self.rows = {
            4242: [
                {"size": size, "storage_path": f"thumbnails/4242/{size}.jpg"}
                for size in SIZES
            ]
        }
        self.fetch_all_calls = 0
        self.fetch_one_calls = 0
        self.batches = []

    def fetch_all(self, query, params=()):
        self.fetch_all_calls += 1
        assert "SELECT *" not in query, "listing must select only needed columns"
        file_id = params[0]
        return [dict(row) for row in self.rows.get(file_id, [])]

    def fetch_one(self, query, params=()):
        self.fetch_one_calls += 1
        file_id, size = params
        for row in self.rows.get(file_id, []):
            if row["size"] == size:
                return dict(row)
        return None

    def execute_many(self, query, params_list, auto_commit=True):
        params_list = list(params_list)
        self.batches.append(params_list)
        for row in params_list:
            self.rows.setdefault(row[1], []).append(
                {"size": row[2], "storage_path": row[5]}
            )

    def execute(self, query, params=(), auto_commit=True):
        pass


class _FakeFile:
    media_type = MediaType.IMAGE
    storage_path = "originals/4242.jpg"


def _make_manager(db=None):
    manager = MediaManager.__new__(MediaManager)
    manager._db = db or _StubDB()
    manager._storage = _StubStorage()
    manager._config = {}
    manager._image_processor = object()
    manager.get_file = lambda file_id: _FakeFile()
    return manager


@pytest.mark.media
def test_get_thumbnails_caches_after_first_read():
    manager = _make_manager()

    first = manager.get_thumbnails(4242)
    second = manager.get_thumbnails(4242)

    assert first == second
    assert set(first) == set(SIZES)
    assert manager._db.fetch_all_calls == 1
    assert manager._storage.url_calls == len(SIZES), "urls resolved once, then cached"


@pytest.mark.media
def test_get_thumbnails_returns_copy_not_cache_alias():
    manager = _make_manager()

    first = manager.get_thumbnails(4242)
    first[64] = "poisoned"
    first.clear()

    assert set(manager.get_thumbnails(4242)) == set(SIZES)
    assert manager._db.fetch_all_calls == 1


@pytest.mark.media
def test_batched_insert_invalidates_cached_listing():
    manager = _make_manager()
    manager._db.rows[4242] = manager._db.rows[4242][:2]
    assert set(manager.get_thumbnails(4242)) == {64, 128}

    manager._insert_thumbnail_rows(
        [(99, 4242, 256, 8, 8, "thumbnails/4242/256.jpg", 1700000000000)]
    )

    assert set(manager.get_thumbnails(4242)) == {64, 128, 256}
    assert manager._db.fetch_all_calls == 2


@pytest.mark.media
def test_create_thumbnail_existing_size_served_from_cache():
    manager = _make_manager()
    manager.get_thumbnails(4242)  # warm the listing cache

    url = manager.create_thumbnail(4242, 128)

    assert url == "/media/thumbnails/4242/128.jpg"
    assert manager._db.fetch_one_calls == 0, "cached size needs no existence query"


@pytest.mark.media
def test_thumbnail_listing_cache_expires_and_is_bounded():
    manager = _make_manager()
    now = [1000.0]
    manager.__dict__["_thumbnail_url_cache_clock"] = lambda: now[0]

    manager.get_thumbnails(4242)
    now[0] += 31.0  # past the 30s TTL
    manager.get_thumbnails(4242)
    assert manager._db.fetch_all_calls == 2

    for file_id in range(5000, 5300):
        manager._cache_thumbnail_urls(file_id, {64: "/media/x.jpg"})
    cache, _lock, _clock = manager._thumbnail_cache_state()
    assert len(cache) <= 256
