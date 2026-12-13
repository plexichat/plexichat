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
        self.fail_sizes = set()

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
        if any(row[2] in self.fail_sizes for row in params_list):
            raise RuntimeError("batch boom")
        self.batches.append(params_list)
        for row in params_list:
            self.rows.setdefault(row[1], []).append(
                {"size": row[2], "storage_path": row[5]}
            )

    def execute(self, query, params=(), auto_commit=True):
        # Mirror a single-row thumbnail INSERT so create_thumbnail's new-size
        # path leaves faithful rows behind; other statements are no-ops.
        if (
            "INSERT INTO media_thumbnails" in query
            and len(params) == 7
            and params[2] in self.fail_sizes
        ):
            raise RuntimeError("duplicate thumbnail row")
        if "INSERT INTO media_thumbnails" in query and len(params) == 7:
            self.rows.setdefault(params[1], []).append(
                {"size": params[2], "storage_path": params[5]}
            )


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
def test_batched_insert_patches_warmed_listing_without_requery():
    """Fan-out inserts patch a warmed listing instead of invalidating it.

    Before the fix the next listing re-ran the SELECT plus one ``get_url``
    per row (``fetch_all_calls`` 1 -> 2); only the inserted size needs its
    URL resolved now.
    """
    db = _StubDB()
    db.rows[4242] = db.rows[4242][:2]
    manager = _make_manager(db)
    assert set(manager.get_thumbnails(4242)) == {64, 128}
    url_calls_before = manager._storage.url_calls

    manager._insert_thumbnail_rows(
        [(99, 4242, 256, 8, 8, "thumbnails/4242/256.jpg", 1700000000000)]
    )

    assert set(manager.get_thumbnails(4242)) == {64, 128, 256}
    assert db.fetch_all_calls == 1, "warmed listing patched, not re-queried"
    assert manager._storage.url_calls == url_calls_before + 1


@pytest.mark.media
def test_batched_insert_cold_cache_installs_no_partial_listing():
    """With no warmed entry the fan-out resolves no URLs and installs none.

    A fan-out knows only its own sizes, so installing them as the listing
    would drop sizes it did not regenerate; the next listing populates
    the cache from the DB exactly once.
    """
    db = _StubDB()
    db.rows[7777] = []
    manager = _make_manager(db)

    manager._insert_thumbnail_rows(
        [(99, 7777, 256, 8, 8, "thumbnails/7777/256.jpg", 1700000000000)]
    )

    assert manager._storage.url_calls == 0, "cold insert must not resolve urls"
    assert manager.get_thumbnails(7777) == {256: "/media/thumbnails/7777/256.jpg"}
    assert db.fetch_all_calls == 1


@pytest.mark.media
def test_batched_insert_partial_failure_invalidates_warmed_listing():
    """A failed row (e.g. a peer's duplicate) must not be masked by patching.

    Successful rows could patch the warmed listing, but the failed size
    may already exist in the DB (peer insert) while missing from the
    warmed entry, so the entry is invalidated and the next listing
    re-queries instead of serving a listing that hides that size.
    """
    db = _StubDB()
    db.rows[4242] = db.rows[4242][:2]
    manager = _make_manager(db)
    assert set(manager.get_thumbnails(4242)) == {64, 128}
    db.rows[4242].append(
        {"size": 512, "storage_path": "thumbnails/4242/512.jpg"}
    )  # peer row the warmed listing lacks
    db.fail_sizes = {512}
    fetch_all_before = db.fetch_all_calls

    manager._insert_thumbnail_rows(
        [
            (99, 4242, 256, 8, 8, "thumbnails/4242/256.jpg", 1700000000000),
            (100, 4242, 512, 8, 8, "thumbnails/4242/512.jpg", 1700000000000),
        ]
    )

    assert set(manager.get_thumbnails(4242)) == {64, 128, 256, 512}
    assert db.fetch_all_calls == fetch_all_before + 1, "partial failure re-queries"


@pytest.mark.media
def test_create_thumbnail_existing_size_served_from_cache():
    manager = _make_manager()
    manager.get_thumbnails(4242)  # warm the listing cache

    url = manager.create_thumbnail(4242, 128)

    assert url == "/media/thumbnails/4242/128.jpg"
    assert manager._db.fetch_one_calls == 0, "cached size needs no existence query"


@pytest.mark.media
def test_create_thumbnail_cache_hit_skips_file_probe_but_miss_keeps_it():
    """A cache hit must not pay the ``get_file`` SELECT; a miss still must.

    ``create_thumbnail`` probed the file row (a SELECT *) before the
    listing-cache probe, so every cached hit repeated that query just to
    re-verify a file whose listing was already resolved. The warmed
    listing is the same entry ``get_thumbnails`` serves without a file
    probe (peer-node deletes are bounded by the same 30s TTL, and
    same-node deletes invalidate the entry), so a hit can return after
    the rate-limit check alone. A miss keeps the fresh probe: it gates
    both the existing-row and generate paths on a live IMAGE file.
    """
    db = _StubDB()
    db.rows[4242] = db.rows[4242][:2]
    manager = _make_manager(db)
    manager.get_thumbnails(4242)  # warm {64, 128}
    get_file_calls = []

    def counting_get_file(file_id):
        get_file_calls.append(file_id)
        return _FakeFile()

    manager.get_file = counting_get_file

    assert manager.create_thumbnail(4242, 128) == "/media/thumbnails/4242/128.jpg"
    assert manager.create_thumbnail(4242, 64) == "/media/thumbnails/4242/64.jpg"
    assert get_file_calls == [], "cache hits must not re-probe the file row"
    assert db.fetch_one_calls == 0

    # Miss (peer-inserted row not yet in the warmed listing): the fresh
    # file probe still gates the lookup, exactly once.
    db.rows[4242].append(
        {"size": 256, "storage_path": "thumbnails/4242/256.jpg"}
    )  # peer-node insert
    assert manager.create_thumbnail(4242, 256) == "/media/thumbnails/4242/256.jpg"
    assert get_file_calls == [4242]
    assert db.fetch_one_calls == 1


class _GeneratingStorage(_StubStorage):
    def retrieve(self, path):
        return b"img"

    def store(self, data, path, ctype):
        pass


class _FakeProcessor:
    def create_thumbnail(self, image_data, size):
        return (b"thumb", 8, 8)


def _generating_manager(db):
    manager = _make_manager(db)
    manager._storage = _GeneratingStorage()
    manager._image_processor = _FakeProcessor()
    manager._generate_id = lambda: 999
    manager._get_timestamp = lambda: 1700000000000
    return manager


@pytest.mark.media
def test_create_thumbnail_new_size_patches_warmed_listing():
    """A locally created size joins the warmed listing without a re-query.

    Before the fix the insert path invalidated the entry, so the next
    listing cost one SELECT plus one ``get_url`` per row again.
    """
    db = _StubDB()
    db.rows[4242] = db.rows[4242][:2]
    manager = _generating_manager(db)
    manager.get_thumbnails(4242)  # warm with {64, 128}
    queries_before = (db.fetch_all_calls, manager._storage.url_calls)

    url = manager.create_thumbnail(4242, 256)

    assert url == "/media/thumbnails/4242/256.jpg"
    listing = manager.get_thumbnails(4242)
    assert set(listing) == {64, 128, 256}
    assert listing[256] == url
    assert db.fetch_all_calls == queries_before[0], "listing patched, not re-queried"
    # Only the create path's own url resolution is new; no per-row re-resolve.
    assert manager._storage.url_calls == queries_before[1] + 1


@pytest.mark.media
def test_create_thumbnail_existing_row_patches_warmed_listing():
    """A peer-inserted row found via the existence probe patches the listing.

    Before the fix that probe result was returned but never recorded, so
    every later listing re-queried (and the warmed entry stayed stale
    until TTL expiry on the sizes it did hold).
    """
    db = _StubDB()
    db.rows[4242] = db.rows[4242][:2]
    manager = _make_manager(db)
    manager.get_thumbnails(4242)  # warm with {64, 128}
    db.rows[4242].append(
        {"size": 256, "storage_path": "thumbnails/4242/256.jpg"}
    )  # peer-node insert

    url = manager.create_thumbnail(4242, 256)

    assert url == "/media/thumbnails/4242/256.jpg"
    assert db.fetch_one_calls == 1
    fetch_all_before = db.fetch_all_calls
    listing = manager.get_thumbnails(4242)
    assert set(listing) == {64, 128, 256}
    assert db.fetch_all_calls == fetch_all_before, "patched listing needs no SELECT"
    # And the size is now served from the listing cache itself.
    assert manager.create_thumbnail(4242, 256) == url
    assert db.fetch_one_calls == 1


@pytest.mark.media
def test_soft_delete_invalidates_cached_thumbnail_listing():
    """Same-node deletes must not serve the warmed listing for a full TTL."""
    db = _StubDB()
    manager = _make_manager(db)

    class _OwnedFile(_FakeFile):
        uploaded_by = 7
        filename = "4242.jpg"
        id = 4242
        checksum = None

    manager.get_file = lambda file_id: _OwnedFile()
    assert set(manager.get_thumbnails(4242)) == set(SIZES)  # warm
    fetch_all_before = db.fetch_all_calls

    assert manager.delete_file(7, 4242) is True
    db.rows[4242] = []  # rows gone (cascade) once the delete completes

    assert manager.get_thumbnails(4242) == {}
    assert db.fetch_all_calls == fetch_all_before + 1, "delete must invalidate"


class _ScanDB(_StubDB):
    """Stub DB answering the infected-file handler's lookups."""

    def __init__(self):
        super().__init__()
        self.executed = []

    def execute(self, query, params=(), auto_commit=True):
        self.executed.append((query, params))

    def fetch_one(self, query, params=()):
        if "SELECT filename FROM media_files" in query:
            return {"filename": "4242.jpg"}
        return super().fetch_one(query, params)

    def fetch_all(self, query, params=()):
        if "msg_attachments" in query:
            return []
        return super().fetch_all(query, params)


@pytest.mark.media
def test_infected_soft_delete_invalidates_cached_thumbnail_listing():
    """Quarantining an infected file must drop its warmed thumbnail listing.

    ``_handle_infected_file`` soft-deletes the file and invalidates the
    file-meta cache; without the matching thumbnail invalidation the
    warmed listing kept serving URLs for the quarantined file until TTL.
    """
    db = _ScanDB()
    manager = _make_manager(db)
    manager._invalidate_file_meta = lambda **kwargs: None
    manager._get_timestamp = lambda: 1700000000000
    assert set(manager.get_thumbnails(4242)) == set(SIZES)  # warm
    fetch_all_before = db.fetch_all_calls

    manager._handle_infected_file(4242, 7)
    db.rows[4242] = []  # rows gone (cascade) once the quarantine completes

    assert manager.get_thumbnails(4242) == {}
    assert db.fetch_all_calls == fetch_all_before + 1, "quarantine must invalidate"


@pytest.mark.media
def test_batched_insert_patches_many_sizes_and_files_once_each():
    """A multi-size, multi-file fan-out patches each warmed listing once.

    The per-size patch loop copied the whole listing (and took the cache
    lock) once per inserted size, plus one discarded full copy for the
    warmed check, and rescanned every inserted row for every file.
    Grouping by file with a single batched merge resolves each distinct
    inserted size exactly once -- a repeated size keeps its last row's
    path, matching the sequential patch -- and patches every file in
    the batch without any re-query.
    """
    db = _StubDB()
    db.rows[4242] = db.rows[4242][:2]
    db.rows[7777] = [{"size": 64, "storage_path": "thumbnails/7777/64.jpg"}]
    manager = _make_manager(db)
    manager.get_thumbnails(4242)  # warm {64, 128}
    manager.get_thumbnails(7777)  # warm {64}
    url_before = manager._storage.url_calls
    fetch_before = db.fetch_all_calls

    manager._insert_thumbnail_rows(
        [
            (1, 4242, 256, 8, 8, "thumbnails/4242/256.jpg", 1700000000000),
            (2, 4242, 512, 8, 8, "thumbnails/4242/512.jpg", 1700000000000),
            (3, 4242, 512, 8, 8, "thumbnails/4242/512-alt.jpg", 1700000000001),
            (4, 7777, 128, 8, 8, "thumbnails/7777/128.jpg", 1700000000000),
        ]
    )

    assert set(manager.get_thumbnails(4242)) == {64, 128, 256, 512}
    assert manager.get_thumbnails(4242)[512] == "/media/thumbnails/4242/512-alt.jpg"
    assert set(manager.get_thumbnails(7777)) == {64, 128}
    assert db.fetch_all_calls == fetch_before, "both listings patched, not re-queried"
    # 256 + deduped 512 + 7777's 128: one resolution per distinct size.
    assert manager._storage.url_calls == url_before + 3


class _FanoutProcessor:
    def create_thumbnails(self, image_data, sizes):
        return {size: (b"thumb", 8, 8) for size in sizes}


def _fanout_manager(db):
    from concurrent.futures import ThreadPoolExecutor

    manager = _generating_manager(db)
    manager._image_processor = _FanoutProcessor()
    manager._executor = ThreadPoolExecutor(max_workers=2)
    return manager


@pytest.mark.media
def test_sync_generate_reuses_patch_urls_without_reresolving():
    """The sync fan-out reuses URLs resolved to patch the warmed listing.

    Before: the insert patch resolved one ``get_url`` per size and the
    caller resolved every size again (2K resolutions for K sizes). Now
    the caller reuses the patch resolutions when warm (K total) and
    still resolves exactly K via its fallback when cold.
    """
    # Warmed: patch resolutions are reused, nothing is resolved twice.
    db = _StubDB()
    db.rows[4242] = db.rows[4242][:2]
    manager = _fanout_manager(db)
    try:
        manager.get_thumbnails(4242)  # warm {64, 128}
        url_before = manager._storage.url_calls
        fetch_before = db.fetch_all_calls

        out = manager._generate_thumbnails(4242, b"img")

        assert set(out) == set(SIZES)
        assert out[256] == "/media/thumbnails/4242/256.jpg"
        assert manager._storage.url_calls == url_before + len(SIZES)
        assert set(manager.get_thumbnails(4242)) == {64, 128} | set(SIZES)
        assert db.fetch_all_calls == fetch_before
    finally:
        manager._executor.shutdown(wait=True)

    # Cold: no listing to patch, so the caller fallback resolves K once.
    db = _StubDB()
    db.rows[4242] = []
    manager = _fanout_manager(db)
    try:
        out = manager._generate_thumbnails(4242, b"img")

        assert set(out) == set(SIZES)
        assert manager._storage.url_calls == len(SIZES)
        assert set(manager.get_thumbnails(4242)) == set(SIZES)
        assert db.fetch_all_calls == 1
    finally:
        manager._executor.shutdown(wait=True)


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


class _CountingDict(dict):
    """Dict recording every key iteration of the stored listing.

    ``dict(listing)`` (the former patch/probe copy) iterates the keys;
    a plain ``get``/``update`` under the lock does not.
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.iterated = 0

    def __iter__(self):
        for key in super().__iter__():
            self.iterated += 1
            yield key

    def keys(self):
        self.iterated += 1000
        return super().keys()


def _manager_with_counting_listing(size_count=512):
    manager = _make_manager()
    manager._cache_thumbnail_urls(4242, {64: "/media/thumbnails/4242/64.jpg"})
    cache, lock, clock = manager._thumbnail_cache_state()
    counting = _CountingDict(
        {size: f"/media/thumbnails/4242/{size}.jpg" for size in range(size_count)}
    )
    with lock:
        cache[4242] = (clock() + 30.0, counting)
    return manager, cache, counting


@pytest.mark.media
def test_record_thumbnail_urls_patches_in_place_without_copying_listing():
    """Patching a warmed listing costs no full-listing copy.

    The cached dict never escapes (readers get a copy, writers store a
    copy) and every access holds the cache lock, so the patch updates
    it in place: same dict object, same expiry, zero key iterations --
    previously one ``dict(listing)`` copy per patch batch. A snapshot
    handed out before the patch stays untouched.
    """
    manager, cache, counting = _manager_with_counting_listing()
    snapshot = manager._get_cached_thumbnail_urls(4242)
    counting.iterated = 0
    expires_before = cache[4242][0]

    assert manager._record_thumbnail_urls(4242, {9999: "/media/new.jpg"}) is True

    assert counting.iterated == 0, "patch must not iterate/copy the listing"
    assert cache[4242][1] is counting, "patch must reuse the cached dict object"
    assert cache[4242][0] == expires_before
    assert counting[9999] == "/media/new.jpg"
    assert 9999 not in snapshot, "pre-patch copies must not see the patch"
    assert manager._record_thumbnail_url(7777, 64, "/media/cold.jpg") is False


@pytest.mark.media
def test_create_thumbnail_single_size_probe_avoids_listing_copy():
    """A cached single-size hit iterates none of the listing's keys.

    ``create_thumbnail`` formerly copied the whole listing just to read
    one size; the single-size probe reads only that entry, still with
    no existence query when hit.
    """
    manager, _cache, counting = _manager_with_counting_listing()

    assert manager.create_thumbnail(4242, 128) == "/media/thumbnails/4242/128.jpg"
    assert manager._db.fetch_one_calls == 0, "cached size needs no existence query"
    assert manager._get_cached_thumbnail_url(4242, 424242) is None
    assert counting.iterated == 0, "single-size probe must not copy the listing"


class _CountingPatchDict(dict):
    """Patch dict recording ``items()`` calls.

    The former recorder rebuilt the patch batch as
    ``{int(size): url for size, url in urls.items()}`` on every call;
    merging an all-int patch directly never calls ``items()``.
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.items_calls = 0

    def items(self):
        self.items_calls += 1
        return super().items()


@pytest.mark.media
def test_record_thumbnail_urls_int_patch_is_merged_without_rebuild_copy():
    """An all-int patch batch is merged in place, not rebuilt first.

    Every internal caller passes int sizes, so the converting rebuild
    copied the whole patch batch per patch for no effect. ``update``
    copies the entries into the cached listing under the lock and does
    not retain the patch dict, so the caller's dict can be merged
    directly -- and later mutation of it cannot reach the listing.
    """
    manager, _cache, _counting = _manager_with_counting_listing()
    patch = _CountingPatchDict({9999: "/media/new.jpg", 10000: "/media/new2.jpg"})

    assert manager._record_thumbnail_urls(4242, patch) is True

    assert patch.items_calls == 0, "all-int patch must not be rebuilt via items()"
    listing = manager._get_cached_thumbnail_urls(4242)
    assert listing[9999] == "/media/new.jpg"
    assert listing[10000] == "/media/new2.jpg"
    patch[9999] = "poisoned"
    assert manager._get_cached_thumbnail_urls(4242)[9999] == "/media/new.jpg", (
        "patch dict must not be retained by the cache"
    )


@pytest.mark.media
def test_record_thumbnail_urls_non_int_keys_still_convert_before_touching_cache():
    """Non-int sizes keep the converting path, failing before any patch.

    A string/int-like size is converted exactly as before, and a batch
    containing an unconvertible size raises while leaving the warmed
    listing completely untouched (no half-patch), including the good
    entries that preceded the bad one.
    """
    manager, _cache, _counting = _manager_with_counting_listing()

    assert manager._record_thumbnail_urls(4242, {"9999": "/media/new.jpg"}) is True
    assert manager._get_cached_thumbnail_urls(4242)[9999] == "/media/new.jpg"
    # bool is not an exact int: int(True) == 1, matching the old rebuild.
    assert manager._record_thumbnail_urls(4242, {True: "/media/bool.jpg"}) is True
    assert manager._get_cached_thumbnail_urls(4242)[1] == "/media/bool.jpg"

    with pytest.raises(TypeError):
        manager._record_thumbnail_urls(
            4242, {8888: "/media/good.jpg", None: "/media/bad.jpg"}
        )
    listing = manager._get_cached_thumbnail_urls(4242)
    assert 8888 not in listing, "failed conversion must not half-patch the listing"


@pytest.mark.media
def test_insert_with_urls_returns_per_file_patch_dicts_without_tuple_copy():
    """The fan-out returns each file's patch dict, not a tuple-keyed copy.

    The resolved URLs were copied entry-by-entry into a second
    ``{(file_id, size): url}`` dict solely so the sync caller could
    look them up; returning the per-file dicts the merge already used
    removes that copy. Cold files (nothing resolved) stay absent, and
    mutating a returned dict cannot poison the cached listing because
    the merge copied its entries under the lock.
    """
    db = _StubDB()
    db.rows[4242] = db.rows[4242][:2]
    manager = _make_manager(db)
    manager.get_thumbnails(4242)  # warm {64, 128}
    url_before = manager._storage.url_calls

    _inserted, patch_urls_by_file = manager._insert_thumbnail_rows_with_urls(
        [
            (1, 4242, 256, 8, 8, "thumbnails/4242/256.jpg", 1700000000000),
            (2, 4242, 512, 8, 8, "thumbnails/4242/512.jpg", 1700000000000),
            (3, 7777, 128, 8, 8, "thumbnails/7777/128.jpg", 1700000000000),
        ]
    )

    assert patch_urls_by_file == {
        4242: {
            256: "/media/thumbnails/4242/256.jpg",
            512: "/media/thumbnails/4242/512.jpg",
        }
    }, "only the warmed file's resolved patch dict is returned, keyed by file"
    assert manager._storage.url_calls == url_before + 2
    assert set(manager.get_thumbnails(4242)) == {64, 128, 256, 512}
    patch_urls_by_file[4242][256] = "poisoned"
    assert manager.get_thumbnails(4242)[256] == "/media/thumbnails/4242/256.jpg", (
        "returned patch dict must not alias the cached listing"
    )
