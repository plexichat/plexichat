# pyright: reportAttributeAccessIssue=false
"""
Thumbnail generation (sync + background) mixed into MediaManager.
"""

import logging
import threading
import time
from collections import OrderedDict
from typing import Dict

from .models import MediaType
from .exceptions import MediaError
from ._config import DEFAULT_THUMBNAIL_SIZES
from src.core import ratelimit

logger = logging.getLogger(__name__)

_THUMBNAIL_INSERT_SQL = """INSERT INTO media_thumbnails
                       (id, media_file_id, size, width, height, storage_path, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?)"""

#: Thumbnail-listing cache bounds. Entries expire after the TTL (same 30s
#: bound as the file-meta cache) so a peer node's inserts/deletes are
#: observed within one TTL; same-node inserts are patched into a warmed
#: listing (or invalidate it) and same-node deletes invalidate it, so both
#: are visible immediately.
_THUMBNAIL_LIST_CACHE_MAXSIZE = 256
_THUMBNAIL_LIST_CACHE_TTL_SECONDS = 30.0
_THUMBNAIL_CACHE_INIT_LOCK = threading.Lock()


class _ThumbnailsMixin:
    """Thumbnail-related methods mixed into MediaManager."""

    # ── thumbnail-listing cache ────────────────────────────────────────────────
    # ``get_thumbnails`` used to run a SELECT (and per-row ``get_url``) on
    # every call even though a file's thumbnail set only changes when this
    # process inserts rows for it. Cache the resolved {size: url} dict per
    # file_id in a bounded LRU with a TTL; the insert paths patch a warmed
    # listing (or invalidate it on partial failure) and the delete paths
    # invalidate it, so same-node changes are visible immediately. Callers
    # always receive a copy, so mutating a result cannot poison the cache.

    def _thumbnail_cache_state(self):
        state = self.__dict__.get("_thumbnail_url_cache_state")
        if state is None:
            with _THUMBNAIL_CACHE_INIT_LOCK:
                state = self.__dict__.get("_thumbnail_url_cache_state")
                if state is None:
                    clock = self.__dict__.get(
                        "_thumbnail_url_cache_clock", time.monotonic
                    )
                    state = (OrderedDict(), threading.Lock(), clock)
                    self.__dict__["_thumbnail_url_cache_state"] = state
        return state

    def _get_cached_thumbnail_urls(self, file_id: int):
        cache, lock, clock = self._thumbnail_cache_state()
        key = int(file_id)
        with lock:
            entry = cache.get(key)
            if entry is None:
                return None
            expires, urls = entry
            if expires <= clock():
                del cache[key]
                return None
            cache.move_to_end(key)
            return dict(urls)

    def _get_cached_thumbnail_url(self, file_id: int, size: int):
        """Cached URL for one ``size``, or ``None`` on miss/expired.

        ``create_thumbnail`` used ``_get_cached_thumbnail_urls`` only to
        look up a single size, paying a full copy of the listing per call
        and discarding all but one entry. URLs are immutable strings, so
        the stored value can be returned directly under the same lock,
        expiry and LRU bookkeeping with no listing copy. The ``size``
        key is used as given (listing keys are ints), matching the
        former ``size in cached`` membership test exactly.
        """
        cache, lock, clock = self._thumbnail_cache_state()
        key = int(file_id)
        with lock:
            entry = cache.get(key)
            if entry is None:
                return None
            expires, urls = entry
            if expires <= clock():
                del cache[key]
                return None
            cache.move_to_end(key)
            return urls.get(size)

    def _cache_thumbnail_urls(self, file_id: int, urls: Dict[int, str]) -> None:
        cache, lock, clock = self._thumbnail_cache_state()
        key = int(file_id)
        with lock:
            cache[key] = (clock() + _THUMBNAIL_LIST_CACHE_TTL_SECONDS, dict(urls))
            cache.move_to_end(key)
            while len(cache) > _THUMBNAIL_LIST_CACHE_MAXSIZE:
                cache.popitem(last=False)

    def _invalidate_thumbnail_urls(self, file_id: int) -> None:
        cache, lock, _clock = self._thumbnail_cache_state()
        with lock:
            cache.pop(int(file_id), None)

    def _has_live_thumbnail_listing(self, file_id: int) -> bool:
        """Whether a non-expired listing entry exists, without copying it.

        The fan-out patch path used ``_get_cached_thumbnail_urls`` only as
        an existence check, paying a full ``dict`` copy of the listing
        (plus the LRU touch) per file before discarding the result. This
        probe does the same expiry/eviction bookkeeping under one lock
        with no copy; the batched patch that follows re-checks liveness
        under its own lock, so a concurrent expiry/invalidate between
        probe and patch still cannot install a stale merged listing.
        """
        cache, lock, clock = self._thumbnail_cache_state()
        key = int(file_id)
        with lock:
            entry = cache.get(key)
            if entry is None:
                return False
            if entry[0] <= clock():
                del cache[key]
                return False
            return True

    def _record_thumbnail_urls(self, file_id: int, urls: Dict[int, str]) -> bool:
        """Merge ``size -> url`` pairs into a warmed listing, if any.

        One lock acquisition for the whole batch, preserving the entry's
        expiry. The fan-out used to call the single-size recorder per
        inserted size: K lock acquisitions and K full-listing copies for
        one file's fan-out; the batched recorder then still copied the
        listing once per patch. The cached dict never escapes the cache
        (``_get_cached_thumbnail_urls`` hands out a copy and
        ``_cache_thumbnail_urls`` stores one) and every access holds the
        cache lock, so the merge now updates it in place under the lock
        instead of copying it -- readers copy under the same lock, so
        they still see either the whole old or the whole new listing.
        Returns ``False`` when there is no live entry -- patched sizes
        alone must never be installed as a partial listing -- so the
        caller invalidates (a no-op then) and the next listing
        repopulates from the DB.

        When every patch key is already an ``int`` (every internal caller
        passes DB-row sizes or ``int(size)``), the merge updates the
        listing directly from the caller's dict -- ``update`` copies the
        entries under the lock and never retains the patch dict, so the
        former per-patch ``converted`` rebuild was a pure copy of the
        patch batch. Non-int keys keep the converting path below.
        """
        # Convert keys before touching the cache: a bad size must leave
        # a live listing untouched, not half-patched. The all-int scan
        # preserves that guarantee (nothing is merged until every key is
        # known convertible) without building a second dict; only a
        # non-int key pays for the converting rebuild.
        if all(type(size) is int for size in urls):
            converted = urls
        else:
            converted = {int(size): url for size, url in urls.items()}
        cache, lock, clock = self._thumbnail_cache_state()
        key = int(file_id)
        with lock:
            entry = cache.get(key)
            if entry is None:
                return False
            expires, cached_urls = entry
            if expires <= clock():
                del cache[key]
                return False
            cached_urls.update(converted)
            cache.move_to_end(key)
            return True

    def _record_thumbnail_url(self, file_id: int, size: int, url: str) -> bool:
        """Merge one verified ``size -> url`` into a warmed listing, if any.

        ``create_thumbnail`` resolves exactly one size (an existing row or
        the row it just inserted), so when a live listing entry exists it
        can be patched in place -- preserving its expiry -- instead of
        being invalidated and forcing the next listing to re-run the
        SELECT plus one ``get_url`` per row. Returns ``False`` when there
        is no live entry: a single known size must never be installed as
        a partial listing, so the caller invalidates (a no-op then) and
        the next listing repopulates the cache from the DB.
        """
        return self._record_thumbnail_urls(file_id, {int(size): url})

    def _insert_thumbnail_rows(self, rows):
        """Insert thumbnail rows as one batched statement; return inserted rows.

        The fan-out used to autocommit one INSERT per size: N commits plus N
        query-cache clears for bookkeeping rows that share one request. The
        DB layer's ``execute_many`` folds the batch into a single commit and
        a single cache clear. On any batch failure (or a DB object without
        ``execute_many``) fall back to per-row inserts so one bad row keeps
        the old partial-success semantics instead of losing the fan-out.
        """
        inserted, _patch_urls_by_file = self._insert_thumbnail_rows_with_urls(rows)
        return inserted

    def _insert_thumbnail_rows_with_urls(self, rows):
        """``_insert_thumbnail_rows`` plus the URLs resolved for patching.

        Returns ``(inserted, urls_by_file)`` where ``urls_by_file`` maps
        ``file_id`` to the exact ``{size: url}`` dict resolved to patch
        that file's warmed listing. The sync fan-out used to re-resolve
        every inserted size after the insert (K patch resolutions + K
        caller resolutions); it now reuses these and only resolves for a
        cold/failed file, whose sizes were never resolved for patching.
        Cold files resolve nothing here, exactly as before.
        """
        rows = list(rows)
        if not rows:
            return [], {}
        execute_many = getattr(self._db, "execute_many", None)
        inserted = None
        if execute_many is not None:
            try:
                execute_many(_THUMBNAIL_INSERT_SQL, rows)
                inserted = rows
            except Exception as e:
                logger.warning(
                    f"Batched thumbnail insert failed ({e}); retrying per row"
                )
        failed_file_ids = set()
        if inserted is None:
            inserted = []
            for row in rows:
                try:
                    self._db.execute(_THUMBNAIL_INSERT_SQL, row)
                    inserted.append(row)
                except Exception as e:
                    failed_file_ids.add(row[1])
                    logger.warning(f"Failed to store thumbnail size {row[2]}: {e}")
        # Keep a warmed listing current in place instead of invalidating
        # it: the next ``get_thumbnails`` used to re-run the SELECT plus
        # one ``get_url`` per row, where patching resolves a URL only for
        # each inserted size. With no live entry there is nothing to
        # patch (and a fan-out's sizes alone must never be installed as a
        # partial listing), so the next listing populates from the DB.
        # A failed row may be a peer-inserted duplicate the warmed entry
        # lacks, so any failure for a file invalidates it conservatively.
        # One grouping pass replaces the former per-file rescan of every
        # inserted row (O(F*N)); a repeated size keeps its last path,
        # matching the sequential per-row patch it replaces.
        paths_by_file: Dict[int, Dict[int, str]] = {}
        for row in inserted:
            paths_by_file.setdefault(row[1], {})[row[2]] = row[5]
        # Reuse each file's patch dict verbatim for the caller instead of
        # copying its entries into a second ``(file_id, size)``-keyed dict:
        # ``_record_thumbnail_urls`` merges by value under the lock and
        # never retains the patch dict, so sharing it here cannot leak
        # into (or out of) the cached listing.
        patch_urls_by_file: Dict[int, Dict[int, str]] = {}
        for file_id in paths_by_file.keys() | failed_file_ids:
            if file_id in failed_file_ids:
                self._invalidate_thumbnail_urls(file_id)
                continue
            if not self._has_live_thumbnail_listing(file_id):
                continue
            try:
                urls = {
                    size: self._storage.get_url(path)
                    for size, path in paths_by_file[file_id].items()
                }
                patch_urls_by_file[file_id] = urls
                if not self._record_thumbnail_urls(file_id, urls):
                    # Entry expired/vanished between probe and patch;
                    # nothing was installed, and the next listing
                    # repopulates it.
                    continue
            except Exception:
                self._invalidate_thumbnail_urls(file_id)
                continue
        return inserted, patch_urls_by_file

    # ── sync generation (legacy paths) ─────────────────────────────────────────

    def _generate_thumbnails(self, file_id: int, image_data: bytes) -> Dict[int, str]:
        if not self._image_processor:
            return {}
        sizes = self._config.get("thumbnail_sizes", DEFAULT_THUMBNAIL_SIZES)
        thumbnails: Dict[int, str] = {}
        try:
            results = self._image_processor.create_thumbnails(image_data, sizes)
            # One request timestamp for the whole fan-out (see the
            # background path); the sync path used to re-read the clock
            # inside every worker.
            now = self._get_timestamp()

            def _store_thumb(size, data_tuple):
                thumb_data, width, height = data_tuple
                thumb_path = f"thumbnails/{file_id}/{size}.jpg"
                self._storage.store(thumb_data, thumb_path, "image/jpeg")
                thumb_id = self._generate_id()
                row = (thumb_id, file_id, size, width, height, thumb_path, now)
                return size, thumb_path, row

            futures = [
                self._executor.submit(_store_thumb, size, data)
                for size, data in results.items()
            ]
            stored = []
            for future in futures:
                try:
                    stored.append(future.result())
                except Exception as fe:
                    logger.warning(f"Failed to store thumbnail size: {fe}")
            # Files still store in parallel above; only the bookkeeping
            # rows are folded into one batched insert (one commit).
            # Reuse the URLs the insert already resolved to patch a warmed
            # listing instead of resolving every size a second time; a
            # cold/failed file resolved none, so it falls back as before.
            inserted_rows, patch_urls_by_file = self._insert_thumbnail_rows_with_urls(
                [row for _, _, row in stored]
            )
            patch_urls = patch_urls_by_file.get(file_id, {})
            inserted = set(inserted_rows)
            for size, thumb_path, row in stored:
                if row in inserted:
                    url = patch_urls.get(size)
                    thumbnails[size] = (
                        url if url is not None else self._storage.get_url(thumb_path)
                    )
        except Exception as e:
            logger.warning(f"Failed to generate thumbnails: {e}")
        return thumbnails

    # ── should-skip check ──────────────────────────────────────────────────────

    def _should_skip_thumbnails(self, image_data: bytes) -> bool:
        """Skip if image is already ≤ smallest thumbnail size."""
        try:
            from PIL import Image
            import io

            img = Image.open(io.BytesIO(image_data))
            smallest = min(self._config.get("thumbnail_sizes", DEFAULT_THUMBNAIL_SIZES))
            return img.width <= smallest and img.height <= smallest
        except Exception:
            return False

    # ── fire-and-forget background thumbnails ──────────────────────────────────

    def _generate_thumbnails_background(self, file_id: int, image_data: bytes):
        if not self._image_processor:
            return
        if self._should_skip_thumbnails(image_data):
            logger.debug(
                f"Skipping thumbnails for file {file_id} (image ≤ min thumbnail size)"
            )
            return
        sizes = self._config.get("thumbnail_sizes", DEFAULT_THUMBNAIL_SIZES)
        processor = self._image_processor
        self._executor.submit(
            self._do_generate_thumbnails, file_id, image_data, sizes, processor
        )

    def _do_generate_thumbnails(
        self, file_id: int, image_data: bytes, sizes: list, processor
    ):
        """Actual thumbnail work (runs in threadpool, fire-and-forget)."""
        try:
            results = processor.create_thumbnails(image_data, sizes)
            # All thumbnails of one image share a single request timestamp:
            # created_at is bookkeeping, not security state, so re-reading the
            # clock per row only scaled syscall cost.
            now = self._get_timestamp()
            rows = []
            for size, (thumb_data, width, height) in results.items():
                try:
                    thumb_path = f"thumbnails/{file_id}/{size}.jpg"
                    self._storage.store(thumb_data, thumb_path, "image/jpeg")
                    thumb_id = self._generate_id()
                    rows.append(
                        (thumb_id, file_id, size, width, height, thumb_path, now)
                    )
                except Exception as e:
                    logger.warning(
                        f"Background thumbnail store failed for size {size}: {e}"
                    )
            # One batched insert (one commit) for the whole fan-out instead
            # of an autocommitted INSERT per size.
            self._insert_thumbnail_rows(rows)
        except Exception as e:
            logger.warning(
                f"Background thumbnail generation failed for file {file_id}: {e}"
            )

    # ── public thumbnail access ────────────────────────────────────────────────

    def get_thumbnails(self, file_id: int) -> Dict[int, str]:
        cached = self._get_cached_thumbnail_urls(file_id)
        if cached is not None:
            return cached
        rows = self._db.fetch_all(
            "SELECT size, storage_path FROM media_thumbnails WHERE media_file_id = ?",
            (file_id,),
        )
        urls = {row["size"]: self._storage.get_url(row["storage_path"]) for row in rows}
        self._cache_thumbnail_urls(file_id, urls)
        return urls

    def create_thumbnail(
        self,
        file_id: int,
        size: int,
        user_id: int | None = None,
    ) -> str | None:
        if not self._image_processor:
            return None
        # Probe the warmed listing before the file row: a cache hit used
        # to re-run ``get_file`` (a SELECT *) on every call just to
        # re-verify a file whose listing was already resolved. The hit
        # needs no file probe -- it is the same entry ``get_thumbnails``
        # serves without one (peer-node deletes bounded by the listing
        # TTL, same-node deletes invalidate the entry) -- but it still
        # runs the rate-limit check below, exactly as before. A miss
        # keeps the fresh probe, gating the existing-row and generate
        # paths on a live IMAGE file and leaving the rate-limit check
        # after it, also exactly as before.
        cached_url = self._get_cached_thumbnail_url(file_id, size)
        file = None
        if cached_url is None:
            file = self.get_file(file_id)
            if not file or file.media_type != MediaType.IMAGE:
                return None

        # Rate limit check
        if user_id is not None:
            rl_result = ratelimit.check_rate_limit(
                user_id=user_id, route="THUMBNAIL_GEN"
            )
            if not rl_result.allowed:
                raise MediaError(
                    f"Thumbnail generation rate limit exceeded. "
                    f"Please try again in {int(rl_result.retry_after or 1)}s"
                )

        if cached_url is not None:
            return cached_url

        # A cache hit returned above, so this path has a live file row.
        assert file is not None

        existing = self._db.fetch_one(
            "SELECT storage_path FROM media_thumbnails WHERE media_file_id = ? AND size = ?",
            (file_id, size),
        )
        if existing:
            url = self._storage.get_url(existing["storage_path"])
            # Record the verified row so a warmed-but-stale listing (e.g. a
            # peer node's insert) and later calls for this size are served
            # from the cache instead of re-probing / re-querying.
            self._record_thumbnail_url(file_id, size, url)
            return url

        try:
            image_data = self._storage.retrieve(file.storage_path)
            thumb_data, width, height = self._image_processor.create_thumbnail(
                image_data, size
            )
            thumb_path = f"thumbnails/{file_id}/{size}.jpg"
            self._storage.store(thumb_data, thumb_path, "image/jpeg")
            thumb_id = self._generate_id()
            now = self._get_timestamp()
            self._db.execute(
                """INSERT INTO media_thumbnails
                   (id, media_file_id, size, width, height, storage_path, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (thumb_id, file_id, size, width, height, thumb_path, now),
            )
            url = self._storage.get_url(thumb_path)
            if not self._record_thumbnail_url(file_id, size, url):
                self._invalidate_thumbnail_urls(file_id)
            return url
        except Exception as e:
            logger.warning(f"Failed to create thumbnail: {e}")
            return None
