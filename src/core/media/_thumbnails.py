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
        cache, lock, clock = self._thumbnail_cache_state()
        key = int(file_id)
        with lock:
            entry = cache.get(key)
            if entry is None:
                return False
            expires, urls = entry
            if expires <= clock():
                del cache[key]
                return False
            patched = dict(urls)
            patched[int(size)] = url
            cache[key] = (expires, patched)
            cache.move_to_end(key)
            return True

    def _insert_thumbnail_rows(self, rows):
        """Insert thumbnail rows as one batched statement; return inserted rows.

        The fan-out used to autocommit one INSERT per size: N commits plus N
        query-cache clears for bookkeeping rows that share one request. The
        DB layer's ``execute_many`` folds the batch into a single commit and
        a single cache clear. On any batch failure (or a DB object without
        ``execute_many``) fall back to per-row inserts so one bad row keeps
        the old partial-success semantics instead of losing the fan-out.
        """
        rows = list(rows)
        if not rows:
            return []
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
                    logger.warning(
                        f"Failed to store thumbnail size {row[2]}: {e}"
                    )
        # Keep a warmed listing current in place instead of invalidating
        # it: the next ``get_thumbnails`` used to re-run the SELECT plus
        # one ``get_url`` per row, where patching resolves a URL only for
        # each inserted size. With no live entry there is nothing to
        # patch (and a fan-out's sizes alone must never be installed as a
        # partial listing), so the next listing populates from the DB.
        # A failed row may be a peer-inserted duplicate the warmed entry
        # lacks, so any failure for a file invalidates it conservatively.
        inserted_file_ids = {row[1] for row in inserted}
        for file_id in inserted_file_ids | failed_file_ids:
            if (
                file_id in failed_file_ids
                or self._get_cached_thumbnail_urls(file_id) is None
            ):
                self._invalidate_thumbnail_urls(file_id)
                continue
            try:
                for row in inserted:
                    if row[1] != file_id:
                        continue
                    if not self._record_thumbnail_url(
                        file_id, row[2], self._storage.get_url(row[5])
                    ):
                        break
            except Exception:
                self._invalidate_thumbnail_urls(file_id)
        return inserted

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
            inserted = set(self._insert_thumbnail_rows([row for _, _, row in stored]))
            for size, thumb_path, row in stored:
                if row in inserted:
                    thumbnails[size] = self._storage.get_url(thumb_path)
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
        urls = {
            row["size"]: self._storage.get_url(row["storage_path"]) for row in rows
        }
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

        cached = self._get_cached_thumbnail_urls(file_id)
        if cached is not None and size in cached:
            return cached[size]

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
