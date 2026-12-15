"""
Category manager - Manage server discovery categories.
"""

import time
from typing import Callable, List, Optional

import utils.config as config
from src.core.database.collections import CappedDict
from ..models import ServerCategory
from ..exceptions import CategoryNotFoundError

# The TTL is load-bearing, like the server-icon payload cache: this cache is
# process-local and loaded once, so a category row inserted, renamed or
# deleted on a peer worker (seed, migration, operator write) was invisible
# here for the process lifetime -- ``validate_category`` kept rejecting
# listings under the peer's new category and ``get_all_categories`` kept
# serving the deleted row. ``invalidate_cache()`` only drops this worker's
# copy, so it cannot help cross-node. The 30s window matches
# ``FileMetaCache``: same-node invalidation stays immediate, peer changes
# are observed within one window. The reload is one SELECT over a handful
# of reference rows, so the bound costs nothing on the hot path (counts
# are still refreshed per call by ``update_category_counts``).
CACHE_TTL_SECONDS = 30.0


class CategoryManager:
    """Manage server discovery categories."""

    def __init__(self, db, clock: Optional[Callable[[], float]] = None):
        self._db = db
        self._clock = clock or time.monotonic

        # Cache size limit from config (under the "valkey" or legacy "redis" block).
        valkey_cfg = config.get("valkey") or config.get("redis") or {}
        if not isinstance(valkey_cfg, dict):
            # A garbage (non-dict) valkey/redis section must not crash
            # construction with ``AttributeError`` on ``.get``; fall back
            # to the default cap (mirrors the guarded ``search`` section
            # merge in ``SearchManagerBase._load_config``).
            valkey_cfg = {}
        max_cache = valkey_cfg.get("cache_max_items", 1000)

        self._cache = CappedDict(max_size=max_cache)
        self._cache_loaded = False
        # Monotonic load time for the TTL bound. ``None`` only when a caller
        # (tests) pre-populates ``_cache``/``_cache_loaded`` by hand; the
        # production load path always stamps it.
        self._cache_loaded_at: Optional[float] = None

    def get_all_categories(self) -> List[ServerCategory]:
        """Get all available categories."""
        self._ensure_cache()

        categories = list(self._cache.values())
        return sorted(categories, key=lambda c: c.id)

    def get_category(self, category_id: str) -> Optional[ServerCategory]:
        """Get a category by ID."""
        self._ensure_cache()
        return self._cache.get(category_id)

    def category_exists(self, category_id: str) -> bool:
        """Check if a category exists."""
        self._ensure_cache()
        return category_id in self._cache

    def validate_category(self, category_id: str) -> str:
        """Validate and return category ID, raising if invalid."""
        if not self.category_exists(category_id):
            raise CategoryNotFoundError(
                f"Category '{category_id}' does not exist", category=category_id
            )
        return category_id

    def get_category_server_count(self, category_id: str) -> int:
        """Get number of servers in a category."""
        row = self._db.fetch_one(
            """SELECT COUNT(*) as count FROM search_server_listings 
               WHERE category = ?""",
            (category_id,),
        )
        return row["count"] if row else 0

    def update_category_counts(self):
        """Update server counts for all categories."""
        self._ensure_cache()

        rows = self._db.fetch_all(
            """SELECT category, COUNT(*) as count
               FROM search_server_listings
               GROUP BY category"""
        )
        counts = {row["category"]: row["count"] for row in rows}
        for category_id, category in self._cache.items():
            category.server_count = counts.get(category_id, 0)

    def _ensure_cache(self):
        """Ensure category cache is loaded and younger than the TTL bound."""
        now = self._clock()
        if self._cache_loaded and (
            self._cache_loaded_at is None
            or (now - self._cache_loaded_at) < CACHE_TTL_SECONDS
        ):
            return

        rows = self._db.fetch_all(
            "SELECT id, name, description, icon, position FROM search_categories ORDER BY position"
        )

        # Rebuild from scratch so rows a peer deleted disappear instead of
        # lingering, and carry server counts over so a reload does not
        # zero counts that ``update_category_counts`` refreshed.
        prior_counts = {
            category_id: getattr(category, "server_count", 0)
            for category_id, category in self._cache.items()
        }
        self._cache.clear()
        for row in rows:
            self._cache[row["id"]] = ServerCategory(
                id=row["id"],
                name=row["name"],
                description=row["description"],
                icon=row["icon"],
                server_count=prior_counts.get(row["id"], 0),
            )

        self._cache_loaded = True
        self._cache_loaded_at = now

    def invalidate_cache(self):
        """Invalidate the category cache."""
        self._cache.clear()
        self._cache_loaded = False
        self._cache_loaded_at = None
