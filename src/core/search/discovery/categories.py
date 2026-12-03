"""
Category manager - Manage server discovery categories.
"""

from typing import List, Optional

import utils.config as config
from src.core.database.collections import CappedDict
from ..models import ServerCategory
from ..exceptions import CategoryNotFoundError


class CategoryManager:
    """Manage server discovery categories."""

    def __init__(self, db):
        self._db = db

        # Cache size limit from config (under the "valkey" or legacy "redis" block).
        valkey_cfg = config.get("valkey") or config.get("redis") or {}
        max_cache = valkey_cfg.get("cache_max_items", 1000)

        self._cache = CappedDict(max_size=max_cache)
        self._cache_loaded = False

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
        """Ensure category cache is loaded."""
        if self._cache_loaded:
            return

        rows = self._db.fetch_all(
            "SELECT id, name, description, icon, position FROM search_categories ORDER BY position"
        )

        for row in rows:
            self._cache[row["id"]] = ServerCategory(
                id=row["id"],
                name=row["name"],
                description=row["description"],
                icon=row["icon"],
                server_count=0,
            )

        self._cache_loaded = True

    def invalidate_cache(self):
        """Invalidate the category cache."""
        self._cache.clear()
        self._cache_loaded = False
