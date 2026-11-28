"""Perf: category-count refresh must not re-index the cache dict per key."""

from __future__ import annotations

from types import SimpleNamespace

from src.core.search.discovery.categories import CategoryManager


class _CountingDict(dict):
    """Plain dict that records ``__getitem__`` (re-lookup) calls."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.getitem_calls = 0

    def __getitem__(self, key):
        self.getitem_calls += 1
        return super().__getitem__(key)


class _FakeDB:
    def __init__(self, counts):
        self._counts = counts

    def fetch_all(self, _sql, _params=None):
        return [
            {"category": cid, "count": n} for cid, n in self._counts.items()
        ]


def test_update_category_counts_uses_items_without_reindex():
    mgr = CategoryManager(db=_FakeDB({"alpha": 2, "beta": 5, "gamma": 0}))
    cache = _CountingDict()
    # Deliberately non-sorted insertion order; .items() must preserve it.
    for cid in ("gamma", "alpha", "beta"):
        cache[cid] = SimpleNamespace(id=cid, server_count=-1)
    mgr._cache = cache
    mgr._cache_loaded = True  # skip the DB-backed cache load

    mgr.update_category_counts()

    # No per-key re-lookup: the loop iterated key/value pairs directly.
    assert cache.getitem_calls == 0
    # Order is unchanged and each value maps to its correct key/count.
    assert list(cache.keys()) == ["gamma", "alpha", "beta"]
    assert cache["gamma"].server_count == 0
    assert cache["alpha"].server_count == 2
    assert cache["beta"].server_count == 5
