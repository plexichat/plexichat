"""The registry guards report only entries a test added and did not release."""

from src.tests._conftest.registry_isolation import (
    _evict_leaked_entries,
    _new_entries,
    _reset_ram_caches,
)


class _FakeMemCache:
    def __init__(self, entries):
        self._mem_cache = dict(entries)
        self.deleted = []

    def mem_cache_delete(self, key):
        self.deleted.append(key)
        self._mem_cache.pop(key, None)


class _FakeRAMCache:
    def __init__(self, name):
        self.name = name
        self.cleared = 0

    def clear(self):
        self.cleared += 1


class _FakeRAMCaches:
    def __init__(self, caches):
        self._caches = dict(caches)


def test_new_entries_reports_only_entries_added_during_the_test():
    first, second = object(), object()
    assert _new_entries({first: 0.0}, {first: 0.0, second: 0.0}) == [second]


def test_new_entries_is_empty_when_the_test_released_what_it_claimed():
    first = object()
    assert _new_entries({first: 0.0}, {first: 0.0}) == []
    # Claimed and released: the after registry no longer has the entry.
    assert _new_entries({first: 0.0}, {}) == []


def test_evict_leaked_entries_removes_only_what_the_test_cached():
    module = _FakeMemCache({"warm": 0.0})
    module._mem_cache["leak"] = 0.0
    assert _evict_leaked_entries(module, {"warm": 0.0}) == ["leak"]
    assert module.deleted == ["leak"]
    assert set(module._mem_cache) == {"warm"}


def test_evict_leaked_entries_tolerates_an_unimported_module():
    assert _evict_leaked_entries(None, {"warm": 0.0}) == []


def test_reset_ram_caches_clears_named_caches_and_drops_new_ones():
    kept, created = _FakeRAMCache("kept"), _FakeRAMCache("created")
    module = _FakeRAMCaches({"kept": kept, "created": created})
    assert _reset_ram_caches(module, {"kept"}) == ["created"]
    assert kept.cleared == 1 and created.cleared == 1
    assert set(module._caches) == {"kept"}


def test_reset_ram_caches_tolerates_an_unimported_module():
    assert _reset_ram_caches(None, set()) == []
