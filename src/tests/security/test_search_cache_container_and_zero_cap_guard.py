"""Remaining search cache config containers / zero cap must fail safe.

Follow-up to the ``cache_max_items`` (default 1000, ceiling 4096) and
result-cache TTL/size fail-safes. Three edges survived those fixes:

* ``get_result_cache`` read ``manager._config`` with ``.get`` guarded only
  against falsy values, so a garbage non-dict container (``str``/``int``/
  ``list``/``bool``) raised ``AttributeError`` on every search entry point
  instead of charging the TTL/size defaults.
* ``CategoryManager`` did the same with the ``valkey``/legacy ``redis``
  section that supplies ``cache_max_items``: a non-dict section crashed
  construction instead of charging the default 1000.
* ``FilterProcessor._store_name_cache`` pruned its deadline side-table
  only ``if cap``, where ``cap = 2 * cache.max_size``. An explicit zero
  (or negative) ``search.cache_max_items`` -- honoured by ``CappedDict``
  as a cache opt-out -- made ``cap <= 0``, so pruning never ran and the
  side-table grew without bound on distinct resolved names.

All three now fall back / prune fail-safe while explicit valid values
are still honoured.
"""

from __future__ import annotations

import pytest

from src.core.database.collections import DEFAULT_MAX_SIZE
from src.core.search.discovery import categories as categories_mod
from src.core.search.discovery.categories import CategoryManager
from src.core.search.manager.result_cache import (
    DEFAULT_MAX_ENTRIES,
    DEFAULT_TTL_SECONDS,
    get_result_cache,
)
from src.core.search.manager import base as base_mod
from src.core.search.manager.base import SearchManagerBase
from src.core.search.manager.result_cache import clear_result_caches
from src.core.search.query import filters as filters_mod
from src.core.search.query.filters import FilterProcessor

pytestmark = [pytest.mark.security, pytest.mark.unit]


# --- get_result_cache: non-dict _config container --------------------------


class _Host:
    def __init__(self, config) -> None:
        self._config = config


@pytest.mark.parametrize(
    "raw_config",
    ["garbage", 123, ["result_cache_ttl_seconds"], True],
    ids=["str", "int", "list", "bool"],
)
def test_non_dict_manager_config_charges_result_cache_defaults(raw_config) -> None:
    cache = get_result_cache(_Host(raw_config), "probe")
    assert cache.ttl_seconds == DEFAULT_TTL_SECONDS
    assert cache.max_entries == DEFAULT_MAX_ENTRIES
    cache.put("k", [1])
    assert cache.get("k") == [1]


def test_dict_manager_config_still_honoured() -> None:
    cache = get_result_cache(
        _Host({"result_cache_ttl_seconds": 30, "result_cache_max_entries": 9}),
        "probe",
    )
    assert cache.ttl_seconds == 30.0
    assert cache.max_entries == 9


# --- CategoryManager: non-dict valkey/redis section ------------------------


@pytest.mark.parametrize(
    "raw_section",
    ["garbage", 123, ["cache_max_items"]],
    ids=["str", "int", "list"],
)
def test_non_dict_valkey_section_charges_default_cap(monkeypatch, raw_section) -> None:
    monkeypatch.setattr(
        categories_mod.config,
        "get",
        lambda key, default=None, raw=raw_section: raw,
    )
    manager = CategoryManager(db=None)
    assert manager._cache.max_size == DEFAULT_MAX_SIZE


def test_valkey_section_value_still_honoured(monkeypatch) -> None:
    monkeypatch.setattr(
        categories_mod.config,
        "get",
        lambda key, default=None: {"cache_max_items": 5},
    )
    manager = CategoryManager(db=None)
    assert manager._cache.max_size == 5


# --- FilterProcessor: zero/negative cap must still prune deadlines ---------


@pytest.mark.parametrize("raw_size", [0, -3], ids=["zero", "negative"])
def test_zero_or_negative_cap_bounds_deadline_side_table(monkeypatch, raw_size) -> None:
    monkeypatch.setattr(
        filters_mod.config, "get", lambda key, default=None, raw=raw_size: raw
    )
    processor = FilterProcessor()
    assert processor._user_cache.max_size == raw_size
    for i in range(500):
        processor._store_name_cache(
            processor._user_cache, processor._user_cache_expires, f"user{i}", i
        )
    # Values evict immediately at a non-positive cap; the deadline
    # side-table must not accumulate one entry per distinct name.
    assert len(processor._user_cache) == 0
    assert len(processor._user_cache_expires) <= 1


def test_positive_cap_still_stores_deadlines(monkeypatch) -> None:
    monkeypatch.setattr(filters_mod.config, "get", lambda key, default=None: 5)
    processor = FilterProcessor()
    processor._store_name_cache(
        processor._user_cache, processor._user_cache_expires, "alice", 42
    )
    assert processor._user_cache["alice"] == 42
    assert "alice" in processor._user_cache_expires


# --- get_result_cache: non-dict cache registry container --------------------


@pytest.mark.parametrize(
    "raw_registry",
    ["garbage", 123, ["probe"]],
    ids=["str", "int", "list"],
)
def test_non_dict_result_cache_registry_is_recharged(raw_registry) -> None:
    host = _Host({})
    host._search_result_caches = raw_registry
    cache = get_result_cache(host, "probe")
    cache.put("k", [1])
    assert cache.get("k") == [1]
    assert get_result_cache(host, "probe") is cache
    clear_result_caches(host)
    assert len(cache) == 0


# --- SearchManagerBase: non-dict indexer sections ---------------------------


class _FakeDB:
    type = "sqlite"


def _bare_manager(config):
    manager = SearchManagerBase.__new__(SearchManagerBase)
    manager._db = _FakeDB()
    manager._config = config
    return manager


@pytest.mark.parametrize(
    "raw_section", ["garbage", 123, ["hosts"]], ids=["str", "int", "list"]
)
def test_non_dict_elasticsearch_section_charges_defaults(
    monkeypatch, raw_section
) -> None:
    captured = {}
    monkeypatch.setattr(
        base_mod, "ElasticsearchIndexer", lambda **kw: captured.update(kw) or "ES"
    )
    manager = _bare_manager(
        {
            "backend": "elasticsearch",
            "elasticsearch": raw_section,
            "batch_size": 100,
            "result_limit": 100,
        }
    )
    assert manager._create_indexer() == "ES"
    assert captured["hosts"] == ["http://localhost:9200"]
    assert captured["index_prefix"] == "plexichat"


@pytest.mark.parametrize(
    "raw_section", ["garbage", 123, ["host"]], ids=["str", "int", "list"]
)
def test_non_dict_meilisearch_section_charges_defaults(
    monkeypatch, raw_section
) -> None:
    captured = {}
    monkeypatch.setattr(
        base_mod, "MeilisearchIndexer", lambda **kw: captured.update(kw) or "MS"
    )
    manager = _bare_manager(
        {
            "backend": "meilisearch",
            "meilisearch": raw_section,
            "batch_size": 100,
            "result_limit": 100,
        }
    )
    assert manager._create_indexer() == "MS"
    assert captured["host"] == "http://localhost:7700"
    assert captured["api_key"] is None
    assert captured["index_prefix"] == "plexichat"


def test_dict_indexer_sections_still_honoured(monkeypatch) -> None:
    captured = {}
    monkeypatch.setattr(
        base_mod, "ElasticsearchIndexer", lambda **kw: captured.update(kw) or "ES"
    )
    manager = _bare_manager(
        {
            "backend": "elasticsearch",
            "elasticsearch": {"hosts": ["http://es:9200"], "index_prefix": "acme"},
            "batch_size": 100,
            "result_limit": 100,
        }
    )
    assert manager._create_indexer() == "ES"
    assert captured["hosts"] == ["http://es:9200"]
    assert captured["index_prefix"] == "acme"
