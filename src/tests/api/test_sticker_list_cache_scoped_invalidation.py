"""Perf regression: one server's sticker change must not flush every server.

The sticker library page is cached per (server, viewer, page). Create/delete
previously invalidated with ``server_stickers_api:*``, so a single sticker in
one server evicted every other server's warm library and forced a full
re-hydration on the next read. Invalidation now scopes to the owning server
(``<prefix>:int:<sid>:*``, the default ``@cached`` key's leading component),
leaving other servers warm; an unknown owning server falls back to the
namespace-wide glob so correctness never depends on the pack lookup.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

import src.api as api
from src.api.routes.stickers import (
    _STICKERS_LIST_CACHE_PREFIX,
    _invalidate_sticker_list_cache,
    _load_server_stickers_page,
)
from src.core.database import invalidate_pattern
from src.core.database.cache.base import mem_cache_matching_keys

_USER_ID = 42
_SERVER_A = 555
_SERVER_B = 777


@pytest.fixture(autouse=True)
def _clear_sticker_cache():
    invalidate_pattern(f"{_STICKERS_LIST_CACHE_PREFIX}:*")
    yield
    invalidate_pattern(f"{_STICKERS_LIST_CACHE_PREFIX}:*")


class _FakeDB:
    def fetch_all(self, sql, params=None):
        return []


class _FakeManager:
    _db = _FakeDB()

    def _row_to_sticker(self, row):
        return SimpleNamespace(**row)


@pytest.fixture
def counting_stickers(monkeypatch):
    calls: dict[int, int] = {}

    class _Stickers:
        def _get_manager(self):
            return _FakeManager()

        def get_server_packs(self, user_id, server_id):
            calls[server_id] = calls.get(server_id, 0) + 1
            return [
                SimpleNamespace(
                    id=server_id,
                    name=f"pack-{server_id}",
                    pack_type="server",
                    server_id=server_id,
                    sticker_count=0,
                )
            ]

    monkeypatch.setattr(api, "get_stickers", lambda: _Stickers())
    return calls


def _load(sid: int):
    return asyncio.run(_load_server_stickers_page(sid, _USER_ID, 200, 0))


def test_scoped_invalidation_keeps_other_server_warm(counting_stickers):
    _load(_SERVER_A)
    _load(_SERVER_B)
    assert counting_stickers == {_SERVER_A: 1, _SERVER_B: 1}
    # Real cached keys carry the server as the first component after the
    # prefix, which is exactly what the scoped glob must match.
    assert mem_cache_matching_keys(f"{_STICKERS_LIST_CACHE_PREFIX}:int:{_SERVER_A}:*")
    assert mem_cache_matching_keys(f"{_STICKERS_LIST_CACHE_PREFIX}:int:{_SERVER_B}:*")

    _invalidate_sticker_list_cache(_SERVER_A)

    assert (
        mem_cache_matching_keys(f"{_STICKERS_LIST_CACHE_PREFIX}:int:{_SERVER_A}:*")
        == []
    )
    assert mem_cache_matching_keys(f"{_STICKERS_LIST_CACHE_PREFIX}:int:{_SERVER_B}:*")

    # A stays evicted (recomputed once); B is still served from cache.
    _load(_SERVER_A)
    _load(_SERVER_B)
    assert counting_stickers == {_SERVER_A: 2, _SERVER_B: 1}


def test_unknown_server_falls_back_to_namespace_wide(counting_stickers):
    _load(_SERVER_A)
    _load(_SERVER_B)

    _invalidate_sticker_list_cache(None)

    assert mem_cache_matching_keys(f"{_STICKERS_LIST_CACHE_PREFIX}:*") == []
    _load(_SERVER_A)
    _load(_SERVER_B)
    assert counting_stickers == {_SERVER_A: 2, _SERVER_B: 2}
