"""Cross-node staleness bound for the attachment-serve caches.

``_media_metadata_cache`` and ``_media_body_cache`` are process-local and
nothing on a peer worker can evict them. Before the TTL fix they had no
expiry at all: a row a peer hard-deleted -- after which SQLite can reuse the
id and a later upload the filename -- kept serving the dead row's
``storage_path`` (and its cached bytes) to callers authorised for the
replacement row, indefinitely for a hot file the LRU never evicts. The
fresh by-id scan re-read cannot catch that: it is keyed by the reused id, so
it reads the *replacement* row's clean/live state and passes the gate over
the stale cached path.

These tests pin the 30s bound (the same window FileMetaCache uses for the
uploader fast path) at both layers: the generic ``LRUCache`` TTL mechanics,
and the end-to-end serve-metadata behaviour across a peer delete + id reuse.
"""

from __future__ import annotations

import time

import pytest

from src.api.lru_cache import LRUCache
from src.api.media_serving import (
    _load_servable_metadata,
    _media_body_cache,
    _media_metadata_cache,
)
from src.core.media._file_meta_cache import DEFAULT_FILE_META_CACHE_TTL_SECONDS

pytestmark = [pytest.mark.unit]

_FILENAME = "ttl-cross-node.txt"
_FILE_ID = 900_777


class _FakeClock:
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now


@pytest.fixture(autouse=True)
def _clear_serve_caches():
    _media_metadata_cache.clear()
    _media_body_cache.clear()
    yield
    _media_metadata_cache.clear()
    _media_body_cache.clear()


@pytest.fixture
def _fake_clock(monkeypatch):
    clock = _FakeClock()
    monkeypatch.setattr(_media_metadata_cache, "_clock", clock)
    monkeypatch.setattr(_media_body_cache, "_clock", clock)
    return clock


def _seed(db, storage_path):
    now = int(time.time() * 1000)
    db.execute(
        "INSERT INTO media_files (id, uploaded_by, filename, original_filename, "
        "content_type, size, media_type, storage_backend, storage_path, "
        "checksum, uploaded_at, scan_status, scan_result, deleted) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            _FILE_ID,
            4242,
            _FILENAME,
            _FILENAME,
            "text/plain",
            16,
            "document",
            "local",
            storage_path,
            "checksum-ttl",
            now,
            "clean",
            None,
            0,
        ),
    )


# ---------------------------------------------------------------------------
# LRUCache TTL mechanics
# ---------------------------------------------------------------------------


def test_lru_cache_without_ttl_never_expires():
    clock = _FakeClock()
    cache = LRUCache(maxsize=4, clock=clock)
    cache["a"] = 1
    clock.now += 10_000
    assert cache.get("a") == 1
    assert "a" in cache
    assert cache.stats()["ttl_seconds"] is None


def test_lru_cache_entry_expires_after_ttl():
    clock = _FakeClock()
    cache = LRUCache(maxsize=4, ttl_seconds=30.0, clock=clock)
    cache["a"] = 1

    clock.now += 29.0
    assert cache.get("a") == 1

    clock.now += 2.0  # past the deadline
    assert cache.get("a") is None
    assert "a" not in cache
    stats = cache.stats()
    assert stats["expired"] == 1
    assert stats["misses"] == 1
    assert stats["size"] == 0


def test_lru_cache_zero_ttl_never_hits():
    clock = _FakeClock()
    cache = LRUCache(maxsize=4, ttl_seconds=0.0, clock=clock)
    cache["a"] = 1
    assert cache.get("a") is None


def test_lru_cache_reput_refreshes_deadline():
    clock = _FakeClock()
    cache = LRUCache(maxsize=4, ttl_seconds=30.0, clock=clock)
    cache["a"] = 1
    clock.now += 29.0
    cache["a"] = 2  # refresh
    clock.now += 29.0
    assert cache.get("a") == 2


# ---------------------------------------------------------------------------
# Serve-path integration
# ---------------------------------------------------------------------------


def test_serve_caches_carry_the_file_meta_ttl_bound():
    assert (
        _media_metadata_cache.stats()["ttl_seconds"]
        == DEFAULT_FILE_META_CACHE_TTL_SECONDS
    )
    assert (
        _media_body_cache.stats()["ttl_seconds"]
        == DEFAULT_FILE_META_CACHE_TTL_SECONDS
    )
    assert DEFAULT_FILE_META_CACHE_TTL_SECONDS == 30.0


def test_peer_delete_and_id_reuse_is_observed_within_one_ttl(db, _fake_clock):
    _seed(db, "uploads/old/private.txt")

    row, scan_row = _load_servable_metadata(db, _FILENAME)
    assert row["storage_path"] == "uploads/old/private.txt"
    assert scan_row["deleted"] == 0

    # Peer worker: hard-delete the row, then a new upload reuses the id
    # (SQLite reuses the max rowid) under the same served filename with a
    # different storage_path. This node's process-local caches are NOT
    # evicted by the peer's work.
    db.execute("DELETE FROM media_files WHERE id = ?", (_FILE_ID,))
    _seed(db, "uploads/new/public.txt")

    # Within the TTL window the stale cached path is still served (the
    # accepted one-window bound, identical to FileMetaCache).
    _fake_clock.now += 1.0
    row, scan_row = _load_servable_metadata(db, _FILENAME)
    assert row["storage_path"] == "uploads/old/private.txt"

    # Past the window the filename is re-resolved: the replacement row's
    # storage_path is authoritative again.
    _fake_clock.now += DEFAULT_FILE_META_CACHE_TTL_SECONDS + 1.0
    row, scan_row = _load_servable_metadata(db, _FILENAME)
    assert row["storage_path"] == "uploads/new/public.txt"
    assert scan_row == {"scan_status": "clean", "deleted": 0}
