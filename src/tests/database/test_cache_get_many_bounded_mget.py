"""SCALE-85: bulk shared-cache reads must not build one oversized MGET.

``cache_get_many`` is the shared bulk-read choke point for id-derived keys
(bulk presence, blocked-id hydration, recent-message enrichment). A single
large request must not turn into one giant broker command that every worker
pays for. These tests use an in-process fake handle: no real Valkey, no sleeps.
"""

from src.core.database.cache import operations


class _RecordingClient:
    """Fake Valkey handle that records the size of every MGET batch."""

    def __init__(self, count=1201):
        self.batch_sizes = []
        self.store = {f"k:{i}": {"n": i} for i in range(count)}

    def mget_json(self, keys):
        keys = list(keys)
        self.batch_sizes.append(len(keys))
        return {k: self.store[k] for k in keys if k in self.store}

    def get_json(self, key):
        return self.store.get(key)


def _wire(monkeypatch, fake):
    monkeypatch.setattr(operations, "get_client", lambda: fake)
    monkeypatch.setattr(operations, "is_available", lambda: True)


def test_cache_get_many_chunks_large_key_list(monkeypatch):
    fake = _RecordingClient()
    _wire(monkeypatch, fake)

    out = operations.cache_get_many([f"k:{i}" for i in range(1201)])

    assert len(out) == 1201
    assert fake.batch_sizes == [500, 500, 201]
    assert max(fake.batch_sizes) <= operations._MGET_BATCH


def test_cache_get_many_small_audience_keeps_single_round_trip(monkeypatch):
    fake = _RecordingClient()
    _wire(monkeypatch, fake)

    out = operations.cache_get_many(["k:1", "k:2"])

    assert out == {"k:1": {"n": 1}, "k:2": {"n": 2}}
    assert fake.batch_sizes == [2]


def test_cache_get_many_generator_is_not_exhausted(monkeypatch):
    fake = _RecordingClient()
    _wire(monkeypatch, fake)

    out = operations.cache_get_many(iter([f"k:{i}" for i in range(501)]))

    assert len(out) == 501
    assert fake.batch_sizes == [500, 1]


def test_cache_get_many_failed_batch_falls_back_for_every_key(monkeypatch):
    class _FailingChunkClient(_RecordingClient):
        def mget_json(self, keys):
            keys = list(keys)
            self.batch_sizes.append(len(keys))
            if len(self.batch_sizes) > 1:
                raise operations.ValkeyOperationError("boom")
            return {k: self.store[k] for k in keys if k in self.store}

    fake = _FailingChunkClient()
    _wire(monkeypatch, fake)

    out = operations.cache_get_many([f"k:{i}" for i in range(501)])

    assert out == {f"k:{i}": {"n": i} for i in range(501)}
    assert fake.batch_sizes == [500, 1]
