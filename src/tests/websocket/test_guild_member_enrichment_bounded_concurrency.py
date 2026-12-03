"""Guild member enrichment reads are bounded, ordered and fail closed.

A large ``GUILD_MEMBERS_CHUNK`` request fans out one identity read and one
presence read per 500-id chunk. Those reads hit the shared store through the
worker's threadpool/pool. The old semaphore-less ``asyncio.gather`` started
every one at once, so a single request could hold enough shared connections to
exhaust the pool and starve other requests. The fan-out now runs under a fixed
semaphore: reads still overlap, but at most
``_ENRICHMENT_READ_CONCURRENCY`` are in flight, results keep input order, and a
failed read is isolated at its own index so the caller's per-field fallbacks
still apply.

All assertions are scalar/attribute based and the stub never sleeps or talks
to a real store, so the test cannot flake on scheduling or timing.
"""

import asyncio

import pytest

from src.api.websocket.handlers.guild import (
    _ENRICHMENT_READ_CONCURRENCY,
    _bounded_bulk_reads,
)

pytestmark = pytest.mark.unit


class _Tracker:
    def __init__(self):
        self.active = 0
        self.max_active = 0
        self.gate = asyncio.Event()


def _make_read(tracker, index, *, fail=False, release_at=None):
    """Stub read that records peak concurrency without sleeping."""

    async def _read():
        tracker.active += 1
        tracker.max_active = max(tracker.max_active, tracker.active)
        # Deterministic gate: it opens once the expected number of readers has
        # entered. An unbounded fan-out admits all of them before that point;
        # a bounded one admits at most the ceiling.
        if release_at is not None and tracker.active >= release_at:
            tracker.gate.set()
        await tracker.gate.wait()
        tracker.active -= 1
        if fail:
            raise RuntimeError("stored read unavailable")
        return index

    return _read()


def test_concurrency_ceiling_is_a_small_module_constant():
    assert type(_ENRICHMENT_READ_CONCURRENCY) is int
    assert 1 < _ENRICHMENT_READ_CONCURRENCY <= 16


@pytest.mark.asyncio
async def test_bulk_reads_are_bounded_and_preserve_order():
    tracker = _Tracker()
    n = _ENRICHMENT_READ_CONCURRENCY * 3
    reads = [
        _make_read(tracker, i, release_at=_ENRICHMENT_READ_CONCURRENCY)
        for i in range(n)
    ]

    results = await _bounded_bulk_reads(reads)

    # Results come back in INPUT order, not completion order.
    assert results == list(range(n))
    # Never more than the ceiling in flight, and the ceiling is actually used
    # (the reads really overlap instead of being serialized).
    assert tracker.max_active == _ENRICHMENT_READ_CONCURRENCY
    assert tracker.active == 0


@pytest.mark.asyncio
async def test_one_failed_read_is_isolated_at_its_index():
    tracker = _Tracker()
    bad = _ENRICHMENT_READ_CONCURRENCY
    reads = [
        _make_read(
            tracker,
            i,
            fail=(i == bad),
            release_at=_ENRICHMENT_READ_CONCURRENCY,
        )
        for i in range(_ENRICHMENT_READ_CONCURRENCY * 2)
    ]

    results = await _bounded_bulk_reads(reads)

    assert isinstance(results[bad], RuntimeError)
    for i, result in enumerate(results):
        if i != bad:
            assert result == i
    assert tracker.max_active <= _ENRICHMENT_READ_CONCURRENCY
    assert tracker.active == 0


@pytest.mark.asyncio
async def test_empty_fan_out_returns_empty():
    assert await _bounded_bulk_reads([]) == []
