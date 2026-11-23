"""Regression: the L1 byte ceiling must include cache-key material.

``_mem_cache`` is a process-local dict capped by entry count and by an
approximate byte total (``_MEM_CACHE_MAX_BYTES``). Before this guard the byte
total was computed from *values only* -- ``_approx_cache_size(value)`` -- while
keys (arbitrary-length strings, many derived from request input) were stored in
the dict for free. A workload that writes a handful of entries with very large
keys therefore retained far more memory than the advertised byte cap, with the
entry cap (1000) doing nothing to stop it.

The byte bound is a memory-safety contract, not a value-size hint: a key is
retained for exactly as long as its value. Charge both, and reject a single
key+value pair that cannot fit on its own (same fail-closed rule already used
for oversized values).
"""

import src.core.database.cache.base as base
from src.core.database.cache.base import mem_cache_set


def _reset_l1():
    base._mem_cache.clear()
    base._mem_cache_sizes.clear()
    base._mem_cache_total_bytes = 0
    base._mem_cache_writes_since_reconcile = 0


def test_huge_keys_breach_byte_cap_via_writes(monkeypatch):
    monkeypatch.setattr(base, "_MEM_CACHE_MAX_BYTES", 1024)
    _reset_l1()

    # Four distinct keys of ~512 bytes each with a one-byte value. Values are
    # trivial, so a value-only byte counter sees ~65 bytes per entry and keeps
    # all four; the real retained key material is >2 KiB.
    for i in range(4):
        mem_cache_set(f"k{i}:" + "x" * 512, "v", 60)

    retained_key_bytes = sum(len(k.encode("utf-8")) for k in base._mem_cache)
    assert retained_key_bytes <= 1024, (
        f"retained {retained_key_bytes} bytes of key material under a "
        f"1024-byte cap ({len(base._mem_cache)} entries)"
    )
    assert base._mem_cache_total_bytes <= 1024


def test_single_oversized_key_is_not_cached(monkeypatch):
    monkeypatch.setattr(base, "_MEM_CACHE_MAX_BYTES", 1024)
    _reset_l1()

    mem_cache_set("seed", "v", 60)
    before = set(base._mem_cache)

    mem_cache_set("huge:" + "x" * 5000, "v", 60)

    assert all(not k.startswith("huge:") for k in base._mem_cache)
    assert set(base._mem_cache) == before
    assert base._mem_cache_total_bytes <= 1024
