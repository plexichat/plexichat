"""Regression: memory-backend lock release must be owner-validated (fencing).

``MemoryStorage.acquire_lock`` used to hand out the constant token
``"locked"`` and ``release_lock`` ignored its ``token`` argument entirely,
unconditionally releasing the per-key ``threading.Lock``. Any caller --
including a stale holder double-releasing in a ``finally`` block, or code
releasing with the default ``token=None`` -- therefore freed a lock that a
successor might now hold, silently breaking the mutual exclusion the lock
exists to provide (the exact read-modify-write double-spend the lock
guards against). The Valkey backend already owner-validates release via
its compare-and-delete Lua script; the memory backend must fence the same
way with a unique per-acquisition token.
"""

from src.core.ratelimit.storage.memory import MemoryStorage


def test_wrong_or_missing_token_does_not_release():
    store = MemoryStorage()
    token = store.acquire_lock("k", timeout=0.5)
    assert token

    store.release_lock("k", "someone-elses-token")
    store.release_lock("k")  # token=None default must not free either
    store.release_lock("k", "locked")  # the old constant token must not work

    # Still held by the original owner: a contender cannot acquire.
    assert store.acquire_lock("k", timeout=0.05) is None

    # The real owner can still release.
    store.release_lock("k", token)
    successor = store.acquire_lock("k", timeout=0.5)
    assert successor
    store.release_lock("k", successor)


def test_stale_double_release_does_not_free_successor():
    store = MemoryStorage()
    first = store.acquire_lock("k", timeout=0.5)
    assert first
    store.release_lock("k", first)

    second = store.acquire_lock("k", timeout=0.5)
    assert second
    assert second != first

    # Stale holder retries its release (e.g. a finally block running twice):
    # it must not free the successor's lock.
    store.release_lock("k", first)
    assert store.acquire_lock("k", timeout=0.05) is None

    store.release_lock("k", second)
    third = store.acquire_lock("k", timeout=0.5)
    assert third and third not in (first, second)
    store.release_lock("k", third)


def test_release_without_acquire_is_noop_and_hashable_tokens_unique():
    store = MemoryStorage()
    # Releasing a lock nobody holds must not raise or poison later acquires.
    store.release_lock("never-held", "anything")
    store.release_lock("never-held")

    tokens = set()
    for _ in range(5):
        token = store.acquire_lock("k", timeout=0.5)
        assert token
        tokens.add(token)
        store.release_lock("k", token)
    assert len(tokens) == 5
