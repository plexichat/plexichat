"""Shared RBAC epoch reads must never move backwards.

``_ValkeySharedEpochStore`` mirrors Valkey RBAC counters in-process so the hot
permission-check path stays free of a round-trip. A stale replica read (or a
Valkey restart / FLUSHDB) can hand back an epoch smaller than one this worker
already observed. The reader now clamps every observed value to a per-scope
high-water mark, so the epoch is monotonic at the source instead of relying on
one consumer's bounded LRU. In-process only: fake client, controllable clock,
no Valkey, no sleeps -- scalar/attribute assertions.
"""

from src.core.servers.channel_access_cache import (
    ChannelAccessCache,
    _ValkeySharedEpochStore,
)

SERVER = 100
USER = 7
CHANNEL = 900
PERM = "messages.read"


class FakeClient:
    """Minimal Valkey stand-in whose values can be rewound to simulate staleness."""

    def __init__(self, **values):
        self.values = dict(values)

    def get(self, key):
        return self.values.get(key)

    def incr(self, key):
        self.values[key] = int(self.values.get(key, 0)) + 1
        return self.values[key]


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


def _store(client, clock):
    store = _ValkeySharedEpochStore(clock=clock)
    store._client = lambda: client
    return store


def test_read_never_regresses_after_stale_replica_value():
    clock = Clock()
    client = FakeClient(
        **{
            "rbac:epoch:s:100": 100,
            "rbac:epoch:u:100:7": 40,
        }
    )
    store = _store(client, clock)

    assert store.read(SERVER, USER) == (100, 40)

    # Rewind the backend (stale replica / FLUSHDB) and expire the local mirror.
    client.values["rbac:epoch:s:100"] = 5
    client.values["rbac:epoch:u:100:7"] = 2
    clock.now += 10.0

    assert store.read(SERVER, USER) == (100, 40)


def test_bump_advances_from_high_water_after_backend_rewind():
    clock = Clock()
    client = FakeClient(
        **{
            "rbac:epoch:s:100": 100,
            "rbac:epoch:u:100:7": 40,
        }
    )
    store = _store(client, clock)

    assert store.read(SERVER, USER) == (100, 40)

    # A restart reset the counters; INCR now returns small values.
    client.values["rbac:epoch:s:100"] = 1
    client.values["rbac:epoch:u:100:7"] = 1
    bumped = store.bump(SERVER, USER)

    assert bumped[0] > 100
    assert bumped[1] > 40
    assert store.read(SERVER, USER) == bumped


def test_worker_version_survives_consumer_lru_forgetting_scope():
    # Tiny epoch LRU so the consumer's own bounded guard forgets the scope;
    # the high-water guard in the shared store is what keeps this monotonic.
    cache = ChannelAccessCache(max_epoch_entries=1)
    store = cache._shared
    client = FakeClient(**{"rbac:epoch:s:100": 100})
    store._client = lambda: client
    clock = Clock()
    store._clock = clock
    cache._clock = clock

    first = cache.version(SERVER, USER)
    assert first == (100, 0)

    # A different scope through the same cache evicts (SERVER, USER) from the
    # consumer's bounded ``_shared_seen`` registry.
    cache.version(SERVER, USER + 1)

    # Stale replica read rewinds the shared counter, and the mirror expires.
    client.values["rbac:epoch:s:100"] = 5
    clock.now += 10.0

    again = cache.version(SERVER, USER)
    assert again >= first
    assert again[0] == 100
