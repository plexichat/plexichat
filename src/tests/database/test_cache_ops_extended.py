"""Extended targeted tests for the cache layer (mem tier, valkey fallback, serialization)."""

import dataclasses
import enum
import fnmatch
import time

import pytest

from src.core.database.cache import operations
from src.core.database.cache.base import (
    mem_cache_get,
    mem_cache_set,
    mem_cache_delete,
    mem_cache_clear_pattern,
    default_cache_ttl,
)
from src.core.database.cache.serialization import (
    ensure_serializable,
    reconstruct_object,
    register_reconstructable_type,
    generate_cache_key,
)
from src.core.database.valkey_client import ValkeyOperationError


@pytest.fixture(autouse=True)
def _clear_mem_cache():
    """Isolate the module-level in-memory cache between tests."""
    from src.core.database.cache.base import _mem_cache

    _mem_cache.clear()
    yield
    _mem_cache.clear()


class FakeClock:
    def __init__(self, now=1_000_000.0):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


@pytest.fixture
def clock(monkeypatch):
    c = FakeClock()
    monkeypatch.setattr(time, "time", c)
    return c


class FakeValkey:
    """Minimal stand-in for the valkey client used by cache operations."""

    def __init__(self):
        self.store = {}
        self.deleted = []
        self.keys_calls = 0

    def get_json(self, key):
        return self.store.get(key)

    def set_json(self, key, value, ttl=None):
        self.store[key] = value

    def delete(self, *keys):
        self.deleted.extend(keys)
        for k in keys:
            self.store.pop(k, None)
        return len(keys)

    def keys(self, pattern):
        self.keys_calls += 1
        return [k for k in self.store if fnmatch.fnmatch(k, pattern)]

    def mget_json(self, keys):
        return {k: self.store.get(k) for k in keys}


@pytest.fixture
def valkey_off(monkeypatch):
    monkeypatch.setattr(operations, "get_client", lambda: None)
    monkeypatch.setattr(operations, "is_available", lambda: False)


@pytest.fixture
def valkey_on(monkeypatch):
    client = FakeValkey()
    monkeypatch.setattr(operations, "get_client", lambda: client)
    monkeypatch.setattr(operations, "is_available", lambda: True)
    return client


# ---------------------------------------------------------------------------
# In-memory tier
# ---------------------------------------------------------------------------


def test_mem_set_get():
    mem_cache_set("k", "v", 60)
    assert mem_cache_get("k") == "v"


def test_mem_expiry(clock):
    mem_cache_set("k", "v", 60)
    clock.advance(61)
    assert mem_cache_get("k") is None


def test_mem_expiry_removes_entry(clock):
    mem_cache_set("k", "v", 60)
    clock.advance(61)
    mem_cache_get("k")
    from src.core.database.cache.base import _mem_cache

    assert "k" not in _mem_cache


def test_mem_ttl_boundary_exact(clock):
    mem_cache_set("k", "v", 60)
    clock.advance(60)  # expiry == now -> expired (expiry > now is required)
    assert mem_cache_get("k") is None


def test_mem_ttl_boundary_before(clock):
    mem_cache_set("k", "v", 60)
    clock.advance(59.999)
    assert mem_cache_get("k") == "v"


def test_mem_delete():
    mem_cache_set("k", "v", 60)
    assert mem_cache_delete("k") is True
    assert mem_cache_delete("k") is False
    assert mem_cache_get("k") is None


@pytest.mark.parametrize(
    ("pattern", "keys", "expected_matches"),
    [
        ("presence:*", ["presence:1", "presence:2", "session:1"], 2),
        ("*:1", ["presence:1", "presence:2", "session:1"], 2),
        ("nope*", ["presence:1"], 0),
        ("*", ["a", "b"], 2),
    ],
)
def test_mem_clear_pattern(pattern, keys, expected_matches):
    for i, k in enumerate(keys):
        mem_cache_set(k, i, 60)
    assert mem_cache_clear_pattern(pattern) == expected_matches


@pytest.mark.parametrize(
    "pattern",
    [
        "*",
        "**",
        "msg:obj:*",
        "msg:**",
        "*:1",
        "*obj:1*",
        "msg:*:7",
        "msg:obj:*7",
        "a*a",
        "*a*a*",
        "msg:obj:1?3",
        "presence:user[0-9]",
        "token_verify:str:4?",
        "presence:user7",
        "missing",
    ],
)
def test_mem_matching_keys_star_fast_path_matches_fnmatch(pattern):
    """Star-only patterns take the regex-free path; the matched set must
    stay identical to ``fnmatch`` (incl. non-overlap, e.g. ``a*a``)."""
    from src.core.database.cache.base import _mem_cache, mem_cache_matching_keys

    for key in [
        "a",
        "aa",
        "aba",
        "msg:obj:1",
        "msg:obj:12",
        "msg:obj:123",
        "msg:obj:7",
        "presence:user7",
        "presence:user0",
        "token_verify:str:49",
        "session:1",
    ]:
        _mem_cache[key] = (9_999_999_999, 1)
    expected = [k for k in list(_mem_cache) if fnmatch.fnmatch(str(k), pattern)]
    assert mem_cache_matching_keys(pattern) == expected


def test_clear_flights_for_pattern_uses_matching_keys():
    """SWR/flight cleanup must drop exactly the pattern-matching entries."""
    from src.core.database.cache import decorators
    from src.core.database.cache.decorators import _clear_flights_for_pattern_locked

    saved = (
        dict(decorators._swr_meta),
        dict(decorators._sync_inflight),
        dict(decorators._async_inflight),
    )
    try:
        decorators._swr_meta.update(
            {
                "presence:user1": (0.0, 0.0),
                "presence:user2": (0.0, 0.0),
                "session:1": (0.0, 0.0),
            }
        )
        decorators._sync_inflight["presence:user1"] = object()  # type: ignore[assignment]
        decorators._sync_inflight["session:1"] = object()  # type: ignore[assignment]
        _clear_flights_for_pattern_locked("presence:*")
        assert "presence:user1" not in decorators._swr_meta
        assert "presence:user2" not in decorators._swr_meta
        assert "session:1" in decorators._swr_meta
        assert "presence:user1" not in decorators._sync_inflight
        assert "session:1" in decorators._sync_inflight
    finally:
        decorators._swr_meta.clear()
        decorators._swr_meta.update(saved[0])
        decorators._sync_inflight.clear()
        decorators._sync_inflight.update(saved[1])
        decorators._async_inflight.clear()
        decorators._async_inflight.update(saved[2])


@pytest.mark.parametrize(
    "pattern",
    [
        "presence:*",
        "presence:user:12",
        "presence:user:1?",
        "presence:user:[0-9]",
        "*:42",
        "missing:*",
        "*",
    ],
)
def test_clear_shared_backed_pattern_matches_fnmatch(pattern):
    """Shared-backed provenance cleanup must drop exactly the matches.

    ``_clear_shared_backed_pattern`` reuses the regex-free
    ``base._matching_keys`` matcher; the surviving registry must equal the
    old per-key ``fnmatch.fnmatch`` result for every pattern shape (star,
    exact, ``?``/``[...]``, leading-star and no-match).
    """
    saved = dict(operations._shared_backed_keys)
    keys = [
        "presence:user:1",
        "presence:user:12",
        "presence:user:42",
        "session:1",
        "msg:obj:42",
    ]
    try:
        operations._shared_backed_keys.clear()
        for key in keys:
            operations._shared_backed_keys[key] = None
        operations._clear_shared_backed_pattern(pattern)
        expected = [k for k in keys if not fnmatch.fnmatch(k, pattern) and k != pattern]
        assert list(operations._shared_backed_keys) == expected
    finally:
        operations._shared_backed_keys.clear()
        operations._shared_backed_keys.update(saved)


@pytest.fixture
def _shared_backed_saved():
    saved_keys = dict(operations._shared_backed_keys)
    saved_index = {
        name: set(bucket)
        for name, bucket in operations._shared_backed_prefix_index.items()
    }
    saved_suffix_index = {
        name: set(bucket)
        for name, bucket in operations._shared_backed_suffix_index.items()
    }
    saved_total = operations._shared_backed_index_total
    saved_names = list(operations._shared_backed_prefix_names_sorted)
    try:
        yield
    finally:
        operations._shared_backed_keys.clear()
        operations._shared_backed_keys.update(saved_keys)
        operations._shared_backed_prefix_index.clear()
        operations._shared_backed_prefix_index.update(saved_index)
        operations._shared_backed_prefix_names_sorted[:] = saved_names
        operations._shared_backed_suffix_index.clear()
        operations._shared_backed_suffix_index.update(saved_suffix_index)
        operations._shared_backed_index_total = saved_total


def _assert_shared_backed_index_consistent():
    assert operations._shared_backed_index_total == len(operations._shared_backed_keys)
    assert operations._shared_backed_prefix_names_sorted == sorted(
        operations._shared_backed_prefix_index
    )
    for key in operations._shared_backed_keys:
        bucket = operations._shared_backed_prefix_index[key.partition(":")[0]]
        assert key in bucket
        suffix_bucket = operations._shared_backed_suffix_index[key.rpartition(":")[2]]
        assert key in suffix_bucket


@pytest.mark.parametrize(
    "pattern",
    [
        "presence:*",
        "presence:user:1*",
        "presence:user:1?",
        "presence:user:[0-9]",
        "presence:user:12",
        "pres*",
        "*:42",
        "user_api:*:TokenInfo:42",
        "missing:*",
        "*",
    ],
)
def test_clear_shared_backed_pattern_bucket_index(_shared_backed_saved, pattern):
    """Namespaced clears match only their bucket, with fnmatch survivors.

    Keys are registered through ``_mark_shared_backed`` (the production
    path that maintains ``_shared_backed_prefix_index``); a pattern with a
    literal first segment must drop exactly the ``fnmatch`` matches and
    leave the index consistent with the surviving registry.
    """
    operations._shared_backed_keys.clear()
    operations._shared_backed_prefix_index.clear()
    operations._shared_backed_prefix_names_sorted.clear()
    operations._shared_backed_suffix_index.clear()
    operations._shared_backed_index_total = 0
    keys = [
        "presence:user:1",
        "presence:user:12",
        "presence:user:42",
        "presence:other:42",
        "session:1",
        "msg:obj:42",
        "user_api:current_user:TokenInfo:42",
        "user_api:bot:7:42",
    ]
    for key in keys:
        operations._mark_shared_backed(key)
    operations._clear_shared_backed_pattern(pattern)
    expected = [k for k in keys if not fnmatch.fnmatch(k, pattern) and k != pattern]
    assert list(operations._shared_backed_keys) == expected
    _assert_shared_backed_index_consistent()


@pytest.mark.parametrize(
    "pattern",
    [
        "*:42",
        "*user:42",
        "*:TokenInfo:42",
        "*TokenInfo:42",
        "?:user:42",
        "*:[0-9]:42",
        "*:missing:99",
        "*user:4?",
        "*:user:[0-9]",
        "*user:1[0-9]",
        "*42",
        "*:user:42*",
    ],
)
def test_clear_shared_backed_pattern_suffix_bucket_index(_shared_backed_saved, pattern):
    """Leading-wildcard clears ending in a literal ``:<segment>`` tail.

    Such patterns match-test only the last-segment bucket in
    ``_shared_backed_suffix_index``; tails that are not a literal final
    segment (``?``/``[...]``/trailing-star shapes) keep the full scan.
    Either way the survivors must equal the ``fnmatch`` result and both
    indexes stay consistent with the surviving registry.
    """
    operations._shared_backed_keys.clear()
    operations._shared_backed_prefix_index.clear()
    operations._shared_backed_prefix_names_sorted.clear()
    operations._shared_backed_suffix_index.clear()
    operations._shared_backed_index_total = 0
    keys = [
        "presence:user:1",
        "presence:user:12",
        "presence:user:42",
        "presence:other:42",
        "session:1",
        "msg:obj:42",
        "user_api:current_user:TokenInfo:42",
        "user_api:bot:7:42",
    ]
    for key in keys:
        operations._mark_shared_backed(key)
    operations._clear_shared_backed_pattern(pattern)
    expected = [k for k in keys if not fnmatch.fnmatch(k, pattern) and k != pattern]
    assert list(operations._shared_backed_keys) == expected
    _assert_shared_backed_index_consistent()


@pytest.mark.parametrize(
    "pattern",
    [
        "presence:*:user:42",
        "presence:*:user:99",
        "presence:*:42",
        "presence:user:*",
        "user_api:*:TokenInfo:42",
        "user_api:bot:*:42",
        "user_api:*:TokenInfo:99",
        "missing:*:42",
        "presence:*:user:4?",
        "presence:*:user:[0-9]",
        "pres*:*:42",
        "pres*:*:99",
        "pres*:user:42",
        "p*:user:42",
        "pres*:*:user:42",
        "pres*:user:4?",
        "pres*:user:[0-9]",
        "pres*42",
        "missing*:*:42",
        "session*:*:1",
    ],
)
def test_clear_shared_backed_pattern_picks_smaller_bucket(
    _shared_backed_saved, pattern
):
    """Both-derivable clears match-test the smaller bucket.

    Patterns such as ``presence:*:user:42`` have both a literal namespace
    bucket and a literal last-segment bucket; either superset decides the
    matched set (via ``_matching_keys``), so choosing the smaller leaves
    the survivors equal to the ``fnmatch`` result -- including the
    suffix-empty no-match case -- and both indexes consistent. The
    colon-free literal-prefix shapes (``pres*:*:42``) are both-derivable
    too: their prefix union spans every namespace the literal prefixes,
    so they take the same smaller-bucket choice against the suffix bucket.
    """
    operations._shared_backed_keys.clear()
    operations._shared_backed_prefix_index.clear()
    operations._shared_backed_prefix_names_sorted.clear()
    operations._shared_backed_suffix_index.clear()
    operations._shared_backed_index_total = 0
    keys = [
        "presence:user:1",
        "presence:user:2",
        "presence:user:3",
        "presence:user:12",
        "presence:user:42",
        "presence:other:42",
        "presence:other:7",
        "session:1",
        "msg:obj:42",
        "user_api:current_user:TokenInfo:42",
        "user_api:bot:7:42",
        "user_api:bot:8:43",
    ]
    for key in keys:
        operations._mark_shared_backed(key)
    operations._clear_shared_backed_pattern(pattern)
    expected = [k for k in keys if not fnmatch.fnmatch(k, pattern) and k != pattern]
    assert list(operations._shared_backed_keys) == expected
    _assert_shared_backed_index_consistent()


@pytest.mark.parametrize(
    "pattern",
    [
        "pres*:*:999999",
        "pres*:*:42",
        "pres*:user:42",
        "prea*:*:42",
        "pres*:*42",
        "prea*",
    ],
)
def test_clear_shared_backed_pattern_colon_free_prefix_union(
    _shared_backed_saved, pattern
):
    """Colon-free prefix unions across several namespaces stay equivalent.

    ``pres*`` prefixes multiple namespace buckets, so the smaller-bucket
    choice must weigh the whole union: the suffix-empty shape matches
    nothing, ``pres*:*:42`` takes the suffix bucket once the counted
    union exceeds it, and ``prea*:*:42`` keeps the (smaller) prefix
    union. Survivors equal the ``fnmatch`` result in every shape and
    both indexes stay consistent.
    """
    operations._shared_backed_keys.clear()
    operations._shared_backed_prefix_index.clear()
    operations._shared_backed_prefix_names_sorted.clear()
    operations._shared_backed_suffix_index.clear()
    operations._shared_backed_index_total = 0
    keys = [
        "prea:user:1",
        "prea:user:42",
        "prea:other:7",
        "presb:user:2",
        "presb:user:42",
        "presc:x:42",
        "presence:user:42",
        "other:user:42",
    ]
    for key in keys:
        operations._mark_shared_backed(key)
    operations._clear_shared_backed_pattern(pattern)
    expected = [k for k in keys if not fnmatch.fnmatch(k, pattern) and k != pattern]
    assert list(operations._shared_backed_keys) == expected
    _assert_shared_backed_index_consistent()


def test_clear_shared_backed_pattern_rebuilds_after_direct_mutation(
    _shared_backed_saved,
):
    """Direct dict edits (white-box tests) must not strand the index.

    A fixture-style ``clear()`` plus direct insertion leaves the indexed
    count disagreeing with the registry size, so the next pattern clear
    rebuilds the bucket index before matching.
    """
    operations._shared_backed_keys.clear()
    for key in ("presence:user:1", "session:1"):
        operations._shared_backed_keys[key] = None
    operations._clear_shared_backed_pattern("presence:*")
    assert list(operations._shared_backed_keys) == ["session:1"]
    _assert_shared_backed_index_consistent()


def test_shared_backed_index_fifo_eviction_and_single_clear(
    _shared_backed_saved, monkeypatch
):
    """FIFO eviction and single-key clears keep buckets in sync."""
    operations._shared_backed_keys.clear()
    operations._shared_backed_prefix_index.clear()
    operations._shared_backed_prefix_names_sorted.clear()
    operations._shared_backed_suffix_index.clear()
    operations._shared_backed_index_total = 0
    monkeypatch.setattr(operations, "_SHARED_BACKED_MAX_KEYS", 3)
    for key in ("a:1", "b:1", "a:2", "b:2"):
        operations._mark_shared_backed(key)
    # Oldest mark (a:1) was evicted from both structures.
    assert operations._is_shared_backed("a:1") is False
    assert list(operations._shared_backed_keys) == ["b:1", "a:2", "b:2"]
    _assert_shared_backed_index_consistent()
    operations._clear_shared_backed("a:2")
    assert operations._is_shared_backed("a:2") is False
    _assert_shared_backed_index_consistent()


# ---------------------------------------------------------------------------
# cache_set / cache_get with valkey unavailable -> mem tier
# ---------------------------------------------------------------------------


def test_set_get_mem_fallback(valkey_off):
    assert operations.cache_set("k", {"a": 1}) is True
    assert operations.cache_get("k") == {"a": 1}


def test_get_missing_returns_none(valkey_off):
    assert operations.cache_get("missing") is None


def test_cache_get_serves_mem_on_valkey_miss(valkey_on):
    # Write only reached the mem tier (e.g. a previous valkey write failure):
    # cache_get must still serve the L1 copy even though valkey is healthy.
    mem_cache_set("stale-key", "mem-value", 60)
    assert operations.cache_get("stale-key") == "mem-value"


def test_cache_get_prefers_valkey_on_hit(valkey_on):
    client = valkey_on
    client.store["k"] = {"source": "valkey"}
    mem_cache_set("k", {"source": "mem"}, 60)
    assert operations.cache_get("k") == {"source": "valkey"}


def test_cache_delete_both_tiers(valkey_on):
    client = valkey_on
    client.store["k"] = 1
    mem_cache_set("k", 1, 60)
    assert operations.cache_delete("k") is True
    assert client.deleted == ["k"]
    assert operations.cache_get("k") is None


def test_invalidate_cached_alias(valkey_off):
    operations.cache_set("k", 1)
    assert operations.invalidate_cached("k") is True
    assert operations.cache_get("k") is None


def test_cache_set_error_falls_back_to_mem(monkeypatch, valkey_on):
    class Broken(FakeValkey):
        def set_json(self, key, value, ttl=None):
            raise ValkeyOperationError("boom")

    monkeypatch.setattr(operations, "get_client", lambda: Broken())
    assert operations.cache_set("k", 42) is True
    assert operations.cache_get("k") == 42


# ---------------------------------------------------------------------------
# cache_get_many
# ---------------------------------------------------------------------------


def test_get_many_empty(valkey_on):
    assert operations.cache_get_many([]) == {}


def test_get_many_mem_fallback(valkey_off):
    operations.cache_set("a", 1)
    operations.cache_set("b", 2)
    assert operations.cache_get_many(["a", "b", "c"]) == {"a": 1, "b": 2}


def test_get_many_valkey_mget(valkey_on):
    client = valkey_on
    client.store["x"] = {"n": 1}
    client.store["y"] = {"n": 2}
    assert operations.cache_get_many(["x", "y", "z"]) == {"x": {"n": 1}, "y": {"n": 2}}


def test_get_many_fallback_on_error(monkeypatch, valkey_on):
    class Broken(FakeValkey):
        def mget_json(self, keys):
            raise ValkeyOperationError("boom")

    # One stable client instance: cache_set writes it, the mget path on the
    # same instance raises, and the cache_get fallback loop must then serve
    # the value back through get_json/mem rather than return an empty dict.
    broken = Broken()
    monkeypatch.setattr(operations, "get_client", lambda: broken)
    operations.cache_set("q", 7)
    assert operations.cache_get_many(["q"]) == {"q": 7}


# ---------------------------------------------------------------------------
# invalidate_pattern
# ---------------------------------------------------------------------------


def test_invalidate_pattern_valkey_and_mem(valkey_on):
    client = valkey_on
    client.store["presence:1"] = 1
    client.store["presence:2"] = 2
    client.store["other"] = 3
    mem_cache_set("presence:9", 9, 60)
    n = operations.invalidate_pattern("presence:*")
    assert n == 3  # 2 valkey + 1 mem
    assert operations.cache_get("other") == 3
    assert operations.cache_get("presence:1") is None
    assert operations.cache_get("presence:9") is None


def test_invalidate_pattern_mem_only(valkey_off):
    operations.cache_set("sess:1", 1)
    assert operations.invalidate_pattern("sess:*") == 1
    assert operations.cache_get("sess:1") is None


# ---------------------------------------------------------------------------
# Serialization
# ---------------------------------------------------------------------------


class _Color(enum.Enum):
    RED = "red"
    BLUE = "blue"


@dataclasses.dataclass
class _Point:
    x: int
    y: int


class _Duck:
    def __init__(self, name):
        self.name = name

    def model_dump(self):
        return {"name": self.name}


class _OldStyle:
    def __init__(self, n):
        self.n = n

    def dict(self):
        return {"n": self.n}


# Reconstruction is allowlist-only (untrusted cache payloads must never be
# able to instantiate arbitrary classes), so the local round-trip fixtures
# must be registered explicitly.
register_reconstructable_type(_Color, _Point, _Duck, _OldStyle)


@pytest.mark.parametrize(
    "value",
    [
        None,
        True,
        False,
        0,
        42,
        -1,
        3.14,
        "string",
        "",
        [1, 2, 3],
        {"a": 1, "b": [2, 3]},
        ("tuple", 1),  # tuples become lists
        {1, 2, 3},  # sets become lists
    ],
)
def test_ensure_serializable_primitives(value):
    out = ensure_serializable(value)
    if isinstance(value, tuple):
        assert out == list(value)
    elif isinstance(value, set):
        assert sorted(out) == sorted(value)
    else:
        assert out == value


def test_serializable_enum_becomes_value():
    assert ensure_serializable(_Color.RED) == "red"


def test_serializable_dataclass_round_trip():
    data = ensure_serializable(_Point(1, 2))
    assert data["x"] == 1
    assert data["y"] == 2
    assert "__type__" in data
    back = reconstruct_object(data)
    assert isinstance(back, _Point)
    assert back.x == 1 and back.y == 2


def test_serializable_model_dump_round_trip():
    data = ensure_serializable(_Duck("ducky"))
    assert data["name"] == "ducky"
    assert "__type__" in data
    back = reconstruct_object(data)
    assert isinstance(back, _Duck)
    assert back.name == "ducky"


def test_serializable_old_style_dict_round_trip():
    data = ensure_serializable(_OldStyle(7))
    assert data["n"] == 7
    assert "__type__" in data
    back = reconstruct_object(data)
    assert isinstance(back, _OldStyle)
    assert back.n == 7


def test_serializable_nested_round_trip():
    data = ensure_serializable({"pt": _Point(3, 4), "color": _Color.BLUE})
    back = reconstruct_object(data)
    assert isinstance(back["pt"], _Point)
    assert back["pt"].y == 4
    assert back["color"] == "blue"


def test_reconstruct_unknown_type_returns_dict():
    data = {"__type__": "no.such.module.Cls", "a": 1}
    assert reconstruct_object(data) == {"a": 1}


def test_reconstruct_enum_branch():
    data = {"__type__": f"{_Color.__module__}.{_Color.__qualname__}", "value": "red"}
    out = reconstruct_object(data)
    # Enum reconstruction returns the enum member (round-trip fidelity).
    assert out is _Color.RED


def test_reconstruct_plain_dict_no_type():
    assert reconstruct_object({"a": {"b": 1}}) == {"a": {"b": 1}}


def test_reconstruct_list():
    assert reconstruct_object([{"a": 1}, 2]) == [{"a": 1}, 2]


# ---------------------------------------------------------------------------
# generate_cache_key
# ---------------------------------------------------------------------------


def test_key_stable_for_same_args():
    assert generate_cache_key("pfx", 1, "two", k=3) == generate_cache_key(
        "pfx", 1, "two", k=3
    )


def test_key_differs_for_diff_args():
    assert generate_cache_key("pfx", 1) != generate_cache_key("pfx", 2)


def test_key_kwargs_sorted():
    assert generate_cache_key("pfx", a=1, b=2) == generate_cache_key("pfx", b=2, a=1)


def test_key_dict_hashed():
    k1 = generate_cache_key("pfx", {"a": 1, "b": 2})
    k2 = generate_cache_key("pfx", {"b": 2, "a": 1})
    k3 = generate_cache_key("pfx", {"a": 1, "b": 3})
    assert k1 == k2
    assert k1 != k3


def test_key_includes_prefix():
    assert generate_cache_key("user", 1).startswith("user:")


def test_key_for_object_like_user():
    class User:
        user_id = 5

    assert "User:5" in generate_cache_key("k", User())


# ---------------------------------------------------------------------------
# default_ttl
# ---------------------------------------------------------------------------


def test_default_cache_ttl_is_int():
    ttl = default_cache_ttl()
    assert isinstance(ttl, int)
    assert ttl > 0


def test_cache_stats_updated(valkey_on):
    operations.cache_get("missing-key")
    stats = operations.get_cache_stats()
    assert stats["misses"] >= 1
