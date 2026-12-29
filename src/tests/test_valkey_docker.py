"""
Real Valkey integration tests.

``src/tests/test_valkey.py`` covers the client against ``FakeGlideClient``,
an in-memory stand-in for the GLIDE API. That catches logic errors in the
mixins but not disagreements with the server: type coercion, SCAN cursors,
Lua script semantics and pub/sub delivery only exist once a real Valkey is
answering. These tests exercise those paths against a live instance.

The ``valkey_client`` / ``async_valkey_client`` fixtures start a throwaway
container (or use ``VALKEY_HOST``/``VALKEY_PORT``) and SKIP VISIBLY when no
server can be reached, so the suite is safe to run anywhere.
"""

import asyncio
import json
import threading
import time
from typing import Any

import pytest

pytestmark = [pytest.mark.needs_valkey, pytest.mark.integration]


class TestRealValkeyBasics:
    """String keyspace against a live server."""

    def test_set_get_delete_roundtrip(self, valkey_client):
        assert valkey_client.set("greeting", "hello") is True
        assert valkey_client.get("greeting") == "hello"

        # Overwriting an existing key is a plain SET, not an error.
        assert valkey_client.set("greeting", "goodbye") is True
        assert valkey_client.get("greeting") == "goodbye"

        assert valkey_client.delete("greeting") == 1
        assert valkey_client.get("greeting") is None

    def test_missing_key_is_none_not_error(self, valkey_client):
        assert valkey_client.get("never-written") is None
        assert valkey_client.delete("never-written") == 0

    def test_ttl_round_trip_and_expiry(self, valkey_client):
        assert valkey_client.set("short", "lived", ttl=30) is True
        remaining = valkey_client.ttl("short")
        assert 0 < remaining <= 30

        # A key without a TTL reports -1; a missing key reports -2.
        valkey_client.set("forever", "value")
        assert valkey_client.ttl("forever") == -1
        assert valkey_client.ttl("absent") == -2

        assert valkey_client.expire("forever", 45) is True
        assert 0 < valkey_client.ttl("forever") <= 45

    def test_exists_is_boolean(self, valkey_client):
        valkey_client.set("present", "v")
        assert valkey_client.exists("present") is True
        assert valkey_client.exists("missing") is False

    def test_binary_values_survive_the_server(self, valkey_client):
        payload = bytes(range(256))
        assert valkey_client.set_bin("blob", payload) is True
        assert valkey_client.get_bin("blob") == payload

    def test_keys_are_prefixed_and_stripped(self, valkey_client):
        valkey_client.set("alpha", "1")
        valkey_client.set("beta", "2")

        names = valkey_client.keys("*")
        assert "alpha" in names
        assert "beta" in names
        # The prefix is a storage detail; callers never see it.
        assert all(not name.startswith("pytest:") for name in names)

        pattern = valkey_client.keys("al*")
        assert pattern == ["alpha"]

    def test_scan_walks_every_page(self, valkey_client):
        """``keys`` pages through SCAN; the double only ever returns one page.

        A cursor-termination bug (comparing a ``str`` cursor against the
        ``bytes`` the driver returns, say) would silently truncate the
        result at the first batch on a real server.
        """
        expected = {f"bulk:{i}" for i in range(250)}
        for name in expected:
            valkey_client.set(name, "v")

        assert set(valkey_client.keys("bulk:*")) == expected
        assert valkey_client.flush_prefix() == len(expected)

    def test_flush_prefix_removes_only_our_keys(self, valkey_client):
        valkey_client.set("one", "1")
        valkey_client.set("two", "2")
        assert valkey_client.flush_prefix() == 2
        assert valkey_client.keys("*") == []

    def test_health_check_reports_live_latency(self, valkey_client):
        health = valkey_client.health_check()
        assert health["enabled"] is True
        assert health["connected"] is True
        assert health["responsive"] is True
        assert health["latency_ms"] is not None


class TestRealValkeyDataStructures:
    """Hash, list, set, counter and JSON commands on a real server."""

    def test_hash_round_trip(self, valkey_client):
        assert valkey_client.hset("h", "name", "Alice") == 1
        assert valkey_client.hset("h", "name", "Alice") == 0  # no new field

        valkey_client.hmset("h", {"email": "alice@example.com", "age": 30})
        assert valkey_client.hget("h", "name") == "Alice"

        everything = valkey_client.hgetall("h")
        assert everything["email"] == "alice@example.com"

        assert valkey_client.hdel("h", "age") == 1
        assert valkey_client.hget("h", "age") is None

        # A hash with no fields left is gone from the keyspace.
        assert valkey_client.delete("h") == 1

    def test_list_round_trip(self, valkey_client):
        valkey_client.rpush("queue", "a", "b", "c")
        assert valkey_client.llen("queue") == 3
        assert valkey_client.lrange("queue", 0, -1) == ["a", "b", "c"]

        valkey_client.lpush("queue", "z")
        assert valkey_client.lpop("queue") == "z"
        assert valkey_client.rpop("queue") == "c"

        assert valkey_client.ltrim("queue", 0, 0) is True
        assert valkey_client.lrange("queue", 0, -1) == ["a"]

    def test_set_round_trip(self, valkey_client):
        assert valkey_client.sadd("tags", "python", "valkey") == 2
        assert valkey_client.sadd("tags", "python") == 0  # already a member

        assert valkey_client.sismember("tags", "python") is True
        assert valkey_client.sismember("tags", "java") is False
        assert valkey_client.smembers("tags") == {"python", "valkey"}

        assert valkey_client.srem("tags", "java") == 0
        assert valkey_client.srem("tags", "python") == 1

    def test_counter_is_atomic_across_calls(self, valkey_client):
        assert valkey_client.incr("count") == 1
        assert valkey_client.incr("count") == 2
        assert valkey_client.incr("count", 5) == 7
        assert valkey_client.decr("count", 2) == 5

    def test_json_round_trip(self, valkey_client):
        payload = {"name": "Alice", "tags": ["a", "b"], "nested": {"n": 1}}
        assert valkey_client.set_json("doc", payload) is True
        assert valkey_client.get_json("doc") == payload

        valkey_client.set_json("doc2", {"name": "Bob"})
        bulk = valkey_client.mget_json(["doc", "doc2", "absent"])
        assert set(bulk) == {"doc", "doc2"}
        assert bulk["doc2"] == {"name": "Bob"}

    def test_mget_json_empty_selection(self, valkey_client):
        assert valkey_client.mget_json([]) == {}

    def test_non_string_scalars_are_encodable(self, valkey_client):
        """``ValkeyValue`` promises int/float support; GLIDE only sends bytes.

        A raw int reaching the driver raises ``TypeError: Unsupported
        argument type: <class 'int'>``, which the in-memory double never
        reproduced because it stringifies whatever it is handed.
        """
        assert valkey_client.set("int", 7) is True
        assert valkey_client.get("int") == "7"
        assert valkey_client.set("float", 1.5) is True
        assert valkey_client.get("float") == "1.5"

        valkey_client.rpush("list", 1, 2, "three")
        assert valkey_client.lrange("list", 0, -1) == ["1", "2", "three"]

        assert valkey_client.sadd("set", 1, "two") == 2
        assert valkey_client.sismember("set", 1) is True

        valkey_client.hset("hash", "n", 42)
        assert valkey_client.hget("hash", "n") == "42"


class TestRealValkeyLocks:
    """Distributed locks, which depend on server-side conditional SET."""

    def test_acquire_and_release(self, valkey_client):
        token = valkey_client.acquire_lock("job", timeout=1.0)
        assert token is not None
        assert valkey_client.release_lock("job", token) is True
        # Released means acquirable again straight away.
        assert valkey_client.acquire_lock("job", timeout=1.0) is not None

    def test_second_holder_is_locked_out(self, valkey_client):
        first = valkey_client.acquire_lock("busy", timeout=1.0)
        assert first is not None

        start = time.time()
        assert valkey_client.acquire_lock("busy", timeout=0.3) is None
        assert time.time() - start >= 0.2

        valkey_client.release_lock("busy", first)

    def test_wrong_token_cannot_release(self, valkey_client):
        token = valkey_client.acquire_lock("owned", timeout=1.0)
        assert token is not None

        assert valkey_client.release_lock("owned", "not-the-token") is False
        # Still held: the failed release must not have deleted the lock.
        assert valkey_client.acquire_lock("owned", timeout=0.2) is None

        assert valkey_client.release_lock("owned", token) is True

    def test_lock_expires_with_its_ttl(self, valkey_client):
        token = valkey_client.acquire_lock("ttl-lock", timeout=1.0, lock_timeout=200)
        assert token is not None
        time.sleep(0.5)
        # The lock's own TTL elapsed, so anyone may take it now.
        assert valkey_client.acquire_lock("ttl-lock", timeout=0.5) is not None


class TestRealValkeyPubSub:
    """Pub/sub against a real server."""

    def test_publish_and_receive(self, valkey_client):
        valkey_client.subscribe("events")

        # Give the server a moment to register the subscription, then publish
        # until it lands: the subscriber count is only observable after the
        # SUBSCRIBE round trip completes on the server side.
        deadline = time.time() + 5.0
        delivered = False
        while time.time() < deadline:
            valkey_client.publish("events", "payload")
            time.sleep(0.05)
            message = valkey_client.try_get_pubsub_message()
            if message is not None:
                delivered = True
                break

        valkey_client.unsubscribe("events")
        assert delivered is True

    def test_publish_without_subscribers(self, valkey_client):
        # PUBLISH to an unsubscribed channel succeeds and reports zero.
        assert valkey_client.publish("nobody-listening", "hello") == 0


class TestRealValkeyCacheLayer:
    """The cache/rate-limit helpers that sit on top of the client."""

    def test_cache_set_get_delete(self, valkey_client):
        from src.core.database.cache import cache_delete, cache_get, cache_set

        assert cache_set("cache-key", {"data": "value"}) is True
        assert cache_get("cache-key") == {"data": "value"}
        assert cache_delete("cache-key") is True
        assert cache_get("cache-key") is None

    def test_rate_limit_counts_against_the_shared_counter(self, valkey_client):
        from src.core.database.cache import check_rate_limit, reset_rate_limit

        reset_rate_limit("docker:test")

        for expected_remaining in (4, 3, 2, 1, 0):
            allowed, remaining = check_rate_limit(
                "docker:test", limit=5, window_seconds=60
            )
            assert allowed is True
            assert remaining == expected_remaining

        allowed, remaining = check_rate_limit("docker:test", limit=5, window_seconds=60)
        assert allowed is False
        assert remaining == 0

        assert reset_rate_limit("docker:test") is True
        allowed, _ = check_rate_limit("docker:test", limit=5, window_seconds=60)
        assert allowed is True

    def test_rate_limit_window_is_set_on_first_hit(self, valkey_client):
        from src.core.database.cache import check_rate_limit, reset_rate_limit

        reset_rate_limit("docker:window")
        check_rate_limit("docker:window", limit=5, window_seconds=45)

        # The Lua script sets the TTL on the first INCR; without it the
        # counter would persist and rate-limit the caller forever.
        ttl = valkey_client.ttl("counter:docker:window")
        assert 0 < ttl <= 45

    def test_presence_and_session_helpers(self, valkey_client):
        from src.core.database.cache import (
            cache_presence,
            cache_session,
            get_bulk_presence,
            get_cached_presence,
            get_cached_session,
        )

        assert cache_presence(1, "online", "Playing games") is True
        presence = get_cached_presence(1)
        assert presence is not None
        assert presence["status"] == "online"

        cache_presence(2, "idle")
        bulk = get_bulk_presence([1, 2, 999])
        assert set(bulk) == {1, 2}

        assert cache_session("sess-1", user_id=7, data={"ip": "127.0.0.1"}) is True
        session = get_cached_session("sess-1")
        assert session is not None
        assert session["user_id"] == 7


class TestRealValkeyAsync:
    """The event-loop (``glide``) handle against a real server."""

    @pytest.mark.asyncio
    async def test_async_set_get_delete(self, async_valkey_client):
        assert await async_valkey_client.aset("akey", "avalue") is True
        assert await async_valkey_client.aget("akey") == "avalue"
        assert await async_valkey_client.aexists("akey") is True
        assert await async_valkey_client.adelete("akey") == 1
        assert await async_valkey_client.aget("akey") is None

    @pytest.mark.asyncio
    async def test_async_binary_round_trip(self, async_valkey_client):
        payload = bytes(range(256))
        assert await async_valkey_client.aset_bin("ablob", payload) is True
        assert await async_valkey_client.aget_bin("ablob") == payload

    @pytest.mark.asyncio
    async def test_async_structures(self, async_valkey_client):
        await async_valkey_client.ahset("ah", "f", "v")
        assert await async_valkey_client.ahget("ah", "f") == "v"

        await async_valkey_client.arpush("al", "a", "b")
        assert await async_valkey_client.alrange("al", 0, -1) == ["a", "b"]

        await async_valkey_client.asadd("as", "x")
        assert await async_valkey_client.asismember("as", "x") is True

        assert await async_valkey_client.aincr("ac") == 1

        await async_valkey_client.aset_json("aj", {"k": "v"})
        assert await async_valkey_client.aget_json("aj") == {"k": "v"}

    @pytest.mark.asyncio
    async def test_async_lock_yields_while_contended(self, async_valkey_client):
        token = await async_valkey_client.aacquire_lock("alock", timeout=1.0)
        assert token is not None
        assert await async_valkey_client.aacquire_lock("alock", timeout=0.2) is None
        assert await async_valkey_client.arelease_lock("alock", token) is True

    @pytest.mark.asyncio
    async def test_async_lock_does_not_block_the_loop(self, async_valkey_client):
        await async_valkey_client.aacquire_lock("loop-lock", timeout=1.0)

        progressed = False

        async def _other_work() -> None:
            nonlocal progressed
            progressed = True

        task = asyncio.ensure_future(_other_work())
        assert await async_valkey_client.aacquire_lock("loop-lock", timeout=0.3) is None
        await task
        assert progressed is True

    @pytest.mark.asyncio
    async def test_async_scan_and_flush(self, async_valkey_client):
        await async_valkey_client.aset("scan:1", "a")
        await async_valkey_client.aset("scan:2", "b")

        assert sorted(await async_valkey_client.akeys("scan:*")) == ["scan:1", "scan:2"]
        assert await async_valkey_client.aflush_prefix() == 2
        assert await async_valkey_client.akeys("*") == []

    @pytest.mark.asyncio
    async def test_async_health(self, async_valkey_client):
        assert await async_valkey_client.aping() is True
        health = await async_valkey_client.ahealth_check()
        assert health["connected"] is True
        assert health["responsive"] is True


class TestRealValkeyRateLimitStorage:
    """The distributed token-bucket limiter, which is pure Lua + EVAL."""

    def test_token_bucket_allows_then_denies(self, valkey_client):
        from src.core.ratelimit.storage.valkey import ValkeyStorage

        storage = ValkeyStorage()
        storage.clear_all()

        # Capacity 5, negligible refill: the first five cost-1 calls pass.
        for _ in range(5):
            allowed, remaining, _reset = storage.eval_token_bucket(
                "bucket", capacity=5, refill_rate=0.0001, cost=1
            )
            assert allowed is True

        allowed, remaining, reset_after = storage.eval_token_bucket(
            "bucket", capacity=5, refill_rate=0.0001, cost=1
        )
        assert allowed is False
        assert remaining == 0
        assert reset_after > 0

    def test_token_bucket_bucket_survives_between_calls(self, valkey_client):
        from src.core.ratelimit.storage.valkey import ValkeyStorage

        storage = ValkeyStorage()
        storage.clear_all()

        storage.eval_token_bucket("persist", capacity=10, refill_rate=0.0, cost=4)
        _allowed, remaining, _reset = storage.eval_token_bucket(
            "persist", capacity=10, refill_rate=0.0, cost=4
        )
        # 10 - 4 - 4 = 2: the state round-tripped through the server.
        assert remaining == 2

    def test_bucket_mutations_round_trip(self, valkey_client):
        """The locking helpers read-modify-write JSON through the server."""
        from src.core.ratelimit.storage.valkey import ValkeyStorage

        storage = ValkeyStorage()
        storage.clear_all()

        assert storage.increment("counters", "hits") == 1
        assert storage.increment("counters", "hits", 4) == 5
        assert storage.get_bucket("counters")["hits"] == 5

        assert storage.get_and_set("counters", "hits", 0) == 5
        assert storage.get_bucket("counters")["hits"] == 0

        assert storage.add_to_list("events", "recent", 100, max_size=3) == 1
        assert storage.add_to_list("events", "recent", 200, max_size=3) == 2
        assert storage.trim_list("events", "recent", 150) == 1
        assert storage.get_bucket("events")["recent"] == [200]

    def test_locks_are_actually_persisted(self, valkey_client):
        """The storage-level locks wrap the client's distributed lock."""
        from src.core.ratelimit.storage.valkey import ValkeyStorage

        storage = ValkeyStorage()
        token = storage.acquire_lock("thing", timeout=1.0)
        assert token is not None
        try:
            # A second holder is refused while the first holds it.
            assert storage.acquire_lock("thing", timeout=0.2) is None
        finally:
            storage.release_lock("thing", token)
        assert storage.acquire_lock("thing", timeout=0.5) is not None

    def test_delete_by_prefix_only_removes_its_own_buckets(self, valkey_client):
        from src.core.ratelimit.storage.valkey import ValkeyStorage

        storage = ValkeyStorage()
        storage.set_bucket("a", {"n": 1})
        storage.set_bucket("b", {"n": 2})
        valkey_client.set("unrelated", "keep")

        assert storage.delete_by_prefix("") == 2
        assert valkey_client.get("unrelated") == "keep"

    @pytest.mark.asyncio
    async def test_async_token_bucket_allows(self, async_valkey_client):
        from src.core.ratelimit.storage.valkey import ValkeyStorage

        # The async fixture opens only the event-loop handle, so the
        # blocking ``clear_all`` would have nothing to talk to.
        storage = ValkeyStorage()
        await storage.aclear_all()

        allowed, remaining, _reset = await storage.aeval_token_bucket(
            "abucket", capacity=3, refill_rate=0.0001, cost=1
        )
        assert allowed is True
        assert remaining == 2


class TestRealValkeyLuaInvariants:
    """Numeric invariants of the production Lua scripts on a real server.

    The unit suite models the scripts in Python or asserts on their source
    text, so a branch that only exists once the server evaluates the script
    (cjson round trips, float coercion, the ``skew`` clamp) can violate an
    invariant without any unit test noticing. Each case seeds shared bucket
    state exactly as a peer worker could have written it, then checks what the
    server actually stored.
    """

    CAPACITY = 5

    @staticmethod
    def _storage():
        from src.core.ratelimit.storage.valkey import ValkeyStorage

        storage = ValkeyStorage()
        storage.clear_all()
        return storage

    def test_negative_peer_balance_is_clamped_to_zero(self, valkey_client):
        storage = self._storage()
        storage.set_bucket("neg", {"tokens": -1e9, "last_update": time.time()})
        allowed, remaining, _reset = storage.eval_token_bucket(
            "neg", capacity=self.CAPACITY, refill_rate=0.0, cost=1
        )
        # A negative balance can never afford a token, but it must be REPAIRED
        # (not preserved), or the bucket denies forever even after a refill.
        assert allowed is False
        assert remaining == 0
        assert storage.get_bucket("neg")["tokens"] == 0.0

    def test_oversized_peer_balance_is_clamped_to_capacity(self, valkey_client):
        storage = self._storage()
        storage.set_bucket("big", {"tokens": 1e9, "last_update": time.time()})
        allowed, remaining, _reset = storage.eval_token_bucket(
            "big", capacity=self.CAPACITY, refill_rate=0.0, cost=1
        )
        assert allowed is True
        assert remaining == self.CAPACITY - 1
        assert storage.get_bucket("big")["tokens"] == self.CAPACITY - 1

    def test_refill_cannot_exceed_capacity(self, valkey_client):
        storage = self._storage()
        storage.set_bucket(
            "refill", {"tokens": 0.0, "last_update": time.time() - 3600.0}
        )
        allowed, remaining, _reset = storage.eval_token_bucket(
            "refill", capacity=self.CAPACITY, refill_rate=1e6, cost=1
        )
        assert allowed is True
        # An hour at a huge refill rate is still capped at ``capacity``.
        assert remaining == self.CAPACITY - 1
        assert storage.get_bucket("refill")["tokens"] <= self.CAPACITY

    def test_refill_clock_never_moves_backwards(self, valkey_client):
        storage = self._storage()
        ahead = time.time() + 30.0
        storage.set_bucket("clock", {"tokens": 5.0, "last_update": ahead})
        storage.eval_token_bucket(
            "clock", capacity=self.CAPACITY, refill_rate=0.0, cost=1
        )
        # A worker whose wall clock lags the stored stamp must not rewind it:
        # the next request would re-accrue the same elapsed time as tokens.
        assert storage.get_bucket("clock")["last_update"] == pytest.approx(ahead)

    def test_stale_refill_clock_is_lifted_to_now(self, valkey_client):
        storage = self._storage()
        wall = time.time()
        storage.set_bucket("clock-old", {"tokens": 0.0, "last_update": wall - 1000.0})
        storage.eval_token_bucket(
            "clock-old", capacity=self.CAPACITY, refill_rate=0.0, cost=1
        )
        assert storage.get_bucket("clock-old")["last_update"] >= wall

    def test_fused_spend_bounds_peer_written_state(self, valkey_client):
        storage = self._storage()
        wall = time.time()
        storage.set_bucket(
            "fused-bounds",
            {
                "tokens": 1e9,
                "last_update": wall,
                # Negative quota counter: repaired to zero, then one admitted.
                "hourly_count": -1e9,
                "hourly_reset": wall + 1e9,
                # Oversized quota counter: clamped to the limit, so it DENIES
                # instead of letting the request through.
                "daily_count": 1e9,
                "daily_reset": wall + 1e9,
            },
        )
        allowed, _remaining, _reset, applied = storage.eval_token_bucket_with_secondary(
            "fused-bounds",
            capacity=self.CAPACITY,
            refill_rate=0.0,
            cost=1,
            hourly_limit=10,
            daily_limit=10,
            unix_now=wall,
            effective_limit=self.CAPACITY,
            ttl=60,
        )
        assert applied is True
        assert allowed is False
        state = storage.get_bucket("fused-bounds")
        # The refused request rolled its primary token back, never past the
        # capacity, and never left a negative balance behind.
        assert state["tokens"] == self.CAPACITY
        # A denied request refunds the hourly slot too (rollback parity with
        # apply_secondary_limits), so the raw negative counter is restored;
        # the bounded read then normalises it to zero. The oversized daily
        # counter is likewise restored raw and clamped to the peer-state
        # ceiling on read; the next Lua evaluation clamps it to daily_limit
        # and refuses the request.
        from src.core.ratelimit.state_bounds import MAX_STATE_COUNTER

        assert state["hourly_count"] == 0
        assert state["daily_count"] == MAX_STATE_COUNTER
        # Corrupt future deadlines are bounded by the skew horizon.
        assert state["hourly_reset"] <= wall + 60.0 + 3600.0
        assert state["daily_reset"] <= wall + 60.0 + 86400.0

    def test_fused_quota_deadlines_do_not_rewind_for_a_lagging_worker(
        self, valkey_client
    ):
        storage = self._storage()
        high = time.time()
        lag = high - 30.0
        storage.set_bucket(
            "quota-clock",
            {
                "tokens": 2.0,
                "last_update": high,
                "hourly_reset": high - 1000.0,
                "hourly_count": 5,
                "daily_reset": high - 1000.0,
                "daily_count": 20,
            },
        )
        kwargs: dict[str, Any] = {
            "capacity": 2,
            "refill_rate": 1.0,
            "cost": 1,
            "hourly_limit": 5,
            "daily_limit": 20,
            "effective_limit": 2,
            "ttl": 60,
        }
        _allowed, _remaining, _reset, applied = (
            storage.eval_token_bucket_with_secondary(
                "quota-clock", unix_now=lag, **kwargs
            )
        )
        assert applied is True
        first = storage.get_bucket("quota-clock")
        # cjson keeps ~14 significant digits, so compare with a small epsilon.
        assert first["last_update"] == pytest.approx(high)
        # Expired windows restart from the shared high-water clock, not from
        # the lagging worker's wall clock (which would shorten the window).
        assert first["hourly_reset"] == pytest.approx(high + 3600.0)
        assert first["daily_reset"] == pytest.approx(high + 86400.0)
        assert first["hourly_count"] == 1
        assert first["daily_count"] == 1

        # A later worker with an ahead clock must not shorten them either.
        storage.eval_token_bucket_with_secondary(
            "quota-clock", unix_now=high + 10.0, **kwargs
        )
        second = storage.get_bucket("quota-clock")
        assert second["hourly_reset"] >= first["hourly_reset"]
        assert second["daily_reset"] >= first["daily_reset"]

    def test_fused_quota_deadlines_are_bounded_by_the_skew_horizon(self, valkey_client):
        storage = self._storage()
        wall = time.time()
        poison = wall + 1e9
        storage.set_bucket(
            "quota-skew",
            {
                "tokens": 2.0,
                "last_update": poison,
                "hourly_reset": poison,
                "hourly_count": 1,
                "daily_reset": poison,
                "daily_count": 1,
            },
        )
        _allowed, _remaining, _reset, applied = (
            storage.eval_token_bucket_with_secondary(
                "quota-skew",
                capacity=2,
                refill_rate=1.0,
                cost=1,
                hourly_limit=5,
                daily_limit=20,
                unix_now=wall,
                effective_limit=2,
                ttl=60,
            )
        )
        assert applied is True
        state = storage.get_bucket("quota-skew")
        # A corrupt stamp may not pin the quota windows for a billion seconds
        # (the epsilon absorbs cjson's ~14-significant-digit round trip).
        assert state["hourly_reset"] <= wall + 60.0 + 3600.0 + 0.01
        assert state["daily_reset"] <= wall + 60.0 + 86400.0 + 0.01
        # The refill clock itself is never rewound: a future stamp can only
        # delay refill (fail closed), never mint tokens.
        assert state["last_update"] == pytest.approx(poison)

    def test_concurrent_increments_under_one_key_are_not_lost(self, valkey_client):
        storage = self._storage()
        workers, per_worker = 8, 25
        barrier = threading.Barrier(workers)
        observed: list[int] = []
        errors: list[Exception] = []
        collect = threading.Lock()

        def _bump() -> None:
            try:
                barrier.wait(timeout=30)
                for _ in range(per_worker):
                    value = storage.increment("shared-counter", "hits")
                    with collect:
                        observed.append(value)
            except Exception as exc:  # surfaced by the assertions below
                with collect:
                    errors.append(exc)

        threads = [threading.Thread(target=_bump) for _ in range(workers)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=120)

        assert all(not thread.is_alive() for thread in threads)
        assert errors == []
        # Every read-modify-write saw the previous one: no lost updates.
        assert sorted(observed) == list(range(1, workers * per_worker + 1))
        assert storage.get_bucket("shared-counter")["hits"] == workers * per_worker

    def test_concurrent_token_spends_never_over_admit(self, valkey_client):
        storage = self._storage()
        workers = 12
        barrier = threading.Barrier(workers)
        outcomes: list[Any] = [None] * workers
        errors: list[Exception] = []

        def _spend(index: int) -> None:
            try:
                barrier.wait(timeout=30)
                outcomes[index] = storage.eval_token_bucket(
                    "race-bucket", capacity=self.CAPACITY, refill_rate=0.0, cost=1
                )
            except Exception as exc:  # surfaced by the assertions below
                errors.append(exc)

        threads = [
            threading.Thread(target=_spend, args=(index,)) for index in range(workers)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=120)

        assert all(not thread.is_alive() for thread in threads)
        assert errors == []
        allowed = sum(
            1 for outcome in outcomes if outcome is not None and outcome[0] is True
        )
        assert allowed <= self.CAPACITY
        # Token conservation: every admit decremented the shared balance once.
        assert storage.get_bucket("race-bucket")["tokens"] == self.CAPACITY - allowed

    def test_concurrent_fused_spends_keep_the_quota_atomic(self, valkey_client):
        storage = self._storage()
        workers = 10
        hourly = 3
        now = time.time()
        barrier = threading.Barrier(workers)
        outcomes: list[Any] = [None] * workers
        errors: list[Exception] = []

        def _spend(index: int) -> None:
            try:
                barrier.wait(timeout=30)
                outcomes[index] = storage.eval_token_bucket_with_secondary(
                    "race-quota",
                    capacity=10,
                    refill_rate=0.0,
                    cost=1,
                    hourly_limit=hourly,
                    daily_limit=0,
                    unix_now=now,
                    effective_limit=10,
                    ttl=60,
                )
            except Exception as exc:  # surfaced by the assertions below
                errors.append(exc)

        threads = [
            threading.Thread(target=_spend, args=(index,)) for index in range(workers)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=120)

        assert all(not thread.is_alive() for thread in threads)
        assert errors == []
        allowed = sum(
            1 for outcome in outcomes if outcome is not None and outcome[0] is True
        )
        state = storage.get_bucket("race-quota")
        # The shared quota and the token balance agree with the admits: a
        # concurrent check can neither overrun the hourly budget nor leave a
        # token burned by a request the quota refused.
        assert allowed <= hourly
        assert state["hourly_count"] == allowed
        assert state["tokens"] == 10 - allowed


class TestRealValkeyLuaCoordinationScripts:
    """Live execution of the presence, session, replay and quota scripts.

    ``TestRealValkeyLuaInvariants`` above pins the rate-limit scripts. Every
    other production Lua script is still only exercised against a Python
    double or by grepping its source, so server-only semantics -- cjson
    decoding, Lua truthiness (``0`` is truthy, ``false`` is not), ``tonumber``
    coercion, TTL re-arming and the all-or-nothing atomicity of one EVAL --
    never run. Each case below invokes the EXACT production script string on
    a real server, seeds keys exactly as its caller does, and asserts on what
    the server actually stored.
    """

    @staticmethod
    def _race(workers: int, action: Any) -> list:
        """Run ``action(index)`` in ``workers`` threads released together."""
        barrier = threading.Barrier(workers)
        results: list = [None] * workers
        errors: list = []

        def _run(index: int) -> None:
            try:
                barrier.wait(timeout=30)
                results[index] = action(index)
            except Exception as exc:  # surfaced by the assertions below
                errors.append(exc)

        threads = [threading.Thread(target=_run, args=(i,)) for i in range(workers)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=120)
        assert all(not thread.is_alive() for thread in threads)
        assert errors == []
        return results

    @staticmethod
    def _seed_connection(
        client: Any,
        connection_id: str,
        user_id: int = 7,
        worker: str = "w1",
    ) -> tuple:
        """Write the three shared keys a live connection registration owns."""
        from src.api.websocket.session import (
            TOTAL_CONNECTIONS_COUNTER_KEY,
            connection_info_key,
            connection_registry_key,
        )

        info_key = connection_info_key(connection_id)
        registry_key = connection_registry_key(user_id)
        client.hset(info_key, "worker", worker)
        client.hset(info_key, "user_id", str(user_id))
        client.hset(info_key, "expires_at", "5000")
        client.expire(info_key, 3600)
        client.sadd(registry_key, f"{worker}:{connection_id}")
        client.expire(registry_key, 86400)
        client.incr(TOTAL_CONNECTIONS_COUNTER_KEY)
        client.expire(TOTAL_CONNECTIONS_COUNTER_KEY, 86400)
        return info_key, registry_key, TOTAL_CONNECTIONS_COUNTER_KEY

    # -- presence: atomic connection teardown ------------------------------

    def test_unregister_owner_mismatch_mutates_nothing(self, valkey_client):
        from src.api.websocket.session import _UNREGISTER_CONNECTION_LUA

        info, registry, counter = self._seed_connection(valkey_client, "stale")
        verdict = valkey_client.eval_lua(
            _UNREGISTER_CONNECTION_LUA,
            [info, counter, registry],
            ["w1:stale", "w2"],
        )
        # A worker that lost the lease may not tear down its successor.
        assert int(verdict) == 0
        assert valkey_client.hgetall(info)["worker"] == "w1"
        assert valkey_client.get(counter) == "1"
        assert valkey_client.smembers(registry) == {"w1:stale"}
        assert valkey_client.ttl(info) > 0

    def test_unregister_releases_info_counter_and_member(self, valkey_client):
        from src.api.websocket.session import _UNREGISTER_CONNECTION_LUA

        info, registry, counter = self._seed_connection(valkey_client, "live")
        verdict = valkey_client.eval_lua(
            _UNREGISTER_CONNECTION_LUA,
            [info, counter, registry],
            ["w1:live", "w1"],
        )
        assert int(verdict) == 1
        assert valkey_client.exists(info) is False
        assert valkey_client.get(counter) == "0"
        assert valkey_client.smembers(registry) == set()
        # The gauge keeps a bounded safety TTL: never a permanent key.
        assert 0 < valkey_client.ttl(counter) <= 86400

    def test_unregister_clamps_a_recreated_counter_and_rearms_ttl(self, valkey_client):
        from src.api.websocket.session import _UNREGISTER_CONNECTION_LUA

        info, registry, counter = self._seed_connection(valkey_client, "orphan")
        # The counter expired (safety TTL, eviction, restart): a bare DECR
        # would recreate it at -1 with NO expiry -- a permanent negative key.
        valkey_client.delete(counter)
        verdict = valkey_client.eval_lua(
            _UNREGISTER_CONNECTION_LUA,
            [info, counter, registry],
            ["w1:orphan", "w1"],
        )
        assert int(verdict) == 1
        assert valkey_client.get(counter) == "0"
        assert 0 < valkey_client.ttl(counter) <= 86400

    def test_unregister_succeeds_when_the_member_is_already_gone(self, valkey_client):
        from src.api.websocket.session import _UNREGISTER_CONNECTION_LUA

        info, registry, counter = self._seed_connection(valkey_client, "moved")
        # A cross-worker RESUME (or the registry write cap) already dropped it.
        valkey_client.srem(registry, "w1:moved")
        verdict = valkey_client.eval_lua(
            _UNREGISTER_CONNECTION_LUA,
            [info, counter, registry],
            ["w1:moved", "w1"],
        )
        # The SREM count is not the success signal: the owner guard passed,
        # so claiming failure would retain local ownership forever.
        assert int(verdict) == 1
        assert valkey_client.exists(info) is False
        assert valkey_client.get(counter) == "0"

    def test_unregister_has_exactly_one_winner(self, valkey_client):
        from src.api.websocket.session import _UNREGISTER_CONNECTION_LUA

        info, registry, counter = self._seed_connection(valkey_client, "race")

        def _release(_index: int) -> int:
            return int(
                valkey_client.eval_lua(
                    _UNREGISTER_CONNECTION_LUA,
                    [info, counter, registry],
                    ["w1:race", "w1"],
                )
            )

        verdicts = self._race(8, _release)
        # EVAL is atomic: one caller sees the owner, the rest see it gone.
        assert sorted(verdicts) == [0] * 7 + [1]
        assert valkey_client.get(counter) == "0"
        assert valkey_client.exists(info) is False

    # -- presence: owner-guarded lease refresh -----------------------------

    def test_lease_refresh_owner_mismatch_mutates_nothing(self, valkey_client):
        from src.api.websocket.session import (
            _REFRESH_CONNECTION_LEASE_LUA,
            connection_info_key,
        )

        info = connection_info_key("lease-stale")
        valkey_client.hset(info, "worker", "w1")
        valkey_client.hset(info, "expires_at", "1000")
        verdict = valkey_client.eval_lua(
            _REFRESH_CONNECTION_LEASE_LUA, [info], ["w2", "2000", 3600, "10000"]
        )
        assert int(verdict) == 0
        assert valkey_client.hgetall(info) == {"worker": "w1", "expires_at": "1000"}
        assert valkey_client.ttl(info) == -1

    def test_lease_refresh_extends_and_arms_the_hash_ttl(self, valkey_client):
        from src.api.websocket.session import (
            _REFRESH_CONNECTION_LEASE_LUA,
            connection_info_key,
        )

        info = connection_info_key("lease-live")
        valkey_client.hset(info, "worker", "w1")
        valkey_client.hset(info, "expires_at", "1000")
        verdict = valkey_client.eval_lua(
            _REFRESH_CONNECTION_LEASE_LUA, [info], ["w1", "2000", 3600, "10000"]
        )
        assert int(verdict) == 1
        assert valkey_client.hget(info, "expires_at") == "2000"
        assert 0 < valkey_client.ttl(info) <= 3600

    def test_lease_refresh_keeps_a_plausible_peer_high_water(self, valkey_client):
        from src.api.websocket.session import (
            _REFRESH_CONNECTION_LEASE_LUA,
            connection_info_key,
        )

        info = connection_info_key("lease-ahead")
        valkey_client.hset(info, "worker", "w1")
        valkey_client.hset(info, "expires_at", "5000")
        # A lagging worker's shorter candidate must not rewind the shared stamp.
        valkey_client.eval_lua(
            _REFRESH_CONNECTION_LEASE_LUA, [info], ["w1", "2000", 3600, "10000"]
        )
        assert valkey_client.hget(info, "expires_at") == "5000"

    def test_lease_refresh_replaces_implausible_stamps(self, valkey_client):
        from src.api.websocket.session import (
            _REFRESH_CONNECTION_LEASE_LUA,
            connection_info_key,
        )

        # Beyond the plausibility ceiling: corrupt, must not pin the lease.
        poison = connection_info_key("lease-poison")
        valkey_client.hset(poison, "worker", "w1")
        valkey_client.hset(poison, "expires_at", "999999999")
        valkey_client.eval_lua(
            _REFRESH_CONNECTION_LEASE_LUA, [poison], ["w1", "2000", 3600, "10000"]
        )
        assert valkey_client.hget(poison, "expires_at") == "2000"

        # Unparseable: tonumber() yields nil, treated as absent.
        garbage = connection_info_key("lease-garbage")
        valkey_client.hset(garbage, "worker", "w1")
        valkey_client.hset(garbage, "expires_at", "not-a-number")
        valkey_client.eval_lua(
            _REFRESH_CONNECTION_LEASE_LUA, [garbage], ["w1", "2000", 3600, "10000"]
        )
        assert valkey_client.hget(garbage, "expires_at") == "2000"

    # -- presence: batched owner scan --------------------------------------

    def test_owner_scan_returns_one_positional_verdict_per_key(self, valkey_client):
        from src.api.websocket.dispatcher import _CONNECTION_OWNERS_LUA
        from src.api.websocket.session import connection_info_key

        first = connection_info_key("owner-a")
        missing = connection_info_key("owner-missing")
        second = connection_info_key("owner-b")
        valkey_client.hset(first, "worker", "w1")
        valkey_client.hset(second, "worker", "w2")
        owners = valkey_client.eval_lua(
            _CONNECTION_OWNERS_LUA, [first, missing, second]
        )

        def _normalize(value: Any) -> Any:
            return value.decode() if isinstance(value, bytes) else value

        # The caller zips connections with owners by position: a missing hash
        # must be an in-place false (None), never a hole that shifts the rest.
        assert [_normalize(owner) for owner in owners] == ["w1", None, "w2"]

    # -- session: compare-and-set snapshot writes --------------------------

    def test_session_cas_creates_only_from_an_absent_record(self, valkey_client):
        from src.api.websocket.session import _SESSION_CAS_SCRIPT

        key = "gateway:session:cas-new"
        payload = '{"v":0,"sequence":7}'
        verdict = valkey_client.eval_lua(
            _SESSION_CAS_SCRIPT, [key], [-1, 0, payload, 60]
        )
        assert int(verdict) == 1
        assert valkey_client.get(key) == payload
        assert 0 < valkey_client.ttl(key) <= 60

        # The record now exists at v0: a second create at the same base is a
        # stale write and must be refused without touching the stored value.
        assert (
            int(
                valkey_client.eval_lua(
                    _SESSION_CAS_SCRIPT, [key], [-1, 0, '{"v":0,"sequence":8}', 60]
                )
            )
            == 0
        )
        assert valkey_client.get(key) == payload

    def test_session_cas_refuses_stale_and_unreadable_peer_records(self, valkey_client):
        from src.api.websocket.session import _SESSION_CAS_SCRIPT

        key = "gateway:session:cas-peer"
        valkey_client.set(key, '{"v":2,"sequence":2}', ttl=60)
        assert (
            int(
                valkey_client.eval_lua(
                    _SESSION_CAS_SCRIPT, [key], [1, 2, '{"v":2}', 60]
                )
            )
            == 0
        )
        assert valkey_client.get(key) == '{"v":2,"sequence":2}'

        # An unparseable peer value fails closed: never overwrite it.
        valkey_client.set(key, "not-json")
        assert (
            int(
                valkey_client.eval_lua(
                    _SESSION_CAS_SCRIPT, [key], [2, 3, '{"v":3}', 60]
                )
            )
            == 0
        )
        assert valkey_client.get(key) == "not-json"

        # A record without a version field is equally unreadable.
        valkey_client.set(key, '{"sequence":3}')
        assert (
            int(
                valkey_client.eval_lua(
                    _SESSION_CAS_SCRIPT, [key], [-1, 0, '{"v":0}', 60]
                )
            )
            == 0
        )
        assert valkey_client.get(key) == '{"sequence":3}'

    def test_session_cas_has_exactly_one_writer_per_version(self, valkey_client):
        from src.api.websocket.session import _SESSION_CAS_SCRIPT

        key = "gateway:session:cas-race"
        valkey_client.set(key, '{"v":0}', ttl=60)

        def _write(index: int) -> int:
            payload = json.dumps({"v": 1, "writer": index})
            return int(
                valkey_client.eval_lua(_SESSION_CAS_SCRIPT, [key], [0, 1, payload, 60])
            )

        verdicts = self._race(8, _write)
        assert sorted(verdicts) == [0] * 7 + [1]
        stored = json.loads(valkey_client.get(key))
        assert stored == {"v": 1, "writer": verdicts.index(1)}

    def test_session_delete_cas_is_version_guarded_and_idempotent(self, valkey_client):
        from src.api.websocket.session import _DELETE_SESSION_CAS_SCRIPT

        key = "gateway:session:delete-cas"
        # A missing key is already gone and counts as success.
        assert int(valkey_client.eval_lua(_DELETE_SESSION_CAS_SCRIPT, [key], [0])) == 1

        valkey_client.set(key, '{"v":2}', ttl=60)
        # A worker holding v1 must not delete the successor's v2 record.
        assert int(valkey_client.eval_lua(_DELETE_SESSION_CAS_SCRIPT, [key], [1])) == 0
        assert valkey_client.exists(key) is True

        # Unreadable peer value: fail closed, keep it.
        valkey_client.set(key, "not-json")
        assert int(valkey_client.eval_lua(_DELETE_SESSION_CAS_SCRIPT, [key], [2])) == 0
        assert valkey_client.exists(key) is True

        valkey_client.set(key, '{"v":2}', ttl=60)
        assert int(valkey_client.eval_lua(_DELETE_SESSION_CAS_SCRIPT, [key], [2])) == 1
        assert valkey_client.exists(key) is False

    # -- replay: single-use license nonces ---------------------------------

    def test_nonce_consume_is_single_use(self, valkey_client):
        from src.api.routes.public_license import _CONSUME_LUA

        key = "lic_nonce:single"
        valkey_client.set(key, "1", ttl=60)
        assert int(valkey_client.eval_lua(_CONSUME_LUA, [key], [])) == 1
        assert valkey_client.exists(key) is False
        # A replayed nonce is refused, as is one that never existed.
        assert int(valkey_client.eval_lua(_CONSUME_LUA, [key], [])) == 0
        assert int(valkey_client.eval_lua(_CONSUME_LUA, ["lic_nonce:never"], [])) == 0

    def test_nonce_consume_has_exactly_one_winner(self, valkey_client):
        from src.api.routes.public_license import _CONSUME_LUA

        key = "lic_nonce:race"
        valkey_client.set(key, "1", ttl=60)
        verdicts = self._race(
            8, lambda _i: int(valkey_client.eval_lua(_CONSUME_LUA, [key], []))
        )
        # GET-and-DEL is one atomic step: a nonce can be redeemed exactly once.
        assert sorted(verdicts) == [0] * 7 + [1]

    # -- quota: bounded per-user session index -----------------------------

    def test_session_index_prunes_stale_members_and_keeps_the_incoming(
        self, valkey_client
    ):
        from src.core.database.cache.session import _USER_SESSION_INDEX_ADD_SCRIPT

        index = "user_sessions:prune"
        for sid in ("live-a", "live-b"):
            valkey_client.set(f"session:{sid}", "payload", ttl=60)
        valkey_client.sadd(index, "live-a", "live-b", "stale")
        verdict = valkey_client.eval_lua(
            _USER_SESSION_INDEX_ADD_SCRIPT,
            [index],
            ["incoming", 10, 100, 60, valkey_client.key_prefix],
        )
        assert int(verdict) == 1
        # The member whose payload expired is pruned in the same atomic step.
        assert valkey_client.smembers(index) == {"live-a", "live-b", "incoming"}
        assert 0 < valkey_client.ttl(index) <= 60

    def test_session_index_enforces_the_member_cap(self, valkey_client):
        from src.core.database.cache.session import _USER_SESSION_INDEX_ADD_SCRIPT

        index = "user_sessions:cap"
        seeded = [f"cap-{i}" for i in range(6)]
        for sid in seeded:
            valkey_client.set(f"session:{sid}", "payload", ttl=60)
        valkey_client.sadd(index, *seeded)
        verdict = valkey_client.eval_lua(
            _USER_SESSION_INDEX_ADD_SCRIPT,
            [index],
            ["incoming", 3, 100, 60, valkey_client.key_prefix],
        )
        assert int(verdict) == 1
        members = valkey_client.smembers(index)
        # Cap decided against the authoritative post-add size; the incoming
        # member is never the one dropped.
        assert len(members) <= 3
        assert "incoming" in members

    def test_session_index_presumes_uninspected_members_live(self, valkey_client):
        from src.core.database.cache.session import _USER_SESSION_INDEX_ADD_SCRIPT

        index = "user_sessions:inspect"
        # Five members with no payload: every INSPECTED one looks stale.
        valkey_client.sadd(index, *[f"ghost-{i}" for i in range(5)])
        verdict = valkey_client.eval_lua(
            _USER_SESSION_INDEX_ADD_SCRIPT,
            [index],
            ["incoming", 100, 2, 60, valkey_client.key_prefix],
        )
        assert int(verdict) == 1
        # Only the two inspected members may be pruned: the rest were never
        # checked and must not be evicted on suspicion.
        assert len(valkey_client.smembers(index)) == 5 - 2 + 1

    def test_session_index_cap_holds_under_concurrent_adds(self, valkey_client):
        from src.core.database.cache.session import _USER_SESSION_INDEX_ADD_SCRIPT

        index = "user_sessions:race"
        cap = 4
        for i in range(8):
            valkey_client.set(f"session:race-{i}", "payload", ttl=60)

        def _add(i: int) -> int:
            return int(
                valkey_client.eval_lua(
                    _USER_SESSION_INDEX_ADD_SCRIPT,
                    [index],
                    [f"race-{i}", cap, 100, 60, valkey_client.key_prefix],
                )
            )

        assert self._race(8, _add) == [1] * 8
        # Each add decides the cap from the authoritative size inside its own
        # atomic script, so parallel registrations cannot overshoot it.
        assert len(valkey_client.smembers(index)) <= cap
        assert len(valkey_client.smembers(index)) >= 1


class TestRealValkeyLuaFailureModes:
    """Failure-mode invariants of the coordination scripts on a real server.

    EVAL is atomic against other clients but it is NOT transactional: a Lua
    runtime error keeps every write issued before it -- the server has no
    rollback. The scripts are therefore written so an error can only happen
    before the first mutation, and the teardown repairs the peer-writable
    auxiliaries instead of aborting after it deleted the authoritative info
    hash. These cases pin that by corrupting exactly the keys a peer could
    have corrupted, and cross-check the in-process double at the TTL boundary.
    """

    @staticmethod
    def _seed_connection(
        client: Any, connection_id: str = "failure", user_id: int = 7
    ) -> tuple:
        """Write the three shared keys a live connection registration owns."""
        from src.api.websocket.session import (
            TOTAL_CONNECTIONS_COUNTER_KEY,
            connection_info_key,
            connection_registry_key,
        )

        info = connection_info_key(connection_id)
        registry = connection_registry_key(user_id)
        client.hset(info, "worker", "w1")
        client.hset(info, "expires_at", "5000")
        client.expire(info, 3600)
        client.sadd(registry, f"w1:{connection_id}")
        client.expire(registry, 86400)
        client.incr(TOTAL_CONNECTIONS_COUNTER_KEY)
        client.expire(TOTAL_CONNECTIONS_COUNTER_KEY, 86400)
        return info, TOTAL_CONNECTIONS_COUNTER_KEY, registry

    def test_unregister_repairs_a_corrupt_gauge_and_finishes_the_teardown(
        self, valkey_client
    ):
        from src.api.websocket.session import _UNREGISTER_CONNECTION_LUA

        info, counter, registry = self._seed_connection(valkey_client)
        # A peer-written gauge can be corrupt: a wrong type, or a string that
        # is not an integer. DECR raises INSIDE the script and EVAL does not
        # roll back -- when the info hash was deleted first, no retry could
        # ever pass the owner guard again.
        valkey_client.delete(counter)
        valkey_client.hset(counter, "corrupt", "1")

        verdict = valkey_client.eval_lua(
            _UNREGISTER_CONNECTION_LUA,
            [info, counter, registry],
            ["w1:failure", "w1"],
        )

        assert int(verdict) == 1
        assert valkey_client.exists(info) is False
        # The unusable gauge is rebuilt at the honest baseline and keeps the
        # bounded safety TTL instead of pinning a permanent key.
        assert valkey_client.get(counter) == "0"
        assert 0 < valkey_client.ttl(counter) <= 86400
        assert valkey_client.smembers(registry) == set()

        # A non-integer string is the same failure and gets the same repair.
        info, counter, registry = self._seed_connection(valkey_client, "failure-2")
        valkey_client.set(counter, "not-a-number")
        verdict = valkey_client.eval_lua(
            _UNREGISTER_CONNECTION_LUA,
            [info, counter, registry],
            ["w1:failure-2", "w1"],
        )
        assert int(verdict) == 1
        assert valkey_client.exists(info) is False
        assert valkey_client.get(counter) == "0"
        assert 0 < valkey_client.ttl(counter) <= 86400

    def test_unregister_completes_when_the_registry_is_corrupt(self, valkey_client):
        from src.api.websocket.session import _UNREGISTER_CONNECTION_LUA

        info, counter, registry = self._seed_connection(valkey_client, "registry")
        valkey_client.delete(registry)
        valkey_client.set(registry, "corrupt")

        verdict = valkey_client.eval_lua(
            _UNREGISTER_CONNECTION_LUA,
            [info, counter, registry],
            ["w1:registry", "w1"],
        )

        assert int(verdict) == 1
        assert valkey_client.exists(info) is False
        assert valkey_client.get(counter) == "0"
        assert 0 < valkey_client.ttl(counter) <= 86400
        # SREM cannot mutate a wrong-typed key; the corrupt peer value is left
        # alone (it is already unusable) but never aborts the teardown.
        assert valkey_client.get(registry) == "corrupt"

    def test_unregister_unreadable_info_errors_before_any_mutation(self, valkey_client):
        from src.api.websocket.session import _UNREGISTER_CONNECTION_LUA
        from src.core.database.valkey_client import ValkeyOperationError

        info, counter, registry = self._seed_connection(valkey_client, "unreadable")
        valkey_client.delete(info)
        valkey_client.set(info, "corrupt")

        with pytest.raises(ValkeyOperationError):
            valkey_client.eval_lua(
                _UNREGISTER_CONNECTION_LUA,
                [info, counter, registry],
                ["w1:unreadable", "w1"],
            )

        # HGET is the first command: the guard cannot run, and nothing else
        # may have been touched.
        assert valkey_client.get(info) == "corrupt"
        assert valkey_client.get(counter) == "1"
        assert valkey_client.smembers(registry) == {"w1:unreadable"}
        assert 0 < valkey_client.ttl(counter) <= 86400

    def test_session_cas_unreadable_record_errors_before_any_write(self, valkey_client):
        from src.api.websocket.session import _SESSION_CAS_SCRIPT
        from src.core.database.valkey_client import ValkeyOperationError

        key = "gateway:session:unreadable"
        valkey_client.hset(key, "field", "value")

        with pytest.raises(ValkeyOperationError):
            valkey_client.eval_lua(_SESSION_CAS_SCRIPT, [key], [-1, 0, '{"v":0}', 60])

        # GET is the first command: no SET/EXPIRE may follow a failed read.
        assert valkey_client.hget(key, "field") == "value"
        assert valkey_client.ttl(key) == -1

    def test_owner_scan_unreadable_member_aborts_instead_of_shifting(
        self, valkey_client
    ):
        from src.api.websocket.dispatcher import _CONNECTION_OWNERS_LUA
        from src.api.websocket.session import connection_info_key
        from src.core.database.valkey_client import ValkeyOperationError

        first = connection_info_key("owner-live-a")
        unreadable = connection_info_key("owner-unreadable")
        last = connection_info_key("owner-live-b")
        valkey_client.hset(first, "worker", "w1")
        valkey_client.set(unreadable, "corrupt")
        valkey_client.hset(last, "worker", "w2")

        # A hole in the middle cannot be represented positionally: the whole
        # batch fails so the caller falls back to per-connection checks
        # instead of attributing the last owner to the middle connection.
        with pytest.raises(ValkeyOperationError):
            valkey_client.eval_lua(_CONNECTION_OWNERS_LUA, [first, unreadable, last])
        assert valkey_client.get(unreadable) == "corrupt"

    def test_session_index_stale_and_unreadable_members_match_the_double(
        self, valkey_client
    ):
        from glide_sync import Script

        from src.core.database.cache.session import _USER_SESSION_INDEX_ADD_SCRIPT
        from src.tests.test_valkey import FakeGlideClient

        prefix = valkey_client.key_prefix
        index = "user_sessions:compare"
        valkey_client.set("session:live", "payload", ttl=60)
        valkey_client.set("session:garbage", "not-a-session", ttl=60)
        valkey_client.hset("session:unreadable", "field", "value")
        valkey_client.set("session:expired", "payload")
        valkey_client.expire("session:expired", 0)
        valkey_client.sadd(index, "live", "garbage", "unreadable", "stale", "expired")

        verdict = valkey_client.eval_lua(
            _USER_SESSION_INDEX_ADD_SCRIPT,
            [index],
            ["incoming", 100, 100, 60, prefix],
        )
        live_members = set(valkey_client.smembers(index))

        # Same seed on the in-process double the unit suite uses.
        double = FakeGlideClient()
        double._data[prefix + "session:live"] = b"payload"
        double._data[prefix + "session:garbage"] = b"not-a-session"
        double._data[prefix + "session:unreadable"] = {b"field": b"value"}
        double._data[prefix + "session:expired"] = b"payload"
        double._expiry[prefix + "session:expired"] = time.time() - 1.0
        double._data[prefix + index] = {
            member.encode()
            for member in ("live", "garbage", "unreadable", "stale", "expired")
        }
        double_verdict = double.invoke_script(
            Script(_USER_SESSION_INDEX_ADD_SCRIPT),
            keys=[prefix + index],
            args=["incoming", 100, 100, 60, prefix],
        )
        double_members = {m.decode() for m in double.smembers(prefix + index)}

        assert int(verdict) == 1
        assert int(double_verdict) == 1
        # Stale (no payload) and expired members are pruned; an
        # existing-but-unreadable payload is kept because the script only
        # checks existence -- and the double must agree member for member.
        expected = {"live", "garbage", "unreadable", "incoming"}
        assert live_members == expected
        assert double_members == expected

    def test_session_index_expiry_boundary_agrees_with_the_double(self, valkey_client):
        from glide_sync import Script

        from src.core.database.cache.session import _USER_SESSION_INDEX_ADD_SCRIPT
        from src.tests.test_valkey import FakeGlideClient

        prefix = valkey_client.key_prefix
        index = "user_sessions:boundary"
        valkey_client.set("session:boundary", "payload")
        # A TTL of exactly zero is the expiry boundary: the server drops the
        # payload immediately, so the member is stale.
        valkey_client.expire("session:boundary", 0)
        assert valkey_client.exists("session:boundary") is False
        valkey_client.sadd(index, "boundary")

        valkey_client.eval_lua(
            _USER_SESSION_INDEX_ADD_SCRIPT,
            [index],
            ["incoming", 100, 100, 60, prefix],
        )

        double = FakeGlideClient()
        double._data[prefix + "session:boundary"] = b"payload"
        # The double's deadline check is inclusive (`expires_at <= now`): a
        # deadline exactly at the current instant counts as expired, matching
        # the server's zero-TTL verdict instead of keeping the member alive.
        double._expiry[prefix + "session:boundary"] = time.time()
        double._data[prefix + index] = {b"boundary"}
        double.invoke_script(
            Script(_USER_SESSION_INDEX_ADD_SCRIPT),
            keys=[prefix + index],
            args=["incoming", 100, 100, 60, prefix],
        )

        assert valkey_client.smembers(index) == {"incoming"}
        assert double.smembers(prefix + index) == {b"incoming"}
        assert prefix + "session:boundary" not in double._data

    def test_lease_refresh_plausibility_ceiling_is_inclusive(self, valkey_client):
        from src.api.websocket.session import (
            _REFRESH_CONNECTION_LEASE_LUA,
            connection_info_key,
        )

        at_ceiling = connection_info_key("lease-at-ceiling")
        valkey_client.hset(at_ceiling, "worker", "w1")
        valkey_client.hset(at_ceiling, "expires_at", "7000")
        valkey_client.eval_lua(
            _REFRESH_CONNECTION_LEASE_LUA,
            [at_ceiling],
            ["w1", "2000", 3600, "7000"],
        )
        # `existing <= ceiling` is inclusive: a stamp exactly at the horizon
        # is plausible and kept as the shared high-water mark.
        assert valkey_client.hget(at_ceiling, "expires_at") == "7000"
        assert 0 < valkey_client.ttl(at_ceiling) <= 3600

        beyond = connection_info_key("lease-beyond-ceiling")
        valkey_client.hset(beyond, "worker", "w1")
        valkey_client.hset(beyond, "expires_at", "7001")
        valkey_client.eval_lua(
            _REFRESH_CONNECTION_LEASE_LUA,
            [beyond],
            ["w1", "2000", 3600, "7000"],
        )
        # One millisecond past the horizon is corrupt and replaced.
        assert valkey_client.hget(beyond, "expires_at") == "2000"
        assert 0 < valkey_client.ttl(beyond) <= 3600

    def test_unregister_gauge_at_exactly_zero_is_not_reclamped(self, valkey_client):
        from src.api.websocket.session import _UNREGISTER_CONNECTION_LUA

        info, counter, registry = self._seed_connection(valkey_client, "zero")
        valkey_client.set(counter, "0")
        valkey_client.expire(counter, 5)

        verdict = valkey_client.eval_lua(
            _UNREGISTER_CONNECTION_LUA,
            [info, counter, registry],
            ["w1:zero", "w1"],
        )

        assert int(verdict) == 1
        # `remaining < 0` is strict: exactly zero is a valid gauge, and the
        # near-dead 5s expiry is still re-armed to the full safety window.
        assert valkey_client.get(counter) == "0"
        assert valkey_client.ttl(counter) > 5
        assert valkey_client.ttl(counter) <= 86400
