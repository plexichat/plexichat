"""Peer-written rate-limit buckets are semantically bounded before use.

``ratelimit_buckets.data`` (relational) and ``ratelimit:<key>`` (Valkey) are
shared by every worker: whichever worker last evaluated a request rewrites the
counters, windows and reset deadlines and all siblings read them back. The
decoders already bound the *shape* of that document, but a finite value can
still be out of range: a negative counter never exhausts a limit and a deadline
centuries ahead never resets, so one corrupt peer write pins or disables the
bucket on every node. These tests pin the semantic clamps at the decode
boundaries and in the fused Valkey Lua script. Everything is in-process: a
real SQLite file database, in-memory Valkey fakes, no live broker or sleeps.
"""

import json
import time
from typing import Any, Dict

import pytest

import src.core.ratelimit.storage.valkey as valkey_module
from src.core.ratelimit.manager.keys import generate_bucket_key
from src.core.ratelimit.state_bounds import (
    MAX_CLOCK_SKEW_SECONDS,
    bounded_counter,
    bounded_deadline,
    bounded_timestamps,
    normalise_peer_state,
)
from src.core.ratelimit.manager import RateLimitManager
from src.core.ratelimit.models import BucketType, RateLimitAlgorithm, RateLimitConfig
from src.core.ratelimit.storage import ValkeyStorage
from src.core.ratelimit.storage.database import DatabaseStorage

pytestmark = pytest.mark.unit

_NOW = 1_700_000_000.0


class TestNormalisePeerState:
    def test_negative_counters_are_clamped_to_zero(self) -> None:
        state = {
            "request_count": -(2**63),
            "hourly_count": -(10**9),
            "daily_count": -1.5,
            "water_level": -1e308,
        }
        normalise_peer_state(state, _NOW)
        assert state == {
            "request_count": 0,
            "hourly_count": 0,
            "daily_count": 0,
            "water_level": 0.0,
        }

    def test_far_future_deadlines_are_capped(self) -> None:
        state = {
            "window_start": 1e308,
            "last_leak": 1e308,
            "hourly_reset": 1e308,
            "daily_reset": 1e308,
        }
        normalise_peer_state(state, _NOW)
        assert state["window_start"] <= _NOW + MAX_CLOCK_SKEW_SECONDS
        assert state["last_leak"] <= _NOW + MAX_CLOCK_SKEW_SECONDS
        assert state["hourly_reset"] <= _NOW + MAX_CLOCK_SKEW_SECONDS + 3600
        assert state["daily_reset"] <= _NOW + MAX_CLOCK_SKEW_SECONDS + 86400

    def test_past_deadlines_are_left_to_the_reset_branch(self) -> None:
        state = {"hourly_reset": _NOW - 1000.0, "daily_reset": _NOW - 5.0}
        normalise_peer_state(state, _NOW)
        # A past deadline is self-healing: the next check resets the window.
        assert state["hourly_reset"] == _NOW - 1000.0
        assert state["daily_reset"] == _NOW - 5.0

    def test_non_numeric_fields_fall_back_to_defaults(self) -> None:
        state = {
            "window_start": "soon",
            "request_count": "many",
            "timestamps": "not-a-list",
            "hourly_count": None,
            "hourly_reset": float("inf"),
        }
        normalise_peer_state(state, _NOW)
        assert state["window_start"] == _NOW
        assert state["request_count"] == 0
        assert state["timestamps"] == []
        assert state["hourly_count"] == 0
        assert state["hourly_reset"] == _NOW + 3600.0

    def test_custom_counter_fields_are_untouched(self) -> None:
        state = {"upload_bytes": -5, "hourly_count": -5, "sticker_budget": 12345}
        normalise_peer_state(state, _NOW)
        assert state["upload_bytes"] == -5
        assert state["sticker_budget"] == 12345
        assert state["hourly_count"] == 0

    def test_timestamps_drop_future_and_non_numeric_entries(self) -> None:
        stamps = [1e308, "x", None, _NOW - 1.0, _NOW + 10.0]
        out = bounded_timestamps(stamps, _NOW, 60.0)
        assert out == [_NOW - 1.0, _NOW + 10.0]

    def test_helpers_bound_extremes(self) -> None:
        assert bounded_counter(2**80) == 0
        assert bounded_counter(10**9, limit=5) == 5
        assert bounded_deadline(1e308, _NOW, max_ahead=60.0, default=_NOW) == (
            _NOW + 60.0
        )


class TestDatabaseSharedRow:
    """The CAS update path and the reader both normalise the shared row."""

    def _manager(self, storage: DatabaseStorage, config: RateLimitConfig):
        return RateLimitManager(
            storage_backend=storage,
            route_configs={"GET /p": config},
            enable_global_limit=False,
        )

    def _key(self) -> str:
        return generate_bucket_key(BucketType.ROUTE, user_id=1, route="GET /p")

    def test_negative_window_counter_cannot_disable_the_limit(self, db) -> None:
        storage = DatabaseStorage(db)
        storage.set_bucket(
            self._key(),
            {"window_start": time.time(), "request_count": -(2**63)},
            ttl=86400,
        )
        manager = self._manager(
            storage,
            RateLimitConfig(
                requests=5,
                window_seconds=60.0,
                algorithm=RateLimitAlgorithm.FIXED_WINDOW,
            ),
        )
        outcomes = [manager.check_rate_limit(user_id=1, route="GET /p").allowed]
        outcomes += [
            manager.check_rate_limit(user_id=1, route="GET /p").allowed
            for _ in range(9)
        ]
        # Five admitted, then the window actually applies -- instead of the
        # negative peer counter keeping the bucket wide open forever.
        assert outcomes == [True] * 5 + [False] * 5

    def test_far_future_window_start_cannot_pin_reset(self, db) -> None:
        storage = DatabaseStorage(db)
        storage.set_bucket(
            self._key(),
            {"window_start": time.time() + 10**9, "request_count": 5},
            ttl=86400,
        )
        manager = self._manager(
            storage,
            RateLimitConfig(
                requests=5,
                window_seconds=60.0,
                algorithm=RateLimitAlgorithm.FIXED_WINDOW,
            ),
        )
        result = manager.check_rate_limit(user_id=1, route="GET /p")
        assert result.allowed is False
        # The pinned window must reset within one window + skew, not in 1e9s.
        assert result.headers.reset_after <= 2 * 60.0 + MAX_CLOCK_SKEW_SECONDS

    def test_negative_quota_counter_cannot_disable_hourly_limit(self, db) -> None:
        storage = DatabaseStorage(db)
        storage.set_bucket(
            self._key(),
            {
                "tokens": 100.0,
                "last_update": time.time(),
                "hourly_count": -(10**9),
                "hourly_reset": 1e308,
            },
            ttl=86400,
        )
        manager = self._manager(
            storage,
            RateLimitConfig(
                requests=10,
                window_seconds=60.0,
                algorithm=RateLimitAlgorithm.TOKEN_BUCKET,
                hourly_limit=2,
            ),
        )
        outcomes = [
            manager.check_rate_limit(user_id=1, route="GET /p").allowed
            for _ in range(4)
        ]
        assert outcomes == [True, True, False, False]

    def test_far_future_quota_reset_cannot_pin_retry_after(self, db) -> None:
        storage = DatabaseStorage(db)
        storage.set_bucket(
            self._key(),
            {
                "tokens": 100.0,
                "last_update": time.time(),
                "hourly_count": 2,
                "hourly_reset": 1e308,
            },
            ttl=86400,
        )
        manager = self._manager(
            storage,
            RateLimitConfig(
                requests=10,
                window_seconds=60.0,
                algorithm=RateLimitAlgorithm.TOKEN_BUCKET,
                hourly_limit=2,
            ),
        )
        result = manager.check_rate_limit(user_id=1, route="GET /p")
        assert result.allowed is False
        assert result.headers.reset_after <= 3600 + MAX_CLOCK_SKEW_SECONDS


class _RawValkey:
    """Shared-tier stand-in serving RAW JSON text for a bucket key."""

    def __init__(self, raw_by_key: Dict[str, str]) -> None:
        self.raw = dict(raw_by_key)
        self.locks: Dict[str, str] = {}

    def get(self, key):
        return self.raw.get(key)

    async def aget(self, key):
        return self.get(key)

    def set_json(self, key, state, ttl=None):
        self.raw[key] = json.dumps(state)

    async def aset_json(self, key, state, ttl=None):
        self.set_json(key, state, ttl)

    def acquire_lock(self, key, timeout=1.0):
        if key in self.locks:
            return None
        self.locks[key] = "tok"
        return "tok"

    async def aacquire_lock(self, key, timeout=1.0):
        return self.acquire_lock(key, timeout)

    def release_lock(self, key, token):
        self.locks.pop(key, None)

    async def arelease_lock(self, key, token):
        self.release_lock(key, token)

    def keys(self, pattern):
        prefix = pattern[:-1] if pattern.endswith("*") else pattern
        return [k for k in self.raw if k.startswith(prefix)]

    def ttl(self, key):
        return 86400

    def delete(self, *keys):
        return 0


@pytest.fixture
def valkey(monkeypatch):
    def _make(raw_by_key: Dict[str, str]) -> _RawValkey:
        client = _RawValkey(raw_by_key)
        monkeypatch.setattr(valkey_module, "get_client", lambda: client)
        monkeypatch.setattr(valkey_module, "is_available", lambda: True)
        return client

    return _make


class TestValkeySharedState:
    def test_update_bucket_repairs_poisoned_legacy_state(self, valkey) -> None:
        client = valkey(
            {
                "ratelimit:k": json.dumps(
                    {
                        "window_start": 1e308,
                        "request_count": -(2**63),
                        "timestamps": [1e308, "x"],
                        "custom": 7,
                    }
                )
            }
        )
        storage = ValkeyStorage()
        seen: Dict[str, Any] = {}
        storage.update_bucket("k", lambda state: seen.update(state))

        assert seen["window_start"] <= time.time() + MAX_CLOCK_SKEW_SECONDS
        assert seen["request_count"] == 0
        assert seen["timestamps"] == []
        assert seen["custom"] == 7
        # The repaired values (not the poison) are what gets written back.
        stored = json.loads(client.raw["ratelimit:k"])
        assert stored["request_count"] == 0
        assert stored["custom"] == 7

    @pytest.mark.asyncio
    async def test_async_reader_repairs_poisoned_state(self, valkey) -> None:
        valkey(
            {
                "ratelimit:k": json.dumps(
                    {"hourly_count": -(10**9), "hourly_reset": 1e308}
                )
            }
        )
        storage = ValkeyStorage()
        state = await storage.aget_bucket("k")
        assert state is not None
        assert state["hourly_count"] == 0
        assert state["hourly_reset"] <= time.time() + MAX_CLOCK_SKEW_SECONDS + 3600

    def test_get_bucket_bounds_water_level_and_last_leak(self, valkey) -> None:
        valkey({"ratelimit:k": json.dumps({"water_level": -1e308, "last_leak": 1e308})})
        state = ValkeyStorage().get_bucket("k")
        assert state is not None
        assert state["water_level"] == 0.0
        assert state["last_leak"] <= time.time() + MAX_CLOCK_SKEW_SECONDS


class TestValkeyLuaBounds:
    """The fused script is the only Valkey quota path that skips Python."""

    def test_fused_script_bounds_peer_quota_state(self) -> None:
        script = valkey_module._TOKEN_BUCKET_WITH_SECONDARY_LUA
        assert "math.min(last_update, now + skew)" in script
        assert "math.min(hourly_count, hourly_limit)" in script
        assert "math.min(hourly_reset, quota_now + 3600)" in script
        assert "math.min(daily_count, daily_limit)" in script
        assert "math.min(daily_reset, quota_now + 86400)" in script

    def test_both_scripts_never_install_a_negative_balance(self) -> None:
        assert "math.max(0, math.min(capacity" in (valkey_module._TOKEN_BUCKET_LUA)
        assert "math.max(0, math.min(capacity" in (
            valkey_module._TOKEN_BUCKET_WITH_SECONDARY_LUA
        )
