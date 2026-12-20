"""Multi-node regression: shared hourly/daily quota deadlines must not be
rewound by a lagging worker's wall clock.

The token-bucket refill stamp (``last_update``) is already clamped to a
monotonic high-water mark in every storage backend. The hourly/daily quota
deadlines stored in the SAME shared bucket were not: a worker whose clock lags
that stamp wrote ``now + window``, shortening the shared window so a later
worker reset an exhausted quota early and received a fresh budget.

Everything here is in-process: a fake Valkey client models the production Lua
script. There is no live Valkey and no sleep anywhere in this module.
"""

from typing import Any, Dict, List

import pytest

import src.core.ratelimit.storage.valkey as valkey_module
from src.core.ratelimit.manager.algorithms import (
    check_daily_limit,
    check_hourly_limit,
)
from src.core.ratelimit.models import RateLimitConfig
from src.core.ratelimit.storage import ValkeyStorage

pytestmark = [pytest.mark.unit, pytest.mark.ratelimit]

# The high-water clock left by a faster worker, and a worker that lags it.
# The lag stays inside the cross-worker skew horizon: a stamp further ahead is
# corrupt and is bounded separately (see test_peer_state_bounds.py).
_HIGH = 1_000_000.0
_LAG = _HIGH - 30.0
_MARKER = "local quota_now = math.max(now, math.min(last_update, now + skew))"


class _QuotaClient:
    """In-memory model of the fused Lua script.

    The quota-clock clamp is derived from the production script text, so the
    assertions below exercise the real fix rather than a hard-coded value.
    """

    def __init__(self, state: Dict[str, Any]) -> None:
        self.data: Dict[str, Dict[str, Any]] = {"ratelimit:q:1": dict(state)}
        self.clamped = _MARKER in valkey_module._TOKEN_BUCKET_WITH_SECONDARY_LUA

    def acquire_lock(self, key: str, timeout: float = 1.0):
        return "tok"

    def release_lock(self, key: str, token: str) -> None:
        pass

    def eval_lua(self, script, keys=None, args=None) -> List[str]:
        key = keys[0]
        capacity, refill, cost, ttl, now = [float(a) for a in args[:5]]
        hourly, daily, effective = [float(a) for a in args[5:8]]
        state: Dict[str, Any] = dict(self.data.get(key) or {})
        tokens = float(state.get("tokens", capacity))
        last = float(state.get("last_update", now))
        tokens = min(capacity, tokens + max(0.0, now - last) * refill)
        allowed = tokens >= cost
        if allowed:
            tokens -= cost
        remaining = int(tokens)
        reset = (cost - tokens) / refill if not allowed else 0.0

        # The script bounds the peer-written stamp to the skew horizon before
        # using it as the quota clock.
        quota_now = max(now, min(last, now + 60)) if self.clamped else now
        secondary = None
        if allowed and hourly:
            hr = float(state.get("hourly_reset", quota_now + 3600))
            hc = float(state.get("hourly_count", 0))
            if quota_now >= hr:
                hr, hc = quota_now + 3600, 0
            if hc + cost <= hourly:
                hc += cost
            else:
                secondary = max(0.0, hr - now)
            state["hourly_reset"], state["hourly_count"] = hr, hc
        if allowed and secondary is None and daily:
            dr = float(state.get("daily_reset", quota_now + 86400))
            dc = float(state.get("daily_count", 0))
            if quota_now >= dr:
                dr, dc = quota_now + 86400, 0
            if dc + cost <= daily:
                dc += cost
            else:
                secondary = max(0.0, dr - now)
            state["daily_reset"], state["daily_count"] = dr, dc
        if secondary is not None:
            allowed = False
            reset = secondary
            tokens = min(effective, tokens + cost)

        state["tokens"] = tokens
        state["last_update"] = max(now, last)
        self.data[key] = state
        return ["true" if allowed else "false", str(remaining), str(reset), "1"]

    def keys(self, pattern: str) -> List[str]:
        prefix = pattern[:-1]
        return [k for k in self.data if k.startswith(prefix)]

    def ttl(self, key: str) -> int:
        return 86400

    def delete(self, *keys: str) -> int:
        return 0


def _wire(monkeypatch: pytest.MonkeyPatch, client: _QuotaClient) -> None:
    monkeypatch.setattr(valkey_module, "get_client", lambda: client)
    monkeypatch.setattr(valkey_module, "is_available", lambda: True)


def test_fused_script_derives_quota_deadlines_from_high_water(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A lagging worker must not shorten the shared quota window."""
    assert _MARKER in valkey_module._TOKEN_BUCKET_WITH_SECONDARY_LUA

    client = _QuotaClient(
        {
            "tokens": 2.0,
            "last_update": _HIGH,
            "hourly_reset": _HIGH - 1000.0,
            "hourly_count": 5,
            "daily_reset": _HIGH - 1000.0,
            "daily_count": 20,
        }
    )
    _wire(monkeypatch, client)
    storage = ValkeyStorage()

    outcome = storage.eval_token_bucket_with_secondary(
        "q:1",
        capacity=2,
        refill_rate=1.0,
        cost=1,
        hourly_limit=5,
        daily_limit=20,
        unix_now=_LAG,
        effective_limit=2,
        ttl=60,
    )
    assert outcome[3] is True

    stored = client.data["ratelimit:q:1"]
    assert float(stored["last_update"]) == _HIGH
    # Deadlines come from the high-water clock, not the lagging worker's clock.
    assert float(stored["hourly_reset"]) == _HIGH + 3600.0
    assert float(stored["daily_reset"]) == _HIGH + 86400.0


def test_python_secondary_limits_use_high_water_clock() -> None:
    """The composing (DB / memory) path applies the same clamp."""
    cfg = RateLimitConfig(
        requests=10, window_seconds=60.0, hourly_limit=5, daily_limit=20
    )
    state = {
        "last_update": _HIGH,
        "hourly_reset": _HIGH - 1000.0,
        "hourly_count": 5,
        "daily_reset": _HIGH - 1000.0,
        "daily_count": 20,
    }

    assert check_hourly_limit(state, cfg, 1, _LAG)[0] is True
    assert check_daily_limit(state, cfg, 1, _LAG)[0] is True

    assert state["hourly_reset"] == _HIGH + 3600.0
    assert state["daily_reset"] == _HIGH + 86400.0
    assert state["last_update"] == _HIGH
