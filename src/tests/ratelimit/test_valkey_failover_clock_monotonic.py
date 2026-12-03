"""Valkey failover regression: a lagging worker must not rewind a bucket clock.

The DatabaseStorage token bucket keeps ``last_update`` monotonic (see
``test_scaling_cas_regression.py``). The distributed Valkey Lua path did not:
it wrote ``state.last_update = now`` unconditionally. Across workers -- and
in particular after a Valkey failover, when the promoted primary may still
hold a stamp written by a worker whose wall clock is ahead -- a request from
a worker whose clock lags rewinds the shared stamp. The next request then
re-accrues elapsed time that was already accounted for and receives free
tokens, so a caller can exceed its limit inside the same window.

All state is an in-process fake; there is no live Valkey and no wall-clock
sleep anywhere in this module.
"""

from typing import Any

import pytest

import src.core.ratelimit.storage.valkey as valkey_module
from src.core.ratelimit.storage import ValkeyStorage

pytestmark = [pytest.mark.unit, pytest.mark.ratelimit]


class _FailoverClient:
    """In-memory Valkey stand-in applying the production Lua semantics.

    The ``last_update`` write is derived from the script text, so reverting the
    Lua fix makes the behavioural assertions below fail against the real
    production script rather than against a hard-coded expectation.
    """

    def __init__(self) -> None:
        self.data: dict[str, dict[str, Any]] = {}
        self.ttls: dict[str, int] = {}
        self.locks: dict[str, str] = {}
        self.scripts: list[str] = []

    def acquire_lock(self, key: str, timeout: float = 1.0):
        if key in self.locks:
            return None
        self.locks[key] = "tok"
        return "tok"

    def release_lock(self, key: str, token: str) -> None:
        self.locks.pop(key, None)

    def eval_lua(self, script, keys=None, args=None):
        self.scripts.append(script)
        monotonic = "math.max(now, last_update)" in script
        key = keys[0]
        capacity, refill_rate, cost, ttl, now = args[:5]
        state = dict(self.data.get(key) or {})
        last_update = float(state.get("last_update", now))
        tokens = float(state.get("tokens", capacity))
        elapsed = max(0.0, now - last_update)
        tokens = min(float(capacity), tokens + elapsed * refill_rate)
        allowed = tokens >= cost
        if allowed:
            tokens -= cost
        state["tokens"] = tokens
        state["last_update"] = max(now, last_update) if monotonic else now
        self.data[key] = state
        self.ttls[key] = ttl
        remaining = int(tokens)
        reset_after = (
            (cost - tokens) / refill_rate if not allowed and refill_rate else 0.0
        )
        result = ["true" if allowed else "false", str(remaining), str(reset_after)]
        if len(args) >= 8:  # fused spend + secondary script
            result.append("1")
        return result

    def keys(self, pattern: str):
        prefix = pattern[:-1]
        return [k for k in self.data if k.startswith(prefix)]

    def ttl(self, key: str) -> int:
        return self.ttls.get(key, -1)

    def delete(self, *keys: str) -> int:
        removed = 0
        for key in keys:
            if key in self.data:
                del self.data[key]
                self.ttls.pop(key, None)
                removed += 1
        return removed


def _wire(monkeypatch: pytest.MonkeyPatch, client: _FailoverClient) -> None:
    monkeypatch.setattr(valkey_module, "get_client", lambda: client)
    monkeypatch.setattr(valkey_module, "is_available", lambda: True)


def test_both_production_scripts_keep_the_refill_clock_monotonic() -> None:
    """Structural guard: every Valkey spend must preserve the greatest clock."""
    assert "math.max(now, last_update)" in valkey_module._TOKEN_BUCKET_LUA
    assert (
        "math.max(now, last_update)" in valkey_module._TOKEN_BUCKET_WITH_SECONDARY_LUA
    )


def test_lagging_worker_does_not_mint_tokens_after_failover(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A clock rewind must not turn an empty bucket back into a full one.

    ``FUTURE`` is the stamp written by the pre-failover primary. Two workers
    then check the empty bucket at the *same real instant* but with clocks two
    seconds apart. Without the monotonic guard the second check re-accrues
    those two seconds and is admitted, exceeding the limit.
    """
    future = 1_000_000.0
    client = _FailoverClient()
    client.data["ratelimit:u:1"] = {"tokens": 0.0, "last_update": future}
    _wire(monkeypatch, client)
    storage = ValkeyStorage()

    kwargs: dict[str, Any] = {
        "capacity": 2,
        "refill_rate": 1.0,
        "cost": 1,
        "hourly_limit": None,
        "daily_limit": None,
        "effective_limit": 2,
        "ttl": 60,
    }

    # Worker on the promoted node: wall clock two seconds behind the stamp.
    lagging = storage.eval_token_bucket_with_secondary(
        "u:1", unix_now=future - 2.0, **kwargs
    )
    assert lagging[3] is True
    assert lagging[0] is False
    assert lagging[1] == 0
    assert float(client.data["ratelimit:u:1"]["last_update"]) == future

    # Worker whose clock is restored to the original stamp, same real instant.
    restored = storage.eval_token_bucket_with_secondary(
        "u:1", unix_now=future, **kwargs
    )
    assert restored[3] is True
    assert restored[0] is False
    assert restored[1] == 0
    assert float(client.data["ratelimit:u:1"]["tokens"]) == 0.0
    assert float(client.data["ratelimit:u:1"]["last_update"]) == future
