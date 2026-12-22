"""Parity between the fused Valkey Lua quota accounting and the in-process limiter.

The fused script re-implements ``manager.algorithms.apply_secondary_limits``
server-side. Both must agree on the decision, the reported remaining/reset
values and the persisted hourly/daily counters -- including rollback: a request
denied by the daily quota must give back the hourly slot the check consumed,
and a check that resets an expired window before denying must restore it.

The parity tests execute the REAL script on a live Valkey (skipped when none is
available) and compare it with the REAL in-process fused path
(``MemoryStorage.eval_token_bucket_with_secondary`` -> ``apply_secondary_limits``)
seeded with identical state and clock.
"""

import time
import uuid
from typing import Any, Dict, Optional

import pytest

import src.core.ratelimit.storage.valkey as valkey_module
import utils.config as app_config
from src.core.ratelimit.manager.algorithms import apply_secondary_limits
from src.core.ratelimit.models import RateLimitAlgorithm, RateLimitConfig
from src.core.ratelimit.storage import MemoryStorage, ValkeyStorage
from src.core.ratelimit.storage import memory as memory_module

pytestmark = [pytest.mark.unit, pytest.mark.ratelimit]

NOW = 100_000.0
QUOTA_FIELDS = ("hourly_reset", "hourly_count", "daily_reset", "daily_count")

_SCRIPT = valkey_module._TOKEN_BUCKET_WITH_SECONDARY_LUA


def _config(
    hourly: Optional[int], daily: Optional[int], cost: int = 1
) -> RateLimitConfig:
    return RateLimitConfig(
        requests=10,
        window_seconds=60.0,
        burst=0,
        algorithm=RateLimitAlgorithm.TOKEN_BUCKET,
        hourly_limit=hourly,
        daily_limit=daily,
    )


# name -> (seed state, hourly limit, daily limit, cost)
SCENARIOS: Dict[str, tuple] = {
    "daily-denies-after-hourly-passed": (
        {
            "tokens": 3.0,
            "last_update": NOW,
            "hourly_reset": NOW + 3600,
            "hourly_count": 0,
            "daily_reset": NOW + 86400,
            "daily_count": 5,
        },
        10,
        5,
        1,
    ),
    "daily-denies-with-hourly-near-cap": (
        {
            "tokens": 3.0,
            "last_update": NOW,
            "hourly_reset": NOW + 3600,
            "hourly_count": 9,
            "daily_reset": NOW + 86400,
            "daily_count": 5,
        },
        10,
        5,
        1,
    ),
    "hourly-denies": (
        {
            "tokens": 3.0,
            "last_update": NOW,
            "hourly_reset": NOW + 3600,
            "hourly_count": 10,
            "daily_reset": NOW + 86400,
            "daily_count": 0,
        },
        10,
        5,
        1,
    ),
    "denying-check-resets-expired-window": (
        {
            "tokens": 3.0,
            "last_update": NOW,
            "hourly_reset": NOW - 1,
            "hourly_count": 10,
        },
        2,
        None,
        3,
    ),
    "both-allowed": (
        {
            "tokens": 3.0,
            "last_update": NOW,
            "hourly_reset": NOW + 3600,
            "hourly_count": 0,
            "daily_reset": NOW + 86400,
            "daily_count": 0,
        },
        10,
        5,
        1,
    ),
    "both-windows-expired": (
        {
            "tokens": 3.0,
            "last_update": NOW,
            "hourly_reset": NOW - 1,
            "hourly_count": 10,
            "daily_reset": NOW - 1,
            "daily_count": 5,
        },
        10,
        5,
        1,
    ),
    "token-denied-skips-quota": (
        {
            "tokens": 0.0,
            "last_update": NOW,
            "hourly_reset": NOW + 3600,
            "hourly_count": 0,
        },
        10,
        5,
        1,
    ),
    "daily-only-denies": (
        {
            "tokens": 3.0,
            "last_update": NOW,
            "daily_reset": NOW + 86400,
            "daily_count": 5,
        },
        None,
        5,
        1,
    ),
    "hourly-only-denies": (
        {
            "tokens": 3.0,
            "last_update": NOW,
            "hourly_reset": NOW + 3600,
            "hourly_count": 10,
        },
        10,
        None,
        1,
    ),
    "refill-then-quota-denies": (
        {
            "tokens": 1.0,
            "last_update": NOW - 30.0,
            "hourly_reset": NOW + 3600,
            "hourly_count": 0,
            "daily_reset": NOW + 86400,
            "daily_count": 5,
        },
        10,
        5,
        1,
    ),
    "cost-two": (
        {
            "tokens": 3.0,
            "last_update": NOW,
            "hourly_reset": NOW + 3600,
            "hourly_count": 8,
            "daily_reset": NOW + 86400,
            "daily_count": 0,
        },
        10,
        5,
        2,
    ),
}


@pytest.fixture
def live_storage(valkey_config: Dict[str, Any]):
    """ValkeyStorage on a live server under a lane-unique key prefix.

    Uses ``valkey_config`` (which starts or attaches to a server) but not the
    flushing ``valkey_client`` fixture: other lanes may share this server, so
    this fixture only deletes the keys under its own random prefix.
    """
    from src.core.database import valkey_client as valkey_module
    from src.core.database.valkey_client import ValkeyClient, ValkeyConnectionError

    block = dict(valkey_config["valkey"])
    block["key_prefix"] = f"pytest:rl-lua-parity:{uuid.uuid4().hex[:12]}:"
    previous_block = app_config.get("valkey")
    app_config.set("valkey", block)
    previous_default = valkey_module._default_client
    client = ValkeyClient()
    try:
        client.connect()
    except ValkeyConnectionError as exc:
        pytest.skip(f"Valkey not available: {exc}")
    valkey_module._default_client = client
    storage = ValkeyStorage()
    # Keep the key-cap scan out of the Lua round trips.
    storage._last_cap_check = time.monotonic()
    try:
        yield storage
    finally:
        try:
            own_keys = client.keys("*")
            if own_keys:
                client.delete(*own_keys)
        finally:
            client.close()
            valkey_module._default_client = previous_default
            if previous_block is not None:
                app_config.set("valkey", previous_block)


def _run_lua(
    storage: ValkeyStorage,
    name: str,
    seed: Dict[str, Any],
    config: RateLimitConfig,
    cost: int,
) -> tuple:
    storage.set_bucket(name, dict(seed))
    outcome = storage.eval_token_bucket_with_secondary(
        name,
        config.effective_limit,
        config.requests / config.window_seconds,
        cost,
        config.hourly_limit,
        config.daily_limit,
        NOW,
        config.effective_limit,
        apply_secondary=lambda state: apply_secondary_limits(state, config, cost, NOW),
    )
    return outcome, storage.get_bucket(name) or {}


def _run_in_process(
    monkeypatch: pytest.MonkeyPatch,
    seed: Dict[str, Any],
    config: RateLimitConfig,
    cost: int,
) -> tuple:
    class _FixedClock:
        @staticmethod
        def monotonic() -> float:
            return NOW

    # MemoryStorage derives the token-bucket clock from time.monotonic(); pin
    # it to the same instant the Lua path is handed as unix_now.
    monkeypatch.setattr(memory_module, "time", _FixedClock())
    storage = MemoryStorage()
    storage.set_bucket("u:1", dict(seed))
    outcome = storage.eval_token_bucket_with_secondary(
        "u:1",
        config.effective_limit,
        config.requests / config.window_seconds,
        cost,
        config.hourly_limit,
        config.daily_limit,
        NOW,
        config.effective_limit,
        apply_secondary=lambda state: apply_secondary_limits(state, config, cost, NOW),
    )
    return outcome, storage.get_bucket("u:1") or {}


@pytest.mark.needs_valkey
class TestLiveLuaParityWithInProcess:
    @pytest.mark.parametrize("name", sorted(SCENARIOS))
    def test_decision_headers_and_quota_state_match(
        self,
        name: str,
        live_storage: ValkeyStorage,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        seed, hourly, daily, cost = SCENARIOS[name]
        config = _config(hourly, daily, cost)

        lua_outcome, lua_state = _run_lua(live_storage, name, seed, config, cost)
        py_outcome, py_state = _run_in_process(monkeypatch, seed, config, cost)

        # Decision, remaining, reset-after and the applied verdict.
        assert lua_outcome[0] == py_outcome[0], (lua_outcome, py_outcome)
        assert lua_outcome[1] == py_outcome[1], (lua_outcome, py_outcome)
        assert lua_outcome[2] == pytest.approx(py_outcome[2], abs=1e-6)
        assert lua_outcome[3] is True
        assert py_outcome[3] is True

        # Persisted quota counters and deadlines (the rollback contract).
        assert {field: lua_state.get(field) for field in QUOTA_FIELDS} == {
            field: py_state.get(field) for field in QUOTA_FIELDS
        }
        assert float(lua_state["tokens"]) == pytest.approx(
            float(py_state["tokens"]), abs=1e-6
        )

    def test_daily_denial_does_not_consume_the_hourly_slot(
        self, live_storage: ValkeyStorage
    ) -> None:
        seed, hourly, daily, cost = SCENARIOS["daily-denies-after-hourly-passed"]
        config = _config(hourly, daily, cost)
        outcome, state = _run_lua(live_storage, "daily-denial", seed, config, cost)
        assert outcome[0] is False
        assert state["hourly_count"] == 0  # refunded, not 1
        assert state["daily_count"] == 5


class TestScriptRollbackGuard:
    """Static guard so the rollback cannot be dropped without a live server."""

    def test_script_snapshots_and_restores_every_quota_field(self) -> None:
        for field in QUOTA_FIELDS:
            assert f"local {field}_before = state.{field}" in _SCRIPT
            assert f"state.{field} = {field}_before" in _SCRIPT

    def test_restore_happens_after_both_quota_checks(self) -> None:
        daily_block = _SCRIPT.index(
            "if allowed and secondary_reset_after == nil and daily_limit > 0 then"
        )
        restore = _SCRIPT.index("state.hourly_count = hourly_count_before")
        assert daily_block < restore
