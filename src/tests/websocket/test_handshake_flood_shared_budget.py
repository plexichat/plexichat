"""Handshake flood verdict must be shared across workers.

The pre-upgrade flood guard kept its sliding window in a process-local dict.
Under ``--scale backend=N`` one peer got N separate budgets, so an anonymous
flood could open N times the configured number of socket upgrades. The verdict
now goes through the shared atomic rate-limit counter when a distributed store
is configured; the bounded local window stays as a cheap fast path and as the
sole verdict on single-worker deployments. All fakes are in-process: no real
Valkey, no sleeps.
"""

from types import SimpleNamespace

import pytest

import utils.config as config
from src.api.websocket import handshake as hs
from src.api.websocket.handshake import (
    HANDSHAKE_THROTTLE_CLOSE_CODE,
    HandshakeRejected,
    validate_handshake,
)

pytestmark = pytest.mark.unit


class _WS:
    def __init__(self, host="198.51.100.10"):
        self.headers = {}
        self.query_params = {}
        self.client = SimpleNamespace(host=host)


def _cfg(limit=2):
    def get(key, default=None):
        if key == "websocket":
            return {"handshake_rate_limit_per_minute": limit}
        if key == "api":
            return {"cors_origins": []}
        return default

    return get


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    hs.reset_handshake_state()
    monkeypatch.setattr(config, "get", _cfg())
    monkeypatch.delenv("PLEXICHAT_REQUIRE_FAIL_CLOSED", raising=False)
    yield
    hs.reset_handshake_state()


def _shared_store(monkeypatch, failing=False):
    """Make the handshake helper believe a shared atomic store is configured."""
    import src.core.database as database
    import src.core.database.valkey_client as vc

    monkeypatch.setattr(vc, "get_client", lambda: object())
    monkeypatch.setattr(vc, "is_available", lambda: True)
    if failing:
        def boom(*_a, **_k):
            raise RuntimeError("broker down")

        monkeypatch.setattr(database, "check_rate_limit", boom)


def test_shared_budget_survives_fresh_local_windows(monkeypatch):
    """Three workers with fresh local windows still share one global budget."""
    import src.core.database as database

    state = {"value": 0}
    calls = []

    def fake_check_rate_limit(key, limit, window):
        calls.append((key, limit, window))
        state["value"] += 1
        allowed = state["value"] <= limit
        return allowed, max(0, limit - state["value"])

    monkeypatch.setattr(database, "check_rate_limit", fake_check_rate_limit)
    _shared_store(monkeypatch)

    allowed = 0
    denied = 0
    for _worker in range(3):
        hs.reset_handshake_state()  # fresh process-local window per worker
        for _attempt in range(2):
            try:
                validate_handshake(_WS())
                allowed += 1
            except HandshakeRejected as exc:
                assert exc.close_code == HANDSHAKE_THROTTLE_CLOSE_CODE
                denied += 1

    assert len(calls) == 6
    assert all(key.startswith("websocket:handshake:") for key, _, _ in calls)
    assert allowed == 2
    assert denied == 4


def test_shared_deny_is_honoured(monkeypatch):
    """A shared-store denial blocks the upgrade even with a fresh local window."""
    import src.core.database as database

    monkeypatch.setattr(database, "check_rate_limit", lambda *_a, **_k: (False, 0))
    _shared_store(monkeypatch)
    with pytest.raises(HandshakeRejected) as exc:
        validate_handshake(_WS())
    assert exc.value.close_code == HANDSHAKE_THROTTLE_CLOSE_CODE


def test_shared_limiter_error_fails_closed(monkeypatch):
    """A backend fault must deny, never fall through to the local budget."""
    _shared_store(monkeypatch, failing=True)
    with pytest.raises(HandshakeRejected) as exc:
        validate_handshake(_WS())
    assert exc.value.close_code == HANDSHAKE_THROTTLE_CLOSE_CODE


def test_selftest_skips_shared_limit(monkeypatch):
    """Trusted self-test handshakes keep the existing flood exemption."""
    import src.core.database as database

    monkeypatch.setattr(database, "check_rate_limit", lambda *_a, **_k: (False, 0))
    _shared_store(monkeypatch)
    for _ in range(5):
        validate_handshake(_WS(), is_selftest=True)


def test_no_shared_store_keeps_local_fast_path(monkeypatch):
    """Single-worker deployments keep the bounded local window as verdict."""
    import src.core.database.valkey_client as vc

    monkeypatch.setattr(vc, "get_client", lambda: None)
    monkeypatch.setattr(vc, "is_available", lambda: False)
    for _ in range(2):
        validate_handshake(_WS())
    with pytest.raises(HandshakeRejected):
        validate_handshake(_WS())


def test_shared_key_is_fail_closed_on_broker_error(monkeypatch):
    """The handshake namespace ignores the global fail-open override."""
    from src.core.database.cache import rate_limit as rl
    from src.core.database.valkey_client import ValkeyOperationError

    class _Broken:
        def eval_lua(self, *_a, **_k):
            raise ValkeyOperationError("broker down")

    monkeypatch.setattr(rl, "get_client", lambda: _Broken())
    monkeypatch.setattr(rl, "is_available", lambda: True)
    monkeypatch.setattr(
        config,
        "get",
        lambda key=None, default=None: (
            {"rate_limiting": {"fail_open_on_backend_error": True}}
            if key == "rate_limiting"
            else default
        ),
    )
    allowed, remaining = rl.check_rate_limit(
        "websocket:handshake:198.51.100.10", 2, 60
    )
    assert allowed is False
    assert remaining == 0
