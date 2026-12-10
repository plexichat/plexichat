"""Regression: a failed Valkey reconnect must be retried with bounded backoff.

``reset_client`` used to swap in a fresh client and attempt to connect exactly
once. If the broker was still failing over, the replacement stayed enabled but
disconnected with no marker, so no later access retried: every worker silently
ran on its process-local fallback tier for the rest of its life, even after the
broker recovered (and tracked pub/sub channels were never restored).

The replacement now arms a jittered exponential cooldown after a failed
attempt, so the next access retries after the backoff instead of either giving
up forever or reconnecting on every call (a retry storm: each attempt can block
for the connect timeout). A failed handshake also closes the GLIDE handle it
created instead of leaking its socket pool.

All doubles are in-process; no real Valkey, no sleeps and no wall-clock waits.
"""

import os
from types import SimpleNamespace

import pytest

import src.core.database.valkey_client as vc
from src.core.database.valkey_client import (
    ValkeyClient,
    ValkeyConnectionError,
)
from src.core.database.valkey_client import base as base_module

pytestmark = pytest.mark.unit


class _StubClient:
    """Minimal stand-in for the cached shared-store client."""

    def __init__(self, enabled=True, connect_ok=True):
        self.enabled = enabled
        self._owner_pid = os.getpid()
        self._connected = False
        self._aconnected = False
        self._broken = False
        self.connect_ok = connect_ok
        self.connect_calls = 0
        self.invalidate_calls = 0

    def connect(self):
        self.connect_calls += 1
        if not self.connect_ok:
            raise ValkeyConnectionError("broker unavailable")
        self._broken = False
        self._connected = True
        return True

    def invalidate_handles(self):
        self.invalidate_calls += 1
        self._connected = False
        self._aconnected = False


class _StubRng:
    """Deterministic draw returning the ceiling and recording the bounds."""

    def __init__(self):
        self.draws = []

    def uniform(self, lo, hi):
        self.draws.append((lo, hi))
        return hi


def _wire(monkeypatch, stale, fresh):
    monkeypatch.setattr(vc, "_default_client", stale)
    monkeypatch.setattr(vc, "ValkeyClient", lambda: fresh)
    return fresh


def test_failed_reconnect_is_retried_after_backoff(monkeypatch):
    stale = _StubClient()
    stale._broken = True
    fresh = _StubClient(connect_ok=False)
    _wire(monkeypatch, stale, fresh)
    monkeypatch.setattr(vc, "_reconnect_delay", lambda attempt, rng=None: 1.0)
    monkeypatch.setattr(vc.time, "monotonic", lambda: 100.0)

    assert vc.get_client() is fresh
    assert fresh.connect_calls == 1
    # The failed attempt is retried later, never abandoned.
    assert fresh._broken is True
    assert fresh._reconnect_attempts == 1
    assert fresh._reconnect_not_before == 101.0

    # Broker still failing: the cooldown suppresses every access in between.
    for _ in range(5):
        assert vc.get_client() is fresh
    assert fresh.connect_calls == 1

    # After the backoff window the next access retries and recovers.
    fresh.connect_ok = True
    monkeypatch.setattr(vc.time, "monotonic", lambda: 102.0)
    assert vc.get_client() is fresh
    assert fresh.connect_calls == 2
    assert fresh._connected is True
    assert fresh._reconnect_attempts == 0
    assert fresh._reconnect_not_before == 0.0


def test_repeated_failures_grow_the_backoff(monkeypatch):
    stale = _StubClient()
    stale._broken = True
    fresh = _StubClient(connect_ok=False)
    _wire(monkeypatch, stale, fresh)
    attempts = []
    monkeypatch.setattr(
        vc,
        "_reconnect_delay",
        lambda attempt, rng=None: attempts.append(attempt) or 1.0,
    )
    monkeypatch.setattr(vc.time, "monotonic", lambda: 100.0)

    vc.get_client()
    fresh._reconnect_not_before = 0.0
    vc.get_client()
    fresh._reconnect_not_before = 0.0
    vc.get_client()

    # Exponential ramp: each failure schedules the next, longer window.
    assert attempts == [1, 2, 3]


def test_reconnect_delay_ramps_and_caps():
    rng = _StubRng()

    assert vc._reconnect_delay(1, rng) == 1.0
    assert vc._reconnect_delay(2, rng) == 2.0
    assert vc._reconnect_delay(3, rng) == 4.0
    assert vc._reconnect_delay(999, rng) == vc._RECONNECT_MAX_DELAY_S
    # Never draws below half the ceiling: an immediate follow-up access can
    # never retry inside the window the backoff exists to create.
    assert all(lo == hi / 2.0 for lo, hi in rng.draws)


def _fake_glide(handle, *, async_create=False):
    def _create(config):
        return handle

    async def _acreate(config):
        return handle

    return SimpleNamespace(
        NodeAddress=lambda host, port: (host, port),
        BackoffStrategy=lambda **kwargs: kwargs,
        GlideClientConfiguration=lambda **kwargs: kwargs,
        GlideClient=SimpleNamespace(
            create=staticmethod(_acreate if async_create else _create)
        ),
    )


def test_failed_sync_connect_closes_the_abandoned_handle(monkeypatch):
    client = ValkeyClient()
    client.enabled = True
    client.config = {}
    client._record_connection_failure = lambda exc: None

    class _Handle:
        def __init__(self):
            self.closed = 0

        def ping(self):
            raise ConnectionError("broker down")

        def close(self):
            self.closed += 1

    handle = _Handle()
    monkeypatch.setattr(
        base_module.importlib, "import_module", lambda name: _fake_glide(handle)
    )

    with pytest.raises(ValkeyConnectionError):
        client.connect()

    assert handle.closed == 1
    assert client._client is None
    assert client._connected is False


@pytest.mark.asyncio
async def test_failed_async_connect_closes_the_abandoned_handle(monkeypatch):
    client = ValkeyClient()
    client.enabled = True
    client.config = {}
    client._record_connection_failure = lambda exc: None

    class _AsyncHandle:
        def __init__(self):
            self.closed = 0

        async def ping(self):
            raise ConnectionError("broker down")

        async def close(self):
            self.closed += 1

    handle = _AsyncHandle()
    monkeypatch.setattr(
        base_module.importlib,
        "import_module",
        lambda name: _fake_glide(handle, async_create=True),
    )

    with pytest.raises(ValkeyConnectionError):
        await client.aconnect()

    assert handle.closed == 1
    assert client._aclient is None
    assert client._aconnected is False
