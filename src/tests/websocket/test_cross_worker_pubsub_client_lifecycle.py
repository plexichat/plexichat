"""Lifecycle of the cross-worker listener's dedicated pub/sub client.

The listener owns a standalone GlideClient per connection attempt (the
process-wide ValkeyClient must not be put into subscriber mode). Creation
is a two-step operation -- ``GlideClient.create(...)`` then ``ping()`` --
and the failure path used to drop the freshly created handle without
closing it. During a broker failover the poll loop retries with backoff
indefinitely, so every attempt whose connect succeeded but whose liveness
probe failed leaked a client (sockets and driver threads) until the
process restarted.

These tests pin the whole per-attempt lifecycle: a client that fails its
probe is closed, a healthy client is returned open, and the poll loop
closes each attempt exactly once (the failed probe and the live client at
shutdown).
"""

from __future__ import annotations

import threading
from types import SimpleNamespace

import pytest

import src.api.websocket.__init__ as ws_mod
import utils.config as config_module

pytestmark = pytest.mark.unit


class _FakeGlideClient:
    """Minimal stand-in for ``glide_sync.GlideClient``."""

    #: Every instance created in the current test, in creation order.
    instances: list["_FakeGlideClient"] = []
    #: How many of the next ``ping()`` calls must fail.
    ping_failures: int = 0
    #: When set, ``create`` raises instead of returning a client.
    create_error: Exception | None = None

    #: Optional hook invoked from ``try_get_pubsub_message``.
    on_poll = None

    def __init__(self) -> None:
        self.closed = False
        self.subscribed: set = set()
        self.closed_while_polling: bool | None = None

    @classmethod
    def create(cls, _config):
        if cls.create_error is not None:
            raise cls.create_error
        client = cls()
        cls.instances.append(client)
        return client

    @classmethod
    def reset(cls) -> None:
        cls.instances = []
        cls.ping_failures = 0
        cls.create_error = None
        cls.on_poll = None

    def ping(self) -> bool:
        if type(self).ping_failures > 0:
            type(self).ping_failures -= 1
            raise ConnectionError("broker not ready")
        return True

    def subscribe(self, channels) -> None:
        self.subscribed.update(channels)

    def try_get_pubsub_message(self):
        self.closed_while_polling = self.closed
        if type(self).on_poll is not None:
            type(self).on_poll()
        return None

    def close(self) -> None:
        self.closed = True


@pytest.fixture
def fake_glide(monkeypatch):
    """Install the fake ``glide_sync`` module for ``_create_pubsub_client``."""
    _FakeGlideClient.reset()
    fake = SimpleNamespace(
        GlideClient=_FakeGlideClient,
        GlideClientConfiguration=lambda **kwargs: kwargs,
        NodeAddress=lambda host, port: (host, port),
        ServerCredentials=lambda password: password,
    )
    monkeypatch.setitem(__import__("sys").modules, "glide_sync", fake)
    yield _FakeGlideClient
    _FakeGlideClient.reset()


_VALKEY_CFG = {"host": "localhost", "port": 6379, "key_prefix": "plexichat:"}


def test_created_client_is_closed_when_ping_fails(fake_glide):
    """A client whose liveness probe fails must not be leaked."""
    fake_glide.ping_failures = 1

    assert ws_mod._create_pubsub_client(_VALKEY_CFG) is None

    assert len(fake_glide.instances) == 1
    assert fake_glide.instances[0].closed is True


def test_healthy_client_is_returned_open(fake_glide):
    """The probe's success path keeps the client alive for the poll loop."""
    client = ws_mod._create_pubsub_client(_VALKEY_CFG)

    assert client is fake_glide.instances[0]
    assert client.closed is False


def test_no_client_to_close_when_create_fails(fake_glide):
    """A creation failure has no handle to release."""
    fake_glide.create_error = ConnectionError("cannot reach broker")

    assert ws_mod._create_pubsub_client(_VALKEY_CFG) is None
    assert fake_glide.instances == []


@pytest.mark.asyncio
async def test_poll_loop_closes_failed_attempt_and_live_client(fake_glide, monkeypatch):
    """One failed probe then a healthy connection: both handles end closed.

    The failed attempt is closed immediately (the leak), the live one only
    when the loop shuts down.
    """
    fake_glide.ping_failures = 1
    stop = threading.Event()
    fake_glide.on_poll = stop.set

    monkeypatch.setattr(
        config_module,
        "get",
        lambda key, default=None: (
            {"enabled": True, "key_prefix": "plexichat:"}
            if key in ("valkey", "redis")
            else default
        ),
    )
    monkeypatch.setattr(ws_mod, "_cross_worker_stop", stop)
    monkeypatch.setattr(ws_mod, "_record_system_alert", lambda *a, **k: None)
    # No real waits: zero ceilings make the jittered backoff a no-op sleep.
    monkeypatch.setattr(ws_mod, "_INITIAL_BACKOFF_SEC", 0.0)
    monkeypatch.setattr(ws_mod, "_MAX_BACKOFF_SEC", 0.0)
    monkeypatch.setattr(ws_mod, "_POLL_INTERVAL_SEC", 0.0)
    for name in ("_listener_status", "_listener_backoff_sec", "_listener_poll_count"):
        monkeypatch.setattr(ws_mod, name, getattr(ws_mod, name))

    await ws_mod._cross_worker_poll_loop()

    assert len(fake_glide.instances) == 2
    failed, live = fake_glide.instances
    assert failed.closed is True
    assert live.closed_while_polling is False
    assert live.closed is True  # released on shutdown


@pytest.mark.asyncio
async def test_poll_loop_closes_live_client_when_task_is_cancelled(
    fake_glide, monkeypatch
):
    """Cancelling the listener task still releases the dedicated client."""
    import asyncio

    monkeypatch.setattr(
        config_module,
        "get",
        lambda key, default=None: (
            {"enabled": True, "key_prefix": "plexichat:"}
            if key in ("valkey", "redis")
            else default
        ),
    )
    monkeypatch.setattr(ws_mod, "_cross_worker_stop", threading.Event())
    monkeypatch.setattr(ws_mod, "_record_system_alert", lambda *a, **k: None)
    monkeypatch.setattr(ws_mod, "_POLL_INTERVAL_SEC", 60.0)
    for name in ("_listener_status", "_listener_backoff_sec", "_listener_poll_count"):
        monkeypatch.setattr(ws_mod, name, getattr(ws_mod, name))

    task = asyncio.create_task(ws_mod._cross_worker_poll_loop())
    # Let the loop create, subscribe and enter its poll sleep.
    for _ in range(20):
        await asyncio.sleep(0)
        if fake_glide.instances and fake_glide.instances[0].subscribed:
            break

    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    assert len(fake_glide.instances) == 1
    assert fake_glide.instances[0].closed is True
