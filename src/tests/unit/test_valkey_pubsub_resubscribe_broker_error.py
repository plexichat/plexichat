"""Regression: a sync RESUBSCRIBE that fails because the broker link died
must invalidate the dead handle, exactly like the async path.

``aresubscribe`` (and every other pub/sub operation) calls
``_note_operation_error`` on failure: a connection-classified error marks the
client broken and drops its handles, so ``get_client()`` swaps in a fresh
client (carrying the subscription registry over) and ``reset_client()`` arms
its reconnect cooldown. The sync ``resubscribe`` omitted that call, so a
connect-restore that died on a dead broker left ``_broken`` False and
``_connected`` True: ``reset_client()`` read the reconnect as a success, no
cooldown was armed, and the node kept a dead handle marked healthy while
``_listening`` was False. A transient (non-connection) failure must still
retain the handle so the connect hook's bounded retry can re-apply the
tracked channels on it. All assertions are scalar/attribute based.
"""

import threading

import pytest

from src.core.database.valkey_client.base import ValkeyOperationError
from src.core.database.valkey_client.pubsub import PubSubMixin

pytestmark = pytest.mark.unit


class _FakeSyncClient:
    """Minimal GLIDE-shaped client whose subscribe can be made to fail."""

    def __init__(self, error=None):
        self.subscriptions = set()
        self.subscribe_calls = 0
        self.error = error

    def subscribe(self, channels, timeout_ms=0):
        self.subscribe_calls += 1
        if self.error is not None:
            raise self.error
        self.subscriptions.update(channels)

    def unsubscribe(self, channels=None, timeout_ms=0):
        if channels is None:
            self.subscriptions.clear()
        else:
            self.subscriptions -= set(channels)

    def try_get_pubsub_message(self):
        return None

    def get_pubsub_message(self):
        return None


class _FakeAsyncClient(_FakeSyncClient):
    async def subscribe(self, channels, timeout_ms=0):
        return super().subscribe(channels, timeout_ms)

    async def unsubscribe(self, channels=None, timeout_ms=0):
        return super().unsubscribe(channels, timeout_ms)

    async def get_pubsub_message(self):
        return None


class _Harness(PubSubMixin):
    """PubSubMixin standalone, with the base handle-lock/broken state."""

    def __init__(self, sync_client=None, async_client=None):
        self.enabled = True
        self._client = sync_client
        self._connected = sync_client is not None
        self._aclient = async_client
        self._aconnected = async_client is not None
        self._pubsub_handle = object()
        self.key_prefix = "test:"
        self._listening = False
        self._broken = False
        self._handle_lock = threading.RLock()
        # No super().__init__(): the mixin's state is created lazily.


def _prefix(name):
    return f"test:{name}"


def test_sync_resubscribe_connection_error_invalidates_dead_handle():
    pubsub = _Harness(sync_client=_FakeSyncClient())
    pubsub.subscribe("a")

    dead = _FakeSyncClient(error=ConnectionError("connection reset by peer"))
    pubsub._client = dead
    pubsub._connected = True

    with pytest.raises(ValkeyOperationError):
        pubsub.resubscribe()

    # Parity with aresubscribe: the dead handle is dropped and marked broken
    # so the singleton swaps in a fresh client instead of trusting it.
    assert pubsub._broken is True
    assert pubsub._client is None
    assert pubsub._connected is False
    # Fail closed, but the registry survives for the replacement's restore.
    metrics = pubsub.get_subscription_metrics()
    assert metrics["listening"] is False
    assert metrics["subscriptions"] == 1


def test_sync_resubscribe_transient_error_keeps_handle_for_retry():
    pubsub = _Harness(sync_client=_FakeSyncClient())
    pubsub.subscribe("a")

    flaky = _FakeSyncClient(error=RuntimeError("transient handshake failure"))
    pubsub._client = flaky
    pubsub._connected = True

    with pytest.raises(ValkeyOperationError):
        pubsub.resubscribe()

    # Not a broker-link death: the handle stays usable for the connect
    # hook's bounded retry instead of being discarded on first failure.
    assert pubsub._broken is False
    assert pubsub._client is flaky
    assert pubsub._connected is True
    assert pubsub.get_subscription_metrics()["listening"] is False
    assert pubsub.get_subscription_metrics()["subscriptions"] == 1


@pytest.mark.asyncio
async def test_async_resubscribe_connection_error_invalidates_dead_handle():
    pubsub = _Harness(async_client=_FakeAsyncClient())
    await pubsub.asubscribe("a")

    dead = _FakeAsyncClient(error=ConnectionError("connection reset by peer"))
    pubsub._aclient = dead
    pubsub._aconnected = True

    with pytest.raises(ValkeyOperationError):
        await pubsub.aresubscribe()

    assert pubsub._broken is True
    assert pubsub._aclient is None
    assert pubsub._connected is False
    metrics = pubsub.get_subscription_metrics()
    assert metrics["listening"] is False
    assert metrics["subscriptions"] == 1
    assert _prefix("a") in pubsub._subscriptions
