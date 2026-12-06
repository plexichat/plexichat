"""Regression: unsubscribe must reconcile the registry with the live handle.

subscribe()/asubscribe() re-apply tracked channels when the broker handle is
silently replaced, but unsubscribe()/aunsubscribe() used to prune the local
registry without ever re-applying them on the fresh handle: the node believed
it was still listening to the remaining channels while the live handle had
no subscriptions at all. These tests pin the refresh-before-unsubscribe path
and the fail-closed behaviour on broker errors. All assertions are
scalar/attribute based -- no sleeping, timing or real Valkey.
"""

import pytest

from src.core.database.valkey_client.pubsub import PubSubMixin
from src.core.database.valkey_client.base import ValkeyOperationError

pytestmark = pytest.mark.unit


class _FakeSyncClient:
    """Minimal GLIDE-shaped client that records channel membership."""

    def __init__(self):
        self.subscriptions = set()
        self.subscribe_calls = 0
        self.unsubscribe_calls = 0
        self.fail_unsubscribe = False

    def subscribe(self, channels, timeout_ms=0):
        self.subscribe_calls += 1
        self.subscriptions.update(channels)

    def unsubscribe(self, channels=None, timeout_ms=0):
        self.unsubscribe_calls += 1
        if self.fail_unsubscribe:
            raise RuntimeError("unsubscribe failed")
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
    def __init__(self, sync_client=None, async_client=None):
        self.enabled = True
        self._client = sync_client
        self._connected = sync_client is not None
        self._aclient = async_client
        self._aconnected = async_client is not None
        self._pubsub_handle = object()
        self.key_prefix = "test:"
        self._listening = False
        # No super().__init__(): mixin state is created lazily.


def _prefix(name):
    return f"test:{name}"


def test_unsubscribe_after_silent_handle_swap_reconciles_broker():
    first = _FakeSyncClient()
    pubsub = _Harness(sync_client=first)
    pubsub.subscribe("a", "b")
    assert first.subscriptions == {_prefix("a"), _prefix("b")}

    # GLIDE silently recreates its handle; no connect()/resubscribe hook runs.
    replacement = _FakeSyncClient()
    pubsub._client = replacement

    pubsub.unsubscribe("a")

    # The fresh handle was refreshed with the tracked set, then only the
    # requested channel was removed: broker and registry now agree.
    assert replacement.subscribe_calls == 1
    assert replacement.unsubscribe_calls == 1
    assert replacement.subscriptions == {_prefix("b")}
    metrics = pubsub.get_subscription_metrics()
    assert metrics["subscriptions"] == 1
    assert metrics["listening"] is True
    assert metrics["drops"] == 0
    assert _prefix("a") not in pubsub._subscriptions
    assert _prefix("b") in pubsub._subscriptions


def test_unsubscribe_failure_keeps_registry_and_broker_in_sync():
    client = _FakeSyncClient()
    pubsub = _Harness(sync_client=client)
    pubsub.subscribe("a", "b")
    client.fail_unsubscribe = True

    with pytest.raises(ValkeyOperationError):
        pubsub.unsubscribe("a")

    # Broker refused the removal, so the registry must keep both channels;
    # a later subscribe() must still dedupe against the real subscription.
    metrics = pubsub.get_subscription_metrics()
    assert metrics["subscriptions"] == 2
    assert metrics["listening"] is True
    assert client.subscriptions == {_prefix("a"), _prefix("b")}


@pytest.mark.asyncio
async def test_async_unsubscribe_after_silent_handle_swap_reconciles_broker():
    first = _FakeAsyncClient()
    pubsub = _Harness(async_client=first)
    await pubsub.asubscribe("a", "b")

    replacement = _FakeAsyncClient()
    pubsub._aclient = replacement

    await pubsub.aunsubscribe("a")

    assert replacement.subscribe_calls == 1
    assert replacement.unsubscribe_calls == 1
    assert replacement.subscriptions == {_prefix("b")}
    metrics = pubsub.get_subscription_metrics()
    assert metrics["subscriptions"] == 1
    assert metrics["listening"] is True
    assert metrics["drops"] == 0
