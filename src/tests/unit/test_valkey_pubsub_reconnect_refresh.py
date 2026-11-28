"""Regression: a replaced pub/sub client must restore its tracked channels.

Valkey pub/sub subscriptions are connection-scoped. The bounded registry in
``PubSubMixin`` dedupes ``subscribe`` calls by channel name, but before this
fix it did not remember WHICH client handle those channels were applied to.
After a reconnect replaced the handle (GLIDE recreates it, or a caller swaps
it), a subsequent ``subscribe`` sent only the new channel: every previously
tracked cross-node invalidation channel stayed unsubscribed and the worker
was permanently stale. These tests pin the re-subscribe/refresh path and its
fail-closed behaviour. All assertions are scalar/attribute based -- no
sleeping, timing, or real network.
"""

import pytest

from src.core.database.valkey_client.pubsub import PubSubMixin, ValkeyOperationError

pytestmark = pytest.mark.unit


class _FakeSyncClient:
    """Minimal GLIDE-shaped client that records channel membership."""

    def __init__(self):
        self.subscriptions = set()
        self.subscribe_calls = 0
        self.fail_subscribe = False

    def subscribe(self, channels, timeout_ms=0):
        self.subscribe_calls += 1
        if self.fail_subscribe:
            raise RuntimeError("subscribe failed")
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
    def __init__(self, sync_client=None, async_client=None):
        self.enabled = True
        self._client = sync_client
        self._connected = sync_client is not None
        self._aclient = async_client
        self._aconnected = async_client is not None
        self._pubsub_handle = object()
        self.key_prefix = "test:"
        self._listening = False


def _prefix(name):
    return f"test:{name}"


def test_subscribe_after_handle_replacement_restores_tracked_channels():
    first = _FakeSyncClient()
    pubsub = _Harness(sync_client=first)
    pubsub.subscribe("a", "b")
    assert first.subscribe_calls == 1
    assert first.subscriptions == {_prefix("a"), _prefix("b")}

    # Connection drop: a fresh handle knows nothing about a/b.
    replacement = _FakeSyncClient()
    pubsub._client = replacement
    pubsub.subscribe("c")

    # The refresh path re-applied a/b before adding c -- one refresh plus one
    # ordinary subscribe, never a silent half-subscribed listener.
    assert replacement.subscribe_calls == 2
    assert replacement.subscriptions == {
        _prefix("a"), _prefix("b"), _prefix("c")
    }
    metrics = pubsub.get_subscription_metrics()
    assert metrics["subscriptions"] == 3
    assert metrics["drops"] == 0
    assert metrics["listening"] is True


def test_subscribe_after_replacement_fails_closed_when_refresh_fails():
    pubsub = _Harness(sync_client=_FakeSyncClient())
    pubsub.subscribe("a")

    replacement = _FakeSyncClient()
    replacement.fail_subscribe = True
    pubsub._client = replacement

    with pytest.raises(ValkeyOperationError):
        pubsub.subscribe("b")

    metrics = pubsub.get_subscription_metrics()
    assert metrics["listening"] is False
    assert metrics["subscriptions"] == 1
    assert replacement.subscriptions == set()
    # No new channel was accepted while the refresh was broken.
    assert _prefix("b") not in pubsub._subscriptions


@pytest.mark.asyncio
async def test_async_subscribe_after_replacement_restores_tracked_channels():
    first = _FakeAsyncClient()
    pubsub = _Harness(async_client=first)
    await pubsub.asubscribe("a")
    assert first.subscribe_calls == 1

    replacement = _FakeAsyncClient()
    pubsub._aclient = replacement
    await pubsub.asubscribe("b")

    assert replacement.subscribe_calls == 2
    assert replacement.subscriptions == {_prefix("a"), _prefix("b")}
    assert pubsub.get_subscription_metrics()["listening"] is True


@pytest.mark.asyncio
async def test_async_reconnect_on_same_handle_is_not_reapplied():
    client = _FakeAsyncClient()
    pubsub = _Harness(async_client=client)
    await pubsub.asubscribe("a")
    await pubsub.asubscribe("b")
    # Same handle: dedupe stands, no redundant refresh subscription.
    assert client.subscribe_calls == 2
