"""Regression: subscribe() must reserve registry slots atomically.

The bounded subscription registry is the documented back-pressure ceiling of
the pub/sub surface (``PubSubMixin._MAX_SUBSCRIPTIONS``). ``subscribe`` used to
plan the accepted channels under the registry lock and record them only after
the broker round trip, in a second critical section. A concurrent subscriber
could therefore run between the two: it observed the same free capacity (so
the "hard" bound was exceeded) and, for the same channel, issued a duplicate
SUBSCRIBE while the first call was still in flight.

The fake clients below re-enter ``subscribe`` from inside the broker call --
the exact interleaving a second thread reaches at that suspension point -- so
the race is exercised deterministically, without threads or sleeps.
"""

import pytest

from src.core.database.valkey_client.base import ValkeyOperationError
from src.core.database.valkey_client.pubsub import PubSubMixin

pytestmark = pytest.mark.unit


class _ReentrantSyncClient:
    """GLIDE-shaped handle that runs a hook from inside ``subscribe``."""

    def __init__(self):
        self.subscriptions = set()
        self.subscribe_calls = 0
        self.on_subscribe = None
        self.fail_subscribe = False

    def subscribe(self, channels, timeout_ms=0):
        self.subscribe_calls += 1
        if self.fail_subscribe:
            raise RuntimeError("subscribe rejected")
        self.subscriptions.update(channels)
        hook, self.on_subscribe = self.on_subscribe, None
        if hook is not None:
            hook()

    def unsubscribe(self, channels=None, timeout_ms=0):
        if channels is None:
            self.subscriptions.clear()
        else:
            self.subscriptions -= set(channels)

    def try_get_pubsub_message(self):
        return None

    def get_pubsub_message(self):
        return None


class _ReentrantAsyncClient(_ReentrantSyncClient):
    async def subscribe(self, channels, timeout_ms=0):
        self.subscribe_calls += 1
        if self.fail_subscribe:
            raise RuntimeError("subscribe rejected")
        self.subscriptions.update(channels)
        hook, self.on_subscribe = self.on_subscribe, None
        if hook is not None:
            await hook()

    async def unsubscribe(self, channels=None, timeout_ms=0):
        return super().unsubscribe(channels, timeout_ms)

    async def get_pubsub_message(self):
        return None


class _Harness(PubSubMixin):
    """PubSubMixin standalone, without config or real GLIDE."""

    def __init__(self, sync_client=None, async_client=None):
        self.enabled = True
        self._client = sync_client
        self._connected = sync_client is not None
        self._aclient = async_client
        self._aconnected = async_client is not None
        self._pubsub_handle = object()
        self.key_prefix = "test:"
        self._listening = False
        # Mixin state is created lazily; no super().__init__().


def _prefix(name):
    return f"test:{name}"


def test_subscribe_during_broker_call_cannot_exceed_cap():
    client = _ReentrantSyncClient()
    pubsub = _Harness(sync_client=client)
    pubsub._MAX_SUBSCRIPTIONS = 1
    # A second subscriber reaches subscribe() while the first broker call is
    # still in flight.
    client.on_subscribe = lambda: pubsub.subscribe("b")

    pubsub.subscribe("a")

    metrics = pubsub.get_subscription_metrics()
    assert metrics["subscriptions"] == 1
    assert metrics["max"] == 1
    assert metrics["drops"] == 1
    assert client.subscriptions == {_prefix("a")}


def test_subscribe_during_broker_call_does_not_duplicate_channel():
    client = _ReentrantSyncClient()
    pubsub = _Harness(sync_client=client)
    # The re-entrant caller asks for the channel the first call is applying.
    client.on_subscribe = lambda: pubsub.subscribe("a")

    pubsub.subscribe("a")

    assert client.subscribe_calls == 1
    assert client.subscriptions == {_prefix("a")}
    assert pubsub.get_subscription_metrics()["subscriptions"] == 1


def test_failed_broker_subscribe_rolls_back_reservation():
    client = _ReentrantSyncClient()
    client.fail_subscribe = True
    pubsub = _Harness(sync_client=client)
    pubsub._MAX_SUBSCRIPTIONS = 1

    with pytest.raises(ValkeyOperationError):
        pubsub.subscribe("a")

    metrics = pubsub.get_subscription_metrics()
    assert metrics["subscriptions"] == 0
    assert metrics["drops"] == 0
    assert metrics["listening"] is False

    # The rolled-back slot is still usable.
    client.fail_subscribe = False
    pubsub.subscribe("b")
    assert pubsub.get_subscription_metrics()["subscriptions"] == 1
    assert client.subscriptions == {_prefix("b")}


@pytest.mark.asyncio
async def test_async_subscribe_during_broker_call_cannot_exceed_cap():
    client = _ReentrantAsyncClient()
    pubsub = _Harness(async_client=client)
    pubsub._MAX_SUBSCRIPTIONS = 1
    client.on_subscribe = lambda: pubsub.asubscribe("b")

    await pubsub.asubscribe("a")

    metrics = pubsub.get_subscription_metrics()
    assert metrics["subscriptions"] == 1
    assert metrics["drops"] == 1
    assert client.subscriptions == {_prefix("a")}


@pytest.mark.asyncio
async def test_async_failed_broker_subscribe_rolls_back_reservation():
    client = _ReentrantAsyncClient()
    client.fail_subscribe = True
    pubsub = _Harness(async_client=client)

    with pytest.raises(ValkeyOperationError):
        await pubsub.asubscribe("a")

    assert pubsub.get_subscription_metrics()["subscriptions"] == 0
    assert pubsub.get_subscription_metrics()["listening"] is False
