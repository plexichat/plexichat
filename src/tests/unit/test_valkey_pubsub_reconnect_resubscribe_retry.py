"""Regression: a transient RESUBSCRIBE failure during reconnect must not
permanently strand a subscriber that only calls subscribe() once at startup.

``PubSubMixin.connect`` / ``aconnect`` restore the locally tracked channels on
reconnect. Before this fix a single failed restore was swallowed and never
retried: the registry still listed the channels, so subscribe()'s dedupe would
not re-apply them either, and the node stayed deaf to cross-worker events.
All assertions are scalar/attribute based -- no sleeping, timing or network.
"""

import pytest

from src.core.database.valkey_client.pubsub import PubSubMixin

pytestmark = pytest.mark.unit


class _FakeSyncClient:
    """Minimal GLIDE-shaped client recording membership and subscribe calls."""

    def __init__(self, fail_next=0):
        self.subscriptions = set()
        self.subscribe_calls = 0
        self.fail_next = fail_next

    def subscribe(self, channels, timeout_ms=0):
        self.subscribe_calls += 1
        if self.fail_next:
            self.fail_next -= 1
            raise RuntimeError("transient subscribe failure")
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
        # No super().__init__(): mixin state is created lazily.


def _prefix(name):
    return f"test:{name}"


def _noop_sleep(_seconds):
    """Stub clock: the backoff must never put the test tree to sleep."""


def test_connect_retries_transient_resubscribe_failure(monkeypatch):
    from src.core.database.valkey_client.base import ValkeyClientBase

    pubsub = _Harness(sync_client=_FakeSyncClient())
    pubsub.subscribe("a", "b")

    # Reconnect hands back a fresh handle whose first RESUBSCRIBE races with
    # the server handshake and fails once.
    replacement = _FakeSyncClient(fail_next=1)

    def _fake_connect(self):
        self._client = replacement
        self._connected = True
        return True

    monkeypatch.setattr(ValkeyClientBase, "connect", _fake_connect)

    assert pubsub.connect(_sleep=_noop_sleep) is True
    # The bounded retry restored both tracked channels without any new
    # subscribe() call from the application.
    assert replacement.subscribe_calls == 2
    assert replacement.subscriptions == {_prefix("a"), _prefix("b")}
    metrics = pubsub.get_subscription_metrics()
    assert metrics["subscriptions"] == 2
    assert metrics["drops"] == 0
    assert metrics["listening"] is True


def test_connect_persistent_resubscribe_failure_stays_fail_closed(monkeypatch):
    from src.core.database.valkey_client.base import ValkeyClientBase

    pubsub = _Harness(sync_client=_FakeSyncClient())
    pubsub.subscribe("a")

    # Always failing: bounded attempts, then surface degraded state. No
    # unbounded loop, and the connection success is still reported truthfully.
    replacement = _FakeSyncClient(fail_next=99)

    def _fake_connect(self):
        self._client = replacement
        self._connected = True
        return True

    monkeypatch.setattr(ValkeyClientBase, "connect", _fake_connect)

    assert pubsub.connect(_sleep=_noop_sleep) is True
    assert replacement.subscribe_calls == pubsub._RESUBSCRIBE_ATTEMPTS
    assert replacement.subscriptions == set()
    assert pubsub.get_subscription_metrics()["listening"] is False


@pytest.mark.asyncio
async def test_aconnect_retries_transient_resubscribe_failure(monkeypatch):
    from src.core.database.valkey_client.base import ValkeyClientBase

    pubsub = _Harness(async_client=_FakeAsyncClient())
    await pubsub.asubscribe("a")

    replacement = _FakeAsyncClient(fail_next=1)

    async def _fake_aconnect(self):
        self._aclient = replacement
        self._aconnected = True
        return True

    monkeypatch.setattr(ValkeyClientBase, "aconnect", _fake_aconnect)

    async def _noop_async_sleep(_seconds):
        return None

    assert await pubsub.aconnect(_sleep=_noop_async_sleep) is True
    assert replacement.subscribe_calls == 2
    assert replacement.subscriptions == {_prefix("a")}
    assert pubsub.get_subscription_metrics()["listening"] is True
