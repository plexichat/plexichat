"""Regression: replacing the process-wide Valkey client must carry the
tracked pub/sub registry to the replacement.

A broker error makes ``get_client()`` retire the shared client and build a
fresh one (and a fork re-init does the same per child). The bounded registry
in ``PubSubMixin`` is the documented source of truth used by the reconnect
hook to restore subscriptions, but it lived on the retired object: the
replacement started empty, ``connect()`` had nothing to resubscribe, and every
worker that subscribed once at startup stayed deaf to cross-worker events
after the broker returned. These tests pin the handoff on both replacement
paths. All assertions are scalar/attribute based -- no sleeping, timing or
real Valkey.
"""

import pytest

import src.core.database.valkey_client as vc
from src.core.database.valkey_client.base import ValkeyClientBase
from src.core.database.valkey_client.pubsub import PubSubMixin

pytestmark = pytest.mark.unit


class _FakeSyncClient:
    """Minimal GLIDE-shaped client that records channel membership."""

    def __init__(self):
        self.subscriptions = set()
        self.subscribe_calls = 0

    def subscribe(self, channels, timeout_ms=0):
        self.subscribe_calls += 1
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


class _Harness(PubSubMixin):
    """PubSubMixin standalone, without pulling in config / real GLIDE."""

    def __init__(self, sync_client=None):
        self.enabled = True
        self._client = sync_client
        self._connected = sync_client is not None
        self._aclient = None
        self._aconnected = False
        self._pubsub_handle = object()
        self.key_prefix = "test:"
        self._listening = False
        # No super().__init__(): the mixin's state is created lazily.

    def invalidate_handles(self):
        """Mirror the base reset: drop handles but keep the pub/sub registry."""
        self._client = None
        self._connected = False


def _prefix(name):
    return f"test:{name}"


@pytest.fixture
def fake_connect(monkeypatch):
    """Stub the broker connect so the reconnect hook runs without Valkey."""

    def _connect(self):
        self._connected = True
        return True

    monkeypatch.setattr(ValkeyClientBase, "connect", _connect)
    return _connect


def test_inherit_carries_registry_and_forces_refresh():
    previous = _Harness(sync_client=_FakeSyncClient())
    previous.subscribe("a", "b")
    fresh_client = _FakeSyncClient()
    fresh = _Harness(sync_client=fresh_client)

    assert fresh.inherit_subscriptions_from(previous) == 2
    assert list(fresh._subscriptions) == [_prefix("a"), _prefix("b")]
    # The tracked channels were last applied to the retired handle, never to
    # the new one, so the owner must stay stale and force a re-apply.
    assert fresh._subscription_client is previous._client
    # The handoff itself must not touch the broker.
    assert fresh_client.subscribe_calls == 0
    # Re-inheriting the same registry adds nothing.
    assert fresh.inherit_subscriptions_from(previous) == 0


def test_singleton_reset_restores_subscriptions_on_fresh_client(
    monkeypatch, fake_connect
):
    previous = _Harness(sync_client=_FakeSyncClient())
    previous.subscribe("a", "b")

    fresh_client = _FakeSyncClient()
    fresh = _Harness(sync_client=fresh_client)
    monkeypatch.setattr(vc, "_default_client", previous)
    monkeypatch.setattr(vc, "ValkeyClient", lambda: fresh)

    assert vc.reset_client() is fresh
    assert fresh_client.subscriptions == {_prefix("a"), _prefix("b")}
    assert fresh.get_subscription_metrics()["listening"] is True


def test_fork_reinit_restores_subscriptions_per_child(monkeypatch, fake_connect):
    previous = _Harness(sync_client=_FakeSyncClient())
    previous.subscribe("a")
    previous._owner_pid = -1  # inherited handle from another process

    fresh_client = _FakeSyncClient()
    fresh = _Harness(sync_client=fresh_client)
    monkeypatch.setattr(vc, "_default_client", previous)
    monkeypatch.setattr(vc, "ValkeyClient", lambda: fresh)

    assert vc.get_client() is fresh
    assert fresh_client.subscriptions == {_prefix("a")}
