"""Tests for the event-driven config reload listener."""

import threading
import time

from src.utils.common_utils.utils.config.epoch_listener import start_epoch_listener


class _FakePubSub:
    def __init__(self, messages):
        self._messages = list(messages)
        self.subscribed = None
        self.unsubscribed = None

    def subscribe(self, channel):
        self.subscribed = channel

    def get_message(self, timeout=0.0):
        if self._messages:
            return self._messages.pop(0)
        time.sleep(0.02)
        return None

    def unsubscribe(self, channel):
        self.unsubscribed = channel


class _FakeClient:
    def __init__(self, pubsub):
        self._pubsub = pubsub

    def pubsub(self):
        return self._pubsub


def test_listener_reloads_on_message():
    reloaded = threading.Event()
    pubsub = _FakePubSub([{"type": "message", "data": b"1"}])
    stop = start_epoch_listener(reload=reloaded.set, client=_FakeClient(pubsub))
    assert stop is not None
    assert pubsub.subscribed is not None
    assert reloaded.wait(timeout=3.0)
    stop()


def test_listener_returns_none_without_pubsub():
    class _NoPubSub:
        pass

    assert start_epoch_listener(reload=lambda: None, client=_NoPubSub()) is None


def test_listener_returns_none_without_client(monkeypatch):
    # No broker available -> no listener, polling remains the fallback.
    import src.core.database as database

    monkeypatch.setattr(database, "valkey_available", lambda: False, raising=False)
    assert start_epoch_listener(reload=lambda: None) is None
