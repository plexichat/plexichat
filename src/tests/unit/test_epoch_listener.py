"""Tests for the event-driven config reload listener."""

import threading
import time

from src.tests._conftest.waiting import wait_until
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


class _ClosingPubSub(_FakePubSub):
    """Pub/sub handle that records closes (and can fail on demand)."""

    def __init__(self, messages=(), error=None, subscribe_error=None):
        super().__init__(messages)
        self.closed = 0
        self._error = error
        self._subscribe_error = subscribe_error

    def subscribe(self, channel):
        if self._subscribe_error is not None:
            raise self._subscribe_error
        super().subscribe(channel)

    def get_message(self, timeout=0.0):
        if self._error is not None:
            raise self._error
        return super().get_message(timeout)

    def close(self):
        self.closed += 1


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


def test_listener_closes_pubsub_when_broker_drops():
    # The loop exits on a broker error: the handle must be closed on that
    # thread-exit path, not just left for GC.
    pubsub = _ClosingPubSub(error=RuntimeError("broker down"))
    stop = start_epoch_listener(reload=lambda: None, client=_FakeClient(pubsub))
    assert stop is not None
    wait_until(
        lambda: pubsub.closed == 1,
        message="pub/sub handle was not closed after the broker drop",
    )
    stop()
    assert pubsub.closed == 1


def test_listener_stop_closes_pubsub():
    pubsub = _ClosingPubSub()
    stop = start_epoch_listener(reload=lambda: None, client=_FakeClient(pubsub))
    assert stop is not None
    stop()
    assert pubsub.closed == 1
    stop()  # idempotent: a second stop never double-closes


def test_listener_closes_pubsub_when_subscribe_fails():
    pubsub = _ClosingPubSub(subscribe_error=RuntimeError("subscribe failed"))
    assert start_epoch_listener(reload=lambda: None, client=_FakeClient(pubsub)) is None
    assert pubsub.closed == 1


def test_metrics_and_poll_fallback_when_broker_down(tmp_path):
    from src.utils.common_utils.utils.config.core import ConfigLoader
    from src.utils.common_utils.utils.config.epoch_listener import get_metrics

    path = tmp_path / "c.yaml"
    path.write_text("a: 1\n")
    loader = ConfigLoader(str(path), default_config={"a": 0}, refresh_max_age=0.05)
    assert loader.get("a") == 1

    class _DownPubSub:
        def subscribe(self, channel):
            pass

        def get_message(self, timeout=0.0):
            raise RuntimeError("broker down")

        def unsubscribe(self, channel):
            pass

    class _DownClient:
        def pubsub(self):
            return _DownPubSub()

    stop = start_epoch_listener(reload=lambda: None, client=_DownClient())
    assert stop is not None
    stop()

    # The listener died on the broker error, but the file-stat poll fallback in
    # ConfigLoader still converges peers: a changed file is picked up on read.
    path.write_text("a: 222\n")
    time.sleep(0.1)
    assert loader.get("a") == 222
    assert get_metrics()["started"] is True
