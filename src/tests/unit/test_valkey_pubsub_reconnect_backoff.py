"""Reconnect RESUBSCRIBE retries are spaced with bounded, jittered backoff.

The reconnect hook used to fire its bounded RESUBSCRIBE retries back-to-back:
after a broker outage every worker reconnected on the same tick and hammered
the broker in lockstep. The retries now use full-jitter exponential backoff
with a ceiling, an injectable sleep and an injectable RNG. All assertions are
scalar/attribute based -- a stub clock records the requested delays, so no
test sleeps, times or touches a network.
"""

import pytest

from src.core.database.valkey_client.base import ValkeyClientBase
from src.core.database.valkey_client.pubsub import (
    PubSubMixin,
    _resubscribe_delay,
)

pytestmark = pytest.mark.unit

_BASE = 0.005
_CAP = 0.05


class _StubClient:
    """GLIDE-shaped client that fails the first ``fail_next`` subscribes."""

    def __init__(self, fail_next=0):
        self.subscriptions = set()
        self.subscribe_calls = 0
        self.fail_next = fail_next

    def subscribe(self, channels, timeout_ms=0):
        self.subscribe_calls += 1
        if self.fail_next:
            self.fail_next -= 1
            # Transient (non-connection-classified) failure: the retryable
            # handshake race the backoff schedule exists for. A
            # connection-classified error invalidates the handle instead
            # (see test_valkey_pubsub_resubscribe_broker_error.py).
            raise RuntimeError("transient handshake failure")
        self.subscriptions.update(channels)

    def unsubscribe(self, channels=None, timeout_ms=0):
        pass


class _AsyncStubClient(_StubClient):
    async def subscribe(self, channels, timeout_ms=0):
        return super().subscribe(channels, timeout_ms)


class _Harness(PubSubMixin):
    def __init__(self, client=None, async_client=None):
        self.enabled = True
        self._client = client
        self._connected = client is not None
        self._aclient = async_client
        self._aconnected = async_client is not None
        self._pubsub_handle = object()
        self.key_prefix = "test:"
        self._listening = False
        # Mixin state is created lazily; no super().__init__().


class _RecordingSleep:
    def __init__(self):
        self.delays = []

    def __call__(self, seconds):
        self.delays.append(seconds)


class _StubRng:
    """Deterministic full-jitter draw: records (lo, hi) and returns a fraction."""

    def __init__(self, fraction=1.0):
        self.fraction = fraction
        self.draws = []

    def uniform(self, lo, hi):
        self.draws.append((lo, hi))
        return lo + (hi - lo) * self.fraction


def _harness_with_tracked_channel(client):
    pubsub = _Harness(client=client)
    pubsub.subscribe("a")
    return pubsub


def _swap_in_replacement(monkeypatch, pubsub, replacement, async_=False):
    base_method = "aconnect" if async_ else "connect"

    def _fake(self):
        if async_:
            self._aclient = replacement
            self._aconnected = True
        else:
            self._client = replacement
            self._connected = True
        return True

    if async_:

        async def _fake_async(self):
            return _fake(self)

        monkeypatch.setattr(ValkeyClientBase, base_method, _fake_async)
    else:
        monkeypatch.setattr(ValkeyClientBase, base_method, _fake)


def test_resubscribe_backoff_is_bounded_exponential_with_jitter(monkeypatch):
    replacement = _StubClient(fail_next=99)
    pubsub = _harness_with_tracked_channel(_StubClient())
    _swap_in_replacement(monkeypatch, pubsub, replacement)
    # More attempts than the default so the ramp and the ceiling both show.
    pubsub._RESUBSCRIBE_ATTEMPTS = 6

    sleeper = _RecordingSleep()
    rng = _StubRng(fraction=1.0)

    assert pubsub.connect(_sleep=sleeper, _rng=rng) is True
    # Still bounded: exactly the configured number of broker calls.
    assert replacement.subscribe_calls == 6
    # One delay between each failed attempt (none after the last).
    assert len(sleeper.delays) == 5
    expected = [_BASE, _BASE * 2, _BASE * 4, _BASE * 8, _CAP]
    assert sleeper.delays == pytest.approx(expected)
    # Full jitter: every draw is uniform over [0, ceiling], never a fixed
    # delay, and the ceiling itself is capped.
    assert [lo for lo, _ in rng.draws] == [0.0] * 5
    assert [hi for _, hi in rng.draws] == pytest.approx(expected)
    assert _resubscribe_delay(999, _StubRng()) <= _CAP
    # Fail-closed preserved: a node that never restored its subscriptions
    # must not report itself as listening.
    assert pubsub.get_subscription_metrics()["listening"] is False


def test_resubscribe_backoff_stops_on_first_success(monkeypatch):
    replacement = _StubClient(fail_next=1)
    pubsub = _harness_with_tracked_channel(_StubClient())
    _swap_in_replacement(monkeypatch, pubsub, replacement)

    sleeper = _RecordingSleep()
    rng = _StubRng(fraction=0.5)

    assert pubsub.connect(_sleep=sleeper, _rng=rng) is True
    assert replacement.subscribe_calls == 2
    # Exactly one jittered delay, drawn from [0, base] with the stub fraction.
    assert len(sleeper.delays) == 1
    assert rng.draws == [(0.0, _BASE)]
    assert sleeper.delays == pytest.approx([_BASE * 0.5])
    assert replacement.subscriptions == {"test:a"}
    assert pubsub.get_subscription_metrics()["listening"] is True


@pytest.mark.asyncio
async def test_aconnect_backoff_is_bounded_and_fail_closed(monkeypatch):
    replacement = _AsyncStubClient(fail_next=99)
    pubsub = _Harness(async_client=_AsyncStubClient())
    await pubsub.asubscribe("a")
    _swap_in_replacement(monkeypatch, pubsub, replacement, async_=True)
    pubsub._RESUBSCRIBE_ATTEMPTS = 3

    sleeper = _RecordingSleep()

    async def _record(delay):
        sleeper(delay)

    assert await pubsub.aconnect(_sleep=_record, _rng=_StubRng()) is True
    assert replacement.subscribe_calls == 3
    assert len(sleeper.delays) == 2
    assert sleeper.delays == pytest.approx([_BASE, _BASE * 2])
    assert pubsub.get_subscription_metrics()["listening"] is False
