"""cache_presence stamps both timestamps from a single clock read.

Presence updates are frequent and ``cache_presence`` sits on that hot path.
``last_seen`` and ``updated_at`` describe the same update, so they must be
derived from one wall-clock read rather than two.
"""

from src.core.database.cache import presence as presence_cache


class _CountingClock:
    """A deterministic clock that records how often it was read."""

    def __init__(self, value: float) -> None:
        self.value = value
        self.calls = 0

    def time(self) -> float:
        self.calls += 1
        return self.value


def test_cache_presence_reads_clock_once(monkeypatch):
    clock = _CountingClock(1_700_000_000.123)
    monkeypatch.setattr(presence_cache, "time", clock)

    captured = {}

    def fake_cache_set(key, value, ttl=None):
        captured["key"] = key
        captured["value"] = value
        captured["ttl"] = ttl
        return True

    monkeypatch.setattr(presence_cache, "cache_set", fake_cache_set)
    monkeypatch.setattr(presence_cache, "default_ttl", lambda name: 60)
    monkeypatch.setattr(presence_cache, "invalidate_request_key", lambda key: None)

    assert presence_cache.cache_presence(7, "online", "busy") is True

    data = captured["value"]
    assert captured["key"] == "presence:7"
    expected_ms = int(clock.value * 1000)
    assert data["last_seen"] == expected_ms
    assert data["updated_at"] == expected_ms
    assert data["last_seen"] == data["updated_at"]
    # Both timestamps must come from a single clock read. Before the fix this
    # helper read the clock twice, once for each field.
    assert clock.calls == 1
