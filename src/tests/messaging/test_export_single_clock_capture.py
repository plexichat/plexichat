"""PERF regression: ``request_export`` reads the wall clock once per operation.

The success path used to capture ``now`` for rate limiting and the pending
record, then call the clock twice more -- once for ``expires_at`` and again for
``created_at``. All three values describe the same instant, so a single captured
value is equivalent and removes two syscalls from a hot path. This test patches
the module's clock with a counting stand-in and asserts both the reduced call
count and that every derived value comes from that one instant.
"""

from typing import Any, cast

import pytest

import utils.config as config_mod
from src.core.messaging.services import export as export_mod
from src.core.messaging.services.export import TranscriptExportService


class _StubMessages:
    def get_by_conversation(
        self, conversation_id, limit=10000, from_ts=None, to_ts=None, ascending=False
    ):
        return []


class _StubParticipants:
    def exists(self, conversation_id, user_id):
        return True


def _service() -> TranscriptExportService:
    return TranscriptExportService(
        None, cast(Any, _StubMessages()), cast(Any, _StubParticipants())
    )


class _CountingClock:
    """Stand-in for the ``time`` module used by export.py; counts ``time()`` reads."""

    def __init__(self, value: float) -> None:
        self.value = value
        self.calls = 0

    def time(self) -> float:
        self.calls += 1
        return self.value


@pytest.fixture
def clock_env(tmp_path, monkeypatch):
    real_get = config_mod.get

    def fake_get(key, default=None):
        if key == "transcript_export":
            return {
                "storage_dir": str(tmp_path),
                "rate_limit": {"requests_per_hour": 100_000},
                "temporary_storage_hours": 6,
                "max_messages_per_export": 10,
            }
        try:
            return real_get(key, default)
        except Exception:
            return default

    monkeypatch.setattr(config_mod, "get", fake_get)
    TranscriptExportService._exports.clear()
    TranscriptExportService._hydrated = True
    yield
    TranscriptExportService._exports.clear()
    TranscriptExportService._hydrated = False


def test_request_export_reads_clock_once(clock_env, monkeypatch):
    now = 1_700_000_000.75
    clock = _CountingClock(now)
    monkeypatch.setattr(export_mod, "time", clock)

    result = _service().request_export(cast(Any, 42), cast(Any, 7))

    assert result["status"] == "ready"
    # One capture serves rate limiting, the pending record, expires_at and
    # created_at. The old code read the clock three times here.
    assert clock.calls == 1
    assert result["created_at"] == now
    assert result["expires_at"] == int(now) + 6 * 3600
