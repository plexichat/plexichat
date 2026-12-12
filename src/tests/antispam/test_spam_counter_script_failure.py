"""DM-spam counter: a FAILED atomic script must not fall back to writes.

``AtomicWindowCounter`` records each occurrence with one Valkey Lua script
(INCR + first-hit EXPIRE). The degraded tiers (shared SQL, then process-local)
exist for when Valkey is *unavailable* -- but the pre-fix code also reached
them when the client was available and the script itself failed, conflating
"script failed" with "no script surface". The script is atomic, so a failure
records nothing in Valkey; counting that occurrence in SQL/local instead
splits one window's count across tiers, and since each tier undercounts
toward the same limit, the sender is allowed more than ``limit`` occurrences
per window. A failed (or unreadable-result) script must deny fail-closed and
leave every fallback tier untouched, exactly as the user-session index add
does after its atomic script fails. Clients with no script surface keep the
legacy degraded-tier fallback.
"""

from __future__ import annotations

import pytest

import src.core.antispam.detector as detector_mod
from src.core.antispam.detector import AtomicWindowCounter
from src.core.database.valkey_client import ValkeyOperationError

T0 = 1_000_000_000.0


class _RecordingDB:
    """Shared-SQL stand-in: records every call, then fails like a dead DB."""

    def __init__(self) -> None:
        self.calls: list = []

    def execute(self, *args, **kwargs):
        self.calls.append("execute")
        raise RuntimeError("db down")

    def fetch_one(self, *args, **kwargs):
        self.calls.append("fetch_one")
        raise RuntimeError("db down")

    def fetch_all(self, *args, **kwargs):
        self.calls.append("fetch_all")
        raise RuntimeError("db down")


class _FailingScriptClient:
    def __init__(self) -> None:
        self.calls: list = []

    def eval_lua(self, *args, **kwargs):
        self.calls.append("eval_lua")
        raise ValkeyOperationError("EVAL failed")


class _GarbageResultClient:
    def eval_lua(self, *args, **kwargs):
        return None


class _CountingScriptClient:
    def __init__(self) -> None:
        self.count = 0

    def eval_lua(self, *args, **kwargs):
        self.count += 1
        return self.count


class _NoSurfaceClient:
    """Minimal client: available, but exposes no eval_lua surface."""


@pytest.fixture(autouse=True)
def _reset(monkeypatch):
    monkeypatch.delenv("PLEXICHAT_REQUIRE_FAIL_CLOSED", raising=False)
    detector_mod.reset_local_windows()
    yield
    detector_mod.reset_local_windows()


def _counter(client, db, monkeypatch) -> AtomicWindowCounter:
    monkeypatch.setattr(detector_mod, "get_client", lambda: client)
    monkeypatch.setattr(detector_mod, "is_available", lambda: True)
    counter = AtomicWindowCounter()
    counter.configure(db)
    return counter


def test_failed_script_denies_without_fallback_writes(monkeypatch) -> None:
    db = _RecordingDB()
    client = _FailingScriptClient()
    counter = _counter(client, db, monkeypatch)

    # Even a generous limit must deny: the occurrence was not recorded by
    # the script, so no tier may record it on the script's behalf.
    assert counter.record_and_count("k", T0, 60, 100) is False
    assert client.calls == ["eval_lua"]
    assert db.calls == []
    assert detector_mod._LOCAL_WINDOWS == {}


def test_unreadable_script_result_denies_without_fallback_writes(monkeypatch) -> None:
    db = _RecordingDB()
    counter = _counter(_GarbageResultClient(), db, monkeypatch)

    assert counter.record_and_count("k", T0, 60, 100) is False
    assert db.calls == []
    assert detector_mod._LOCAL_WINDOWS == {}


def test_no_script_surface_keeps_legacy_fallback(monkeypatch) -> None:
    db = _RecordingDB()  # never reached past its failure on the SQL tier
    counter = _counter(_NoSurfaceClient(), db, monkeypatch)

    # SQL tier is down, so the legacy process-local tier records it.
    assert counter.record_and_count("k", T0, 60, 2) is True
    assert counter.record_and_count("k", T0, 60, 2) is True
    assert counter.record_and_count("k", T0, 60, 2) is False
    assert "k" in detector_mod._LOCAL_WINDOWS


def test_successful_script_still_counts_atomically(monkeypatch) -> None:
    db = _RecordingDB()
    counter = _counter(_CountingScriptClient(), db, monkeypatch)

    assert counter.record_and_count("k", T0, 60, 2) is True
    assert counter.record_and_count("k", T0, 60, 2) is True
    assert counter.record_and_count("k", T0, 60, 2) is False
    # The script recorded every occurrence; no fallback tier was touched.
    assert db.calls == []
    assert detector_mod._LOCAL_WINDOWS == {}
