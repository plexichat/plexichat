"""SEC-183: stale migration-lock takeover must reject a bool rowcount.

``isinstance(True, int)`` is True and ``True == 1`` is True, so the historical
``isinstance(rowcount, int) and rowcount == 1`` guard accepted ``True`` from a
DB wrapper that could not report an affected-row count. Two waiting migration
runners could then both believe they won the single-winner stale-lock takeover
conditional UPDATE and run migrations concurrently.

The matrix covers None / -1 / 0 / False / True / 1. The fast-path INSERT
claimant is deliberately forced to fail so it cannot mask a fail-open: the only
way to acquire the lock in this test is the conditional UPDATE and its guard.
"""

from datetime import datetime
from types import SimpleNamespace

import pytest

from src.core.migrations.locking import MigrationLockingMixin

pytestmark = [pytest.mark.security, pytest.mark.unit]


class _LockHost(MigrationLockingMixin):
    def __init__(self, db):
        self.db = db
        self._pg_advisory_conn = None

    def ensure_table_exists(self) -> None:
        return None


class _TakeoverDB:
    type = "sqlite"

    def __init__(self, reported):
        self.reported = reported
        self.inserts = 0
        self.updates = []

    def execute(self, sql, params=None):
        text = str(sql)
        if "INSERT INTO migration_lock" in text:
            self.inserts += 1
            # The lock row already exists (held by another worker). Force the
            # stale-lock takeover path; never let this fallback claimant win,
            # otherwise it would mask a broken rowcount guard.
            raise RuntimeError("lock row exists")
        if "UPDATE migration_lock" in text:
            self.updates.append(text)
            return SimpleNamespace(rowcount=self.reported)
        raise AssertionError(f"unexpected SQL: {text}")


@pytest.mark.parametrize("reported", [None, -1, 0, False, True, 1])
def test_stale_lock_takeover_rowcount_guard(reported, monkeypatch):
    db = _TakeoverDB(reported)
    host = _LockHost(db)
    # _utcnow() is a naive datetime in the tracker; the stale-lock cutoff
    # subtracts a timedelta from it.
    frozen = datetime(2024, 1, 1)
    monkeypatch.setattr(host, "_utcnow", lambda: frozen)
    # Freeze the loop clock so the retry loop runs exactly once.
    times = iter([100.0, 100.1, 200.0])
    fake_time = SimpleNamespace(time=lambda: next(times), sleep=lambda _: None)
    monkeypatch.setattr("src.core.migrations.locking.time", fake_time)

    acquired = host.acquire_lock(timeout=1.0)

    # Only a genuine int 1 may win; bool True must be denied like the unknown
    # sentinels (None/-1/0/False). ``type(...) is int`` avoids Python's
    # True == 1 equivalence when computing the expectation.
    expected = type(reported) is int and reported == 1
    assert acquired is expected
    # The guarded claim was really attempted and the fallback claimant never
    # succeeded, so a pass cannot hide a fail-open.
    assert db.inserts >= 1
    assert len(db.updates) >= 1


def test_guard_source_excludes_bool():
    from pathlib import Path

    root = Path(__file__).resolve().parents[3]
    source = (root / "src/core/migrations/locking.py").read_text(encoding="utf-8")
    start = source.index("UPDATE migration_lock SET locked_at")
    segment = source[start : start + 900]
    assert "isinstance(rowcount, int)" in segment
    assert "not isinstance(rowcount, bool)" in segment
