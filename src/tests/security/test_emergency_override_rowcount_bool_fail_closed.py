"""Emergency override claim: a bool rowcount must not authorize a lost claim.

``MigrationTracker._validate_emergency_override`` gates its single-winner
conditional UPDATE

    UPDATE emergency_override_tokens SET used_at = ?, used_by = ?
    WHERE token = ? AND used_at IS NULL AND expires_at > ?

on an affirmative affected-row count. The old guard
``isinstance(rowcount, int) and rowcount >= 0`` (plus the inner
``rowcount > 0``) accepts ``True``: ``isinstance(True, int)`` is True and
``True > 0`` is True. A wrapper/driver that reports ``True`` for a zero-row
(already-consumed) UPDATE therefore replays an emergency override token that
another caller already won.

Run with: pytest src/tests/security/test_emergency_override_rowcount_bool_fail_closed.py -q -n 0
"""

import inspect

import pytest

from src.core.migrations.tracker import MigrationTracker

pytestmark = [pytest.mark.security, pytest.mark.unit]


class _Cursor:
    def __init__(self, rowcount):
        self.rowcount = rowcount

    def close(self):
        pass


class _DB:
    """DB double: controllable count for the claim UPDATE; the ownership
    fallback always resolves to a different claimant so it cannot mask a
    fail-open guard."""

    def __init__(self, reported_rowcount):
        self.reported_rowcount = reported_rowcount
        self.claim_updates = []

    def execute(self, sql, params=()):
        text = " ".join(str(sql).lower().split())
        if "emergency_override_tokens" in text and "used_at = ?" in text:
            self.claim_updates.append(text)
        return _Cursor(self.reported_rowcount)

    def fetch_one(self, sql, params=()):
        return {"used_by": "another-worker"}


def _tracker(reported_rowcount):
    db = _DB(reported_rowcount)
    tracker = MigrationTracker.__new__(MigrationTracker)
    tracker.db = db
    if not hasattr(tracker, "_TOKEN_MISS_SENTINEL"):
        tracker._TOKEN_MISS_SENTINEL = "0" * 64
    return tracker, db


@pytest.mark.parametrize(
    "reported_rowcount, expected",
    [
        (None, False),
        (-1, False),
        (0, False),
        (False, False),
        (True, False),
        (1, True),
    ],
)
def test_claim_rowcount_matrix(reported_rowcount, expected):
    tracker, db = _tracker(reported_rowcount)
    assert tracker._validate_emergency_override("token") is expected
    assert len(db.claim_updates) == 1


def test_guard_explicitly_excludes_bool():
    source = inspect.getsource(MigrationTracker._validate_emergency_override)
    assert "isinstance(rowcount, int)" in source
    assert "not isinstance(rowcount, bool)" in source
    assert "rowcount >= 0" in source
