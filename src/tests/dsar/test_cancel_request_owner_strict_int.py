"""Regression: DSAR cancel must not derive owner authority from a coerced id.

``DSARManager.cancel_request`` granted the owner-only cancel right when
``request["user_id"] != user_id`` was false against the authoritative
``dsar_requests`` row. A malformed-but-coercible value in that column (a
float id such as ``7.0``, or ``True``) compares equal to a *different*
caller's genuine integer id, so that caller can cancel somebody else's
personal-data export request. Only a genuine integer id from the row may
attest to ownership.

Run with: pytest -n 0 src/tests/dsar/test_cancel_request_owner_strict_int.py
"""

from types import SimpleNamespace

import pytest

from src.core.dsar.manager import DSARManager

REQUEST_ID = 7


class _RowDB:
    """DB double: one dsar_requests row, normalized to a tiny in-memory UPDATE."""

    def __init__(self, owner_id):
        self.owner_id = owner_id
        self.status = "pending"
        self.executed = []

    def fetch_one(self, sql, params=()):
        if "FROM dsar_requests" in sql:
            return {
                "id": REQUEST_ID,
                "user_id": self.owner_id,
                "status": self.status,
                # No storage_path: _scrub_export_files() is a no-op here.
            }
        return None

    def execute(self, sql, params=()):
        self.executed.append((sql, params))
        if "status = 'cancelled'" in sql:
            self.status = "cancelled"
        return None


def _manager(db):
    mgr = DSARManager(db)
    # Avoid importing the real audit sink; it is not part of this boundary.
    mgr._get_audit_log = lambda: SimpleNamespace(log_event=lambda *a, **k: None)
    return mgr


@pytest.mark.parametrize(
    "owner_id,caller_id",
    [
        (7.0, 7),  # REAL-affinity column returns a float-coded owner id
        (True, 1),  # bool is an int subclass and coerces to 1
        (1.0, 1),
    ],
)
def test_coerced_owner_row_cannot_grant_cancel(owner_id, caller_id):
    """A non-owner must not cancel a request via a coercible owner id."""
    db = _RowDB(owner_id)
    # Pre-fix: 7.0 != 7 / True != 1 is False -> owner gate skipped -> the
    # request is cancelled (and its export scrubbed) for a stranger.
    with pytest.raises(PermissionError):
        _manager(db).cancel_request(REQUEST_ID, caller_id)
    assert db.status == "pending"
    assert not any("cancelled" in sql for sql, _ in db.executed)


def test_genuine_int_owner_still_cancels():
    """A real integer owner id still passes the gate."""
    db = _RowDB(7)
    result = _manager(db).cancel_request(REQUEST_ID, 7)
    assert result["id"] == REQUEST_ID
    assert result["status"] == "cancelled"
