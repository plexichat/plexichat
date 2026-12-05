"""An approval expiring between the gate SELECT and atomic consume must not authorize.

``require_approved_request`` used a single ``now_ms`` captured before the SELECT
for both the SELECT's ``expires_at > ?`` predicate and the consume UPDATE's.
A ticket a few milliseconds from expiry passed the SELECT and was still
consumed after its expiry, authorizing a destructive action with an expired
ticket. The consume must re-check expiry against a fresh clock.
"""

import pytest
from fastapi import HTTPException

from src.api.routes.admin import utils as admin_utils
from src.core.admin import read_cache

pytestmark = [pytest.mark.security, pytest.mark.unit]

START_S = 1_800_000_000
EXPIRY_MS = START_S * 1000 + 100
AFTER_S = START_S + 1


class _Cursor:
    def __init__(self, rowcount):
        self.rowcount = rowcount


class _ExpiringApprovalDB:
    """Models the gate SELECT/UPDATE expiry predicates with a real clock jump."""

    def __init__(self):
        self.row = {
            "id": 7001,
            "requested_by": 200,
            "target_id": 111,
            "status": "approved",
            "expires_at": EXPIRY_MS,
            "updated_at": START_S * 1000 - 1000,
        }
        self.consume_params = None

    def fetch_one(self, sql, params=()):
        p = tuple(params or ())
        row = self.row
        ok = (
            row["status"] == "approved"
            and row["expires_at"] > p[1]
            and (p[2] is None or row["target_id"] == p[2])
            and (p[4] is None or row["requested_by"] == p[4])
        )
        return {"admin_count": 3, "approval_id": row["id"] if ok else None}

    def execute(self, sql, params=()):
        p = tuple(params or ())
        self.consume_params = p
        row = self.row
        ok = (
            row["status"] == "approved"
            and row["expires_at"] > p[2]
            and (p[3] is None or row["target_id"] == p[3])
            and (p[5] is None or row["requested_by"] == p[5])
        )
        if ok:
            row["status"] = "consumed"
            return _Cursor(1)
        return _Cursor(0)


def test_expiry_is_rechecked_with_fresh_clock_at_consume(monkeypatch):
    db = _ExpiringApprovalDB()
    real_time = admin_utils.time
    calls = []

    class _Clock:
        def time(self):
            calls.append(1)
            return START_S if len(calls) == 1 else AFTER_S

        def monotonic(self):
            return real_time.monotonic()

    monkeypatch.setattr(admin_utils, "time", _Clock())
    monkeypatch.setattr("src.api.get_db", lambda: db)
    monkeypatch.setattr(
        admin_utils.config,
        "get",
        lambda key, default=None: {
            "admin_ui": {"approval_workflows": {"single_admin_bypass": True}}
        }.get(key, default),
    )
    monkeypatch.setattr(read_cache, "invalidate_approval_caches", lambda: None)

    with pytest.raises(HTTPException) as exc:
        admin_utils.require_approved_request("users.delete", (111, 200))

    assert exc.value.status_code == 403
    assert db.row["status"] == "approved"
    assert db.consume_params is not None
    assert db.consume_params[2] >= EXPIRY_MS
