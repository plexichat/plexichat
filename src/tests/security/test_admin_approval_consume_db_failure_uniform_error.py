"""The single-use approval consume must report DB failures uniformly.

A driver error while atomically consuming the approval used to escape
``require_approved_request`` as a raw exception, so a DB failure produced a
different status/code than the gate's ``{"error": {...}}`` contract (and a
different status than the 503 used for every other DB-unavailable path).
"""

import pytest
from fastapi import HTTPException

from src.api.routes.admin import utils as admin_utils


class _Cursor:
    rowcount = 1


class _ConsumeFailingDB:
    """An approved approval is visible, but the consume UPDATE raises."""

    def fetch_one(self, query, params=()):
        return {"admin_count": 3, "approval_id": 42}

    def execute(self, query, params=()):
        raise RuntimeError("database write failed during approval consume")


@pytest.mark.unit
def test_consume_db_failure_raises_uniform_503(monkeypatch):
    monkeypatch.setattr("src.api.get_db", lambda: _ConsumeFailingDB())

    with pytest.raises(HTTPException) as exc:
        admin_utils.require_approved_request("migrations.run")

    # Exactly the shape/status used by the ``db is None`` DB-unavailable path.
    assert exc.value.status_code == 503
    assert exc.value.detail == {
        "error": {"code": 503, "message": "Database not available"}
    }
